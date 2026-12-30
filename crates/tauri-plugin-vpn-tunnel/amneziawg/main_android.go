// AmneziaWG on Android's VPN: the app runs this (packaged as libamneziawg.so, so Android lets
// it run) as a child process. Started with the fd of the VpnService's TUN, it reads the
// UAPI settings of the device (private_key=…, jc=…, public_key=…, endpoint=…) from stdin up
// to a blank line, brings the device up on the TUN and prints "handshake" on stdout once the
// server has answered. From then on, every second the counts change, it prints them as
// "traffic RX TX": the bytes received from and sent to the server, for the VPN's notification.
//
// It runs until SIGTERM or SIGINT, until stdin closes (the app went away), or until the TUN
// goes (the VPN was revoked): then it closes the device, and with it the TUN.
//
// The VPN takes the app's own traffic too (so its IP check sees the VPN's address), and with
// it this process's, which runs with the app's uid. Its UDP sockets must reach the server
// directly, so they go to the app over PROTECT_FD (a Unix socket) for VpnService.protect,
// up to 16 at a time: a request is one byte, how many, with the sockets as SCM_RIGHTS; the
// app answers one byte, 1 once all are protected. Nothing is sent on a socket before that.
//
// With HOP_PACKETS, it sends from a new UDP port every HOP_PACKETS datagrams (hop.go).
//
//	libamneziawg.so TUN_FD PROTECT_FD [HOP_PACKETS]
package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) != 3 && len(os.Args) != 4 {
		fail("usage: %s TUN_FD PROTECT_FD [HOP_PACKETS] (UAPI settings on stdin, up to a blank line)", os.Args[0])
	}
	fd, err := strconv.Atoi(os.Args[1])
	if err != nil || fd < 0 {
		fail("bad TUN fd %q", os.Args[1])
	}
	protectFd, err := strconv.Atoi(os.Args[2])
	if err != nil || protectFd < 0 {
		fail("bad protect fd %q", os.Args[2])
	}
	unix.CloseOnExec(protectFd)
	hop := 0
	if len(os.Args) == 4 {
		hop, err = strconv.Atoi(os.Args[3])
		if err != nil || hop < 1 {
			fail("bad hop packets %q", os.Args[3])
		}
	}

	stdin := bufio.NewReader(os.Stdin)
	settings := readBlock(stdin)
	if settings == "" {
		fail("no settings on stdin")
	}

	tunDev, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		unix.Close(fd)
		fail("the VPN's TUN: %v", err)
	}
	app := &protector{app: protectFd}
	var bind conn.Bind = &protectedBind{
		StdNetBind: conn.NewStdNetBind().(*conn.StdNetBind),
		app:        app,
	}
	if hop > 0 {
		bind = newHopBind(hop, app.protectConns)
	}
	dev := device.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(settings); err != nil {
		dev.Close()
		fail("the settings: %v", err)
	}
	nudgeThroughPeer(bind, dev, settings)
	// Don't follow the server to whatever address answers last (mobile networks NAT a lot).
	dev.DisableSomeRoamingForBrokenMobileSemantics()
	if err := dev.Up(); err != nil {
		dev.Close()
		fail("bringing the device up: %v", err)
	}

	// The app going away closes stdin.
	gone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, stdin)
		close(gone)
	}()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, unix.SIGTERM, unix.SIGINT)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	shook := false
	ticks := 0
	var reported [2]uint64
	for {
		select {
		case <-signals:
			dev.Close()
			return
		case <-gone:
			dev.Close()
			return
		case <-dev.Wait():
			fail("the VPN's TUN was closed")
		case <-tick.C:
			if !shook && handshook(dev) {
				shook = true
				fmt.Println("handshake")
			}
			ticks++
			if shook && ticks%4 == 0 {
				if rx, tx, ok := traffic(dev); ok && [2]uint64{rx, tx} != reported {
					reported = [2]uint64{rx, tx}
					fmt.Printf("traffic %d %d\n", rx, tx)
				}
			}
		}
	}
}

// The bytes received from and sent to the peers, over the device's life.
func traffic(dev *device.Device) (rx, tx uint64, ok bool) {
	state, err := dev.IpcGet()
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(state, "\n") {
		if v, found := strings.CutPrefix(line, "rx_bytes="); found {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			rx += n
		} else if v, found := strings.CutPrefix(line, "tx_bytes="); found {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			tx += n
		}
	}
	return rx, tx, true
}

// A StdNetBind whose sockets the app protects from the VPN as soon as they are open, before
// anything is sent on them.
type protectedBind struct {
	*conn.StdNetBind
	app *protector
}

func (b *protectedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.StdNetBind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	// An address family the device has no socket for is left out (its Peek fails).
	var fds []int
	for _, peek := range []func() (int, error){b.PeekLookAtSocketFd4, b.PeekLookAtSocketFd6} {
		if fd, err := peek(); err == nil {
			fds = append(fds, fd)
		}
	}
	if len(fds) == 0 {
		b.StdNetBind.Close()
		return nil, 0, fmt.Errorf("no UDP socket to protect from the VPN")
	}
	if err := b.app.protect(fds); err != nil {
		b.StdNetBind.Close()
		return nil, 0, err
	}
	return fns, actual, nil
}

// The app's end of the protect requests.
type protector struct {
	app int
	mu  sync.Mutex
}

// The most sockets in one request.
const protectBatch = 16

// Protect `conns` from the VPN (hopBind's prepare).
func (p *protector) protectConns(conns []*net.UDPConn) error {
	fds := make([]int, 0, len(conns))
	for _, c := range conns {
		rc, err := c.SyscallConn()
		if err != nil {
			return err
		}
		if err := rc.Control(func(fd uintptr) { fds = append(fds, int(fd)) }); err != nil {
			return err
		}
	}
	// The fds stay theirs: the conns are open until protect returns.
	err := p.protect(fds)
	runtime.KeepAlive(conns)
	return err
}

// Hand `fds` to the app to protect, and wait for its answer.
func (p *protector) protect(fds []int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(fds) > 0 {
		n := min(len(fds), protectBatch)
		if err := unix.Sendmsg(p.app, []byte{byte(n)}, unix.UnixRights(fds[:n]...), nil, 0); err != nil {
			return fmt.Errorf("asking the app to protect UDP sockets: %w", err)
		}
		answer := make([]byte, 1)
		for {
			got, err := unix.Read(p.app, answer)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return fmt.Errorf("the app's answer to protecting UDP sockets: %w", err)
			}
			if got == 0 {
				return fmt.Errorf("the app went away before protecting UDP sockets")
			}
			break
		}
		if answer[0] != 1 {
			return fmt.Errorf("the app couldn't protect UDP sockets from the VPN")
		}
		fds = fds[n:]
	}
	return nil
}

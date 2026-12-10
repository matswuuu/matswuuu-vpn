// AmneziaWG on Android's VPN: the app runs this (packaged as libamneziawg.so, so Android lets
// it run) as a child process. Started with the fd of the VpnService's TUN, it reads the
// UAPI settings of the device (private_key=…, jc=…, public_key=…, endpoint=…) from stdin up
// to a blank line, brings the device up on the TUN and prints "handshake" on stdout once the
// server has answered.
//
// It runs until SIGTERM or SIGINT, until stdin closes (the app went away), or until the TUN
// goes (the VPN was revoked): then it closes the device, and with it the TUN.
//
// The VPN takes the app's own traffic too (so its IP check sees the VPN's address), and with
// it this process's, which runs with the app's uid. Its UDP sockets must reach the server
// directly, so each one, once opened, goes to the app over PROTECT_FD (a Unix socket: one
// byte with the socket as SCM_RIGHTS) for VpnService.protect; the app answers one byte, 1
// once protected. Nothing is sent on a socket before that.
//
//	libamneziawg.so TUN_FD PROTECT_FD
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	if len(os.Args) != 3 {
		fail("usage: %s TUN_FD PROTECT_FD (UAPI settings on stdin, up to a blank line)", os.Args[0])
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

	stdin := bufio.NewReader(os.Stdin)
	var settings strings.Builder
	for {
		line, err := stdin.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		settings.WriteString(line)
		settings.WriteByte('\n')
		if err != nil {
			break
		}
	}
	if settings.Len() == 0 {
		fail("no settings on stdin")
	}

	logger := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf: func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
		},
	}
	tunDev, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		unix.Close(fd)
		fail("the VPN's TUN: %v", err)
	}
	bind := &protectedBind{
		StdNetBind: conn.NewStdNetBind().(*conn.StdNetBind),
		app:        protectFd,
	}
	dev := device.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(settings.String()); err != nil {
		dev.Close()
		fail("the settings: %v", err)
	}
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
		}
	}
}

// A StdNetBind whose sockets the app protects from the VPN as soon as they are open, before
// anything is sent on them.
type protectedBind struct {
	*conn.StdNetBind
	// The app's end of the protect requests.
	app int
	mu  sync.Mutex
}

func (b *protectedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.StdNetBind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	// An address family the device has no socket for is left out (its Peek fails).
	protected := 0
	for _, peek := range []func() (int, error){b.PeekLookAtSocketFd4, b.PeekLookAtSocketFd6} {
		fd, err := peek()
		if err != nil {
			continue
		}
		if err := b.protect(fd); err != nil {
			b.StdNetBind.Close()
			return nil, 0, err
		}
		protected++
	}
	if protected == 0 {
		b.StdNetBind.Close()
		return nil, 0, fmt.Errorf("no UDP socket to protect from the VPN")
	}
	return fns, actual, nil
}

// Hand fd to the app to protect, and wait for its answer.
func (b *protectedBind) protect(fd int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := unix.Sendmsg(b.app, []byte{1}, unix.UnixRights(fd), nil, 0); err != nil {
		return fmt.Errorf("asking the app to protect the UDP socket: %w", err)
	}
	answer := make([]byte, 1)
	for {
		n, err := unix.Read(b.app, answer)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("the app's answer to protecting the UDP socket: %w", err)
		}
		if n == 0 {
			return fmt.Errorf("the app went away before protecting the UDP socket")
		}
		break
	}
	if answer[0] != 1 {
		return fmt.Errorf("the app couldn't protect the UDP socket from the VPN")
	}
	return nil
}

// Whether a handshake with the peer has completed.
func handshook(dev *device.Device) bool {
	state, err := dev.IpcGet()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok && v != "0" {
			return true
		}
	}
	return false
}

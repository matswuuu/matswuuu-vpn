//go:build !android

// AmneziaWG on the desktop (Linux, macOS, Windows), bundled with the app as
// matswuuu-vpn-amneziawg: the app's privileged helper runs it, and sing-box's TUN sends the
// device's traffic to it. The tunnel lives in userspace (gVisor's netstack, with the user's
// tunnel addresses), served as a SOCKS5 proxy (TCP and UDP) on loopback, so nothing has to
// be installed: no kernel module, no wintun, no awg-quick.
//
// It reads from stdin, each block up to a blank line:
//
//	socks=127.0.0.1:PORT    where to listen
//	username=USER           the SOCKS credentials (other programs can reach loopback too)
//	password=PASS
//	address=10.8.0.2        the tunnel addresses (one line each)
//	dns=1.1.1.1             DNS servers for names asked through SOCKS (one line each)
//	mtu=1420
//	hop_packets=4           optional: a new UDP port every so many datagrams (hop.go)
//
// then the UAPI settings of the device (private_key=…, jc=…, public_key=…, endpoint=…). It
// prints "handshake" on stdout once the server has answered, and runs until SIGTERM or
// SIGINT, or until stdin closes (the helper went away).
package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

// The local settings, from the first block.
type local struct {
	socks     string
	username  string
	password  string
	addresses []netip.Addr
	dns       []netip.Addr
	mtu       int
	hop       int
}

func parseLocal(block string) (*local, error) {
	l := &local{mtu: 1420}
	for _, line := range strings.Split(strings.TrimSpace(block), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("bad line %q", line)
		}
		switch key {
		case "socks":
			ap, err := netip.ParseAddrPort(value)
			if err != nil || !ap.Addr().IsLoopback() {
				return nil, fmt.Errorf("socks must be a loopback address and port, not %q", value)
			}
			l.socks = ap.String()
		case "username":
			l.username = value
		case "password":
			l.password = value
		case "address", "dns":
			ip, err := netip.ParseAddr(value)
			if err != nil {
				return nil, fmt.Errorf("%s %q is not an IP address", key, value)
			}
			if key == "address" {
				l.addresses = append(l.addresses, ip)
			} else {
				l.dns = append(l.dns, ip)
			}
		case "mtu":
			mtu, err := strconv.Atoi(value)
			if err != nil || mtu < 576 || mtu > 65535 {
				return nil, fmt.Errorf("bad mtu %q", value)
			}
			l.mtu = mtu
		case "hop_packets":
			hop, err := strconv.Atoi(value)
			if err != nil || hop < 1 {
				return nil, fmt.Errorf("bad hop_packets %q", value)
			}
			l.hop = hop
		default:
			return nil, fmt.Errorf("unknown setting %q", key)
		}
	}
	switch {
	case l.socks == "":
		return nil, fmt.Errorf("no socks address")
	case l.username == "" || l.password == "":
		return nil, fmt.Errorf("no SOCKS username and password")
	case len(l.addresses) == 0:
		return nil, fmt.Errorf("no tunnel address")
	}
	return l, nil
}

func main() {
	if len(os.Args) != 1 {
		fail("usage: %s (settings on stdin, see the source)", os.Args[0])
	}
	stdin := bufio.NewReader(os.Stdin)
	l, err := parseLocal(readBlock(stdin))
	if err != nil {
		fail("the local settings: %v", err)
	}
	settings := readBlock(stdin)
	if settings == "" {
		fail("no device settings on stdin")
	}

	tunDev, tnet, err := netstack.CreateNetTUN(l.addresses, l.dns, l.mtu)
	if err != nil {
		fail("the tunnel: %v", err)
	}
	bind := conn.NewDefaultBind()
	if l.hop > 0 {
		bind = newHopBind(l.hop, nil)
	}
	dev := device.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(settings); err != nil {
		dev.Close()
		fail("the settings: %v", err)
	}
	nudgeThroughPeer(bind, dev, settings)
	if err := dev.Up(); err != nil {
		dev.Close()
		fail("bringing the device up: %v", err)
	}

	listener, err := net.Listen("tcp", l.socks)
	if err != nil {
		dev.Close()
		fail("the SOCKS port: %v", err)
	}
	socks := &socksServer{tnet: tnet, username: l.username, password: l.password, addresses: l.addresses}
	go socks.serve(listener)

	// The helper going away closes stdin.
	gone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, stdin)
		close(gone)
	}()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, os.Interrupt)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	shook := false
	for {
		select {
		case <-signals:
		case <-gone:
		case <-dev.Wait():
			fail("the device closed")
		case <-tick.C:
			if !shook && handshook(dev) {
				shook = true
				fmt.Println("handshake")
			}
			continue
		}
		listener.Close()
		dev.Close()
		return
	}
}

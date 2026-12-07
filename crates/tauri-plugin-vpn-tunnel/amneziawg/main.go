// AmneziaWG on Android's VPN: the app runs this (packaged as libamneziawg.so, so Android lets
// it run) as a child process. Started with the fd of the VpnService's TUN, it reads the
// UAPI settings of the device (private_key=…, jc=…, public_key=…, endpoint=…) from stdin up
// to a blank line, brings the device up on the TUN and prints "handshake" on stdout once the
// server has answered.
//
// It runs until SIGTERM or SIGINT, until stdin closes (the app went away), or until the TUN
// goes (the VPN was revoked): then it closes the device, and with it the TUN. It runs with
// the app's uid, which the VPN leaves out, so its UDP socket reaches the server directly.
//
//	libamneziawg.so TUN_FD
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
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
	if len(os.Args) != 2 {
		fail("usage: %s TUN_FD (UAPI settings on stdin, up to a blank line)", os.Args[0])
	}
	fd, err := strconv.Atoi(os.Args[1])
	if err != nil || fd < 0 {
		fail("bad TUN fd %q", os.Args[1])
	}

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
	dev := device.NewDevice(tunDev, conn.NewStdNetBind(), logger)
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

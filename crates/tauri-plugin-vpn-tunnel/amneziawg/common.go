// What the Android (main_android.go) and the desktop (main_desktop.go) programs share.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

// The device's errors, on stderr (the app keeps the last lines, to tell why it quit).
var logger = &device.Logger{
	Verbosef: device.DiscardLogf,
	Errorf: func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	},
}

// The lines of r up to a blank line (or its end), each ending in "\n".
func readBlock(r *bufio.Reader) string {
	var block strings.Builder
	for {
		line, err := r.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		block.WriteString(line)
		block.WriteByte('\n')
		if err != nil {
			break
		}
	}
	return block.String()
}

// With port hopping, have the bind nudge the server through the peer's keepalives (the
// settings' public_key).
func nudgeThroughPeer(bind conn.Bind, dev *device.Device, settings string) {
	hb, ok := bind.(*hopBind)
	if !ok {
		return
	}
	for _, line := range strings.Split(settings, "\n") {
		if v, found := strings.CutPrefix(line, "public_key="); found {
			var key device.NoisePublicKey
			if key.FromHex(v) != nil {
				return
			}
			if peer := dev.LookupPeer(key); peer != nil {
				hb.setNudge(peer.SendKeepalive)
			}
			return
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

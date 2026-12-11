//go:build !android

// A SOCKS5 server (RFC 1928) with username and password (RFC 1929), whose connections go
// through the tunnel: CONNECT, and UDP ASSOCIATE for UDP. Only what sing-box's socks
// outbound uses; no BIND.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

const (
	socksVersion = 5
	authUserPass = 2
	authNone     = 0xff

	cmdConnect   = 1
	cmdAssociate = 3

	atypIPv4   = 1
	atypDomain = 3
	atypIPv6   = 4

	repOK              = 0
	repFailure         = 1
	repHostUnreachable = 4
	repCmdUnsupported  = 7
	repAtypUnsupported = 8
)

// How long a client has to get through the greeting, and a connection to be made.
const (
	handshakeTimeout = 30 * time.Second
	dialTimeout      = 15 * time.Second
)

type socksServer struct {
	tnet               *netstack.Net
	username, password string
	// The tunnel's own addresses, which UDP is sent from.
	addresses []netip.Addr
}

func (s *socksServer) serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go s.handle(c)
	}
}

// A destination: an IP, or a name to look up through the tunnel.
type socksAddr struct {
	ip   netip.Addr
	host string
	port uint16
}

func (a socksAddr) String() string {
	if a.host != "" {
		return net.JoinHostPort(a.host, strconv.Itoa(int(a.port)))
	}
	return netip.AddrPortFrom(a.ip, a.port).String()
}

func readAddr(r io.Reader, atyp byte) (socksAddr, error) {
	var a socksAddr
	switch atyp {
	case atypIPv4, atypIPv6:
		b := make([]byte, 16)
		if atyp == atypIPv4 {
			b = b[:4]
		}
		if _, err := io.ReadFull(r, b); err != nil {
			return a, err
		}
		a.ip, _ = netip.AddrFromSlice(b)
	case atypDomain:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return a, err
		}
		b := make([]byte, n[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return a, err
		}
		a.host = string(b)
	default:
		return a, errAtyp
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return a, err
	}
	a.port = binary.BigEndian.Uint16(port[:])
	return a, nil
}

var errAtyp = errors.New("unknown address type")

// ATYP, address and port of ap, as SOCKS writes them.
func appendAddr(b []byte, ap netip.AddrPort) []byte {
	ip := ap.Addr().Unmap()
	if ip.Is4() {
		b = append(b, atypIPv4)
	} else {
		b = append(b, atypIPv6)
	}
	b = append(b, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

func reply(c net.Conn, rep byte, bound netip.AddrPort) error {
	if !bound.IsValid() {
		bound = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	}
	_, err := c.Write(appendAddr([]byte{socksVersion, rep, 0}, bound))
	return err
}

func (s *socksServer) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	r := bufio.NewReader(c)

	// Greeting: only username and password will do.
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil || head[0] != socksVersion {
		return
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(r, methods); err != nil {
		return
	}
	if !bytes.Contains(methods, []byte{authUserPass}) {
		_, _ = c.Write([]byte{socksVersion, authNone})
		return
	}
	if _, err := c.Write([]byte{socksVersion, authUserPass}); err != nil {
		return
	}
	if !s.authenticate(r, c) {
		return
	}

	// The request.
	var req [4]byte
	if _, err := io.ReadFull(r, req[:]); err != nil || req[0] != socksVersion {
		return
	}
	dest, err := readAddr(r, req[3])
	if err != nil {
		if errors.Is(err, errAtyp) {
			_ = reply(c, repAtypUnsupported, netip.AddrPort{})
		}
		return
	}
	switch req[1] {
	case cmdConnect:
		s.connect(c, r, dest)
	case cmdAssociate:
		s.associate(c, r)
	default:
		_ = reply(c, repCmdUnsupported, netip.AddrPort{})
	}
}

// RFC 1929, in constant time.
func (s *socksServer) authenticate(r *bufio.Reader, c net.Conn) bool {
	field := func() []byte {
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return nil
		}
		b := make([]byte, n[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return nil
		}
		return b
	}
	var ver [1]byte
	if _, err := io.ReadFull(r, ver[:]); err != nil || ver[0] != 1 {
		return false
	}
	user, pass := field(), field()
	ok := subtle.ConstantTimeCompare(user, []byte(s.username)) == 1
	ok = subtle.ConstantTimeCompare(pass, []byte(s.password)) == 1 && ok
	status := byte(1)
	if ok {
		status = 0
	}
	_, err := c.Write([]byte{1, status})
	return ok && err == nil
}

func (s *socksServer) connect(c net.Conn, r *bufio.Reader, dest socksAddr) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	remote, err := s.tnet.DialContext(ctx, "tcp", dest.String())
	cancel()
	if err != nil {
		_ = reply(c, repHostUnreachable, netip.AddrPort{})
		return
	}
	defer remote.Close()
	if err := reply(c, repOK, netip.AddrPort{}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	pipe := func(dst net.Conn, src io.Reader) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	// r: what the client sent after its request is buffered there.
	go pipe(remote, r)
	go pipe(c, remote)
	<-done
	<-done
}

// UDP ASSOCIATE: a UDP socket on loopback for the client, relayed through the tunnel until
// the client closes the request's connection.
func (s *socksServer) associate(c net.Conn, r *bufio.Reader) {
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = reply(c, repFailure, netip.AddrPort{})
		return
	}
	a := &association{tnet: s.tnet, local: local, addresses: s.addresses}
	defer a.close()
	if err := reply(c, repOK, local.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	go a.run()
	_, _ = io.Copy(io.Discard, r)
}

type association struct {
	tnet      *netstack.Net
	local     *net.UDPConn
	addresses []netip.Addr

	mu     sync.Mutex
	client netip.AddrPort
	// The tunnel's UDP sockets, one per address family, opened as needed.
	remote map[bool]net.PacketConn
	closed bool
}

func (a *association) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	a.local.Close()
	for _, pc := range a.remote {
		pc.Close()
	}
}

// The client's datagrams, out through the tunnel.
func (a *association) run() {
	buf := make([]byte, 65535)
	for {
		n, from, err := a.local.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		// The first sender is the client; nobody else gets to use this.
		a.mu.Lock()
		if !a.client.IsValid() && from.Addr().Unmap().IsLoopback() {
			a.client = from
		}
		ours := a.client == from
		a.mu.Unlock()
		if !ours {
			continue
		}
		dest, payload, err := parseDatagram(buf[:n])
		if err != nil {
			continue
		}
		ip := dest.ip
		if dest.host != "" {
			ip, err = a.lookup(dest.host)
			if err != nil {
				continue
			}
		}
		pc, err := a.socket(ip.Is4())
		if err != nil {
			continue
		}
		_, _ = pc.WriteTo(payload, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, dest.port)))
	}
}

func (a *association) lookup(host string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	addrs, err := a.tnet.LookupContextHost(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, s := range addrs {
		if ip, err := netip.ParseAddr(s); err == nil {
			return ip.Unmap(), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s has no address", host)
}

// The tunnel's UDP socket for IPv4 or IPv6, and a goroutine sending its answers back.
func (a *association) socket(v4 bool) (net.PacketConn, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil, net.ErrClosed
	}
	if pc, ok := a.remote[v4]; ok {
		return pc, nil
	}
	// From the tunnel address of that family: netstack finds no route from 0.0.0.0.
	var from netip.Addr
	for _, ip := range a.addresses {
		if ip.Is4() == v4 {
			from = ip
			break
		}
	}
	if !from.IsValid() {
		return nil, errors.New("the tunnel has no address of that family")
	}
	pc, err := a.tnet.ListenUDPAddrPort(netip.AddrPortFrom(from, 0))
	if err != nil {
		return nil, err
	}
	if a.remote == nil {
		a.remote = map[bool]net.PacketConn{}
	}
	a.remote[v4] = pc
	go a.answers(pc)
	return pc, nil
}

func (a *association) answers(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		udp, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		a.mu.Lock()
		client := a.client
		a.mu.Unlock()
		packet := appendAddr([]byte{0, 0, 0}, udp.AddrPort())
		packet = append(packet, buf[:n]...)
		_, _ = a.local.WriteToUDPAddrPort(packet, client)
	}
}

// A SOCKS UDP datagram: RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT DATA. Fragments are dropped.
func parseDatagram(b []byte) (socksAddr, []byte, error) {
	if len(b) < 4 || b[2] != 0 {
		return socksAddr{}, nil, errors.New("fragmented or short datagram")
	}
	r := bytes.NewReader(b[4:])
	dest, err := readAddr(r, b[3])
	if err != nil {
		return dest, nil, err
	}
	return dest, b[len(b)-r.Len():], nil
}

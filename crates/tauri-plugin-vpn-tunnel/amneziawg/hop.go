// Port hopping: some networks (Russian ISPs, towards foreign hosting networks, late 2026)
// let a UDP flow carry about 25 packets, counted both ways, and then silently drop it.
// The count is per flow (source and destination address and port), so a hopBind sends
// from a new UDP socket, a new source port, every few packets. The server follows the
// client to its latest address, as WireGuard roams; replies already on their way to the
// previous ports still arrive, since those sockets stay open a little longer.
//
// The server sends to the port it heard from last, at its own pace: a download's sender
// paces at the line's speed (thousands of datagrams a second) without waiting for the
// client, and would fill one port far past the limit before the client next sends. So
// while datagrams come in, the bind also nudges: it has the device send a keepalive from a
// new port often enough, for the rate coming in lately, that the server moves on every
// hopNudgeEvery datagrams.
//
// Every port used is a new mapping in the NAT of the router in front of the client, and
// home routers hold only a few thousand: one, given about 2500 new ports within seconds,
// dropped every new flow, the whole home's, for most of a minute, yet took 16 a second
// for minutes. So new ports come from a budget: a burst of hopPortBurst, refilled at
// hopPortRate a second. Without any left, the bind stays on its port: the tunnel slows
// down (the network drops what goes past its limit) rather than the router failing.
package main

import (
	"errors"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

const (
	// How long a socket keeps receiving once it is no longer sent from.
	hopLinger = 2 * time.Second
	// Sockets kept open and ready, so hopping never waits for a new one (on Android each
	// is protected from the VPN by the app first, a round trip).
	hopSpares = 64
	// Sockets made at a time when the spares run low.
	hopBatch = 32
	// Datagrams read at most per receive call.
	hopReadBatch = 64
	// Datagrams the server sends to a port before a nudge moves it on: well under the
	// network's 25, since the rate can double within a round trip.
	hopNudgeEvery = 10
	// How often the incoming rate is looked at while datagrams come in.
	hopNudgeTick = 2 * time.Millisecond
	// The incoming rate is measured over this long...
	hopRateWindow = 50 * time.Millisecond
	// ...and its peak fades with this time constant, so the losses a burst brings don't
	// slow the nudges down.
	hopRateHold = time.Second
	// No datagram in this long: nothing to nudge for.
	hopIdle = time.Second
	// New ports at once, at most...
	hopPortBurst = 500
	// ...and a second over time.
	hopPortRate = 12.0
)

// The server, as the device knows it.
type hopEndpoint struct{ dst netip.AddrPort }

func (e *hopEndpoint) ClearSrc()           {}
func (e *hopEndpoint) SrcToString() string { return "" }
func (e *hopEndpoint) DstToString() string { return e.dst.String() }
func (e *hopEndpoint) DstToBytes() []byte  { b, _ := e.dst.MarshalBinary(); return b }
func (e *hopEndpoint) DstIP() netip.Addr   { return e.dst.Addr() }
func (e *hopEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

type datagram struct {
	b    []byte
	from netip.AddrPort
}

type hopSocket struct {
	c *net.UDPConn
	// Datagrams sent and received on it.
	used atomic.Int64
}

// A conn.Bind that moves to a new socket once the current one has carried `limit` datagrams.
type hopBind struct {
	limit int64
	// Readies new sockets before they are used (Android: protects them from the VPN); nil
	// for none.
	prepare func([]*net.UDPConn) error

	mu      sync.Mutex
	running bool
	cur     *hopSocket
	// Sockets no longer sent from, until they close.
	lingering map[*hopSocket]struct{}
	spares    chan *hopSocket
	// A spare was taken: make more.
	want chan struct{}
	in   chan datagram
	done chan struct{}
	// The next datagram goes out from a new socket.
	hopNext bool

	// Has the device send a keepalive (setNudge); nil until then.
	nudge atomic.Pointer[func()]
	// Datagrams received, and when last (Unix ns).
	received atomic.Int64
	lastRecv atomic.Int64
	// When the socket sent from last changed (Unix ns).
	lastHop atomic.Int64
	// A datagram came in (for the nudger, while idle).
	arrived chan struct{}

	// New ports left to use (fractional, refilled over time), as of tokensAt.
	tokens   float64
	tokensAt time.Time
}

func newHopBind(limit int, prepare func([]*net.UDPConn) error) *hopBind {
	return &hopBind{limit: int64(limit), prepare: prepare}
}

// One UDP socket for both address families, on a random port.
func openHopSocket() (*net.UDPConn, error) {
	return net.ListenUDP("udp", nil)
}

// Up to n new sockets, readied.
func (b *hopBind) make(n int) ([]*hopSocket, error) {
	conns := make([]*net.UDPConn, 0, n)
	closeAll := func() {
		for _, c := range conns {
			c.Close()
		}
	}
	for range n {
		c, err := openHopSocket()
		if err != nil {
			if len(conns) == 0 {
				return nil, err
			}
			break
		}
		conns = append(conns, c)
	}
	if b.prepare != nil {
		if err := b.prepare(conns); err != nil {
			closeAll()
			return nil, err
		}
	}
	socks := make([]*hopSocket, len(conns))
	for i, c := range conns {
		socks[i] = &hopSocket{c: c}
	}
	return socks, nil
}

func (b *hopBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.running {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	first, err := b.make(1)
	if err != nil {
		return nil, 0, err
	}
	b.running = true
	b.cur = first[0]
	b.lingering = map[*hopSocket]struct{}{}
	b.spares = make(chan *hopSocket, hopSpares)
	b.want = make(chan struct{}, 1)
	b.in = make(chan datagram, 1024)
	b.done = make(chan struct{})
	b.arrived = make(chan struct{}, 1)
	b.tokens, b.tokensAt = hopPortBurst, time.Now()
	b.read(b.cur)
	go b.fill(b.spares, b.want, b.done)
	go b.nudger(b.arrived, b.done)
	b.want <- struct{}{}

	in, done := b.in, b.done
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		var d datagram
		select {
		case d = <-in:
		case <-done:
			return 0, net.ErrClosed
		}
		n := 0
		for {
			sizes[n] = copy(packets[n], d.b)
			eps[n] = &hopEndpoint{dst: d.from}
			n++
			if n == len(packets) {
				return n, nil
			}
			select {
			case d = <-in:
			default:
				return n, nil
			}
		}
	}
	return []conn.ReceiveFunc{receive}, uint16(b.cur.c.LocalAddr().(*net.UDPAddr).Port), nil
}

// Keep the spares topped up until done.
func (b *hopBind) fill(spares chan *hopSocket, want, done chan struct{}) {
	for {
		select {
		case <-want:
		case <-done:
			return
		}
		for len(spares) <= hopSpares-hopBatch {
			socks, err := b.make(hopBatch)
			if err != nil {
				// Hopping pauses (the current socket goes on) until the next request.
				logger.Errorf("port hopping: new sockets: %v", err)
				break
			}
			for _, s := range socks {
				select {
				case spares <- s:
				case <-done:
					s.c.Close()
				}
			}
		}
	}
}

// Have the device send a keepalive with `send` when the bind nudges the server to a new port.
func (b *hopBind) setNudge(send func()) {
	b.nudge.Store(&send)
}

// While datagrams come in, nudge the server on to a new port every hopNudgeEvery datagrams
// at the peak rate lately, until done.
func (b *hopBind) nudger(arrived, done chan struct{}) {
	ring := make([]int64, hopRateWindow/hopNudgeTick)
	fade := math.Exp(-float64(hopNudgeTick) / float64(hopRateHold))
	rate := 0.0 // datagrams a second
	tick := time.NewTicker(hopNudgeTick)
	defer tick.Stop()
	for i := 0; ; i = (i + 1) % len(ring) {
		select {
		case <-done:
			return
		case <-tick.C:
		}
		now := time.Now()
		if now.UnixNano()-b.lastRecv.Load() > int64(hopIdle) {
			// Idle: wait for the next datagram, without ticking.
			tick.Stop()
			select {
			case <-done:
				return
			case <-arrived:
			}
			rate = 0
			for j := range ring {
				ring[j] = b.received.Load()
			}
			tick.Reset(hopNudgeTick)
			continue
		}
		got := b.received.Load()
		recent := float64(got-ring[i]) / hopRateWindow.Seconds()
		ring[i] = got
		rate = max(recent, rate*fade)
		if rate <= 0 {
			continue
		}
		every := time.Duration(float64(time.Second) * hopNudgeEvery / rate)
		if now.UnixNano()-b.lastHop.Load() < int64(every) {
			continue
		}
		send := b.nudge.Load()
		if send == nil {
			continue
		}
		b.mu.Lock()
		b.hopNext = b.hasPort(now)
		next := b.hopNext
		b.mu.Unlock()
		if next {
			(*send)()
		}
	}
}

// Pass what `s` receives on, until it closes.
func (b *hopBind) read(s *hopSocket) {
	in, done, arrived := b.in, b.done, b.arrived
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := s.c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			s.used.Add(1)
			b.received.Add(1)
			b.lastRecv.Store(time.Now().UnixNano())
			select {
			case arrived <- struct{}{}:
			default:
			}
			d := datagram{b: append([]byte(nil), buf[:n]...), from: netip.AddrPortFrom(from.Addr().Unmap(), from.Port())}
			select {
			case in <- d:
			case <-done:
				return
			}
		}
	}()
}

func (b *hopBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.running {
		return nil
	}
	b.running = false
	close(b.done)
	b.cur.c.Close()
	for s := range b.lingering {
		s.c.Close()
	}
	b.lingering = nil
	for {
		select {
		case s := <-b.spares:
			s.c.Close()
		default:
			return nil
		}
	}
}

func (b *hopBind) SetMark(uint32) error { return nil }

func (b *hopBind) BatchSize() int { return 1 }

func (b *hopBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &hopEndpoint{dst: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
}

// Whether the budget has a new port left, as of `now` (b.mu held).
func (b *hopBind) hasPort(now time.Time) bool {
	b.tokens = min(hopPortBurst, b.tokens+now.Sub(b.tokensAt).Seconds()*hopPortRate)
	b.tokensAt = now
	return b.tokens >= 1
}

// The socket to send from now: a spare once the current one has carried its share, or a
// nudge asks for one. Without a spare ready, or new ports left, the current one goes on.
func (b *hopBind) sender() (*hopSocket, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.running {
		return nil, net.ErrClosed
	}
	if (b.hopNext || b.cur.used.Load() >= b.limit) && b.hasPort(time.Now()) {
		select {
		case next := <-b.spares:
			old := b.cur
			b.lingering[old] = struct{}{}
			time.AfterFunc(hopLinger, func() {
				b.mu.Lock()
				defer b.mu.Unlock()
				if _, ok := b.lingering[old]; ok {
					delete(b.lingering, old)
					old.c.Close()
				}
			})
			b.cur = next
			b.hopNext = false
			b.tokens--
			b.lastHop.Store(time.Now().UnixNano())
			b.read(next)
			select {
			case b.want <- struct{}{}:
			default:
			}
		default:
		}
	}
	return b.cur, nil
}

func (b *hopBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*hopEndpoint)
	if !ok {
		return errors.New("not an endpoint of this bind")
	}
	for _, buf := range bufs {
		s, err := b.sender()
		if err != nil {
			return err
		}
		s.used.Add(1)
		if _, err := s.c.WriteToUDPAddrPort(buf, e.dst); err != nil {
			return err
		}
	}
	return nil
}

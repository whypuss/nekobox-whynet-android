// SPDX-License-Identifier: GPL-3.0-or-later
package whynetbridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
)

const (
	SmallPacketRaceThreshold = 512
	StreamChunkSize          = 32 * 1024
	MaxQUICDatagramPayload   = 1150
)

type laneKind string

const (
	laneTLS laneKind = "tls"
	laneUDP laneKind = "udp"
)

type lane struct {
	kind     laneKind
	rwc      io.ReadWriteCloser
	quicConn *quic.Conn
	writeMu  sync.Mutex

	healthy  atomic.Bool
	closed   atomic.Bool
	rttNs    atomic.Int64
	jitterNs atomic.Int64
	inFlight atomic.Int64
}

func newLane(kind laneKind, rwc io.ReadWriteCloser, qconn *quic.Conn) *lane {
	l := &lane{kind: kind, rwc: rwc, quicConn: qconn}
	l.healthy.Store(true)
	if kind == laneUDP {
		l.rttNs.Store(int64(20 * time.Millisecond))
	} else {
		l.rttNs.Store(int64(25 * time.Millisecond))
	}
	return l
}

func (l *lane) isHealthy() bool { return l != nil && l.healthy.Load() && !l.closed.Load() }

func (l *lane) close() error {
	if l == nil || !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	l.healthy.Store(false)
	err := l.rwc.Close()
	if l.quicConn != nil {
		_ = l.quicConn.CloseWithError(0, "lane closed")
	}
	return err
}

func (l *lane) writeFrame(f *Frame) error {
	if !l.isHealthy() {
		return io.ErrClosedPipe
	}
	sz := int64(HeaderSize + len(f.Payload))
	l.inFlight.Add(sz)
	defer l.inFlight.Add(-sz)

	l.writeMu.Lock()
	err := WriteFrame(l.rwc, f)
	l.writeMu.Unlock()
	if err != nil {
		l.healthy.Store(false)
	}
	return err
}

func (l *lane) recordRTT(sample time.Duration) {
	if sample <= 0 {
		sample = 100 * time.Microsecond
	}
	prev := time.Duration(l.rttNs.Load())
	if prev <= 0 {
		l.rttNs.Store(int64(sample))
		return
	}
	next := (prev*3 + sample) / 4
	diff := sample - prev
	if diff < 0 {
		diff = -diff
	}
	prevJ := time.Duration(l.jitterNs.Load())
	l.rttNs.Store(int64(next))
	l.jitterNs.Store(int64((prevJ*3 + diff) / 4))
}

func (l *lane) score() float64 {
	if !l.isHealthy() {
		return 1e18
	}
	rttMs := float64(l.rttNs.Load()) / float64(time.Millisecond)
	if rttMs < 0.2 {
		rttMs = 0.2
	}
	jitMs := float64(l.jitterNs.Load()) / float64(time.Millisecond)
	inFlightKB := float64(l.inFlight.Load()) / 1024.0
	return rttMs + 0.5*jitMs + inFlightKB*0.08
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.br.Read(p) }

type hybridClient struct {
	serverAddr string
	token      string
	sni        string
	mode       Mode
	insecure   bool
	pinSHA256  string
	upMbps     uint32
	downMbps   uint32

	id     [SessionIDSize]byte
	ctx    context.Context
	cancel context.CancelFunc

	laneMu  sync.RWMutex
	tlsLane *lane
	udpLane *lane

	stripeCounter atomic.Uint64

	streamMu     sync.RWMutex
	streams      map[uint32]*hybridStream
	nextStreamID atomic.Uint32

	udpMu       sync.RWMutex
	udpAssocs   map[uint32]*udpPacketConn
	nextAssocID atomic.Uint32

	redialTLSCh chan struct{}
	redialUDPCh chan struct{}
	closed      atomic.Bool
}

func newHybridClient(opts Options) (*hybridClient, error) {
	sid, err := NewSessionID()
	if err != nil {
		return nil, err
	}
	serverAddr := net.JoinHostPort(opts.Server, fmt.Sprintf("%d", opts.ServerPort))
	sni := opts.SNI
	if sni == "" {
		sni = opts.Server
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &hybridClient{
		serverAddr:  serverAddr,
		token:       opts.Token,
		sni:         sni,
		mode:        ParseMode(opts.Mode),
		insecure:    opts.Insecure,
		pinSHA256:   opts.PinSHA256,
		upMbps:      opts.UpMbps,
		downMbps:    opts.DownMbps,
		id:          sid,
		ctx:         ctx,
		cancel:      cancel,
		streams:     make(map[uint32]*hybridStream),
		udpAssocs:   make(map[uint32]*udpPacketConn),
		redialTLSCh: make(chan struct{}, 1),
		redialUDPCh: make(chan struct{}, 1),
	}
	c.nextStreamID.Store(1)
	return c, nil
}

func (c *hybridClient) idHex() string { return hex.EncodeToString(c.id[:]) }

func (c *hybridClient) hasHealthyLane() bool {
	c.laneMu.RLock()
	ok := c.tlsLane.isHealthy() || c.udpLane.isHealthy()
	c.laneMu.RUnlock()
	return ok
}

func (c *hybridClient) connect(ctx context.Context) error {
	wantTLS := true
	wantUDP := c.mode != ModeTLS

	type res struct {
		k   laneKind
		err error
	}
	ch := make(chan res, 2)
	expected := 0
	if wantTLS {
		expected++
		go func() { ch <- res{laneTLS, c.dialTLS(ctx)} }()
	}
	if wantUDP {
		expected++
		go func() { ch <- res{laneUDP, c.dialUDP(ctx)} }()
	}

	var tlsErr, udpErr error
	received := 0
	var grace *time.Timer
	var graceCh <-chan time.Time
	doneGrace := false

	for received < expected && !doneGrace {
		select {
		case r := <-ch:
			received++
			if r.k == laneTLS {
				tlsErr = r.err
			} else {
				udpErr = r.err
			}
			if r.err == nil && received < expected && grace == nil {
				grace = time.NewTimer(1500 * time.Millisecond)
				graceCh = grace.C
			}
		case <-graceCh:
			doneGrace = true
		case <-ctx.Done():
			doneGrace = true
		}
	}
	if grace != nil {
		grace.Stop()
	}

	if !c.hasHealthyLane() {
		return fmt.Errorf("whynet connect %s failed (tls=%v, udp=%v)", c.serverAddr, tlsErr, udpErr)
	}

	if rem := expected - received; rem > 0 {
		go func(n int) {
			for i := 0; i < n; i++ {
				select {
				case <-c.ctx.Done():
					return
				case r := <-ch:
					if r.err != nil {
						c.signalRedial(r.k)
					}
				}
			}
		}(rem)
	}

	go c.probeLoop()
	if wantTLS {
		go c.redialLoop(laneTLS, c.redialTLSCh)
		if tlsErr != nil {
			c.signalRedial(laneTLS)
		}
	}
	if wantUDP {
		go c.redialLoop(laneUDP, c.redialUDPCh)
		if udpErr != nil {
			c.signalRedial(laneUDP)
		}
	}
	return nil
}

func (c *hybridClient) signalRedial(k laneKind) {
	if c.closed.Load() {
		return
	}
	if k == laneTLS {
		select {
		case c.redialTLSCh <- struct{}{}:
		default:
		}
	} else {
		select {
		case c.redialUDPCh <- struct{}{}:
		default:
		}
	}
}

func (c *hybridClient) redialLoop(k laneKind, ch <-chan struct{}) {
	backoff := time.Second
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ch:
		}
		for {
			if c.ctx.Err() != nil {
				return
			}
			dctx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
			var err error
			if k == laneTLS {
				err = c.dialTLS(dctx)
			} else {
				err = c.dialUDP(dctx)
			}
			cancel()
			if err == nil {
				backoff = time.Second
				break
			}
			t := time.NewTimer(backoff)
			select {
			case <-c.ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			backoff *= 2
			if backoff > 10*time.Second {
				backoff = 10 * time.Second
			}
		}
	}
}

func (c *hybridClient) dialTLS(ctx context.Context) error {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second},
		Config:    BuildClientTLSConfig(c.sni, c.insecure, c.pinSHA256, []string{"whynet", "http/1.1"}),
	}
	conn, err := dialer.DialContext(ctx, "tcp", c.serverAddr)
	if err != nil {
		return err
	}
	bucket := CurrentAuthBucket(time.Now())
	digest := AuthDigest(c.token, c.id, bucket)
	req := fmt.Sprintf(
		"POST /whynet/v1 HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Upgrade: whynet\r\n"+
			"Connection: Upgrade\r\n"+
			"X-WhyNet-Session: %s\r\n"+
			"X-WhyNet-Auth: %s\r\n"+
			"X-WhyNet-Mode: %s\r\n"+
			"X-WhyNet-Up: %d\r\n"+
			"X-WhyNet-Down: %d\r\n\r\n",
		c.sni, c.idHex(), hex.EncodeToString(digest[:]), c.mode, c.upMbps, c.downMbps,
	)
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return err
	}
	br := bufio.NewReaderSize(conn, 16*1024)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		_ = conn.Close()
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return fmt.Errorf("whynet tls upgrade rejected: HTTP %d", resp.StatusCode)
	}
	c.attachLane(newLane(laneTLS, &bufferedConn{Conn: conn, br: br}, nil))
	return nil
}

func (c *hybridClient) dialUDP(ctx context.Context) error {
	tlsConf := BuildClientTLSConfig(c.sni, c.insecure, c.pinSHA256, []string{"h3", "whynet"})
	qcfg := &quic.Config{
		HandshakeIdleTimeout:           8 * time.Second,
		MaxIdleTimeout:                 45 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         32 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		EnableDatagrams:                true,
	}
	qconn, err := quic.DialAddr(ctx, c.serverAddr, tlsConf, qcfg)
	if err != nil {
		return err
	}
	stream, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		_ = qconn.CloseWithError(1, "open stream failed")
		return err
	}
	bucket := CurrentAuthBucket(time.Now())
	digest := AuthDigest(c.token, c.id, bucket)
	hello := HelloPayload{
		SessionID:  c.id,
		TimeBucket: bucket,
		AuthDigest: digest,
		Mode:       c.mode,
		UpMbps:     c.upMbps,
		DownMbps:   c.downMbps,
	}
	_ = stream.SetDeadline(time.Now().Add(8 * time.Second))
	if err := WriteFrame(stream, &Frame{Version: Version1, Type: TypeHello, Payload: EncodeHello(hello)}); err != nil {
		_ = qconn.CloseWithError(2, "hello write failed")
		return err
	}
	ack, err := ReadFrame(stream)
	_ = stream.SetDeadline(time.Time{})
	if err != nil || ack.Type != TypeHelloAck {
		_ = qconn.CloseWithError(3, "hello rejected")
		return errors.New("whynet quic auth rejected")
	}
	c.attachLane(newLane(laneUDP, stream, qconn))
	return nil
}

func (c *hybridClient) attachLane(l *lane) {
	if c.closed.Load() {
		_ = l.close()
		return
	}
	c.laneMu.Lock()
	var old *lane
	if l.kind == laneTLS {
		old = c.tlsLane
		c.tlsLane = l
	} else {
		old = c.udpLane
		c.udpLane = l
	}
	c.laneMu.Unlock()
	if old != nil && old != l {
		_ = old.close()
	}
	go c.readLoop(l)
	if l.quicConn != nil {
		go c.datagramLoop(l)
	}
}

func (c *hybridClient) probeLoop() {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	sendPing := func() {
		c.laneMu.RLock()
		lanes := []*lane{c.tlsLane, c.udpLane}
		c.laneMu.RUnlock()
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
		ping := &Frame{Version: Version1, Type: TypePing, Flags: FlagHighPrio, Payload: ts[:]}
		for _, l := range lanes {
			if l.isHealthy() {
				_ = l.writeFrame(ping)
			}
		}
	}
	sendPing()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			sendPing()
		}
	}
}

func (c *hybridClient) sendFrame(f *Frame, raceEligible bool) error {
	if c.closed.Load() {
		return io.ErrClosedPipe
	}
	c.laneMu.RLock()
	tl, ul := c.tlsLane, c.udpLane
	c.laneMu.RUnlock()

	tlsOK := tl.isHealthy()
	udpOK := ul.isHealthy()
	if !tlsOK && !udpOK {
		return errors.New("whynet: no healthy transport lane")
	}
	if c.mode == ModeTLS {
		if !tlsOK {
			return errors.New("whynet: tls lane unavailable")
		}
		return tl.writeFrame(f)
	}
	if c.mode == ModeUDP {
		if udpOK {
			if err := ul.writeFrame(f); err == nil {
				return nil
			}
		}
		if tlsOK {
			return tl.writeFrame(f)
		}
		return errors.New("whynet: udp/tls lanes unavailable")
	}
	if tlsOK && !udpOK {
		return tl.writeFrame(f)
	}
	if udpOK && !tlsOK {
		return ul.writeFrame(f)
	}

	shouldRace := c.mode == ModeRace ||
		(c.mode == ModeHybrid && (raceEligible || len(f.Payload) <= SmallPacketRaceThreshold))
	if shouldRace {
		p, s := ul, tl
		if tl.score() < ul.score() {
			p, s = tl, ul
		}
		err1 := p.writeFrame(f)
		dup := *f
		dup.Flags |= FlagDup
		err2 := s.writeFrame(&dup)
		if err1 == nil || err2 == nil {
			return nil
		}
		return err1
	}

	tScore, uScore := tl.score(), ul.score()
	udpWeight := int((tScore / (tScore + uScore)) * 100.0)
	if udpWeight < 10 {
		udpWeight = 10
	} else if udpWeight > 90 {
		udpWeight = 90
	}
	var p, s *lane
	if int(c.stripeCounter.Add(1)%100) < udpWeight {
		p, s = ul, tl
	} else {
		p, s = tl, ul
	}
	if err := p.writeFrame(f); err == nil {
		return nil
	}
	return s.writeFrame(f)
}

func (c *hybridClient) sendUDP(assocID uint32, targetAddr string, payload []byte) error {
	packed, err := EncodeUDPPacket(assocID, targetAddr, payload)
	if err != nil {
		return err
	}
	if c.mode != ModeTLS && len(packed) <= MaxQUICDatagramPayload {
		c.laneMu.RLock()
		ul := c.udpLane
		c.laneMu.RUnlock()
		if ul != nil && ul.quicConn != nil && ul.isHealthy() {
			if err := ul.quicConn.SendDatagram(packed); err == nil {
				return nil
			}
		}
	}
	return c.sendFrame(&Frame{Version: Version1, Type: TypeUDPData, Flags: FlagHighPrio, Payload: packed}, false)
}

func (c *hybridClient) readLoop(l *lane) {
	defer func() {
		_ = l.close()
		c.laneMu.Lock()
		if l.kind == laneTLS && c.tlsLane == l {
			c.tlsLane = nil
		} else if l.kind == laneUDP && c.udpLane == l {
			c.udpLane = nil
		}
		c.laneMu.Unlock()
		c.signalRedial(l.kind)
	}()
	for {
		f, err := ReadFrame(l.rwc)
		if err != nil {
			return
		}
		switch f.Type {
		case TypePing:
			_ = l.writeFrame(&Frame{Version: Version1, Type: TypePong, Flags: FlagHighPrio, Payload: f.Payload})
		case TypePong:
			if len(f.Payload) == 8 {
				sent := int64(binary.BigEndian.Uint64(f.Payload))
				l.recordRTT(time.Duration(time.Now().UnixNano() - sent))
			}
		case TypeOpenAck:
			c.streamMu.RLock()
			st := c.streams[f.StreamID]
			c.streamMu.RUnlock()
			if st != nil {
				var ackErr error
				if len(f.Payload) == 0 || f.Payload[0] != 0 {
					msg := "open failed"
					if len(f.Payload) > 1 {
						msg = string(f.Payload[1:])
					}
					ackErr = errors.New(msg)
				}
				st.deliverAck(ackErr)
			}
		case TypeData:
			c.streamMu.RLock()
			st := c.streams[f.StreamID]
			c.streamMu.RUnlock()
			if st != nil {
				if err := st.rb.Push(f.Seq, f.Payload); errors.Is(err, ErrReorderOverflow) {
					st.closeLocal(err)
					c.removeStream(f.StreamID)
				}
			}
		case TypeFin:
			c.streamMu.RLock()
			st := c.streams[f.StreamID]
			c.streamMu.RUnlock()
			if st != nil {
				st.rb.PushFin(f.Seq)
			}
		case TypeRst:
			c.streamMu.RLock()
			st := c.streams[f.StreamID]
			c.streamMu.RUnlock()
			if st != nil {
				st.closeLocal(io.ErrUnexpectedEOF)
				c.removeStream(f.StreamID)
			}
		case TypeUDPData:
			c.deliverUDP(f.Payload)
		}
	}
}

func (c *hybridClient) datagramLoop(l *lane) {
	for {
		b, err := l.quicConn.ReceiveDatagram(c.ctx)
		if err != nil {
			return
		}
		c.deliverUDP(b)
	}
}

func (c *hybridClient) deliverUDP(raw []byte) {
	assocID, addr, data, err := DecodeUDPPacket(raw)
	if err != nil {
		return
	}
	c.udpMu.RLock()
	pc := c.udpAssocs[assocID]
	c.udpMu.RUnlock()
	if pc != nil {
		pc.enqueue(addr, data)
	}
}

func (c *hybridClient) openTCP(ctx context.Context, targetAddr string) (net.Conn, error) {
	enc, err := EncodeAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	id := c.nextStreamID.Add(2) - 2
	st := &hybridStream{
		id:      id,
		client:  c,
		rb:      NewReorderBuffer(),
		nextSeq: 1,
		ackCh:   make(chan error, 1),
	}
	c.streamMu.Lock()
	c.streams[id] = st
	c.streamMu.Unlock()

	if err := c.sendFrame(&Frame{
		Version:  Version1,
		Type:     TypeOpenTCP,
		Flags:    FlagHighPrio,
		StreamID: id,
		Payload:  enc,
	}, true); err != nil {
		c.removeStream(id)
		return nil, err
	}

	select {
	case err := <-st.ackCh:
		if err != nil {
			c.removeStream(id)
			return nil, err
		}
		return st, nil
	case <-ctx.Done():
		c.removeStream(id)
		_ = c.sendFrame(&Frame{Version: Version1, Type: TypeRst, StreamID: id}, false)
		return nil, ctx.Err()
	case <-c.ctx.Done():
		c.removeStream(id)
		return nil, io.ErrClosedPipe
	}
}

func (c *hybridClient) listenUDP() net.PacketConn {
	id := c.nextAssocID.Add(1)
	pc := &udpPacketConn{
		id:     id,
		client: c,
		rxCh:   make(chan udpDatagram, 128),
		done:   make(chan struct{}),
	}
	c.udpMu.Lock()
	c.udpAssocs[id] = pc
	c.udpMu.Unlock()
	return pc
}

func (c *hybridClient) removeStream(id uint32) {
	c.streamMu.Lock()
	delete(c.streams, id)
	c.streamMu.Unlock()
}

func (c *hybridClient) close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.cancel()
	c.laneMu.Lock()
	tl, ul := c.tlsLane, c.udpLane
	c.tlsLane, c.udpLane = nil, nil
	c.laneMu.Unlock()
	if tl != nil {
		_ = tl.close()
	}
	if ul != nil {
		_ = ul.close()
	}
	c.streamMu.Lock()
	for id, st := range c.streams {
		st.closeLocal(io.ErrClosedPipe)
		delete(c.streams, id)
	}
	c.streamMu.Unlock()
	c.udpMu.Lock()
	for id, pc := range c.udpAssocs {
		_ = pc.Close()
		delete(c.udpAssocs, id)
	}
	c.udpMu.Unlock()
	return nil
}

// --- net.Conn implementation for WhyNet Stream ---

type hybridStream struct {
	id        uint32
	client    *hybridClient
	rb        *ReorderBuffer
	writeMu   sync.Mutex
	nextSeq   uint32
	writeDone bool
	closed    atomic.Bool
	ackOnce   sync.Once
	ackCh     chan error
}

func (s *hybridStream) deliverAck(err error) {
	s.ackOnce.Do(func() { s.ackCh <- err })
}

func (s *hybridStream) Read(p []byte) (int, error) { return s.rb.Read(p) }

func (s *hybridStream) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeDone || s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > StreamChunkSize {
			n = StreamChunkSize
		}
		chunk := make([]byte, n)
		copy(chunk, p[:n])
		seq := s.nextSeq
		s.nextSeq++
		if err := s.client.sendFrame(&Frame{
			Version:  Version1,
			Type:     TypeData,
			StreamID: s.id,
			Seq:      seq,
			Payload:  chunk,
		}, false); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (s *hybridStream) CloseWrite() error {
	s.writeMu.Lock()
	if s.writeDone {
		s.writeMu.Unlock()
		return nil
	}
	s.writeDone = true
	finSeq := s.nextSeq
	s.writeMu.Unlock()
	return s.client.sendFrame(&Frame{Version: Version1, Type: TypeFin, Flags: FlagEOF, StreamID: s.id, Seq: finSeq}, true)
}

func (s *hybridStream) closeLocal(err error) {
	s.closed.Store(true)
	s.rb.CloseWithError(err)
	s.deliverAck(err)
}

func (s *hybridStream) Close() error {
	_ = s.CloseWrite()
	s.closed.Store(true)
	s.rb.CloseWithError(io.EOF)
	s.client.removeStream(s.id)
	return nil
}

func (s *hybridStream) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (s *hybridStream) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (s *hybridStream) SetDeadline(t time.Time) error      { return nil }
func (s *hybridStream) SetReadDeadline(t time.Time) error  { return nil }
func (s *hybridStream) SetWriteDeadline(t time.Time) error { return nil }

// --- net.PacketConn implementation for WhyNet Native UDP Relay ---

type udpDatagram struct {
	addr string
	data []byte
}

type udpPacketConn struct {
	id        uint32
	client    *hybridClient
	rxCh      chan udpDatagram
	done      chan struct{}
	closeOnce sync.Once
	readDL    atomic.Int64
}

func (u *udpPacketConn) enqueue(addr string, data []byte) {
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case u.rxCh <- udpDatagram{addr: addr, data: cp}:
	default:
	}
}

func (u *udpPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var timer *time.Timer
	var dlCh <-chan time.Time
	if dl := u.readDL.Load(); dl > 0 {
		wait := time.Until(time.Unix(0, dl))
		if wait <= 0 {
			return 0, nil, osTimeoutErr{}
		}
		timer = time.NewTimer(wait)
		defer timer.Stop()
		dlCh = timer.C
	}
	select {
	case d := <-u.rxCh:
		n := copy(p, d.data)
		ua, err := net.ResolveUDPAddr("udp", d.addr)
		if err != nil {
			return n, &net.UDPAddr{}, nil
		}
		return n, ua, nil
	case <-dlCh:
		return 0, nil, osTimeoutErr{}
	case <-u.done:
		return 0, nil, net.ErrClosed
	}
}

func (u *udpPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := u.client.sendUDP(u.id, addr.String(), p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *udpPacketConn) Close() error {
	u.closeOnce.Do(func() {
		close(u.done)
		u.client.udpMu.Lock()
		delete(u.client.udpAssocs, u.id)
		u.client.udpMu.Unlock()
	})
	return nil
}

func (u *udpPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (u *udpPacketConn) SetDeadline(t time.Time) error      { return u.SetReadDeadline(t) }
func (u *udpPacketConn) SetWriteDeadline(t time.Time) error { return nil }
func (u *udpPacketConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		u.readDL.Store(0)
	} else {
		u.readDL.Store(t.UnixNano())
	}
	return nil
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }

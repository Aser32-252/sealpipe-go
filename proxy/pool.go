package proxy

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

const (
	DefaultMaxTunQueueBytes = 1024 * 1024
	DefaultMaxCircuitAge    = 30 * time.Minute
	DefaultMaxCircuitBytes  = 96 * 1024 * 1024
	retireDrainCap          = 5 * time.Minute
)

func jitterThresholdInt64(base int64) int64 {
	if base <= 0 {
		return 0
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(501))
	factor := 0.75 + float64(n.Int64())/1000.0
	res := int64(float64(base) * factor)
	if res < 1 {
		return 1
	}
	return res
}

type PoolOptions struct {
	Key              *core.Identity
	Mode             string
	Hops             []HopConfig
	Exit             HopConfig
	PoolSize         int
	HandshakeTimeout time.Duration
	MaxCircuitAge    time.Duration
	MaxCircuitBytes  int64
	TLSCA            string
	TLSServerName    string
	TLSInsecure      bool
	OnSessionOpen    func(slot int, mode string, hopCount int)
}

type poolSlot struct {
	index      int
	mu         sync.Mutex
	session    *core.MuxSession
	circuit    net.Conn
	connecting *slotConnectWait
}

type slotConnectWait struct {
	done chan struct{}
	sess *core.MuxSession
	err  error
}

type MuxCircuitPool struct {
	opts            PoolOptions
	slots           []*poolSlot
	rr              atomic.Uint64
	closed          atomic.Bool
	retiringMu      sync.Mutex
	retiringSet     map[*core.MuxSession]struct{}
	cachedEntryIPMu sync.Mutex
	cachedEntryIP   string
}

func NewMuxCircuitPool(opts PoolOptions) (*MuxCircuitPool, error) {
	if opts.Mode == "" {
		opts.Mode = "onion"
	}
	if _, err := GetMode(opts.Mode); err != nil {
		return nil, err
	}
	if opts.Key == nil {
		return nil, errors.New("MuxCircuitPool requires client Key")
	}
	if opts.PoolSize < 1 {
		opts.PoolSize = 1
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 10 * time.Second
	}
	if opts.MaxCircuitAge == 0 {
		opts.MaxCircuitAge = DefaultMaxCircuitAge
	}
	if opts.MaxCircuitBytes == 0 {
		opts.MaxCircuitBytes = DefaultMaxCircuitBytes
	}

	p := &MuxCircuitPool{
		opts:        opts,
		slots:       make([]*poolSlot, opts.PoolSize),
		retiringSet: make(map[*core.MuxSession]struct{}),
	}
	for i := 0; i < opts.PoolSize; i++ {
		p.slots[i] = &poolSlot{index: i}
	}
	return p, nil
}

func (p *MuxCircuitPool) HopCount() int {
	return len(p.opts.Hops)
}

func (p *MuxCircuitPool) resolveEntryOverride(h HopConfig) HopConfig {
	if h.ParsedEndpoint != nil {
		return h
	}
	parsed, err := core.ParseEndpoint(h.Endpoint, "")
	if err != nil || parsed.Host == "" || parsed.Path != "" || net.ParseIP(parsed.Host) != nil || parsed.Host == "localhost" {
		return h
	}

	lookupCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	addrs, lerr := net.DefaultResolver.LookupIP(lookupCtx, "ip4", parsed.Host)
	cancel()
	if lerr == nil && len(addrs) > 0 {
		ipStr := addrs[0].String()
		p.cachedEntryIPMu.Lock()
		p.cachedEntryIP = ipStr
		p.cachedEntryIPMu.Unlock()
	}

	p.cachedEntryIPMu.Lock()
	cached := p.cachedEntryIP
	p.cachedEntryIPMu.Unlock()
	if cached != "" {
		cp := *parsed
		if cp.ServerName == "" {
			cp.ServerName = parsed.Host
		}
		cp.Host = cached
		out := h
		out.ParsedEndpoint = &cp
		return out
	}
	return h
}

func (p *MuxCircuitPool) retireSlotSession(slot *poolSlot, sess *core.MuxSession) {
	if sess == nil || sess.IsClosed() || sess.IsRetiring() {
		return
	}
	sess.MarkRetiring()

	slot.mu.Lock()
	if slot.session == sess {
		slot.session = nil
		slot.circuit = nil
	}
	slot.mu.Unlock()

	p.retiringMu.Lock()
	p.retiringSet[sess] = struct{}{}
	p.retiringMu.Unlock()

	go func() {
		deadline := time.Now().Add(retireDrainCap)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()

		for {
			if sess.IsClosed() || sess.ActiveStreamCount() == 0 || time.Now().After(deadline) {
				_ = sess.Close()
				break
			}
			<-ticker.C
		}
		p.retiringMu.Lock()
		delete(p.retiringSet, sess)
		p.retiringMu.Unlock()
	}()
}

func (p *MuxCircuitPool) attachLifecycleMonitors(slot *poolSlot, sess *core.MuxSession, circuit net.Conn) {
	byteLimit := jitterThresholdInt64(p.opts.MaxCircuitBytes)
	ageLimitNs := jitterThresholdInt64(int64(p.opts.MaxCircuitAge))

	if ageLimitNs <= 0 && byteLimit <= 0 {
		return
	}

	stopCh := make(chan struct{})
	sess.OnClose(func() {
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
	})

	if ageLimitNs > 0 {
		go func() {
			timer := time.NewTimer(time.Duration(ageLimitNs))
			defer timer.Stop()
			select {
			case <-stopCh:
			case <-timer.C:
				p.retireSlotSession(slot, sess)
			}
		}()
	}

	if byteLimit > 0 {
		if xfer, ok := circuit.(interface{ TotalTransferredBytes() int64 }); ok {
			go func() {
				ticker := time.NewTicker(1 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-stopCh:
						return
					case <-ticker.C:
						if xfer.TotalTransferredBytes() >= byteLimit {
							p.retireSlotSession(slot, sess)
							return
						}
					}
				}
			}()
		}
	}
}

func (p *MuxCircuitPool) connectSlot(ctx context.Context, slot *poolSlot) (*core.MuxSession, error) {
	if p.closed.Load() {
		return nil, errors.New("circuit pool is closed")
	}

	slot.mu.Lock()
	if slot.session != nil && slot.session.CanOpenStreams() {
		s := slot.session
		slot.mu.Unlock()
		return s, nil
	}
	if slot.connecting != nil {
		wait := slot.connecting
		slot.mu.Unlock()
		select {
		case <-wait.done:
			return wait.sess, wait.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	wait := &slotConnectWait{done: make(chan struct{})}
	slot.connecting = wait
	slot.mu.Unlock()

	finish := func(sess *core.MuxSession, err error) (*core.MuxSession, error) {
		wait.sess = sess
		wait.err = err
		slot.mu.Lock()
		if sess != nil && err == nil {
			slot.session = sess
		}
		slot.connecting = nil
		slot.mu.Unlock()
		close(wait.done)
		return sess, err
	}

	effectiveHops := make([]HopConfig, len(p.opts.Hops))
	copy(effectiveHops, p.opts.Hops)
	effectiveExit := p.opts.Exit
	if len(effectiveHops) > 0 {
		effectiveHops[0] = p.resolveEntryOverride(effectiveHops[0])
	} else {
		effectiveExit = p.resolveEntryOverride(effectiveExit)
	}

	circuit, err := OpenProxyCircuit(ctx, CircuitOptions{
		Mode:             p.opts.Mode,
		Key:              p.opts.Key,
		Hops:             effectiveHops,
		Exit:             effectiveExit,
		HandshakeTimeout: p.opts.HandshakeTimeout,
		TLSCA:            p.opts.TLSCA,
		TLSServerName:    p.opts.TLSServerName,
		TLSInsecure:      p.opts.TLSInsecure,
	})
	if err != nil {
		return finish(nil, err)
	}

	reqBytes, err := EncodeControlRequest(CmdExitMux, map[string]any{})
	if err != nil {
		_ = circuit.Close()
		return finish(nil, err)
	}
	if _, err := circuit.Write(reqBytes); err != nil {
		_ = circuit.Close()
		return finish(nil, err)
	}
	muxCarrier, err := ReadControlResponse(circuit, p.opts.HandshakeTimeout)
	if err != nil {
		_ = circuit.Close()
		return finish(nil, err)
	}

	sess := core.NewMuxSession(muxCarrier, core.MuxSessionOptions{
		Initiator:   true,
		OpenTimeout: p.opts.HandshakeTimeout,
	})
	slot.mu.Lock()
	slot.circuit = circuit
	slot.mu.Unlock()

	p.attachLifecycleMonitors(slot, sess, circuit)
	sess.OnClose(func() {
		_ = circuit.Close()
		slot.mu.Lock()
		if slot.session == sess {
			slot.session = nil
			slot.circuit = nil
		}
		slot.mu.Unlock()
	})

	if p.opts.OnSessionOpen != nil {
		p.opts.OnSessionOpen(slot.index, p.opts.Mode, len(p.opts.Hops))
	}
	if p.closed.Load() {
		_ = sess.Close()
		return finish(nil, errors.New("circuit pool closed during handshake"))
	}
	return finish(sess, nil)
}

func (p *MuxCircuitPool) pickSlot() *poolSlot {
	n := len(p.slots)
	start := int(p.rr.Add(1)-1) % n

	var bestReady *poolSlot
	bestCount := 0
	var emptySlot *poolSlot

	for i := 0; i < n; i++ {
		idx := (start + i) % n
		s := p.slots[idx]
		s.mu.Lock()
		sess := s.session
		connecting := s.connecting != nil
		s.mu.Unlock()

		if sess != nil && sess.CanOpenStreams() {
			cnt := sess.ActiveStreamCount()
			if bestReady == nil || cnt < bestCount {
				bestReady = s
				bestCount = cnt
			}
		} else if emptySlot == nil && !connecting {
			emptySlot = s
		}
	}

	if bestReady != nil && bestCount == 0 {
		return bestReady
	}
	if bestReady != nil && bestCount > 0 && emptySlot != nil {
		return emptySlot
	}
	if bestReady != nil {
		return bestReady
	}
	return p.slots[start]
}

func (p *MuxCircuitPool) openStreamWithRetry(ctx context.Context, metaObj any, preferred *poolSlot) (*core.MuxSession, *core.MuxStream, *poolSlot, error) {
	metaBytes, err := json.Marshal(metaObj)
	if err != nil {
		return nil, nil, nil, err
	}
	slot := preferred
	if slot == nil {
		slot = p.pickSlot()
	}
	sess, err := p.connectSlot(ctx, slot)
	if err != nil {
		return nil, nil, nil, err
	}
	st, err := sess.OpenStream(ctx, metaBytes)
	if err != nil && core.HasErrorCode(err, "ERR_MUX_CLOSED") && !p.closed.Load() {
		slot.mu.Lock()
		if slot.session == sess {
			slot.session = nil
		}
		slot.mu.Unlock()
		sess, err = p.connectSlot(ctx, slot)
		if err != nil {
			return nil, nil, nil, err
		}
		st, err = sess.OpenStream(ctx, metaBytes)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	return sess, st, slot, nil
}

func (p *MuxCircuitPool) OpenTargetStream(ctx context.Context, host string, port int) (*core.MuxStream, error) {
	_, st, _, err := p.openStreamWithRetry(ctx, map[string]any{
		"type": "tcp",
		"host": host,
		"port": port,
	}, nil)
	return st, err
}

type UDPAssociation struct {
	ChannelID uint32
	Session   *core.MuxSession
	Stream    *core.MuxStream
	closed    atomic.Bool
	onClose   func()
	closeOnce sync.Once
}

func (u *UDPAssociation) SendRaw(encodedUDPPayload []byte) bool {
	if u.closed.Load() || u.Session.IsClosed() {
		return false
	}
	return u.Session.SendDatagram(u.ChannelID, encodedUDPPayload) == nil
}

func (u *UDPAssociation) Send(host string, port int, data []byte) bool {
	if u.closed.Load() || u.Session.IsClosed() {
		return false
	}
	pkt, err := EncodeUDPPacket(host, port, data)
	if err != nil {
		return false
	}
	return u.Session.SendDatagram(u.ChannelID, pkt) == nil
}

func (u *UDPAssociation) cleanup() {
	if !u.closed.CompareAndSwap(false, true) {
		return
	}
	u.Session.UnregisterDatagramHandler(u.ChannelID)
	if u.onClose != nil {
		u.onClose()
	}
}

func (u *UDPAssociation) Close() {
	u.cleanup()
	_ = u.Stream.CloseWrite()
	_ = u.Stream.Close()
}

func (p *MuxCircuitPool) OpenUDPAssociation(ctx context.Context, onPacket func([]byte), onClose func()) (*UDPAssociation, error) {
	sess, st, _, err := p.openStreamWithRetry(ctx, map[string]any{"type": "udp"}, nil)
	if err != nil {
		return nil, err
	}
	assoc := &UDPAssociation{
		ChannelID: st.ID,
		Session:   sess,
		Stream:    st,
		onClose:   onClose,
	}
	if onPacket != nil {
		sess.RegisterDatagramHandler(st.ID, onPacket)
	}
	st.OnClose(assoc.cleanup)
	return assoc, nil
}

type TunRemoteConfig struct {
	ClientIP  string `json:"clientIp"`
	GatewayIP string `json:"gatewayIp"`
	PrefixLen int    `json:"prefixLen"`
	MTU       int    `json:"mtu"`
}

type TunChannel struct {
	ChannelID     uint32
	Session       *core.MuxSession
	Stream        *core.MuxStream
	Config        TunRemoteConfig
	circuit       net.Conn
	maxQueueBytes int64
	closed        atomic.Bool
	onClose       func()
	closeOnce     sync.Once
}

func (t *TunChannel) SendPacket(ipPacket []byte) bool {
	if t.closed.Load() || t.Session.IsClosed() {
		return false
	}
	if t.maxQueueBytes > 0 && t.circuit != nil {
		if q, ok := t.circuit.(interface{ QueuedBytes() int64 }); ok && q.QueuedBytes() > t.maxQueueBytes {
			return false
		}
	}
	return t.Session.SendDatagram(t.ChannelID, ipPacket) == nil
}

func (t *TunChannel) cleanup() {
	if !t.closed.CompareAndSwap(false, true) {
		return
	}
	t.Session.UnregisterDatagramHandler(t.ChannelID)
	if t.onClose != nil {
		t.onClose()
	}
}

func (t *TunChannel) Close() {
	t.cleanup()
	_ = t.Stream.CloseWrite()
	_ = t.Stream.Close()
}

type OpenTunChannelOptions struct {
	RequestedIP   string
	MaxQueueBytes int64
	OnPacket      func([]byte)
	OnClose       func()
	OnRetire      func()
}

func (p *MuxCircuitPool) OpenTunChannel(ctx context.Context, opts OpenTunChannelOptions) (*TunChannel, error) {
	meta := map[string]any{"type": "tun"}
	if opts.RequestedIP != "" {
		meta["requestedIp"] = opts.RequestedIP
	}
	maxQ := opts.MaxQueueBytes
	if maxQ <= 0 {
		maxQ = DefaultMaxTunQueueBytes
	}

	sess, st, slot, err := p.openStreamWithRetry(ctx, meta, p.slots[0])
	if err != nil {
		return nil, err
	}

	var cfg TunRemoteConfig
	if len(st.ResponseMetadata) > 0 {
		if jerr := json.Unmarshal(st.ResponseMetadata, &cfg); jerr != nil {
			_ = st.Close()
			return nil, fmt.Errorf("malformed TUN configuration response from exit server: %w", jerr)
		}
		if cfg.ClientIP != "" {
			u, uerr := IPv4ToUint32(cfg.ClientIP)
			if uerr != nil {
				_ = st.Close()
				return nil, fmt.Errorf("invalid TUN clientIp from exit server: %w", uerr)
			}
			cfg.ClientIP = Uint32ToIPv4(u)
		}
		if cfg.GatewayIP != "" {
			u, uerr := IPv4ToUint32(cfg.GatewayIP)
			if uerr != nil {
				_ = st.Close()
				return nil, fmt.Errorf("invalid TUN gatewayIp from exit server: %w", uerr)
			}
			cfg.GatewayIP = Uint32ToIPv4(u)
		}
	}

	slot.mu.Lock()
	circuit := slot.circuit
	slot.mu.Unlock()

	ch := &TunChannel{
		ChannelID:     st.ID,
		Session:       sess,
		Stream:        st,
		Config:        cfg,
		circuit:       circuit,
		maxQueueBytes: maxQ,
		onClose:       opts.OnClose,
	}
	if opts.OnPacket != nil {
		sess.RegisterDatagramHandler(st.ID, opts.OnPacket)
	}
	if opts.OnRetire != nil {
		sess.OnRetire(func() {
			if !ch.closed.Load() {
				opts.OnRetire()
			}
		})
	}
	st.OnClose(ch.cleanup)
	return ch, nil
}

func (p *MuxCircuitPool) Close() {
	if !p.closed.CompareAndSwap(false, true) {
		return
	}
	for _, s := range p.slots {
		s.mu.Lock()
		sess := s.session
		s.session = nil
		s.circuit = nil
		s.mu.Unlock()
		if sess != nil {
			_ = sess.Close()
		}
	}
	p.retiringMu.Lock()
	retiring := make([]*core.MuxSession, 0, len(p.retiringSet))
	for sess := range p.retiringSet {
		retiring = append(retiring, sess)
	}
	p.retiringSet = make(map[*core.MuxSession]struct{})
	p.retiringMu.Unlock()
	for _, sess := range retiring {
		_ = sess.Close()
	}
}

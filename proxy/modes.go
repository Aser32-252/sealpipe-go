package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

type HopConfig struct {
	Endpoint       string
	ParsedEndpoint *core.Endpoint
	PublicKeys     core.AuthorizedKeysMap
}

type CircuitOptions struct {
	Mode             string
	Key              *core.Identity
	Hops             []HopConfig
	Exit             HopConfig
	HandshakeTimeout time.Duration
	TLSCA            string
	TLSServerName    string
	TLSInsecure      bool
}

type RelayEvent struct {
	Mode            string
	PeerFingerprint string
	PeerComment     string
	NextEndpoint    string
	RemainingHops   int
}

type RelayContext struct {
	Cmd            byte
	RawJSON        []byte
	Leftover       []byte
	InTunnel       *core.TunnelConn
	RelayIdentity  *core.Identity
	ConnectTimeout time.Duration
	DenyPrivate    bool
	OnRelay        func(RelayEvent)
}

type StaticRelayContext struct {
	StaticNext     HopConfig
	InTunnel       *core.TunnelConn
	RelayIdentity  *core.Identity
	ConnectTimeout time.Duration
	OnRelay        func(RelayEvent)
}

type ModePlugin struct {
	Name              string
	RelayCommands     []byte
	OpenCircuit       func(ctx context.Context, opts CircuitOptions) (net.Conn, error)
	HandleRelay       func(rctx RelayContext) error
	HandleStaticRelay func(sctx StaticRelayContext) error
}

var (
	modesMu        sync.RWMutex
	modesByName    = make(map[string]*ModePlugin)
	modesByCommand = make(map[byte]*ModePlugin)
)

func RegisterMode(plugin *ModePlugin) {
	if plugin == nil || strings.TrimSpace(plugin.Name) == "" {
		panic("RegisterMode requires non-empty Name")
	}
	key := strings.ToLower(strings.TrimSpace(plugin.Name))
	modesMu.Lock()
	defer modesMu.Unlock()
	modesByName[key] = plugin
	for _, cmd := range plugin.RelayCommands {
		modesByCommand[cmd] = plugin
	}
}

func GetMode(name string) (*ModePlugin, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	modesMu.RLock()
	p := modesByName[key]
	modesMu.RUnlock()
	if p == nil {
		return nil, fmt.Errorf("unknown proxy mode %q (available: %s)", name, strings.Join(ListModes(), ", "))
	}
	return p, nil
}

func GetModeByCommand(cmd byte) *ModePlugin {
	modesMu.RLock()
	p := modesByCommand[cmd]
	modesMu.RUnlock()
	return p
}

func ListModes() []string {
	modesMu.RLock()
	defer modesMu.RUnlock()
	out := make([]string, 0, len(modesByName))
	for k := range modesByName {
		out = append(out, k)
	}
	return out
}

func ResolveRelayCommands(modeSpec string) ([]byte, error) {
	key := strings.ToLower(strings.TrimSpace(modeSpec))
	if key == "" || key == "both" || key == "all" {
		modesMu.RLock()
		defer modesMu.RUnlock()
		out := make([]byte, 0, len(modesByCommand))
		for cmd := range modesByCommand {
			out = append(out, cmd)
		}
		return out, nil
	}
	p, err := GetMode(key)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), p.RelayCommands...), nil
}

func OpenProxyCircuit(ctx context.Context, opts CircuitOptions) (net.Conn, error) {
	mode := opts.Mode
	if mode == "" {
		mode = "onion"
	}
	p, err := GetMode(mode)
	if err != nil {
		return nil, err
	}
	return p.OpenCircuit(ctx, opts)
}

// --- Circuit Conn Wrapper (tracks layered connections + byte metrics) ---

type CircuitConn struct {
	net.Conn
	layers    []net.Conn
	outermost *core.TunnelConn
	closeOnce sync.Once
}

func (c *CircuitConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *CircuitConn) QueuedBytes() int64 {
	if c.outermost != nil {
		return c.outermost.QueuedBytes()
	}
	if tc, ok := c.Conn.(*core.TunnelConn); ok {
		return tc.QueuedBytes()
	}
	return 0
}

func (c *CircuitConn) TotalTransferredBytes() int64 {
	if c.outermost != nil {
		return c.outermost.TotalTransferredBytes()
	}
	if tc, ok := c.Conn.(*core.TunnelConn); ok {
		return tc.TotalTransferredBytes()
	}
	return 0
}

func (c *CircuitConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.Conn.Close()
		for i := len(c.layers) - 1; i >= 0; i-- {
			_ = c.layers[i].Close()
		}
	})
	return nil
}

func hopDisplayLabel(h HopConfig) string {
	if h.Endpoint != "" {
		return h.Endpoint
	}
	if h.ParsedEndpoint != nil {
		return core.FormatEndpoint(h.ParsedEndpoint)
	}
	return "hop"
}

// --- Built-in Mode 1: Onion (Nested End-to-End Encryption) ---

func openOnionCircuit(ctx context.Context, opts CircuitOptions) (net.Conn, error) {
	if opts.Key == nil {
		return nil, errors.New("openOnionCircuit requires client Key")
	}
	if (opts.Exit.Endpoint == "" && opts.Exit.ParsedEndpoint == nil) || len(opts.Exit.PublicKeys) == 0 {
		return nil, errors.New("openOnionCircuit requires Exit endpoint and publicKey")
	}

	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}

	chain := make([]HopConfig, 0, len(opts.Hops)+1)
	chain = append(chain, opts.Hops...)
	chain = append(chain, opts.Exit)

	first := chain[0]
	firstKA := time.Duration(0)
	if len(chain) == 1 {
		firstKA = 30 * time.Second
	}

	outer, err := core.Dial(ctx, core.DialOptions{
		Endpoint:         first.Endpoint,
		ParsedEndpoint:   first.ParsedEndpoint,
		Key:              opts.Key,
		ServerPublicKeys: first.PublicKeys,
		HandshakeTimeout: hsTimeout,
		KeepAlive:        firstKA,
		TLSCA:            opts.TLSCA,
		TLSServerName:    opts.TLSServerName,
		TLSInsecure:      opts.TLSInsecure,
	})
	if err != nil {
		return nil, fmt.Errorf("[hop #1 %s] %w", hopDisplayLabel(first), err)
	}

	layers := []net.Conn{outer}
	var current net.Conn = outer

	cleanupAll := func() {
		for i := len(layers) - 1; i >= 0; i-- {
			_ = layers[i].Close()
		}
	}

	for i := 1; i < len(chain); i++ {
		target := chain[i]
		label := hopDisplayLabel(target)
		reqBytes, err := EncodeControlRequest(CmdExtend, map[string]any{
			"next": label,
		})
		if err != nil {
			cleanupAll()
			return nil, err
		}
		if _, err := current.Write(reqBytes); err != nil {
			cleanupAll()
			return nil, fmt.Errorf("[extend -> hop #%d %s] %w", i+1, label, err)
		}
		nextCarrier, err := ReadControlResponse(current, hsTimeout)
		if err != nil {
			cleanupAll()
			return nil, fmt.Errorf("[extend -> hop #%d %s] %w", i+1, label, err)
		}

		isInnermost := i == len(chain)-1
		pad := 24
		ka := time.Duration(0)
		if isInnermost {
			pad = 0
			ka = 30 * time.Second
		}

		nested, err := core.NewTunnelConn(nextCarrier, core.TunnelOptions{
			Role:             "client",
			Key:              opts.Key,
			ServerPublicKeys: target.PublicKeys,
			TrafficPadding:   core.PaddingOpt(pad),
			HandshakeTimeout: hsTimeout,
			KeepAlive:        ka,
		})
		if err != nil {
			cleanupAll()
			return nil, fmt.Errorf("[hop #%d %s] %w", i+1, label, err)
		}
		hsCtx, cancel := context.WithTimeout(ctx, hsTimeout)
		herr := nested.Handshake(hsCtx)
		cancel()
		if herr != nil {
			_ = nested.Close()
			cleanupAll()
			return nil, fmt.Errorf("[hop #%d %s] %w", i+1, label, herr)
		}
		layers = append(layers, nested)
		current = nested
	}

	return &CircuitConn{
		Conn:      current,
		layers:    layers,
		outermost: outer,
	}, nil
}

func resolveAndValidateDynamicRelayEndpoint(ctx context.Context, raw string, denyPrivate bool) (*core.Endpoint, error) {
	ep, err := core.ParseEndpoint(raw, "")
	if err != nil {
		return nil, err
	}
	if ep.Path != "" || ep.Protocol == "unix" || ep.Protocol == "pipe" {
		return nil, errors.New("local IPC endpoints (unix/pipe) are not allowed for dynamic relays")
	}
	if strings.TrimSpace(ep.Host) == "" || ep.Port < 1 || ep.Port > 65535 {
		return nil, errors.New("dynamic relay next hop requires explicit host and port")
	}
	if denyPrivate {
		if isPrivateOrInternalHost(ep.Host) {
			return nil, fmt.Errorf("relay next hop %s:%d denied by private-network policy", ep.Host, ep.Port)
		}
		if ip := net.ParseIP(ep.Host); ip == nil {
			addrs, lerr := net.DefaultResolver.LookupIPAddr(ctx, ep.Host)
			if lerr != nil || len(addrs) == 0 {
				return nil, fmt.Errorf("resolve relay next hop %s: %w", ep.Host, lerr)
			}
			var chosen net.IP
			for _, a := range addrs {
				if IsPrivateOrInternalIP(a.IP) {
					return nil, fmt.Errorf("resolved relay next hop %s (%s) denied by private-network policy", a.IP.String(), ep.Host)
				}
				if chosen == nil {
					chosen = a.IP
				}
			}
			if ep.ServerName == "" {
				ep.ServerName = ep.Host
			}
			ep.Host = chosen.String()
		}
	}
	return ep, nil
}

func handleOnionRelay(rctx RelayContext) error {
	var parsed struct {
		Next string `json:"next"`
	}
	if err := json.Unmarshal(rctx.RawJSON, &parsed); err != nil || strings.TrimSpace(parsed.Next) == "" {
		SendControlError(rctx.InTunnel, `Missing "next" hop endpoint`)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), rctx.ConnectTimeout)
	defer cancel()
	nextEp, err := resolveAndValidateDynamicRelayEndpoint(ctx, parsed.Next, rctx.DenyPrivate)
	if err != nil {
		SendControlError(rctx.InTunnel, err.Error())
		return nil
	}
	if rctx.OnRelay != nil {
		rctx.OnRelay(RelayEvent{
			Mode:            "onion",
			PeerFingerprint: rctx.InTunnel.PeerFingerprint,
			PeerComment:     rctx.InTunnel.PeerComment,
			NextEndpoint:    core.FormatEndpoint(nextEp),
		})
	}

	nextSock, err := core.DialTransport(ctx, nextEp, core.TransportOptions{})
	if err != nil {
		return fmt.Errorf("connect to next hop %s: %w", core.FormatEndpoint(nextEp), err)
	}

	// Suppress intermediate relay keepalive once extended into blind pipe.
	rctx.InTunnel.SetKeepAliveInterval(0)
	if err := SendControlOK(rctx.InTunnel); err != nil {
		_ = nextSock.Close()
		return nil
	}
	if len(rctx.Leftover) > 0 {
		if _, err := nextSock.Write(rctx.Leftover); err != nil {
			_ = nextSock.Close()
			_ = rctx.InTunnel.Close()
			return nil
		}
	}
	core.BridgeConns(rctx.InTunnel, nextSock)
	return nil
}

// --- Built-in Mode 2: PTP (Point-to-Point Hop-by-Hop Encryption) ---

type ptpChainHopWire struct {
	Endpoint string   `json:"endpoint"`
	Pub      string   `json:"pub,omitempty"`
	Pubs     []string `json:"pubs,omitempty"`
}

func openPTPCircuit(ctx context.Context, opts CircuitOptions) (net.Conn, error) {
	if opts.Key == nil {
		return nil, errors.New("openPTPCircuit requires client Key")
	}
	if (opts.Exit.Endpoint == "" && opts.Exit.ParsedEndpoint == nil) || len(opts.Exit.PublicKeys) == 0 {
		return nil, errors.New("openPTPCircuit requires Exit endpoint and publicKey")
	}

	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}

	chain := make([]HopConfig, 0, len(opts.Hops)+1)
	chain = append(chain, opts.Hops...)
	chain = append(chain, opts.Exit)

	first := chain[0]
	firstTunnel, err := core.Dial(ctx, core.DialOptions{
		Endpoint:         first.Endpoint,
		ParsedEndpoint:   first.ParsedEndpoint,
		Key:              opts.Key,
		ServerPublicKeys: first.PublicKeys,
		HandshakeTimeout: hsTimeout,
		KeepAlive:        30 * time.Second,
		TLSCA:            opts.TLSCA,
		TLSServerName:    opts.TLSServerName,
		TLSInsecure:      opts.TLSInsecure,
	})
	if err != nil {
		return nil, fmt.Errorf("[hop #1 %s] %w", hopDisplayLabel(first), err)
	}

	var current net.Conn = firstTunnel
	if len(chain) > 1 {
		rest := make([]ptpChainHopWire, 0, len(chain)-1)
		for _, h := range chain[1:] {
			pubs := make([]string, 0, len(h.PublicKeys))
			for _, entry := range h.PublicKeys {
				pubs = append(pubs, base64.StdEncoding.EncodeToString(entry.SPKIDER))
			}
			firstPub := ""
			if len(pubs) > 0 {
				firstPub = pubs[0]
			}
			rest = append(rest, ptpChainHopWire{
				Endpoint: hopDisplayLabel(h),
				Pub:      firstPub,
				Pubs:     pubs,
			})
		}
		reqBytes, err := EncodeControlRequest(CmdPTPChain, map[string]any{"chain": rest})
		if err != nil {
			_ = firstTunnel.Close()
			return nil, err
		}
		if _, err := firstTunnel.Write(reqBytes); err != nil {
			_ = firstTunnel.Close()
			return nil, err
		}
		respConn, err := ReadControlResponse(firstTunnel, hsTimeout*time.Duration(len(chain))+2*time.Second)
		if err != nil {
			_ = firstTunnel.Close()
			return nil, err
		}
		current = respConn
	}

	return &CircuitConn{
		Conn:      current,
		layers:    []net.Conn{firstTunnel},
		outermost: firstTunnel,
	}, nil
}

func handlePTPDynamicRelay(rctx RelayContext) error {
	var parsed struct {
		Chain []ptpChainHopWire `json:"chain"`
	}
	if err := json.Unmarshal(rctx.RawJSON, &parsed); err != nil || len(parsed.Chain) < 1 || len(parsed.Chain) > MaxChainHops {
		SendControlError(rctx.InTunnel, "Invalid PTP hop chain")
		return nil
	}

	head := parsed.Chain[0]
	restChain := parsed.Chain[1:]
	rawPubs := head.Pubs
	if len(rawPubs) == 0 && head.Pub != "" {
		rawPubs = []string{head.Pub}
	}
	if head.Endpoint == "" || len(rawPubs) == 0 {
		SendControlError(rctx.InTunnel, "Malformed PTP hop descriptor")
		return nil
	}

	valCtx, valCancel := context.WithTimeout(context.Background(), rctx.ConnectTimeout)
	nextEp, err := resolveAndValidateDynamicRelayEndpoint(valCtx, head.Endpoint, rctx.DenyPrivate)
	valCancel()
	if err != nil {
		SendControlError(rctx.InTunnel, err.Error())
		return nil
	}

	nextPubMap := make(core.AuthorizedKeysMap)
	for _, b64 := range rawPubs {
		der, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			SendControlError(rctx.InTunnel, "Invalid base64 SPKI key in PTP hop descriptor")
			return nil
		}
		entry, perr := core.ParsePublicKeyDER(der, "")
		if perr != nil {
			SendControlError(rctx.InTunnel, perr.Error())
			return nil
		}
		nextPubMap[fmt.Sprintf("%x", entry.SPKIDER)] = entry
	}

	if rctx.OnRelay != nil {
		rctx.OnRelay(RelayEvent{
			Mode:            "ptp",
			PeerFingerprint: rctx.InTunnel.PeerFingerprint,
			PeerComment:     rctx.InTunnel.PeerComment,
			NextEndpoint:    core.FormatEndpoint(nextEp),
			RemainingHops:   len(restChain),
		})
	}

	outTunnel, err := core.Dial(context.Background(), core.DialOptions{
		Endpoint:         head.Endpoint,
		ParsedEndpoint:   nextEp,
		Key:              rctx.RelayIdentity,
		ServerPublicKeys: nextPubMap,
		HandshakeTimeout: rctx.ConnectTimeout,
		KeepAlive:        30 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("[relay -> %s] %w", core.FormatEndpoint(nextEp), err)
	}

	var outConn net.Conn = outTunnel
	if len(restChain) > 0 {
		reqBytes, err := EncodeControlRequest(CmdPTPChain, map[string]any{"chain": restChain})
		if err != nil {
			_ = outTunnel.Close()
			return err
		}
		if _, err := outTunnel.Write(reqBytes); err != nil {
			_ = outTunnel.Close()
			return err
		}
		respConn, err := ReadControlResponse(outTunnel, rctx.ConnectTimeout*time.Duration(len(restChain)+1)+1500*time.Millisecond)
		if err != nil {
			_ = outTunnel.Close()
			return err
		}
		outConn = respConn
	}

	if err := SendControlOK(rctx.InTunnel); err != nil {
		_ = outTunnel.Close()
		return nil
	}
	if len(rctx.Leftover) > 0 {
		if _, err := outConn.Write(rctx.Leftover); err != nil {
			_ = outTunnel.Close()
			_ = rctx.InTunnel.Close()
			return nil
		}
	}
	core.BridgeConns(rctx.InTunnel, outConn)
	return nil
}

func handlePTPStaticRelay(sctx StaticRelayContext) error {
	if sctx.OnRelay != nil {
		epLabel := sctx.StaticNext.Endpoint
		if sctx.StaticNext.ParsedEndpoint != nil {
			epLabel = core.FormatEndpoint(sctx.StaticNext.ParsedEndpoint)
		}
		sctx.OnRelay(RelayEvent{
			Mode:            "ptp-static",
			PeerFingerprint: sctx.InTunnel.PeerFingerprint,
			PeerComment:     sctx.InTunnel.PeerComment,
			NextEndpoint:    epLabel,
		})
	}

	outTunnel, err := core.Dial(context.Background(), core.DialOptions{
		Endpoint:         sctx.StaticNext.Endpoint,
		ParsedEndpoint:   sctx.StaticNext.ParsedEndpoint,
		Key:              sctx.RelayIdentity,
		ServerPublicKeys: sctx.StaticNext.PublicKeys,
		HandshakeTimeout: sctx.ConnectTimeout,
		KeepAlive:        30 * time.Second,
	})
	if err != nil {
		_ = sctx.InTunnel.Close()
		return err
	}
	core.BridgeConns(sctx.InTunnel, outTunnel)
	return nil
}

func init() {
	RegisterMode(&ModePlugin{
		Name:          "onion",
		RelayCommands: []byte{CmdExtend},
		OpenCircuit:   openOnionCircuit,
		HandleRelay:   handleOnionRelay,
	})
	RegisterMode(&ModePlugin{
		Name:              "ptp",
		RelayCommands:     []byte{CmdPTPChain},
		OpenCircuit:       openPTPCircuit,
		HandleRelay:       handlePTPDynamicRelay,
		HandleStaticRelay: handlePTPStaticRelay,
	})
}

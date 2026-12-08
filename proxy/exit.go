package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

const (
	exitDNSCacheTTL        = 60 * time.Second
	maxExitDNSCacheEntries = 1024
)

type ExitPeerInfo struct {
	PeerFingerprint string
	PeerComment     string
}

type ExitTunClientBinding interface {
	ClientIP() string
	GatewayIP() string
	PrefixLen() int
	MTU() int
	HandlePacket(pkt []byte)
	Detach()
}

type ExitTunGateway interface {
	Name() string
	GatewayIP() string
	PrefixLen() int
	MTU() int
	AttachClient(sess *core.MuxSession, stream *core.MuxStream, requestedIP string, peer ExitPeerInfo) (ExitTunClientBinding, error)
	Close() error
}

type ExitRequestEvent struct {
	Mux             bool
	Proto           string
	StreamID        uint32
	PeerFingerprint string
	PeerComment     string
	Target          string
}

type exitDNSCacheEntry struct {
	addr      string
	isIPv6    bool
	expiresAt time.Time
}

type exitDNSInflight struct {
	done   chan struct{}
	addr   string
	isIPv6 bool
	err    error
}

type ExitHostResolver struct {
	resolver *net.Resolver
	mu       sync.Mutex
	cache    map[string]exitDNSCacheEntry
	order    []string
	inflight map[string]*exitDNSInflight
}

func NewExitHostResolver(dnsServersSpec string) *ExitHostResolver {
	var servers []string
	for _, raw := range strings.Split(dnsServersSpec, ",") {
		s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "udp://"))
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			if strings.Contains(s, ":") && !strings.HasPrefix(s, "[") {
				s = "[" + s + "]:53"
			} else {
				s += ":53"
			}
		}
		servers = append(servers, s)
	}

	res := net.DefaultResolver
	if len(servers) > 0 {
		var rr atomic.Uint32
		res = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				target := servers[int(rr.Add(1)-1)%len(servers)]
				var d net.Dialer
				return d.DialContext(ctx, network, target)
			},
		}
	}

	return &ExitHostResolver{
		resolver: res,
		cache:    make(map[string]exitDNSCacheEntry),
		inflight: make(map[string]*exitDNSInflight),
	}
}

func (r *ExitHostResolver) Resolve(ctx context.Context, host string, atyp byte) (addr string, isIPv6 bool, err error) {
	if atyp == AtypIPv6 {
		return host, true, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return host, strings.Contains(host, ":"), nil
	}

	key := strings.ToLower(strings.TrimSpace(host))
	if key == "localhost" {
		return "127.0.0.1", false, nil
	}

	now := time.Now()
	r.mu.Lock()
	if hit, ok := r.cache[key]; ok && now.Before(hit.expiresAt) {
		r.mu.Unlock()
		return hit.addr, hit.isIPv6, nil
	}
	if wait, ok := r.inflight[key]; ok {
		r.mu.Unlock()
		select {
		case <-wait.done:
			return wait.addr, wait.isIPv6, wait.err
		case <-ctx.Done():
			return "", false, ctx.Err()
		}
	}
	wait := &exitDNSInflight{done: make(chan struct{})}
	r.inflight[key] = wait
	r.mu.Unlock()

	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	ips, lerr := r.resolver.LookupIPAddr(lookupCtx, key)
	cancel()

	var chosen string
	var v6 bool
	if lerr == nil && len(ips) > 0 {
		for _, item := range ips {
			if v4 := item.IP.To4(); v4 != nil {
				chosen = v4.String()
				v6 = false
				break
			}
		}
		if chosen == "" {
			chosen = ips[0].IP.String()
			v6 = true
		}
	} else if lerr == nil {
		lerr = fmt.Errorf("no DNS records found for %s", host)
	}

	r.mu.Lock()
	delete(r.inflight, key)
	if lerr == nil {
		if len(r.cache) >= maxExitDNSCacheEntries && len(r.order) > 0 {
			oldest := r.order[0]
			r.order = r.order[1:]
			delete(r.cache, oldest)
		}
		if _, exists := r.cache[key]; !exists {
			r.order = append(r.order, key)
		}
		r.cache[key] = exitDNSCacheEntry{
			addr:      chosen,
			isIPv6:    v6,
			expiresAt: time.Now().Add(exitDNSCacheTTL),
		}
	}
	wait.addr = chosen
	wait.isIPv6 = v6
	wait.err = lerr
	close(wait.done)
	r.mu.Unlock()

	return chosen, v6, lerr
}

type ExitServerOptions struct {
	Listen         string
	Key            *core.Identity
	AuthorizedKeys core.AuthorizedKeysMap
	AllowAnyClient bool
	ConnectTimeout time.Duration
	UDPIdleTimeout time.Duration
	AllowUDP       bool
	DenyPrivate    bool
	AllowTarget    func(host string, port int, proto string) bool
	TunGateway     ExitTunGateway
	DNSServers     string
	TLSCert        string
	TLSKey         string
	Fallback       string
	Protocol       string
	WSPath         string
	OnExitRequest  func(ExitRequestEvent)
	OnClientError  func(err error, remoteAddr net.Addr)
}

type ExitServer struct {
	*core.TunnelServer
	tunGateway ExitTunGateway
	closeOnce  sync.Once
}

func (s *ExitServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.tunGateway != nil {
			_ = s.tunGateway.Close()
		}
		err = s.TunnelServer.Close()
	})
	return err
}

var deniedIPv6Prefixes = func() []*net.IPNet {
	cidrs := []string{
		"64:ff9b::/96",   // NAT64 well-known prefix (RFC 6052)
		"64:ff9b:1::/48", // NAT64 local-use prefix (RFC 8215)
		"::/96",          // Deprecated IPv4-compatible IPv6 (RFC 4291)
		"2002::/16",      // 6to4 (RFC 3056)
		"2001::/32",      // Teredo (RFC 4380)
		"fec0::/10",      // Deprecated site-local (RFC 3879)
		"100::/64",       // Discard-only (RFC 6666)
	}
	var out []*net.IPNet
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// IsPrivateOrInternalIP reports whether ip falls into loopback, RFC1918/ULA,
// link-local/IMDS, CGNAT, multicast, unspecified, IPv6 transition/embedded, or reserved address space.
func IsPrivateOrInternalIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// 0.0.0.0/8 ("this network")
		if v4[0] == 0 {
			return true
		}
		// 100.64.0.0/10 (CGNAT / RFC 6598)
		if v4[0] == 100 && (v4[1]&0xc0) == 64 {
			return true
		}
		// 198.18.0.0/15 (benchmarking / RFC 2544)
		if v4[0] == 198 && (v4[1]&0xfe) == 18 {
			return true
		}
		// 240.0.0.0/4 (reserved & broadcast 255.255.255.255)
		if v4[0] >= 240 {
			return true
		}
		return false
	}
	for _, n := range deniedIPv6Prefixes {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func isPrivateOrInternalHost(host string) bool {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return IsPrivateOrInternalIP(ip)
	}
	return false
}

func dialExitTarget(ctx context.Context, host string, port int, timeout time.Duration, resolver *ExitHostResolver, denyPrivate bool) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if denyPrivate && isPrivateOrInternalHost(host) {
		return nil, fmt.Errorf("target %s:%d denied by private-network policy", host, port)
	}

	resolvedHost := host
	if resolver != nil {
		addr, _, err := resolver.Resolve(dialCtx, host, AtypDomain)
		if err != nil {
			return nil, err
		}
		resolvedHost = addr
	}
	if denyPrivate {
		if ip := net.ParseIP(resolvedHost); ip != nil && IsPrivateOrInternalIP(ip) {
			return nil, fmt.Errorf("resolved target %s (%s:%d) denied by private-network policy", resolvedHost, host, port)
		}
	}
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", net.JoinHostPort(resolvedHost, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, nil
}

type exitUDPAssoc struct {
	sess           *core.MuxSession
	stream         *core.MuxStream
	channelID      uint32
	udp4           *net.UDPConn
	udp6           *net.UDPConn
	resolver       *ExitHostResolver
	denyPrivate    bool
	allowTarget    func(string, int, string) bool
	onExitRequest  func(ExitRequestEvent)
	peerInfo       ExitPeerInfo
	dnsSem         chan struct{}
	lastActiveNano atomic.Int64
	loggedFirst    atomic.Bool
	closed         atomic.Bool
	closeOnce      sync.Once
}

const maxUDPAssocsPerSession = 64

func newExitUDPAssociation(
	sess *core.MuxSession,
	stream *core.MuxStream,
	udpIdleTimeout time.Duration,
	resolver *ExitHostResolver,
	dnsSem chan struct{},
	denyPrivate bool,
	allowTarget func(string, int, string) bool,
	onExitRequest func(ExitRequestEvent),
	peerInfo ExitPeerInfo,
) (*exitUDPAssoc, error) {
	u4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	u6, _ := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0})
	if dnsSem == nil {
		dnsSem = make(chan struct{}, 32)
	}

	a := &exitUDPAssoc{
		sess:          sess,
		stream:        stream,
		channelID:     stream.ID,
		udp4:          u4,
		udp6:          u6,
		resolver:      resolver,
		denyPrivate:   denyPrivate,
		allowTarget:   allowTarget,
		onExitRequest: onExitRequest,
		peerInfo:      peerInfo,
		dnsSem:        dnsSem,
	}
	a.lastActiveNano.Store(time.Now().UnixNano())

	go a.readUDPLoop(u4)
	if u6 != nil {
		go a.readUDPLoop(u6)
	}

	checkIntv := udpIdleTimeout / 2
	if checkIntv < 5*time.Second {
		checkIntv = 5 * time.Second
	} else if checkIntv > 30*time.Second {
		checkIntv = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(checkIntv)
		defer ticker.Stop()
		for range ticker.C {
			if a.closed.Load() {
				return
			}
			if time.Since(time.Unix(0, a.lastActiveNano.Load())) > udpIdleTimeout {
				a.Close()
				_ = stream.Close()
				return
			}
		}
	}()

	stream.OnClose(a.Close)
	sess.OnClose(a.Close)
	return a, nil
}

func (a *exitUDPAssoc) readUDPLoop(sock *net.UDPConn) {
	var buf [65536]byte
	for {
		n, raddr, err := sock.ReadFromUDP(buf[:])
		if err != nil {
			return
		}
		if a.closed.Load() || a.sess.IsClosed() || raddr == nil {
			continue
		}
		a.lastActiveNano.Store(time.Now().UnixNano())
		ipStr := raddr.IP.String()
		if v4 := raddr.IP.To4(); v4 != nil {
			ipStr = v4.String()
		}
		pkt, perr := EncodeUDPPacket(ipStr, raddr.Port, buf[:n])
		if perr == nil && len(pkt) <= 65536 {
			_ = a.sess.SendDatagram(a.channelID, pkt)
		}
	}
}

func (a *exitUDPAssoc) sendToResolved(ip net.IP, isV6 bool, port int, data []byte) {
	if ip == nil || a.closed.Load() {
		return
	}
	if a.denyPrivate && IsPrivateOrInternalIP(ip) {
		return
	}
	dst := &net.UDPAddr{IP: ip, Port: port}
	if isV6 {
		if a.udp6 != nil {
			_, _ = a.udp6.WriteToUDP(data, dst)
		}
	} else {
		_, _ = a.udp4.WriteToUDP(data, dst)
	}
}

func (a *exitUDPAssoc) HandleDatagram(payload []byte) {
	if a.closed.Load() {
		return
	}
	dec, err := DecodeUDPPacket(payload)
	if err != nil || dec.Host == "" || dec.Port < 1 || dec.Port > 65535 {
		return
	}
	if a.denyPrivate && isPrivateOrInternalHost(dec.Host) {
		return
	}
	if a.allowTarget != nil && !a.allowTarget(dec.Host, dec.Port, "udp") {
		return
	}
	a.lastActiveNano.Store(time.Now().UnixNano())
	if a.onExitRequest != nil && a.loggedFirst.CompareAndSwap(false, true) {
		a.onExitRequest(ExitRequestEvent{
			Mux:             true,
			Proto:           "udp",
			StreamID:        a.channelID,
			PeerFingerprint: a.peerInfo.PeerFingerprint,
			PeerComment:     a.peerInfo.PeerComment,
			Target:          fmt.Sprintf("udp://%s:%d", dec.Host, dec.Port),
		})
	}

	// Synchronous fast-path for literal IP targets (avoids spawning per-packet goroutines).
	if ip := net.ParseIP(dec.Host); ip != nil {
		isV6 := dec.Atyp == AtypIPv6 || (ip.To4() == nil && strings.Contains(dec.Host, ":"))
		a.sendToResolved(ip, isV6, dec.Port, dec.Data)
		return
	}

	// Bounded async DNS resolution for domain targets.
	select {
	case a.dnsSem <- struct{}{}:
	default:
		return
	}
	dataCopy := append([]byte(nil), dec.Data...)
	go func(host string, port int, atyp byte, data []byte) {
		defer func() { <-a.dnsSem }()
		addr, isV6, rerr := a.resolver.Resolve(context.Background(), host, atyp)
		if rerr != nil || a.closed.Load() {
			return
		}
		a.sendToResolved(net.ParseIP(addr), isV6, port, data)
	}(dec.Host, dec.Port, dec.Atyp, dataCopy)
}

func (a *exitUDPAssoc) Close() {
	a.closeOnce.Do(func() {
		a.closed.Store(true)
		_ = a.udp4.Close()
		if a.udp6 != nil {
			_ = a.udp6.Close()
		}
	})
}

func StartExitServer(opts ExitServerOptions) (*ExitServer, error) {
	if opts.Key == nil {
		return nil, errors.New("StartExitServer requires Key")
	}
	connectTimeout := opts.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = 10 * time.Second
	}
	udpIdleTimeout := opts.UDPIdleTimeout
	if udpIdleTimeout <= 0 {
		udpIdleTimeout = 120 * time.Second
	}
	resolver := NewExitHostResolver(opts.DNSServers)
	serverDNSSem := make(chan struct{}, 64)
	if opts.DenyPrivate && opts.TunGateway != nil {
		if dp, ok := opts.TunGateway.(interface{ SetDenyPrivate(bool) }); ok {
			dp.SetDenyPrivate(true)
		}
	}

	ts, err := core.ListenServer(core.ServerConfig{
		Listen:         opts.Listen,
		Key:            opts.Key,
		AuthorizedKeys: opts.AuthorizedKeys,
		AllowAnyClient: opts.AllowAnyClient,
		TLSCert:        opts.TLSCert,
		TLSKey:         opts.TLSKey,
		Fallback:       opts.Fallback,
		Protocol:       opts.Protocol,
		WSPath:         opts.WSPath,
		KeepAlive:      30 * time.Second,
		OnClientError:  opts.OnClientError,
	}, func(innerTunnel *core.TunnelConn) {
		ctrl, err := ReadControlRequest(innerTunnel, []byte{CmdExitConnect, CmdExitMux}, connectTimeout)
		if err != nil {
			SendControlError(innerTunnel, err.Error())
			return
		}
		peerInfo := ExitPeerInfo{
			PeerFingerprint: innerTunnel.PeerFingerprint,
			PeerComment:     innerTunnel.PeerComment,
		}

		if ctrl.Cmd == CmdExitMux {
			if err := SendControlOK(innerTunnel); err != nil {
				_ = innerTunnel.Close()
				return
			}
			carrier := core.NewPrefixedConn(innerTunnel, ctrl.Leftover)

			var bindingsMu sync.RWMutex
			udpAssocs := make(map[uint32]*exitUDPAssoc)
			tunBinds := make(map[uint32]ExitTunClientBinding)

			var muxSess *core.MuxSession
			muxSess = core.NewMuxSession(carrier, core.MuxSessionOptions{
				Initiator: false,
				OnDatagram: func(channelID uint32, payload []byte) {
					bindingsMu.RLock()
					tb := tunBinds[channelID]
					ua := udpAssocs[channelID]
					bindingsMu.RUnlock()
					if tb != nil {
						tb.HandlePacket(payload)
						return
					}
					if ua != nil {
						ua.HandleDatagram(payload)
					}
				},
				OnStream: func(stream *core.MuxStream, metadata []byte, accept core.StreamAcceptFunc, reject core.StreamRejectFunc) {
					var parsed struct {
						Type        string `json:"type"`
						Host        string `json:"host"`
						Port        int    `json:"port"`
						RequestedIP string `json:"requestedIp"`
					}
					if jerr := json.Unmarshal(metadata, &parsed); jerr != nil {
						reject("Malformed mux stream target metadata")
						return
					}
					stType := parsed.Type
					if stType == "" {
						stType = "tcp"
					}

					switch stType {
					case "udp":
						if !opts.AllowUDP {
							reject("UDP forwarding is disabled on this exit server")
							return
						}
						bindingsMu.RLock()
						tooManyUDP := len(udpAssocs) >= maxUDPAssocsPerSession
						bindingsMu.RUnlock()
						if tooManyUDP {
							reject("Max concurrent UDP associations exceeded")
							return
						}
						assoc, aerr := newExitUDPAssociation(muxSess, stream, udpIdleTimeout, resolver, serverDNSSem, opts.DenyPrivate, opts.AllowTarget, opts.OnExitRequest, peerInfo)
						if aerr != nil {
							reject(aerr.Error())
							return
						}
						bindingsMu.Lock()
						udpAssocs[stream.ID] = assoc
						bindingsMu.Unlock()
						stream.OnClose(func() {
							bindingsMu.Lock()
							delete(udpAssocs, stream.ID)
							bindingsMu.Unlock()
						})
						accept(nil)
						return

					case "tun":
						if opts.TunGateway == nil {
							reject("TUN gateway is not enabled on this exit server (start exit with --tun)")
							return
						}
						binding, berr := opts.TunGateway.AttachClient(muxSess, stream, parsed.RequestedIP, peerInfo)
						if berr != nil {
							reject(berr.Error())
							return
						}
						bindingsMu.Lock()
						tunBinds[stream.ID] = binding
						bindingsMu.Unlock()
						stream.OnClose(func() {
							bindingsMu.Lock()
							delete(tunBinds, stream.ID)
							bindingsMu.Unlock()
						})
						if opts.OnExitRequest != nil {
							opts.OnExitRequest(ExitRequestEvent{
								Mux:             true,
								Proto:           "tun",
								StreamID:        stream.ID,
								PeerFingerprint: peerInfo.PeerFingerprint,
								PeerComment:     peerInfo.PeerComment,
								Target:          fmt.Sprintf("tun:%s/%d", binding.ClientIP(), binding.PrefixLen()),
							})
						}
						respJSON, _ := json.Marshal(map[string]any{
							"clientIp":  binding.ClientIP(),
							"gatewayIp": binding.GatewayIP(),
							"prefixLen": binding.PrefixLen(),
							"mtu":       binding.MTU(),
						})
						accept(respJSON)
						return

					default:
						host := strings.TrimSpace(parsed.Host)
						port := parsed.Port
						if host == "" || port < 1 || port > 65535 {
							reject("Invalid target host/port")
							return
						}
						if opts.DenyPrivate && isPrivateOrInternalHost(host) {
							reject(fmt.Sprintf("Target %s:%d denied by private-network policy", host, port))
							return
						}
						if opts.AllowTarget != nil && !opts.AllowTarget(host, port, "tcp") {
							reject(fmt.Sprintf("Target %s:%d denied by exit policy", host, port))
							return
						}
						if opts.OnExitRequest != nil {
							opts.OnExitRequest(ExitRequestEvent{
								Mux:             true,
								Proto:           "tcp",
								StreamID:        stream.ID,
								PeerFingerprint: peerInfo.PeerFingerprint,
								PeerComment:     peerInfo.PeerComment,
								Target:          fmt.Sprintf("%s:%d", host, port),
							})
						}
						targetSock, derr := dialExitTarget(context.Background(), host, port, connectTimeout, resolver, opts.DenyPrivate)
						if derr != nil {
							reject(derr.Error())
							return
						}
						accept(nil)
						core.BridgeConns(stream, targetSock)
					}
				},
			})

			muxSess.OnClose(func() {
				bindingsMu.Lock()
				for _, ua := range udpAssocs {
					ua.Close()
				}
				for _, tb := range tunBinds {
					tb.Detach()
				}
				udpAssocs = make(map[uint32]*exitUDPAssoc)
				tunBinds = make(map[uint32]ExitTunClientBinding)
				bindingsMu.Unlock()
			})
			return
		}

		// Single-stream connection (CmdExitConnect)
		var req struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		}
		if jerr := json.Unmarshal(ctrl.RawJSON, &req); jerr != nil {
			SendControlError(innerTunnel, "Invalid exit request JSON")
			return
		}
		host := strings.TrimSpace(req.Host)
		port := req.Port
		if host == "" || port < 1 || port > 65535 {
			SendControlError(innerTunnel, "Invalid target host/port")
			return
		}
		if opts.DenyPrivate && isPrivateOrInternalHost(host) {
			SendControlError(innerTunnel, fmt.Sprintf("Target %s:%d denied by private-network policy", host, port))
			return
		}
		if opts.AllowTarget != nil && !opts.AllowTarget(host, port, "tcp") {
			SendControlError(innerTunnel, fmt.Sprintf("Target %s:%d denied by exit policy", host, port))
			return
		}
		if opts.OnExitRequest != nil {
			opts.OnExitRequest(ExitRequestEvent{
				Mux:             false,
				Proto:           "tcp",
				PeerFingerprint: peerInfo.PeerFingerprint,
				PeerComment:     peerInfo.PeerComment,
				Target:          fmt.Sprintf("%s:%d", host, port),
			})
		}

		targetSock, derr := dialExitTarget(context.Background(), host, port, connectTimeout, resolver, opts.DenyPrivate)
		if derr != nil {
			SendControlError(innerTunnel, derr.Error())
			return
		}
		if err := SendControlOK(innerTunnel); err != nil {
			_ = targetSock.Close()
			_ = innerTunnel.Close()
			return
		}
		if len(ctrl.Leftover) > 0 {
			if _, werr := targetSock.Write(ctrl.Leftover); werr != nil {
				_ = targetSock.Close()
				_ = innerTunnel.Close()
				return
			}
		}
		core.BridgeConns(innerTunnel, targetSock)
	})
	if err != nil {
		return nil, err
	}

	return &ExitServer{
		TunnelServer: ts,
		tunGateway:   opts.TunGateway,
	}, nil
}

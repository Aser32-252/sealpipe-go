package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

const (
	tunRouteProto       = "199"
	maxDynamicTunRoutes = 4096
)

var tunIPIDCounter atomic.Uint32

type TunConfigureParams struct {
	IP        string
	GatewayIP string
	PrefixLen int
	MTU       int
}

type NativeTunDevice interface {
	Name() string
	Configure(cfg TunConfigureParams) error
	WritePacket(pkt []byte) error
	Close() error
}

// --- IPv4 & CIDR Helpers ---

func IPv4ToUint32(ipStr string) (uint32, error) {
	b, err := IPv4ToBytes(ipStr)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b[:]), nil
}

func Uint32ToIPv4(u uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(u>>24), byte(u>>16), byte(u>>8), byte(u))
}

type ParsedIPv4CIDR struct {
	IP              string
	IPUint32        uint32
	PrefixLen       int
	MaskUint32      uint32
	NetworkUint32   uint32
	BroadcastUint32 uint32
	SubnetCIDR      string
}

func ParseIPv4CIDR(cidrStr string) (*ParsedIPv4CIDR, error) {
	ipPart, prefixPart, hasSlash := strings.Cut(strings.TrimSpace(cidrStr), "/")
	prefixLen := 24
	if hasSlash {
		var err error
		prefixLen, err = strconv.Atoi(prefixPart)
		if err != nil || prefixLen < 8 || prefixLen > 30 {
			return nil, fmt.Errorf("invalid TUN CIDR prefix %q (expected /8../30)", prefixPart)
		}
	}
	ipU32, err := IPv4ToUint32(ipPart)
	if err != nil {
		return nil, err
	}
	maskU32 := uint32(0xffffffff) << (32 - prefixLen)
	netU32 := ipU32 & maskU32
	bcastU32 := netU32 | ^maskU32
	return &ParsedIPv4CIDR{
		IP:              Uint32ToIPv4(ipU32),
		IPUint32:        ipU32,
		PrefixLen:       prefixLen,
		MaskUint32:      maskU32,
		NetworkUint32:   netU32,
		BroadcastUint32: bcastU32,
		SubnetCIDR:      fmt.Sprintf("%s/%d", Uint32ToIPv4(netU32), prefixLen),
	}, nil
}

func PrefixLenToIPv4Netmask(prefixLen int) (string, error) {
	if prefixLen < 0 || prefixLen > 32 {
		return "", fmt.Errorf("invalid IPv4 prefix length: %d", prefixLen)
	}
	var mask uint32
	if prefixLen > 0 {
		mask = uint32(0xffffffff) << (32 - prefixLen)
	}
	return Uint32ToIPv4(mask), nil
}

func NormalizeIPv4RouteCIDR(cidrOrIP string) (string, error) {
	ipPart, prefixPart, hasSlash := strings.Cut(strings.TrimSpace(cidrOrIP), "/")
	prefixLen := 32
	if hasSlash {
		var err error
		prefixLen, err = strconv.Atoi(prefixPart)
		if err != nil || prefixLen < 0 || prefixLen > 32 {
			return "", fmt.Errorf("invalid route prefix %q in %q", prefixPart, cidrOrIP)
		}
	}
	ipU32, err := IPv4ToUint32(ipPart)
	if err != nil {
		return "", err
	}
	var mask uint32
	if prefixLen > 0 {
		mask = uint32(0xffffffff) << (32 - prefixLen)
	}
	netU32 := ipU32 & mask
	return fmt.Sprintf("%s/%d", Uint32ToIPv4(netU32), prefixLen), nil
}

func SplitCIDRToIPAndMask(cidr string) (networkIP string, prefixLen int, netmask string, err error) {
	norm, err := NormalizeIPv4RouteCIDR(cidr)
	if err != nil {
		return "", 0, "", err
	}
	ipPart, pStr, _ := strings.Cut(norm, "/")
	pLen, _ := strconv.Atoi(pStr)
	mask, err := PrefixLenToIPv4Netmask(pLen)
	return ipPart, pLen, mask, err
}

func LocateWintunDLL(explicitPath string) string {
	archSubdir := "amd64"
	switch runtime.GOARCH {
	case "arm64":
		archSubdir = "arm64"
	case "386":
		archSubdir = "x86"
	}
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	sysRoot := os.Getenv("SystemRoot")

	var candidates []string
	if explicitPath != "" {
		candidates = append(candidates, explicitPath)
	}
	if envP := os.Getenv("WINTUN_DLL_PATH"); envP != "" {
		candidates = append(candidates, envP)
	}
	if exeDir != "" {
		candidates = append(candidates,
			filepath.Join(exeDir, "wintun.dll"),
			filepath.Join(exeDir, "bin", archSubdir, "wintun.dll"),
		)
	}
	if sysRoot != "" {
		candidates = append(candidates, filepath.Join(sysRoot, "System32", "wintun.dll"))
	}

	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			abs, err := filepath.Abs(c)
			if err == nil {
				return abs
			}
			return c
		}
	}
	return ""
}

func ResolveTunRouteTargets(ctx context.Context, specs []string) ([]string, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	tokens, err := expandSpecTokens(specs)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	var ordered []string
	addCIDR := func(c string) {
		if _, exists := seen[c]; !exists {
			seen[c] = struct{}{}
			ordered = append(ordered, c)
		}
	}

	for _, tok := range tokens {
		if strings.Contains(tok, ":") && !strings.Contains(tok, "://") {
			continue
		}
		if strings.Contains(tok, "/") && !strings.Contains(tok, "://") {
			ipCand, _, _ := strings.Cut(tok, "/")
			if ip := net.ParseIP(ipCand); ip != nil && ip.To4() != nil {
				if norm, nerr := NormalizeIPv4RouteCIDR(tok); nerr == nil {
					addCIDR(norm)
				}
				continue
			}
		}
		if ip := net.ParseIP(tok); ip != nil && ip.To4() != nil {
			addCIDR(ip.To4().String() + "/32")
			continue
		}

		domain := tok
		if idx := strings.Index(domain, "://"); idx != -1 {
			domain = domain[idx+3:]
		}
		if idx := strings.IndexByte(domain, '/'); idx != -1 {
			domain = domain[:idx]
		}
		if idx := strings.IndexByte(domain, ':'); idx != -1 {
			domain = domain[:idx]
		}
		domain = strings.ToLower(strings.TrimSpace(domain))
		if domain == "" || strings.HasPrefix(domain, "*.") || strings.HasPrefix(domain, ".") {
			continue
		}
		if ip := net.ParseIP(domain); ip != nil && ip.To4() != nil {
			addCIDR(ip.To4().String() + "/32")
			continue
		}

		lCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, lerr := net.DefaultResolver.LookupIP(lCtx, "ip4", domain)
		cancel()
		if lerr == nil {
			for _, ip := range addrs {
				if v4 := ip.To4(); v4 != nil {
					addCIDR(v4.String() + "/32")
				}
			}
		}
	}
	return ordered, nil
}

// --- Raw IPv4 + UDP Gateway DNS Interception & Synthesis ---

type TunDNSUDPQuery struct {
	SrcIPUint32 uint32
	SrcPort     uint16
	DstIPUint32 uint32
	DstPort     uint16
	DNSPayload  []byte
}

func ExtractTunDNSUDPQuery(pkt []byte, gatewayIPUint32 uint32) *TunDNSUDPQuery {
	if len(pkt) < 40 || pkt[9] != 17 || binary.BigEndian.Uint32(pkt[16:20]) != gatewayIPUint32 {
		return nil
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return nil
	}
	frag := binary.BigEndian.Uint16(pkt[6:8])
	if (frag & 0x3fff) != 0 {
		return nil
	}
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if dstPort != 53 {
		return nil
	}
	srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if udpLen < 20 || ihl+udpLen > len(pkt) {
		return nil
	}
	payload := make([]byte, udpLen-8)
	copy(payload, pkt[ihl+8:ihl+udpLen])
	return &TunDNSUDPQuery{
		SrcIPUint32: binary.BigEndian.Uint32(pkt[12:16]),
		SrcPort:     srcPort,
		DstIPUint32: gatewayIPUint32,
		DstPort:     53,
		DNSPayload:  payload,
	}
}

func computeIPv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func computeIPv4UDPChecksum(srcIP, dstIP uint32, udpSeg []byte) uint16 {
	var sum uint32
	sum += (srcIP >> 16) & 0xffff
	sum += srcIP & 0xffff
	sum += (dstIP >> 16) & 0xffff
	sum += dstIP & 0xffff
	sum += 17
	sum += uint32(len(udpSeg))

	evenLen := len(udpSeg) & ^1
	for i := 0; i < evenLen; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udpSeg[i : i+2]))
	}
	if len(udpSeg)&1 == 1 {
		sum += uint32(udpSeg[len(udpSeg)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	csum := ^uint16(sum)
	if csum == 0 {
		return 0xffff
	}
	return csum
}

func BuildIPv4UDPPacket(srcIP uint32, srcPort uint16, dstIP uint32, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)

	pkt[0] = 0x45
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	id := uint16(tunIPIDCounter.Add(1))
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	pkt[8] = 64
	pkt[9] = 17
	binary.BigEndian.PutUint32(pkt[12:16], srcIP)
	binary.BigEndian.PutUint32(pkt[16:20], dstIP)
	binary.BigEndian.PutUint16(pkt[10:12], computeIPv4HeaderChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	binary.BigEndian.PutUint16(pkt[26:28], computeIPv4UDPChecksum(srcIP, dstIP, pkt[20:]))
	return pkt
}

// --- Exit L3 TUN Gateway & Linux NAT ---

type ExitTunGatewayOptions struct {
	Ifname        string
	CIDR          string
	MTU           int
	Configure     bool
	EnableNAT     bool
	DenyPrivate   bool
	MaxQueueBytes int64
}

type exitTunClient struct {
	gw              *exitTunGatewayImpl
	clientIP        string
	clientIPUint32  uint32
	channelID       uint32
	session         *core.MuxSession
	peerFingerprint string
	closed          atomic.Bool
}

func (c *exitTunClient) ClientIP() string { return c.clientIP }
func (c *exitTunClient) GatewayIP() string { return c.gw.gatewayIP }
func (c *exitTunClient) PrefixLen() int    { return c.gw.prefixLen }
func (c *exitTunClient) MTU() int          { return c.gw.mtu }

func (c *exitTunClient) HandlePacket(pkt []byte) {
	if c.closed.Load() || len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return
	}
	// Anti-spoofing: strictly enforce client source IPv4 matches its leased TUN IP.
	if binary.BigEndian.Uint32(pkt[12:16]) != c.clientIPUint32 {
		return
	}
	if c.gw.denyPrivate.Load() {
		dstU32 := binary.BigEndian.Uint32(pkt[16:20])
		dstIP := net.IPv4(pkt[16], pkt[17], pkt[18], pkt[19])
		if dstU32 == c.gw.gatewayIPUint32 {
			// Allow UDP/53 to the TUN gateway IP for in-tunnel DNS resolution only.
			ihl := int(pkt[0]&0x0f) * 4
			if pkt[9] != 17 || ihl < 20 || len(pkt) < ihl+8 || binary.BigEndian.Uint16(pkt[ihl+2:ihl+4]) != 53 {
				return
			}
		} else if IsPrivateOrInternalIP(dstIP) {
			return
		}
	}
	_ = c.gw.dev.WritePacket(pkt)
}

func (c *exitTunClient) Detach() {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}
	c.gw.mu.Lock()
	if c.gw.clientsByIP[c.clientIPUint32] == c {
		delete(c.gw.clientsByIP, c.clientIPUint32)
	}
	c.gw.mu.Unlock()
}

type exitTunGatewayImpl struct {
	dev             NativeTunDevice
	gatewayIP       string
	gatewayIPUint32 uint32
	prefixLen       int
	subnetCIDR      string
	mtu             int
	minClientU32    uint32
	maxClientU32    uint32
	maxQueueBytes   int64
	denyPrivate     atomic.Bool

	mu          sync.RWMutex
	clientsByIP map[uint32]*exitTunClient
	nextCursor  uint32
	cleanupNAT  func()
	closeOnce   sync.Once
}

func (g *exitTunGatewayImpl) Name() string      { return g.dev.Name() }
func (g *exitTunGatewayImpl) GatewayIP() string { return g.gatewayIP }
func (g *exitTunGatewayImpl) PrefixLen() int    { return g.prefixLen }
func (g *exitTunGatewayImpl) MTU() int          { return g.mtu }
func (g *exitTunGatewayImpl) SetDenyPrivate(v bool) { g.denyPrivate.Store(v) }

func (g *exitTunGatewayImpl) isAssignable(u uint32) bool {
	return u >= g.minClientU32 && u <= g.maxClientU32 && u != g.gatewayIPUint32
}

func (g *exitTunGatewayImpl) AttachClient(sess *core.MuxSession, stream *core.MuxStream, requestedIP string, peer ExitPeerInfo) (ExitTunClientBinding, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	var chosen uint32
	found := false
	if requestedIP != "" {
		if reqU32, err := IPv4ToUint32(requestedIP); err == nil && g.isAssignable(reqU32) {
			existing := g.clientsByIP[reqU32]
			if existing == nil || existing.closed.Load() || (peer.PeerFingerprint != "" && existing.peerFingerprint == peer.PeerFingerprint) {
				if existing != nil {
					existing.closed.Store(true)
				}
				chosen = reqU32
				found = true
			}
		}
	}

	if !found {
		total := g.maxClientU32 - g.minClientU32 + 1
		for i := uint32(0); i < total; i++ {
			cand := g.minClientU32 + ((g.nextCursor - g.minClientU32 + i) % total)
			if !g.isAssignable(cand) {
				continue
			}
			existing := g.clientsByIP[cand]
			if existing == nil || existing.closed.Load() {
				g.nextCursor = g.minClientU32 + ((cand - g.minClientU32 + 1) % total)
				chosen = cand
				found = true
				break
			}
		}
	}
	if !found {
		return nil, fmt.Errorf("TUN subnet %s has no free client IPs available", g.subnetCIDR)
	}

	b := &exitTunClient{
		gw:              g,
		clientIP:        Uint32ToIPv4(chosen),
		clientIPUint32:  chosen,
		channelID:       stream.ID,
		session:         sess,
		peerFingerprint: peer.PeerFingerprint,
	}
	g.clientsByIP[chosen] = b
	stream.OnClose(b.Detach)
	sess.OnClose(b.Detach)
	return b, nil
}

func (g *exitTunGatewayImpl) Close() error {
	var err error
	g.closeOnce.Do(func() {
		g.mu.Lock()
		for _, c := range g.clientsByIP {
			c.closed.Store(true)
		}
		g.clientsByIP = make(map[uint32]*exitTunClient)
		g.mu.Unlock()

		if g.cleanupNAT != nil {
			g.cleanupNAT()
		}
		err = g.dev.Close()
	})
	return err
}

func CreateExitTunGateway(opts ExitTunGatewayOptions) (ExitTunGateway, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("exit TUN gateway requires Linux (/dev/net/tun), current platform is %q", runtime.GOOS)
	}
	if opts.Ifname == "" {
		opts.Ifname = "sp0"
	}
	if opts.CIDR == "" {
		opts.CIDR = "10.99.0.1/24"
	}
	if opts.MTU <= 0 {
		opts.MTU = 1400
	}
	if opts.MaxQueueBytes <= 0 {
		opts.MaxQueueBytes = DefaultMaxTunQueueBytes
	}

	parsed, err := ParseIPv4CIDR(opts.CIDR)
	if err != nil {
		return nil, err
	}
	minClient := parsed.NetworkUint32 + 1
	maxClient := parsed.BroadcastUint32 - 2
	if maxClient <= minClient {
		return nil, fmt.Errorf("TUN subnet %s is too small for client IP pool (use /29 or larger)", opts.CIDR)
	}

	gw := &exitTunGatewayImpl{
		gatewayIP:       parsed.IP,
		gatewayIPUint32: parsed.IPUint32,
		prefixLen:       parsed.PrefixLen,
		subnetCIDR:      parsed.SubnetCIDR,
		mtu:             opts.MTU,
		minClientU32:    minClient,
		maxClientU32:    maxClient,
		maxQueueBytes:   opts.MaxQueueBytes,
		clientsByIP:     make(map[uint32]*exitTunClient),
		nextCursor:      minClient,
	}
	gw.denyPrivate.Store(opts.DenyPrivate)

	dev, err := openNativeTunDevice(opts.Ifname, "", func(pkt []byte) {
		if len(pkt) < 20 || (pkt[0]>>4) != 4 {
			return
		}
		dstU32 := binary.BigEndian.Uint32(pkt[16:20])
		gw.mu.RLock()
		b := gw.clientsByIP[dstU32]
		gw.mu.RUnlock()
		if b == nil || b.closed.Load() || b.session.IsClosed() {
			return
		}
		if b.session.QueuedCarrierBytes() > gw.maxQueueBytes {
			return
		}
		_ = b.session.SendDatagram(b.channelID, pkt)
	})
	if err != nil {
		return nil, err
	}
	gw.dev = dev

	if opts.Configure {
		if err := dev.Configure(TunConfigureParams{
			IP:        gw.gatewayIP,
			PrefixLen: gw.prefixLen,
			MTU:       gw.mtu,
		}); err != nil {
			_ = dev.Close()
			return nil, err
		}
	}
	if opts.EnableNAT {
		cleanup, nerr := setupLinuxExitNAT(gw.subnetCIDR, dev.Name())
		if nerr != nil {
			_ = dev.Close()
			return nil, nerr
		}
		gw.cleanupNAT = cleanup
	}
	return gw, nil
}

var nonSafeIdentRe = regexp.MustCompile(`[^a-zA-Z0-9_]`)

func setupLinuxExitNAT(subnetCIDR, tunName string) (func(), error) {
	if out, err := exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("sysctl ip_forward=1 failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}

	safeIf := nonSafeIdentRe.ReplaceAllString(tunName, "_")
	tableName := "sealpipe_" + safeIf
	nftScript := strings.Join([]string{
		"add table ip " + tableName,
		"flush table ip " + tableName,
		fmt.Sprintf("add chain ip %s postrouting { type nat hook postrouting priority 100 ; }", tableName),
		fmt.Sprintf("add rule ip %s postrouting ip saddr %s ip daddr != %s masquerade", tableName, subnetCIDR, subnetCIDR),
		fmt.Sprintf("add chain ip %s forward { type filter hook forward priority 0 ; }", tableName),
		fmt.Sprintf("add rule ip %s forward iifname %q accept", tableName, tunName),
		fmt.Sprintf("add rule ip %s forward oifname %q accept", tableName, tunName),
	}, "\n") + "\n"

	nftCmd := exec.Command("nft", "-f", "-")
	nftCmd.Stdin = strings.NewReader(nftScript)
	if err := nftCmd.Run(); err == nil {
		return func() {
			_ = exec.Command("nft", "delete", "table", "ip", tableName).Run()
		}, nil
	}

	suffix := safeIf
	if len(suffix) > 14 {
		suffix = suffix[:14]
	}
	natChain := "SEALPIPE_NAT_" + suffix
	fwdChain := "SEALPIPE_FWD_" + suffix
	lockPath := os.Getenv("XTABLES_LOCKFILE")
	if lockPath == "" {
		lockPath = filepath.Join(os.TempDir(), fmt.Sprintf("sealpipe-xtables-%d.lock", os.Getpid()))
	}
	runIpt := func(args ...string) error {
		c := exec.Command("iptables", args...)
		c.Env = append(os.Environ(), "XTABLES_LOCKFILE="+lockPath)
		return c.Run()
	}

	_ = runIpt("-t", "nat", "-N", natChain)
	if err := runIpt("-t", "nat", "-F", natChain); err != nil {
		return nil, fmt.Errorf("iptables nat setup failed: %w", err)
	}
	if err := runIpt("-t", "nat", "-A", natChain, "-s", subnetCIDR, "!", "-d", subnetCIDR, "-j", "MASQUERADE"); err != nil {
		return nil, err
	}
	if runIpt("-t", "nat", "-C", "POSTROUTING", "-j", natChain) != nil {
		if err := runIpt("-t", "nat", "-A", "POSTROUTING", "-j", natChain); err != nil {
			return nil, err
		}
	}

	_ = runIpt("-N", fwdChain)
	_ = runIpt("-F", fwdChain)
	_ = runIpt("-A", fwdChain, "-i", tunName, "-j", "ACCEPT")
	_ = runIpt("-A", fwdChain, "-o", tunName, "-j", "ACCEPT")
	if runIpt("-C", "FORWARD", "-j", fwdChain) != nil {
		_ = runIpt("-I", "FORWARD", "1", "-j", fwdChain)
	}

	return func() {
		_ = runIpt("-t", "nat", "-D", "POSTROUTING", "-j", natChain)
		_ = runIpt("-t", "nat", "-F", natChain)
		_ = runIpt("-t", "nat", "-X", natChain)
		_ = runIpt("-D", "FORWARD", "-j", fwdChain)
		_ = runIpt("-F", fwdChain)
		_ = runIpt("-X", fwdChain)
	}, nil
}

// --- Cross-Platform Gateway Discovery, Route Controller, and OS DNS ---

type PhysicalGateway struct {
	Via    string
	Dev    string
	Metric int
}

var (
	darwinRouteGWRe  = regexp.MustCompile(`(?m)^\s*gateway:\s*(\S+)`)
	darwinRouteDevRe = regexp.MustCompile(`(?m)^\s*interface:\s*(\S+)`)
	linuxViaRe       = regexp.MustCompile(`\bvia\s+(\S+)`)
	linuxDevRe       = regexp.MustCompile(`\bdev\s+(\S+)`)
	winIfRowRe       = regexp.MustCompile(`^(\d+)\s+\d+\s+\d+\s+`)
)

func ParseDarwinRouteGetGateway(stdout, tunName string) *PhysicalGateway {
	dm := darwinRouteDevRe.FindStringSubmatch(stdout)
	if len(dm) != 2 || dm[1] == tunName {
		return nil
	}
	via := ""
	if gm := darwinRouteGWRe.FindStringSubmatch(stdout); len(gm) == 2 {
		if ip := net.ParseIP(gm[1]); ip != nil && ip.To4() != nil {
			via = ip.To4().String()
		}
	}
	return &PhysicalGateway{Via: via, Dev: dm[1]}
}

func ParseWindowsRoutePrintGateway(stdout, excludeIfIP string) *PhysicalGateway {
	var best *PhysicalGateway
	for _, rawLine := range strings.Split(stdout, "\n") {
		parts := strings.Fields(strings.TrimSpace(rawLine))
		if len(parts) >= 5 && parts[0] == "0.0.0.0" && parts[1] == "0.0.0.0" {
			metric, err := strconv.Atoi(parts[len(parts)-1])
			if err != nil {
				continue
			}
			ifIP := parts[len(parts)-2]
			gw := strings.Join(parts[2:len(parts)-2], " ")
			gwIP := net.ParseIP(gw)
			parsedIfIP := net.ParseIP(ifIP)
			if gwIP != nil && gwIP.To4() != nil && parsedIfIP != nil && parsedIfIP.To4() != nil && ifIP != excludeIfIP {
				if best == nil || metric < best.Metric {
					best = &PhysicalGateway{Via: gwIP.To4().String(), Dev: ifIP, Metric: metric}
				}
			}
		}
	}
	return best
}

func detectPhysicalGateway(probeIP, tunName string) *PhysicalGateway {
	switch runtime.GOOS {
	case "darwin":
		target := "default"
		if probeIP != "" && !strings.HasPrefix(probeIP, "127.") {
			target = probeIP
		}
		if out, err := exec.Command("route", "-n", "get", target).Output(); err == nil {
			if p := ParseDarwinRouteGetGateway(string(out), tunName); p != nil {
				return p
			}
		}
		if target != "default" {
			if out, err := exec.Command("route", "-n", "get", "default").Output(); err == nil {
				return ParseDarwinRouteGetGateway(string(out), tunName)
			}
		}
		return nil

	case "windows":
		if out, err := exec.Command("route", "print", "-4", "0.0.0.0").Output(); err == nil {
			return ParseWindowsRoutePrintGateway(string(out), "")
		}
		return nil

	default:
		if probeIP != "" && !strings.HasPrefix(probeIP, "127.") {
			if out, err := exec.Command("ip", "-4", "route", "get", probeIP).Output(); err == nil {
				s := string(out)
				dm := linuxDevRe.FindStringSubmatch(s)
				if len(dm) == 2 && dm[1] != tunName {
					via := ""
					if vm := linuxViaRe.FindStringSubmatch(s); len(vm) == 2 {
						via = vm[1]
					}
					return &PhysicalGateway{Via: via, Dev: dm[1]}
				}
			}
		}
		if out, err := exec.Command("ip", "-4", "route", "show", "default").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				dm := linuxDevRe.FindStringSubmatch(line)
				if len(dm) == 2 && dm[1] != tunName {
					via := ""
					if vm := linuxViaRe.FindStringSubmatch(line); len(vm) == 2 {
						via = vm[1]
					}
					return &PhysicalGateway{Via: via, Dev: dm[1]}
				}
			}
		}
		return nil
	}
}

func discoverPhysicalDNSUpstream(physDev string) string {
	switch runtime.GOOS {
	case "windows":
		if out, err := exec.Command("netsh", "interface", "ipv4", "show", "dnsservers").Output(); err == nil {
			re := regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
			for _, m := range re.FindAllString(string(out), -1) {
				if ip := net.ParseIP(m); ip != nil && ip.To4() != nil && !strings.HasPrefix(m, "127.") && !strings.HasPrefix(m, "169.254.") {
					return m + ":53"
				}
			}
		}
		return ""

	case "darwin":
		if out, err := exec.Command("scutil", "--dns").Output(); err == nil {
			re := regexp.MustCompile(`nameserver\[\d+\]\s*:\s*(\S+)`)
			for _, m := range re.FindAllStringSubmatch(string(out), -1) {
				if len(m) == 2 {
					if ip := net.ParseIP(m[1]); ip != nil && ip.To4() != nil && !strings.HasPrefix(m[1], "127.") {
						return m[1] + ":53"
					}
				}
			}
		}
	case "linux":
		if physDev != "" {
			if out, err := exec.Command("resolvectl", "dns", physDev).Output(); err == nil {
				text := string(out)
				if _, after, ok := strings.Cut(text, ":"); ok {
					text = after
				}
				for _, tok := range strings.Fields(text) {
					clean, _, _ := strings.Cut(tok, "%")
					if ip := net.ParseIP(clean); ip != nil && ip.To4() != nil && !strings.HasPrefix(clean, "127.") {
						return clean + ":53"
					}
				}
			}
		}
	}

	if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, raw := range strings.Split(string(data), "\n") {
			line, _, _ := strings.Cut(raw, "#")
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) >= 2 && fields[0] == "nameserver" {
				if ip := net.ParseIP(fields[1]); ip != nil && ip.To4() != nil && !strings.HasPrefix(fields[1], "127.") {
					return fields[1] + ":53"
				}
			}
		}
	}
	return ""
}

type TunRouteController interface {
	AddBypassIPs(ipv4List []string)
	AddTunnelIPs(ipv4List []string)
	Cleanup()
}

func runIPBatch(lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	for _, line := range lines {
		if strings.ContainsAny(line, "\r\n") {
			return errors.New("ip -batch line contains invalid newline character")
		}
	}
	cmd := exec.Command("ip", "-4", "-batch", "-")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ip -batch route update failed: %s (%w)", strings.TrimSpace(stderr.String()), err)
	}
	return nil
}

func resolveWindowsInterfaceIndex(tunName string, runCmd CmdRunner) string {
	res := runCmd("netsh", "interface", "ipv4", "show", "interfaces")
	if res.Status != 0 {
		return ""
	}
	multiSpace := regexp.MustCompile(`\s{2,}`)
	for _, rawLine := range strings.Split(res.Stdout, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		m := winIfRowRe.FindStringSubmatch(trimmed)
		if len(m) != 2 {
			continue
		}
		rest := trimmed[len(m[0]):]
		cols := multiSpace.Split(rest, -1)
		if len(cols) > 0 && strings.EqualFold(strings.TrimSpace(cols[len(cols)-1]), tunName) {
			return m[1]
		}
	}
	return ""
}

type genericRouteController struct {
	mu              sync.Mutex
	addBypassSingle func(ip string) []string
	addTunSingle    func(ip string) []string
	execDel         func(args []string)
	staticProtected map[string]struct{}
	protectedNets   []*net.IPNet
	dynamicOrder    []string
	dynamicMap      map[string][]string
	delStatic       [][]string
	defaultRoute    bool
	gatewayIP       string
	entryIP         string
	physVia         string
}

func (c *genericRouteController) addProtectedCIDR(cidr string) {
	c.staticProtected[cidr] = struct{}{}
	if _, n, err := net.ParseCIDR(cidr); err == nil && n != nil {
		c.protectedNets = append(c.protectedNets, n)
	}
}

func isSafeDynamicRouteIPv4(raw, entryIP, gatewayIP, physVia string, protectedNets []*net.IPNet) (string, bool) {
	parsed := net.ParseIP(strings.TrimSpace(raw))
	if parsed == nil {
		return "", false
	}
	v4 := parsed.To4()
	if v4 == nil {
		return "", false
	}
	if IsPrivateOrInternalIP(v4) {
		return "", false
	}
	canon := v4.String()
	if canon == entryIP || canon == gatewayIP || (physVia != "" && canon == physVia) {
		return "", false
	}
	for _, n := range protectedNets {
		if n.Contains(v4) {
			return "", false
		}
	}
	return canon, true
}

func (c *genericRouteController) evictLocked() {
	for len(c.dynamicMap) >= maxDynamicTunRoutes && len(c.dynamicOrder) > 0 {
		oldest := c.dynamicOrder[0]
		c.dynamicOrder = c.dynamicOrder[1:]
		if delArgs, ok := c.dynamicMap[oldest]; ok {
			delete(c.dynamicMap, oldest)
			c.execDel(delArgs)
		}
	}
}

func (c *genericRouteController) AddBypassIPs(ipv4List []string) {
	if c.addBypassSingle == nil || len(ipv4List) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, rawIP := range ipv4List {
		ip, ok := isSafeDynamicRouteIPv4(rawIP, c.entryIP, c.gatewayIP, c.physVia, c.protectedNets)
		if !ok {
			continue
		}
		cidr := ip + "/32"
		if _, prot := c.staticProtected[cidr]; prot {
			continue
		}
		if _, exists := c.dynamicMap[cidr]; exists {
			continue
		}
		c.evictLocked()
		if del := c.addBypassSingle(ip); len(del) > 0 {
			c.dynamicMap[cidr] = del
			c.dynamicOrder = append(c.dynamicOrder, cidr)
		}
	}
}

func (c *genericRouteController) AddTunnelIPs(ipv4List []string) {
	if c.defaultRoute || c.gatewayIP == "" || c.addTunSingle == nil || len(ipv4List) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, rawIP := range ipv4List {
		ip, ok := isSafeDynamicRouteIPv4(rawIP, c.entryIP, c.gatewayIP, c.physVia, c.protectedNets)
		if !ok {
			continue
		}
		cidr := ip + "/32"
		if _, prot := c.staticProtected[cidr]; prot {
			continue
		}
		if _, exists := c.dynamicMap[cidr]; exists {
			continue
		}
		c.evictLocked()
		if del := c.addTunSingle(ip); len(del) > 0 {
			c.dynamicMap[cidr] = del
			c.dynamicOrder = append(c.dynamicOrder, cidr)
		}
	}
}

func (c *genericRouteController) Cleanup() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.dynamicOrder) - 1; i >= 0; i-- {
		k := c.dynamicOrder[i]
		if del, ok := c.dynamicMap[k]; ok {
			c.execDel(del)
		}
	}
	c.dynamicOrder = nil
	c.dynamicMap = make(map[string][]string)

	for i := len(c.delStatic) - 1; i >= 0; i-- {
		c.execDel(c.delStatic[i])
	}
	c.delStatic = nil
}

func InstallWindowsClientTunRoutes(
	tunName, gatewayIP, entryIP string,
	phys *PhysicalGateway,
	defaultRoute bool,
	excludeCIDRs, includeCIDRs []string,
	runCmd CmdRunner,
) TunRouteController {
	if runCmd == nil {
		runCmd = defaultCmdRunner
	}
	ifIdx := resolveWindowsInterfaceIndex(tunName, runCmd)
	rc := &genericRouteController{
		staticProtected: make(map[string]struct{}),
		dynamicMap:      make(map[string][]string),
		defaultRoute:    defaultRoute,
		gatewayIP:       gatewayIP,
		entryIP:         entryIP,
		execDel: func(args []string) {
			runCmd("route", args...)
		},
	}

	addBypassCIDR := func(cidr string) {
		if phys == nil || phys.Via == "" {
			return
		}
		netIP, _, mask, err := SplitCIDRToIPAndMask(cidr)
		if err != nil {
			return
		}
		norm, _ := NormalizeIPv4RouteCIDR(cidr)
		rc.staticProtected[norm] = struct{}{}
		runCmd("route", "delete", netIP, "mask", mask)
		runCmd("route", "add", netIP, "mask", mask, phys.Via, "metric", "1")
		rc.delStatic = append(rc.delStatic, []string{"delete", netIP, "mask", mask, phys.Via})
	}
	addTunCIDR := func(cidr string) {
		if gatewayIP == "" {
			return
		}
		netIP, _, mask, err := SplitCIDRToIPAndMask(cidr)
		if err != nil {
			return
		}
		norm, _ := NormalizeIPv4RouteCIDR(cidr)
		rc.staticProtected[norm] = struct{}{}
		args := []string{"add", netIP, "mask", mask, gatewayIP, "metric", "2"}
		if ifIdx != "" {
			args = append(args, "IF", ifIdx)
		}
		runCmd("route", args...)
		rc.delStatic = append(rc.delStatic, []string{"delete", netIP, "mask", mask, gatewayIP})
	}

	if defaultRoute && entryIP != "" && !strings.HasPrefix(entryIP, "127.") {
		addBypassCIDR(entryIP + "/32")
	}
	for _, c := range excludeCIDRs {
		if defaultRoute && entryIP != "" && c == entryIP+"/32" {
			continue
		}
		addBypassCIDR(c)
	}
	if defaultRoute && gatewayIP != "" {
		r1 := []string{"add", "0.0.0.0", "mask", "128.0.0.0", gatewayIP, "metric", "2"}
		r2 := []string{"add", "128.0.0.0", "mask", "128.0.0.0", gatewayIP, "metric", "2"}
		if ifIdx != "" {
			r1 = append(r1, "IF", ifIdx)
			r2 = append(r2, "IF", ifIdx)
		}
		runCmd("route", r1...)
		runCmd("route", r2...)
		rc.delStatic = append(rc.delStatic,
			[]string{"delete", "0.0.0.0", "mask", "128.0.0.0", gatewayIP},
			[]string{"delete", "128.0.0.0", "mask", "128.0.0.0", gatewayIP},
		)
	}
	for _, c := range includeCIDRs {
		addTunCIDR(c)
	}

	rc.addBypassSingle = func(ip string) []string {
		if phys == nil || phys.Via == "" {
			return nil
		}
		runCmd("route", "add", ip, "mask", "255.255.255.255", phys.Via, "metric", "1")
		return []string{"delete", ip, "mask", "255.255.255.255", phys.Via}
	}
	rc.addTunSingle = func(ip string) []string {
		args := []string{"add", ip, "mask", "255.255.255.255", gatewayIP, "metric", "2"}
		if ifIdx != "" {
			args = append(args, "IF", ifIdx)
		}
		runCmd("route", args...)
		return []string{"delete", ip, "mask", "255.255.255.255", gatewayIP}
	}
	return rc
}

func InstallDarwinClientTunRoutes(
	tunName, gatewayIP, entryIP string,
	phys *PhysicalGateway,
	defaultRoute bool,
	excludeCIDRs, includeCIDRs []string,
	runCmd CmdRunner,
) TunRouteController {
	if runCmd == nil {
		runCmd = defaultCmdRunner
	}
	rc := &genericRouteController{
		staticProtected: make(map[string]struct{}),
		dynamicMap:      make(map[string][]string),
		defaultRoute:    defaultRoute,
		gatewayIP:       gatewayIP,
		entryIP:         entryIP,
		execDel: func(args []string) {
			runCmd("route", args...)
		},
	}

	addBypassCIDR := func(cidr string) {
		if phys == nil || phys.Via == "" {
			return
		}
		norm, err := NormalizeIPv4RouteCIDR(cidr)
		if err != nil {
			return
		}
		rc.staticProtected[norm] = struct{}{}
		flag := "-net"
		target := norm
		if strings.HasSuffix(norm, "/32") {
			flag = "-host"
			target = strings.TrimSuffix(norm, "/32")
		}
		runCmd("route", "-n", "delete", flag, target)
		runCmd("route", "-n", "add", flag, target, phys.Via)
		rc.delStatic = append(rc.delStatic, []string{"-n", "delete", flag, target, phys.Via})
	}
	addTunCIDR := func(cidr string) {
		norm, err := NormalizeIPv4RouteCIDR(cidr)
		if err != nil {
			return
		}
		rc.staticProtected[norm] = struct{}{}
		flag := "-net"
		target := norm
		if strings.HasSuffix(norm, "/32") {
			flag = "-host"
			target = strings.TrimSuffix(norm, "/32")
		}
		runCmd("route", "-n", "delete", flag, target)
		if gatewayIP != "" {
			runCmd("route", "-n", "add", flag, target, gatewayIP)
			rc.delStatic = append(rc.delStatic, []string{"-n", "delete", flag, target, gatewayIP})
		} else {
			runCmd("route", "-n", "add", flag, target, "-interface", tunName)
			rc.delStatic = append(rc.delStatic, []string{"-n", "delete", flag, target, "-interface", tunName})
		}
	}

	if defaultRoute && entryIP != "" && !strings.HasPrefix(entryIP, "127.") {
		addBypassCIDR(entryIP + "/32")
	}
	for _, c := range excludeCIDRs {
		if defaultRoute && entryIP != "" && c == entryIP+"/32" {
			continue
		}
		addBypassCIDR(c)
	}
	if defaultRoute && gatewayIP != "" {
		runCmd("route", "-n", "add", "-net", "0.0.0.0/1", gatewayIP)
		runCmd("route", "-n", "add", "-net", "128.0.0.0/1", gatewayIP)
		rc.delStatic = append(rc.delStatic,
			[]string{"-n", "delete", "-net", "0.0.0.0/1", gatewayIP},
			[]string{"-n", "delete", "-net", "128.0.0.0/1", gatewayIP},
		)
	}
	for _, c := range includeCIDRs {
		addTunCIDR(c)
	}

	rc.addBypassSingle = func(ip string) []string {
		if phys == nil || phys.Via == "" {
			return nil
		}
		runCmd("route", "-n", "add", "-host", ip, phys.Via)
		return []string{"-n", "delete", "-host", ip, phys.Via}
	}
	rc.addTunSingle = func(ip string) []string {
		runCmd("route", "-n", "add", "-host", ip, gatewayIP)
		return []string{"-n", "delete", "-host", ip, gatewayIP}
	}
	return rc
}

func installClientTunRoutes(
	ctx context.Context,
	tunName, gatewayIP, entryEndpoint string,
	defaultRoute bool,
	excludeCIDRs, includeCIDRs []string,
) (TunRouteController, error) {
	entryIP := ""
	if entryEndpoint != "" {
		if ep, err := core.ParseEndpoint(entryEndpoint, ""); err == nil && ep.Host != "" {
			if ip := net.ParseIP(ep.Host); ip != nil && ip.To4() != nil {
				entryIP = ip.To4().String()
			} else {
				lCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				addrs, lerr := net.DefaultResolver.LookupIP(lCtx, "ip4", ep.Host)
				cancel()
				if lerr == nil && len(addrs) > 0 {
					entryIP = addrs[0].To4().String()
				}
			}
		}
	}

	probeTarget := entryIP
	if probeTarget == "" && len(excludeCIDRs) > 0 {
		probeTarget, _, _ = strings.Cut(excludeCIDRs[0], "/")
	}
	var phys *PhysicalGateway
	if defaultRoute || len(excludeCIDRs) > 0 {
		phys = detectPhysicalGateway(probeTarget, tunName)
	}

	switch runtime.GOOS {
	case "darwin":
		return InstallDarwinClientTunRoutes(tunName, gatewayIP, entryIP, phys, defaultRoute, excludeCIDRs, includeCIDRs, nil), nil
	case "windows":
		return InstallWindowsClientTunRoutes(tunName, gatewayIP, entryIP, phys, defaultRoute, excludeCIDRs, includeCIDRs, nil), nil
	}

	if gatewayIP != "" {
		u, uerr := IPv4ToUint32(gatewayIP)
		if uerr != nil {
			return nil, fmt.Errorf("invalid TUN gateway IP: %w", uerr)
		}
		gatewayIP = Uint32ToIPv4(u)
	}
	physVia := ""
	if phys != nil {
		physVia = phys.Via
	}
	rc := &genericRouteController{
		staticProtected: make(map[string]struct{}),
		dynamicMap:      make(map[string][]string),
		defaultRoute:    defaultRoute,
		gatewayIP:       gatewayIP,
		entryIP:         entryIP,
		physVia:         physVia,
		execDel: func(args []string) {
			all := append([]string{"-4"}, args...)
			_ = exec.Command("ip", all...).Run()
		},
	}

	var addBatch []string
	addPhysBypass := func(cidr string) {
		if phys == nil || phys.Dev == "" {
			return
		}
		rc.addProtectedCIDR(cidr)
		if phys.Via != "" {
			addBatch = append(addBatch, fmt.Sprintf("route replace %s via %s dev %s proto %s", cidr, phys.Via, phys.Dev, tunRouteProto))
			rc.delStatic = append(rc.delStatic, []string{"route", "del", cidr, "via", phys.Via, "dev", phys.Dev, "proto", tunRouteProto})
		} else {
			addBatch = append(addBatch, fmt.Sprintf("route replace %s dev %s proto %s", cidr, phys.Dev, tunRouteProto))
			rc.delStatic = append(rc.delStatic, []string{"route", "del", cidr, "dev", phys.Dev, "proto", tunRouteProto})
		}
	}

	if defaultRoute && entryIP != "" && !strings.HasPrefix(entryIP, "127.") {
		addPhysBypass(entryIP + "/32")
	}
	for _, c := range excludeCIDRs {
		if defaultRoute && entryIP != "" && c == entryIP+"/32" {
			continue
		}
		addPhysBypass(c)
	}
	if defaultRoute && gatewayIP != "" {
		addBatch = append(addBatch,
			fmt.Sprintf("route replace 0.0.0.0/1 via %s dev %s proto %s", gatewayIP, tunName, tunRouteProto),
			fmt.Sprintf("route replace 128.0.0.0/1 via %s dev %s proto %s", gatewayIP, tunName, tunRouteProto),
		)
		rc.delStatic = append(rc.delStatic,
			[]string{"route", "del", "0.0.0.0/1", "dev", tunName, "proto", tunRouteProto},
			[]string{"route", "del", "128.0.0.0/1", "dev", tunName, "proto", tunRouteProto},
		)
	}
	if gatewayIP != "" {
		for _, c := range includeCIDRs {
			rc.addProtectedCIDR(c)
			addBatch = append(addBatch, fmt.Sprintf("route replace %s via %s dev %s proto %s", c, gatewayIP, tunName, tunRouteProto))
			rc.delStatic = append(rc.delStatic, []string{"route", "del", c, "dev", tunName, "proto", tunRouteProto})
		}
	}

	if err := runIPBatch(addBatch); err != nil {
		return nil, err
	}

	rc.addBypassSingle = func(ip string) []string {
		if phys == nil || phys.Dev == "" {
			return nil
		}
		cidr := ip + "/32"
		if phys.Via != "" {
			_ = runIPBatch([]string{fmt.Sprintf("route replace %s via %s dev %s proto %s", cidr, phys.Via, phys.Dev, tunRouteProto)})
			return []string{"route", "del", cidr, "via", phys.Via, "dev", phys.Dev, "proto", tunRouteProto}
		}
		_ = runIPBatch([]string{fmt.Sprintf("route replace %s dev %s proto %s", cidr, phys.Dev, tunRouteProto)})
		return []string{"route", "del", cidr, "dev", phys.Dev, "proto", tunRouteProto}
	}
	rc.addTunSingle = func(ip string) []string {
		cidr := ip + "/32"
		_ = runIPBatch([]string{fmt.Sprintf("route replace %s via %s dev %s proto %s", cidr, gatewayIP, tunName, tunRouteProto)})
		return []string{"route", "del", cidr, "dev", tunName, "proto", tunRouteProto}
	}
	return rc, nil
}

func isInInitNetNamespace() bool {
	selfNS, err1 := os.Readlink("/proc/self/ns/net")
	initNS, err2 := os.Readlink("/proc/1/ns/net")
	return err1 == nil && err2 == nil && selfNS == initNS
}

func setupTunSystemDNS(tunName, gatewayIP string, defaultRoute bool, tunnelDomainRules *DomainRuleSet) func() {
	hasSelective := tunnelDomainRules != nil && !tunnelDomainRules.IsEmpty()
	if !defaultRoute && !hasSelective {
		return func() {}
	}
	if u, uerr := IPv4ToUint32(gatewayIP); uerr != nil {
		return func() {}
	} else {
		gatewayIP = Uint32ToIPv4(u)
	}

	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("netsh", "interface", "ipv4", "set", "interface", tunName, "metric=1").Run()
		_ = exec.Command("netsh", "interface", "ipv4", "set", "dnsservers", "name="+tunName, "static", gatewayIP, "primary", "validate=no").Run()
		_ = exec.Command("ipconfig", "/flushdns").Run()
		return func() {
			_ = exec.Command("netsh", "interface", "ipv4", "set", "dnsservers", "name="+tunName, "dhcp").Run()
			_ = exec.Command("ipconfig", "/flushdns").Run()
		}

	case "darwin":
		svc := DetectMacOSPrimaryNetworkService(nil)
		prevOut, _ := exec.Command("networksetup", "-getdnsservers", svc).Output()
		var prevServers []string
		if !strings.Contains(strings.ToLower(string(prevOut)), "aren't any dns servers") {
			for _, l := range strings.Split(string(prevOut), "\n") {
				t := strings.TrimSpace(l)
				if net.ParseIP(t) != nil {
					prevServers = append(prevServers, t)
				}
			}
		}
		if len(prevServers) == 0 {
			prevServers = []string{"Empty"}
		}
		if exec.Command("networksetup", "-setdnsservers", svc, gatewayIP).Run() != nil {
			return func() {}
		}
		_ = exec.Command("dscacheutil", "-flushcache").Run()
		_ = exec.Command("killall", "-HUP", "mDNSResponder").Run()
		return func() {
			args := append([]string{"-setdnsservers", svc}, prevServers...)
			_ = exec.Command("networksetup", args...).Run()
			_ = exec.Command("dscacheutil", "-flushcache").Run()
			_ = exec.Command("killall", "-HUP", "mDNSResponder").Run()
		}

	case "linux":
		if !isInInitNetNamespace() {
			return func() {}
		}
		rctl := func(args ...string) error {
			all := append([]string{"--no-ask-password"}, args...)
			return exec.Command("resolvectl", all...).Run()
		}
		if rctl("status") == nil && rctl("dns", tunName, gatewayIP) == nil {
			defStr := "no"
			if defaultRoute {
				defStr = "yes"
			}
			_ = rctl("default-route", tunName, defStr)
			if defaultRoute || (tunnelDomainRules != nil && len(tunnelDomainRules.Exact) > 32) {
				_ = rctl("domain", tunName, "~.")
			} else if tunnelDomainRules != nil && len(tunnelDomainRules.Exact) > 0 {
				doms := []string{"domain", tunName}
				for d := range tunnelDomainRules.Exact {
					doms = append(doms, "~"+d)
				}
				_ = rctl(doms...)
			}
			_ = rctl("flush-caches")
			return func() {
				_ = rctl("revert", tunName)
				_ = rctl("flush-caches")
			}
		}

		const resolvPath = "/etc/resolv.conf"
		if st, err := os.Lstat(resolvPath); err == nil && st.Mode().IsRegular() {
			if orig, rerr := os.ReadFile(resolvPath); rerr == nil {
				content := fmt.Sprintf("# Managed by sealpipe-proxy (%s)\nnameserver %s\noptions edns0 timeout:2 attempts:2\n", tunName, gatewayIP)
				if os.WriteFile(resolvPath, []byte(content), 0o644) == nil {
					return func() {
						_ = os.WriteFile(resolvPath, orig, 0o644)
					}
				}
			}
		}
	}
	return func() {}
}

// --- Client Local L3 TUN Session Manager ---

type LocalTunInfo struct {
	Ifname    string
	ClientIP  string
	GatewayIP string
	PrefixLen int
	MTU       int
	DNSServer string
}

type LocalTunOptions struct {
	Ifname            string
	CIDR              string
	MTU               int
	Configure         bool
	DefaultRoute      bool
	Routes            []string
	Exclude           []string
	EnableDNS         bool
	SystemDNS         bool
	DNSUpstream       string
	DNSDirectUpstream string
	DNSNoAAAA         bool
	DoHTLSCA          string
	DoHTLSInsecure    bool
	WintunDLL         string
	Key               *core.Identity
	Mode              string
	Pool              *MuxCircuitPool
	Hops              []HopConfig
	Exit              HopConfig
	HandshakeTimeout  time.Duration
	MaxQueueBytes     int64
	TLSCA             string
	TLSServerName     string
	TLSInsecure       bool
	OnConnect         func(LocalTunInfo)
	OnError           func(error)
}

type LocalTun struct {
	Info      LocalTunInfo
	closeFn   func() error
	closeOnce sync.Once
}

func (t *LocalTun) Close() error {
	var err error
	t.closeOnce.Do(func() {
		if t.closeFn != nil {
			err = t.closeFn()
		}
	})
	return err
}

func StartLocalTun(ctx context.Context, opts LocalTunOptions) (*LocalTun, error) {
	if opts.Mode == "" {
		opts.Mode = "onion"
	}
	if _, err := GetMode(opts.Mode); err != nil {
		return nil, err
	}
	if opts.Ifname == "" {
		opts.Ifname = "sp0"
	}
	if opts.DNSUpstream == "" {
		opts.DNSUpstream = "1.1.1.1:53"
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 10 * time.Second
	}
	if opts.MaxQueueBytes <= 0 {
		opts.MaxQueueBytes = DefaultMaxTunQueueBytes
	}

	entrySpec := opts.Exit.Endpoint
	if len(opts.Hops) > 0 {
		entrySpec = opts.Hops[0].Endpoint
	}
	baseExclude := append([]string(nil), opts.Exclude...)
	if opts.DefaultRoute && entrySpec != "" {
		if ep, err := core.ParseEndpoint(entrySpec, ""); err == nil && ep.Host != "" && net.ParseIP(ep.Host) == nil && ep.Host != "localhost" {
			already := false
			for _, x := range baseExclude {
				if x == ep.Host {
					already = true
					break
				}
			}
			if !already {
				baseExclude = append(baseExclude, ep.Host)
			}
		}
	}

	excludeDomainRules, err := CompileDomainRules(baseExclude)
	if err != nil {
		return nil, err
	}
	includeDomainRules, err := CompileDomainRules(opts.Routes)
	if err != nil {
		return nil, err
	}

	effectiveDirectDNS := opts.DNSDirectUpstream
	if opts.EnableDNS && effectiveDirectDNS == "" && !excludeDomainRules.IsEmpty() {
		prePhys := detectPhysicalGateway("", opts.Ifname)
		physDev := ""
		if prePhys != nil {
			physDev = prePhys.Dev
		}
		effectiveDirectDNS = discoverPhysicalDNSUpstream(physDev)
	}

	excludeCIDRs, err := ResolveTunRouteTargets(ctx, baseExclude)
	if err != nil {
		return nil, err
	}
	if opts.DefaultRoute && effectiveDirectDNS != "" && !strings.HasPrefix(strings.ToLower(effectiveDirectDNS), "https://") {
		dh := strings.TrimPrefix(strings.TrimPrefix(effectiveDirectDNS, "udp://"), "tcp://")
		dh, _, _ = strings.Cut(dh, ":")
		if ip := net.ParseIP(dh); ip != nil && ip.To4() != nil && !strings.HasPrefix(dh, "127.") {
			excludeCIDRs = append(excludeCIDRs, ip.To4().String()+"/32")
		}
	}

	includeCIDRs, err := ResolveTunRouteTargets(ctx, opts.Routes)
	if err != nil {
		return nil, err
	}

	requestedIP := ""
	staticPrefix := 0
	if opts.CIDR != "" {
		parsed, cerr := ParseIPv4CIDR(opts.CIDR)
		if cerr != nil {
			return nil, cerr
		}
		requestedIP = parsed.IP
		staticPrefix = parsed.PrefixLen
	}

	muxPool := opts.Pool
	ownsPool := false
	if muxPool == nil {
		muxPool, err = NewMuxCircuitPool(PoolOptions{
			Key:              opts.Key,
			Mode:             opts.Mode,
			Hops:             opts.Hops,
			Exit:             opts.Exit,
			PoolSize:         1,
			HandshakeTimeout: opts.HandshakeTimeout,
			TLSCA:            opts.TLSCA,
			TLSServerName:    opts.TLSServerName,
			TLSInsecure:      opts.TLSInsecure,
		})
		if err != nil {
			return nil, err
		}
		ownsPool = true
	}

	var stateMu sync.RWMutex
	var activeCh *TunChannel
	var routeCtrl TunRouteController
	var cleanupSysDNS func()
	var gatewayIPU32 atomic.Uint32
	var currentEffMTU atomic.Int32
	if opts.MTU > 0 {
		currentEffMTU.Store(int32(opts.MTU))
	} else {
		currentEffMTU.Store(1400)
	}
	var closed atomic.Bool
	var rotating atomic.Bool
	configuredOnce := false
	lastConfigIP := ""
	lastConfigMTU := 0

	var tunDNS *DNSResolver
	if opts.EnableDNS {
		tunDNS, err = NewDNSResolver(DNSResolverOptions{
			Pool:           muxPool,
			Upstream:       opts.DNSUpstream,
			DirectUpstream: effectiveDirectDNS,
			DirectRules:    excludeDomainRules,
			TunnelRules:    includeDomainRules,
			NoAAAA:         opts.DNSNoAAAA,
			DoHTLSCA:       opts.DoHTLSCA,
			DoHTLSInsecure: opts.DoHTLSInsecure,
			OnResolved: func(ev DNSResolvedHookEvent) {
				stateMu.RLock()
				rc := routeCtrl
				stateMu.RUnlock()
				if rc == nil || len(ev.IPv4Addresses) == 0 {
					return
				}
				if ev.Action == "direct" {
					rc.AddBypassIPs(ev.IPv4Addresses)
				} else if ev.Action == "tunnel-route" {
					rc.AddTunnelIPs(ev.IPv4Addresses)
				}
			},
			OnError: opts.OnError,
		})
		if err != nil {
			if ownsPool {
				muxPool.Close()
			}
			return nil, err
		}
	}

	var dev NativeTunDevice
	tunDNSSem := make(chan struct{}, 128)
	dev, err = openNativeTunDevice(opts.Ifname, opts.WintunDLL, func(pkt []byte) {
		if closed.Load() || len(pkt) < 20 || (pkt[0]>>4) != 4 {
			return
		}
		gwU32 := gatewayIPU32.Load()
		if tunDNS != nil && gwU32 != 0 {
			if dnsReq := ExtractTunDNSUDPQuery(pkt, gwU32); dnsReq != nil {
				select {
				case tunDNSSem <- struct{}{}:
				default:
					return
				}
				go func(q *TunDNSUDPQuery) {
					defer func() { <-tunDNSSem }()
					if closed.Load() {
						return
					}
					respPayload := tunDNS.ResolvePacket(context.Background(), q.DNSPayload)
					maxUDPPayload := int(currentEffMTU.Load()) - 28
					if maxUDPPayload < 512 {
						maxUDPPayload = 512
					}
					if len(respPayload) > maxUDPPayload {
						respPayload = BuildTruncatedResponse(q.DNSPayload)
					}
					replyIP := BuildIPv4UDPPacket(q.DstIPUint32, q.DstPort, q.SrcIPUint32, q.SrcPort, respPayload)
					_ = dev.WritePacket(replyIP)
				}(dnsReq)
				return
			}
		}

		stateMu.RLock()
		ch := activeCh
		stateMu.RUnlock()
		if ch != nil {
			ch.SendPacket(pkt)
		}
	})
	if err != nil {
		if tunDNS != nil {
			tunDNS.Close()
		}
		if ownsPool {
			muxPool.Close()
		}
		return nil, err
	}

	var establish func(estCtx context.Context) (LocalTunInfo, error)
	var scheduleReconnect func(delay time.Duration)

	rotateMakeBeforeBreak := func(retiring *TunChannel) {
		if closed.Load() || !rotating.CompareAndSwap(false, true) {
			return
		}
		defer rotating.Store(false)

		stateMu.RLock()
		curr := activeCh
		stateMu.RUnlock()
		if curr != retiring {
			return
		}

		rCtx, cancel := context.WithTimeout(context.Background(), opts.HandshakeTimeout*2)
		_, rerr := establish(rCtx)
		cancel()
		if rerr != nil {
			if opts.OnError != nil {
				opts.OnError(rerr)
			}
			return
		}
		retiring.Close()
	}

	scheduleReconnect = func(delay time.Duration) {
		if closed.Load() {
			return
		}
		go func() {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			<-timer.C
			if closed.Load() {
				return
			}
			stateMu.RLock()
			hasActive := activeCh != nil
			stateMu.RUnlock()
			if hasActive {
				return
			}
			rCtx, cancel := context.WithTimeout(context.Background(), opts.HandshakeTimeout*2)
			_, rerr := establish(rCtx)
			cancel()
			if rerr != nil {
				if opts.OnError != nil {
					opts.OnError(rerr)
				}
				nextDelay := delay * 2
				if nextDelay > 5*time.Second {
					nextDelay = 5 * time.Second
				}
				scheduleReconnect(nextDelay)
			}
		}()
	}

	establish = func(estCtx context.Context) (LocalTunInfo, error) {
		stateMu.RLock()
		reqIP := requestedIP
		stateMu.RUnlock()

		var chRef *TunChannel
		ch, oerr := muxPool.OpenTunChannel(estCtx, OpenTunChannelOptions{
			RequestedIP:   reqIP,
			MaxQueueBytes: opts.MaxQueueBytes,
			OnPacket: func(pkt []byte) {
				if !closed.Load() && len(pkt) >= 20 && (pkt[0]>>4) == 4 {
					_ = dev.WritePacket(pkt)
				}
			},
			OnRetire: func() {
				if chRef != nil {
					go rotateMakeBeforeBreak(chRef)
				}
			},
			OnClose: func() {
				stateMu.Lock()
				wasActive := activeCh == chRef
				if wasActive {
					activeCh = nil
				}
				stateMu.Unlock()
				if wasActive && !closed.Load() {
					scheduleReconnect(500 * time.Millisecond)
				}
			},
		})
		if oerr != nil {
			return LocalTunInfo{}, oerr
		}
		chRef = ch

		assignedIP := ch.Config.ClientIP
		if assignedIP == "" {
			assignedIP = reqIP
		}
		if assignedIP == "" {
			ch.Close()
			return LocalTunInfo{}, errors.New("exit server did not return a TUN client IP")
		}
		if u, uerr := IPv4ToUint32(assignedIP); uerr != nil {
			ch.Close()
			return LocalTunInfo{}, fmt.Errorf("invalid TUN client IP from exit server: %w", uerr)
		} else {
			assignedIP = Uint32ToIPv4(u)
		}
		gwIP := ch.Config.GatewayIP
		prefixLen := staticPrefix
		if prefixLen <= 0 {
			prefixLen = ch.Config.PrefixLen
		}
		if prefixLen <= 0 {
			prefixLen = 24
		}
		effMTU := opts.MTU
		if effMTU <= 0 {
			effMTU = ch.Config.MTU
		}
		if effMTU <= 0 {
			effMTU = 1400
		}

		if gwIP != "" {
			u, uerr := IPv4ToUint32(gwIP)
			if uerr != nil {
				ch.Close()
				return LocalTunInfo{}, fmt.Errorf("invalid TUN gateway IP from exit server: %w", uerr)
			}
			gwIP = Uint32ToIPv4(u)
			gatewayIPU32.Store(u)
		}
		currentEffMTU.Store(int32(effMTU))

		stateMu.Lock()
		requestedIP = assignedIP
		activeCh = ch
		needDevCfg := opts.Configure && (!configuredOnce || assignedIP != lastConfigIP || effMTU != lastConfigMTU)
		needFirstSetup := opts.Configure && !configuredOnce
		if needDevCfg {
			lastConfigIP = assignedIP
			lastConfigMTU = effMTU
		}
		configuredOnce = true
		stateMu.Unlock()

		if needDevCfg {
			if cerr := dev.Configure(TunConfigureParams{
				IP:        assignedIP,
				GatewayIP: gwIP,
				PrefixLen: prefixLen,
				MTU:       effMTU,
			}); cerr != nil {
				ch.Close()
				return LocalTunInfo{}, cerr
			}
		}

		if needFirstSetup && (opts.DefaultRoute || len(excludeCIDRs) > 0 || len(includeCIDRs) > 0 || !excludeDomainRules.IsEmpty() || !includeDomainRules.IsEmpty()) {
			rc, rerr := installClientTunRoutes(estCtx, dev.Name(), gwIP, entrySpec, opts.DefaultRoute, excludeCIDRs, includeCIDRs)
			if rerr != nil {
				ch.Close()
				return LocalTunInfo{}, rerr
			}
			stateMu.Lock()
			routeCtrl = rc
			stateMu.Unlock()
		}

		if needFirstSetup && opts.EnableDNS && opts.SystemDNS && gwIP != "" {
			cleanup := setupTunSystemDNS(dev.Name(), gwIP, opts.DefaultRoute, includeDomainRules)
			stateMu.Lock()
			cleanupSysDNS = cleanup
			stateMu.Unlock()
		}

		dnsSrv := ""
		if opts.EnableDNS {
			dnsSrv = gwIP
		}
		info := LocalTunInfo{
			Ifname:    dev.Name(),
			ClientIP:  assignedIP,
			GatewayIP: gwIP,
			PrefixLen: prefixLen,
			MTU:       effMTU,
			DNSServer: dnsSrv,
		}
		if opts.OnConnect != nil {
			opts.OnConnect(info)
		}
		return info, nil
	}

	initCtx, cancel := context.WithTimeout(ctx, opts.HandshakeTimeout*2)
	initialInfo, err := establish(initCtx)
	cancel()
	if err != nil {
		closed.Store(true)
		if tunDNS != nil {
			tunDNS.Close()
		}
		_ = dev.Close()
		if ownsPool {
			muxPool.Close()
		}
		return nil, fmt.Errorf("failed to initialize TUN tunnel: %w", err)
	}

	return &LocalTun{
		Info: initialInfo,
		closeFn: func() error {
			closed.Store(true)
			stateMu.Lock()
			ch := activeCh
			activeCh = nil
			rc := routeCtrl
			routeCtrl = nil
			sysDNSClean := cleanupSysDNS
			cleanupSysDNS = nil
			stateMu.Unlock()

			if sysDNSClean != nil {
				sysDNSClean()
			}
			if tunDNS != nil {
				tunDNS.Close()
			}
			if rc != nil {
				rc.Cleanup()
			}
			if ch != nil {
				ch.Close()
			}
			if ownsPool {
				muxPool.Close()
			}
			return dev.Close()
		},
	}, nil
}

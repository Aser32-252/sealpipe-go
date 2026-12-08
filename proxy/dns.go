package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

const (
	DNSQTypeA   uint16 = 1
	DNSQTypeAAAA uint16 = 28
	DNSQTypeOPT  uint16 = 41
	DNSClassIN  uint16 = 1

	maxDNSNameJumps      = 32
	defaultDNSUpstream   = "1.1.1.1:53"
	defaultQueryTimeout  = 5 * time.Second
	defaultCacheMaxItems = 2048
	defaultMinTTLSec     = 10
	defaultMaxTTLSec     = 3600
	defaultNegTTLSec     = 30
)

type DNSQuestion struct {
	Name   string
	QType  uint16
	QClass uint16
}

type DNSTTLOffset struct {
	Offset int
	TTL    uint32
}

type ParsedDNSPacket struct {
	ID                uint16
	Flags             uint16
	QR                uint8
	Opcode            uint8
	AA                uint8
	TC                uint8
	RD                uint8
	RA                uint8
	RCode             uint8
	QDCount           uint16
	ANCount           uint16
	NSCount           uint16
	ARCount           uint16
	Question          *DNSQuestion
	QuestionEndOffset int
	IPv4Addresses     []string
	IPv6Addresses     []string
	MinTTLSec         *uint32
	TTLOffsets        []DNSTTLOffset
	EDNSUDPSize       int
}

func ReadDNSName(buf []byte, startOffset int) (name string, nextOffset int, err error) {
	var labels []string
	offset := startOffset
	nextOffset = -1
	jumps := 0

	for {
		if offset >= len(buf) {
			return "", 0, errors.New("truncated DNS name")
		}
		length := int(buf[offset])
		if length == 0 {
			if nextOffset == -1 {
				nextOffset = offset + 1
			}
			break
		}
		if (length & 0xc0) == 0xc0 {
			if offset+1 >= len(buf) {
				return "", 0, errors.New("truncated DNS compression pointer")
			}
			if nextOffset == -1 {
				nextOffset = offset + 2
			}
			ptr := ((length & 0x3f) << 8) | int(buf[offset+1])
			if ptr >= len(buf) {
				return "", 0, errors.New("DNS compression pointer out of bounds")
			}
			jumps++
			if jumps > maxDNSNameJumps {
				return "", 0, errors.New("DNS compression pointer loop detected")
			}
			offset = ptr
			continue
		}
		if (length & 0xc0) != 0 {
			return "", 0, errors.New("unsupported DNS label encoding")
		}
		offset++
		if offset+length > len(buf) {
			return "", 0, errors.New("truncated DNS label")
		}
		labels = append(labels, strings.ToLower(string(buf[offset:offset+length])))
		offset += length
	}
	return strings.Join(labels, "."), nextOffset, nil
}

func ParseDNSPacket(buf []byte) (*ParsedDNSPacket, error) {
	if len(buf) < 12 {
		return nil, errors.New("DNS packet shorter than 12-byte header")
	}
	id := binary.BigEndian.Uint16(buf[0:2])
	flags := binary.BigEndian.Uint16(buf[2:4])
	qr := uint8((flags >> 15) & 0x01)
	opcode := uint8((flags >> 11) & 0x0f)
	aa := uint8((flags >> 10) & 0x01)
	tc := uint8((flags >> 9) & 0x01)
	rd := uint8((flags >> 8) & 0x01)
	ra := uint8((flags >> 7) & 0x01)
	rcode := uint8(flags & 0x0f)

	qdCount := binary.BigEndian.Uint16(buf[4:6])
	anCount := binary.BigEndian.Uint16(buf[6:8])
	nsCount := binary.BigEndian.Uint16(buf[8:10])
	arCount := binary.BigEndian.Uint16(buf[10:12])

	offset := 12
	var q *DNSQuestion
	qEnd := 12

	for i := 0; i < int(qdCount); i++ {
		qname, nextOff, err := ReadDNSName(buf, offset)
		if err != nil {
			return nil, err
		}
		offset = nextOff
		if offset+4 > len(buf) {
			return nil, errors.New("truncated DNS question section")
		}
		qtype := binary.BigEndian.Uint16(buf[offset : offset+2])
		qclass := binary.BigEndian.Uint16(buf[offset+2 : offset+4])
		offset += 4
		if i == 0 {
			q = &DNSQuestion{Name: qname, QType: qtype, QClass: qclass}
			qEnd = offset
		}
	}

	var ipv4s []string
	var ipv6s []string
	var ttlOffsets []DNSTTLOffset
	var minTTL *uint32
	ednsUDP := 512

	if tc == 0 {
		totalRRs := int(anCount) + int(nsCount) + int(arCount)
		for i := 0; i < totalRRs && offset < len(buf); i++ {
			_, nextOff, err := ReadDNSName(buf, offset)
			if err != nil {
				break
			}
			offset = nextOff
			if offset+10 > len(buf) {
				break
			}
			rrType := binary.BigEndian.Uint16(buf[offset : offset+2])
			rrClass := binary.BigEndian.Uint16(buf[offset+2 : offset+4])
			rrTTL := binary.BigEndian.Uint32(buf[offset+4 : offset+8])
			rdLen := int(binary.BigEndian.Uint16(buf[offset+8 : offset+10]))
			ttlOff := offset + 4
			offset += 10
			if offset+rdLen > len(buf) {
				break
			}

			if rrType == DNSQTypeOPT {
				if int(rrClass) > ednsUDP {
					ednsUDP = int(rrClass)
				}
			} else if qr == 1 {
				ttlOffsets = append(ttlOffsets, DNSTTLOffset{Offset: ttlOff, TTL: rrTTL})
				if i < int(anCount)+int(nsCount) {
					if minTTL == nil || rrTTL < *minTTL {
						val := rrTTL
						minTTL = &val
					}
				}
			}

			if qr == 1 && i < int(anCount) && rrClass == DNSClassIN {
				if rrType == DNSQTypeA && rdLen == 4 {
					ipv4s = append(ipv4s, BytesToIPv4(buf[offset:offset+4]))
				} else if rrType == DNSQTypeAAAA && rdLen == 16 {
					ipv6s = append(ipv6s, BytesToIPv6(buf[offset:offset+16]))
				}
			}
			offset += rdLen
		}
	}

	return &ParsedDNSPacket{
		ID:                id,
		Flags:             flags,
		QR:                qr,
		Opcode:            opcode,
		AA:                aa,
		TC:                tc,
		RD:                rd,
		RA:                ra,
		RCode:             rcode,
		QDCount:           qdCount,
		ANCount:           anCount,
		NSCount:           nsCount,
		ARCount:           arCount,
		Question:          q,
		QuestionEndOffset: qEnd,
		IPv4Addresses:     ipv4s,
		IPv6Addresses:     ipv6s,
		MinTTLSec:         minTTL,
		TTLOffsets:        ttlOffsets,
		EDNSUDPSize:       ednsUDP,
	}, nil
}

func RewriteDNSTxID(buf []byte, newID uint16) []byte {
	cp := append([]byte(nil), buf...)
	if len(cp) >= 2 {
		binary.BigEndian.PutUint16(cp[0:2], newID)
	}
	return cp
}

func BuildNoDataResponse(query []byte) ([]byte, error) {
	parsed, err := ParseDNSPacket(query)
	if err != nil {
		return nil, err
	}
	qEnd := 12
	var qCount uint16
	if parsed.Question != nil {
		qEnd = parsed.QuestionEndOffset
		qCount = 1
	}
	qSlice := query[12:qEnd]
	out := make([]byte, 12+len(qSlice))
	respFlags := uint16(0x8000) | (parsed.Flags & 0x7900) | 0x0080
	binary.BigEndian.PutUint16(out[0:2], parsed.ID)
	binary.BigEndian.PutUint16(out[2:4], respFlags)
	binary.BigEndian.PutUint16(out[4:6], qCount)
	copy(out[12:], qSlice)
	return out, nil
}

func BuildServfailResponse(query []byte) []byte {
	if len(query) < 12 {
		return make([]byte, 12)
	}
	qEnd := 12
	var qCount uint16
	if parsed, err := ParseDNSPacket(query); err == nil && parsed.Question != nil {
		qEnd = parsed.QuestionEndOffset
		qCount = 1
	}
	qSlice := query[12:qEnd]
	out := make([]byte, 12+len(qSlice))
	inFlags := binary.BigEndian.Uint16(query[2:4])
	respFlags := uint16(0x8000) | (inFlags & 0x7900) | 0x0082
	binary.BigEndian.PutUint16(out[0:2], binary.BigEndian.Uint16(query[0:2]))
	binary.BigEndian.PutUint16(out[2:4], respFlags)
	binary.BigEndian.PutUint16(out[4:6], qCount)
	copy(out[12:], qSlice)
	return out
}

func BuildTruncatedResponse(query []byte) []byte {
	parsed, err := ParseDNSPacket(query)
	if err != nil {
		return BuildServfailResponse(query)
	}
	qEnd := 12
	var qCount uint16
	if parsed.Question != nil {
		qEnd = parsed.QuestionEndOffset
		qCount = 1
	}
	qSlice := query[12:qEnd]
	out := make([]byte, 12+len(qSlice))
	respFlags := uint16(0x8280) | (parsed.Flags & 0x7900)
	binary.BigEndian.PutUint16(out[0:2], parsed.ID)
	binary.BigEndian.PutUint16(out[2:4], respFlags)
	binary.BigEndian.PutUint16(out[4:6], qCount)
	copy(out[12:], qSlice)
	return out
}

// --- Domain Rule Matching ---

type DomainRuleSet struct {
	Exact    map[string]struct{}
	Suffixes []string
}

func (d *DomainRuleSet) IsEmpty() bool {
	return d == nil || (len(d.Exact) == 0 && len(d.Suffixes) == 0)
}

func expandSpecTokens(specs []string) ([]string, error) {
	var tokens []string
	for _, rawItem := range specs {
		item := strings.TrimSpace(rawItem)
		if item == "" {
			continue
		}
		looksLikePath := strings.HasPrefix(item, "/") || strings.HasPrefix(item, "./") ||
			strings.HasPrefix(item, "../") || strings.HasPrefix(item, `.\`) ||
			strings.HasPrefix(item, `..\`) || isWinDrive(item)

		if st, err := os.Stat(item); err == nil && !st.IsDir() {
			data, rerr := os.ReadFile(item)
			if rerr != nil {
				return nil, rerr
			}
			for _, rawLine := range strings.Split(string(data), "\n") {
				line, _, _ := strings.Cut(rawLine, "#")
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				for _, part := range strings.FieldsFunc(line, func(r rune) bool {
					return r == ',' || r == ' ' || r == '\t' || r == '\r'
				}) {
					if part != "" {
						tokens = append(tokens, part)
					}
				}
			}
			continue
		}
		if looksLikePath {
			return nil, fmt.Errorf("rule list file not found: %s", item)
		}
		for _, part := range strings.Split(item, ",") {
			clean, _, _ := strings.Cut(part, "#")
			clean = strings.TrimSpace(clean)
			if clean != "" {
				tokens = append(tokens, clean)
			}
		}
	}
	return tokens, nil
}

func CompileDomainRules(specs []string) (*DomainRuleSet, error) {
	out := &DomainRuleSet{Exact: make(map[string]struct{})}
	if len(specs) == 0 {
		return out, nil
	}
	tokens, err := expandSpecTokens(specs)
	if err != nil {
		return nil, err
	}
	suffixSet := make(map[string]struct{})
	for _, raw := range tokens {
		if strings.Contains(raw, ":") && !strings.Contains(raw, "://") {
			continue
		}
		if strings.Contains(raw, "/") && !strings.Contains(raw, "://") {
			ipCand, _, _ := strings.Cut(raw, "/")
			if ip := net.ParseIP(ipCand); ip != nil && ip.To4() != nil {
				continue
			}
		}
		if net.ParseIP(raw) != nil {
			continue
		}
		clean := raw
		if idx := strings.Index(clean, "://"); idx != -1 {
			clean = clean[idx+3:]
		}
		if idx := strings.IndexByte(clean, '/'); idx != -1 {
			clean = clean[:idx]
		}
		if idx := strings.IndexByte(clean, ':'); idx != -1 {
			clean = clean[:idx]
		}
		clean = strings.TrimRight(strings.ToLower(strings.TrimSpace(clean)), ".")
		if clean == "" {
			continue
		}
		if strings.HasPrefix(clean, "*.") {
			base := clean[2:]
			if base != "" && net.ParseIP(base) == nil {
				out.Exact[base] = struct{}{}
				suffixSet["."+base] = struct{}{}
			}
			continue
		}
		if strings.HasPrefix(clean, ".") {
			base := clean[1:]
			if base != "" && net.ParseIP(base) == nil {
				out.Exact[base] = struct{}{}
				suffixSet["."+base] = struct{}{}
			}
			continue
		}
		if net.ParseIP(clean) != nil {
			continue
		}
		out.Exact[clean] = struct{}{}
		suffixSet["."+clean] = struct{}{}
	}
	for s := range suffixSet {
		out.Suffixes = append(out.Suffixes, s)
	}
	return out, nil
}

func MatchesDomainRules(qname string, rules *DomainRuleSet) bool {
	if rules == nil || qname == "" {
		return false
	}
	norm := strings.TrimRight(strings.ToLower(qname), ".")
	if norm == "" {
		return false
	}
	if _, ok := rules.Exact[norm]; ok {
		return true
	}
	for _, suf := range rules.Suffixes {
		if strings.HasSuffix(norm, suf) {
			return true
		}
	}
	return false
}

// --- Upstream Parsing & Transports (UDP, TCP, RFC 8484 DoH) ---

type DNSUpstream struct {
	Protocol   string // "udp", "tcp", "doh"
	URL        string
	Host       string
	Port       int
	Path       string
	ServerName string
}

func ParseDNSUpstream(spec string) (*DNSUpstream, error) {
	raw := strings.TrimSpace(spec)
	if raw == "" {
		raw = defaultDNSUpstream
	}
	if strings.HasPrefix(strings.ToLower(raw), "https://") {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, err
		}
		host := u.Hostname()
		port := 443
		if p := u.Port(); p != "" {
			port, err = strconv.Atoi(p)
			if err != nil {
				return nil, err
			}
		}
		pathAndQuery := u.EscapedPath()
		if pathAndQuery == "" {
			pathAndQuery = "/dns-query"
		}
		if u.RawQuery != "" {
			pathAndQuery += "?" + u.RawQuery
		}
		sni := ""
		if net.ParseIP(host) == nil {
			sni = host
		}
		return &DNSUpstream{
			Protocol:   "doh",
			URL:        raw,
			Host:       host,
			Port:       port,
			Path:       pathAndQuery,
			ServerName: sni,
		}, nil
	}

	proto := "udp"
	rest := raw
	if strings.HasPrefix(strings.ToLower(raw), "udp://") {
		proto = "udp"
		rest = raw[6:]
	} else if strings.HasPrefix(strings.ToLower(raw), "tcp://") {
		proto = "tcp"
		rest = raw[6:]
	}
	if idx := strings.IndexByte(rest, '/'); idx != -1 {
		rest = rest[:idx]
	}

	if strings.HasPrefix(rest, "[") {
		closeIdx := strings.IndexByte(rest, ']')
		if closeIdx == -1 {
			return nil, fmt.Errorf("invalid DNS upstream address: %s", spec)
		}
		host := rest[1:closeIdx]
		port := 53
		after := rest[closeIdx+1:]
		if strings.HasPrefix(after, ":") {
			var err error
			port, err = strconv.Atoi(after[1:])
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("invalid DNS upstream port in: %s", spec)
			}
		}
		return &DNSUpstream{Protocol: proto, Host: host, Port: port}, nil
	}

	firstColon := strings.IndexByte(rest, ':')
	lastColon := strings.LastIndexByte(rest, ':')
	if firstColon != -1 && firstColon == lastColon {
		host := rest[:lastColon]
		port, err := strconv.Atoi(rest[lastColon+1:])
		if host == "" || err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid DNS upstream %q", spec)
		}
		return &DNSUpstream{Protocol: proto, Host: host, Port: port}, nil
	}
	return &DNSUpstream{Protocol: proto, Host: rest, Port: 53}, nil
}

func sendLengthPrefixedDNS(conn net.Conn, query []byte, timeout time.Duration) ([]byte, error) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	var lenHdr [2]byte
	if _, err := io.ReadFull(conn, lenHdr[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if respLen < 12 {
		return nil, fmt.Errorf("invalid TCP DNS response length: %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func newDoHHTTPClient(dialRaw func(ctx context.Context, host string, port int) (net.Conn, error), serverName, tlsCA string, tlsInsecure bool, timeout time.Duration) (*http.Client, error) {
	tlsCfg, err := core.BuildClientTLSConfig(serverName, tlsCA, tlsInsecure)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     25 * time.Second,
		DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			h, pStr, serr := net.SplitHostPort(addr)
			if serr != nil {
				return nil, serr
			}
			port, _ := strconv.Atoi(pStr)
			rawConn, derr := dialRaw(ctx, h, port)
			if derr != nil {
				return nil, derr
			}
			cfgCopy := tlsCfg.Clone()
			if cfgCopy.ServerName == "" {
				cfgCopy.ServerName = h
			}
			tlsConn := tls.Client(rawConn, cfgCopy)
			if herr := tlsConn.HandshakeContext(ctx); herr != nil {
				_ = rawConn.Close()
				return nil, herr
			}
			return tlsConn, nil
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}, nil
}

func executeDoHQuery(ctx context.Context, client *http.Client, upstreamURL string, query []byte) ([]byte, error) {
	wire := RewriteDNSTxID(query, 0)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH server returned HTTP %d", resp.StatusCode)
	}
	if len(body) < 12 {
		return nil, fmt.Errorf("DoH response shorter than 12-byte DNS header (%dB)", len(body))
	}
	origID := binary.BigEndian.Uint16(query[0:2])
	return RewriteDNSTxID(body, origID), nil
}

// --- Tunnel Multiplexed UDP DNS Dispatcher ---

func dnsResponseMatchesQuery(req, resp *ParsedDNSPacket) bool {
	if resp == nil || resp.QR != 1 {
		return false
	}
	if req != nil && req.Question != nil {
		if resp.Question == nil ||
			!strings.EqualFold(resp.Question.Name, req.Question.Name) ||
			resp.Question.QType != req.Question.QType ||
			resp.Question.QClass != req.Question.QClass {
			return false
		}
	}
	return true
}

func dnsHostMatches(expected, actual string) bool {
	if strings.EqualFold(strings.TrimSpace(expected), strings.TrimSpace(actual)) {
		return true
	}
	ip1 := net.ParseIP(strings.TrimSpace(expected))
	ip2 := net.ParseIP(strings.TrimSpace(actual))
	return ip1 != nil && ip2 != nil && ip1.Equal(ip2)
}

type pendingUDPQuery struct {
	host string
	port int
	req  *ParsedDNSPacket
	ch   chan []byte
}

type tunnelUDPDNSDispatcher struct {
	pool    *MuxCircuitPool
	timeout time.Duration

	mu      sync.Mutex
	assoc   *UDPAssociation
	pending map[uint16]pendingUDPQuery
	closed  atomic.Bool
}

func newTunnelUDPDNSDispatcher(pool *MuxCircuitPool, timeout time.Duration) *tunnelUDPDNSDispatcher {
	return &tunnelUDPDNSDispatcher{
		pool:    pool,
		timeout: timeout,
		pending: make(map[uint16]pendingUDPQuery),
	}
}

func (d *tunnelUDPDNSDispatcher) ensureAssoc(ctx context.Context) (*UDPAssociation, error) {
	d.mu.Lock()
	if d.assoc != nil {
		a := d.assoc
		d.mu.Unlock()
		return a, nil
	}
	d.mu.Unlock()

	assoc, err := d.pool.OpenUDPAssociation(ctx, func(encoded []byte) {
		dec, derr := DecodeUDPPacket(encoded)
		if derr != nil || len(dec.Data) < 12 {
			return
		}
		respParsed, perr := ParseDNSPacket(dec.Data)
		if perr != nil || respParsed.QR != 1 {
			return
		}
		txID := respParsed.ID
		d.mu.Lock()
		pend, ok := d.pending[txID]
		if ok {
			if dec.Port != pend.port || !dnsHostMatches(pend.host, dec.Host) || !dnsResponseMatchesQuery(pend.req, respParsed) {
				ok = false
			} else {
				delete(d.pending, txID)
			}
		}
		d.mu.Unlock()
		if ok {
			select {
			case pend.ch <- append([]byte(nil), dec.Data...):
			default:
			}
		}
	}, func() {
		d.mu.Lock()
		d.assoc = nil
		pend := d.pending
		d.pending = make(map[uint16]pendingUDPQuery)
		d.mu.Unlock()
		for _, p := range pend {
			close(p.ch)
		}
	})
	if err != nil {
		return nil, err
	}

	d.mu.Lock()
	if d.closed.Load() {
		d.mu.Unlock()
		assoc.Close()
		return nil, errors.New("DNS dispatcher closed")
	}
	if d.assoc == nil {
		d.assoc = assoc
	} else {
		existing := d.assoc
		d.mu.Unlock()
		assoc.Close()
		return existing, nil
	}
	d.mu.Unlock()
	return assoc, nil
}

func (d *tunnelUDPDNSDispatcher) Query(ctx context.Context, host string, port int, query []byte) ([]byte, error) {
	assoc, err := d.ensureAssoc(ctx)
	if err != nil {
		return nil, err
	}

	origID := binary.BigEndian.Uint16(query[0:2])
	reqParsed, _ := ParseDNSPacket(query)
	var wireID uint16
	found := false
	respCh := make(chan []byte, 1)

	d.mu.Lock()
	for i := 0; i < 64; i++ {
		var rb [2]byte
		if _, rerr := rand.Read(rb[:]); rerr != nil {
			d.mu.Unlock()
			return nil, rerr
		}
		cand := binary.BigEndian.Uint16(rb[:])
		if _, busy := d.pending[cand]; !busy {
			wireID = cand
			found = true
			break
		}
	}
	if !found {
		d.mu.Unlock()
		return nil, errors.New("tunnel UDP DNS pending table full")
	}
	d.pending[wireID] = pendingUDPQuery{
		host: host,
		port: port,
		req:  reqParsed,
		ch:   respCh,
	}
	d.mu.Unlock()

	outPkt := RewriteDNSTxID(query, wireID)
	if !assoc.Send(host, port, outPkt) {
		d.mu.Lock()
		delete(d.pending, wireID)
		d.mu.Unlock()
		return nil, errors.New("failed to send DNS datagram over tunnel")
	}

	timer := time.NewTimer(d.timeout)
	defer timer.Stop()

	select {
	case resp, ok := <-respCh:
		if !ok || len(resp) < 12 {
			return nil, errors.New("tunnel UDP DNS association closed before reply")
		}
		return RewriteDNSTxID(resp, origID), nil
	case <-ctx.Done():
		d.mu.Lock()
		delete(d.pending, wireID)
		d.mu.Unlock()
		return nil, ctx.Err()
	case <-timer.C:
		d.mu.Lock()
		delete(d.pending, wireID)
		d.mu.Unlock()
		return nil, fmt.Errorf("tunnel UDP DNS query timed out (%s:%d)", host, port)
	}
}

func (d *tunnelUDPDNSDispatcher) Close() {
	if !d.closed.CompareAndSwap(false, true) {
		return
	}
	d.mu.Lock()
	a := d.assoc
	d.assoc = nil
	pend := d.pending
	d.pending = make(map[uint16]pendingUDPQuery)
	d.mu.Unlock()
	if a != nil {
		a.Close()
	}
	for _, p := range pend {
		close(p.ch)
	}
}

// --- Full DNS Resolver Engine (LRU TTL Cache + Singleflight + Split-DNS + AAAA Suppression) ---

type DNSResolvedHookEvent struct {
	Name          string
	QType         uint16
	Action        string // "tunnel", "tunnel-route", "direct"
	IPv4Addresses []string
	IPv6Addresses []string
}

type DNSResolverOptions struct {
	Pool           *MuxCircuitPool
	Upstream       string
	DirectUpstream string
	DirectRules    *DomainRuleSet
	TunnelRules    *DomainRuleSet
	NoAAAA         bool
	DoHTLSCA       string
	DoHTLSInsecure bool
	QueryTimeout   time.Duration
	OnResolved     func(DNSResolvedHookEvent)
	OnError        func(error)
}

type dnsCacheEntry struct {
	packet        []byte
	storedAt      time.Time
	expiresAt     time.Time
	ttlOffsets    []DNSTTLOffset
	ipv4Addresses []string
	ipv6Addresses []string
}

type dnsInflight struct {
	done chan struct{}
	resp []byte
	err  error
}

type DNSResolver struct {
	opts           DNSResolverOptions
	tunnelUpstream *DNSUpstream
	directUpstream *DNSUpstream
	udpDisp        *tunnelUDPDNSDispatcher
	tunnelDoH      *http.Client
	directDoH      *http.Client

	mu       sync.Mutex
	cache    map[string]*dnsCacheEntry
	order    []string
	inflight map[string]*dnsInflight
	closed   atomic.Bool
}

func NewDNSResolver(opts DNSResolverOptions) (*DNSResolver, error) {
	if opts.Pool == nil {
		return nil, errors.New("NewDNSResolver requires Pool (*MuxCircuitPool)")
	}
	if opts.QueryTimeout <= 0 {
		opts.QueryTimeout = defaultQueryTimeout
	}
	tunUp, err := ParseDNSUpstream(opts.Upstream)
	if err != nil {
		return nil, err
	}
	var dirUp *DNSUpstream
	if strings.TrimSpace(opts.DirectUpstream) != "" {
		dirUp, err = ParseDNSUpstream(opts.DirectUpstream)
		if err != nil {
			return nil, err
		}
	}

	res := &DNSResolver{
		opts:           opts,
		tunnelUpstream: tunUp,
		directUpstream: dirUp,
		udpDisp:        newTunnelUDPDNSDispatcher(opts.Pool, opts.QueryTimeout),
		cache:          make(map[string]*dnsCacheEntry),
		inflight:       make(map[string]*dnsInflight),
	}

	if tunUp.Protocol == "doh" {
		res.tunnelDoH, err = newDoHHTTPClient(func(ctx context.Context, host string, port int) (net.Conn, error) {
			return opts.Pool.OpenTargetStream(ctx, host, port)
		}, tunUp.ServerName, opts.DoHTLSCA, opts.DoHTLSInsecure, opts.QueryTimeout)
		if err != nil {
			return nil, err
		}
	}
	if dirUp != nil && dirUp.Protocol == "doh" {
		res.directDoH, err = newDoHHTTPClient(func(ctx context.Context, host string, port int) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		}, dirUp.ServerName, opts.DoHTLSCA, opts.DoHTLSInsecure, opts.QueryTimeout)
		if err != nil {
			return nil, err
		}
	}

	return res, nil
}

func buildCachedDNSReply(entry *dnsCacheEntry, reqTxID uint16, now time.Time) []byte {
	cp := RewriteDNSTxID(entry.packet, reqTxID)
	elapsedSec := uint32(now.Sub(entry.storedAt) / time.Second)
	if elapsedSec > 0 {
		for _, item := range entry.ttlOffsets {
			if item.Offset+4 <= len(cp) {
				rem := uint32(1)
				if item.TTL > elapsedSec+1 {
					rem = item.TTL - elapsedSec
				}
				binary.BigEndian.PutUint32(cp[item.Offset:item.Offset+4], rem)
			}
		}
	}
	return cp
}

func (r *DNSResolver) queryTunnel(ctx context.Context, query []byte) ([]byte, error) {
	u := r.tunnelUpstream
	switch u.Protocol {
	case "doh":
		return executeDoHQuery(ctx, r.tunnelDoH, u.URL, query)
	case "tcp":
		st, err := r.opts.Pool.OpenTargetStream(ctx, u.Host, u.Port)
		if err != nil {
			return nil, err
		}
		return sendLengthPrefixedDNS(st, query, r.opts.QueryTimeout)
	default:
		resp, err := r.udpDisp.Query(ctx, u.Host, u.Port, query)
		if err != nil {
			// Fallback to tunnel TCP if UDP timed out or failed
			st, terr := r.opts.Pool.OpenTargetStream(ctx, u.Host, u.Port)
			if terr != nil {
				return nil, err
			}
			return sendLengthPrefixedDNS(st, query, r.opts.QueryTimeout)
		}
		if parsed, perr := ParseDNSPacket(resp); perr == nil && parsed.TC == 1 {
			st, terr := r.opts.Pool.OpenTargetStream(ctx, u.Host, u.Port)
			if terr == nil {
				if fullResp, ferr := sendLengthPrefixedDNS(st, query, r.opts.QueryTimeout); ferr == nil {
					return fullResp, nil
				}
			}
		}
		return resp, nil
	}
}

func (r *DNSResolver) queryDirect(ctx context.Context, query []byte) ([]byte, error) {
	u := r.directUpstream
	if u == nil {
		return r.queryTunnel(ctx, query)
	}
	switch u.Protocol {
	case "doh":
		return executeDoHQuery(ctx, r.directDoH, u.URL, query)
	case "tcp":
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(u.Host, strconv.Itoa(u.Port)))
		if err != nil {
			return nil, err
		}
		return sendLengthPrefixedDNS(c, query, r.opts.QueryTimeout)
	default:
		var d net.Dialer
		c, err := d.DialContext(ctx, "udp", net.JoinHostPort(u.Host, strconv.Itoa(u.Port)))
		if err != nil {
			return nil, err
		}
		_ = c.SetDeadline(time.Now().Add(r.opts.QueryTimeout))
		origID := binary.BigEndian.Uint16(query[0:2])
		var rb [2]byte
		_, _ = rand.Read(rb[:])
		wireID := binary.BigEndian.Uint16(rb[:])
		if _, werr := c.Write(RewriteDNSTxID(query, wireID)); werr != nil {
			_ = c.Close()
			return nil, werr
		}
		reqParsed, _ := ParseDNSPacket(query)
		var buf [65536]byte
		var resp []byte
		var respParsed *ParsedDNSPacket
		for {
			n, rerr := c.Read(buf[:])
			if rerr != nil {
				_ = c.Close()
				return nil, fmt.Errorf("direct UDP DNS failed: %w", rerr)
			}
			if n < 12 || binary.BigEndian.Uint16(buf[0:2]) != wireID {
				continue
			}
			p, perr := ParseDNSPacket(buf[:n])
			if perr != nil || !dnsResponseMatchesQuery(reqParsed, p) {
				continue
			}
			resp = RewriteDNSTxID(buf[:n], origID)
			respParsed = p
			break
		}
		_ = c.Close()
		if respParsed != nil && respParsed.TC == 1 {
			tc, terr := d.DialContext(ctx, "tcp", net.JoinHostPort(u.Host, strconv.Itoa(u.Port)))
			if terr == nil {
				if full, ferr := sendLengthPrefixedDNS(tc, query, r.opts.QueryTimeout); ferr == nil {
					return full, nil
				}
			}
		}
		return resp, nil
	}
}

func (r *DNSResolver) ResolvePacket(ctx context.Context, query []byte) []byte {
	parsed, err := ParseDNSPacket(query)
	if err != nil {
		return BuildServfailResponse(query)
	}
	if parsed.Question == nil || parsed.Opcode != 0 {
		resp, qerr := r.queryTunnel(ctx, query)
		if qerr != nil {
			if r.opts.OnError != nil {
				r.opts.OnError(qerr)
			}
			return BuildServfailResponse(query)
		}
		return resp
	}

	qname := parsed.Question.Name
	qtype := parsed.Question.QType
	qclass := parsed.Question.QClass

	isDirect := r.directUpstream != nil && MatchesDomainRules(qname, r.opts.DirectRules)
	isTunnelRoute := !isDirect && MatchesDomainRules(qname, r.opts.TunnelRules)
	routeAction := "tunnel"
	if isDirect {
		routeAction = "direct"
	} else if isTunnelRoute {
		routeAction = "tunnel-route"
	}

	if r.opts.NoAAAA && !isDirect && qtype == DNSQTypeAAAA && qclass == DNSClassIN {
		if nodata, nerr := BuildNoDataResponse(query); nerr == nil {
			return nodata
		}
	}

	routeTag := "T"
	if isDirect {
		routeTag = "D"
	}
	cacheKey := fmt.Sprintf("%s:%s:%d:%d", routeTag, qname, qtype, qclass)
	now := time.Now()

	r.mu.Lock()
	if hit, ok := r.cache[cacheKey]; ok && now.Before(hit.expiresAt) {
		r.mu.Unlock()
		if r.opts.OnResolved != nil && (len(hit.ipv4Addresses) > 0 || len(hit.ipv6Addresses) > 0) {
			r.opts.OnResolved(DNSResolvedHookEvent{
				Name:          qname,
				QType:         qtype,
				Action:        routeAction,
				IPv4Addresses: hit.ipv4Addresses,
				IPv6Addresses: hit.ipv6Addresses,
			})
		}
		return buildCachedDNSReply(hit, parsed.ID, now)
	}
	if wait, ok := r.inflight[cacheKey]; ok {
		r.mu.Unlock()
		select {
		case <-wait.done:
			if wait.err != nil || len(wait.resp) < 12 {
				return BuildServfailResponse(query)
			}
			return RewriteDNSTxID(wait.resp, parsed.ID)
		case <-ctx.Done():
			return BuildServfailResponse(query)
		}
	}
	wait := &dnsInflight{done: make(chan struct{})}
	r.inflight[cacheKey] = wait
	r.mu.Unlock()

	qCtx, cancel := context.WithTimeout(ctx, r.opts.QueryTimeout+time.Second)
	var resp []byte
	var qerr error
	if isDirect {
		resp, qerr = r.queryDirect(qCtx, query)
	} else {
		resp, qerr = r.queryTunnel(qCtx, query)
	}
	cancel()

	if qerr == nil {
		if respParsed, perr := ParseDNSPacket(resp); perr == nil && dnsResponseMatchesQuery(parsed, respParsed) {
			if (respParsed.RCode == 0 || respParsed.RCode == 3) && respParsed.TC == 0 {
				rawTTL := uint32(defaultNegTTLSec)
				if respParsed.MinTTLSec != nil {
					rawTTL = *respParsed.MinTTLSec
				}
				effTTL := rawTTL
				if effTTL < defaultMinTTLSec {
					effTTL = defaultMinTTLSec
				} else if effTTL > defaultMaxTTLSec {
					effTTL = defaultMaxTTLSec
				}
				entry := &dnsCacheEntry{
					packet:        append([]byte(nil), resp...),
					storedAt:      time.Now(),
					expiresAt:     time.Now().Add(time.Duration(effTTL) * time.Second),
					ttlOffsets:    respParsed.TTLOffsets,
					ipv4Addresses: respParsed.IPv4Addresses,
					ipv6Addresses: respParsed.IPv6Addresses,
				}
				r.mu.Lock()
				if len(r.cache) >= defaultCacheMaxItems && len(r.order) > 0 {
					oldest := r.order[0]
					r.order = r.order[1:]
					delete(r.cache, oldest)
				}
				if _, exists := r.cache[cacheKey]; !exists {
					r.order = append(r.order, cacheKey)
				}
				r.cache[cacheKey] = entry
				r.mu.Unlock()
			}

			if r.opts.OnResolved != nil && (len(respParsed.IPv4Addresses) > 0 || len(respParsed.IPv6Addresses) > 0) {
				r.opts.OnResolved(DNSResolvedHookEvent{
					Name:          qname,
					QType:         qtype,
					Action:        routeAction,
					IPv4Addresses: respParsed.IPv4Addresses,
					IPv6Addresses: respParsed.IPv6Addresses,
				})
			}
		}
	} else if r.opts.OnError != nil {
		r.opts.OnError(qerr)
	}

	r.mu.Lock()
	delete(r.inflight, cacheKey)
	wait.resp = resp
	wait.err = qerr
	close(wait.done)
	r.mu.Unlock()

	if qerr != nil || len(resp) < 12 {
		return BuildServfailResponse(query)
	}
	return RewriteDNSTxID(resp, parsed.ID)
}

func (r *DNSResolver) Close() {
	if !r.closed.CompareAndSwap(false, true) {
		return
	}
	r.udpDisp.Close()
	if r.tunnelDoH != nil {
		r.tunnelDoH.CloseIdleConnections()
	}
	if r.directDoH != nil {
		r.directDoH.CloseIdleConnections()
	}
}

// --- Standalone Local DNS Server (UDP + Pipelined FIFO TCP) ---

type LocalDNSProxyOptions struct {
	Listen         string
	Pool           *MuxCircuitPool
	Upstream       string
	DirectUpstream string
	DirectRules    *DomainRuleSet
	TunnelRules    *DomainRuleSet
	NoAAAA         bool
	DoHTLSCA       string
	DoHTLSInsecure bool
	OnResolved     func(DNSResolvedHookEvent)
	OnError        func(error)
}

type LocalDNSProxy struct {
	udpConn   *net.UDPConn
	tcpLn     net.Listener
	Resolver  *DNSResolver
	closeOnce sync.Once
}

func (d *LocalDNSProxy) Addr() net.Addr {
	return d.udpConn.LocalAddr()
}

func (d *LocalDNSProxy) EndpointString() string {
	return core.FormatNetAddr(d.udpConn.LocalAddr(), "tcp", "")
}

func (d *LocalDNSProxy) Close() error {
	d.closeOnce.Do(func() {
		d.Resolver.Close()
		_ = d.udpConn.Close()
		_ = d.tcpLn.Close()
	})
	return nil
}

func StartLocalDNSProxy(opts LocalDNSProxyOptions) (*LocalDNSProxy, error) {
	ep, err := core.ParseEndpoint(opts.Listen, "127.0.0.1")
	if err != nil {
		return nil, err
	}
	host := ep.Host
	if host == "" {
		host = "127.0.0.1"
	}
	addrStr := net.JoinHostPort(host, strconv.Itoa(ep.Port))

	udpAddr, err := net.ResolveUDPAddr("udp", addrStr)
	if err != nil {
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	actualPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	tcpLn, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(actualPort)))
	if err != nil {
		_ = udpConn.Close()
		return nil, err
	}

	resolver, err := NewDNSResolver(DNSResolverOptions{
		Pool:           opts.Pool,
		Upstream:       opts.Upstream,
		DirectUpstream: opts.DirectUpstream,
		DirectRules:    opts.DirectRules,
		TunnelRules:    opts.TunnelRules,
		NoAAAA:         opts.NoAAAA,
		DoHTLSCA:       opts.DoHTLSCA,
		DoHTLSInsecure: opts.DoHTLSInsecure,
		OnResolved:     opts.OnResolved,
		OnError:        opts.OnError,
	})
	if err != nil {
		_ = udpConn.Close()
		_ = tcpLn.Close()
		return nil, err
	}

	srv := &LocalDNSProxy{
		udpConn:  udpConn,
		tcpLn:    tcpLn,
		Resolver: resolver,
	}

	go func() {
		udpSem := make(chan struct{}, 256)
		var buf [65536]byte
		for {
			n, rinfo, rerr := udpConn.ReadFromUDP(buf[:])
			if rerr != nil {
				return
			}
			if n < 12 || rinfo == nil {
				continue
			}
			select {
			case udpSem <- struct{}{}:
			default:
				continue
			}
			qCopy := append([]byte(nil), buf[:n]...)
			go func(q []byte, dst *net.UDPAddr) {
				defer func() { <-udpSem }()
				maxUDP := 512
				if p, perr := ParseDNSPacket(q); perr == nil && p.EDNSUDPSize > maxUDP {
					maxUDP = p.EDNSUDPSize
				}
				resp := resolver.ResolvePacket(context.Background(), q)
				if len(resp) > maxUDP {
					resp = BuildTruncatedResponse(q)
				}
				_, _ = udpConn.WriteToUDP(resp, dst)
			}(qCopy, rinfo)
		}
	}()

	go func() {
		for {
			sock, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go handleTCPDNSClient(sock, resolver)
		}
	}()

	return srv, nil
}

func handleTCPDNSClient(sock net.Conn, resolver *DNSResolver) {
	defer func() { _ = sock.Close() }()
	if tc, ok := sock.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// Preserve strict RFC 7766 FIFO response order while resolving pipelined queries concurrently.
	type slotReply struct {
		ready chan []byte
	}
	writeQueue := make(chan slotReply, 64)
	writerDone := make(chan struct{})

	go func() {
		defer close(writerDone)
		for sr := range writeQueue {
			resp := <-sr.ready
			if len(resp) == 0 {
				continue
			}
			frame := make([]byte, 2+len(resp))
			binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
			copy(frame[2:], resp)
			_ = sock.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, werr := sock.Write(frame); werr != nil {
				_ = sock.Close()
				return
			}
		}
	}()

	for {
		_ = sock.SetReadDeadline(time.Now().Add(15 * time.Second))
		var lenHdr [2]byte
		if _, err := io.ReadFull(sock, lenHdr[:]); err != nil {
			break
		}
		qLen := int(binary.BigEndian.Uint16(lenHdr[:]))
		if qLen < 12 {
			break
		}
		qBuf := make([]byte, qLen)
		if _, err := io.ReadFull(sock, qBuf); err != nil {
			break
		}
		sr := slotReply{ready: make(chan []byte, 1)}
		writeQueue <- sr
		go func(query []byte, ch chan []byte) {
			ch <- resolver.ResolvePacket(context.Background(), query)
		}(qBuf, sr.ready)
	}

	close(writeQueue)
	<-writerDone
}

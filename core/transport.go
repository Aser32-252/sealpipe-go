package core

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	wsGUID                = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxWSPayload          = 256 * 1024
	wsWriteChunkMin       = 11264
	wsWriteChunkMax       = 15872
	wsCoalesceMaxSingle   = 320
	wsCoalesceLimit       = 4096
	wsCoalesceWindow      = 2 * time.Millisecond
	wsActiveRXWindow      = 50 * time.Millisecond
	maxHTTPUpgradeHeader  = 16 * 1024
	stockNginx404HTML     = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
)

var BrowserTLSCipherSuites = []uint16{
	tls.TLS_AES_128_GCM_SHA256,
	tls.TLS_AES_256_GCM_SHA384,
	tls.TLS_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,
}

type Endpoint struct {
	Protocol   string
	Host       string
	Port       int
	Path       string
	WSPath     string
	ServerName string
}

func validateWSPath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") {
		return fmt.Errorf("invalid WebSocket path: %q", p)
	}
	for i := 0; i < len(p); i++ {
		if p[i] <= 0x20 || p[i] >= 0x7f {
			return fmt.Errorf("invalid character in WebSocket path: %q", p)
		}
	}
	return nil
}

func validateHeaderHostValue(h string) error {
	if h == "" {
		return errors.New("empty Host header value")
	}
	for i := 0; i < len(h); i++ {
		if h[i] <= 0x20 || h[i] >= 0x7f {
			return fmt.Errorf("invalid character in Host header: %q", h)
		}
	}
	return nil
}

func ParseEndpoint(spec string, defaultHost string) (*Endpoint, error) {
	str := strings.TrimSpace(spec)
	if str == "" {
		return nil, errors.New("empty endpoint specification")
	}

	if strings.HasPrefix(str, "unix:") {
		sockPath := str[5:]
		if sockPath == "" {
			return nil, errors.New("empty unix socket path")
		}
		return &Endpoint{Protocol: "unix", Path: sockPath}, nil
	}
	if strings.HasPrefix(str, "pipe:") {
		pipeName := strings.TrimLeft(str[5:], `\/`)
		if pipeName == "" {
			return nil, errors.New("empty Windows named pipe name")
		}
		return &Endpoint{Protocol: "unix", Path: `\\.\pipe\` + pipeName}, nil
	}
	if strings.HasPrefix(str, `\\.\pipe\`) || strings.HasPrefix(str, "//./pipe/") {
		return &Endpoint{Protocol: "unix", Path: strings.ReplaceAll(str, "/", `\`)}, nil
	}
	if strings.HasPrefix(str, "/") ||
		strings.HasPrefix(str, "./") ||
		strings.HasPrefix(str, "../") ||
		strings.HasPrefix(str, `.\`) ||
		strings.HasPrefix(str, `..\`) ||
		isWindowsDrivePath(str) {
		return &Endpoint{Protocol: "unix", Path: str}, nil
	}

	lower := strings.ToLower(str)
	for _, scheme := range []string{"tcp", "tls", "ws", "wss"} {
		prefix := scheme + "://"
		if strings.HasPrefix(lower, prefix) {
			rest := str[len(prefix):]
			slashIdx := strings.IndexByte(rest, '/')
			authority := rest
			wsPath := "/ws"
			if slashIdx != -1 {
				authority = rest[:slashIdx]
				wsPath = rest[slashIdx:]
			}
			defPort := 80
			if scheme == "tls" || scheme == "wss" {
				defPort = 443
			}
			host, port, err := parseHostPortWithDefault(authority, defaultHost, &defPort)
			if err != nil {
				return nil, err
			}
			ep := &Endpoint{Protocol: scheme, Host: host, Port: port}
			if scheme == "ws" || scheme == "wss" {
				if err := validateWSPath(wsPath); err != nil {
					return nil, err
				}
				ep.WSPath = wsPath
			}
			if (scheme == "tls" || scheme == "wss") && host != "" && net.ParseIP(host) == nil {
				ep.ServerName = host
			}
			return ep, nil
		}
	}

	if port, err := strconv.Atoi(str); err == nil && !strings.Contains(str, ":") {
		if port < 0 || port > 65535 {
			return nil, fmt.Errorf("invalid TCP port: %s", str)
		}
		return &Endpoint{Protocol: "tcp", Host: defaultHost, Port: port}, nil
	}

	host, port, err := parseHostPortWithDefault(str, defaultHost, nil)
	if err != nil {
		return nil, err
	}
	return &Endpoint{Protocol: "tcp", Host: host, Port: port}, nil
}

func parseHostPortWithDefault(authority, defaultHost string, defaultPort *int) (string, int, error) {
	var host, portStr string
	if strings.HasPrefix(authority, "[") {
		closeIdx := strings.IndexByte(authority, ']')
		if closeIdx == -1 {
			return "", 0, fmt.Errorf("invalid IPv6 endpoint: %s", authority)
		}
		host = authority[1:closeIdx]
		after := authority[closeIdx+1:]
		if strings.HasPrefix(after, ":") {
			portStr = after[1:]
		} else if defaultPort != nil {
			portStr = strconv.Itoa(*defaultPort)
		} else {
			return "", 0, fmt.Errorf("missing port in IPv6 endpoint: %s", authority)
		}
	} else {
		colonIdx := strings.LastIndexByte(authority, ':')
		if colonIdx == -1 {
			if defaultPort == nil {
				return "", 0, fmt.Errorf("invalid endpoint %q (expected host:port, :port, or /path/to.sock)", authority)
			}
			host = authority
			if host == "" {
				host = defaultHost
			}
			portStr = strconv.Itoa(*defaultPort)
		} else {
			host = authority[:colonIdx]
			if host == "" {
				host = defaultHost
			}
			portStr = authority[colonIdx+1:]
		}
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid TCP port in endpoint: %s", authority)
	}
	return host, port, nil
}

func FormatEndpoint(ep *Endpoint) string {
	if ep == nil {
		return "unknown"
	}
	if ep.Path != "" {
		return "unix:" + ep.Path
	}
	rawHost := ep.Host
	if rawHost == "" {
		rawHost = "0.0.0.0"
	}
	host := rawHost
	if strings.Contains(rawHost, ":") {
		host = "[" + rawHost + "]"
	}
	proto := ""
	if ep.Protocol != "" && ep.Protocol != "tcp" {
		proto = ep.Protocol + "://"
	}
	suffix := ""
	if (ep.Protocol == "ws" || ep.Protocol == "wss") && ep.WSPath != "" {
		suffix = ep.WSPath
	}
	return fmt.Sprintf("%s%s:%d%s", proto, host, ep.Port, suffix)
}

func FormatNetAddr(addr net.Addr, proto, wsPath string) string {
	if addr == nil {
		return "unknown"
	}
	if addr.Network() == "unix" || addr.Network() == "pipe" {
		return "unix:" + addr.String()
	}
	h, pStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	port, _ := strconv.Atoi(pStr)
	return FormatEndpoint(&Endpoint{Protocol: proto, Host: h, Port: port, WSPath: wsPath})
}

func PrepareUnixSocketPath(sockPath string) error {
	if sockPath == "" || isWindowsNamedPipePath(sockPath) {
		return nil
	}
	st, err := os.Lstat(sockPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if st.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to unlink %q: file exists and is not a Unix socket", sockPath)
	}
	return os.Remove(sockPath)
}

// --- RFC 6455 WebSocket Binary Carrier Conn ---

func encodeWSFrame(opcode byte, payload []byte, maskClient bool) []byte {
	length := len(payload)
	headerLen := 2
	if length >= 126 && length <= 65535 {
		headerLen += 2
	} else if length > 65535 {
		headerLen += 8
	}
	if maskClient {
		headerLen += 4
	}

	frame := make([]byte, headerLen+length)
	frame[0] = 0x80 | (opcode & 0x0f)
	var maskBit byte
	if maskClient {
		maskBit = 0x80
	}
	offset := 2
	if length < 126 {
		frame[1] = maskBit | byte(length)
	} else if length <= 65535 {
		frame[1] = maskBit | 126
		binary.BigEndian.PutUint16(frame[2:4], uint16(length))
		offset = 4
	} else {
		frame[1] = maskBit | 127
		binary.BigEndian.PutUint64(frame[2:10], uint64(length))
		offset = 10
	}

	if maskClient {
		mask := randomBytes(4)
		copy(frame[offset:offset+4], mask)
		offset += 4
		for i := 0; i < length; i++ {
			frame[offset+i] = payload[i] ^ mask[i&3]
		}
	} else if length > 0 {
		copy(frame[offset:], payload)
	}
	return frame
}

type WebSocketConn struct {
	conn       net.Conn
	isClient   bool
	rawBuf     bytes.Buffer
	plainBuf   bytes.Buffer
	readMu     sync.Mutex
	writeMu    sync.Mutex
	closeOnce  sync.Once
	closeSent  bool
	closeRecv  atomic.Bool
	lastRecvNs atomic.Int64

	coalMu     sync.Mutex
	coalBuf    bytes.Buffer
	coalTimer  *time.Timer
	coalClosed bool
}

func NewWebSocketConn(conn net.Conn, isClient bool, initialRemainder []byte) *WebSocketConn {
	ws := &WebSocketConn{
		conn:     conn,
		isClient: isClient,
	}
	if len(initialRemainder) > 0 {
		ws.rawBuf.Write(initialRemainder)
		ws.lastRecvNs.Store(time.Now().UnixNano())
	}
	return ws
}

func (w *WebSocketConn) Read(p []byte) (int, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()

	for w.plainBuf.Len() == 0 {
		if w.closeRecv.Load() {
			return 0, io.EOF
		}
		consumed, err := w.tryDecodeFrames()
		if err != nil {
			return 0, err
		}
		if w.plainBuf.Len() > 0 {
			break
		}
		if w.closeRecv.Load() {
			return 0, io.EOF
		}
		if !consumed {
			var tmp [32768]byte
			n, rerr := w.conn.Read(tmp[:])
			if n > 0 {
				w.lastRecvNs.Store(time.Now().UnixNano())
				w.rawBuf.Write(tmp[:n])
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					w.closeRecv.Store(true)
					if w.rawBuf.Len() > 0 {
						_, _ = w.tryDecodeFrames()
						if w.plainBuf.Len() > 0 {
							break
						}
					}
					return 0, io.EOF
				}
				return 0, rerr
			}
		}
	}
	return w.plainBuf.Read(p)
}

func (w *WebSocketConn) tryDecodeFrames() (bool, error) {
	anyConsumed := false
	for w.rawBuf.Len() >= 2 {
		raw := w.rawBuf.Bytes()
		b0, b1 := raw[0], raw[1]
		opcode := b0 & 0x0f
		masked := (b1 & 0x80) != 0
		payloadLen := int(b1 & 0x7f)
		offset := 2

		if payloadLen == 126 {
			if len(raw) < 4 {
				return anyConsumed, nil
			}
			payloadLen = int(binary.BigEndian.Uint16(raw[2:4]))
			offset = 4
		} else if payloadLen == 127 {
			if len(raw) < 10 {
				return anyConsumed, nil
			}
			bigLen := binary.BigEndian.Uint64(raw[2:10])
			if bigLen > maxWSPayload {
				_ = w.Close()
				return anyConsumed, errors.New("WebSocket frame exceeds maximum size")
			}
			payloadLen = int(bigLen)
			offset = 10
		}

		if (opcode&0x08) != 0 && payloadLen > 125 {
			_ = w.Close()
			return anyConsumed, errors.New("WebSocket control frame exceeds 125 bytes")
		}
		if payloadLen > maxWSPayload {
			_ = w.Close()
			return anyConsumed, errors.New("WebSocket frame exceeds maximum size")
		}

		maskLen := 0
		if masked {
			maskLen = 4
		}
		if len(raw) < offset+maskLen+payloadLen {
			return anyConsumed, nil
		}

		frameBytes := w.rawBuf.Next(offset + maskLen + payloadLen)
		anyConsumed = true

		payload := make([]byte, payloadLen)
		if masked {
			mask := frameBytes[offset : offset+4]
			src := frameBytes[offset+4:]
			for i := 0; i < payloadLen; i++ {
				payload[i] = src[i] ^ mask[i&3]
			}
		} else if payloadLen > 0 {
			copy(payload, frameBytes[offset:])
		}

		switch opcode {
		case 0x00, 0x01, 0x02:
			if len(payload) > 0 {
				w.plainBuf.Write(payload)
			}
		case 0x08:
			w.closeRecv.Store(true)
			w.writeMu.Lock()
			if !w.closeSent {
				w.closeSent = true
				_, _ = w.conn.Write(encodeWSFrame(0x08, nil, w.isClient))
				closeWriteConn(w.conn)
			}
			w.writeMu.Unlock()
			return anyConsumed, nil
		case 0x09:
			w.writeMu.Lock()
			if !w.closeSent {
				if _, werr := w.conn.Write(encodeWSFrame(0x0a, payload, w.isClient)); werr != nil {
					w.writeMu.Unlock()
					_ = w.Close()
					return anyConsumed, werr
				}
			}
			w.writeMu.Unlock()
		}
	}
	return anyConsumed, nil
}

func (w *WebSocketConn) flushCoalesced() error {
	w.coalMu.Lock()
	if w.coalTimer != nil {
		w.coalTimer.Stop()
		w.coalTimer = nil
	}
	if w.coalBuf.Len() == 0 {
		w.coalMu.Unlock()
		return nil
	}
	merged := append([]byte(nil), w.coalBuf.Bytes()...)
	w.coalBuf.Reset()
	w.coalMu.Unlock()

	return w.writeChunkedFrames(merged)
}

func (w *WebSocketConn) writeChunkedFrames(buf []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closeSent {
		return net.ErrClosed
	}

	off := 0
	for off < len(buf) {
		rem := len(buf) - off
		step := rem
		if rem > wsWriteChunkMax {
			step = randIntRange(wsWriteChunkMin, wsWriteChunkMax+1)
		}
		frame := encodeWSFrame(0x02, buf[off:off+step], w.isClient)
		off += step
		if _, err := w.conn.Write(frame); err != nil {
			return err
		}
	}
	return nil
}

func (w *WebSocketConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	lastRX := w.lastRecvNs.Load()
	activeRX := lastRX > 0 && time.Since(time.Unix(0, lastRX)) < wsActiveRXWindow
	if activeRX && len(b) <= wsCoalesceMaxSingle {
		w.coalMu.Lock()
		if !w.coalClosed {
			w.coalBuf.Write(b)
			shouldFlush := w.coalBuf.Len() >= wsCoalesceLimit
			if !shouldFlush && w.coalTimer == nil {
				w.coalTimer = time.AfterFunc(wsCoalesceWindow, func() {
					_ = w.flushCoalesced()
				})
			}
			w.coalMu.Unlock()
			if shouldFlush {
				if err := w.flushCoalesced(); err != nil {
					return 0, err
				}
			}
			return len(b), nil
		}
		w.coalMu.Unlock()
	}

	if err := w.flushCoalesced(); err != nil {
		return 0, err
	}
	if err := w.writeChunkedFrames(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (w *WebSocketConn) CloseWrite() error {
	_ = w.flushCoalesced()
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if !w.closeSent {
		w.closeSent = true
		_, _ = w.conn.Write(encodeWSFrame(0x08, nil, w.isClient))
	}
	if w.closeRecv.Load() {
		closeWriteConn(w.conn)
	}
	return nil
}

func (w *WebSocketConn) Close() error {
	var err error
	w.closeOnce.Do(func() {
		w.coalMu.Lock()
		w.coalClosed = true
		if w.coalTimer != nil {
			w.coalTimer.Stop()
			w.coalTimer = nil
		}
		w.coalBuf.Reset()
		w.coalMu.Unlock()
		err = w.conn.Close()
	})
	return err
}

func (w *WebSocketConn) LocalAddr() net.Addr                { return w.conn.LocalAddr() }
func (w *WebSocketConn) RemoteAddr() net.Addr               { return w.conn.RemoteAddr() }
func (w *WebSocketConn) SetDeadline(t time.Time) error      { return w.conn.SetDeadline(t) }
func (w *WebSocketConn) SetReadDeadline(t time.Time) error  { return w.conn.SetReadDeadline(t) }
func (w *WebSocketConn) SetWriteDeadline(t time.Time) error { return w.conn.SetWriteDeadline(t) }

// --- Transport Dial & Listen ---

type TransportOptions struct {
	TLSCert        string
	TLSKey         string
	TLSCA          string
	TLSServerName  string
	TLSInsecure    bool
	Fallback       string
	ConnectTimeout time.Duration
}

func loadPEMBytes(spec string) ([]byte, error) {
	if spec == "" {
		return nil, nil
	}
	if strings.Contains(spec, "-----BEGIN ") {
		return []byte(spec), nil
	}
	return os.ReadFile(spec)
}

func BuildClientTLSConfig(serverName string, tlsCASpec string, insecure bool) (*tls.Config, error) {
	cfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		CipherSuites:       BrowserTLSCipherSuites,
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: insecure,
	}
	if tlsCASpec != "" {
		pemData, err := loadPEMBytes(tlsCASpec)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, errors.New("failed to parse custom TLS CA PEM")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

func DialEndpointRaw(ctx context.Context, ep *Endpoint) (net.Conn, error) {
	if ep.Path != "" {
		if isWindowsNamedPipePath(ep.Path) {
			return dialWindowsNamedPipe(ctx, ep.Path)
		}
		var d net.Dialer
		return d.DialContext(ctx, "unix", ep.Path)
	}
	host := ep.Host
	if host == "" {
		host = "127.0.0.1"
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(ep.Port)))
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, nil
}

func DialTransport(ctx context.Context, ep *Endpoint, opts TransportOptions) (net.Conn, error) {
	proto := ep.Protocol
	if proto == "" {
		if ep.Path != "" {
			proto = "unix"
		} else {
			proto = "tcp"
		}
	}

	if proto == "unix" || proto == "tcp" {
		return DialEndpointRaw(ctx, ep)
	}

	host := ep.Host
	if host == "" {
		host = "127.0.0.1"
	}
	sni := opts.TLSServerName
	if sni == "" {
		sni = ep.ServerName
	}
	if sni == "" {
		sni = host
	}

	rawConn, err := DialEndpointRaw(ctx, &Endpoint{Protocol: "tcp", Host: host, Port: ep.Port})
	if err != nil {
		return nil, err
	}

	carrier := rawConn
	if proto == "tls" || proto == "wss" {
		tlsCfg, err := BuildClientTLSConfig(sni, opts.TLSCA, opts.TLSInsecure)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		carrier = tlsConn
	}

	if proto == "tls" {
		return carrier, nil
	}

	if proto == "ws" || proto == "wss" {
		wsPath := ep.WSPath
		if wsPath == "" {
			wsPath = "/ws"
		}
		if err := validateWSPath(wsPath); err != nil {
			_ = carrier.Close()
			return nil, err
		}
		hostLabel := sni
		if hostLabel == "" {
			hostLabel = host
		}
		hostHdr := hostLabel
		if !((proto == "wss" && ep.Port == 443) || (proto == "ws" && ep.Port == 80)) {
			hostHdr = net.JoinHostPort(hostLabel, strconv.Itoa(ep.Port))
		}
		if err := validateHeaderHostValue(hostHdr); err != nil {
			_ = carrier.Close()
			return nil, err
		}

		secKey := base64.StdEncoding.EncodeToString(randomBytes(16))
		acceptSum := sha1.Sum([]byte(secKey + wsGUID))
		expectedAccept := base64.StdEncoding.EncodeToString(acceptSum[:])

		req := fmt.Sprintf(
			"GET %s HTTP/1.1\r\n"+
				"Host: %s\r\n"+
				"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n"+
				"Upgrade: websocket\r\n"+
				"Connection: Upgrade\r\n"+
				"Sec-WebSocket-Key: %s\r\n"+
				"Sec-WebSocket-Version: 13\r\n\r\n",
			wsPath, hostHdr, secKey,
		)

		if dl, ok := ctx.Deadline(); ok {
			_ = carrier.SetDeadline(dl)
			defer func() { _ = carrier.SetDeadline(time.Time{}) }()
		}
		if _, err := carrier.Write([]byte(req)); err != nil {
			_ = carrier.Close()
			return nil, err
		}

		var hdrBuf bytes.Buffer
		var oneChunk [4096]byte
		for {
			n, rerr := carrier.Read(oneChunk[:])
			if n > 0 {
				hdrBuf.Write(oneChunk[:n])
				if idx := bytes.Index(hdrBuf.Bytes(), []byte("\r\n\r\n")); idx != -1 {
					headText := string(hdrBuf.Bytes()[:idx])
					leftover := append([]byte(nil), hdrBuf.Bytes()[idx+4:]...)
					lines := strings.Split(headText, "\r\n")
					if len(lines) == 0 || (!strings.HasPrefix(lines[0], "HTTP/1.1 101") && !strings.HasPrefix(lines[0], "HTTP/1.0 101")) {
						_ = carrier.Close()
						statusLine := "invalid response"
						if len(lines) > 0 {
							statusLine = lines[0]
						}
						return nil, fmt.Errorf("WebSocket upgrade rejected: %s", statusLine)
					}
					actualAccept := ""
					for _, l := range lines[1:] {
						if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "sec-websocket-accept") {
							actualAccept = strings.TrimSpace(v)
							break
						}
					}
					if actualAccept != expectedAccept {
						_ = carrier.Close()
						return nil, errors.New("invalid Sec-WebSocket-Accept header")
					}
					return NewWebSocketConn(carrier, true, leftover), nil
				}
				if hdrBuf.Len() > maxHTTPUpgradeHeader {
					_ = carrier.Close()
					return nil, errors.New("WebSocket upgrade response header too large")
				}
			}
			if rerr != nil {
				_ = carrier.Close()
				return nil, fmt.Errorf("connection closed before WebSocket upgrade completed: %w", rerr)
			}
		}
	}

	_ = carrier.Close()
	return nil, fmt.Errorf("unsupported transport protocol: %s", proto)
}

func HandleProbeFallback(rawConn net.Conn, capturedBytes []byte, fallbackEndpoint string) {
	if fallbackEndpoint != "" {
		fbEp, err := ParseEndpoint(fallbackEndpoint, "127.0.0.1")
		if err != nil {
			_ = rawConn.Close()
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		fbConn, err := DialEndpointRaw(ctx, fbEp)
		cancel()
		if err != nil {
			_ = rawConn.Close()
			return
		}
		if len(capturedBytes) > 0 {
			if _, werr := fbConn.Write(capturedBytes); werr != nil {
				_ = fbConn.Close()
				_ = rawConn.Close()
				return
			}
		}
		BridgeConns(rawConn, fbConn)
		return
	}

	previewLen := len(capturedBytes)
	if previewLen > 128 {
		previewLen = 128
	}
	reqLine := ""
	if previewLen > 0 {
		reqLine, _, _ = strings.Cut(string(capturedBytes[:previewLen]), "\r\n")
	}
	isHead := strings.HasPrefix(reqLine, "HEAD ")
	dateHdr := time.Now().UTC().Format(httpTimeFormat)
	headers := fmt.Sprintf(
		"HTTP/1.1 404 Not Found\r\n"+
			"Server: nginx\r\n"+
			"Date: %s\r\n"+
			"Content-Type: text/html\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n\r\n",
		dateHdr, len(stockNginx404HTML),
	)
	_ = rawConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if isHead {
		_, _ = rawConn.Write([]byte(headers))
	} else {
		_, _ = rawConn.Write([]byte(headers + stockNginx404HTML))
	}
	_ = rawConn.Close()
}

const httpTimeFormat = "Mon, 02 Jan 2006 15:04:05 GMT"

func looksLikeHTTPRequest(buf []byte) bool {
	if len(buf) < 4 {
		return false
	}
	switch string(buf[:4]) {
	case "GET ", "HEAD", "POST", "PUT ", "OPT ", "PRI ":
		return true
	default:
		return false
	}
}

type PrefixedConn struct {
	net.Conn
	prefix bytes.Buffer
}

func NewPrefixedConn(c net.Conn, initial []byte) net.Conn {
	if len(initial) == 0 {
		return c
	}
	pc := &PrefixedConn{Conn: c}
	pc.prefix.Write(initial)
	return pc
}

func (p *PrefixedConn) Read(b []byte) (int, error) {
	if p.prefix.Len() > 0 {
		return p.prefix.Read(b)
	}
	return p.Conn.Read(b)
}

func (p *PrefixedConn) CloseWrite() error {
	return closeWriteConn(p.Conn)
}

func ListenEndpointRaw(ep *Endpoint) (net.Listener, error) {
	if ep.Path != "" {
		if isWindowsNamedPipePath(ep.Path) {
			return listenWindowsNamedPipe(ep.Path)
		}
		if err := PrepareUnixSocketPath(ep.Path); err != nil {
			return nil, err
		}
		ln, err := net.Listen("unix", ep.Path)
		if err != nil {
			return nil, err
		}
		_ = os.Chmod(ep.Path, 0o600)
		return ln, nil
	}
	addr := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
	return net.Listen("tcp", addr)
}

func BuildServerTLSConfig(certSpec, keySpec string) (*tls.Config, error) {
	certPEM, err := loadPEMBytes(certSpec)
	if err != nil {
		return nil, err
	}
	keyPEM, err := loadPEMBytes(keySpec)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

// AcceptCarrierUpgrade upgrades an accepted socket according to protocol (tcp/tls/ws/wss)
// and diverts non-WebSocket HTTP requests to fallback when appropriate.
func AcceptCarrierUpgrade(sock net.Conn, protocol, wsPath, fallback string) (net.Conn, bool) {
	if tc, ok := sock.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	isTLS := protocol == "tls" || protocol == "wss"
	isWS := protocol == "ws" || protocol == "wss"

	if !isWS && !isTLS {
		return sock, true
	}

	if !isWS {
		_ = sock.SetReadDeadline(time.Now().Add(8 * time.Second))
		var peek [4]byte
		n, err := io.ReadFull(sock, peek[:])
		_ = sock.SetReadDeadline(time.Time{})
		if err != nil {
			if n > 0 && looksLikeHTTPRequest(peek[:n]) {
				HandleProbeFallback(sock, peek[:n], fallback)
				return nil, false
			}
			_ = sock.Close()
			return nil, false
		}
		if looksLikeHTTPRequest(peek[:]) {
			HandleProbeFallback(sock, peek[:], fallback)
			return nil, false
		}
		return NewPrefixedConn(sock, peek[:]), true
	}

	if wsPath == "" {
		wsPath = "/ws"
	}
	_ = sock.SetReadDeadline(time.Now().Add(8 * time.Second))
	var reqBuf bytes.Buffer
	var chunk [4096]byte
	for {
		n, err := sock.Read(chunk[:])
		if n > 0 {
			reqBuf.Write(chunk[:n])
			if idx := bytes.Index(reqBuf.Bytes(), []byte("\r\n\r\n")); idx != -1 {
				_ = sock.SetReadDeadline(time.Time{})
				rawHead := string(reqBuf.Bytes()[:idx])
				remainder := append([]byte(nil), reqBuf.Bytes()[idx+4:]...)
				lines := strings.Split(rawHead, "\r\n")
				reqPath := ""
				validReqLine := false
				if len(lines) > 0 {
					parts := strings.Fields(lines[0])
					if len(parts) == 3 && parts[0] == "GET" && parts[2] == "HTTP/1.1" {
						validReqLine = true
						reqPath, _, _ = strings.Cut(parts[1], "?")
					}
				}
				var upgradeHdr, secKey string
				for _, l := range lines[1:] {
					if k, v, ok := strings.Cut(l, ":"); ok {
						switch strings.ToLower(strings.TrimSpace(k)) {
						case "upgrade":
							upgradeHdr = strings.ToLower(strings.TrimSpace(v))
						case "sec-websocket-key":
							secKey = strings.TrimSpace(v)
						}
					}
				}
				if !validReqLine || reqPath != wsPath || upgradeHdr != "websocket" || secKey == "" {
					HandleProbeFallback(sock, reqBuf.Bytes(), fallback)
					return nil, false
				}

				sum := sha1.Sum([]byte(secKey + wsGUID))
				acceptVal := base64.StdEncoding.EncodeToString(sum[:])
				resp := fmt.Sprintf(
					"HTTP/1.1 101 Switching Protocols\r\n"+
						"Server: nginx\r\n"+
						"Date: %s\r\n"+
						"Upgrade: websocket\r\n"+
						"Connection: Upgrade\r\n"+
						"Sec-WebSocket-Accept: %s\r\n\r\n",
					time.Now().UTC().Format(httpTimeFormat),
					acceptVal,
				)
				if _, werr := sock.Write([]byte(resp)); werr != nil {
					_ = sock.Close()
					return nil, false
				}
				return NewWebSocketConn(sock, false, remainder), true
			}
			if reqBuf.Len() > maxHTTPUpgradeHeader {
				_ = sock.Close()
				return nil, false
			}
		}
		if err != nil {
			_ = sock.Close()
			return nil, false
		}
	}
}

type closeWriter interface {
	CloseWrite() error
}

func closeWriteConn(c net.Conn) error {
	if cw, ok := c.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

// BridgeConns bidirectionally copies between two connections with half-close propagation.
func BridgeConns(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, err := io.CopyBuffer(dst, src, buf)
		if err != nil {
			_ = dst.Close()
			_ = src.Close()
			return
		}
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	go copyOne(b, a)
	go copyOne(a, b)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

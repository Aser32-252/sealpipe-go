package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

const maxHTTPProxyHeaderBytes = 32 * 1024

type HTTPProxyRequestEvent struct {
	Mode     string
	Mux      bool
	Method   string
	Host     string
	Port     int
	HopCount int
}

type HTTPProxyOptions struct {
	Listen           string
	Key              *core.Identity
	Mode             string
	Mux              bool
	Pool             *MuxCircuitPool
	PoolSize         int
	Hops             []HopConfig
	Exit             HopConfig
	HandshakeTimeout time.Duration
	TLSCA            string
	TLSServerName    string
	TLSInsecure      bool
	OnRequest        func(HTTPProxyRequestEvent)
	OnError          func(error)
}

type LocalHTTPProxy struct {
	listener  net.Listener
	ep        *core.Endpoint
	pool      *MuxCircuitPool
	ownsPool  bool
	closeOnce sync.Once
}

func (p *LocalHTTPProxy) Addr() net.Addr {
	return p.listener.Addr()
}

func (p *LocalHTTPProxy) EndpointString() string {
	return core.FormatNetAddr(p.listener.Addr(), "tcp", "")
}

func (p *LocalHTTPProxy) Close() error {
	var err error
	p.closeOnce.Do(func() {
		if p.ownsPool && p.pool != nil {
			p.pool.Close()
		}
		err = p.listener.Close()
		if p.ep != nil && p.ep.Path != "" {
			_ = core.PrepareUnixSocketPath(p.ep.Path)
		}
	})
	return err
}

func StartLocalHTTPProxy(opts HTTPProxyOptions) (*LocalHTTPProxy, error) {
	if opts.Mode == "" {
		opts.Mode = "onion"
	}
	if _, err := GetMode(opts.Mode); err != nil {
		return nil, err
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 10 * time.Second
	}

	ep, err := core.ParseEndpoint(opts.Listen, "127.0.0.1")
	if err != nil {
		return nil, err
	}

	muxPool := opts.Pool
	ownsPool := false
	if muxPool == nil && opts.Mux {
		pSize := opts.PoolSize
		if pSize < 1 {
			pSize = 2
		}
		muxPool, err = NewMuxCircuitPool(PoolOptions{
			Key:              opts.Key,
			Mode:             opts.Mode,
			Hops:             opts.Hops,
			Exit:             opts.Exit,
			PoolSize:         pSize,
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

	ln, err := core.ListenEndpointRaw(ep)
	if err != nil {
		if ownsPool && muxPool != nil {
			muxPool.Close()
		}
		return nil, err
	}

	hopCount := len(opts.Hops)
	if muxPool != nil {
		hopCount = muxPool.HopCount()
	}

	proxy := &LocalHTTPProxy{
		listener: ln,
		ep:       ep,
		pool:     muxPool,
		ownsPool: ownsPool,
	}

	go func() {
		for {
			localSock, aerr := ln.Accept()
			if aerr != nil {
				if errors.Is(aerr, net.ErrClosed) {
					return
				}
				continue
			}
			go handleHTTPProxyConn(localSock, opts, muxPool, hopCount)
		}
	}()

	return proxy, nil
}

func handleHTTPProxyConn(localSock net.Conn, opts HTTPProxyOptions, muxPool *MuxCircuitPool, hopCount int) {
	if tc, ok := localSock.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	rawHead, bodyRem, err := readInitialHTTPHeader(localSock, 10*time.Second)
	if err != nil {
		_ = localSock.Close()
		return
	}

	lines := strings.Split(rawHead, "\r\n")
	reqParts := strings.Fields(lines[0])
	if len(reqParts) != 3 || (!strings.HasPrefix(reqParts[2], "HTTP/1.0") && !strings.HasPrefix(reqParts[2], "HTTP/1.1")) {
		writeBadGateway(localSock, errors.New("malformed HTTP request line"))
		return
	}
	method, target, httpVer := reqParts[0], reqParts[1], reqParts[2]
	headers := lines[1:]

	var host string
	var port int
	var rewrittenHead []byte

	if method == "CONNECT" {
		h, p, perr := parseConnectAuthority(target)
		if perr != nil {
			writeBadGateway(localSock, perr)
			return
		}
		host, port = h, p
	} else {
		var u *url.URL
		if strings.HasPrefix(strings.ToLower(target), "http://") {
			u, err = url.Parse(target)
		} else {
			hostHdr := ""
			for _, hline := range headers {
				if k, v, ok := strings.Cut(hline, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "host") {
					hostHdr = strings.TrimSpace(v)
					break
				}
			}
			if hostHdr == "" {
				writeBadGateway(localSock, errors.New("HTTP proxy request requires absolute http:// URI or Host header"))
				return
			}
			u, err = url.Parse("http://" + hostHdr + target)
		}
		if err != nil || u == nil || u.Scheme != "http" {
			writeBadGateway(localSock, fmt.Errorf("unsupported HTTP proxy target: %s", target))
			return
		}
		host = u.Hostname()
		port = 80
		if pStr := u.Port(); pStr != "" {
			port, _ = strconv.Atoi(pStr)
		}
		originPath := u.EscapedPath()
		if originPath == "" {
			originPath = "/"
		}
		if u.RawQuery != "" {
			originPath += "?" + u.RawQuery
		}

		filtered := make([]string, 0, len(headers)+2)
		filtered = append(filtered, "Host: "+u.Host)
		for _, hline := range headers {
			k, _, ok := strings.Cut(hline, ":")
			if !ok {
				continue
			}
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "host" || lk == "proxy-connection" || lk == "proxy-authorization" || lk == "connection" {
				continue
			}
			filtered = append(filtered, hline)
		}
		filtered = append(filtered, "Connection: close")
		rewrittenHead = []byte(fmt.Sprintf("%s %s %s\r\n%s\r\n\r\n", method, originPath, httpVer, strings.Join(filtered, "\r\n")))
	}

	if host == "" || port < 1 || port > 65535 {
		writeBadGateway(localSock, fmt.Errorf("invalid target destination: %s", target))
		return
	}

	if opts.OnRequest != nil {
		opts.OnRequest(HTTPProxyRequestEvent{
			Mode:     opts.Mode,
			Mux:      muxPool != nil && opts.Mux,
			Method:   method,
			Host:     host,
			Port:     port,
			HopCount: hopCount,
		})
	}

	var remoteConn net.Conn
	ctx, cancel := context.WithTimeout(context.Background(), opts.HandshakeTimeout*2)
	if muxPool != nil && opts.Mux {
		remoteConn, err = muxPool.OpenTargetStream(ctx, host, port)
	} else {
		var circuit net.Conn
		circuit, err = OpenProxyCircuit(ctx, CircuitOptions{
			Mode:             opts.Mode,
			Key:              opts.Key,
			Hops:             opts.Hops,
			Exit:             opts.Exit,
			HandshakeTimeout: opts.HandshakeTimeout,
			TLSCA:            opts.TLSCA,
			TLSServerName:    opts.TLSServerName,
			TLSInsecure:      opts.TLSInsecure,
		})
		if err == nil {
			reqBytes, _ := EncodeControlRequest(CmdExitConnect, map[string]any{"host": host, "port": port})
			if _, werr := circuit.Write(reqBytes); werr != nil {
				_ = circuit.Close()
				err = werr
			} else {
				remoteConn, err = ReadControlResponse(circuit, opts.HandshakeTimeout)
				if err != nil {
					_ = circuit.Close()
				}
			}
		}
	}
	cancel()

	if err != nil {
		if opts.OnError != nil {
			opts.OnError(err)
		}
		writeBadGateway(localSock, err)
		return
	}

	if method == "CONNECT" {
		if _, werr := localSock.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); werr != nil {
			_ = remoteConn.Close()
			_ = localSock.Close()
			return
		}
		if len(bodyRem) > 0 {
			_, _ = remoteConn.Write(bodyRem)
		}
	} else {
		_, _ = remoteConn.Write(rewrittenHead)
		if len(bodyRem) > 0 {
			_, _ = remoteConn.Write(bodyRem)
		}
	}

	core.BridgeConns(localSock, remoteConn)
}

func parseConnectAuthority(target string) (string, int, error) {
	if strings.HasPrefix(target, "[") {
		closeIdx := strings.IndexByte(target, ']')
		if closeIdx == -1 {
			return "", 0, errors.New("invalid IPv6 CONNECT authority")
		}
		host := target[1:closeIdx]
		port := 443
		if closeIdx+1 < len(target) && target[closeIdx+1] == ':' {
			var err error
			port, err = strconv.Atoi(target[closeIdx+2:])
			if err != nil {
				return "", 0, err
			}
		}
		return host, port, nil
	}
	idx := strings.LastIndexByte(target, ':')
	if idx == -1 {
		return target, 443, nil
	}
	port, err := strconv.Atoi(target[idx+1:])
	if err != nil {
		return "", 0, err
	}
	return target[:idx], port, nil
}

func readInitialHTTPHeader(sock net.Conn, timeout time.Duration) (string, []byte, error) {
	_ = sock.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = sock.SetReadDeadline(time.Time{}) }()

	var buf bytes.Buffer
	var chunk [4096]byte
	for {
		n, err := sock.Read(chunk[:])
		if n > 0 {
			buf.Write(chunk[:n])
			if idx := bytes.Index(buf.Bytes(), []byte("\r\n\r\n")); idx != -1 {
				raw := string(buf.Bytes()[:idx])
				rem := append([]byte(nil), buf.Bytes()[idx+4:]...)
				return raw, rem, nil
			}
			if buf.Len() > maxHTTPProxyHeaderBytes {
				return "", nil, errors.New("HTTP proxy header too large")
			}
		}
		if err != nil {
			return "", nil, err
		}
	}
}

func writeBadGateway(sock net.Conn, err error) {
	body := fmt.Sprintf("Bad Gateway: %v\n", err)
	resp := fmt.Sprintf(
		"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body,
	)
	_ = sock.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = sock.Write([]byte(resp))
	_ = sock.Close()
}

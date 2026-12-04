package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

const (
	socksVer            byte = 0x05
	socksAuthNone       byte = 0x00
	socksAuthUserPass   byte = 0x02
	socksAuthNoAccept   byte = 0xff
	socksCmdConnect     byte = 0x01
	socksCmdUDPAssoc    byte = 0x03
	socksRepOK          byte = 0x00
	socksRepGenFailure  byte = 0x01
	socksRepNetUnreach  byte = 0x03
	socksRepHostUnreach byte = 0x04
	socksRepConnRefused byte = 0x05
	socksRepCmdUnsup    byte = 0x07
	socksRepAtypUnsup   byte = 0x08
)

type SOCKS5ProxyOptions struct {
	Listen           string
	Key              *core.Identity
	Mode             string
	Mux              bool
	Pool             *MuxCircuitPool
	PoolSize         int
	Hops             []HopConfig
	Exit             HopConfig
	Auth             *SocksAuthConfig
	HandshakeTimeout time.Duration
	TLSCA            string
	TLSServerName    string
	TLSInsecure      bool
	OnRequest        func(HTTPProxyRequestEvent)
	OnError          func(error)
}

type LocalSOCKS5Proxy struct {
	listener   net.Listener
	ep         *core.Endpoint
	pool       *MuxCircuitPool
	ownsPool   bool
	udpMu      sync.Mutex
	udpRelays  map[*net.UDPConn]struct{}
	lazyPoolMu sync.Mutex
	closeOnce  sync.Once
}

func (p *LocalSOCKS5Proxy) Addr() net.Addr {
	return p.listener.Addr()
}

func (p *LocalSOCKS5Proxy) EndpointString() string {
	return core.FormatNetAddr(p.listener.Addr(), "tcp", "")
}

func (p *LocalSOCKS5Proxy) Close() error {
	var err error
	p.closeOnce.Do(func() {
		p.udpMu.Lock()
		for u := range p.udpRelays {
			_ = u.Close()
		}
		p.udpRelays = make(map[*net.UDPConn]struct{})
		p.udpMu.Unlock()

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

func StartLocalSOCKS5Proxy(opts SOCKS5ProxyOptions) (*LocalSOCKS5Proxy, error) {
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

	sp := &LocalSOCKS5Proxy{
		listener:  ln,
		ep:        ep,
		pool:      muxPool,
		ownsPool:  ownsPool,
		udpRelays: make(map[*net.UDPConn]struct{}),
	}

	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				if errors.Is(aerr, net.ErrClosed) {
					return
				}
				continue
			}
			go sp.handleConn(conn, opts)
		}
	}()

	return sp, nil
}

func (p *LocalSOCKS5Proxy) ensureUDPPool(opts SOCKS5ProxyOptions) (*MuxCircuitPool, error) {
	p.lazyPoolMu.Lock()
	defer p.lazyPoolMu.Unlock()
	if p.pool != nil {
		return p.pool, nil
	}
	created, err := NewMuxCircuitPool(PoolOptions{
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
	p.pool = created
	p.ownsPool = true
	return created, nil
}

func buildSocksReply(rep byte, bindHost string, bindPort int) []byte {
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	addrHdr, err := EncodeUDPAddressHeader(bindHost, bindPort)
	if err != nil {
		addrHdr = []byte{AtypIPv4, 0, 0, 0, 0, 0, 0}
	}
	out := make([]byte, 3+len(addrHdr))
	out[0] = socksVer
	out[1] = rep
	out[2] = 0x00
	copy(out[3:], addrHdr)
	return out
}

func mapErrorToSocksRep(err error) byte {
	if err == nil {
		return socksRepOK
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection refused") || strings.Contains(msg, "econnrefused"):
		return socksRepConnRefused
	case strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "enetunreach"):
		return socksRepNetUnreach
	case strings.Contains(msg, "no such host") || strings.Contains(msg, "no dns records") || strings.Contains(msg, "ehostunreach") || strings.Contains(msg, "enotfound"):
		return socksRepHostUnreach
	default:
		return socksRepGenFailure
	}
}

func normalizeIPString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func isLoopbackStr(ipStr string) bool {
	return ipStr == "127.0.0.1" || ipStr == "::1"
}

func (p *LocalSOCKS5Proxy) handleConn(localSock net.Conn, opts SOCKS5ProxyOptions) {
	if tc, ok := localSock.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = localSock.SetDeadline(time.Now().Add(opts.HandshakeTimeout))

	var greet [2]byte
	if _, err := io.ReadFull(localSock, greet[:]); err != nil || greet[0] != socksVer || greet[1] == 0 {
		_ = localSock.Close()
		return
	}
	methods := make([]byte, int(greet[1]))
	if _, err := io.ReadFull(localSock, methods); err != nil {
		_ = localSock.Close()
		return
	}

	hasMethod := func(m byte) bool {
		for _, x := range methods {
			if x == m {
				return true
			}
		}
		return false
	}

	if opts.Auth != nil {
		if !hasMethod(socksAuthUserPass) {
			_, _ = localSock.Write([]byte{socksVer, socksAuthNoAccept})
			_ = localSock.Close()
			return
		}
		if _, err := localSock.Write([]byte{socksVer, socksAuthUserPass}); err != nil {
			_ = localSock.Close()
			return
		}
		var uHdr [2]byte
		if _, err := io.ReadFull(localSock, uHdr[:]); err != nil || uHdr[0] != 0x01 {
			_ = localSock.Close()
			return
		}
		uname := make([]byte, int(uHdr[1]))
		if _, err := io.ReadFull(localSock, uname); err != nil {
			_ = localSock.Close()
			return
		}
		var pLen [1]byte
		if _, err := io.ReadFull(localSock, pLen[:]); err != nil {
			_ = localSock.Close()
			return
		}
		pass := make([]byte, int(pLen[0]))
		if _, err := io.ReadFull(localSock, pass); err != nil {
			_ = localSock.Close()
			return
		}
		if string(uname) != opts.Auth.Username || string(pass) != opts.Auth.Password {
			_, _ = localSock.Write([]byte{0x01, 0x01})
			_ = localSock.Close()
			return
		}
		if _, err := localSock.Write([]byte{0x01, 0x00}); err != nil {
			_ = localSock.Close()
			return
		}
	} else {
		if !hasMethod(socksAuthNone) {
			_, _ = localSock.Write([]byte{socksVer, socksAuthNoAccept})
			_ = localSock.Close()
			return
		}
		if _, err := localSock.Write([]byte{socksVer, socksAuthNone}); err != nil {
			_ = localSock.Close()
			return
		}
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(localSock, reqHdr[:]); err != nil || reqHdr[0] != socksVer {
		_ = localSock.Close()
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]

	var host string
	switch atyp {
	case AtypIPv4:
		var ip4 [4]byte
		if _, err := io.ReadFull(localSock, ip4[:]); err != nil {
			_ = localSock.Close()
			return
		}
		host = BytesToIPv4(ip4[:])
	case AtypDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(localSock, dlen[:]); err != nil || dlen[0] == 0 {
			_ = localSock.Close()
			return
		}
		dbuf := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(localSock, dbuf); err != nil {
			_ = localSock.Close()
			return
		}
		host = string(dbuf)
	case AtypIPv6:
		var ip6 [16]byte
		if _, err := io.ReadFull(localSock, ip6[:]); err != nil {
			_ = localSock.Close()
			return
		}
		host = BytesToIPv6(ip6[:])
	default:
		_, _ = localSock.Write(buildSocksReply(socksRepAtypUnsup, "0.0.0.0", 0))
		_ = localSock.Close()
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(localSock, portBuf[:]); err != nil {
		_ = localSock.Close()
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	_ = localSock.SetDeadline(time.Time{})

	hopCount := len(opts.Hops)
	if p.pool != nil {
		hopCount = p.pool.HopCount()
	}

	if cmd == socksCmdConnect {
		if host == "" || port < 1 || port > 65535 {
			_, _ = localSock.Write(buildSocksReply(socksRepGenFailure, "0.0.0.0", 0))
			_ = localSock.Close()
			return
		}
		if opts.OnRequest != nil {
			opts.OnRequest(HTTPProxyRequestEvent{
				Mode:     opts.Mode,
				Mux:      p.pool != nil && opts.Mux,
				Method:   "SOCKS5-CONNECT",
				Host:     host,
				Port:     port,
				HopCount: hopCount,
			})
		}

		var remoteConn net.Conn
		var err error
		ctx, cancel := context.WithTimeout(context.Background(), opts.HandshakeTimeout*2)
		if p.pool != nil && opts.Mux {
			remoteConn, err = p.pool.OpenTargetStream(ctx, host, port)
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
			_, _ = localSock.Write(buildSocksReply(mapErrorToSocksRep(err), "0.0.0.0", 0))
			_ = localSock.Close()
			return
		}

		if _, werr := localSock.Write(buildSocksReply(socksRepOK, "0.0.0.0", 0)); werr != nil {
			_ = remoteConn.Close()
			_ = localSock.Close()
			return
		}
		core.BridgeConns(localSock, remoteConn)
		return
	}

	if cmd == socksCmdUDPAssoc {
		if opts.OnRequest != nil {
			h := host
			if h == "" {
				h = "0.0.0.0"
			}
			opts.OnRequest(HTTPProxyRequestEvent{
				Mode:     opts.Mode,
				Mux:      true,
				Method:   "SOCKS5-UDP",
				Host:     h,
				Port:     port,
				HopCount: hopCount,
			})
		}

		bindIP := net.ParseIP("127.0.0.1")
		if tcpAddr, ok := localSock.LocalAddr().(*net.TCPAddr); ok && tcpAddr.IP != nil && !tcpAddr.IP.IsUnspecified() {
			bindIP = tcpAddr.IP
		}
		udpNet := "udp4"
		if bindIP.To4() == nil {
			udpNet = "udp6"
		}
		udpRelay, err := net.ListenUDP(udpNet, &net.UDPAddr{IP: bindIP, Port: 0})
		if err != nil {
			_, _ = localSock.Write(buildSocksReply(socksRepGenFailure, "0.0.0.0", 0))
			_ = localSock.Close()
			return
		}

		p.udpMu.Lock()
		p.udpRelays[udpRelay] = struct{}{}
		p.udpMu.Unlock()

		expectedClientIP := ""
		if rAddr, ok := localSock.RemoteAddr().(*net.TCPAddr); ok {
			expectedClientIP = normalizeIPString(rAddr.IP)
		}

		var peerMu sync.RWMutex
		var clientUDPPeer *net.UDPAddr
		if host != "" && host != "0.0.0.0" && host != "::" && port > 0 {
			if parsedIP := net.ParseIP(host); parsedIP != nil {
				clientUDPPeer = &net.UDPAddr{IP: parsedIP, Port: port}
			}
		}

		var assocClosed atomic.Bool
		var udpAssoc *UDPAssociation
		closeAssoc := func() {
			if !assocClosed.CompareAndSwap(false, true) {
				return
			}
			p.udpMu.Lock()
			delete(p.udpRelays, udpRelay)
			p.udpMu.Unlock()
			_ = udpRelay.Close()
			if udpAssoc != nil {
				udpAssoc.Close()
			}
			_ = localSock.Close()
		}

		pool, perr := p.ensureUDPPool(opts)
		if perr != nil {
			closeAssoc()
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), opts.HandshakeTimeout*2)
		udpAssoc, err = pool.OpenUDPAssociation(ctx, func(encodedPayload []byte) {
			peerMu.RLock()
			dst := clientUDPPeer
			peerMu.RUnlock()
			if dst == nil {
				return
			}
			socksPkt := make([]byte, 3+len(encodedPayload))
			copy(socksPkt[3:], encodedPayload)
			_, _ = udpRelay.WriteToUDP(socksPkt, dst)
		}, closeAssoc)
		cancel()
		if err != nil {
			if opts.OnError != nil {
				opts.OnError(err)
			}
			_, _ = localSock.Write(buildSocksReply(socksRepGenFailure, "0.0.0.0", 0))
			closeAssoc()
			return
		}

		go func() {
			var buf [65536]byte
			for {
				n, rinfo, rerr := udpRelay.ReadFromUDP(buf[:])
				if rerr != nil {
					closeAssoc()
					return
				}
				if n < 4 || rinfo == nil {
					continue
				}
				if buf[0] != 0x00 || buf[1] != 0x00 || buf[2] != 0x00 {
					continue
				}
				senderIP := normalizeIPString(rinfo.IP)
				if expectedClientIP != "" && senderIP != expectedClientIP &&
					!(isLoopbackStr(senderIP) && isLoopbackStr(expectedClientIP)) {
					continue
				}
				if _, derr := DecodeUDPPacket(buf[3:n]); derr != nil {
					continue
				}
				peerMu.Lock()
				clientUDPPeer = rinfo
				peerMu.Unlock()
				udpAssoc.SendRaw(append([]byte(nil), buf[3:n]...))
			}
		}()

		boundUDP := udpRelay.LocalAddr().(*net.UDPAddr)
		replyHost := normalizeIPString(boundUDP.IP)
		if _, werr := localSock.Write(buildSocksReply(socksRepOK, replyHost, boundUDP.Port)); werr != nil {
			closeAssoc()
			return
		}

		var drain [256]byte
		for {
			if _, rerr := localSock.Read(drain[:]); rerr != nil {
				closeAssoc()
				return
			}
		}
	}

	_, _ = localSock.Write(buildSocksReply(socksRepCmdUnsup, "0.0.0.0", 0))
	_ = localSock.Close()
}

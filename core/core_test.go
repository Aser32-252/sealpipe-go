package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func generateSelfSignedCertPEM(t *testing.T, host string) (certPEM string, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(cPEM), string(kPEM)
}

func TestIdentityAndCipherRatchet(t *testing.T) {
	srvID, err := GenerateIdentity("prod-edge-1")
	if err != nil {
		t.Fatal(err)
	}
	parsedPriv, err := ParsePrivateKeyPEM([]byte(srvID.PrivateKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	if parsedPriv.Fingerprint != srvID.Fingerprint {
		t.Fatalf("fingerprint mismatch: %s vs %s", parsedPriv.Fingerprint, srvID.Fingerprint)
	}
	pubEntry, err := ParsePublicKey(srvID.PublicKeyLine)
	if err != nil {
		t.Fatal(err)
	}
	if pubEntry.Comment != "prod-edge-1" || !bytes.Equal(pubEntry.SPKIDER, srvID.SPKIDER) {
		t.Fatalf("unexpected parsed public key entry: %+v", pubEntry)
	}

	shared := randomBytes(32)
	th := randomBytes(32)
	cSend, sSend, err := DeriveCipherPair(shared, th, "app")
	if err != nil {
		t.Fatal(err)
	}
	cRecvPeer, _, err := DeriveCipherPair(shared, th, "app")
	if err != nil {
		t.Fatal(err)
	}
	_ = sSend

	wire1, err := cSend.EncryptFrame(MsgData, []byte("hello epoch 0"))
	if err != nil {
		t.Fatal(err)
	}
	fType, fLen := cRecvPeer.DecryptHeader(wire1[:FrameHeaderSize])
	if fType != MsgData || int(fLen) != len(wire1)-FrameHeaderSize {
		t.Fatalf("decrypted header mismatch: type=%x len=%d", fType, fLen)
	}
	plain1, err := cRecvPeer.Decrypt(fType, wire1[FrameHeaderSize:])
	if err != nil || string(plain1) != "hello epoch 0" {
		t.Fatalf("decrypt failed: %v %q", err, plain1)
	}

	if err := cSend.Ratchet(); err != nil {
		t.Fatal(err)
	}
	if err := cRecvPeer.Ratchet(); err != nil {
		t.Fatal(err)
	}
	wire2, err := cSend.EncryptFrame(MsgData, []byte("hello epoch 1"))
	if err != nil {
		t.Fatal(err)
	}
	fType2, _ := cRecvPeer.DecryptHeader(wire2[:FrameHeaderSize])
	plain2, err := cRecvPeer.Decrypt(fType2, wire2[FrameHeaderSize:])
	if err != nil || string(plain2) != "hello epoch 1" {
		t.Fatalf("post-ratchet decrypt failed: %v %q", err, plain2)
	}
}

func TestJSONCAndEndpointParsing(t *testing.T) {
	raw := `{
		// Comment with URL https://example.com
		"endpoint": "wss://relay.example.com/v1/sync", /* block
		comment */
		"ports": [8080, 1080,],
	}`
	m, err := ParseJSONCMap(raw, "inline")
	if err != nil {
		t.Fatal(err)
	}
	if m["endpoint"] != "wss://relay.example.com/v1/sync" {
		t.Fatalf("URL inside JSON string was corrupted: %v", m["endpoint"])
	}

	ep, err := ParseEndpoint("wss://relay.example.com/v1/sync", "")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Protocol != "wss" || ep.Host != "relay.example.com" || ep.Port != 443 || ep.WSPath != "/v1/sync" || ep.ServerName != "relay.example.com" {
		t.Fatalf("unexpected parsed WSS endpoint: %+v", ep)
	}

	pipeEP, err := ParseEndpoint("pipe:sealpipe-local", "")
	if err != nil || pipeEP.Protocol != "unix" || pipeEP.Path != `\\.\pipe\sealpipe-local` {
		t.Fatalf("unexpected Windows pipe endpoint: %+v (%v)", pipeEP, err)
	}
}

func TestTunnelTransportsMuxRekeyAndFallback(t *testing.T) {
	srvKey, _ := GenerateIdentity("srv")
	cliKey, _ := GenerateIdentity("cli")
	authClients, _ := ParseAuthorizedKeys(cliKey.PublicKeyLine)
	srvPubMap, _ := ParseAuthorizedKeys(srvKey.PublicKeyLine)

	// Start a local HTTP fallback backend
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()
	go func() {
		for {
			c, aerr := fbLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var b [1024]byte
				_, _ = conn.Read(b[:])
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfallback-ok"))
			}(c)
		}
	}()

	certPEM, keyPEM := generateSelfSignedCertPEM(t, "127.0.0.1")

	// Test WSS + Mux + Rekey + Fallback
	srv, err := ListenServer(ServerConfig{
		Listen:         "wss://127.0.0.1:0/v1/sync",
		Key:            srvKey,
		AuthorizedKeys: authClients,
		TLSCert:        certPEM,
		TLSKey:         keyPEM,
		Fallback:       fbLn.Addr().String(),
	}, func(tc *TunnelConn) {
		NewMuxSession(tc, MuxSessionOptions{
			Initiator: false,
			OnDatagram: func(chID uint32, payload []byte) {
				// Echo datagram back with upper-case
				_ = NewMuxSession // no-op reference check
				_ = chID
				_ = payload
			},
			OnStream: func(stream *MuxStream, meta []byte, accept StreamAcceptFunc, _ StreamRejectFunc) {
				accept([]byte("ack:" + string(meta)))
				go func() {
					defer stream.Close()
					data, _ := io.ReadAll(stream)
					_, _ = stream.Write(bytes.ToUpper(data))
					_ = stream.CloseWrite()
				}()
			},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Plain HTTPS GET on WSS port must transparently hit fallback backend!
	tlsRaw, err := DialTransport(context.Background(), &Endpoint{
		Protocol: "tls",
		Host:     "127.0.0.1",
		Port:     srv.Addr().(*net.TCPAddr).Port,
	}, TransportOptions{TLSCA: certPEM})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = tlsRaw.Write([]byte("GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"))
	fbResp, err := io.ReadAll(tlsRaw)
	_ = tlsRaw.Close()
	if err != nil || !strings.Contains(string(fbResp), "fallback-ok") {
		t.Fatalf("expected fallback HTTP response, got: %q (err=%v)", string(fbResp), err)
	}

	// 2. Authenticated WSS Tunnel + Rekey + Concurrent Mux Streams
	cliTunnel, err := Dial(context.Background(), DialOptions{
		Endpoint:         srv.EndpointString(),
		Key:              cliKey,
		ServerPublicKeys: srvPubMap,
		TLSCA:            certPEM,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliTunnel.Close()

	if err := cliTunnel.Rekey(); err != nil {
		t.Fatal(err)
	}

	muxCli := NewMuxSession(cliTunnel, MuxSessionOptions{Initiator: true})
	defer muxCli.Close()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			meta := fmt.Sprintf("s-%d", idx)
			st, oerr := muxCli.OpenStream(context.Background(), []byte(meta))
			if oerr != nil {
				t.Errorf("open stream %d: %v", idx, oerr)
				return
			}
			if string(st.ResponseMetadata) != "ack:"+meta {
				t.Errorf("unexpected response meta: %q", st.ResponseMetadata)
				return
			}
			msg := strings.Repeat(fmt.Sprintf("payload-%d-", idx), 3000)
			if _, werr := st.Write([]byte(msg)); werr != nil {
				t.Errorf("write stream %d: %v", idx, werr)
				return
			}
			_ = st.CloseWrite()
			got, rerr := io.ReadAll(st)
			if rerr != nil || string(got) != strings.ToUpper(msg) {
				t.Errorf("stream %d echo mismatch (len=%d err=%v)", idx, len(got), rerr)
			}
		}(i)
	}
	wg.Wait()

	// 3. Unix Domain Socket Tunnel test
	sockPath := filepath.Join(t.TempDir(), "tunnel.sock")
	unixSrv, err := ListenServer(ServerConfig{
		Listen:         sockPath,
		Key:            srvKey,
		AuthorizedKeys: authClients,
	}, func(tc *TunnelConn) {
		defer tc.Close()
		buf, _ := io.ReadAll(tc)
		_, _ = tc.Write(append([]byte("unix:"), buf...))
		_ = tc.CloseWrite()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unixSrv.Close()

	unixCli, err := Dial(context.Background(), DialOptions{
		Endpoint:         "unix:" + sockPath,
		Key:              cliKey,
		ServerPublicKeys: srvPubMap,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = unixCli.Write([]byte("ping"))
	_ = unixCli.CloseWrite()
	unixReply, err := io.ReadAll(unixCli)
	_ = unixCli.Close()
	if err != nil || string(unixReply) != "unix:ping" {
		t.Fatalf("unix socket reply mismatch: %q (%v)", string(unixReply), err)
	}
}

func TestSendDatagramRejectsOversizedPayload(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	s1 := NewMuxSession(c1, MuxSessionOptions{Initiator: true})
	defer s1.Close()
	s2 := NewMuxSession(c2, MuxSessionOptions{Initiator: false})
	defer s2.Close()

	oversized := make([]byte, 65537)
	err := s1.SendDatagram(1, oversized)
	if err == nil || !HasErrorCode(err, "ERR_MUX_FRAME_TOO_LARGE") {
		t.Fatalf("expected ERR_MUX_FRAME_TOO_LARGE for 65537B datagram, got: %v", err)
	}
	if s1.IsClosed() || s2.IsClosed() {
		t.Fatal("oversized SendDatagram should fail locally without closing MuxSession")
	}
}

func TestFrameParserConcurrentCloseNoRace(t *testing.T) {
	srvID, err := GenerateIdentity("srv")
	if err != nil {
		t.Fatal(err)
	}
	cliID, err := GenerateIdentity("cli")
	if err != nil {
		t.Fatal(err)
	}
	srvPub, err := LoadAuthorizedKeys(srvID.PublicKeyLine)
	if err != nil {
		t.Fatal(err)
	}
	for iter := 0; iter < 15; iter++ {
		c1, c2 := net.Pipe()
		srv, err := NewTunnelConn(c1, TunnelOptions{
			Role:           "server",
			Key:            srvID,
			AllowAnyClient: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		cli, err := NewTunnelConn(c2, TunnelOptions{
			Role:             "client",
			Key:              cliID,
			ServerPublicKeys: srvPub,
		})
		if err != nil {
			t.Fatal(err)
		}
		errCh := make(chan error, 2)
		go func() { errCh <- srv.Handshake(context.Background()) }()
		go func() { errCh <- cli.Handshake(context.Background()) }()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
		go func() {
			for j := 0; j < 20; j++ {
				if _, werr := cli.Write([]byte("concurrent-close-frame")); werr != nil {
					return
				}
			}
		}()
		time.Sleep(1 * time.Millisecond)
		_ = srv.Close()
		_ = cli.Close()
	}
}

func TestRekeyFlag0EnforcesFloodLimit(t *testing.T) {
	srvID, err := GenerateIdentity("srv")
	if err != nil {
		t.Fatal(err)
	}
	cliID, err := GenerateIdentity("cli")
	if err != nil {
		t.Fatal(err)
	}
	srvPub, err := LoadAuthorizedKeys(srvID.PublicKeyLine)
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srv, err := NewTunnelConn(c1, TunnelOptions{Role: "server", Key: srvID, AllowAnyClient: true})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := NewTunnelConn(c2, TunnelOptions{Role: "client", Key: cliID, ServerPublicKeys: srvPub})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	defer cli.Close()

	errCh := make(chan error, 2)
	go func() { errCh <- srv.Handshake(context.Background()) }()
	go func() { errCh <- cli.Handshake(context.Background()) }()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}

	// Sending >64 MsgRekey(0x00) frames within 1 second must trigger ERR_REKEY_FLOOD.
	for i := 0; i < 80; i++ {
		if err := cli.performSendRekey(false); err != nil {
			break
		}
	}
	buf := make([]byte, 16)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, rerr := srv.Read(buf)
	if rerr == nil || !HasErrorCode(rerr, "ERR_REKEY_FLOOD") {
		t.Fatalf("expected ERR_REKEY_FLOOD for >64 MsgRekey(0x00) frames, got: %v", rerr)
	}
}

func TestMuxMaxConcurrentStreamsCap(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	blockCh := make(chan struct{})
	defer close(blockCh)

	srvMux := NewMuxSession(c1, MuxSessionOptions{
		Initiator:            false,
		MaxConcurrentStreams: 4,
		OnStream: func(st *MuxStream, meta []byte, accept StreamAcceptFunc, reject StreamRejectFunc) {
			accept(nil)
			<-blockCh
		},
	})
	defer srvMux.Close()
	cliMux := NewMuxSession(c2, MuxSessionOptions{Initiator: true})
	defer cliMux.Close()

	for i := 0; i < 4; i++ {
		if _, err := cliMux.OpenStream(context.Background(), []byte(`{"type":"tcp"}`)); err != nil {
			t.Fatalf("stream %d should succeed: %v", i, err)
		}
	}
	if _, err := cliMux.OpenStream(context.Background(), []byte(`{"type":"tcp"}`)); err == nil {
		t.Fatal("expected 5th concurrent stream to be rejected by MaxConcurrentStreams=4")
	}
}

func TestWSPathRejectsCRLFAndControlFrameOversize(t *testing.T) {
	if _, err := ParseEndpoint("ws://127.0.0.1:8080/a HTTP/1.1\r\nX-Injected: 1", "127.0.0.1"); err == nil {
		t.Fatal("expected ParseEndpoint to reject CRLF/whitespace in wsPath")
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	wsSrv := NewWebSocketConn(c1, false, nil)
	go func() {
		_, _ = c2.Write(encodeWSFrame(0x09, make([]byte, 126), true))
	}()
	buf := make([]byte, 32)
	if _, err := wsSrv.Read(buf); err == nil {
		t.Fatal("expected WebSocketConn to reject >125-byte Ping control frame")
	}
}

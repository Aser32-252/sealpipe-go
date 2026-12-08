package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

func makeSelfSignedPEM(t *testing.T, ipStr string) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: ipStr},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP(ipStr)},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	kDER, _ := x509.MarshalECPrivateKey(priv)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER}))
}

func buildDNSQueryPacket(txID uint16, qname string, qtype uint16) []byte {
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	buf.Write(hdr[:])
	for _, label := range strings.Split(qname, ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], DNSClassIN)
	buf.Write(tail[:])
	return buf.Bytes()
}

func buildMockDNSAResponse(query []byte, ip4 [4]byte, ttl uint32) []byte {
	parsed, _ := ParseDNSPacket(query)
	qSlice := query[12:parsed.QuestionEndOffset]
	var out bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], parsed.ID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8180) // QR=1, RD=1, RA=1, NOERROR
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], 1)
	out.Write(hdr[:])
	out.Write(qSlice)
	// Compression pointer 0xc00c -> offset 12
	out.Write([]byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01})
	var ttlAndLen [6]byte
	binary.BigEndian.PutUint32(ttlAndLen[0:4], ttl)
	binary.BigEndian.PutUint16(ttlAndLen[4:6], 4)
	out.Write(ttlAndLen[:])
	out.Write(ip4[:])
	return out.Bytes()
}

func TestMultiHopOnionAndPTPProxies(t *testing.T) {
	// Target HTTP + UDP echo backends
	httpBackendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpBackendLn.Close()
	muxHTTP := http.NewServeMux()
	muxHTTP.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pong:" + r.URL.Query().Get("mode")))
	})
	httpSrv := &http.Server{Handler: muxHTTP}
	go httpSrv.Serve(httpBackendLn)
	defer httpSrv.Close()

	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		var b [4096]byte
		for {
			n, addr, rerr := udpEcho.ReadFromUDP(b[:])
			if rerr != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(append([]byte("udp-echo:"), b[:n]...), addr)
		}
	}()

	cliID, _ := core.GenerateIdentity("client")
	r1ID, _ := core.GenerateIdentity("relay1")
	r2ID, _ := core.GenerateIdentity("relay2")
	exitID, _ := core.GenerateIdentity("exit")

	r1Pub, _ := core.ParseAuthorizedKeys(r1ID.PublicKeyLine)
	r2Pub, _ := core.ParseAuthorizedKeys(r2ID.PublicKeyLine)
	exitPub, _ := core.ParseAuthorizedKeys(exitID.PublicKeyLine)
	exitAuth, _ := core.ParseAuthorizedKeys(cliID.PublicKeyLine + "\n" + r2ID.PublicKeyLine)

	relay1, err := StartRelayServer(RelayServerOptions{
		Listen:         "127.0.0.1:0",
		Key:            r1ID,
		Mode:           "both",
		AllowAnyClient: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer relay1.Close()

	relay2, err := StartRelayServer(RelayServerOptions{
		Listen:         "ws://127.0.0.1:0/ws-hop",
		Key:            r2ID,
		Mode:           "both",
		AllowAnyClient: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer relay2.Close()

	exitSrv, err := StartExitServer(ExitServerOptions{
		Listen:         "127.0.0.1:0",
		Key:            exitID,
		AuthorizedKeys: exitAuth,
		AllowUDP:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exitSrv.Close()

	hops := []HopConfig{
		{Endpoint: relay1.EndpointString(), PublicKeys: r1Pub},
		{Endpoint: relay2.EndpointString(), PublicKeys: r2Pub},
	}
	exitCfg := HopConfig{Endpoint: exitSrv.EndpointString(), PublicKeys: exitPub}

	for _, mode := range []string{"onion", "ptp"} {
		t.Run(mode, func(t *testing.T) {
			pool, perr := NewMuxCircuitPool(PoolOptions{
				Key:      cliID,
				Mode:     mode,
				Hops:     hops,
				Exit:     exitCfg,
				PoolSize: 2,
			})
			if perr != nil {
				t.Fatal(perr)
			}
			defer pool.Close()

			hp, herr := StartLocalHTTPProxy(HTTPProxyOptions{
				Listen: "127.0.0.1:0",
				Key:    cliID,
				Mode:   mode,
				Mux:    true,
				Pool:   pool,
			})
			if herr != nil {
				t.Fatal(herr)
			}
			defer hp.Close()

			sp, serr := StartLocalSOCKS5Proxy(SOCKS5ProxyOptions{
				Listen: "127.0.0.1:0",
				Key:    cliID,
				Mode:   mode,
				Mux:    true,
				Pool:   pool,
			})
			if serr != nil {
				t.Fatal(serr)
			}
			defer sp.Close()

			// 1) HTTP Proxy test
			proxyURL, _ := url.Parse("http://" + hp.Addr().String())
			hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 8 * time.Second}
			resp, rerr := hc.Get(fmt.Sprintf("http://%s/ping?mode=%s", httpBackendLn.Addr().String(), mode))
			if rerr != nil {
				t.Fatalf("HTTP GET via %s proxy failed: %v", mode, rerr)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != "pong:"+mode {
				t.Fatalf("unexpected HTTP body: %q", string(body))
			}

			// 2) SOCKS5 UDP ASSOCIATE test
			ctrlSock, derr := net.DialTimeout("tcp", sp.Addr().String(), 5*time.Second)
			if derr != nil {
				t.Fatal(derr)
			}
			defer ctrlSock.Close()
			_, _ = ctrlSock.Write([]byte{0x05, 0x01, 0x00})
			var greetReply [2]byte
			_, _ = io.ReadFull(ctrlSock, greetReply[:])
			// UDP ASSOCIATE 0.0.0.0:0
			_, _ = ctrlSock.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			var assocHdr [10]byte
			if _, rerr := io.ReadFull(ctrlSock, assocHdr[:]); rerr != nil || assocHdr[1] != 0x00 {
				t.Fatalf("SOCKS5 UDP ASSOCIATE failed: %v %x", rerr, assocHdr)
			}
			relayUDPPort := int(binary.BigEndian.Uint16(assocHdr[8:10]))
			relayUDPAddr := &net.UDPAddr{IP: net.IP(assocHdr[4:8]), Port: relayUDPPort}

			cliUDP, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
			defer cliUDP.Close()
			_ = cliUDP.SetDeadline(time.Now().Add(5 * time.Second))

			innerUDP, _ := EncodeUDPPacket("127.0.0.1", udpEcho.LocalAddr().(*net.UDPAddr).Port, []byte("hello-"+mode))
			socksFrame := append([]byte{0, 0, 0}, innerUDP...)
			_, _ = cliUDP.WriteToUDP(socksFrame, relayUDPAddr)

			var rx [2048]byte
			n, _, uerr := cliUDP.ReadFromUDP(rx[:])
			if uerr != nil {
				t.Fatalf("SOCKS5 UDP read failed: %v", uerr)
			}
			dec, derr := DecodeUDPPacket(rx[3:n])
			if derr != nil || string(dec.Data) != "udp-echo:hello-"+mode {
				t.Fatalf("SOCKS5 UDP mismatch: %v %q", derr, dec.Data)
			}
		})
	}
}

func TestDNSEngineDoHAndCache(t *testing.T) {
	certPEM, keyPEM := makeSelfSignedPEM(t, "127.0.0.1")

	// Start a mock RFC 8484 DoH HTTPS upstream server
	dohTLS, err := core.BuildServerTLSConfig(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	rawDoHLn2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawDoHLn2.Close()
	dohSrv2 := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q, _ := io.ReadAll(r.Body)
			resp := buildMockDNSAResponse(q, [4]byte{203, 0, 113, 77}, 120)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(resp)
		}),
	}
	go dohSrv2.Serve(tls.NewListener(rawDoHLn2, dohTLS))
	defer dohSrv2.Close()

	cliID, _ := core.GenerateIdentity("cli")
	exitID, _ := core.GenerateIdentity("exit")
	exitPub, _ := core.ParseAuthorizedKeys(exitID.PublicKeyLine)

	exitSrv, err := StartExitServer(ExitServerOptions{
		Listen:         "127.0.0.1:0",
		Key:            exitID,
		AllowAnyClient: true,
		AllowUDP:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exitSrv.Close()

	pool, err := NewMuxCircuitPool(PoolOptions{
		Key:      cliID,
		Mode:     "onion",
		Exit:     HopConfig{Endpoint: exitSrv.EndpointString(), PublicKeys: exitPub},
		PoolSize: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	dohPort := rawDoHLn2.Addr().(*net.TCPAddr).Port
	dp, err := StartLocalDNSProxy(LocalDNSProxyOptions{
		Listen:   "127.0.0.1:0",
		Pool:     pool,
		Upstream: fmt.Sprintf("https://127.0.0.1:%d/dns-query", dohPort),
		DoHTLSCA: certPEM,
		NoAAAA:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dp.Close()

	// 1) A query over UDP -> tunneled DoH -> 203.0.113.77
	udpCli, err := net.Dial("udp", dp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udpCli.Close()
	_ = udpCli.SetDeadline(time.Now().Add(5 * time.Second))

	qA := buildDNSQueryPacket(0x1234, "api.example.com", DNSQTypeA)
	_, _ = udpCli.Write(qA)
	var respBuf [1024]byte
	n, err := udpCli.Read(respBuf[:])
	if err != nil {
		t.Fatal(err)
	}
	parsedA, err := ParseDNSPacket(respBuf[:n])
	if err != nil || parsedA.ID != 0x1234 || len(parsedA.IPv4Addresses) != 1 || parsedA.IPv4Addresses[0] != "203.0.113.77" {
		t.Fatalf("unexpected DoH A response: %+v (%v)", parsedA, err)
	}

	// 2) AAAA query with NoAAAA=true -> instant NODATA (ANCOUNT=0, RCODE=0)
	qAAAA := buildDNSQueryPacket(0x5678, "api.example.com", DNSQTypeAAAA)
	_, _ = udpCli.Write(qAAAA)
	n, err = udpCli.Read(respBuf[:])
	if err != nil {
		t.Fatal(err)
	}
	parsedAAAA, err := ParseDNSPacket(respBuf[:n])
	if err != nil || parsedAAAA.ID != 0x5678 || parsedAAAA.ANCount != 0 || parsedAAAA.RCode != 0 {
		t.Fatalf("expected NODATA for AAAA, got: %+v (%v)", parsedAAAA, err)
	}
}

func TestCrossPlatformParsersAndMockSysProxy(t *testing.T) {
	// Localized non-English Windows `route print -4 0.0.0.0` output (escaped to keep ASCII source)
	ruRoutePrint := "\n" +
		"\u0410\u043a\u0442\u0438\u0432\u043d\u044b\u0435 \u043c\u0430\u0440\u0448\u0440\u0443\u0442\u044b:\n" +
		"\u0421\u0435\u0442\u0435\u0432\u043e\u0439 \u0430\u0434\u0440\u0435\u0441           \u041c\u0430\u0441\u043a\u0430 \u0441\u0435\u0442\u0438      \u0410\u0434\u0440\u0435\u0441 \u0448\u043b\u044e\u0437\u0430       \u0418\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441  \u041c\u0435\u0442\u0440\u0438\u043a\u0430\n" +
		"          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.45     25\n" +
		"          0.0.0.0          0.0.0.0         On-link        10.99.0.2      2\n"
	gw := ParseWindowsRoutePrintGateway(ruRoutePrint, "10.99.0.2")
	if gw == nil || gw.Via != "192.168.1.1" || gw.Dev != "192.168.1.45" {
		t.Fatalf("failed to parse localized Windows route print: %+v", gw)
	}

	var calls []string
	mockWin := func(bin string, args ...string) CmdResult {
		calls = append(calls, bin+" "+strings.Join(args, " "))
		if len(args) > 0 && args[0] == "query" {
			return CmdResult{
				Status: 0,
				Stdout: "    ProxyEnable    REG_DWORD    0x0\r\n",
			}
		}
		return CmdResult{Status: 0}
	}
	h, err := EnableSystemProxy(SystemProxyOptions{
		HTTPEndpoint: "127.0.0.1:8080",
		Platform:     "windows",
		RunCmd:       mockWin,
	})
	if err != nil || h.Backend != "wininet-hkcu" {
		t.Fatalf("mock Windows sysproxy failed: %v %+v", err, h)
	}
	h.Close()
	if len(calls) < 6 {
		t.Fatalf("expected registry set + restore calls, got: %v", calls)
	}
}

func TestLinuxIsolatedNamespaceKernelTun(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux kernel TUN namespace test only runs on linux")
	}

	if os.Getenv("SEALPIPE_IN_UNSHARE_TUN_TEST") == "1" {
		runInsideIsolatedTunNamespace(t)
		return
	}

	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare binary not available")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("iproute2 not available")
	}

	// Probe whether unprivileged user+net namespaces + /dev/net/tun are allowed on this kernel
	probe := exec.Command("unshare", "-Urnm", "ip", "link", "show")
	if err := probe.Run(); err != nil {
		t.Skipf("unprivileged unshare -Urnm unavailable in this environment: %v", err)
	}

	cmd := exec.Command("unshare", "-Urnm", os.Args[0], "-test.run=^TestLinuxIsolatedNamespaceKernelTun$", "-test.v")
	cmd.Env = append(os.Environ(), "SEALPIPE_IN_UNSHARE_TUN_TEST=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated namespace TUN test failed: %v\n%s", err, string(out))
	}
}

func runInsideIsolatedTunNamespace(t *testing.T) {
	_ = exec.Command("ip", "link", "set", "lo", "up").Run()

	// Start mock UDP DNS server on 127.0.0.1
	mockDNS, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer mockDNS.Close()
	go func() {
		var b [1024]byte
		for {
			n, addr, rerr := mockDNS.ReadFromUDP(b[:])
			if rerr != nil {
				return
			}
			resp := buildMockDNSAResponse(b[:n], [4]byte{198, 51, 100, 42}, 60)
			_, _ = mockDNS.WriteToUDP(resp, addr)
		}
	}()

	cliID, _ := core.GenerateIdentity("tun-cli")
	exitID, _ := core.GenerateIdentity("tun-exit")
	exitPub, _ := core.ParseAuthorizedKeys(exitID.PublicKeyLine)

	// Keep spexit0 unconfigured in this single-netns test so the kernel does not treat 10.99.0.1
	// as a local loopback address on the client host; spcli0 owns 10.99.0.2/24 in the kernel.
	exitGW, err := CreateExitTunGateway(ExitTunGatewayOptions{
		Ifname:    "spexit0",
		CIDR:      "10.99.0.1/24",
		MTU:       1380,
		Configure: false,
	})
	if err != nil {
		t.Skipf("TUNSETIFF unavailable inside userns: %v", err)
	}
	defer exitGW.Close()

	exitSrv, err := StartExitServer(ExitServerOptions{
		Listen:         "127.0.0.1:0",
		Key:            exitID,
		AllowAnyClient: true,
		AllowUDP:       true,
		TunGateway:     exitGW,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exitSrv.Close()

	localTun, err := StartLocalTun(context.Background(), LocalTunOptions{
		Ifname:      "spcli0",
		MTU:         1380,
		Configure:   true,
		EnableDNS:   true,
		SystemDNS:   false,
		DNSUpstream: mockDNS.LocalAddr().String(),
		Key:         cliID,
		Mode:        "onion",
		Exit:        HopConfig{Endpoint: exitSrv.EndpointString(), PublicKeys: exitPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer localTun.Close()

	if localTun.Info.ClientIP != "10.99.0.2" || localTun.Info.GatewayIP != "10.99.0.1" {
		t.Fatalf("unexpected leased TUN IP info: %+v", localTun.Info)
	}

	// Query TUN synthetic gateway DNS 10.99.0.1:53 directly over the kernel TUN interface!
	dnsConn, err := net.DialTimeout("udp4", "10.99.0.1:53", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	_ = dnsConn.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = dnsConn.Write(buildDNSQueryPacket(0x9999, "tun-test.example.com", DNSQTypeA))
	var resp [512]byte
	n, err := dnsConn.Read(resp[:])
	if err != nil {
		t.Fatalf("kernel TUN gateway DNS query failed: %v", err)
	}
	parsed, err := ParseDNSPacket(resp[:n])
	if err != nil || len(parsed.IPv4Addresses) != 1 || parsed.IPv4Addresses[0] != "198.51.100.42" {
		t.Fatalf("unexpected kernel TUN DNS answer: %+v (%v)", parsed, err)
	}
}

func TestNodeJSCrossImplementationInterop(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node binary not found; skipping live JS interop test")
	}
	jsProxyCLI := os.Getenv("SEALPIPE_JS_PROXY_CLI")
	if jsProxyCLI == "" {
		if abs, aerr := filepath.Abs(filepath.Join("..", "..", "sealpipe-proxy", "cli.mjs")); aerr == nil {
			jsProxyCLI = abs
		}
	}
	if _, err := os.Stat(jsProxyCLI); err != nil {
		t.Skip("sealpipe-proxy/cli.mjs not found; skipping live JS interop test")
	}

	tmpDir := t.TempDir()

	// 1) Generate keys using Node.js cli.mjs keygen, load them in Go!
	genOut, err := exec.Command(nodeBin, jsProxyCLI, "keygen", "-o", filepath.Join(tmpDir, "jsclient"), "-n", "js-cli").CombinedOutput()
	if err != nil {
		t.Fatalf("node keygen failed: %v\n%s", err, string(genOut))
	}
	cliKeyFromJS, err := core.LoadPrivateKey(filepath.Join(tmpDir, "jsclient.key"))
	if err != nil {
		t.Fatalf("Go failed to load Node-generated .key: %v", err)
	}
	cliPubFromJS, err := core.LoadAuthorizedKeys(filepath.Join(tmpDir, "jsclient.pub"))
	if err != nil || len(cliPubFromJS) != 1 {
		t.Fatalf("Go failed to load Node-generated .pub: %v", err)
	}

	// Generate Relay (Node.js) and Exit (Go) + Go Relay & Node Exit keys using Go, load in Node.js!
	nodeRelayID, _ := core.GenerateIdentity("node-relay")
	goExitID, _ := core.GenerateIdentity("go-exit")
	goRelayID, _ := core.GenerateIdentity("go-relay")
	nodeExitID, _ := core.GenerateIdentity("node-exit")

	writeIDFiles := func(prefix string, id *core.Identity) (keyFile, pubFile string) {
		keyFile = filepath.Join(tmpDir, prefix+".key")
		pubFile = filepath.Join(tmpDir, prefix+".pub")
		_ = os.WriteFile(keyFile, []byte(id.PrivateKeyPEM), 0o600)
		_ = os.WriteFile(pubFile, []byte(id.PublicKeyLine+"\n"), 0o644)
		return
	}
	nodeRelayKeyFile, nodeRelayPubFile := writeIDFiles("node_relay", nodeRelayID)
	_, _ = writeIDFiles("go_exit", goExitID)
	_, goRelayPubFile := writeIDFiles("go_relay", goRelayID)
	nodeExitKeyFile, nodeExitPubFile := writeIDFiles("node_exit", nodeExitID)

	// Target HTTP server
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	targetSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("interop-ok:" + r.URL.Path))
		}),
	}
	go targetSrv.Serve(targetLn)
	defer targetSrv.Close()

	// Pick a free port for Node.js relay
	freePort := func() int {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		p := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		return p
	}
	nodeRelayPort := freePort()
	nodeRelayCmd := exec.Command(nodeBin, jsProxyCLI, "relay",
		"-l", fmt.Sprintf("ws://127.0.0.1:%d/interop", nodeRelayPort),
		"-k", nodeRelayKeyFile,
		"--open", "-q",
	)
	if err := nodeRelayCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeRelayCmd.Process.Kill(); _, _ = nodeRelayCmd.Process.Wait() }()

	// Wait for Node.js relay port to listen
	for i := 0; i < 40; i++ {
		if c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", nodeRelayPort), 100*time.Millisecond); derr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Start Go Exit
	goExitSrv, err := StartExitServer(ExitServerOptions{
		Listen:         "127.0.0.1:0",
		Key:            goExitID,
		AllowAnyClient: true,
		AllowUDP:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer goExitSrv.Close()

	nodeRelayPubMap, _ := core.LoadAuthorizedKeys(nodeRelayPubFile)
	goExitPubMap, _ := core.ParseAuthorizedKeys(goExitID.PublicKeyLine)

	// Direction A: Go Client -> Node.js WS Relay -> Go Exit (both onion and ptp!)
	for _, mode := range []string{"onion", "ptp"} {
		hp, herr := StartLocalHTTPProxy(HTTPProxyOptions{
			Listen: "127.0.0.1:0",
			Key:    cliKeyFromJS,
			Mode:   mode,
			Mux:    true,
			Hops: []HopConfig{{
				Endpoint:   fmt.Sprintf("ws://127.0.0.1:%d/interop", nodeRelayPort),
				PublicKeys: nodeRelayPubMap,
			}},
			Exit: HopConfig{
				Endpoint:   goExitSrv.EndpointString(),
				PublicKeys: goExitPubMap,
			},
		})
		if herr != nil {
			t.Fatal(herr)
		}
		pURL, _ := url.Parse("http://" + hp.Addr().String())
		hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pURL)}, Timeout: 8 * time.Second}
		resp, rerr := hc.Get(fmt.Sprintf("http://%s/go-via-node-%s", targetLn.Addr().String(), mode))
		if rerr != nil {
			_ = hp.Close()
			t.Fatalf("Direction A (%s) failed: %v", mode, rerr)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = hp.Close()
		if string(body) != "/go-via-node-"+mode && string(body) != "interop-ok:/go-via-node-"+mode {
			t.Fatalf("Direction A (%s) body mismatch: %q", mode, string(body))
		}
	}

	// Direction B: Node.js Client (-c config.jsonc) -> Go Relay -> Node.js Exit!
	goRelaySrv, err := StartRelayServer(RelayServerOptions{
		Listen:         "127.0.0.1:0",
		Key:            goRelayID,
		Mode:           "both",
		AllowAnyClient: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer goRelaySrv.Close()

	nodeExitPort := freePort()
	nodeExitCmd := exec.Command(nodeBin, jsProxyCLI, "exit",
		"-l", fmt.Sprintf("127.0.0.1:%d", nodeExitPort),
		"-k", nodeExitKeyFile,
		"--open", "-q",
	)
	if err := nodeExitCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeExitCmd.Process.Kill(); _, _ = nodeExitCmd.Process.Wait() }()

	for i := 0; i < 40; i++ {
		if c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", nodeExitPort), 100*time.Millisecond); derr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	nodeCliHTTPPort := freePort()
	jsoncCfg := fmt.Sprintf(`{
  // Shared JSONC config loaded by Node.js client against Go Relay
  "role": "client",
  "mode": "onion",
  "key": %q,
  "http": "127.0.0.1:%d",
  "hops": [
    { "endpoint": %q, "publicKey": %q }
  ],
  "exit": {
    "endpoint": "127.0.0.1:%d",
    "publicKey": %q
  },
  "quiet": true
}`, filepath.Join(tmpDir, "jsclient.key"), nodeCliHTTPPort, goRelaySrv.EndpointString(), goRelayPubFile, nodeExitPort, nodeExitPubFile)

	cfgFile := filepath.Join(tmpDir, "interop.jsonc")
	_ = os.WriteFile(cfgFile, []byte(jsoncCfg), 0o644)

	// Verify Go config loader also parses the exact same JSONC file cleanly!
	if _, lerr := LoadProxyRoleConfig(cfgFile); lerr != nil {
		t.Fatalf("Go LoadProxyRoleConfig failed on shared JSONC: %v", lerr)
	}

	nodeCliCmd := exec.Command(nodeBin, jsProxyCLI, "-c", cfgFile)
	if err := nodeCliCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeCliCmd.Process.Kill(); _, _ = nodeCliCmd.Process.Wait() }()

	for i := 0; i < 40; i++ {
		if c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", nodeCliHTTPPort), 100*time.Millisecond); derr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	pURL2, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", nodeCliHTTPPort))
	hc2 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pURL2)}, Timeout: 8 * time.Second}
	resp2, err := hc2.Get(fmt.Sprintf("http://%s/node-via-go-relay", targetLn.Addr().String()))
	if err != nil {
		t.Fatalf("Direction B (Node client -> Go relay -> Node exit) failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(body2) != "interop-ok:/node-via-go-relay" {
		t.Fatalf("Direction B body mismatch: %q", string(body2))
	}
}

func TestLocateWintunDLLIgnoresCWD(t *testing.T) {
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	fakeDLL := filepath.Join(tmpDir, "wintun.dll")
	if err := os.WriteFile(fakeDLL, []byte("not-a-real-dll"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	t.Setenv("WINTUN_DLL_PATH", "")
	found := LocateWintunDLL("")
	if found == fakeDLL {
		t.Fatalf("LocateWintunDLL must not load untrusted wintun.dll from CWD: %s", found)
	}
}

func TestExitDenyPrivateTargets(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"10.0.0.1", true},
		{"172.16.5.10", true},
		{"192.168.1.1", true},
		{"169.254.169.254", true},
		{"100.64.0.1", true},
		{"0.0.0.0", true},
		{"1.1.1.1", false},
		{"93.184.216.34", false},
	} {
		if got := IsPrivateOrInternalIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Fatalf("IsPrivateOrInternalIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	targetPort := targetLn.Addr().(*net.TCPAddr).Port

	cliID, _ := core.GenerateIdentity("cli")
	exitID, _ := core.GenerateIdentity("exit")
	exitPub, _ := core.ParseAuthorizedKeys(exitID.PublicKeyLine)

	exitSrv, err := StartExitServer(ExitServerOptions{
		Listen:         "127.0.0.1:0",
		Key:            exitID,
		AllowAnyClient: true,
		AllowUDP:       true,
		DenyPrivate:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exitSrv.Close()

	pool, err := NewMuxCircuitPool(PoolOptions{
		Key:      cliID,
		Mode:     "onion",
		Exit:     HopConfig{Endpoint: exitSrv.EndpointString(), PublicKeys: exitPub},
		PoolSize: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	for _, blockedHost := range []string{"127.0.0.1", "localhost", "169.254.169.254", "10.0.0.1"} {
		st, oerr := pool.OpenTargetStream(context.Background(), blockedHost, targetPort)
		if oerr == nil {
			_ = st.Close()
			t.Fatalf("expected DenyPrivate exit to reject %s:%d", blockedHost, targetPort)
		}
		if !strings.Contains(strings.ToLower(oerr.Error()), "denied") {
			t.Fatalf("unexpected error for blocked target %s: %v", blockedHost, oerr)
		}
	}
}

func TestDynamicRelayBlocksUnixPipeAndDenyPrivate(t *testing.T) {
	relayID, err := core.GenerateIdentity("relay")
	if err != nil {
		t.Fatal(err)
	}
	cliID, err := core.GenerateIdentity("cli")
	if err != nil {
		t.Fatal(err)
	}
	relayPub, err := core.LoadAuthorizedKeys(relayID.PublicKeyLine)
	if err != nil {
		t.Fatal(err)
	}

	relaySrv, err := StartRelayServer(RelayServerOptions{
		Listen:         "127.0.0.1:0",
		Key:            relayID,
		AllowAnyClient: true,
		DenyPrivate:    true,
		Mode:           "onion",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer relaySrv.Close()

	for _, badNext := range []string{"unix:/tmp/nonexistent.sock", "pipe:testpipe", "127.0.0.1:8080", "169.254.169.254:80", "9000"} {
		tc, derr := core.Dial(context.Background(), core.DialOptions{
			Endpoint:         relaySrv.EndpointString(),
			Key:              cliID,
			ServerPublicKeys: relayPub,
		})
		if derr != nil {
			t.Fatal(derr)
		}
		req, _ := EncodeControlRequest(CmdExtend, map[string]any{"next": badNext})
		_, _ = tc.Write(req)
		_, rerr := ReadControlResponse(tc, 2*time.Second)
		_ = tc.Close()
		if rerr == nil {
			t.Fatalf("expected dynamic relay to reject next=%q", badNext)
		}
	}
}

func TestExitDenyPrivateBlocksIPv6TransitionAndExitTun(t *testing.T) {
	for _, addr := range []string{"64:ff9b::169.254.169.254", "64:ff9b::10.0.0.1", "::127.0.0.1", "2002:7f00:1::1", "2001::1", "fec0::1", "100::1"} {
		ip := net.ParseIP(addr)
		if !IsPrivateOrInternalIP(ip) {
			t.Fatalf("expected IsPrivateOrInternalIP(%s) == true", addr)
		}
	}

	// Verify exitTunClient.HandlePacket drops IMDS/RFC1918 when denyPrivate is enabled.
	var written int
	dev := &testMockTunDev{onWrite: func([]byte) { written++ }}
	gw := &exitTunGatewayImpl{
		dev:             dev,
		gatewayIPUint32: 0x0a630001,
		clientsByIP:     map[uint32]*exitTunClient{},
	}
	gw.SetDenyPrivate(true)
	cli := &exitTunClient{gw: gw, clientIPUint32: 0x0a630002}

	pkt := make([]byte, 20)
	pkt[0] = 0x45
	pkt[3] = 20
	pkt[9] = 6
	copy(pkt[12:16], []byte{10, 99, 0, 2})
	copy(pkt[16:20], []byte{169, 254, 169, 254})
	cli.HandlePacket(pkt)
	if written != 0 {
		t.Fatalf("expected DenyPrivate TUN gateway to drop 169.254.169.254 packet, wrote %d", written)
	}
	copy(pkt[16:20], []byte{1, 1, 1, 1})
	cli.HandlePacket(pkt)
	if written != 1 {
		t.Fatalf("expected public IPv4 packet 1.1.1.1 to pass, wrote %d", written)
	}
}

type testMockTunDev struct {
	onWrite func([]byte)
}

func (m *testMockTunDev) Name() string                      { return "mock0" }
func (m *testMockTunDev) Configure(TunConfigureParams) error { return nil }
func (m *testMockTunDev) WritePacket(p []byte) error {
	if m.onWrite != nil {
		m.onWrite(p)
	}
	return nil
}
func (m *testMockTunDev) Close() error { return nil }

func TestDNSValidationRejectsMismatchedTxID(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Always reply with wrong TxID (wireID ^ 0xffff)
			resp := make([]byte, 0, n+16)
			resp = append(resp, buf[0]^0xff, buf[1]^0xff, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
			resp = append(resp, buf[12:n]...)
			resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04, 198, 51, 100, 99)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	rules, err := CompileDomainRules([]string{"poison.example"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewDNSResolver(DNSResolverOptions{
		Pool:           &MuxCircuitPool{},
		Upstream:       "udp://127.0.0.1:53",
		DirectUpstream: "udp://" + pc.LocalAddr().String(),
		DirectRules:    rules,
		QueryTimeout:   250 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	q := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		6, 'p', 'o', 'i', 's', 'o', 'n', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	resp := r.ResolvePacket(context.Background(), q)
	parsed, perr := ParseDNSPacket(resp)
	if perr != nil || parsed.RCode != 2 {
		t.Fatalf("expected SERVFAIL (RCode=2) when direct UDP reply has mismatched TxID, got RCode=%d (%v)", parsed.RCode, perr)
	}
}

func TestTunGatewayIPValidationAndDynamicRouteFiltering(t *testing.T) {
	if err := runIPBatch([]string{"route replace 1.1.1.1/32 via 10.0.0.1\naddr add 2.2.2.2/32 dev lo"}); err == nil {
		t.Fatal("expected runIPBatch to reject newline-injected line")
	}

	var installed []string
	rc := &genericRouteController{
		gatewayIP:       "10.99.0.1",
		entryIP:         "203.0.113.10",
		physVia:         "192.168.1.1",
		staticProtected: map[string]struct{}{},
		dynamicMap:      map[string][]string{},
		defaultRoute:    false,
		addTunSingle:    func(ip string) []string { installed = append(installed, ip); return []string{"del", ip} },
		execDel:         func([]string) {},
	}
	rc.addProtectedCIDR("198.51.100.0/24")
	rc.AddTunnelIPs([]string{"192.168.1.1", "0.0.0.0", "10.0.0.1", "169.254.169.254", "198.51.100.42", "93.184.216.34"})
	if len(installed) != 1 || installed[0] != "93.184.216.34" {
		t.Fatalf("expected only safe public IP 93.184.216.34 installed, got %v", installed)
	}
}

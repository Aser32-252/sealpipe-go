package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

const helpText = `Usage:
  sealpipe <command> [options]
  sealpipe -c <config.json> [overrides]

Commands:
  keygen    Generate an Ed25519 identity keypair (.key + .pub)
  server    Start encrypted tunnel server (forward to --target socket/port or --stdio)
  client    Start encrypted tunnel client (expose local --listen socket/port or --stdio)

Examples:
  # 1. Generate server & client keys and authorize client
  sealpipe keygen --out ./keys/server --name prod-server
  sealpipe keygen --out ./keys/client --name workstation
  cat ./keys/client.pub >> ./keys/authorized_keys

  # 2. Local Unix/TCP socket tunnel
  sealpipe server -l :5001 -k ./keys/server.key -a ./keys/authorized_keys -t 127.0.0.1:8080
  sealpipe client -c 127.0.0.1:5001 -k ./keys/client.key -s ./keys/server.pub -l /tmp/app.sock

  # 3. Launch from a JSON/JSONC config file
  sealpipe -c ./server.jsonc

Options (keygen):
  -o, --out <prefix>       Output path prefix (creates <prefix>.key and <prefix>.pub)
  -n, --name <comment>     Optional key label/comment
  -f, --force              Overwrite existing key files

Options (server):
  -c, --config <file>      Load server settings from JSON / JSONC config file
  -l, --listen <endpoint>  Listen address (:5001, ws://:5001/ws, wss://:443/sync, or /path.sock)
  -k, --key <file>         Server private key (.key)
  -a, --auth <file>        Authorized client public keys file (authorized_keys or .pub)
  -t, --target <endpoint>  Target local TCP host:port or Unix/pipe socket to forward into
  -M, --mux                Multiplex all streams over persistent tunnel connection(s)
      --tls-cert <file>    TLS certificate PEM (for tls:// or wss:// server)
      --tls-key <file>     TLS private key PEM (for tls:// or wss:// server)
      --fallback <ep>      Fallback HTTP backend (host:port) for plain HTTP requests on shared port
      --stdio              Bridge a single client connection to stdin/stdout
      --once               With --stdio: exit after the first client session finishes
  -q, --quiet              Suppress informational logs on stderr

Options (client):
  -C, --config <file>      Load client settings from JSON / JSONC config file
  -c, --connect <endpoint> Remote server (host:port, tls://..., ws://..., wss://host:443/sync)
  -k, --key <file>         Client private key (.key)
  -s, --server-pub <file>  Expected server public key(s) (.pub)
  -l, --listen <endpoint>  Expose a local plain Unix/pipe socket or TCP port for apps
  -M, --mux                Multiplex all local connections over one persistent tunnel
      --tls-ca <file>      Custom CA certificate PEM for verifying server TLS
      --tls-sni <domain>   Override TLS SNI hostname
      --tls-insecure       Skip X.509 TLS verification (Ed25519 tunnel auth still enforced)
      --stdio              Bridge stdin/stdout through the tunnel (default if -l omitted)
  -q, --quiet              Suppress informational logs on stderr
`

func die(msg string, showHelp bool) {
	fmt.Fprintf(os.Stderr, "Error: %s\n", msg)
	if showHelp {
		fmt.Fprintf(os.Stderr, "\n%s", helpText)
	}
	os.Exit(1)
}

type flagDef struct {
	name   string
	short  string
	isBool bool
}

type parsedFlags struct {
	bools map[string]bool
	strs  map[string]string
	set   map[string]bool
}

func parseCLIArgs(argv []string, defs []flagDef) (*parsedFlags, error) {
	byToken := make(map[string]flagDef)
	for _, d := range defs {
		byToken["--"+d.name] = d
		if d.short != "" {
			byToken["-"+d.short] = d
		}
	}
	res := &parsedFlags{
		bools: make(map[string]bool),
		strs:  make(map[string]string),
		set:   make(map[string]bool),
	}
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		namePart := tok
		valPart := ""
		hasEq := false
		if strings.HasPrefix(tok, "--") {
			if k, v, ok := strings.Cut(tok, "="); ok {
				namePart = k
				valPart = v
				hasEq = true
			}
		}
		def, ok := byToken[namePart]
		if !ok {
			return nil, fmt.Errorf("unknown option %q", tok)
		}
		res.set[def.name] = true
		if def.isBool {
			if hasEq {
				res.bools[def.name] = valPart != "false" && valPart != "0"
			} else {
				res.bools[def.name] = true
			}
			continue
		}
		if hasEq {
			res.strs[def.name] = valPart
			continue
		}
		if i+1 >= len(argv) {
			return nil, fmt.Errorf("option %s requires a value", tok)
		}
		i++
		res.strs[def.name] = argv[i]
	}
	return res, nil
}

func isCharDevice(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && (st.Mode()&os.ModeCharDevice) != 0
}

func attachStdio(tunnel *core.TunnelConn) error {
	stdinIsTTY := isCharDevice(os.Stdin)
	stdoutIsTTY := isCharDevice(os.Stdout)

	errCh := make(chan error, 2)
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := io.Copy(os.Stdout, tunnel)
		if stdinIsTTY && !stdoutIsTTY {
			_ = tunnel.CloseWrite()
		}
		if err != nil && !errors.Is(err, io.EOF) {
			errCh <- err
		}
	}()

	if !(stdinIsTTY && !stdoutIsTTY) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := io.Copy(tunnel, os.Stdin)
			_ = tunnel.CloseWrite()
			if err != nil && !errors.Is(err, io.EOF) {
				errCh <- err
			}
		}()
	}

	wg.Wait()
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

func cfgStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func cfgBool(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}

func cfgKeySlice(m map[string]any, baseDir string, keys ...string) []string {
	for _, k := range keys {
		raw, ok := m[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				return []string{core.ResolveKeySpecFromConfig(v, baseDir)}
			}
		case []any:
			var out []string
			for _, item := range v {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, core.ResolveKeySpecFromConfig(s, baseDir))
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return nil
}

func cmdKeygen(argv []string) {
	pf, err := parseCLIArgs(argv, []flagDef{
		{name: "out", short: "o"},
		{name: "name", short: "n"},
		{name: "force", short: "f", isBool: true},
		{name: "help", short: "h", isBool: true},
	})
	if err != nil {
		die(err.Error(), true)
	}
	if pf.bools["help"] {
		fmt.Print(helpText)
		return
	}
	outPrefix := pf.strs["out"]
	if outPrefix == "" {
		die("keygen requires --out <prefix> (e.g. --out ./keys/server)", true)
	}

	privPath := outPrefix + ".key"
	pubPath := outPrefix + ".pub"
	if !pf.bools["force"] {
		if _, err := os.Stat(privPath); err == nil {
			die(fmt.Sprintf("Key files already exist (%s / %s). Pass --force to overwrite.", privPath, pubPath), false)
		}
		if _, err := os.Stat(pubPath); err == nil {
			die(fmt.Sprintf("Key files already exist (%s / %s). Pass --force to overwrite.", privPath, pubPath), false)
		}
	}

	absPriv, _ := filepath.Abs(privPath)
	if err := os.MkdirAll(filepath.Dir(absPriv), 0o755); err != nil {
		die(err.Error(), false)
	}
	id, err := core.GenerateIdentity(pf.strs["name"])
	if err != nil {
		die(err.Error(), false)
	}
	if err := os.WriteFile(privPath, []byte(id.PrivateKeyPEM), 0o600); err != nil {
		die(err.Error(), false)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(privPath, 0o600)
	}
	if err := os.WriteFile(pubPath, []byte(id.PublicKeyLine+"\n"), 0o644); err != nil {
		die(err.Error(), false)
	}

	fmt.Fprintln(os.Stderr, "Generated Ed25519 identity:")
	fmt.Fprintf(os.Stderr, "  Private key : %s (0600)\n", privPath)
	fmt.Fprintf(os.Stderr, "  Public key  : %s\n", pubPath)
	fmt.Fprintf(os.Stderr, "  Fingerprint : %s\n", id.Fingerprint)
	fmt.Println(id.PublicKeyLine)
}

func cmdServer(argv []string, preloaded *core.LoadedJSONConfig) {
	pf, err := parseCLIArgs(argv, []flagDef{
		{name: "config", short: "c"},
		{name: "listen", short: "l"},
		{name: "key", short: "k"},
		{name: "auth", short: "a"},
		{name: "target", short: "t"},
		{name: "mux", short: "M", isBool: true},
		{name: "tls-cert"},
		{name: "tls-key"},
		{name: "fallback"},
		{name: "stdio", isBool: true},
		{name: "once", isBool: true},
		{name: "quiet", short: "q", isBool: true},
		{name: "help", short: "h", isBool: true},
	})
	if err != nil {
		die(err.Error(), true)
	}
	if pf.bools["help"] {
		fmt.Print(helpText)
		return
	}

	loaded := preloaded
	if pf.strs["config"] != "" {
		loaded, err = core.LoadJSONConfig(pf.strs["config"])
		if err != nil {
			die(err.Error(), false)
		}
	}
	var cfg map[string]any
	baseDir, _ := os.Getwd()
	if loaded != nil {
		cfg = loaded.Config
		baseDir = loaded.BaseDir
	}
	tlsBlock, _ := cfg["tls"].(map[string]any)

	listen := core.ResolveEndpointFromConfig(cfgStr(cfg, "listen"), baseDir)
	if pf.set["listen"] {
		listen = pf.strs["listen"]
	}
	keyPath := core.ResolvePathFromConfig(cfgStr(cfg, "key"), baseDir)
	if pf.set["key"] {
		keyPath = pf.strs["key"]
	}
	authSpecs := cfgKeySlice(cfg, baseDir, "auth", "authorizedKeys")
	if pf.set["auth"] {
		authSpecs = []string{pf.strs["auth"]}
	}
	target := core.ResolveEndpointFromConfig(cfgStr(cfg, "target"), baseDir)
	if pf.set["target"] {
		target = pf.strs["target"]
	}
	useMux := cfgBool(cfg, "mux")
	if pf.set["mux"] {
		useMux = pf.bools["mux"]
	}
	tlsCert := cfgStr(cfg, "tlsCert")
	if tlsCert == "" {
		tlsCert = cfgStr(tlsBlock, "cert")
	}
	tlsCert = core.ResolvePathFromConfig(tlsCert, baseDir)
	if pf.set["tls-cert"] {
		tlsCert = pf.strs["tls-cert"]
	}
	tlsKey := cfgStr(cfg, "tlsKey")
	if tlsKey == "" {
		tlsKey = cfgStr(tlsBlock, "key")
	}
	tlsKey = core.ResolvePathFromConfig(tlsKey, baseDir)
	if pf.set["tls-key"] {
		tlsKey = pf.strs["tls-key"]
	}
	fallback := core.ResolveEndpointFromConfig(cfgStr(cfg, "fallback"), baseDir)
	if pf.set["fallback"] {
		fallback = pf.strs["fallback"]
	}
	useStdio := cfgBool(cfg, "stdio")
	if pf.set["stdio"] {
		useStdio = pf.bools["stdio"]
	}
	useOnce := cfgBool(cfg, "once")
	if pf.set["once"] {
		useOnce = pf.bools["once"]
	}
	quiet := cfgBool(cfg, "quiet")
	if pf.set["quiet"] {
		quiet = pf.bools["quiet"]
	}

	if listen == "" {
		die("server requires --listen <endpoint>", true)
	}
	if keyPath == "" {
		die("server requires --key <server.key>", true)
	}
	if len(authSpecs) == 0 {
		die("server requires --auth <authorized_keys>", true)
	}
	if (target != "") == useStdio {
		die("server requires exactly one of --target <endpoint> or --stdio", true)
	}

	logf := func(format string, args ...any) {
		if !quiet {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		}
	}

	serverID, err := core.LoadPrivateKey(keyPath)
	if err != nil {
		die(err.Error(), false)
	}
	authMap, err := core.LoadAuthorizedKeys(authSpecs...)
	if err != nil {
		die(err.Error(), false)
	}
	if len(authMap) == 0 {
		die("No authorized public keys found", false)
	}

	var targetEP *core.Endpoint
	if target != "" {
		targetEP, err = core.ParseEndpoint(target, "127.0.0.1")
		if err != nil {
			die(err.Error(), false)
		}
	}

	var stdioMu sync.Mutex
	activeStdio := false
	var srv *core.TunnelServer

	srv, err = core.ListenServer(core.ServerConfig{
		Listen:         listen,
		Key:            serverID,
		AuthorizedKeys: authMap,
		TLSCert:        tlsCert,
		TLSKey:         tlsKey,
		Fallback:       fallback,
		OnClientError: func(cerr error, raddr net.Addr) {
			peer := "peer"
			if raddr != nil {
				peer = raddr.String()
			}
			logf("[server] Rejected %s: %v", peer, cerr)
		},
	}, func(tunnel *core.TunnelConn) {
		peerLabel := tunnel.PeerFingerprint
		if tunnel.PeerComment != "" {
			peerLabel = fmt.Sprintf("%s (%s)", tunnel.PeerFingerprint, tunnel.PeerComment)
		}

		if useStdio {
			stdioMu.Lock()
			if activeStdio {
				stdioMu.Unlock()
				logf("[server] Busy with an active --stdio session; rejecting extra client %s", peerLabel)
				_ = tunnel.Close()
				return
			}
			activeStdio = true
			stdioMu.Unlock()

			logf("[server] Client authenticated: %s", peerLabel)
			if useOnce {
				_ = srv.Close()
			}
			err := attachStdio(tunnel)
			stdioMu.Lock()
			activeStdio = false
			stdioMu.Unlock()
			if err != nil {
				logf("[server] Session error: %v", err)
				if useOnce {
					os.Exit(1)
				}
			} else {
				logf("[server] Session finished cleanly")
				if useOnce {
					os.Exit(0)
				}
			}
			return
		}

		if useMux {
			logf("[server:mux] Session opened from %s", peerLabel)
			core.NewMuxSession(tunnel, core.MuxSessionOptions{
				Initiator: false,
				OnStream: func(stream *core.MuxStream, _ []byte, accept core.StreamAcceptFunc, reject core.StreamRejectFunc) {
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					targetSock, derr := core.DialEndpointRaw(ctx, targetEP)
					cancel()
					if derr != nil {
						reject(derr.Error())
						return
					}
					accept(nil)
					core.BridgeConns(stream, targetSock)
				},
			})
			return
		}

		logf("[server] Forwarding %s -> %s", peerLabel, core.FormatEndpoint(targetEP))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		targetSock, derr := core.DialEndpointRaw(ctx, targetEP)
		cancel()
		if derr != nil {
			logf("[server] Target dial error: %v", derr)
			_ = tunnel.Close()
			return
		}
		core.BridgeConns(tunnel, targetSock)
	})
	if err != nil {
		die(fmt.Sprintf("Server listen error: %v", err), false)
	}

	logf("[server] Listening on %s | fingerprint %s | authorized keys: %d", srv.EndpointString(), srv.Fingerprint, len(authMap))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	_ = srv.Close()
}

func cmdClient(argv []string, preloaded *core.LoadedJSONConfig) {
	pf, err := parseCLIArgs(argv, []flagDef{
		{name: "config", short: "C"},
		{name: "connect", short: "c"},
		{name: "key", short: "k"},
		{name: "server-pub", short: "s"},
		{name: "listen", short: "l"},
		{name: "mux", short: "M", isBool: true},
		{name: "tls-ca"},
		{name: "tls-sni"},
		{name: "tls-insecure", isBool: true},
		{name: "stdio", isBool: true},
		{name: "quiet", short: "q", isBool: true},
		{name: "help", short: "h", isBool: true},
	})
	if err != nil {
		die(err.Error(), true)
	}
	if pf.bools["help"] {
		fmt.Print(helpText)
		return
	}

	loaded := preloaded
	if pf.strs["config"] != "" {
		loaded, err = core.LoadJSONConfig(pf.strs["config"])
		if err != nil {
			die(err.Error(), false)
		}
	}
	var cfg map[string]any
	baseDir, _ := os.Getwd()
	if loaded != nil {
		cfg = loaded.Config
		baseDir = loaded.BaseDir
	}
	tlsBlock, _ := cfg["tls"].(map[string]any)

	connectSpec := cfgStr(cfg, "connect")
	if connectSpec == "" {
		connectSpec = cfgStr(cfg, "server")
	}
	connectSpec = core.ResolveEndpointFromConfig(connectSpec, baseDir)
	if pf.set["connect"] {
		connectSpec = pf.strs["connect"]
	}

	keyPath := core.ResolvePathFromConfig(cfgStr(cfg, "key"), baseDir)
	if pf.set["key"] {
		keyPath = pf.strs["key"]
	}

	serverPubSpecs := cfgKeySlice(cfg, baseDir, "serverPub", "serverPublicKey", "server-pub")
	if pf.set["server-pub"] {
		serverPubSpecs = []string{pf.strs["server-pub"]}
	}

	listen := ""
	if rawL := cfgStr(cfg, "listen"); rawL != "" {
		listen = core.ResolveEndpointFromConfig(rawL, baseDir)
	}
	if pf.set["listen"] {
		listen = pf.strs["listen"]
	}

	useMux := cfgBool(cfg, "mux")
	if pf.set["mux"] {
		useMux = pf.bools["mux"]
	}
	tlsCA := cfgStr(cfg, "tlsCa")
	if tlsCA == "" {
		tlsCA = cfgStr(tlsBlock, "ca")
	}
	tlsCA = core.ResolvePathFromConfig(tlsCA, baseDir)
	if pf.set["tls-ca"] {
		tlsCA = pf.strs["tls-ca"]
	}
	tlsSNI := cfgStr(cfg, "tlsSni")
	if tlsSNI == "" {
		tlsSNI = cfgStr(tlsBlock, "sni")
	}
	if pf.set["tls-sni"] {
		tlsSNI = pf.strs["tls-sni"]
	}
	tlsInsecure := cfgBool(cfg, "tlsInsecure") || cfgBool(tlsBlock, "insecure")
	if pf.set["tls-insecure"] {
		tlsInsecure = pf.bools["tls-insecure"]
	}
	useStdio := cfgBool(cfg, "stdio")
	if pf.set["stdio"] {
		useStdio = pf.bools["stdio"]
	}
	quiet := cfgBool(cfg, "quiet")
	if pf.set["quiet"] {
		quiet = pf.bools["quiet"]
	}

	if connectSpec == "" {
		die("client requires --connect <endpoint>", true)
	}
	if keyPath == "" {
		die("client requires --key <client.key>", true)
	}
	if len(serverPubSpecs) == 0 {
		die("client requires --server-pub <server.pub>", true)
	}
	if listen != "" && useStdio {
		die("client accepts either --listen <endpoint> or --stdio, not both", true)
	}

	logf := func(format string, args ...any) {
		if !quiet {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		}
	}

	clientID, err := core.LoadPrivateKey(keyPath)
	if err != nil {
		die(err.Error(), false)
	}
	serverPubMap, err := core.LoadAuthorizedKeys(serverPubSpecs...)
	if err != nil {
		die(err.Error(), false)
	}
	remoteEP, err := core.ParseEndpoint(connectSpec, "127.0.0.1")
	if err != nil {
		die(err.Error(), false)
	}

	dialRemote := func(ctx context.Context) (*core.TunnelConn, error) {
		return core.Dial(ctx, core.DialOptions{
			ParsedEndpoint:   remoteEP,
			Key:              clientID,
			ServerPublicKeys: serverPubMap,
			KeepAlive:        30 * time.Second,
			TLSCA:            tlsCA,
			TLSServerName:    tlsSNI,
			TLSInsecure:      tlsInsecure,
		})
	}

	if listen != "" {
		localEP, err := core.ParseEndpoint(listen, "127.0.0.1")
		if err != nil {
			die(err.Error(), false)
		}
		ln, err := core.ListenEndpointRaw(localEP)
		if err != nil {
			die(fmt.Sprintf("Local listener error: %v", err), false)
		}

		var muxMu sync.Mutex
		var muxSess *core.MuxSession

		getMuxSession := func(ctx context.Context) (*core.MuxSession, error) {
			muxMu.Lock()
			defer muxMu.Unlock()
			if muxSess != nil && muxSess.CanOpenStreams() {
				return muxSess, nil
			}
			tunnel, derr := dialRemote(ctx)
			if derr != nil {
				return nil, derr
			}
			sess := core.NewMuxSession(tunnel, core.MuxSessionOptions{Initiator: true})
			muxSess = sess
			sess.OnClose(func() {
				muxMu.Lock()
				if muxSess == sess {
					muxSess = nil
				}
				muxMu.Unlock()
			})
			logf("[client:mux] Persistent tunnel established -> %s (%s)", core.FormatEndpoint(remoteEP), tunnel.PeerFingerprint)
			return sess, nil
		}

		shownLocal := core.FormatNetAddr(ln.Addr(), "tcp", "")
		logf("[client] Local socket ready at %s -> encrypted %s", shownLocal, core.FormatEndpoint(remoteEP))

		go func() {
			for {
				localSock, aerr := ln.Accept()
				if aerr != nil {
					if errors.Is(aerr, net.ErrClosed) {
						return
					}
					continue
				}
				go func(sock net.Conn) {
					if tc, ok := sock.(*net.TCPConn); ok {
						_ = tc.SetNoDelay(true)
					}
					if useMux {
						ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
						sess, merr := getMuxSession(ctx)
						var st *core.MuxStream
						if merr == nil {
							st, merr = sess.OpenStream(ctx, nil)
							if merr != nil && core.HasErrorCode(merr, "ERR_MUX_CLOSED") {
								sess, merr = getMuxSession(ctx)
								if merr == nil {
									st, merr = sess.OpenStream(ctx, nil)
								}
							}
						}
						cancel()
						if merr != nil {
							logf("[client:mux] Stream error: %v", merr)
							_ = sock.Close()
							return
						}
						core.BridgeConns(sock, st)
						return
					}

					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					tunnel, derr := dialRemote(ctx)
					cancel()
					if derr != nil {
						logf("[client] Tunnel error: %v", derr)
						_ = sock.Close()
						return
					}
					logf("[client] Tunnel established -> %s (%s)", core.FormatEndpoint(remoteEP), tunnel.PeerFingerprint)
					core.BridgeConns(sock, tunnel)
				}(localSock)
			}
		}()

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		muxMu.Lock()
		if muxSess != nil {
			_ = muxSess.Close()
		}
		muxMu.Unlock()
		_ = ln.Close()
		if localEP.Path != "" {
			_ = core.PrepareUnixSocketPath(localEP.Path)
		}
		return
	}

	// Direct --stdio pipe
	tunnel, err := dialRemote(context.Background())
	if err != nil {
		logf("[client] Error: %v", err)
		os.Exit(1)
	}
	logf("[client] Connected & authenticated server %s", tunnel.PeerFingerprint)
	if err := attachStdio(tunnel); err != nil {
		logf("[client] Error: %v", err)
		os.Exit(1)
	}
}

func stripTopLevelConfigArg(argv []string) (configPath string, rest []string) {
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if (a == "-c" || a == "--config" || a == "-C") && i+1 < len(argv) {
			configPath = argv[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--config=") {
			configPath = a[len("--config="):]
			continue
		}
		rest = append(rest, a)
	}
	return configPath, rest
}

func main() {
	rawArgs := os.Args[1:]
	if len(rawArgs) == 0 || rawArgs[0] == "help" || rawArgs[0] == "--help" || rawArgs[0] == "-h" {
		fmt.Print(helpText)
		return
	}

	if strings.HasPrefix(rawArgs[0], "-") {
		cfgPath, rest := stripTopLevelConfigArg(rawArgs)
		if cfgPath == "" {
			die("Unknown command or missing -c <config.json>", true)
		}
		loaded, err := core.LoadJSONConfig(cfgPath)
		if err != nil {
			die(err.Error(), false)
		}
		role := strings.ToLower(strings.TrimSpace(cfgStr(loaded.Config, "role")))
		if role == "" {
			role = strings.ToLower(strings.TrimSpace(cfgStr(loaded.Config, "command")))
		}
		switch role {
		case "server":
			cmdServer(rest, loaded)
		case "client":
			cmdClient(rest, loaded)
		default:
			die(fmt.Sprintf(`Config file %q must specify "role": "server" | "client"`, cfgPath), false)
		}
		return
	}

	cmd, rest := rawArgs[0], rawArgs[1:]
	switch cmd {
	case "keygen":
		cmdKeygen(rest)
	case "server":
		cmdServer(rest, nil)
	case "client":
		cmdClient(rest, nil)
	default:
		die(fmt.Sprintf("Unknown command %q", cmd), true)
	}
}

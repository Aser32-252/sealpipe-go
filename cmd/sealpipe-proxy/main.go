package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/Aser32-252/sealpipe-go/core"
	"github.com/Aser32-252/sealpipe-go/proxy"
)

const helpText = `Usage:
  sealpipe-proxy <role> [options]
  sealpipe-proxy -c <config.jsonc> [cli-overrides]

Roles:
  keygen   Generate an Ed25519 identity keypair (<out>.key + <out>.pub)
  relay    Run an intermediate repeater/relay (--mode onion | ptp | both)
  exit     Run the exit proxy / UDP / TUN gateway server
  client   Run local HTTP/HTTPS, SOCKS5 (+UDP), DNS (+DoH), and/or L3 TUN client (Linux, Windows, macOS)

Modes:
  onion    Nested end-to-end encryption (Client <-> Exit E2EE; relays are blind)
  ptp      Point-to-Point hop-by-hop encryption (1 cipher layer per segment; neighbor auth)
  both     (Relay/Exit default) Accept both onion and dynamic ptp circuits on the same port

Options (common):
  -c, --config <file>      Load settings from JSON / JSONC file (CLI flags override config)
  -q, --quiet              Suppress informational logs

Options (keygen):
  -o, --out <prefix>       Output path prefix (<prefix>.key and <prefix>.pub)
  -n, --name <comment>     Optional key label/comment
  -f, --force              Overwrite existing key files

Options (relay):
  -m, --mode <mode>        Relay mode: onion | ptp | both (default: both, or ptp if --next set)
  -l, --listen <endpoint>  Listen (:6001, ws://:6001/ws, wss://:443/sync)
  -k, --key <file>         Relay private key (.key)
  -a, --auth <file>        Authorized upstream keys (authorized_keys or .pub)
      --open               Allow any valid Ed25519 peer without whitelist
      --next <ep>,<pub>    Static PTP mode: always forward into fixed next hop/exit
      --tls-cert <file>    TLS certificate PEM (for tls:// or wss:// listener)
      --tls-key <file>     TLS private key PEM (for tls:// or wss:// listener)
      --fallback <ep>      Fallback HTTP backend (host:port) for regular HTTP requests on shared port

Options (exit):
  -m, --mode <mode>        Exit mode label: onion | ptp | both (default: both)
  -l, --listen <endpoint>  Listen (:6009, ws://:6009/ws, wss://:443/sync)
  -k, --key <file>         Exit private key (.key)
  -a, --auth <file>        Authorized keys (client.pub for onion, last-relay.pub for ptp)
      --open               Allow any valid Ed25519 peer without whitelist
      --no-udp             Disable multiplexed UDP forwarding on exit
      --deny-private       Block exit connections to loopback, RFC1918, link-local/IMDS, and reserved IPs
      --dns-server <list>  Upstream resolvers for exit lookups (e.g. 1.1.1.1,9.9.9.9; default: system)
      --tun <ifname>       Enable Linux L3 TUN gateway interface (e.g. sp0)
      --tun-cidr <cidr>    Exit TUN gateway IP & client pool (default: 10.99.0.1/24)
      --tun-mtu <bytes>    TUN interface MTU (default: 1400)
      --nat                Auto-enable ip_forward=1 and nft/iptables MASQUERADE for TUN
      --no-tun-config      Skip ip addr/link setup (use pre-configured rootless TUN)
      --tls-cert <file>    TLS certificate PEM (for tls:// or wss:// listener)
      --tls-key <file>     TLS private key PEM (for tls:// or wss:// listener)
      --fallback <ep>      Fallback HTTP backend (host:port) for regular HTTP requests on shared port

Options (client):
  -m, --mode <mode>        Circuit mode: onion | ptp (default: onion)
  -l, --listen <endpoint>  Local HTTP/HTTPS proxy address (default: 127.0.0.1:8080)
      --no-http            Disable local HTTP/HTTPS proxy listener
  -s, --socks <endpoint>   Local SOCKS5 + UDP proxy address (e.g. 127.0.0.1:1080)
      --system-proxy       Auto-configure OS system proxy (Windows WinInet, macOS networksetup, Linux GNOME)
      --tun <ifname>       Enable L3 TUN interface (Linux /dev/net/tun, Windows wintun.dll, macOS utun)
      --wintun-dll <file>  Explicit path to signed wintun.dll on Windows (default: auto-search)
      --tun-cidr <cidr>    Request a specific client TUN IP/prefix (e.g. 10.99.0.2/24)
      --tun-mtu <bytes>    Override local TUN MTU (default: negotiated from exit)
      --tun-default-route  Route system IPv4 traffic (0.0.0.0/1 + 128.0.0.0/1) via TUN
      --tun-exclude <spec> Bypass TUN via physical gateway (IP, CIDR, domain, or file; repeatable)
      --tun-route <spec>   Route specific target via TUN (IP, CIDR, domain, or file; repeatable)
      --no-tun-config      Skip ip addr/link setup (use pre-configured rootless TUN)
      --no-tun-dns         Disable built-in DNS on TUN gateway IP (and resolvectl integration)
      --dns <endpoint>     Local DNS server over the tunnel, UDP+TCP (e.g. 127.0.0.1:5353)
      --dns-upstream <u>   Tunnel DNS upstream: 1.1.1.1:53, tcp://9.9.9.9:53, https://1.1.1.1/dns-query
      --dns-direct <u>     Direct (non-tunnel) DNS for --tun-exclude domains (default: auto-detect)
      --dns-aaaa           Keep AAAA answers (default: suppressed, since TUN is IPv4-only)
  -k, --key <file>         Client private key (.key)
      --hop <ep>,<pub>     Intermediate relay (supports tcp, tls://, ws://, wss://host:443/path)
  -e, --exit <ep>,<pub>    Exit server (or first static repeater when relays use --next)
      --pool <count>       Number of persistent multiplexed circuits (default: 2)
      --no-mux             Disable multiplexing for HTTP/SOCKS TCP streams
      --tls-ca <file>      Custom CA PEM for verifying entry TLS certificate
      --tls-sni <domain>   Override TLS SNI hostname on entry connection
      --tls-insecure       Skip X.509 check (Ed25519 tunnel key check still enforced)
`

func die(msg string) {
	fmt.Fprintf(os.Stderr, "Error: %s\n", msg)
	os.Exit(1)
}

type flagDef struct {
	name     string
	short    string
	isBool   bool
	multiple bool
}

type parsedFlags struct {
	bools  map[string]bool
	strs   map[string]string
	slices map[string][]string
	set    map[string]bool
}

func parseArgs(argv []string, defs []flagDef) (*parsedFlags, error) {
	byToken := make(map[string]flagDef)
	for _, d := range defs {
		byToken["--"+d.name] = d
		if d.short != "" {
			byToken["-"+d.short] = d
		}
	}
	res := &parsedFlags{
		bools:  make(map[string]bool),
		strs:   make(map[string]string),
		slices: make(map[string][]string),
		set:    make(map[string]bool),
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
		val := valPart
		if !hasEq {
			if i+1 >= len(argv) {
				return nil, fmt.Errorf("option %s requires a value", tok)
			}
			i++
			val = argv[i]
		}
		if def.multiple {
			res.slices[def.name] = append(res.slices[def.name], val)
		} else {
			res.strs[def.name] = val
		}
	}
	return res, nil
}

func runKeygen(argv []string) {
	pf, err := parseArgs(argv, []flagDef{
		{name: "out", short: "o"},
		{name: "name", short: "n"},
		{name: "force", short: "f", isBool: true},
		{name: "help", short: "h", isBool: true},
	})
	if err != nil {
		die(err.Error())
	}
	if pf.bools["help"] {
		fmt.Print(helpText)
		return
	}
	outPrefix := pf.strs["out"]
	if outPrefix == "" {
		fmt.Fprintln(os.Stderr, "Usage: sealpipe-proxy keygen -o <prefix> [-n <comment>] [-f]\nExample: sealpipe-proxy keygen -o ./keys/r1 -n relay-1")
		os.Exit(1)
	}

	privPath := outPrefix + ".key"
	pubPath := outPrefix + ".pub"
	if !pf.bools["force"] {
		if _, err := os.Stat(privPath); err == nil {
			die(fmt.Sprintf("Key files already exist (%s / %s). Pass -f / --force to overwrite.", privPath, pubPath))
		}
		if _, err := os.Stat(pubPath); err == nil {
			die(fmt.Sprintf("Key files already exist (%s / %s). Pass -f / --force to overwrite.", privPath, pubPath))
		}
	}
	absPriv, _ := filepath.Abs(privPath)
	if err := os.MkdirAll(filepath.Dir(absPriv), 0o755); err != nil {
		die(err.Error())
	}
	id, err := core.GenerateIdentity(pf.strs["name"])
	if err != nil {
		die(err.Error())
	}
	if err := os.WriteFile(privPath, []byte(id.PrivateKeyPEM), 0o600); err != nil {
		die(err.Error())
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(privPath, 0o600)
	}
	if err := os.WriteFile(pubPath, []byte(id.PublicKeyLine+"\n"), 0o644); err != nil {
		die(err.Error())
	}
	fmt.Fprintln(os.Stderr, "Generated Ed25519 identity:")
	fmt.Fprintf(os.Stderr, "  Private key : %s (0600)\n", privPath)
	fmt.Fprintf(os.Stderr, "  Public key  : %s\n", pubPath)
	fmt.Fprintf(os.Stderr, "  Fingerprint : %s\n", id.Fingerprint)
	fmt.Println(id.PublicKeyLine)
}

func runRelay(argv []string, preloaded *proxy.ProxyRoleConfig) {
	pf, err := parseArgs(argv, []flagDef{
		{name: "config", short: "c"},
		{name: "mode", short: "m"},
		{name: "listen", short: "l"},
		{name: "key", short: "k"},
		{name: "auth", short: "a"},
		{name: "open", isBool: true},
		{name: "deny-private", isBool: true},
		{name: "next"},
		{name: "tls-cert"},
		{name: "tls-key"},
		{name: "fallback"},
		{name: "quiet", short: "q", isBool: true},
		{name: "help", short: "h", isBool: true},
	})
	if err != nil {
		die(err.Error())
	}
	if pf.bools["help"] {
		fmt.Print(helpText)
		return
	}

	cfg := preloaded
	if cfg == nil && pf.strs["config"] != "" {
		cfg, err = proxy.LoadProxyRoleConfig(pf.strs["config"])
		if err != nil {
			die(err.Error())
		}
	}
	if cfg == nil {
		cfg = &proxy.ProxyRoleConfig{}
	}

	listen := cfg.Listen
	if pf.set["listen"] {
		listen = pf.strs["listen"]
	}
	keyPath := cfg.Key
	if pf.set["key"] {
		keyPath = pf.strs["key"]
	}
	authSpecs := cfg.Auth
	if pf.set["auth"] {
		authSpecs = []string{pf.strs["auth"]}
	}
	allowOpen := cfg.Open != nil && *cfg.Open
	if pf.set["open"] {
		allowOpen = pf.bools["open"]
	}
	denyPrivate := cfg.DenyPrivate != nil && *cfg.DenyPrivate
	if pf.set["deny-private"] {
		denyPrivate = pf.bools["deny-private"]
	}

	var nextHopSpec *proxy.HopEntrySpec
	if pf.set["next"] {
		nx, nerr := proxy.ParseHopEntryString(pf.strs["next"], "", "--next")
		if nerr != nil {
			die(nerr.Error())
		}
		nextHopSpec = &nx
	} else if cfg.Next != nil {
		nextHopSpec = cfg.Next
	}

	effectiveMode := cfg.Mode
	if pf.set["mode"] {
		effectiveMode = pf.strs["mode"]
	}
	if effectiveMode == "" {
		if nextHopSpec != nil {
			effectiveMode = "ptp"
		} else {
			effectiveMode = "both"
		}
	}

	tlsCert := cfg.TLSCert
	if pf.set["tls-cert"] {
		tlsCert = pf.strs["tls-cert"]
	}
	tlsKey := cfg.TLSKey
	if pf.set["tls-key"] {
		tlsKey = pf.strs["tls-key"]
	}
	fallback := cfg.Fallback
	if pf.set["fallback"] {
		fallback = pf.strs["fallback"]
	}
	quiet := cfg.Quiet != nil && *cfg.Quiet
	if pf.set["quiet"] {
		quiet = pf.bools["quiet"]
	}

	if listen == "" || keyPath == "" {
		die("relay requires -l <endpoint> and -k <relay.key>")
	}
	if len(authSpecs) == 0 && !allowOpen {
		die("relay requires either -a <authorized_keys> or --open")
	}

	logf := func(format string, args ...any) {
		if !quiet {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		}
	}

	relayKey, err := core.LoadPrivateKey(keyPath)
	if err != nil {
		die(err.Error())
	}
	var authMap core.AuthorizedKeysMap
	if len(authSpecs) > 0 {
		authMap, err = core.LoadAuthorizedKeys(authSpecs...)
		if err != nil {
			die(err.Error())
		}
	}
	var nextHopCfg *proxy.HopConfig
	if nextHopSpec != nil {
		hc, herr := nextHopSpec.ToHopConfig()
		if herr != nil {
			die(herr.Error())
		}
		nextHopCfg = &hc
	}

	srv, err := proxy.StartRelayServer(proxy.RelayServerOptions{
		Listen:         listen,
		Key:            relayKey,
		Mode:           effectiveMode,
		NextHop:        nextHopCfg,
		AuthorizedKeys: authMap,
		AllowAnyClient: allowOpen,
		DenyPrivate:    denyPrivate,
		TLSCert:        tlsCert,
		TLSKey:         tlsKey,
		Fallback:       fallback,
		OnRelay: func(ev proxy.RelayEvent) {
			who := ev.PeerFingerprint
			if ev.PeerComment != "" {
				who = fmt.Sprintf("%s (%s)", ev.PeerComment, ev.PeerFingerprint)
			}
			logf("[relay:%s] %s -> %s", ev.Mode, who, ev.NextEndpoint)
		},
		OnClientError: func(cerr error, _ net.Addr) {
			logf("[relay] Rejected peer: %v", cerr)
		},
	})
	if err != nil {
		die(err.Error())
	}

	modeDesc := effectiveMode
	if nextHopSpec != nil {
		modeDesc = "ptp-static -> " + nextHopSpec.Endpoint
	}
	logf("[relay] Listening on %s | mode=%s | %s", srv.EndpointString(), modeDesc, srv.Fingerprint)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	_ = srv.Close()
}

func runExit(argv []string, preloaded *proxy.ProxyRoleConfig) {
	pf, err := parseArgs(argv, []flagDef{
		{name: "config", short: "c"},
		{name: "mode", short: "m"},
		{name: "listen", short: "l"},
		{name: "key", short: "k"},
		{name: "auth", short: "a"},
		{name: "open", isBool: true},
		{name: "no-udp", isBool: true},
		{name: "deny-private", isBool: true},
		{name: "dns-server"},
		{name: "tun"},
		{name: "tun-cidr"},
		{name: "tun-mtu"},
		{name: "nat", isBool: true},
		{name: "no-tun-config", isBool: true},
		{name: "tls-cert"},
		{name: "tls-key"},
		{name: "fallback"},
		{name: "quiet", short: "q", isBool: true},
		{name: "help", short: "h", isBool: true},
	})
	if err != nil {
		die(err.Error())
	}
	if pf.bools["help"] {
		fmt.Print(helpText)
		return
	}

	cfg := preloaded
	if cfg == nil && pf.strs["config"] != "" {
		cfg, err = proxy.LoadProxyRoleConfig(pf.strs["config"])
		if err != nil {
			die(err.Error())
		}
	}
	if cfg == nil {
		cfg = &proxy.ProxyRoleConfig{}
	}

	mode := cfg.Mode
	if pf.set["mode"] {
		mode = pf.strs["mode"]
	}
	if mode == "" {
		mode = "both"
	}
	listen := cfg.Listen
	if pf.set["listen"] {
		listen = pf.strs["listen"]
	}
	keyPath := cfg.Key
	if pf.set["key"] {
		keyPath = pf.strs["key"]
	}
	authSpecs := cfg.Auth
	if pf.set["auth"] {
		authSpecs = []string{pf.strs["auth"]}
	}
	allowOpen := cfg.Open != nil && *cfg.Open
	if pf.set["open"] {
		allowOpen = pf.bools["open"]
	}
	denyPrivate := cfg.DenyPrivate != nil && *cfg.DenyPrivate
	if pf.set["deny-private"] {
		denyPrivate = pf.bools["deny-private"]
	}
	allowUDP := true
	if cfg.UDP != nil {
		allowUDP = *cfg.UDP
	}
	if pf.bools["no-udp"] {
		allowUDP = false
	}
	dnsServers := cfg.DNSServers
	if pf.set["dns-server"] {
		dnsServers = pf.strs["dns-server"]
	}
	tlsCert := cfg.TLSCert
	if pf.set["tls-cert"] {
		tlsCert = pf.strs["tls-cert"]
	}
	tlsKey := cfg.TLSKey
	if pf.set["tls-key"] {
		tlsKey = pf.strs["tls-key"]
	}
	fallback := cfg.Fallback
	if pf.set["fallback"] {
		fallback = pf.strs["fallback"]
	}
	quiet := cfg.Quiet != nil && *cfg.Quiet
	if pf.set["quiet"] {
		quiet = pf.bools["quiet"]
	}

	if listen == "" || keyPath == "" {
		die("exit requires -l <endpoint> and -k <exit.key>")
	}
	if len(authSpecs) == 0 && !allowOpen {
		die("exit requires either -a <authorized_keys> or --open")
	}
	if mode != "both" && mode != "all" {
		if _, merr := proxy.GetMode(mode); merr != nil {
			die(fmt.Sprintf("Invalid exit --mode %q", mode))
		}
	}

	logf := func(format string, args ...any) {
		if !quiet {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		}
	}

	exitKey, err := core.LoadPrivateKey(keyPath)
	if err != nil {
		die(err.Error())
	}
	var authMap core.AuthorizedKeysMap
	if len(authSpecs) > 0 {
		authMap, err = core.LoadAuthorizedKeys(authSpecs...)
		if err != nil {
			die(err.Error())
		}
	}

	tunName := ""
	if cfg.Tun != nil && cfg.Tun.Enabled {
		tunName = cfg.Tun.Name
	}
	if pf.set["tun"] {
		tunName = pf.strs["tun"]
	}

	var tunGW proxy.ExitTunGateway
	if tunName != "" {
		tunCIDR := "10.99.0.1/24"
		tunMTU := 1400
		tunCfg := true
		tunNAT := false
		if cfg.Tun != nil {
			if cfg.Tun.CIDR != "" {
				tunCIDR = cfg.Tun.CIDR
			}
			if cfg.Tun.MTU > 0 {
				tunMTU = cfg.Tun.MTU
			}
			tunCfg = cfg.Tun.Configure
			tunNAT = cfg.Tun.Nat
		}
		if pf.set["tun-cidr"] {
			tunCIDR = pf.strs["tun-cidr"]
		}
		if pf.set["tun-mtu"] {
			if n, nerr := strconv.Atoi(pf.strs["tun-mtu"]); nerr == nil && n > 0 {
				tunMTU = n
			}
		}
		if pf.bools["no-tun-config"] {
			tunCfg = false
		}
		if pf.set["nat"] {
			tunNAT = pf.bools["nat"]
		}

		tunGW, err = proxy.CreateExitTunGateway(proxy.ExitTunGatewayOptions{
			Ifname:      tunName,
			CIDR:        tunCIDR,
			MTU:         tunMTU,
			Configure:   tunCfg,
			EnableNAT:   tunNAT,
			DenyPrivate: denyPrivate,
		})
		if err != nil {
			die(err.Error())
		}
		natTag := ""
		if tunNAT {
			natTag = ", nat=on"
		}
		logf("[exit:tun] Interface %s ready (%s/%d, mtu=%d%s)", tunGW.Name(), tunGW.GatewayIP(), tunGW.PrefixLen(), tunGW.MTU(), natTag)
	}

	srv, err := proxy.StartExitServer(proxy.ExitServerOptions{
		Listen:         listen,
		Key:            exitKey,
		AuthorizedKeys: authMap,
		AllowAnyClient: allowOpen,
		AllowUDP:       allowUDP,
		DenyPrivate:    denyPrivate,
		TunGateway:     tunGW,
		DNSServers:     dnsServers,
		TLSCert:        tlsCert,
		TLSKey:         tlsKey,
		Fallback:       fallback,
		OnExitRequest: func(ev proxy.ExitRequestEvent) {
			who := ev.PeerFingerprint
			if ev.PeerComment != "" {
				who = fmt.Sprintf("%s (%s)", ev.PeerComment, ev.PeerFingerprint)
			}
			tag := "exit"
			if ev.Mux {
				proto := ev.Proto
				if proto == "" {
					proto = "mux"
				}
				tag = fmt.Sprintf("exit:%s#%d", proto, ev.StreamID)
			}
			logf("[%s] %s -> %s", tag, who, ev.Target)
		},
		OnClientError: func(cerr error, _ net.Addr) {
			logf("[exit] Rejected peer: %v", cerr)
		},
	})
	if err != nil {
		if tunGW != nil {
			_ = tunGW.Close()
		}
		die(err.Error())
	}

	logf("[exit] Listening on %s | mode=%s | %s", srv.EndpointString(), mode, srv.Fingerprint)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	_ = srv.Close()
}

func runClient(argv []string, preloaded *proxy.ProxyRoleConfig) {
	pf, err := parseArgs(argv, []flagDef{
		{name: "config", short: "c"},
		{name: "mode", short: "m"},
		{name: "listen", short: "l"},
		{name: "no-http", isBool: true},
		{name: "socks", short: "s"},
		{name: "system-proxy", isBool: true},
		{name: "tun"},
		{name: "wintun-dll"},
		{name: "tun-cidr"},
		{name: "tun-mtu"},
		{name: "tun-default-route", isBool: true},
		{name: "tun-exclude", multiple: true},
		{name: "tun-route", multiple: true},
		{name: "no-tun-config", isBool: true},
		{name: "no-tun-dns", isBool: true},
		{name: "dns"},
		{name: "dns-upstream"},
		{name: "dns-direct"},
		{name: "dns-aaaa", isBool: true},
		{name: "key", short: "k"},
		{name: "hop", multiple: true},
		{name: "exit", short: "e"},
		{name: "pool"},
		{name: "no-mux", isBool: true},
		{name: "tls-ca"},
		{name: "tls-sni"},
		{name: "tls-insecure", isBool: true},
		{name: "quiet", short: "q", isBool: true},
		{name: "help", short: "h", isBool: true},
	})
	if err != nil {
		die(err.Error())
	}
	if pf.bools["help"] {
		fmt.Print(helpText)
		return
	}

	hasConfig := preloaded != nil || pf.strs["config"] != ""
	cfg := preloaded
	if cfg == nil && pf.strs["config"] != "" {
		cfg, err = proxy.LoadProxyRoleConfig(pf.strs["config"])
		if err != nil {
			die(err.Error())
		}
	}
	if cfg == nil {
		cfg = &proxy.ProxyRoleConfig{}
	}

	mode := cfg.Mode
	if pf.set["mode"] {
		mode = pf.strs["mode"]
	}
	if mode == "" {
		mode = "onion"
	}
	keyPath := cfg.Key
	if pf.set["key"] {
		keyPath = pf.strs["key"]
	}

	var hopSpecs []proxy.HopEntrySpec
	if len(pf.slices["hop"]) > 0 {
		for _, s := range pf.slices["hop"] {
			h, herr := proxy.ParseHopEntryString(s, "", "--hop")
			if herr != nil {
				die(herr.Error())
			}
			hopSpecs = append(hopSpecs, h)
		}
	} else {
		hopSpecs = cfg.Hops
	}

	var exitSpec *proxy.HopEntrySpec
	if pf.set["exit"] {
		ex, eerr := proxy.ParseHopEntryString(pf.strs["exit"], "", "--exit")
		if eerr != nil {
			die(eerr.Error())
		}
		exitSpec = &ex
	} else {
		exitSpec = cfg.Exit
	}

	if keyPath == "" || exitSpec == nil {
		die("client requires -k <client.key> and --exit <endpoint>,<exit.pub> (or via -c config.jsonc)")
	}

	useMux := true
	if cfg.Mux != nil {
		useMux = *cfg.Mux
	}
	if pf.bools["no-mux"] {
		useMux = false
	}

	poolSize := 2
	if cfg.Pool != nil && *cfg.Pool > 0 {
		poolSize = *cfg.Pool
	}
	if pf.set["pool"] {
		if n, nerr := strconv.Atoi(pf.strs["pool"]); nerr == nil && n > 0 {
			poolSize = n
		}
	}

	tlsCA := cfg.TLSCA
	if pf.set["tls-ca"] {
		tlsCA = pf.strs["tls-ca"]
	}
	tlsSNI := cfg.TLSSNI
	if pf.set["tls-sni"] {
		tlsSNI = pf.strs["tls-sni"]
	}
	tlsInsecure := cfg.TLSInsecure != nil && *cfg.TLSInsecure
	if pf.set["tls-insecure"] {
		tlsInsecure = pf.bools["tls-insecure"]
	}
	quiet := cfg.Quiet != nil && *cfg.Quiet
	if pf.set["quiet"] {
		quiet = pf.bools["quiet"]
	}

	socksListen := ""
	if !cfg.SocksDisable {
		socksListen = cfg.Socks
	}
	if pf.set["socks"] {
		socksListen = pf.strs["socks"]
	}

	tunName := ""
	if cfg.Tun != nil && cfg.Tun.Enabled {
		tunName = cfg.Tun.Name
	}
	if pf.set["tun"] {
		tunName = pf.strs["tun"]
	}

	dnsListen := ""
	dnsUpstream := "1.1.1.1:53"
	dnsDirect := ""
	dnsKeepAAAA := false
	dohTLSInsecure := false
	if cfg.DNS != nil && !cfg.DNS.Disabled {
		dnsListen = cfg.DNS.Listen
		if cfg.DNS.Upstream != "" {
			dnsUpstream = cfg.DNS.Upstream
		}
		dnsDirect = cfg.DNS.Direct
		if cfg.DNS.HasAAAA {
			dnsKeepAAAA = cfg.DNS.AAAA
		}
		dohTLSInsecure = cfg.DNS.TLSInsecure
	}
	if pf.set["dns"] {
		dnsListen = pf.strs["dns"]
	}
	if pf.set["dns-upstream"] {
		dnsUpstream = pf.strs["dns-upstream"]
	}
	if pf.set["dns-direct"] {
		dnsDirect = pf.strs["dns-direct"]
	}
	if pf.set["dns-aaaa"] {
		dnsKeepAAAA = pf.bools["dns-aaaa"]
	}

	tunDNSEnabled := true
	if cfg.DNS != nil && cfg.DNS.Disabled {
		tunDNSEnabled = false
	} else if cfg.Tun != nil && cfg.Tun.HasDNS {
		tunDNSEnabled = cfg.Tun.DNS
	}
	if pf.bools["no-tun-dns"] {
		tunDNSEnabled = false
	}

	httpListen := ""
	if pf.bools["no-http"] {
		httpListen = ""
	} else if pf.set["listen"] {
		httpListen = pf.strs["listen"]
	} else if cfg.HTTPDisable {
		httpListen = ""
	} else if cfg.HTTP != "" {
		httpListen = cfg.HTTP
	} else if !hasConfig || (socksListen == "" && tunName == "" && dnsListen == "") {
		httpListen = "127.0.0.1:8080"
	}

	if httpListen == "" && socksListen == "" && tunName == "" && dnsListen == "" {
		die("No local ingress enabled: enable http, socks, dns, or tun in config / CLI flags")
	}

	logf := func(format string, args ...any) {
		if !quiet {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		}
	}

	clientKey, err := core.LoadPrivateKey(keyPath)
	if err != nil {
		die(err.Error())
	}
	parsedHops := make([]proxy.HopConfig, 0, len(hopSpecs))
	for _, hs := range hopSpecs {
		hc, herr := hs.ToHopConfig()
		if herr != nil {
			die(herr.Error())
		}
		parsedHops = append(parsedHops, hc)
	}
	parsedExit, err := exitSpec.ToHopConfig()
	if err != nil {
		die(err.Error())
	}

	var sharedPool *proxy.MuxCircuitPool
	if useMux || socksListen != "" || tunName != "" || dnsListen != "" {
		sharedPool, err = proxy.NewMuxCircuitPool(proxy.PoolOptions{
			Key:           clientKey,
			Mode:          mode,
			Hops:          parsedHops,
			Exit:          parsedExit,
			PoolSize:      poolSize,
			TLSCA:         tlsCA,
			TLSServerName: tlsSNI,
			TLSInsecure:   tlsInsecure,
			OnSessionOpen: func(slot int, m string, hopCount int) {
				logf("[proxy-client:%s] Persistent mux circuit #%d established (%d relays)", m, slot+1, hopCount)
			},
		})
		if err != nil {
			die(err.Error())
		}
	}

	var closers []func()
	cleanupAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
		if sharedPool != nil {
			sharedPool.Close()
		}
	}

	var boundHTTPEP string
	if httpListen != "" {
		var httpPool *proxy.MuxCircuitPool
		if useMux {
			httpPool = sharedPool
		}
		hp, herr := proxy.StartLocalHTTPProxy(proxy.HTTPProxyOptions{
			Listen:        httpListen,
			Key:           clientKey,
			Mode:          mode,
			Mux:           useMux,
			Pool:          httpPool,
			Hops:          parsedHops,
			Exit:          parsedExit,
			TLSCA:         tlsCA,
			TLSServerName: tlsSNI,
			TLSInsecure:   tlsInsecure,
			OnRequest: func(ev proxy.HTTPProxyRequestEvent) {
				muxTag := ""
				if ev.Mux {
					muxTag = ":mux"
				}
				logf("[proxy-client:%s%s] %s %s:%d via %d relay(s) + exit", ev.Mode, muxTag, ev.Method, ev.Host, ev.Port, ev.HopCount)
			},
			OnError: func(cerr error) {
				logf("[proxy-client:http] Circuit error: %v", cerr)
			},
		})
		if herr != nil {
			cleanupAll()
			die(herr.Error())
		}
		boundHTTPEP = hp.EndpointString()
		muxInfo := "mux=off"
		if useMux {
			muxInfo = fmt.Sprintf("mux-pool=%d", poolSize)
		}
		logf("[proxy-client] Local HTTP/HTTPS proxy on %s | mode=%s | %s | hops=%d", boundHTTPEP, mode, muxInfo, len(parsedHops))
		closers = append(closers, func() { _ = hp.Close() })
	}

	var boundSocksEP string
	if socksListen != "" {
		sp, serr := proxy.StartLocalSOCKS5Proxy(proxy.SOCKS5ProxyOptions{
			Listen:        socksListen,
			Key:           clientKey,
			Mode:          mode,
			Mux:           useMux,
			Pool:          sharedPool,
			Hops:          parsedHops,
			Exit:          parsedExit,
			Auth:          cfg.SocksAuth,
			TLSCA:         tlsCA,
			TLSServerName: tlsSNI,
			TLSInsecure:   tlsInsecure,
			OnRequest: func(ev proxy.HTTPProxyRequestEvent) {
				muxTag := ""
				if ev.Mux {
					muxTag = ":mux"
				}
				logf("[proxy-client:%s%s] %s %s:%d via %d relay(s) + exit", ev.Mode, muxTag, ev.Method, ev.Host, ev.Port, ev.HopCount)
			},
			OnError: func(cerr error) {
				logf("[proxy-client:socks5] Circuit error: %v", cerr)
			},
		})
		if serr != nil {
			cleanupAll()
			die(serr.Error())
		}
		boundSocksEP = sp.EndpointString()
		logf("[proxy-client] Local SOCKS5 (+UDP) proxy on %s | mode=%s | hops=%d", boundSocksEP, mode, len(parsedHops))
		closers = append(closers, func() { _ = sp.Close() })
	}

	useSystemProxy := cfg.SystemProxy != nil && *cfg.SystemProxy
	if pf.set["system-proxy"] {
		useSystemProxy = pf.bools["system-proxy"]
	}
	if useSystemProxy {
		sysH, serr := proxy.EnableSystemProxy(proxy.SystemProxyOptions{
			HTTPEndpoint:  boundHTTPEP,
			SOCKSEndpoint: boundSocksEP,
		})
		if serr != nil {
			cleanupAll()
			die(serr.Error())
		}
		logf("[proxy-client:sysproxy] OS system proxy enabled via %s -> %s", sysH.Backend, sysH.Target)
		closers = append(closers, sysH.Close)
	}

	if dnsListen != "" {
		dp, derr := proxy.StartLocalDNSProxy(proxy.LocalDNSProxyOptions{
			Listen:         dnsListen,
			Pool:           sharedPool,
			Upstream:       dnsUpstream,
			DirectUpstream: dnsDirect,
			NoAAAA:         !dnsKeepAAAA,
			DoHTLSInsecure: dohTLSInsecure,
			OnError: func(cerr error) {
				logf("[proxy-client:dns] %v", cerr)
			},
		})
		if derr != nil {
			cleanupAll()
			die(derr.Error())
		}
		logf("[proxy-client] Local DNS (UDP+TCP) on %s | upstream=%s via tunnel", dp.EndpointString(), dnsUpstream)
		closers = append(closers, func() { _ = dp.Close() })
	}

	if tunName != "" {
		tunCIDR := ""
		tunMTU := 0
		tunCfg := true
		tunDefRoute := false
		var tunExclude, tunRoutes []string
		wintunDLL := ""

		if cfg.Tun != nil {
			tunCIDR = cfg.Tun.CIDR
			tunMTU = cfg.Tun.MTU
			tunCfg = cfg.Tun.Configure
			tunDefRoute = cfg.Tun.DefaultRoute
			tunExclude = cfg.Tun.Exclude
			tunRoutes = cfg.Tun.Routes
			wintunDLL = cfg.Tun.WintunDLL
		}
		if pf.set["tun-cidr"] {
			tunCIDR = pf.strs["tun-cidr"]
		}
		if pf.set["tun-mtu"] {
			tunMTU, _ = strconv.Atoi(pf.strs["tun-mtu"])
		}
		if pf.bools["no-tun-config"] {
			tunCfg = false
		}
		if pf.set["tun-default-route"] {
			tunDefRoute = pf.bools["tun-default-route"]
		}
		if len(pf.slices["tun-exclude"]) > 0 {
			tunExclude = pf.slices["tun-exclude"]
		}
		if len(pf.slices["tun-route"]) > 0 {
			tunRoutes = pf.slices["tun-route"]
		}
		if pf.set["wintun-dll"] {
			wintunDLL = pf.strs["wintun-dll"]
		}

		lt, terr := proxy.StartLocalTun(context.Background(), proxy.LocalTunOptions{
			Ifname:            tunName,
			CIDR:              tunCIDR,
			MTU:               tunMTU,
			Configure:         tunCfg,
			DefaultRoute:      tunDefRoute,
			Exclude:           tunExclude,
			Routes:            tunRoutes,
			EnableDNS:         tunDNSEnabled,
			SystemDNS:         true,
			DNSUpstream:       dnsUpstream,
			DNSDirectUpstream: dnsDirect,
			DNSNoAAAA:         !dnsKeepAAAA,
			DoHTLSInsecure:    dohTLSInsecure,
			WintunDLL:         wintunDLL,
			Key:               clientKey,
			Mode:              mode,
			Pool:              sharedPool,
			Hops:              parsedHops,
			Exit:              parsedExit,
			TLSCA:             tlsCA,
			TLSServerName:     tlsSNI,
			TLSInsecure:       tlsInsecure,
			OnConnect: func(info proxy.LocalTunInfo) {
				dnsSuffix := ""
				if info.DNSServer != "" {
					dnsSuffix = fmt.Sprintf(", dns=%s -> %s", info.DNSServer, dnsUpstream)
				}
				logf("[proxy-client:tun] Interface %s up (%s/%d -> gw %s, mtu=%d%s)", info.Ifname, info.ClientIP, info.PrefixLen, info.GatewayIP, info.MTU, dnsSuffix)
			},
			OnError: func(cerr error) {
				logf("[proxy-client:tun] Reconnect error: %v", cerr)
			},
		})
		if terr != nil {
			cleanupAll()
			die(terr.Error())
		}
		closers = append(closers, func() { _ = lt.Close() })
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	cleanupAll()
}

func main() {
	rawArgs := os.Args[1:]
	if len(rawArgs) == 0 || rawArgs[0] == "-h" || rawArgs[0] == "--help" || rawArgs[0] == "help" {
		fmt.Print(helpText)
		return
	}

	if strings.HasPrefix(rawArgs[0], "-") {
		cfgPath := proxy.ExtractConfigFlag(rawArgs)
		if cfgPath == "" {
			die("Missing role or -c <config.jsonc>")
		}
		preloaded, err := proxy.LoadProxyRoleConfig(cfgPath)
		if err != nil {
			die(err.Error())
		}
		switch preloaded.Role {
		case "relay":
			runRelay(rawArgs, preloaded)
		case "exit":
			runExit(rawArgs, preloaded)
		case "client":
			runClient(rawArgs, preloaded)
		default:
			die(fmt.Sprintf(`Config file %q must specify "role": "client" | "relay" | "exit"`, cfgPath))
		}
		return
	}

	role, rest := rawArgs[0], rawArgs[1:]
	switch role {
	case "keygen":
		runKeygen(rest)
	case "relay":
		runRelay(rest, nil)
	case "exit":
		runExit(rest, nil)
	case "client":
		runClient(rest, nil)
	default:
		die(fmt.Sprintf("Unknown role %q", role))
	}
}

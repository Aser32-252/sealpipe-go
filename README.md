# SealPipe (Go)

Zero-dependency Go implementation of **SealPipe** (`sealpipe` core transport + `sealpipe-proxy` multi-hop proxy, DNS/DoH, and L3 TUN gateway).

Built exclusively with the **Go standard library** (`go.mod` contains zero third-party `require` dependencies) and compiles to standalone static binaries (`CGO_ENABLED=0`) for **Linux**, **Windows**, and **macOS**.

100% wire-compatible, key-compatible (`.key` / `.pub`), and config-compatible (`config.json` / `config.jsonc`) with the Node.js `sealpipe` and `sealpipe-proxy` `v2.4.4` releases.

---

## Repository Layout

```text
sealpipe-go/
├── go.mod                  # Single module, zero external dependencies
├── core/                   # Reusable SealPipe v2.1 core library
│   ├── crypto.go           # Ed25519 keys, X25519 ECDH, HKDF-SHA256, AES-256-GCM + AES-256-CTR headers
│   ├── transport.go        # TCP, TLS 1.2/1.3, RFC 6455 WS/WSS, Unix sockets, shared-port fallback
│   ├── pipe_windows.go     # Native Win32 Named Pipes (\\.\pipe\...) via stdlib syscall
│   ├── tunnel.go           # TunnelConn (net.Conn), mutual auth, key ratcheting, jittered keepalive
│   ├── mux.go              # Stream & datagram multiplexer with per-stream flow control
│   └── jsonc.go            # String-safe JSON / JSONC configuration loader
├── proxy/                  # Multi-hop proxy, DNS/DoH, system proxy, and L3 TUN library
│   ├── protocol.go         # Circuit control headers and UDP address framing
│   ├── modes.go            # Pluggable routing modes: onion (nested E2EE) & ptp (hop-by-hop)
│   ├── pool.go             # MuxCircuitPool with make-before-break circuit rotation
│   ├── relay.go            # Intermediate relay server (dynamic & static --next)
│   ├── exit.go             # Exit TCP/UDP/TUN server with cached async DNS resolver
│   ├── http.go             # Local HTTP/1.1 & HTTPS CONNECT proxy
│   ├── socks5.go           # Local RFC 1928/1929 SOCKS5 + UDP ASSOCIATE proxy
│   ├── dns.go              # Built-in RFC 1035 DNS & RFC 8484 DoH resolver + split-DNS cache
│   ├── sysproxy.go         # OS proxy auto-configuration (Windows WinInet, macOS, Linux GNOME)
│   └── tun_*.go            # Native L3 TUN (Linux ioctl, Windows wintun.dll, macOS utun)
├── cmd/
│   ├── sealpipe/           # Standalone core point-to-point tunnel CLI
│   └── sealpipe-proxy/     # Standalone multi-hop proxy, DNS, and L3 TUN CLI
└── examples/               # Sample JSONC configurations
```

---

## Build

Requires Go `1.22+` (recommended `1.24+` for automatic post-quantum `X25519MLKEM768` TLS key exchange).

```bash
# Build for current host OS/arch
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/ ./cmd/...

# Cross-compile static binaries for Linux, Windows, and macOS
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/sealpipe-proxy-linux-amd64       ./cmd/sealpipe-proxy
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/sealpipe-proxy-windows-amd64.exe ./cmd/sealpipe-proxy
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/sealpipe-proxy-darwin-arm64      ./cmd/sealpipe-proxy
```

---

## Quick Start

### 1. Generate Ed25519 Identities

```bash
./bin/sealpipe-proxy keygen -o ./keys/client -n workstation
./bin/sealpipe-proxy keygen -o ./keys/relay1 -n edge-relay-1
./bin/sealpipe-proxy keygen -o ./keys/exit   -n exit-gw-1
```

### 2. Run Relay & Exit Nodes

```bash
# Relay node (accepts both onion and ptp circuits)
./bin/sealpipe-proxy relay -l :5001 -k ./keys/relay1.key -a ./keys/client.pub

# Exit gateway (TCP + UDP + optional Linux L3 TUN gateway with NAT)
./bin/sealpipe-proxy exit -l :5009 -k ./keys/exit.key -a ./keys/client.pub --tun sp0 --nat
```

### 3. Run Local Client

```bash
# Start from an existing JSON / JSONC configuration file
./bin/sealpipe-proxy -c ./examples/client.jsonc

# Or launch directly from CLI flags (HTTP + SOCKS5+UDP + OS proxy)
./bin/sealpipe-proxy client -m onion \
  -l 127.0.0.1:8080 -s 127.0.0.1:1080 --system-proxy \
  -k ./keys/client.key \
  --hop 198.51.100.10:5001,./keys/relay1.pub \
  --exit 203.0.113.20:5009,./keys/exit.pub
```

---

## Platform L3 TUN Notes

- **Linux:** Uses `/dev/net/tun` via direct `TUNSETIFF` syscall (zero external helper scripts), `ip -batch` routes (`proto 199`), and per-link `resolvectl` DNS integration. Run as `root` or grant `CAP_NET_ADMIN`.
- **Windows:** Loads signed `wintun.dll` directly in-process via Win32 `LazyDLL` ring buffers (zero PowerShell/C# subprocesses). Place `wintun.dll` next to `sealpipe-proxy.exe` (or pass `--wintun-dll`) and run from an elevated Administrator terminal.
- **macOS:** Opens kernel `utun` directly via `PF_SYSTEM` `SYSPROTO_CONTROL` sockets. Run with `sudo`.

---

## Testing

```bash
go test -v ./...
```

---

## Credits

Special thanks to **Jing Lee** for protocol architecture insights, operational testing feedback, and multi-hop transport design discussions.

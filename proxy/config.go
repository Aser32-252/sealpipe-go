package proxy

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Aser32-252/sealpipe-go/core"
)

type HopEntrySpec struct {
	Endpoint   string
	PublicKeys []string
}

func (h HopEntrySpec) ToHopConfig() (HopConfig, error) {
	pubMap, err := core.LoadAuthorizedKeys(h.PublicKeys...)
	if err != nil {
		return HopConfig{}, err
	}
	if len(pubMap) == 0 {
		return HopConfig{}, fmt.Errorf("no valid public keys found for hop %q", h.Endpoint)
	}
	return HopConfig{
		Endpoint:   h.Endpoint,
		PublicKeys: pubMap,
	}, nil
}

func ParseHopEntryString(spec string, baseDir string, label string) (HopEntrySpec, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return HopEntrySpec{}, fmt.Errorf("empty %s specification", label)
	}
	commaIdx := strings.IndexByte(trimmed, ',')
	if commaIdx == -1 {
		return HopEntrySpec{}, fmt.Errorf("invalid %s %q (expected \"<endpoint>,<pubkey>\")", label, spec)
	}
	ep := strings.TrimSpace(trimmed[:commaIdx])
	pub := strings.TrimSpace(trimmed[commaIdx+1:])
	if ep == "" || pub == "" {
		return HopEntrySpec{}, fmt.Errorf("invalid %s %q (expected \"<endpoint>,<pubkey>\")", label, spec)
	}
	if baseDir != "" {
		ep = core.ResolveEndpointFromConfig(ep, baseDir)
		pub = core.ResolveKeySpecFromConfig(pub, baseDir)
	}
	return HopEntrySpec{Endpoint: ep, PublicKeys: []string{pub}}, nil
}

func parseHopEntryAny(val any, baseDir string, label string) (HopEntrySpec, error) {
	switch v := val.(type) {
	case string:
		return ParseHopEntryString(v, baseDir, label)
	case map[string]any:
		ep := asString(v["endpoint"])
		rawPub := v["publicKey"]
		if rawPub == nil {
			rawPub = v["pub"]
		}
		if rawPub == nil {
			rawPub = v["publicKeys"]
		}
		if ep == "" || rawPub == nil {
			return HopEntrySpec{}, fmt.Errorf("invalid %s object in config: requires \"endpoint\" and \"publicKey\"", label)
		}
		if baseDir != "" {
			ep = core.ResolveEndpointFromConfig(ep, baseDir)
		}
		pubs := resolveKeySlice(rawPub, baseDir)
		if len(pubs) == 0 {
			return HopEntrySpec{}, fmt.Errorf("invalid %s publicKey in config", label)
		}
		return HopEntrySpec{Endpoint: ep, PublicKeys: pubs}, nil
	default:
		return HopEntrySpec{}, fmt.Errorf("invalid %s entry in config", label)
	}
}

func resolveKeySlice(raw any, baseDir string) []string {
	switch v := raw.(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil
		}
		if baseDir != "" {
			s = core.ResolveKeySpecFromConfig(s, baseDir)
		}
		return []string{s}
	case []any:
		var out []string
		for _, item := range v {
			out = append(out, resolveKeySlice(item, baseDir)...)
		}
		return out
	default:
		return nil
	}
}

func resolveRouteListFromConfig(raw any, baseDir string) []string {
	if raw == nil {
		return nil
	}
	var items []string
	switch v := raw.(type) {
	case string:
		items = []string{v}
	case []any:
		for _, it := range v {
			if s := asString(it); s != "" {
				items = append(items, s)
			}
		}
	}
	var out []string
	for _, s := range items {
		str := strings.TrimSpace(s)
		if str == "" {
			continue
		}
		if strings.HasPrefix(str, "./") || strings.HasPrefix(str, "../") ||
			strings.HasPrefix(str, `.\`) || strings.HasPrefix(str, `..\`) ||
			isWinDrive(str) {
			out = append(out, core.ResolvePathFromConfig(str, baseDir))
			continue
		}
		if !strings.HasPrefix(str, "/") && baseDir != "" {
			cand := filepath.Join(baseDir, str)
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				out = append(out, cand)
				continue
			}
		}
		out = append(out, str)
	}
	return out
}

func isWinDrive(s string) bool {
	return len(s) >= 3 &&
		((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) &&
		s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

func ExtractConfigFlag(argv []string) string {
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if (a == "-c" || a == "--config") && i+1 < len(argv) {
			return argv[i+1]
		}
		if strings.HasPrefix(a, "--config=") {
			return a[len("--config="):]
		}
	}
	return ""
}

type SocksAuthConfig struct {
	Username string
	Password string
}

type TunConfigSection struct {
	Enabled      bool
	Name         string
	CIDR         string
	MTU          int
	Nat          bool
	DefaultRoute bool
	Configure    bool
	DNS          bool
	HasDNS       bool
	Exclude      []string
	Routes       []string
	WintunDLL    string
}

type DNSConfigSection struct {
	Disabled    bool
	Listen      string
	Upstream    string
	Direct      string
	AAAA        bool
	HasAAAA     bool
	TLSInsecure bool
}

type ProxyRoleConfig struct {
	Role        string
	Mode        string
	Listen      string
	Key         string
	Auth        []string
	Open        *bool
	Next        *HopEntrySpec
	UDP         *bool
	DenyPrivate *bool
	DNSServers  string
	Pool        *int
	Mux         *bool
	HTTP        string
	HTTPSet     bool
	HTTPDisable bool
	Socks       string
	SocksDisable bool
	SocksAuth   *SocksAuthConfig
	SystemProxy *bool
	Tun         *TunConfigSection
	DNS         *DNSConfigSection
	Hops        []HopEntrySpec
	Exit        *HopEntrySpec
	TLSCert     string
	TLSKey      string
	TLSCA       string
	TLSSNI      string
	TLSInsecure *bool
	Fallback    string
	Quiet       *bool
}

func LoadProxyRoleConfig(configPath string) (*ProxyRoleConfig, error) {
	loaded, err := core.LoadJSONConfig(configPath)
	if err != nil {
		return nil, err
	}
	cfg := loaded.Config
	baseDir := loaded.BaseDir
	role := strings.ToLower(strings.TrimSpace(asString(cfg["role"])))
	tlsMap, _ := cfg["tls"].(map[string]any)

	out := &ProxyRoleConfig{
		Role: role,
		Mode: strings.TrimSpace(asString(cfg["mode"])),
	}
	if q, ok := asBoolPtr(cfg["quiet"]); ok {
		out.Quiet = q
	}

	switch role {
	case "relay":
		out.Listen = core.ResolveEndpointFromConfig(asString(cfg["listen"]), baseDir)
		out.Key = core.ResolvePathFromConfig(asString(cfg["key"]), baseDir)
		authRaw := cfg["auth"]
		if authRaw == nil {
			authRaw = cfg["authorizedKeys"]
		}
		out.Auth = resolveKeySlice(authRaw, baseDir)
		if b, ok := asBoolPtr(cfg["open"]); ok {
			out.Open = b
		}
		if b, ok := asBoolPtr(cfg["denyPrivate"]); ok {
			out.DenyPrivate = b
		}
		if cfg["next"] != nil {
			nx, err := parseHopEntryAny(cfg["next"], baseDir, "next")
			if err != nil {
				return nil, err
			}
			out.Next = &nx
		}
		out.TLSCert = core.ResolvePathFromConfig(firstNonEmpty(asString(cfg["tlsCert"]), asString(tlsMap["cert"])), baseDir)
		out.TLSKey = core.ResolvePathFromConfig(firstNonEmpty(asString(cfg["tlsKey"]), asString(tlsMap["key"])), baseDir)
		out.Fallback = core.ResolveEndpointFromConfig(asString(cfg["fallback"]), baseDir)
		return out, nil

	case "exit":
		out.Listen = core.ResolveEndpointFromConfig(asString(cfg["listen"]), baseDir)
		out.Key = core.ResolvePathFromConfig(asString(cfg["key"]), baseDir)
		authRaw := cfg["auth"]
		if authRaw == nil {
			authRaw = cfg["authorizedKeys"]
		}
		out.Auth = resolveKeySlice(authRaw, baseDir)
		if b, ok := asBoolPtr(cfg["open"]); ok {
			out.Open = b
		}
		if b, ok := asBoolPtr(cfg["udp"]); ok {
			out.UDP = b
		}
		if b, ok := asBoolPtr(cfg["denyPrivate"]); ok {
			out.DenyPrivate = b
		}
		out.DNSServers = parseDNSServersField(cfg["dnsServers"], cfg["dns"])
		out.Tun = parseTunSection(cfg["tun"], baseDir)
		out.TLSCert = core.ResolvePathFromConfig(firstNonEmpty(asString(cfg["tlsCert"]), asString(tlsMap["cert"])), baseDir)
		out.TLSKey = core.ResolvePathFromConfig(firstNonEmpty(asString(cfg["tlsKey"]), asString(tlsMap["key"])), baseDir)
		out.Fallback = core.ResolveEndpointFromConfig(asString(cfg["fallback"]), baseDir)
		return out, nil

	case "client", "":
		out.Key = core.ResolvePathFromConfig(asString(cfg["key"]), baseDir)
		if n, ok := asIntPtr(cfg["pool"]); ok {
			out.Pool = n
		}
		if b, ok := asBoolPtr(cfg["mux"]); ok {
			out.Mux = b
		}

		rawHTTP, hasHTTP := cfg["http"]
		if !hasHTTP {
			rawHTTP, hasHTTP = cfg["listen"]
		}
		if hasHTTP {
			out.HTTPSet = true
			switch v := rawHTTP.(type) {
			case nil:
				out.HTTPDisable = true
			case bool:
				if v {
					out.HTTP = "127.0.0.1:8080"
				} else {
					out.HTTPDisable = true
				}
			case string:
				if strings.TrimSpace(v) != "" {
					out.HTTP = core.ResolveEndpointFromConfig(v, baseDir)
				} else {
					out.HTTPDisable = true
				}
			}
		}

		if rawSocks, hasSocks := cfg["socks"]; hasSocks {
			switch v := rawSocks.(type) {
			case nil:
				out.SocksDisable = true
			case bool:
				if !v {
					out.SocksDisable = true
				}
			case string:
				if strings.TrimSpace(v) != "" {
					out.Socks = core.ResolveEndpointFromConfig(v, baseDir)
				}
			case map[string]any:
				en := true
				if b, ok := asBoolPtr(v["enabled"]); ok {
					en = *b
				}
				l := asString(v["listen"])
				if en && l != "" {
					out.Socks = core.ResolveEndpointFromConfig(l, baseDir)
					if am, ok := v["auth"].(map[string]any); ok && am["username"] != nil {
						out.SocksAuth = &SocksAuthConfig{
							Username: asString(am["username"]),
							Password: asString(am["password"]),
						}
					}
				} else {
					out.SocksDisable = true
				}
			}
		}
		if out.SocksAuth == nil {
			if am, ok := cfg["socksAuth"].(map[string]any); ok && am["username"] != nil {
				out.SocksAuth = &SocksAuthConfig{
					Username: asString(am["username"]),
					Password: asString(am["password"]),
				}
			}
		}

		if b, ok := asBoolPtr(cfg["systemProxy"]); ok {
			out.SystemProxy = b
		}

		out.Tun = parseTunSection(cfg["tun"], baseDir)
		out.DNS = parseDNSSection(cfg["dns"], baseDir)

		if rawHops, ok := cfg["hops"].([]any); ok {
			for idx, item := range rawHops {
				h, herr := parseHopEntryAny(item, baseDir, fmt.Sprintf("hops[%d]", idx))
				if herr != nil {
					return nil, herr
				}
				out.Hops = append(out.Hops, h)
			}
		}
		if cfg["exit"] != nil {
			ex, eerr := parseHopEntryAny(cfg["exit"], baseDir, "exit")
			if eerr != nil {
				return nil, eerr
			}
			out.Exit = &ex
		}

		out.TLSCA = core.ResolvePathFromConfig(firstNonEmpty(asString(cfg["tlsCa"]), asString(tlsMap["ca"])), baseDir)
		out.TLSSNI = firstNonEmpty(asString(cfg["tlsSni"]), asString(tlsMap["sni"]))
		if b, ok := asBoolPtr(cfg["tlsInsecure"]); ok {
			out.TLSInsecure = b
		} else if b, ok := asBoolPtr(tlsMap["insecure"]); ok {
			out.TLSInsecure = b
		}
		return out, nil

	default:
		return nil, fmt.Errorf("unknown role %q in %s (expected \"client\", \"relay\", or \"exit\")", role, configPath)
	}
}

func parseTunSection(raw any, baseDir string) *TunConfigSection {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case bool:
		if !v {
			return &TunConfigSection{Enabled: false}
		}
		return &TunConfigSection{Enabled: true, Name: "sp0", Configure: true, DNS: true, HasDNS: true}
	case string:
		name := strings.TrimSpace(v)
		if name == "" {
			name = "sp0"
		}
		return &TunConfigSection{Enabled: true, Name: name, Configure: true, DNS: true, HasDNS: true}
	case map[string]any:
		sec := &TunConfigSection{
			Enabled:   true,
			Name:      firstNonEmpty(asString(v["name"]), asString(v["ifname"]), "sp0"),
			CIDR:      asString(v["cidr"]),
			Configure: true,
			DNS:       true,
		}
		if b, ok := asBoolPtr(v["enabled"]); ok {
			sec.Enabled = *b
		}
		if n, ok := asIntPtr(v["mtu"]); ok {
			sec.MTU = *n
		}
		if b, ok := asBoolPtr(v["nat"]); ok {
			sec.Nat = *b
		}
		if b, ok := asBoolPtr(v["defaultRoute"]); ok {
			sec.DefaultRoute = *b
		}
		if b, ok := asBoolPtr(v["configure"]); ok {
			sec.Configure = *b
		}
		if b, ok := asBoolPtr(v["dns"]); ok {
			sec.DNS = *b
			sec.HasDNS = true
		}
		sec.Exclude = resolveRouteListFromConfig(v["exclude"], baseDir)
		sec.Routes = resolveRouteListFromConfig(v["routes"], baseDir)
		if wd := asString(v["wintunDll"]); wd != "" {
			sec.WintunDLL = core.ResolvePathFromConfig(wd, baseDir)
		}
		return sec
	default:
		return nil
	}
}

func parseDNSSection(raw any, baseDir string) *DNSConfigSection {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case bool:
		if !v {
			return &DNSConfigSection{Disabled: true}
		}
		return nil
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return &DNSConfigSection{
			Listen: core.ResolveEndpointFromConfig(v, baseDir),
		}
	case map[string]any:
		sec := &DNSConfigSection{
			Upstream: strings.TrimSpace(asString(v["upstream"])),
			Direct:   strings.TrimSpace(asString(v["direct"])),
		}
		if l := asString(v["listen"]); l != "" {
			sec.Listen = core.ResolveEndpointFromConfig(l, baseDir)
		}
		if b, ok := asBoolPtr(v["aaaa"]); ok {
			sec.AAAA = *b
			sec.HasAAAA = true
		}
		if b, ok := asBoolPtr(v["tlsInsecure"]); ok {
			sec.TLSInsecure = *b
		}
		return sec
	default:
		return nil
	}
}

func parseDNSServersField(directField any, dnsField any) string {
	val := directField
	if val == nil {
		if m, ok := dnsField.(map[string]any); ok {
			val = m["servers"]
		}
	}
	switch v := val.(type) {
	case string:
		return strings.TrimSpace(v)
	case []any:
		var parts []string
		for _, item := range v {
			if s := strings.TrimSpace(asString(item)); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	default:
		return ""
	}
}

func asString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatInt(int64(x), 10)
	default:
		return ""
	}
}

func asBoolPtr(v any) (*bool, bool) {
	b, ok := v.(bool)
	if !ok {
		return nil, false
	}
	return &b, true
}

func asIntPtr(v any) (*int, bool) {
	switch x := v.(type) {
	case float64:
		i := int(x)
		return &i, true
	case int:
		return &x, true
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return &i, true
		}
	}
	return nil, false
}

func firstNonEmpty(vals ...string) string {
	for _, s := range vals {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

var DefaultSystemProxyBypass = []string{
	"localhost",
	"127.0.0.1",
	"::1",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"*.local",
}

type CmdResult struct {
	Status int
	Stdout string
	Stderr string
	Err    error
}

type CmdRunner func(bin string, args ...string) CmdResult

func defaultCmdRunner(bin string, args ...string) CmdResult {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	status := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			status = exitErr.ExitCode()
		} else {
			status = -1
		}
	}
	return CmdResult{
		Status: status,
		Stdout: stdout.String(),
		Stderr: stderr.String(),
		Err:    err,
	}
}

type SystemProxyHandle struct {
	Backend   string
	Target    string
	closeFn   func()
	closeOnce sync.Once
}

func (h *SystemProxyHandle) Close() {
	if h == nil {
		return
	}
	h.closeOnce.Do(func() {
		if h.closeFn != nil {
			h.closeFn()
		}
	})
}

type SystemProxyOptions struct {
	HTTPEndpoint  string
	SOCKSEndpoint string
	Bypass        []string
	Service       string
	Platform      string // "windows", "darwin", "linux" (defaults to runtime.GOOS)
	RunCmd        CmdRunner
}

type hostPortPair struct {
	Host string
	Port int
}

func normalizeProxyHostPort(spec string) *hostPortPair {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil
	}
	ep, err := core.ParseEndpoint(trimmed, "127.0.0.1")
	if err != nil || ep.Port <= 0 {
		return nil
	}
	h := ep.Host
	if h == "" || h == "0.0.0.0" || h == "::" {
		h = "127.0.0.1"
	}
	return &hostPortPair{Host: h, Port: ep.Port}
}

func EnableSystemProxy(opts SystemProxyOptions) (*SystemProxyHandle, error) {
	httpEP := normalizeProxyHostPort(opts.HTTPEndpoint)
	socksEP := normalizeProxyHostPort(opts.SOCKSEndpoint)
	if httpEP == nil && socksEP == nil {
		return nil, errors.New("EnableSystemProxy requires an active HTTP or SOCKS5 listener")
	}
	bypass := opts.Bypass
	if len(bypass) == 0 {
		bypass = DefaultSystemProxyBypass
	}
	plat := opts.Platform
	if plat == "" {
		plat = runtime.GOOS
	}
	if plat == "win32" {
		plat = "windows"
	}
	runCmd := opts.RunCmd
	if runCmd == nil {
		runCmd = defaultCmdRunner
	}

	switch plat {
	case "windows":
		return enableWindowsSystemProxy(httpEP, socksEP, bypass, runCmd)
	case "darwin":
		return enableDarwinSystemProxy(httpEP, socksEP, bypass, opts.Service, runCmd)
	case "linux":
		return enableLinuxSystemProxy(httpEP, socksEP, bypass, runCmd)
	default:
		return nil, fmt.Errorf("system proxy auto-configuration is not supported on platform %q", plat)
	}
}

func toWindowsBypassString(bypass []string) string {
	var mapped []string
	hasLocal := false
	for _, item := range bypass {
		switch item {
		case "127.0.0.1", "127.0.0.0/8":
			mapped = append(mapped, "127.*")
		case "10.0.0.0/8":
			mapped = append(mapped, "10.*")
		case "172.16.0.0/12":
			mapped = append(mapped, "172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*")
		case "192.168.0.0/16":
			mapped = append(mapped, "192.168.*")
		case "::1":
			continue
		default:
			if strings.HasSuffix(item, "/32") {
				mapped = append(mapped, strings.TrimSuffix(item, "/32"))
			} else {
				if item == "<local>" {
					hasLocal = true
				}
				mapped = append(mapped, item)
			}
		}
	}
	if !hasLocal {
		mapped = append(mapped, "<local>")
	}
	return strings.Join(mapped, ";")
}

var regLinePattern = regexp.MustCompile(`(?i)^(\S+)\s+(REG_\S+)\s*(.*)$`)

func parseRegQueryValue(stdout, valueName string) (found bool, value string) {
	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		m := regLinePattern.FindStringSubmatch(line)
		if len(m) == 4 && strings.EqualFold(m[1], valueName) {
			return true, strings.TrimSpace(m[3])
		}
	}
	return false, ""
}

func enableWindowsSystemProxy(httpEP, socksEP *hostPortPair, bypass []string, runCmd CmdRunner) (*SystemProxyHandle, error) {
	const regKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	snap := runCmd("reg.exe", "query", regKey)
	if snap.Status != 0 {
		return nil, fmt.Errorf("failed to query Windows Internet Settings registry: %s", strings.TrimSpace(snap.Stderr))
	}

	hasPrevEn, prevEnStr := parseRegQueryValue(snap.Stdout, "ProxyEnable")
	hasPrevSrv, prevSrv := parseRegQueryValue(snap.Stdout, "ProxyServer")
	hasPrevOvr, prevOvr := parseRegQueryValue(snap.Stdout, "ProxyOverride")

	var proxyVal string
	if httpEP != nil {
		proxyVal = fmt.Sprintf("%s:%d", httpEP.Host, httpEP.Port)
	} else {
		proxyVal = fmt.Sprintf("socks=%s:%d", socksEP.Host, socksEP.Port)
	}
	overrideVal := toWindowsBypassString(bypass)

	if r := runCmd("reg.exe", "add", regKey, "/v", "ProxyServer", "/t", "REG_SZ", "/d", proxyVal, "/f"); r.Status != 0 {
		return nil, fmt.Errorf("failed to set Windows ProxyServer: %s", strings.TrimSpace(r.Stderr))
	}
	if r := runCmd("reg.exe", "add", regKey, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", overrideVal, "/f"); r.Status != 0 {
		return nil, fmt.Errorf("failed to set Windows ProxyOverride: %s", strings.TrimSpace(r.Stderr))
	}
	if r := runCmd("reg.exe", "add", regKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"); r.Status != 0 {
		return nil, fmt.Errorf("failed to enable Windows ProxyEnable: %s", strings.TrimSpace(r.Stderr))
	}
	nativeRefreshWinInet()

	restore := func() {
		prevEnInt := int64(0)
		if hasPrevEn {
			prevEnInt, _ = strconv.ParseInt(prevEnStr, 0, 64)
		}
		runCmd("reg.exe", "add", regKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", strconv.FormatInt(prevEnInt, 10), "/f")
		if hasPrevSrv {
			runCmd("reg.exe", "add", regKey, "/v", "ProxyServer", "/t", "REG_SZ", "/d", prevSrv, "/f")
		} else {
			runCmd("reg.exe", "delete", regKey, "/v", "ProxyServer", "/f")
		}
		if hasPrevOvr {
			runCmd("reg.exe", "add", regKey, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", prevOvr, "/f")
		} else {
			runCmd("reg.exe", "delete", regKey, "/v", "ProxyOverride", "/f")
		}
		nativeRefreshWinInet()
	}

	return &SystemProxyHandle{
		Backend: "wininet-hkcu",
		Target:  proxyVal,
		closeFn: restore,
	}, nil
}

var (
	macRouteIfRe = regexp.MustCompile(`(?m)^\s*interface:\s*(\S+)`)
	macSvcNameRe = regexp.MustCompile(`(?m)^\(\d+\)\s+(.+)$`)
	macSvcDevRe  = regexp.MustCompile(`Device:\s*([^),\s]+)`)
)

func DetectMacOSPrimaryNetworkService(runCmd CmdRunner) string {
	if runCmd == nil {
		runCmd = defaultCmdRunner
	}
	defaultDev := ""
	routeRes := runCmd("route", "-n", "get", "default")
	if routeRes.Status == 0 {
		if m := macRouteIfRe.FindStringSubmatch(routeRes.Stdout); len(m) == 2 {
			defaultDev = strings.TrimSpace(m[1])
		}
	}

	orderRes := runCmd("networksetup", "-listnetworkserviceorder")
	if orderRes.Status == 0 {
		blocks := strings.Split(strings.ReplaceAll(orderRes.Stdout, "\r\n", "\n"), "\n\n")
		firstValid := ""
		for _, block := range blocks {
			m := macSvcNameRe.FindStringSubmatch(block)
			if len(m) != 2 {
				continue
			}
			svc := strings.TrimSpace(m[1])
			if strings.HasPrefix(svc, "*") {
				continue
			}
			if firstValid == "" {
				firstValid = svc
			}
			if dm := macSvcDevRe.FindStringSubmatch(block); len(dm) == 2 && defaultDev != "" && strings.TrimSpace(dm[1]) == defaultDev {
				return svc
			}
		}
		if firstValid != "" {
			return firstValid
		}
	}
	return "Wi-Fi"
}

type macProxyState struct {
	Enabled bool
	Server  string
	Port    int
}

func parseMacProxyState(stdout string) macProxyState {
	var st macProxyState
	for _, rawLine := range strings.Split(stdout, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(rawLine), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "enabled":
			st.Enabled = strings.EqualFold(v, "yes")
		case "server":
			st.Server = v
		case "port":
			st.Port, _ = strconv.Atoi(v)
		}
	}
	return st
}

func enableDarwinSystemProxy(httpEP, socksEP *hostPortPair, bypass []string, service string, runCmd CmdRunner) (*SystemProxyHandle, error) {
	svc := service
	if svc == "" {
		svc = DetectMacOSPrimaryNetworkService(runCmd)
	}

	var prevWeb, prevSec, prevSocks *macProxyState
	if httpEP != nil {
		w := parseMacProxyState(runCmd("networksetup", "-getwebproxy", svc).Stdout)
		s := parseMacProxyState(runCmd("networksetup", "-getsecurewebproxy", svc).Stdout)
		prevWeb = &w
		prevSec = &s
	}
	if socksEP != nil {
		sk := parseMacProxyState(runCmd("networksetup", "-getsocksfirewallproxy", svc).Stdout)
		prevSocks = &sk
	}
	prevBypassRes := runCmd("networksetup", "-getproxybypassdomains", svc)
	var prevBypass []string
	if prevBypassRes.Status == 0 && !strings.Contains(strings.ToLower(prevBypassRes.Stdout), "aren't any bypass domains") {
		for _, l := range strings.Split(prevBypassRes.Stdout, "\n") {
			if t := strings.TrimSpace(l); t != "" {
				prevBypass = append(prevBypass, t)
			}
		}
	}

	if httpEP != nil {
		pStr := strconv.Itoa(httpEP.Port)
		if r := runCmd("networksetup", "-setwebproxy", svc, httpEP.Host, pStr); r.Status != 0 {
			return nil, fmt.Errorf("networksetup -setwebproxy failed on %q: %s", svc, strings.TrimSpace(r.Stderr))
		}
		runCmd("networksetup", "-setwebproxystate", svc, "on")
		if r := runCmd("networksetup", "-setsecurewebproxy", svc, httpEP.Host, pStr); r.Status != 0 {
			return nil, fmt.Errorf("networksetup -setsecurewebproxy failed on %q: %s", svc, strings.TrimSpace(r.Stderr))
		}
		runCmd("networksetup", "-setsecurewebproxystate", svc, "on")
	}
	if socksEP != nil {
		pStr := strconv.Itoa(socksEP.Port)
		if r := runCmd("networksetup", "-setsocksfirewallproxy", svc, socksEP.Host, pStr); r.Status != 0 {
			return nil, fmt.Errorf("networksetup -setsocksfirewallproxy failed on %q: %s", svc, strings.TrimSpace(r.Stderr))
		}
		runCmd("networksetup", "-setsocksfirewallproxystate", svc, "on")
	}
	if len(bypass) > 0 {
		args := append([]string{"-setproxybypassdomains", svc}, bypass...)
		runCmd("networksetup", args...)
	}

	restore := func() {
		if prevWeb != nil {
			if prevWeb.Server != "" && prevWeb.Port > 0 {
				runCmd("networksetup", "-setwebproxy", svc, prevWeb.Server, strconv.Itoa(prevWeb.Port))
			}
			state := "off"
			if prevWeb.Enabled {
				state = "on"
			}
			runCmd("networksetup", "-setwebproxystate", svc, state)
		}
		if prevSec != nil {
			if prevSec.Server != "" && prevSec.Port > 0 {
				runCmd("networksetup", "-setsecurewebproxy", svc, prevSec.Server, strconv.Itoa(prevSec.Port))
			}
			state := "off"
			if prevSec.Enabled {
				state = "on"
			}
			runCmd("networksetup", "-setsecurewebproxystate", svc, state)
		}
		if prevSocks != nil {
			if prevSocks.Server != "" && prevSocks.Port > 0 {
				runCmd("networksetup", "-setsocksfirewallproxy", svc, prevSocks.Server, strconv.Itoa(prevSocks.Port))
			}
			state := "off"
			if prevSocks.Enabled {
				state = "on"
			}
			runCmd("networksetup", "-setsocksfirewallproxystate", svc, state)
		}
		restoreDomains := prevBypass
		if len(restoreDomains) == 0 {
			restoreDomains = []string{"Empty"}
		}
		args := append([]string{"-setproxybypassdomains", svc}, restoreDomains...)
		runCmd("networksetup", args...)
	}

	target := ""
	if httpEP != nil {
		target = fmt.Sprintf("%s:%d", httpEP.Host, httpEP.Port)
	} else {
		target = fmt.Sprintf("socks5://%s:%d", socksEP.Host, socksEP.Port)
	}
	return &SystemProxyHandle{
		Backend: fmt.Sprintf("macos-networksetup (%s)", svc),
		Target:  target,
		closeFn: restore,
	}, nil
}

func enableLinuxSystemProxy(httpEP, socksEP *hostPortPair, bypass []string, runCmd CmdRunner) (*SystemProxyHandle, error) {
	probe := runCmd("gsettings", "get", "org.gnome.system.proxy", "mode")
	if probe.Status != 0 {
		return nil, errors.New("gsettings (org.gnome.system.proxy) is unavailable in this Linux session; use --tun or configure app proxy")
	}

	savedMode := strings.Trim(strings.TrimSpace(probe.Stdout), "'")
	savedIgnore := strings.TrimSpace(runCmd("gsettings", "get", "org.gnome.system.proxy", "ignore-hosts").Stdout)
	savedHTTPHost := strings.Trim(strings.TrimSpace(runCmd("gsettings", "get", "org.gnome.system.proxy.http", "host").Stdout), "'")
	savedHTTPPort := strings.TrimSpace(runCmd("gsettings", "get", "org.gnome.system.proxy.http", "port").Stdout)
	savedHTTPSHost := strings.Trim(strings.TrimSpace(runCmd("gsettings", "get", "org.gnome.system.proxy.https", "host").Stdout), "'")
	savedHTTPSPort := strings.TrimSpace(runCmd("gsettings", "get", "org.gnome.system.proxy.https", "port").Stdout)
	savedSocksHost := strings.Trim(strings.TrimSpace(runCmd("gsettings", "get", "org.gnome.system.proxy.socks", "host").Stdout), "'")
	savedSocksPort := strings.TrimSpace(runCmd("gsettings", "get", "org.gnome.system.proxy.socks", "port").Stdout)

	if httpEP != nil {
		pStr := strconv.Itoa(httpEP.Port)
		runCmd("gsettings", "set", "org.gnome.system.proxy.http", "host", httpEP.Host)
		runCmd("gsettings", "set", "org.gnome.system.proxy.http", "port", pStr)
		runCmd("gsettings", "set", "org.gnome.system.proxy.https", "host", httpEP.Host)
		runCmd("gsettings", "set", "org.gnome.system.proxy.https", "port", pStr)
	}
	if socksEP != nil {
		runCmd("gsettings", "set", "org.gnome.system.proxy.socks", "host", socksEP.Host)
		runCmd("gsettings", "set", "org.gnome.system.proxy.socks", "port", strconv.Itoa(socksEP.Port))
	}

	quoted := make([]string, 0, len(bypass))
	for _, b := range bypass {
		quoted = append(quoted, "'"+strings.ReplaceAll(b, "'", "")+"'")
	}
	runCmd("gsettings", "set", "org.gnome.system.proxy", "ignore-hosts", "["+strings.Join(quoted, ", ")+"]")
	if r := runCmd("gsettings", "set", "org.gnome.system.proxy", "mode", "manual"); r.Status != 0 {
		return nil, fmt.Errorf("gsettings failed to set proxy mode: %s", strings.TrimSpace(r.Stderr))
	}

	restore := func() {
		if savedMode != "" {
			runCmd("gsettings", "set", "org.gnome.system.proxy", "mode", savedMode)
		}
		if savedIgnore != "" {
			runCmd("gsettings", "set", "org.gnome.system.proxy", "ignore-hosts", savedIgnore)
		}
		if savedHTTPHost != "" {
			runCmd("gsettings", "set", "org.gnome.system.proxy.http", "host", savedHTTPHost)
		}
		if savedHTTPPort != "" {
			runCmd("gsettings", "set", "org.gnome.system.proxy.http", "port", savedHTTPPort)
		}
		if savedHTTPSHost != "" {
			runCmd("gsettings", "set", "org.gnome.system.proxy.https", "host", savedHTTPSHost)
		}
		if savedHTTPSPort != "" {
			runCmd("gsettings", "set", "org.gnome.system.proxy.https", "port", savedHTTPSPort)
		}
		if savedSocksHost != "" {
			runCmd("gsettings", "set", "org.gnome.system.proxy.socks", "host", savedSocksHost)
		}
		if savedSocksPort != "" {
			runCmd("gsettings", "set", "org.gnome.system.proxy.socks", "port", savedSocksPort)
		}
	}

	target := ""
	if httpEP != nil {
		target = fmt.Sprintf("%s:%d", httpEP.Host, httpEP.Port)
	} else {
		target = fmt.Sprintf("socks5://%s:%d", socksEP.Host, socksEP.Port)
	}
	return &SystemProxyHandle{
		Backend: "linux-gsettings",
		Target:  target,
		closeFn: restore,
	}, nil
}

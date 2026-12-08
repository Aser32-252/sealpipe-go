package proxy

import (
	"fmt"
	"net"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

type RelayServerOptions struct {
	Listen         string
	Key            *core.Identity
	Mode           string
	NextHop        *HopConfig
	AuthorizedKeys core.AuthorizedKeysMap
	AllowAnyClient bool
	DenyPrivate    bool
	ConnectTimeout time.Duration
	TLSCert        string
	TLSKey         string
	Fallback       string
	Protocol       string
	WSPath         string
	OnRelay        func(RelayEvent)
	OnClientError  func(err error, remoteAddr net.Addr)
}

func StartRelayServer(opts RelayServerOptions) (*core.TunnelServer, error) {
	if opts.Key == nil {
		return nil, fmt.Errorf("StartRelayServer requires Key")
	}
	mode := opts.Mode
	if mode == "" {
		if opts.NextHop != nil {
			mode = "ptp"
		} else {
			mode = "both"
		}
	}
	connectTimeout := opts.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = 8 * time.Second
	}

	var staticPlugin *ModePlugin
	var allowedCmds []byte
	if opts.NextHop != nil {
		p, err := GetMode(mode)
		if err != nil {
			return nil, err
		}
		if p.HandleStaticRelay == nil {
			return nil, fmt.Errorf("static nextHop is not supported in %q relay mode", mode)
		}
		if opts.NextHop.ParsedEndpoint == nil && opts.NextHop.Endpoint != "" {
			ep, err := core.ParseEndpoint(opts.NextHop.Endpoint, "127.0.0.1")
			if err != nil {
				return nil, err
			}
			opts.NextHop.ParsedEndpoint = ep
		}
		staticPlugin = p
	} else {
		var err error
		allowedCmds, err = ResolveRelayCommands(mode)
		if err != nil {
			return nil, err
		}
	}

	return core.ListenServer(core.ServerConfig{
		Listen:         opts.Listen,
		Key:            opts.Key,
		AuthorizedKeys: opts.AuthorizedKeys,
		AllowAnyClient: opts.AllowAnyClient,
		TLSCert:        opts.TLSCert,
		TLSKey:         opts.TLSKey,
		Fallback:       opts.Fallback,
		Protocol:       opts.Protocol,
		WSPath:         opts.WSPath,
		KeepAlive:      30 * time.Second,
		OnClientError:  opts.OnClientError,
	}, func(inTunnel *core.TunnelConn) {
		if staticPlugin != nil {
			_ = staticPlugin.HandleStaticRelay(StaticRelayContext{
				StaticNext:     *opts.NextHop,
				InTunnel:       inTunnel,
				RelayIdentity:  opts.Key,
				ConnectTimeout: connectTimeout,
				OnRelay:        opts.OnRelay,
			})
			return
		}

		ctrl, err := ReadControlRequest(inTunnel, allowedCmds, connectTimeout)
		if err != nil {
			SendControlError(inTunnel, err.Error())
			return
		}
		plugin := GetModeByCommand(ctrl.Cmd)
		if plugin == nil || plugin.HandleRelay == nil {
			SendControlError(inTunnel, fmt.Sprintf("Unsupported relay command 0x%02x", ctrl.Cmd))
			return
		}
		if rerr := plugin.HandleRelay(RelayContext{
			Cmd:            ctrl.Cmd,
			RawJSON:        ctrl.RawJSON,
			Leftover:       ctrl.Leftover,
			InTunnel:       inTunnel,
			RelayIdentity:  opts.Key,
			ConnectTimeout: connectTimeout,
			DenyPrivate:    opts.DenyPrivate,
			OnRelay:        opts.OnRelay,
		}); rerr != nil {
			SendControlError(inTunnel, rerr.Error())
		}
	})
}

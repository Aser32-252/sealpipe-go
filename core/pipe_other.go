//go:build !windows

package core

import (
	"context"
	"errors"
	"net"
)

func isWindowsNamedPipePath(p string) bool {
	return len(p) > 9 && (p[:9] == `\\.\pipe\` || p[:9] == `//./pipe/`)
}

func dialWindowsNamedPipe(_ context.Context, _ string) (net.Conn, error) {
	return nil, errors.New("Windows named pipes are only supported on Windows")
}

func listenWindowsNamedPipe(_ string) (net.Listener, error) {
	return nil, errors.New("Windows named pipes are only supported on Windows")
}

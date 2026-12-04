//go:build !linux && !darwin && !windows

package proxy

import (
	"fmt"
	"runtime"
)

func openNativeTunDevice(_ string, _ string, _ func([]byte)) (NativeTunDevice, error) {
	return nil, fmt.Errorf("TUN mode is not supported on platform %q (supported: linux, windows, darwin)", runtime.GOOS)
}

//go:build linux

package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	linuxTUNSETIFF   = 0x400454ca
	linuxIFFTunNoPI  = 0x1001 // IFF_TUN (0x0001) | IFF_NO_PI (0x1000)
)

var validIfnameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{0,15}$`)

type linuxTunDevice struct {
	name      string
	file      *os.File
	wakeupIP  atomic.Value // string
	closed    atomic.Bool
	closeOnce sync.Once
	doneCh    chan struct{}
}

func openNativeTunDevice(ifname string, _ string, onPacket func([]byte)) (NativeTunDevice, error) {
	if !validIfnameRe.MatchString(ifname) {
		return nil, fmt.Errorf("invalid TUN interface name %q (max 15 safe chars)", ifname)
	}

	rawFd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}

	var ifr [40]byte
	copy(ifr[:15], []byte(ifname))
	*(*uint16)(unsafe.Pointer(&ifr[16])) = linuxIFFTunNoPI

	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(rawFd), uintptr(linuxTUNSETIFF), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		_ = syscall.Close(rawFd)
		if errors.Is(errno, syscall.EPERM) {
			nameHint := ifname
			if nameHint == "" {
				nameHint = "sp0"
			}
			return nil, fmt.Errorf(
				"permission denied opening TUN %q (EPERM); run with sudo / CAP_NET_ADMIN, or pre-create once:\n  sudo ip tuntap add dev %s mode tun user $(whoami) && sudo ip link set %s up",
				nameHint, nameHint, nameHint,
			)
		}
		return nil, fmt.Errorf("TUNSETIFF failed on %q: %w", ifname, errno)
	}

	_ = syscall.SetNonblock(rawFd, true)
	actualName := string(bytes.SplitN(ifr[:16], []byte{0}, 2)[0])
	if actualName == "" {
		actualName = ifname
	}

	f := os.NewFile(uintptr(rawFd), "/dev/net/tun")
	dev := &linuxTunDevice{
		name:   actualName,
		file:   f,
		doneCh: make(chan struct{}),
	}

	go func() {
		defer close(dev.doneCh)
		var buf [65536]byte
		for {
			n, rerr := f.Read(buf[:])
			if dev.closed.Load() {
				return
			}
			if n > 0 && onPacket != nil {
				pkt := make([]byte, n)
				copy(pkt, buf[:n])
				onPacket(pkt)
			}
			if rerr != nil {
				if errors.Is(rerr, os.ErrClosed) || dev.closed.Load() {
					return
				}
				if errors.Is(rerr, syscall.EINTR) || errors.Is(rerr, syscall.EAGAIN) {
					continue
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	}()

	return dev, nil
}

func (d *linuxTunDevice) Name() string {
	return d.name
}

func (d *linuxTunDevice) Configure(cfg TunConfigureParams) error {
	prefix := cfg.PrefixLen
	if prefix <= 0 {
		prefix = 24
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = 1400
	}
	parsed, err := ParseIPv4CIDR(fmt.Sprintf("%s/%d", cfg.IP, prefix))
	if err != nil {
		return err
	}
	if out, err := exec.Command("ip", "addr", "replace", fmt.Sprintf("%s/%d", parsed.IP, parsed.PrefixLen), "dev", d.name).CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr replace on %s failed: %s (%w)", d.name, strings.TrimSpace(string(out)), err)
	}
	if out, err := exec.Command("ip", "link", "set", "dev", d.name, "mtu", strconv.Itoa(mtu), "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ip link set up on %s failed: %s (%w)", d.name, strings.TrimSpace(string(out)), err)
	}

	firstHost := parsed.NetworkUint32 + 1
	lastHost := parsed.BroadcastUint32 - 1
	if parsed.IPUint32 == firstHost {
		d.wakeupIP.Store(Uint32ToIPv4(lastHost))
	} else {
		d.wakeupIP.Store(Uint32ToIPv4(firstHost))
	}
	return nil
}

func (d *linuxTunDevice) WritePacket(pkt []byte) error {
	if d.closed.Load() || len(pkt) == 0 {
		return nil
	}
	_, err := d.file.Write(pkt)
	return err
}

func (d *linuxTunDevice) Close() error {
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		_ = d.file.Close()
		if v := d.wakeupIP.Load(); v != nil {
			if ipStr, ok := v.(string); ok && ipStr != "" {
				if conn, err := net.Dial("udp4", net.JoinHostPort(ipStr, "9")); err == nil {
					_, _ = conn.Write([]byte{0})
					_ = conn.Close()
				}
			}
		}
		select {
		case <-d.doneCh:
		case <-time.After(80 * time.Millisecond):
		}
	})
	return nil
}

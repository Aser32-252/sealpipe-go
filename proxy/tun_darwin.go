//go:build darwin

package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	darwinPFSystem        = 32
	darwinSysprotoControl = 2
	darwinAFSysControl    = 2
	darwinUtunOptIfname   = 2
	darwinCTLIOCGINFO     = 0xc0644e03
	darwinUtunControlName = "com.apple.net.utun_control"
)

type darwinCtlInfo struct {
	ctlID   uint32
	ctlName [96]byte
}

type darwinSockaddrCtl struct {
	scLen      uint8
	scFamily   uint8
	ssSysaddr  uint16
	scID       uint32
	scUnit     uint32
	scReserved [5]uint32
}

type darwinTunDevice struct {
	name      string
	file      *os.File
	closed    atomic.Bool
	closeOnce sync.Once
	doneCh    chan struct{}
}

func openNativeTunDevice(ifname string, _ string, onPacket func([]byte)) (NativeTunDevice, error) {
	unit := uint32(0)
	trimmed := strings.TrimSpace(ifname)
	if strings.HasPrefix(strings.ToLower(trimmed), "utun") && len(trimmed) > 4 {
		n, err := strconv.Atoi(trimmed[4:])
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid macOS utun interface name %q", ifname)
		}
		unit = uint32(n + 1)
	}

	fd, err := syscall.Socket(darwinPFSystem, syscall.SOCK_DGRAM, darwinSysprotoControl)
	if err != nil {
		return nil, fmt.Errorf("utun PF_SYSTEM socket failed (run with sudo): %w", err)
	}
	syscall.CloseOnExec(fd)

	var info darwinCtlInfo
	copy(info.ctlName[:], []byte(darwinUtunControlName))
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(darwinCTLIOCGINFO), uintptr(unsafe.Pointer(&info)))
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("utun CTLIOCGINFO failed: %w", errno)
	}

	sc := darwinSockaddrCtl{
		scLen:     uint8(unsafe.Sizeof(darwinSockaddrCtl{})),
		scFamily:  darwinPFSystem,
		ssSysaddr: darwinAFSysControl,
		scID:      info.ctlID,
		scUnit:    unit,
	}
	_, _, errno = syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sc)), unsafe.Sizeof(sc))
	if errno != 0 {
		_ = syscall.Close(fd)
		if errors.Is(errno, syscall.EPERM) {
			return nil, errors.New("macOS TUN mode requires root privileges (re-run with sudo, or use rootless --socks / --system-proxy)")
		}
		return nil, fmt.Errorf("utun connect failed: %w", errno)
	}

	var nameBuf [32]byte
	nameLen := uint32(len(nameBuf))
	_, _, errno = syscall.Syscall6(
		syscall.SYS_GETSOCKOPT,
		uintptr(fd),
		darwinSysprotoControl,
		darwinUtunOptIfname,
		uintptr(unsafe.Pointer(&nameBuf[0])),
		uintptr(unsafe.Pointer(&nameLen)),
		0,
	)
	actualName := "utun0"
	if errno == 0 {
		actualName = string(bytes.SplitN(nameBuf[:nameLen], []byte{0}, 2)[0])
	}

	_ = syscall.SetNonblock(fd, true)
	f := os.NewFile(uintptr(fd), actualName)
	dev := &darwinTunDevice{
		name:   actualName,
		file:   f,
		doneCh: make(chan struct{}),
	}

	go func() {
		defer close(dev.doneCh)
		var buf [65540]byte
		for {
			n, rerr := f.Read(buf[:])
			if dev.closed.Load() {
				return
			}
			// Strip 4-byte AF_INET (0, 0, 0, 2) protocol header
			if n > 24 && buf[3] == 2 && (buf[4]>>4) == 4 && onPacket != nil {
				pkt := make([]byte, n-4)
				copy(pkt, buf[4:n])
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

func (d *darwinTunDevice) Name() string {
	return d.name
}

func (d *darwinTunDevice) Configure(cfg TunConfigureParams) error {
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
	peer := cfg.GatewayIP
	if peer == "" {
		peer = Uint32ToIPv4(parsed.NetworkUint32 + 1)
	}
	netmask, err := PrefixLenToIPv4Netmask(parsed.PrefixLen)
	if err != nil {
		return err
	}
	out, err := exec.Command("ifconfig", d.name, "inet", parsed.IP, peer, "netmask", netmask, "mtu", strconv.Itoa(mtu), "up").CombinedOutput()
	if err != nil {
		return fmt.Errorf("ifconfig %s failed: %s (%w)", d.name, strings.TrimSpace(string(out)), err)
	}
	_ = exec.Command("route", "-n", "add", "-net", parsed.SubnetCIDR, "-interface", d.name).Run()
	return nil
}

func (d *darwinTunDevice) WritePacket(pkt []byte) error {
	if d.closed.Load() || len(pkt) == 0 {
		return nil
	}
	framed := make([]byte, 4+len(pkt))
	framed[3] = 2 // AF_INET
	copy(framed[4:], pkt)
	_, err := d.file.Write(framed)
	return err
}

func (d *darwinTunDevice) Close() error {
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		_ = d.file.Close()
		select {
		case <-d.doneCh:
		case <-time.After(80 * time.Millisecond):
		}
	})
	return nil
}

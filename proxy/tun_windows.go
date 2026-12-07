//go:build windows

package proxy

import (
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

var (
	modK32Tun                 = syscall.NewLazyDLL("kernel32.dll")
	modNtdllTun               = syscall.NewLazyDLL("ntdll.dll")
	modWintrustTun            = syscall.NewLazyDLL("wintrust.dll")
	procCreateEventWTun       = modK32Tun.NewProc("CreateEventW")
	procSetEventTun           = modK32Tun.NewProc("SetEvent")
	procWaitForMultipleObject = modK32Tun.NewProc("WaitForMultipleObjects")
	procRtlMoveMemory         = modNtdllTun.NewProc("RtlMoveMemory")
	procWinVerifyTrust        = modWintrustTun.NewProc("WinVerifyTrust")
)

const (
	wintunRingCapacity        = 0x400000 // 4 MiB ring buffer
	errorNoMoreItemsWin       = 259
	wtdUINone                 = 2
	wtdRevokeNone             = 0
	wtdChoiceFile             = 1
	wtdStateActionVerify      = 1
	wtdStateActionClose       = 2
	wtdCacheOnlyURLRetrieval  = 0x00001000
)

type winTrustGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type winTrustFileInfo struct {
	cbStruct       uint32
	pcwszFilePath  *uint16
	hFile          syscall.Handle
	pgKnownSubject *winTrustGUID
}

type winTrustData struct {
	cbStruct            uint32
	pPolicyCallbackData uintptr
	pSIPClientData      uintptr
	dwUIChoice          uint32
	fdwRevocationChecks uint32
	dwUnionChoice       uint32
	pFile               *winTrustFileInfo
	dwStateAction       uint32
	hWVTStateData       syscall.Handle
	pwszURLReference    *uint16
	dwProvFlags         uint32
	dwUIContext         uint32
	pSignatureSettings  uintptr
}

var winTrustActionGenericVerifyV2 = winTrustGUID{
	Data1: 0x00AAC56B,
	Data2: 0xCD44,
	Data3: 0x11d0,
	Data4: [8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE},
}

func verifyAuthenticodeSignature(filePath string) error {
	path16, err := syscall.UTF16PtrFromString(filePath)
	if err != nil {
		return err
	}
	fileInfo := winTrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(winTrustFileInfo{})),
		pcwszFilePath: path16,
	}
	trustData := winTrustData{
		cbStruct:            uint32(unsafe.Sizeof(winTrustData{})),
		dwUIChoice:          wtdUINone,
		fdwRevocationChecks: wtdRevokeNone,
		dwUnionChoice:       wtdChoiceFile,
		pFile:               &fileInfo,
		dwStateAction:       wtdStateActionVerify,
		dwProvFlags:         wtdCacheOnlyURLRetrieval,
	}
	actionID := winTrustActionGenericVerifyV2
	r0, _, _ := procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&actionID)),
		uintptr(unsafe.Pointer(&trustData)),
	)
	trustData.dwStateAction = wtdStateActionClose
	_, _, _ = procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&actionID)),
		uintptr(unsafe.Pointer(&trustData)),
	)
	if r0 != 0 {
		return fmt.Errorf("Authenticode signature verification failed for %q (WinVerifyTrust=0x%08x); download the official signed wintun.dll from https://www.wintun.net/", filePath, uint32(r0))
	}
	return nil
}

type windowsTunDevice struct {
	name       string
	dll        *syscall.LazyDLL
	adapter    uintptr
	session    uintptr
	stopEvent  syscall.Handle
	pEndSess   *syscall.LazyProc
	pCloseAdp  *syscall.LazyProc
	pAllocSend *syscall.LazyProc
	pSendPkt   *syscall.LazyProc

	txMu      sync.Mutex
	closed    atomic.Bool
	closeOnce sync.Once
	doneCh    chan struct{}
}

func openNativeTunDevice(ifname string, wintunDLL string, onPacket func([]byte)) (NativeTunDevice, error) {
	if err := exec.Command("net", "session").Run(); err != nil {
		return nil, errors.New("Windows TUN mode requires an elevated Administrator terminal; re-run as Administrator, or use rootless --socks / --system-proxy")
	}

	dllPath := LocateWintunDLL(wintunDLL)
	if dllPath == "" {
		return nil, fmt.Errorf(
			"wintun.dll not found for arch %q; download official signed wintun.dll from https://www.wintun.net/ and place it next to the binary (or pass --wintun-dll <path>)",
			runtime.GOARCH,
		)
	}

	if strings.TrimSpace(ifname) == "" {
		ifname = "sp0"
	}

	if err := verifyAuthenticodeSignature(dllPath); err != nil {
		return nil, err
	}

	dll := syscall.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("failed to load wintun.dll (%s): %w", dllPath, err)
	}

	pOpenAdapter := dll.NewProc("WintunOpenAdapter")
	pCreateAdapter := dll.NewProc("WintunCreateAdapter")
	pCloseAdapter := dll.NewProc("WintunCloseAdapter")
	pStartSession := dll.NewProc("WintunStartSession")
	pEndSession := dll.NewProc("WintunEndSession")
	pGetReadWaitEvent := dll.NewProc("WintunGetReadWaitEvent")
	pReceivePacket := dll.NewProc("WintunReceivePacket")
	pReleaseReceivePacket := dll.NewProc("WintunReleaseReceivePacket")
	pAllocateSendPacket := dll.NewProc("WintunAllocateSendPacket")
	pSendPacket := dll.NewProc("WintunSendPacket")

	name16, err := syscall.UTF16PtrFromString(ifname)
	if err != nil {
		return nil, err
	}
	type16, _ := syscall.UTF16PtrFromString("SealPipe")

	// Clean up stale adapter with the same name if left over from an ungraceful reboot/kill.
	if stale, _, _ := pOpenAdapter.Call(uintptr(unsafe.Pointer(name16))); stale != 0 {
		_, _, _ = pCloseAdapter.Call(stale)
	}

	adapter, _, e1 := pCreateAdapter.Call(uintptr(unsafe.Pointer(name16)), uintptr(unsafe.Pointer(type16)), 0)
	if adapter == 0 {
		return nil, fmt.Errorf("WintunCreateAdapter(%q) failed: %w", ifname, e1)
	}

	session, _, e2 := pStartSession.Call(adapter, wintunRingCapacity)
	if session == 0 {
		_, _, _ = pCloseAdapter.Call(adapter)
		return nil, fmt.Errorf("WintunStartSession failed: %w", e2)
	}

	readEventRaw, _, _ := pGetReadWaitEvent.Call(session)
	readEvent := syscall.Handle(readEventRaw)

	stopEventRaw, _, e3 := procCreateEventWTun.Call(0, 1, 0, 0)
	if stopEventRaw == 0 {
		_, _, _ = pEndSession.Call(session)
		_, _, _ = pCloseAdapter.Call(adapter)
		return nil, fmt.Errorf("CreateEventW failed: %w", e3)
	}
	stopEvent := syscall.Handle(stopEventRaw)

	dev := &windowsTunDevice{
		name:       ifname,
		dll:        dll,
		adapter:    adapter,
		session:    session,
		stopEvent:  stopEvent,
		pEndSess:   pEndSession,
		pCloseAdp:  pCloseAdapter,
		pAllocSend: pAllocateSendPacket,
		pSendPkt:   pSendPacket,
		doneCh:     make(chan struct{}),
	}

	go func() {
		defer close(dev.doneCh)
		handles := [2]syscall.Handle{readEvent, stopEvent}
		for !dev.closed.Load() {
			var pktSize uint32
			pktPtr, _, rerr := pReceivePacket.Call(session, uintptr(unsafe.Pointer(&pktSize)))
			if pktPtr != 0 {
				if pktSize > 0 && pktSize <= 65535 && onPacket != nil {
					cp := make([]byte, int(pktSize))
					_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&cp[0])), pktPtr, uintptr(pktSize))
					_, _, _ = pReleaseReceivePacket.Call(session, pktPtr)
					onPacket(cp)
				} else {
					_, _, _ = pReleaseReceivePacket.Call(session, pktPtr)
				}
				continue
			}

			if errors.Is(rerr, syscall.Errno(errorNoMoreItemsWin)) {
				wres, _, _ := procWaitForMultipleObject.Call(
					2,
					uintptr(unsafe.Pointer(&handles[0])),
					0,
					250,
				)
				if wres == 1 { // stopEvent signaled
					return
				}
				continue
			}
			return
		}
	}()

	return dev, nil
}

func (d *windowsTunDevice) Name() string {
	return d.name
}

func (d *windowsTunDevice) Configure(cfg TunConfigureParams) error {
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
	netmask, err := PrefixLenToIPv4Netmask(parsed.PrefixLen)
	if err != nil {
		return err
	}

	addrArgs := []string{
		"interface", "ipv4", "set", "address",
		"name=" + d.name, "source=static", "addr=" + parsed.IP, "mask=" + netmask, "gateway=none",
	}
	var lastErr error
	var lastOut []byte
	for attempt := 0; attempt < 12; attempt++ {
		out, err := exec.Command("netsh", addrArgs...).CombinedOutput()
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
		lastOut = out
		time.Sleep(150 * time.Millisecond)
	}
	if lastErr != nil {
		return fmt.Errorf("netsh set address on %s failed: %s (%w)", d.name, strings.TrimSpace(string(lastOut)), lastErr)
	}
	_ = exec.Command("netsh", "interface", "ipv4", "set", "subinterface", d.name, fmt.Sprintf("mtu=%d", mtu), "store=active").Run()
	return nil
}

func (d *windowsTunDevice) WritePacket(pkt []byte) error {
	if d.closed.Load() || len(pkt) == 0 || len(pkt) > 65535 {
		return nil
	}
	d.txMu.Lock()
	defer d.txMu.Unlock()
	if d.closed.Load() {
		return nil
	}
	txPtr, _, _ := d.pAllocSend.Call(d.session, uintptr(len(pkt)))
	if txPtr == 0 {
		return nil
	}
	_, _, _ = procRtlMoveMemory.Call(txPtr, uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)))
	_, _, _ = d.pSendPkt.Call(d.session, txPtr)
	return nil
}

func (d *windowsTunDevice) Close() error {
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		_, _, _ = procSetEventTun.Call(uintptr(d.stopEvent))
		select {
		case <-d.doneCh:
		case <-time.After(300 * time.Millisecond):
		}
		d.txMu.Lock()
		if d.session != 0 {
			_, _, _ = d.pEndSess.Call(d.session)
			d.session = 0
		}
		if d.adapter != 0 {
			_, _, _ = d.pCloseAdp.Call(d.adapter)
			d.adapter = 0
		}
		d.txMu.Unlock()
		_ = syscall.CloseHandle(d.stopEvent)
	})
	return nil
}

//go:build windows

package proxy

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
	procGetSystemDirectoryW   = modK32Tun.NewProc("GetSystemDirectoryW")
	modNtdllTun               = newSystem32LazyDLL("ntdll.dll")
	modWintrustTun            = newSystem32LazyDLL("wintrust.dll")
	modCrypt32Tun             = newSystem32LazyDLL("crypt32.dll")
	procCreateEventWTun       = modK32Tun.NewProc("CreateEventW")
	procSetEventTun           = modK32Tun.NewProc("SetEvent")
	procWaitForMultipleObject = modK32Tun.NewProc("WaitForMultipleObjects")
	procRtlMoveMemory         = modNtdllTun.NewProc("RtlMoveMemory")
	procWinVerifyTrust        = modWintrustTun.NewProc("WinVerifyTrust")
	procWTHelperProvData      = modWintrustTun.NewProc("WTHelperProvDataFromStateData")
	procWTHelperGetSigner     = modWintrustTun.NewProc("WTHelperGetProvSignerFromChain")
	procCertGetNameStringW    = modCrypt32Tun.NewProc("CertGetNameStringW")
	validWinTunIfnameRe       = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`)
)

func getWindowsSystem32Dir() string {
	var buf [260]uint16
	r0, _, _ := procGetSystemDirectoryW.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if r0 > 0 && int(r0) < len(buf) {
		return syscall.UTF16ToString(buf[:r0])
	}
	if sr := os.Getenv("SystemRoot"); sr != "" {
		return filepath.Join(sr, "System32")
	}
	return `C:\Windows\System32`
}

func newSystem32LazyDLL(name string) *syscall.LazyDLL {
	return syscall.NewLazyDLL(filepath.Join(getWindowsSystem32Dir(), name))
}

const (
	wintunRingCapacity        = 0x400000 // 4 MiB ring buffer
	errorNoMoreItemsWin       = 259
	wtdUINone                 = 2
	wtdRevokeNone             = 0
	wtdChoiceFile             = 1
	wtdStateActionVerify      = 1
	wtdStateActionClose       = 2
	wtdCacheOnlyURLRetrieval  = 0x00001000
	certNameSimpleDisplayType = 4
)

type cryptProviderSigner struct {
	cbStruct         uint32
	sftVerifyAsOf    syscall.Filetime
	csCertChain      uint32
	pasCertChain     uintptr // *cryptProviderCert
}

type cryptProviderCert struct {
	cbStruct uint32
	pCert    *syscall.CertContext
}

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

func verifyAndLockAuthenticodeDLL(filePath string) (syscall.Handle, error) {
	path16, err := syscall.UTF16PtrFromString(filePath)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	// Open with FILE_SHARE_READ only (no write/delete sharing) to eliminate TOCTOU
	// replacement between WinVerifyTrust and LoadLibrary.
	hFile, err := syscall.CreateFile(
		path16,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return syscall.InvalidHandle, fmt.Errorf("failed to open wintun.dll %q for verification: %w", filePath, err)
	}

	fileInfo := winTrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(winTrustFileInfo{})),
		pcwszFilePath: path16,
		hFile:         hFile,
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

	var signerErr error
	if r0 == 0 && trustData.hWVTStateData != 0 {
		signerName := extractAuthenticodeSignerName(trustData.hWVTStateData)
		if !strings.Contains(strings.ToLower(signerName), "wireguard") {
			signerErr = fmt.Errorf("unexpected Authenticode signer %q for %q (expected WireGuard LLC); download official wintun.dll from https://www.wintun.net/", signerName, filePath)
		}
	}

	trustData.dwStateAction = wtdStateActionClose
	_, _, _ = procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&actionID)),
		uintptr(unsafe.Pointer(&trustData)),
	)
	if r0 != 0 {
		_ = syscall.CloseHandle(hFile)
		return syscall.InvalidHandle, fmt.Errorf("Authenticode signature verification failed for %q (WinVerifyTrust=0x%08x); download the official signed wintun.dll from https://www.wintun.net/", filePath, uint32(r0))
	}
	if signerErr != nil {
		_ = syscall.CloseHandle(hFile)
		return syscall.InvalidHandle, signerErr
	}
	return hFile, nil
}

func extractAuthenticodeSignerName(stateData syscall.Handle) string {
	provData, _, _ := procWTHelperProvData.Call(uintptr(stateData))
	if provData == 0 {
		return ""
	}
	signerPtr, _, _ := procWTHelperGetSigner.Call(provData, 0, 0, 0)
	if signerPtr == 0 {
		return ""
	}
	var signer cryptProviderSigner
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&signer)), signerPtr, unsafe.Sizeof(signer))
	if signer.csCertChain == 0 || signer.pasCertChain == 0 {
		return ""
	}
	var certEntry cryptProviderCert
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&certEntry)), signer.pasCertChain, unsafe.Sizeof(certEntry))
	if certEntry.pCert == nil {
		return ""
	}
	var nameBuf [256]uint16
	n, _, _ := procCertGetNameStringW.Call(
		uintptr(unsafe.Pointer(certEntry.pCert)),
		certNameSimpleDisplayType,
		0,
		0,
		uintptr(unsafe.Pointer(&nameBuf[0])),
		uintptr(len(nameBuf)),
	)
	if n <= 1 {
		return ""
	}
	return syscall.UTF16ToString(nameBuf[:n-1])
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
	if !validWinTunIfnameRe.MatchString(ifname) {
		return nil, fmt.Errorf("invalid Windows TUN interface name: %q", ifname)
	}

	lockHandle, err := verifyAndLockAuthenticodeDLL(dllPath)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(lockHandle)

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

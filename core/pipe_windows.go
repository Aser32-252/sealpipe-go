//go:build windows

package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	modkernel32             = syscall.NewLazyDLL("kernel32.dll")
	procCreateNamedPipeW    = modkernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe    = modkernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe = modkernel32.NewProc("DisconnectNamedPipe")
	procWaitNamedPipeW      = modkernel32.NewProc("WaitNamedPipeW")
	procCreateEventW        = modkernel32.NewProc("CreateEventW")
	procGetOverlappedResult = modkernel32.NewProc("GetOverlappedResult")
	procCancelIoEx          = modkernel32.NewProc("CancelIoEx")
)

const (
	pipeAccessDuplex       = 0x00000003
	fileFlagOverlapped     = 0x40000000
	pipeTypeByte           = 0x00000000
	pipeWait               = 0x00000000
	pipeUnlimitedInstances = 255
	errorPipeConnected     = 535
	errorPipeBusy          = 231
	errorBrokenPipe        = 109
	errorNoData            = 232
	errorIOIncomplete      = 996
)

func isWindowsNamedPipePath(p string) bool {
	return strings.HasPrefix(p, `\\.\pipe\`) || strings.HasPrefix(p, `//./pipe/`)
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type winPipeConn struct {
	handle    syscall.Handle
	addr      pipeAddr
	closeOnce sync.Once
	closedMu  sync.Mutex
	closed    bool
	readMu    sync.Mutex
	writeMu   sync.Mutex
	rDeadline time.Time
	wDeadline time.Time
}

func newWinPipeConn(h syscall.Handle, path string) *winPipeConn {
	return &winPipeConn{handle: h, addr: pipeAddr(path)}
}

func createManualResetEvent() (syscall.Handle, error) {
	r0, _, e1 := procCreateEventW.Call(0, 1, 0, 0)
	if r0 == 0 {
		return 0, e1
	}
	return syscall.Handle(r0), nil
}

func (c *winPipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	ev, err := createManualResetEvent()
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(ev)

	var ov syscall.Overlapped
	ov.HEvent = ev
	var done uint32
	err = syscall.ReadFile(c.handle, b, &done, &ov)
	if err == nil {
		if done == 0 {
			return 0, io.EOF
		}
		return int(done), nil
	}
	if !errors.Is(err, syscall.ERROR_IO_PENDING) {
		if errors.Is(err, syscall.Errno(errorBrokenPipe)) || errors.Is(err, syscall.Errno(errorNoData)) {
			return 0, io.EOF
		}
		return 0, err
	}

	waitMs := uint32(syscall.INFINITE)
	c.closedMu.Lock()
	dl := c.rDeadline
	c.closedMu.Unlock()
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			_, _, _ = procCancelIoEx.Call(uintptr(c.handle), uintptr(unsafe.Pointer(&ov)))
			return 0, context.DeadlineExceeded
		}
		waitMs = uint32(rem.Milliseconds())
		if waitMs == 0 {
			waitMs = 1
		}
	}

	s, werr := syscall.WaitForSingleObject(ev, waitMs)
	if werr != nil {
		_, _, _ = procCancelIoEx.Call(uintptr(c.handle), uintptr(unsafe.Pointer(&ov)))
		return 0, werr
	}
	if s == syscall.WAIT_TIMEOUT {
		_, _, _ = procCancelIoEx.Call(uintptr(c.handle), uintptr(unsafe.Pointer(&ov)))
		return 0, context.DeadlineExceeded
	}

	r0, _, gerr := procGetOverlappedResult.Call(
		uintptr(c.handle),
		uintptr(unsafe.Pointer(&ov)),
		uintptr(unsafe.Pointer(&done)),
		1,
	)
	if r0 == 0 {
		if errors.Is(gerr, syscall.Errno(errorBrokenPipe)) || errors.Is(gerr, syscall.Errno(errorNoData)) {
			return 0, io.EOF
		}
		return 0, gerr
	}
	if done == 0 {
		return 0, io.EOF
	}
	return int(done), nil
}

func (c *winPipeConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	ev, err := createManualResetEvent()
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(ev)

	var ov syscall.Overlapped
	ov.HEvent = ev
	var done uint32
	err = syscall.WriteFile(c.handle, b, &done, &ov)
	if err == nil {
		return int(done), nil
	}
	if !errors.Is(err, syscall.ERROR_IO_PENDING) {
		return int(done), err
	}

	waitMs := uint32(syscall.INFINITE)
	c.closedMu.Lock()
	dl := c.wDeadline
	c.closedMu.Unlock()
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			_, _, _ = procCancelIoEx.Call(uintptr(c.handle), uintptr(unsafe.Pointer(&ov)))
			return 0, context.DeadlineExceeded
		}
		waitMs = uint32(rem.Milliseconds())
		if waitMs == 0 {
			waitMs = 1
		}
	}

	s, werr := syscall.WaitForSingleObject(ev, waitMs)
	if werr != nil {
		_, _, _ = procCancelIoEx.Call(uintptr(c.handle), uintptr(unsafe.Pointer(&ov)))
		return 0, werr
	}
	if s == syscall.WAIT_TIMEOUT {
		_, _, _ = procCancelIoEx.Call(uintptr(c.handle), uintptr(unsafe.Pointer(&ov)))
		return 0, context.DeadlineExceeded
	}

	r0, _, gerr := procGetOverlappedResult.Call(
		uintptr(c.handle),
		uintptr(unsafe.Pointer(&ov)),
		uintptr(unsafe.Pointer(&done)),
		1,
	)
	if r0 == 0 {
		return int(done), gerr
	}
	return int(done), nil
}

func (c *winPipeConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closedMu.Lock()
		c.closed = true
		c.closedMu.Unlock()
		_, _, _ = procCancelIoEx.Call(uintptr(c.handle), 0)
		err = syscall.CloseHandle(c.handle)
	})
	return err
}

func (c *winPipeConn) LocalAddr() net.Addr  { return c.addr }
func (c *winPipeConn) RemoteAddr() net.Addr { return c.addr }

func (c *winPipeConn) SetDeadline(t time.Time) error {
	c.closedMu.Lock()
	c.rDeadline = t
	c.wDeadline = t
	c.closedMu.Unlock()
	return nil
}

func (c *winPipeConn) SetReadDeadline(t time.Time) error {
	c.closedMu.Lock()
	c.rDeadline = t
	c.closedMu.Unlock()
	return nil
}

func (c *winPipeConn) SetWriteDeadline(t time.Time) error {
	c.closedMu.Lock()
	c.wDeadline = t
	c.closedMu.Unlock()
	return nil
}

func dialWindowsNamedPipe(ctx context.Context, path string) (net.Conn, error) {
	norm := strings.ReplaceAll(path, "/", `\`)
	p16, err := syscall.UTF16PtrFromString(norm)
	if err != nil {
		return nil, err
	}
	for {
		h, err := syscall.CreateFile(
			p16,
			syscall.GENERIC_READ|syscall.GENERIC_WRITE,
			0,
			nil,
			syscall.OPEN_EXISTING,
			fileFlagOverlapped,
			0,
		)
		if err == nil {
			return newWinPipeConn(h, norm), nil
		}
		if errors.Is(err, syscall.Errno(errorPipeBusy)) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
			}
			_, _, _ = procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(p16)), 200)
			continue
		}
		return nil, fmt.Errorf("dial named pipe %s: %w", norm, err)
	}
}

type winPipeListener struct {
	path      string
	mu        sync.Mutex
	closed    bool
	currPipe  syscall.Handle
	closeOnce sync.Once
}

func createServerPipeInstance(path string) (syscall.Handle, error) {
	p16, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	r0, _, e1 := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(p16)),
		pipeAccessDuplex|fileFlagOverlapped,
		pipeTypeByte|pipeWait,
		pipeUnlimitedInstances,
		65536,
		65536,
		0,
		0,
	)
	h := syscall.Handle(r0)
	if h == syscall.InvalidHandle {
		return syscall.InvalidHandle, e1
	}
	return h, nil
}

func listenWindowsNamedPipe(path string) (net.Listener, error) {
	norm := strings.ReplaceAll(path, "/", `\`)
	first, err := createServerPipeInstance(norm)
	if err != nil {
		return nil, fmt.Errorf("listen named pipe %s: %w", norm, err)
	}
	return &winPipeListener{path: norm, currPipe: first}, nil
}

func (l *winPipeListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	h := l.currPipe
	if h == syscall.InvalidHandle {
		var err error
		h, err = createServerPipeInstance(l.path)
		if err != nil {
			l.mu.Unlock()
			return nil, err
		}
		l.currPipe = h
	}
	l.mu.Unlock()

	ev, err := createManualResetEvent()
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(ev)

	var ov syscall.Overlapped
	ov.HEvent = ev
	r0, _, e1 := procConnectNamedPipe.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
	if r0 == 0 {
		switch {
		case errors.Is(e1, syscall.Errno(errorPipeConnected)):
			// Client already connected between CreateNamedPipeW and ConnectNamedPipe
		case errors.Is(e1, syscall.ERROR_IO_PENDING):
			if _, werr := syscall.WaitForSingleObject(ev, syscall.INFINITE); werr != nil {
				return nil, werr
			}
			var dummy uint32
			ok, _, gerr := procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)), uintptr(unsafe.Pointer(&dummy)), 1)
			if ok == 0 {
				l.mu.Lock()
				closed := l.closed
				l.mu.Unlock()
				if closed {
					return nil, net.ErrClosed
				}
				return nil, gerr
			}
		default:
			l.mu.Lock()
			closed := l.closed
			l.mu.Unlock()
			if closed {
				return nil, net.ErrClosed
			}
			return nil, e1
		}
	}

	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = syscall.CloseHandle(h)
		return nil, net.ErrClosed
	}
	next, nextErr := createServerPipeInstance(l.path)
	if nextErr == nil {
		l.currPipe = next
	} else {
		l.currPipe = syscall.InvalidHandle
	}
	l.mu.Unlock()

	return newWinPipeConn(h, l.path), nil
}

func (l *winPipeListener) Close() error {
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		h := l.currPipe
		l.currPipe = syscall.InvalidHandle
		l.mu.Unlock()
		if h != syscall.InvalidHandle {
			_, _, _ = procCancelIoEx.Call(uintptr(h), 0)
			_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
			_ = syscall.CloseHandle(h)
		}
	})
	return nil
}

func (l *winPipeListener) Addr() net.Addr {
	return pipeAddr(l.path)
}

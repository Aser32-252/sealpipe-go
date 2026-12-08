package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	MuxOpen    byte = 0x01
	MuxOpenOK  byte = 0x02
	MuxOpenErr byte = 0x03
	MuxData    byte = 0x04
	MuxWindow  byte = 0x05
	MuxEOF     byte = 0x06
	MuxRST     byte = 0x07
	MuxDgram   byte = 0x08
	MuxGoaway  byte = 0x09

	MuxHeaderSize         = 9
	MinMuxChunkJitter     = 14336
	MaxMuxChunk           = 16384
	MaxMuxMeta            = 4096
	maxMuxMetaWire        = MaxMuxMeta + 256
	metaBucketBytes       = 128
	InitialStreamWindow   = 262144
	windowUpdateThreshold = 131072
)

func packPaddedMeta(raw []byte, bucketAlign bool) []byte {
	realLen := len(raw)
	var totalLen int
	if bucketAlign {
		minRequired := 2 + realLen + 8
		buckets := (minRequired + metaBucketBytes - 1) / metaBucketBytes
		totalLen = buckets * metaBucketBytes
		if totalLen < metaBucketBytes {
			totalLen = metaBucketBytes
		}
	} else {
		totalLen = 2 + realLen + randIntRange(8, 49)
	}
	out := make([]byte, totalLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(realLen))
	if realLen > 0 {
		copy(out[2:], raw)
	}
	copy(out[2+realLen:], randomBytes(totalLen-(2+realLen)))
	return out
}

func unpackPaddedMeta(wire []byte) ([]byte, error) {
	if len(wire) < 2 {
		return nil, NewProtocolError("ERR_MUX_PROTOCOL", "Malformed padded mux metadata")
	}
	realLen := int(binary.BigEndian.Uint16(wire[0:2]))
	if 2+realLen > len(wire) {
		return nil, NewProtocolError("ERR_MUX_PROTOCOL", "Truncated padded mux metadata")
	}
	out := make([]byte, realLen)
	copy(out, wire[2:2+realLen])
	return out, nil
}

func EncodeMuxFrame(frameType byte, streamID uint32, payload []byte) []byte {
	frame := make([]byte, MuxHeaderSize+len(payload))
	frame[0] = frameType
	binary.BigEndian.PutUint32(frame[1:5], streamID)
	binary.BigEndian.PutUint32(frame[5:9], uint32(len(payload)))
	if len(payload) > 0 {
		copy(frame[MuxHeaderSize:], payload)
	}
	return frame
}

func maxMuxPayloadSize(frameType byte) int {
	switch frameType {
	case MuxOpen, MuxOpenOK, MuxOpenErr, MuxRST:
		return maxMuxMetaWire
	case MuxData, MuxDgram:
		return 65536
	case MuxWindow, MuxEOF, MuxGoaway:
		return 64
	default:
		return -1
	}
}

type MuxStream struct {
	ID               uint32
	Metadata         []byte
	ResponseMetadata []byte
	session          *MuxSession

	mu             sync.Mutex
	cond           *sync.Cond
	rxBuf          bytes.Buffer
	sendWindow     int
	consumedBytes  int
	localEOFSent   bool
	remoteEOF      bool
	rstReceived    bool
	closed         bool
	err            error
	rDeadline      time.Time
	wDeadline      time.Time
	rDeadlineTimer *time.Timer
	wDeadlineTimer *time.Timer

	closeCallbacksMu sync.Mutex
	closeCallbacks   []func()
	closeNotified    atomic.Bool
}

func newMuxStream(s *MuxSession, id uint32, meta []byte) *MuxStream {
	st := &MuxStream{
		ID:         id,
		Metadata:   meta,
		session:    s,
		sendWindow: InitialStreamWindow,
	}
	st.cond = sync.NewCond(&st.mu)
	return st
}

func (s *MuxStream) OnClose(fn func()) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	alreadyDone := s.closed || (s.localEOFSent && s.remoteEOF) || s.rstReceived
	s.mu.Unlock()
	if alreadyDone {
		go fn()
		return
	}
	s.closeCallbacksMu.Lock()
	s.closeCallbacks = append(s.closeCallbacks, fn)
	s.closeCallbacksMu.Unlock()
}

func (s *MuxStream) notifyCloseCallbacks() {
	if !s.closeNotified.CompareAndSwap(false, true) {
		return
	}
	s.closeCallbacksMu.Lock()
	cbs := s.closeCallbacks
	s.closeCallbacks = nil
	s.closeCallbacksMu.Unlock()
	for _, fn := range cbs {
		fn()
	}
}

func (s *MuxStream) onData(payload []byte) error {
	s.mu.Lock()
	if s.closed || s.rstReceived || s.remoteEOF {
		s.mu.Unlock()
		return nil
	}
	if s.rxBuf.Len()+len(payload) > InitialStreamWindow*2 {
		s.rstReceived = true
		s.closed = true
		s.err = NewProtocolError("ERR_MUX_FLOW_CONTROL", "Stream exceeded receive window")
		s.cond.Broadcast()
		s.mu.Unlock()
		_ = s.session.writeFrame(MuxRST, s.ID, packPaddedMeta([]byte("Flow control window exceeded"), false))
		s.session.removeStream(s.ID)
		s.notifyCloseCallbacks()
		return nil
	}
	s.rxBuf.Write(payload)
	s.cond.Broadcast()
	s.mu.Unlock()
	return nil
}

func (s *MuxStream) onWindow(delta uint32) {
	if delta == 0 {
		return
	}
	s.mu.Lock()
	next := int64(s.sendWindow) + int64(delta)
	const maxSendWindow = 64 * 1024 * 1024
	if next > maxSendWindow {
		next = maxSendWindow
	}
	s.sendWindow = int(next)
	s.cond.Broadcast()
	s.mu.Unlock()
}

func (s *MuxStream) onEOF() {
	s.mu.Lock()
	if s.remoteEOF {
		s.mu.Unlock()
		return
	}
	s.remoteEOF = true
	bothDone := s.localEOFSent && s.remoteEOF
	if bothDone {
		s.closed = true
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	if bothDone {
		s.session.removeStream(s.ID)
		s.notifyCloseCallbacks()
	}
}

func (s *MuxStream) onRST(reason string) {
	s.mu.Lock()
	s.rstReceived = true
	s.closed = true
	if reason == "" {
		reason = "Stream reset by peer"
	}
	if s.err == nil {
		s.err = NewProtocolError("ERR_MUX_STREAM_RESET", reason)
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	s.session.removeStream(s.ID)
	s.notifyCloseCallbacks()
}

func (s *MuxStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	for s.rxBuf.Len() == 0 && !s.remoteEOF && !s.closed && s.err == nil {
		if !s.rDeadline.IsZero() && !time.Now().Before(s.rDeadline) {
			s.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		s.cond.Wait()
	}

	if s.rxBuf.Len() > 0 {
		n, _ := s.rxBuf.Read(p)
		s.consumedBytes += n
		var sendDelta uint32
		if !s.remoteEOF && !s.rstReceived && !s.closed && s.consumedBytes >= windowUpdateThreshold {
			sendDelta = uint32(s.consumedBytes)
			s.consumedBytes = 0
		}
		s.mu.Unlock()

		if sendDelta > 0 {
			winBuf := make([]byte, 4+randIntRange(8, 45))
			binary.BigEndian.PutUint32(winBuf[0:4], sendDelta)
			copy(winBuf[4:], randomBytes(len(winBuf)-4))
			_ = s.session.writeFrame(MuxWindow, s.ID, winBuf)
		}
		return n, nil
	}

	err := s.err
	s.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return 0, io.EOF
}

func (s *MuxStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	totalWritten := 0
	for off := 0; off < len(p); {
		s.mu.Lock()
		for s.sendWindow <= 0 && !s.closed && !s.rstReceived && !s.localEOFSent && !s.session.IsClosed() {
			if !s.wDeadline.IsZero() && !time.Now().Before(s.wDeadline) {
				s.mu.Unlock()
				return totalWritten, os.ErrDeadlineExceeded
			}
			s.cond.Wait()
		}
		if s.closed || s.rstReceived || s.localEOFSent || s.session.IsClosed() {
			err := s.err
			s.mu.Unlock()
			if err != nil {
				return totalWritten, err
			}
			return totalWritten, net.ErrClosed
		}

		rem := len(p) - off
		maxStep := rem
		if rem > MaxMuxChunk {
			maxStep = randIntRange(MinMuxChunkJitter, MaxMuxChunk+1)
		}
		step := maxStep
		if s.sendWindow < step {
			step = s.sendWindow
		}
		s.sendWindow -= step
		s.mu.Unlock()

		if err := s.session.writeFrame(MuxData, s.ID, p[off:off+step]); err != nil {
			return totalWritten, err
		}
		off += step
		totalWritten += step
	}
	return totalWritten, nil
}

func (s *MuxStream) CloseWrite() error {
	s.mu.Lock()
	if s.localEOFSent || s.closed || s.rstReceived {
		s.mu.Unlock()
		return nil
	}
	s.localEOFSent = true
	bothDone := s.remoteEOF
	if bothDone {
		s.closed = true
	}
	s.cond.Broadcast()
	s.mu.Unlock()

	err := s.session.writeFrame(MuxEOF, s.ID, randomBytes(randIntRange(8, 49)))
	if bothDone {
		s.session.removeStream(s.ID)
		s.notifyCloseCallbacks()
	}
	return err
}

func (s *MuxStream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	needRST := !s.rstReceived && !(s.localEOFSent && s.remoteEOF)
	s.closed = true
	if s.rDeadlineTimer != nil {
		s.rDeadlineTimer.Stop()
		s.rDeadlineTimer = nil
	}
	if s.wDeadlineTimer != nil {
		s.wDeadlineTimer.Stop()
		s.wDeadlineTimer = nil
	}
	s.cond.Broadcast()
	s.mu.Unlock()

	if needRST && !s.session.IsClosed() {
		if !s.localEOFSent && s.remoteEOF {
			_ = s.session.writeFrame(MuxEOF, s.ID, randomBytes(randIntRange(8, 49)))
		} else {
			_ = s.session.writeFrame(MuxRST, s.ID, packPaddedMeta([]byte("Stream closed"), false))
		}
	}
	s.session.removeStream(s.ID)
	s.notifyCloseCallbacks()
	return nil
}

func (s *MuxStream) LocalAddr() net.Addr  { return s.session.carrier.LocalAddr() }
func (s *MuxStream) RemoteAddr() net.Addr { return s.session.carrier.RemoteAddr() }

func (s *MuxStream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *MuxStream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rDeadline = t
	if s.rDeadlineTimer != nil {
		s.rDeadlineTimer.Stop()
		s.rDeadlineTimer = nil
	}
	if !t.IsZero() {
		if d := time.Until(t); d <= 0 {
			s.cond.Broadcast()
		} else {
			s.rDeadlineTimer = time.AfterFunc(d, func() {
				s.mu.Lock()
				s.cond.Broadcast()
				s.mu.Unlock()
			})
		}
	}
	return nil
}

func (s *MuxStream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wDeadline = t
	if s.wDeadlineTimer != nil {
		s.wDeadlineTimer.Stop()
		s.wDeadlineTimer = nil
	}
	if !t.IsZero() {
		if d := time.Until(t); d <= 0 {
			s.cond.Broadcast()
		} else {
			s.wDeadlineTimer = time.AfterFunc(d, func() {
				s.mu.Lock()
				s.cond.Broadcast()
				s.mu.Unlock()
			})
		}
	}
	return nil
}

// --- MuxSession ---

type StreamAcceptFunc func(responseMeta []byte)
type StreamRejectFunc func(reason string)
type IncomingStreamHandler func(stream *MuxStream, metadata []byte, accept StreamAcceptFunc, reject StreamRejectFunc)

const DefaultMaxConcurrentStreams = 256

type MuxSessionOptions struct {
	Initiator            bool
	OpenTimeout          time.Duration
	MaxConcurrentStreams int
	OnStream             IncomingStreamHandler
	OnDatagram           func(channelID uint32, payload []byte)
}

type pendingMuxOpen struct {
	stream *MuxStream
	doneCh chan error
}

type MuxSession struct {
	carrier     net.Conn
	initiator   bool
	openTimeout time.Duration
	maxStreams  int
	onStream    IncomingStreamHandler

	writeMu sync.Mutex

	mu             sync.Mutex
	nextStreamID   uint32
	streams        map[uint32]*MuxStream
	pendingOpens   map[uint32]*pendingMuxOpen
	dgramHandlers  map[uint32]func([]byte)
	fallbackDgram  func(uint32, []byte)
	closed         atomic.Bool
	goawayReceived atomic.Bool
	retiring       atomic.Bool

	closeCallbacks []func()
	retireCbs      []func()
	closeOnce      sync.Once
}

func NewMuxSession(carrier net.Conn, opts MuxSessionOptions) *MuxSession {
	openTimeout := opts.OpenTimeout
	if openTimeout <= 0 {
		openTimeout = 15 * time.Second
	}
	startID := uint32(2)
	if opts.Initiator {
		startID = 1
	}
	maxStreams := opts.MaxConcurrentStreams
	if maxStreams <= 0 {
		maxStreams = DefaultMaxConcurrentStreams
	}
	s := &MuxSession{
		carrier:       carrier,
		initiator:     opts.Initiator,
		openTimeout:   openTimeout,
		maxStreams:    maxStreams,
		onStream:      opts.OnStream,
		nextStreamID:  startID,
		streams:       make(map[uint32]*MuxStream),
		pendingOpens:  make(map[uint32]*pendingMuxOpen),
		dgramHandlers: make(map[uint32]func([]byte)),
		fallbackDgram: opts.OnDatagram,
	}
	go s.readLoop()
	return s
}

func (s *MuxSession) Carrier() net.Conn {
	return s.carrier
}

func (s *MuxSession) IsClosed() bool {
	return s.closed.Load()
}

func (s *MuxSession) CanOpenStreams() bool {
	return !s.closed.Load() && !s.goawayReceived.Load() && !s.retiring.Load()
}

func (s *MuxSession) ActiveStreamCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

func (s *MuxSession) QueuedCarrierBytes() int64 {
	if tc, ok := s.carrier.(*TunnelConn); ok {
		return tc.QueuedBytes()
	}
	return 0
}

func (s *MuxSession) RegisterDatagramHandler(channelID uint32, fn func([]byte)) {
	s.mu.Lock()
	if fn == nil {
		delete(s.dgramHandlers, channelID)
	} else {
		s.dgramHandlers[channelID] = fn
	}
	s.mu.Unlock()
}

func (s *MuxSession) UnregisterDatagramHandler(channelID uint32) {
	s.RegisterDatagramHandler(channelID, nil)
}

func (s *MuxSession) OnClose(fn func()) {
	if fn == nil {
		return
	}
	if s.closed.Load() {
		go fn()
		return
	}
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		go fn()
		return
	}
	s.closeCallbacks = append(s.closeCallbacks, fn)
	s.mu.Unlock()
}

func (s *MuxSession) OnRetire(fn func()) {
	if fn == nil {
		return
	}
	if s.retiring.Load() {
		go fn()
		return
	}
	s.mu.Lock()
	if s.retiring.Load() {
		s.mu.Unlock()
		go fn()
		return
	}
	s.retireCbs = append(s.retireCbs, fn)
	s.mu.Unlock()
}

func (s *MuxSession) MarkRetiring() {
	if !s.retiring.CompareAndSwap(false, true) {
		return
	}
	s.mu.Lock()
	cbs := s.retireCbs
	s.retireCbs = nil
	s.mu.Unlock()
	for _, fn := range cbs {
		go fn()
	}
}

func (s *MuxSession) IsRetiring() bool {
	return s.retiring.Load()
}

func (s *MuxSession) writeFrame(frameType byte, streamID uint32, payload []byte) error {
	if s.closed.Load() {
		return NewProtocolError("ERR_MUX_CLOSED", "MuxSession is closed")
	}
	wire := EncodeMuxFrame(frameType, streamID, payload)
	s.writeMu.Lock()
	_, err := s.carrier.Write(wire)
	s.writeMu.Unlock()
	return err
}

func (s *MuxSession) SendDatagram(channelID uint32, payload []byte) error {
	if len(payload) > 65536 {
		return NewProtocolError("ERR_MUX_FRAME_TOO_LARGE", fmt.Sprintf("Mux datagram length %d exceeds 65536 limit", len(payload)))
	}
	return s.writeFrame(MuxDgram, channelID, payload)
}

func (s *MuxSession) removeStream(streamID uint32) {
	s.mu.Lock()
	delete(s.streams, streamID)
	s.mu.Unlock()
}

func (s *MuxSession) OpenStream(ctx context.Context, metadata []byte) (*MuxStream, error) {
	if s.closed.Load() || s.goawayReceived.Load() {
		return nil, NewProtocolError("ERR_MUX_CLOSED", "MuxSession is closed or draining")
	}
	if len(metadata) > MaxMuxMeta {
		return nil, fmt.Errorf("stream metadata exceeds %d bytes", MaxMuxMeta)
	}

	s.mu.Lock()
	if s.closed.Load() || s.goawayReceived.Load() {
		s.mu.Unlock()
		return nil, NewProtocolError("ERR_MUX_CLOSED", "MuxSession is closed or draining")
	}
	streamID := s.nextStreamID
	s.nextStreamID += 2
	if s.nextStreamID > 0x7fff_ffff {
		s.goawayReceived.Store(true)
	}
	st := newMuxStream(s, streamID, append([]byte(nil), metadata...))
	po := &pendingMuxOpen{
		stream: st,
		doneCh: make(chan error, 1),
	}
	s.pendingOpens[streamID] = po
	s.streams[streamID] = st
	s.mu.Unlock()

	if err := s.writeFrame(MuxOpen, streamID, packPaddedMeta(metadata, true)); err != nil {
		s.mu.Lock()
		delete(s.pendingOpens, streamID)
		delete(s.streams, streamID)
		s.mu.Unlock()
		return nil, NewProtocolError("ERR_MUX_CLOSED", err.Error())
	}

	timeout := s.openTimeout
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < timeout {
			timeout = rem
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err := <-po.doneCh:
		if err != nil {
			return nil, err
		}
		return st, nil
	case <-ctx.Done():
		s.cancelPendingOpen(streamID)
		return nil, ctx.Err()
	case <-timer.C:
		s.cancelPendingOpen(streamID)
		return nil, NewProtocolError("ERR_MUX_OPEN_TIMEOUT", "Timed out waiting for MUX_OPEN_OK")
	}
}

func (s *MuxSession) cancelPendingOpen(streamID uint32) {
	s.mu.Lock()
	_, existed := s.pendingOpens[streamID]
	delete(s.pendingOpens, streamID)
	delete(s.streams, streamID)
	s.mu.Unlock()
	if existed {
		_ = s.writeFrame(MuxRST, streamID, packPaddedMeta([]byte("Open timeout"), false))
	}
}

func (s *MuxSession) readLoop() {
	var rawBuf bytes.Buffer
	var chunk [32768]byte

	for {
		n, err := s.carrier.Read(chunk[:])
		if n > 0 {
			rawBuf.Write(chunk[:n])
			for rawBuf.Len() >= MuxHeaderSize && !s.closed.Load() {
				hdr := rawBuf.Bytes()[:MuxHeaderSize]
				fType := hdr[0]
				streamID := binary.BigEndian.Uint32(hdr[1:5])
				fLen := int(binary.BigEndian.Uint32(hdr[5:9]))

				maxLen := maxMuxPayloadSize(fType)
				if maxLen < 0 {
					s.handleSessionClosed(NewProtocolError("ERR_MUX_UNKNOWN_FRAME", fmt.Sprintf("Unknown mux frame type: 0x%02x", fType)), true)
					return
				}
				if fLen > maxLen {
					s.handleSessionClosed(NewProtocolError("ERR_MUX_FRAME_TOO_LARGE", fmt.Sprintf("Mux frame length %d exceeds limit %d", fLen, maxLen)), true)
					return
				}
				if rawBuf.Len() < MuxHeaderSize+fLen {
					break
				}
				_ = rawBuf.Next(MuxHeaderSize)
				var payload []byte
				if fLen > 0 {
					payload = append([]byte(nil), rawBuf.Next(fLen)...)
				}
				if herr := s.handleFrame(fType, streamID, payload); herr != nil {
					s.handleSessionClosed(herr, true)
					return
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				s.goawayReceived.Store(true)
				_ = closeWriteConn(s.carrier)
				s.handleSessionClosed(nil, false)
			} else {
				s.handleSessionClosed(err, true)
			}
			return
		}
	}
}

func (s *MuxSession) handleFrame(frameType byte, streamID uint32, payload []byte) error {
	switch frameType {
	case MuxOpen:
		s.mu.Lock()
		_, dup := s.streams[streamID]
		overLimit := s.maxStreams > 0 && len(s.streams) >= s.maxStreams
		draining := s.goawayReceived.Load() || s.retiring.Load()
		s.mu.Unlock()
		if streamID == 0 || dup {
			_ = s.writeFrame(MuxOpenErr, streamID, packPaddedMeta([]byte("Invalid or duplicate streamId"), false))
			return nil
		}
		if draining {
			_ = s.writeFrame(MuxOpenErr, streamID, packPaddedMeta([]byte("Session is draining"), false))
			return nil
		}
		if overLimit {
			_ = s.writeFrame(MuxOpenErr, streamID, packPaddedMeta([]byte("Max concurrent streams exceeded"), false))
			return nil
		}
		meta, err := unpackPaddedMeta(payload)
		if err != nil {
			return err
		}
		st := newMuxStream(s, streamID, meta)
		s.mu.Lock()
		s.streams[streamID] = st
		handler := s.onStream
		s.mu.Unlock()

		if handler == nil {
			s.removeStream(streamID)
			_ = s.writeFrame(MuxOpenErr, streamID, packPaddedMeta([]byte("No stream handler registered"), false))
			return nil
		}

		var settleOnce sync.Once
		acceptFn := func(respMeta []byte) {
			settleOnce.Do(func() {
				if s.closed.Load() {
					return
				}
				_ = s.writeFrame(MuxOpenOK, streamID, packPaddedMeta(respMeta, false))
			})
		}
		rejectFn := func(reason string) {
			settleOnce.Do(func() {
				if s.closed.Load() {
					return
				}
				st.mu.Lock()
				st.rstReceived = true
				st.closed = true
				st.cond.Broadcast()
				st.mu.Unlock()
				s.removeStream(streamID)
				if len(reason) > 500 {
					reason = reason[:500]
				}
				if reason == "" {
					reason = "Stream rejected"
				}
				_ = s.writeFrame(MuxOpenErr, streamID, packPaddedMeta([]byte(reason), false))
				st.notifyCloseCallbacks()
			})
		}
		go handler(st, meta, acceptFn, rejectFn)

	case MuxOpenOK:
		s.mu.Lock()
		po, ok := s.pendingOpens[streamID]
		if ok {
			delete(s.pendingOpens, streamID)
		}
		s.mu.Unlock()
		if !ok {
			return nil
		}
		respMeta, err := unpackPaddedMeta(payload)
		if err != nil {
			return err
		}
		po.stream.ResponseMetadata = respMeta
		po.doneCh <- nil

	case MuxOpenErr:
		s.mu.Lock()
		po, ok := s.pendingOpens[streamID]
		if ok {
			delete(s.pendingOpens, streamID)
			delete(s.streams, streamID)
		}
		s.mu.Unlock()
		if !ok {
			return nil
		}
		reasonBytes, err := unpackPaddedMeta(payload)
		if err != nil {
			return err
		}
		reason := string(reasonBytes)
		if reason == "" {
			reason = "Remote peer rejected stream"
		}
		po.stream.mu.Lock()
		po.stream.rstReceived = true
		po.stream.closed = true
		po.stream.cond.Broadcast()
		po.stream.mu.Unlock()
		po.doneCh <- NewProtocolError("ERR_MUX_OPEN_REJECTED", reason)

	case MuxData:
		s.mu.Lock()
		st, ok := s.streams[streamID]
		s.mu.Unlock()
		if !ok {
			_ = s.writeFrame(MuxRST, streamID, packPaddedMeta([]byte("Unknown stream"), false))
			return nil
		}
		if len(payload) > 0 {
			return st.onData(payload)
		}

	case MuxWindow:
		if len(payload) < 4 {
			return NewProtocolError("ERR_MUX_PROTOCOL", "Invalid MUX_WINDOW payload size")
		}
		s.mu.Lock()
		st, ok := s.streams[streamID]
		s.mu.Unlock()
		if ok {
			st.onWindow(binary.BigEndian.Uint32(payload[0:4]))
		}

	case MuxEOF:
		s.mu.Lock()
		st, ok := s.streams[streamID]
		s.mu.Unlock()
		if ok {
			st.onEOF()
		}

	case MuxRST:
		reasonBytes, err := unpackPaddedMeta(payload)
		if err != nil {
			return err
		}
		reason := string(reasonBytes)
		s.mu.Lock()
		po, isPending := s.pendingOpens[streamID]
		if isPending {
			delete(s.pendingOpens, streamID)
			delete(s.streams, streamID)
		}
		st, hasStream := s.streams[streamID]
		s.mu.Unlock()

		if isPending {
			if reason == "" {
				reason = "Stream reset during open"
			}
			po.stream.mu.Lock()
			po.stream.rstReceived = true
			po.stream.closed = true
			po.stream.cond.Broadcast()
			po.stream.mu.Unlock()
			po.doneCh <- NewProtocolError("ERR_MUX_STREAM_RESET", reason)
			return nil
		}
		if hasStream {
			st.onRST(reason)
		}

	case MuxDgram:
		s.mu.Lock()
		h := s.dgramHandlers[streamID]
		fb := s.fallbackDgram
		s.mu.Unlock()
		if h != nil {
			h(payload)
		} else if fb != nil {
			fb(streamID, payload)
		}

	case MuxGoaway:
		s.goawayReceived.Store(true)
	}
	return nil
}

func (s *MuxSession) handleSessionClosed(err error, forceCarrierClose bool) {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	closeErr := err
	if closeErr == nil {
		closeErr = NewProtocolError("ERR_MUX_CLOSED", "Mux session closed")
	}

	s.mu.Lock()
	pendings := s.pendingOpens
	s.pendingOpens = make(map[uint32]*pendingMuxOpen)
	streams := s.streams
	s.streams = make(map[uint32]*MuxStream)
	s.dgramHandlers = make(map[uint32]func([]byte))
	cbs := s.closeCallbacks
	s.closeCallbacks = nil
	s.mu.Unlock()

	for _, po := range pendings {
		po.stream.mu.Lock()
		po.stream.rstReceived = true
		po.stream.closed = true
		po.stream.err = closeErr
		po.stream.cond.Broadcast()
		po.stream.mu.Unlock()
		select {
		case po.doneCh <- closeErr:
		default:
		}
	}

	for _, st := range streams {
		st.mu.Lock()
		st.rstReceived = true
		st.closed = true
		if st.err == nil {
			st.err = closeErr
		}
		st.cond.Broadcast()
		st.mu.Unlock()
		st.notifyCloseCallbacks()
	}

	if forceCarrierClose {
		_ = s.carrier.Close()
	}

	for _, cb := range cbs {
		go cb()
	}
}

func (s *MuxSession) Close() error {
	if s.closed.Load() {
		return nil
	}
	s.goawayReceived.Store(true)
	_ = s.writeFrame(MuxGoaway, 0, randomBytes(randIntRange(8, 33)))
	_ = closeWriteConn(s.carrier)
	s.handleSessionClosed(nil, true)
	return nil
}

package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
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
	stateClientInit      = "CLIENT_INIT"
	stateWaitClientHello = "WAIT_CLIENT_HELLO"
	stateWaitServerHello = "WAIT_SERVER_HELLO"
	stateWaitClientAuth  = "WAIT_CLIENT_AUTH"
	stateWaitServerReady = "WAIT_SERVER_READY"
	stateOpen            = "OPEN"
	stateClosed          = "CLOSED"

	maxPreAuthCaptureBytes = 8192
	maxTarpitDrainBytes    = 65536
	smallFramePadThreshold = 256
	mtuFramePadThreshold   = 1360
	maxTunnelRXBuffer      = 512 * 1024
)

type TunnelOptions struct {
	Role                     string // "client" or "server"
	Key                      *Identity
	ServerPublicKeys         AuthorizedKeysMap
	AllowAnyServer           bool
	VerifyServer             func(spkiDER []byte, fingerprint string) bool
	AuthorizedKeys           AuthorizedKeysMap
	AllowAnyClient           bool
	AuthorizeClient          func(spkiDER []byte, fingerprint string) (bool, string)
	AllowUnpinnedClientHello bool
	ReplayCache              *ReplayCache
	MaxClockSkewSec          int
	OnProbeFallback          func(rawConn net.Conn, captured []byte)

	// TrafficPadding: nil defaults to 64; 0 disables padding; 1..255 sets small-frame pad cap.
	TrafficPadding *int

	HandshakeTimeout time.Duration
	KeepAlive        time.Duration
	KeepAliveTimeout time.Duration
	RekeyAfterBytes  int64
	RekeyInterval    time.Duration
}

func PaddingOpt(n int) *int {
	v := n
	return &v
}

type TunnelConn struct {
	rawConn net.Conn
	role    string
	opts    TunnelOptions

	identity    *Identity
	maxSmallPad int
	maxSkewSec  uint64

	PeerFingerprint string
	PeerComment     string
	PeerSPKIDER     []byte
	Authorized      bool

	stateMu   sync.Mutex
	state     string
	eph       *EphemeralKeys
	shSeed    []byte
	rawShared []byte
	hsSend    *CipherState
	hsRecv    *CipherState
	th2       []byte
	trans     *Transcript
	parser    *FrameParser

	sendMu          sync.Mutex
	sendCipher      *CipherState
	recvCipher      *CipherState
	localEOFSent    bool
	bytesSinceRekey int64
	sendEpoch       atomic.Int32
	recvEpoch       atomic.Int32
	queuedOutBytes  atomic.Int64
	totalXferBytes  atomic.Int64

	rekeyWinStart time.Time
	rekeyWinCount int

	rxMu        sync.Mutex
	rxCond      *sync.Cond
	rxBuf       bytes.Buffer
	remoteEOF   bool
	rxErr       error
	closed      bool
	rDeadline   time.Time
	rDeadlineTm *time.Timer

	hsDone chan struct{}
	hsOnce sync.Once
	hsErr  error

	kaMu          sync.Mutex
	keepAlive     time.Duration
	keepAliveWait time.Duration
	lastActivity  atomic.Int64
	kaStopCh      chan struct{}
	pongCh        chan struct{}
	pongDelayTm   *time.Timer

	closeOnce sync.Once
}

func NewTunnelConn(rawConn net.Conn, opts TunnelOptions) (*TunnelConn, error) {
	if opts.Role != "client" && opts.Role != "server" {
		return nil, errors.New(`TunnelConn role must be "client" or "server"`)
	}
	if opts.Key == nil {
		return nil, errors.New("TunnelConn requires Key (*Identity)")
	}
	if opts.Role == "client" && len(opts.ServerPublicKeys) == 0 && !opts.AllowAnyServer && opts.VerifyServer == nil {
		return nil, errors.New("client TunnelConn requires ServerPublicKeys, VerifyServer, or AllowAnyServer")
	}
	if opts.Role == "server" && len(opts.AuthorizedKeys) == 0 && !opts.AllowAnyClient && opts.AuthorizeClient == nil {
		return nil, errors.New("server TunnelConn requires AuthorizedKeys, AuthorizeClient, or AllowAnyClient")
	}

	maxPad := 64
	if opts.TrafficPadding != nil {
		v := *opts.TrafficPadding
		if v < 0 {
			v = 0
		} else if v > 255 {
			v = 255
		}
		maxPad = v
	}
	skew := opts.MaxClockSkewSec
	if skew < 5 {
		skew = DefaultMaxClockSkewSec
	}
	hsTimeout := opts.HandshakeTimeout
	if hsTimeout == 0 {
		hsTimeout = 10 * time.Second
	}
	kaWait := opts.KeepAliveTimeout
	if kaWait <= 0 {
		kaWait = 10 * time.Second
	}
	rekeyBytes := opts.RekeyAfterBytes
	if rekeyBytes == 0 {
		rekeyBytes = 512 * 1024 * 1024
	}
	rekeyIntv := opts.RekeyInterval
	if rekeyIntv == 0 {
		rekeyIntv = 30 * time.Minute
	}
	if opts.ReplayCache == nil {
		opts.ReplayCache = DefaultServerReplayCache
	}
	opts.HandshakeTimeout = hsTimeout
	opts.KeepAliveTimeout = kaWait
	opts.RekeyAfterBytes = rekeyBytes
	opts.RekeyInterval = rekeyIntv

	tc := &TunnelConn{
		rawConn:       rawConn,
		role:          opts.Role,
		opts:          opts,
		identity:      opts.Key,
		maxSmallPad:   maxPad,
		maxSkewSec:    uint64(skew),
		trans:         NewTranscript(),
		hsDone:        make(chan struct{}),
		keepAlive:     opts.KeepAlive,
		keepAliveWait: kaWait,
		kaStopCh:      make(chan struct{}),
		pongCh:        make(chan struct{}, 1),
	}
	tc.rxCond = sync.NewCond(&tc.rxMu)
	tc.lastActivity.Store(time.Now().UnixNano())

	if opts.Role == "client" {
		tc.state = stateClientInit
	} else {
		tc.state = stateWaitClientHello
	}

	tc.parser = NewFrameParser(tc.onParsedFrame, tc.maxAllowedPayload)
	if opts.Role == "server" {
		secrets := [][]byte{tc.identity.SPKIDER}
		if opts.AllowUnpinnedClientHello {
			secrets = append(secrets, UnpinnedHandshakeKey)
		}
		tc.parser.SetClientHelloSecrets(secrets)
	}

	go tc.runLifecycle()
	return tc, nil
}

func (c *TunnelConn) finishHandshake(err error) {
	c.hsOnce.Do(func() {
		c.hsErr = err
		close(c.hsDone)
	})
}

func (c *TunnelConn) Handshake(ctx context.Context) error {
	select {
	case <-c.hsDone:
		return c.hsErr
	case <-ctx.Done():
		_ = c.Close()
		return ctx.Err()
	}
}

func (c *TunnelConn) QueuedBytes() int64 {
	return c.queuedOutBytes.Load()
}

func (c *TunnelConn) TotalTransferredBytes() int64 {
	return c.totalXferBytes.Load()
}

func (c *TunnelConn) SendEpoch() int {
	return int(c.sendEpoch.Load())
}

func (c *TunnelConn) RecvEpoch() int {
	return int(c.recvEpoch.Load())
}

func (c *TunnelConn) writeRawTracked(b []byte) error {
	n := int64(len(b))
	c.queuedOutBytes.Add(n)
	c.lastActivity.Store(time.Now().UnixNano())
	_, err := c.rawConn.Write(b)
	c.queuedOutBytes.Add(-n)
	if err == nil {
		c.totalXferBytes.Add(n)
	}
	return err
}

func (c *TunnelConn) maxAllowedPayload(frameType byte) int {
	c.stateMu.Lock()
	st := c.state
	c.stateMu.Unlock()
	switch st {
	case stateWaitClientHello:
		if frameType == MsgClientHello {
			return ClientHelloMaxSize
		}
		return -1
	case stateWaitServerHello:
		if frameType == MsgServerHello {
			return ServerHelloMaxSize
		}
		return -1
	case stateWaitClientAuth:
		if frameType == MsgClientAuth {
			return ClientAuthMaxSize
		}
		return -1
	case stateWaitServerReady:
		if frameType == MsgServerReady {
			return ServerReadyMaxSize
		}
		return -1
	case stateOpen:
		switch frameType {
		case MsgData, MsgDataPad, MsgEOF, MsgPing, MsgPong, MsgRekey:
			return DefaultMaxFrameSize(frameType)
		default:
			return -1
		}
	default:
		return -1
	}
}

func (c *TunnelConn) runLifecycle() {
	hsTimeout := c.opts.HandshakeTimeout
	if c.role == "server" && hsTimeout > 0 {
		factor := 0.65 + float64(randIntRange(0, 701))/1000.0
		hsTimeout = time.Duration(float64(hsTimeout) * factor)
		if hsTimeout < 25*time.Millisecond {
			hsTimeout = 25 * time.Millisecond
		}
	}
	hsDeadline := time.Now().Add(hsTimeout)
	defer c.parser.Stop()
	if hsTimeout > 0 {
		_ = c.rawConn.SetDeadline(hsDeadline)
	}

	if c.role == "client" {
		if err := c.startClientHandshake(); err != nil {
			c.abortWithError(err)
			return
		}
	}

	var preAuthBuf bytes.Buffer
	var readScratch [32768]byte

	for {
		c.stateMu.Lock()
		st := c.state
		c.stateMu.Unlock()
		if st == stateOpen || st == stateClosed {
			break
		}

		// When server has --fallback configured and already captured partial non-matching bytes,
		// use a short 30ms window before diverting non-tunnel HTTP requests to fallback.
		if c.role == "server" && st == stateWaitClientHello && c.opts.OnProbeFallback != nil &&
			preAuthBuf.Len() > 0 && !c.parser.HasMatchedClientHello() {
			probeDL := time.Now().Add(30 * time.Millisecond)
			if hsTimeout > 0 && hsDeadline.Before(probeDL) {
				probeDL = hsDeadline
			}
			_ = c.rawConn.SetReadDeadline(probeDL)
			if hsTimeout > 0 {
				_ = c.rawConn.SetWriteDeadline(hsDeadline)
			}
		} else if hsTimeout > 0 {
			_ = c.rawConn.SetDeadline(hsDeadline)
		}

		n, rerr := c.rawConn.Read(readScratch[:])
		if n > 0 {
			c.totalXferBytes.Add(int64(n))
			c.lastActivity.Store(time.Now().UnixNano())
			chunk := readScratch[:n]

			if c.role == "server" && st == stateWaitClientHello && preAuthBuf.Len() < maxPreAuthCaptureBytes {
				take := len(chunk)
				if rem := maxPreAuthCaptureBytes - preAuthBuf.Len(); take > rem {
					take = rem
				}
				preAuthBuf.Write(chunk[:take])
			}

			if perr := c.parser.Push(chunk); perr != nil {
				if c.role == "server" && c.state == stateWaitClientHello {
					c.handleServerPreAuthFailure(perr, preAuthBuf.Bytes(), hsDeadline)
					return
				}
				c.abortWithError(perr)
				return
			}
		}

		c.stateMu.Lock()
		stAfter := c.state
		c.stateMu.Unlock()
		if stAfter == stateOpen {
			break
		}

		if rerr != nil {
			if c.role == "server" && stAfter == stateWaitClientHello {
				if os.IsTimeout(rerr) && c.opts.OnProbeFallback != nil && preAuthBuf.Len() > 0 && !c.parser.HasMatchedClientHello() && time.Now().Before(hsDeadline) {
					c.divertToFallback(preAuthBuf.Bytes(), NewProtocolError("ERR_HANDSHAKE_AUTH", "Unrecognized pre-auth stream diverted to fallback"))
					return
				}
				if errors.Is(rerr, io.EOF) && c.opts.OnProbeFallback != nil && preAuthBuf.Len() > 0 {
					c.divertToFallback(preAuthBuf.Bytes(), NewProtocolError("ERR_HANDSHAKE_ABORTED", "Short non-tunnel stream before CLIENT_HELLO"))
					return
				}
			}
			if os.IsTimeout(rerr) {
				c.abortWithError(NewProtocolError("ERR_HANDSHAKE_TIMEOUT", "Handshake timed out"))
			} else if errors.Is(rerr, io.EOF) {
				c.abortWithError(NewProtocolError("ERR_HANDSHAKE_ABORTED", "Peer ended TCP stream before handshake completed"))
			} else {
				c.abortWithError(rerr)
			}
			return
		}
	}

	// Handshake succeeded! Clear read/write deadlines, start keepalive/rekey loops, and run open RX loop.
	_ = c.rawConn.SetDeadline(time.Time{})
	preAuthBuf.Reset()
	c.startKeepAliveAndRekey()

	// Drain any post-handshake bytes already buffered inside parser!
	for {
		n, rerr := c.rawConn.Read(readScratch[:])
		if n > 0 {
			c.totalXferBytes.Add(int64(n))
			c.lastActivity.Store(time.Now().UnixNano())
			if perr := c.parser.Push(readScratch[:n]); perr != nil {
				c.abortWithError(perr)
				return
			}
		}
		if rerr != nil {
			c.rxMu.Lock()
			gotRemoteEOF := c.remoteEOF
			alreadyClosed := c.closed
			c.rxMu.Unlock()

			if alreadyClosed || gotRemoteEOF {
				c.closeInternal(nil)
			} else if errors.Is(rerr, io.EOF) {
				c.abortWithError(NewProtocolError("ERR_TUNNEL_TRUNCATED", "Truncated stream: peer ended TCP stream without authenticated EOF"))
			} else {
				c.abortWithError(rerr)
			}
			return
		}
	}
}

func (c *TunnelConn) divertToFallback(captured []byte, reason error) {
	_ = c.rawConn.SetDeadline(time.Time{})
	c.stateMu.Lock()
	c.state = stateClosed
	c.zeroHandshakeSecretsLocked()
	c.stateMu.Unlock()
	c.parser.Stop()
	c.finishHandshake(reason)
	c.rxMu.Lock()
	c.closed = true
	c.rxErr = reason
	c.rxCond.Broadcast()
	c.rxMu.Unlock()

	c.opts.OnProbeFallback(c.rawConn, append([]byte(nil), captured...))
}

func (c *TunnelConn) handleServerPreAuthFailure(err error, captured []byte, hsDeadline time.Time) {
	if c.opts.OnProbeFallback != nil {
		c.divertToFallback(captured, err)
		return
	}
	// Silent blackhole tarpit: send 0 bytes, hold socket until jittered handshake timeout.
	c.parser.Stop()
	c.stateMu.Lock()
	c.zeroHandshakeSecretsLocked()
	c.stateMu.Unlock()

	if time.Now().After(hsDeadline) {
		hsDeadline = time.Now().Add(time.Duration(randIntRange(3000, 9000)) * time.Millisecond)
	}
	_ = c.rawConn.SetReadDeadline(hsDeadline)
	drained := 0
	var sink [4096]byte
	for drained <= maxTarpitDrainBytes {
		n, rerr := c.rawConn.Read(sink[:])
		drained += n
		if rerr != nil {
			break
		}
	}
	c.abortWithError(err)
}

func (c *TunnelConn) startClientHandshake() error {
	eph, err := GenerateEphemeralKeys()
	if err != nil {
		return err
	}
	var serverSecrets [][]byte
	if len(c.opts.ServerPublicKeys) > 0 {
		for _, entry := range c.opts.ServerPublicKeys {
			serverSecrets = append(serverSecrets, entry.SPKIDER)
		}
	} else {
		serverSecrets = [][]byte{UnpinnedHandshakeKey}
	}

	nowSec := uint64(time.Now().Unix())
	encoded, err := EncodeClientHelloFrame(serverSecrets, eph.PublicKeyRaw, nowSec)
	if err != nil {
		return err
	}

	c.stateMu.Lock()
	c.eph = eph
	c.shSeed = encoded.SHSeed
	c.trans.Update(encoded.CSalt)
	c.trans.Update(encoded.SHSeed)
	c.trans.Update(encoded.TimestampBuf)
	c.trans.Update(eph.PublicKeyRaw)
	c.trans.Update(encoded.Pad)
	c.state = stateWaitServerHello
	c.parser.SetServerHelloSeed(encoded.SHSeed)
	c.stateMu.Unlock()

	return c.writeRawTracked(encoded.WireFrame)
}

func (c *TunnelConn) onParsedFrame(frameType byte, payload []byte, hello *DecodedClientHello, salt []byte) error {
	switch c.state {
	case stateWaitClientHello:
		return c.handleClientHello(hello)
	case stateWaitServerHello:
		return c.handleServerHello(payload, salt)
	case stateWaitClientAuth:
		return c.handleClientAuth(payload)
	case stateWaitServerReady:
		return c.handleServerReady(payload)
	case stateOpen:
		return c.handleOpenFrame(frameType, payload)
	default:
		return NewProtocolError("ERR_UNEXPECTED_STATE", "Unexpected frame in current state")
	}
}

func (c *TunnelConn) handleClientHello(hello *DecodedClientHello) error {
	nowSec := uint64(time.Now().Unix())
	var skew uint64
	if hello.TimestampSec >= nowSec {
		skew = hello.TimestampSec - nowSec
	} else {
		skew = nowSec - hello.TimestampSec
	}
	if skew > c.maxSkewSec {
		return NewProtocolError("ERR_HANDSHAKE_REPLAY", "Expired or future CLIENT_HELLO timestamp")
	}
	if !c.opts.ReplayCache.CheckAndRecord(hello.CSalt, time.Now()) {
		return NewProtocolError("ERR_HANDSHAKE_REPLAY", "Replayed CLIENT_HELLO detected")
	}

	sEph, err := GenerateEphemeralKeys()
	if err != nil {
		return err
	}
	rawShared, err := ComputeSharedSecret(sEph.PrivateKey, hello.CEphRaw)
	if err != nil {
		return err
	}

	c.trans.Update(hello.CSalt)
	c.trans.Update(hello.SHSeed)
	c.trans.Update(hello.TimestampBuf)
	c.trans.Update(hello.CEphRaw)
	c.trans.Update(hello.Pad)

	sSalt := randomBytes(HandshakeNonceSize)
	sPad := randomBytes(randIntRange(16, MaxHandshakePad-16))

	c.trans.Update(sSalt)
	c.trans.Update(sEph.PublicKeyRaw)
	c.trans.Update(sPad)
	th1 := c.trans.Digest()

	c2s, s2c, err := DeriveCipherPair(rawShared, th1, "hs")
	if err != nil {
		return err
	}

	serverSig := SignServerTranscript(th1, c.identity.SPKIDER, c.identity.PrivateKey)
	innerServerAuth := make([]byte, 0, InnerAuthSize)
	innerServerAuth = append(innerServerAuth, c.identity.SPKIDER...)
	innerServerAuth = append(innerServerAuth, serverSig...)

	encServerAuth, err := s2c.Encrypt(MsgServerHello, innerServerAuth)
	if err != nil {
		return err
	}

	c.trans.Update(innerServerAuth)
	th2 := c.trans.Digest()

	fullBody := make([]byte, 0, len(sEph.PublicKeyRaw)+len(sPad)+len(encServerAuth))
	fullBody = append(fullBody, sEph.PublicKeyRaw...)
	fullBody = append(fullBody, sPad...)
	fullBody = append(fullBody, encServerAuth...)

	wireSH, err := EncodeServerHelloFrame(hello.SHSeed, fullBody, sSalt)
	if err != nil {
		return err
	}
	for i := range hello.SHSeed {
		hello.SHSeed[i] = 0
	}

	c.stateMu.Lock()
	c.eph = sEph
	c.rawShared = rawShared
	c.hsSend = s2c
	c.hsRecv = c2s
	c.th2 = th2
	c.state = stateWaitClientAuth
	c.parser.SetCipher(c2s)
	c.stateMu.Unlock()

	return c.writeRawTracked(wireSH)
}

func (c *TunnelConn) handleServerHello(payload []byte, sSalt []byte) error {
	if len(payload) < ServerHelloMinSize || len(payload) > ServerHelloMaxSize {
		return NewProtocolError("ERR_HANDSHAKE_FORMAT", "Invalid SERVER_HELLO size")
	}
	encAuthLen := InnerAuthSize + AEADTagSize
	serverPlain := payload[:len(payload)-encAuthLen]
	sEphRaw := serverPlain[:X25519RawSize]
	sPad := serverPlain[X25519RawSize:]
	encServerAuth := payload[len(payload)-encAuthLen:]

	rawShared, err := ComputeSharedSecret(c.eph.PrivateKey, sEphRaw)
	if err != nil {
		return err
	}

	c.trans.Update(sSalt)
	c.trans.Update(sEphRaw)
	c.trans.Update(sPad)
	th1 := c.trans.Digest()

	c2s, s2c, err := DeriveCipherPair(rawShared, th1, "hs")
	if err != nil {
		return err
	}

	innerServerAuth, err := s2c.Decrypt(MsgServerHello, encServerAuth)
	if err != nil {
		return err
	}
	if len(innerServerAuth) != InnerAuthSize {
		return NewProtocolError("ERR_HANDSHAKE_FORMAT", "Malformed SERVER_HELLO auth payload")
	}

	serverSPKIDER := innerServerAuth[:Ed25519SPKISize]
	serverSig := innerServerAuth[Ed25519SPKISize:]

	var serverEntry *PublicKeyEntry
	if len(c.opts.ServerPublicKeys) > 0 {
		matched, ok := c.opts.ServerPublicKeys[hex.EncodeToString(serverSPKIDER)]
		if !ok || !ConstantTimeEqual(serverSPKIDER, matched.SPKIDER) {
			return NewProtocolError("ERR_SERVER_IDENTITY_MISMATCH", "Server public key mismatch")
		}
		serverEntry = matched
	} else {
		parsedEntry, err := ParsePublicKeyDER(serverSPKIDER, "")
		if err != nil {
			return err
		}
		if c.opts.VerifyServer != nil && !c.opts.VerifyServer(parsedEntry.SPKIDER, parsedEntry.Fingerprint) {
			return NewProtocolError("ERR_SERVER_IDENTITY_MISMATCH", fmt.Sprintf("Server rejected by verifier (%s)", parsedEntry.Fingerprint))
		}
		serverEntry = parsedEntry
	}

	if !VerifyServerTranscript(th1, serverSPKIDER, serverSig, serverEntry.PublicKey) {
		return NewProtocolError("ERR_SERVER_SIGNATURE_INVALID", "Server signature verification failed")
	}

	c.PeerSPKIDER = append([]byte(nil), serverEntry.SPKIDER...)
	c.PeerFingerprint = serverEntry.Fingerprint
	c.PeerComment = serverEntry.Comment

	c.trans.Update(innerServerAuth)
	th2 := c.trans.Digest()

	clientSig := SignClientTranscript(th2, c.identity.SPKIDER, c.identity.PrivateKey)
	cAuthPad := randomBytes(randIntRange(16, MaxHandshakePad-16))
	innerClientAuth := make([]byte, 0, InnerAuthSize+len(cAuthPad))
	innerClientAuth = append(innerClientAuth, c.identity.SPKIDER...)
	innerClientAuth = append(innerClientAuth, clientSig...)
	innerClientAuth = append(innerClientAuth, cAuthPad...)

	encClientAuthFrame, err := c2s.EncryptFrame(MsgClientAuth, innerClientAuth)
	if err != nil {
		return err
	}

	c.trans.Update(innerClientAuth)
	th3 := c.trans.Digest()
	appC2S, appS2C, err := DeriveCipherPair(rawShared, th3, "app")
	if err != nil {
		return err
	}

	c.sendMu.Lock()
	c.sendCipher = appC2S
	c.sendMu.Unlock()

	c.stateMu.Lock()
	c.rawShared = rawShared
	c.hsSend = c2s
	c.hsRecv = s2c
	c.recvCipher = appS2C
	c.zeroHandshakeSecretsLocked()
	c.state = stateWaitServerReady
	c.parser.SetCipher(appS2C)
	c.stateMu.Unlock()

	return c.writeRawTracked(encClientAuthFrame)
}

func (c *TunnelConn) handleClientAuth(payload []byte) error {
	if len(payload) < ClientAuthMinSize || len(payload) > ClientAuthMaxSize {
		return NewProtocolError("ERR_HANDSHAKE_FORMAT", "Invalid CLIENT_AUTH size")
	}
	innerClientAuth, err := c.hsRecv.Decrypt(MsgClientAuth, payload)
	if err != nil {
		return err
	}
	if len(innerClientAuth) < InnerAuthSize {
		return NewProtocolError("ERR_HANDSHAKE_FORMAT", "Malformed CLIENT_AUTH payload")
	}

	clientSPKIDER := innerClientAuth[:Ed25519SPKISize]
	clientSig := innerClientAuth[Ed25519SPKISize:InnerAuthSize]

	parsedClient, err := ParsePublicKeyDER(clientSPKIDER, "")
	if err != nil {
		return err
	}
	clientComment := ""
	if len(c.opts.AuthorizedKeys) > 0 {
		authEntry, ok := c.opts.AuthorizedKeys[hex.EncodeToString(clientSPKIDER)]
		if !ok {
			return NewProtocolError("ERR_CLIENT_UNAUTHORIZED", fmt.Sprintf("Unauthorized client key (%s)", parsedClient.Fingerprint))
		}
		clientComment = authEntry.Comment
	}
	if c.opts.AuthorizeClient != nil {
		ok, customComment := c.opts.AuthorizeClient(parsedClient.SPKIDER, parsedClient.Fingerprint)
		if !ok {
			return NewProtocolError("ERR_CLIENT_UNAUTHORIZED", fmt.Sprintf("Client rejected by authorizer (%s)", parsedClient.Fingerprint))
		}
		if customComment != "" {
			clientComment = customComment
		}
	}

	if !VerifyClientTranscript(c.th2, clientSPKIDER, clientSig, parsedClient.PublicKey) {
		return NewProtocolError("ERR_CLIENT_SIGNATURE_INVALID", "Client signature verification failed")
	}

	c.PeerSPKIDER = parsedClient.SPKIDER
	c.PeerFingerprint = parsedClient.Fingerprint
	c.PeerComment = clientComment

	c.trans.Update(innerClientAuth)
	th3 := c.trans.Digest()
	appC2S, appS2C, err := DeriveCipherPair(c.rawShared, th3, "app")
	if err != nil {
		return err
	}

	c.sendMu.Lock()
	c.sendCipher = appS2C
	readyPad := randomBytes(randIntRange(16, MaxHandshakePad-16))
	readyFrame, err := c.sendCipher.EncryptFrame(MsgServerReady, readyPad)
	c.sendMu.Unlock()
	if err != nil {
		return err
	}

	c.stateMu.Lock()
	c.recvCipher = appC2S
	c.zeroHandshakeSecretsLocked()
	c.parser.SetCipher(appC2S)
	c.state = stateOpen
	c.Authorized = true
	c.stateMu.Unlock()

	if err := c.writeRawTracked(readyFrame); err != nil {
		return err
	}
	c.finishHandshake(nil)
	return nil
}

func (c *TunnelConn) handleServerReady(payload []byte) error {
	if len(payload) < ServerReadyMinSize || len(payload) > ServerReadyMaxSize {
		return NewProtocolError("ERR_HANDSHAKE_FORMAT", "Invalid SERVER_READY size")
	}
	if _, err := c.recvCipher.Decrypt(MsgServerReady, payload); err != nil {
		return err
	}
	c.stateMu.Lock()
	c.state = stateOpen
	c.Authorized = true
	c.stateMu.Unlock()
	c.finishHandshake(nil)
	return nil
}

func (c *TunnelConn) zeroHandshakeSecretsLocked() {
	for i := range c.shSeed {
		c.shSeed[i] = 0
	}
	c.shSeed = nil
	for i := range c.rawShared {
		c.rawShared[i] = 0
	}
	c.rawShared = nil
	if c.hsSend != nil {
		c.hsSend.Destroy()
		c.hsSend = nil
	}
	if c.hsRecv != nil {
		c.hsRecv.Destroy()
		c.hsRecv = nil
	}
	c.eph = nil
	c.th2 = nil
	if c.trans != nil {
		c.trans.Clear()
	}
}

func (c *TunnelConn) handleOpenFrame(frameType byte, payload []byte) error {
	c.rxMu.Lock()
	alreadyEOF := c.remoteEOF
	c.rxMu.Unlock()
	if alreadyEOF && (frameType == MsgData || frameType == MsgDataPad) {
		return NewProtocolError("ERR_DATA_AFTER_EOF", "Received DATA frame after EOF")
	}

	plaintext, err := c.recvCipher.Decrypt(frameType, payload)
	if err != nil {
		return err
	}

	// Any valid frame satisfies pending PONG liveness check.
	select {
	case c.pongCh <- struct{}{}:
	default:
	}

	switch frameType {
	case MsgData:
		if len(plaintext) > 0 {
			c.enqueuePlaintext(plaintext)
		}
	case MsgDataPad:
		if len(plaintext) < 1 {
			return NewProtocolError("ERR_DECRYPT_FAILED", "Malformed MSG_DATA_PAD frame")
		}
		padLen := int(plaintext[0])
		if 1+padLen > len(plaintext) {
			return NewProtocolError("ERR_DECRYPT_FAILED", "Invalid MSG_DATA_PAD padding length")
		}
		if 1+padLen == len(plaintext) {
			// Pure cover/chaff frame
			return nil
		}
		c.enqueuePlaintext(plaintext[1 : len(plaintext)-padLen])
	case MsgEOF:
		if len(plaintext) > 256 {
			return NewProtocolError("ERR_INVALID_EOF", "Oversized EOF frame")
		}
		c.rxMu.Lock()
		if c.remoteEOF {
			c.rxMu.Unlock()
			return NewProtocolError("ERR_DUPLICATE_EOF", "Duplicate EOF frame")
		}
		c.remoteEOF = true
		c.rxCond.Broadcast()
		c.rxMu.Unlock()
		c.maybeCloseRawTransport()
	case MsgPing:
		c.scheduleDelayedPong()
	case MsgPong:
		// Handled by pongCh notification above
	case MsgRekey:
		if len(plaintext) < 1 || len(plaintext) > 256 || (plaintext[0] != 0 && plaintext[0] != 1) {
			return NewProtocolError("ERR_INVALID_REKEY", "Malformed MSG_REKEY payload")
		}
		now := time.Now()
		if now.Sub(c.rekeyWinStart) > time.Second {
			c.rekeyWinStart = now
			c.rekeyWinCount = 0
		}
		c.rekeyWinCount++
		if c.rekeyWinCount > 64 {
			return NewProtocolError("ERR_REKEY_FLOOD", "Excessive MSG_REKEY rate from peer")
		}
		reqPeer := plaintext[0] == 1
		if err := c.recvCipher.Ratchet(); err != nil {
			return err
		}
		c.recvEpoch.Store(int32(c.recvCipher.Epoch))
		if reqPeer {
			_ = c.performSendRekey(false)
		}
	default:
		return NewProtocolError("ERR_UNKNOWN_FRAME", fmt.Sprintf("Unhandled open frame type 0x%02x", frameType))
	}
	return nil
}

func (c *TunnelConn) enqueuePlaintext(data []byte) {
	c.rxMu.Lock()
	for c.rxBuf.Len() >= maxTunnelRXBuffer && !c.closed && c.rxErr == nil {
		c.rxCond.Wait()
	}
	if !c.closed && c.rxErr == nil {
		c.rxBuf.Write(data)
		c.rxCond.Broadcast()
	}
	c.rxMu.Unlock()
}

func (c *TunnelConn) buildChaffLocked(minPad, maxPad int) ([]byte, error) {
	padLen := randIntRange(minPad, maxPad+1)
	chaff := make([]byte, 1+padLen)
	chaff[0] = byte(padLen)
	copy(chaff[1:], randomBytes(padLen))
	return c.sendCipher.EncryptFrame(MsgDataPad, chaff)
}

func (c *TunnelConn) performSendRekey(requestPeerUpdate bool) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.localEOFSent || c.sendCipher == nil {
		return nil
	}
	var flag byte
	if requestPeerUpdate {
		flag = 1
	}
	var out []byte
	if c.maxSmallPad > 0 {
		chaffRaw, err := c.buildChaffLocked(8, 64)
		if err != nil {
			return err
		}
		out = append(out, chaffRaw...)
	}
	rekeyRaw, err := c.sendCipher.EncryptFrame(MsgRekey, []byte{flag})
	if err != nil {
		return err
	}
	out = append(out, rekeyRaw...)
	if err := c.writeRawTracked(out); err != nil {
		return err
	}
	if err := c.sendCipher.Ratchet(); err != nil {
		return err
	}
	c.sendEpoch.Store(int32(c.sendCipher.Epoch))
	c.bytesSinceRekey = 0
	return nil
}

func (c *TunnelConn) Rekey() error {
	if err := c.Handshake(context.Background()); err != nil {
		return err
	}
	return c.performSendRekey(true)
}

func (c *TunnelConn) SetKeepAliveInterval(d time.Duration) {
	c.kaMu.Lock()
	c.keepAlive = d
	c.kaMu.Unlock()
}

func (c *TunnelConn) scheduleDelayedPong() {
	c.kaMu.Lock()
	defer c.kaMu.Unlock()
	if c.pongDelayTm != nil {
		return
	}
	maxJitterMs := int((c.keepAliveWait / 4).Milliseconds())
	if maxJitterMs > 60 {
		maxJitterMs = 60
	}
	if maxJitterMs < 2 {
		maxJitterMs = 2
	}
	minJitterMs := 5
	if maxJitterMs-1 < minJitterMs {
		minJitterMs = maxJitterMs - 1
	}
	if minJitterMs < 1 {
		minJitterMs = 1
	}
	delayMs := minJitterMs
	if maxJitterMs > minJitterMs {
		delayMs = randIntRange(minJitterMs, maxJitterMs+1)
	}
	c.pongDelayTm = time.AfterFunc(time.Duration(delayMs)*time.Millisecond, func() {
		c.kaMu.Lock()
		c.pongDelayTm = nil
		c.kaMu.Unlock()

		c.sendMu.Lock()
		defer c.sendMu.Unlock()
		if c.localEOFSent || c.sendCipher == nil {
			return
		}
		pongPad := randomBytes(randIntRange(8, 97))
		raw, err := c.sendCipher.EncryptFrame(MsgPong, pongPad)
		if err == nil {
			_ = c.writeRawTracked(raw)
		}
	})
}

func (c *TunnelConn) startKeepAliveAndRekey() {
	if c.role == "client" && c.opts.RekeyInterval > 0 {
		go func() {
			ticker := time.NewTicker(c.opts.RekeyInterval)
			defer ticker.Stop()
			for {
				select {
				case <-c.kaStopCh:
					return
				case <-ticker.C:
					if err := c.performSendRekey(true); err != nil {
						c.abortWithError(err)
						return
					}
				}
			}
		}()
	}

	go func() {
		for {
			c.kaMu.Lock()
			baseKA := c.keepAlive
			c.kaMu.Unlock()
			if baseKA <= 0 {
				select {
				case <-c.kaStopCh:
					return
				case <-time.After(2 * time.Second):
					continue
				}
			}
			jittered := time.Duration(float64(baseKA) * (0.75 + float64(randIntRange(0, 501))/1000.0))
			if jittered < 10*time.Millisecond {
				jittered = 10 * time.Millisecond
			}
			timer := time.NewTimer(jittered)
			select {
			case <-c.kaStopCh:
				timer.Stop()
				return
			case <-timer.C:
			}

			c.kaMu.Lock()
			stillEnabled := c.keepAlive > 0
			c.kaMu.Unlock()
			if !stillEnabled {
				continue
			}

			idle := time.Since(time.Unix(0, c.lastActivity.Load()))
			if idle < time.Duration(float64(jittered)*0.75) {
				continue
			}

			// Drain stale pong signal before sending PING
			select {
			case <-c.pongCh:
			default:
			}

			c.sendMu.Lock()
			if c.localEOFSent || c.sendCipher == nil {
				c.sendMu.Unlock()
				return
			}
			pingPad := randomBytes(randIntRange(8, 97))
			pingRaw, err := c.sendCipher.EncryptFrame(MsgPing, pingPad)
			if err == nil {
				err = c.writeRawTracked(pingRaw)
			}
			c.sendMu.Unlock()
			if err != nil {
				c.abortWithError(err)
				return
			}

			pongTimer := time.NewTimer(c.keepAliveWait)
			select {
			case <-c.kaStopCh:
				pongTimer.Stop()
				return
			case <-c.pongCh:
				pongTimer.Stop()
			case <-pongTimer.C:
				c.abortWithError(NewProtocolError("ERR_KEEPALIVE_TIMEOUT", "Keepalive timeout"))
				return
			}
		}
	}()
}

// --- net.Conn Implementation ---

func (c *TunnelConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.Handshake(context.Background()); err != nil {
		return 0, err
	}

	c.rxMu.Lock()
	defer c.rxMu.Unlock()

	for c.rxBuf.Len() == 0 && !c.remoteEOF && c.rxErr == nil && !c.closed {
		if !c.rDeadline.IsZero() && !time.Now().Before(c.rDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		c.rxCond.Wait()
	}

	if c.rxBuf.Len() > 0 {
		n, _ := c.rxBuf.Read(p)
		c.rxCond.Broadcast()
		return n, nil
	}
	if c.rxErr != nil {
		return 0, c.rxErr
	}
	if c.remoteEOF || c.closed {
		return 0, io.EOF
	}
	return 0, io.EOF
}

func (c *TunnelConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.Handshake(context.Background()); err != nil {
		return 0, err
	}

	c.sendMu.Lock()
	defer c.sendMu.Unlock()

	if c.localEOFSent || c.sendCipher == nil {
		return 0, net.ErrClosed
	}

	written := 0
	for off := 0; off < len(p); off += MaxPlaintextSize {
		end := off + MaxPlaintextSize
		if end > len(p) {
			end = len(p)
		}
		slice := p[off:end]
		if err := c.sendDataSliceLocked(slice); err != nil {
			return written, err
		}
		written += len(slice)
	}
	return written, nil
}

func (c *TunnelConn) sendDataSliceLocked(slice []byte) error {
	frameType := MsgData
	body := slice

	if c.maxSmallPad > 0 {
		if len(slice) < smallFramePadThreshold {
			padLen := randIntRange(1, c.maxSmallPad+1)
			frameType = MsgDataPad
			padded := make([]byte, 1+len(slice)+padLen)
			padded[0] = byte(padLen)
			copy(padded[1:], slice)
			copy(padded[1+len(slice):], randomBytes(padLen))
			body = padded
		} else if len(slice) <= mtuFramePadThreshold {
			maxShift := c.maxSmallPad + 1
			if maxShift > 13 {
				maxShift = 13
			}
			delta := randIntRange(0, maxShift+1)
			if delta > 0 {
				padLen := delta - 1
				frameType = MsgDataPad
				padded := make([]byte, 1+len(slice)+padLen)
				padded[0] = byte(padLen)
				copy(padded[1:], slice)
				if padLen > 0 {
					copy(padded[1+len(slice):], randomBytes(padLen))
				}
				body = padded
			}
		}
	}

	rawFrame, err := c.sendCipher.EncryptFrame(frameType, body)
	if err != nil {
		return err
	}
	if err := c.writeRawTracked(rawFrame); err != nil {
		return err
	}

	c.bytesSinceRekey += int64(len(slice))
	if c.opts.RekeyAfterBytes > 0 && c.bytesSinceRekey >= c.opts.RekeyAfterBytes && !c.localEOFSent {
		var out []byte
		if c.maxSmallPad > 0 {
			chaff, err := c.buildChaffLocked(8, 64)
			if err != nil {
				return err
			}
			out = append(out, chaff...)
		}
		rekeyRaw, err := c.sendCipher.EncryptFrame(MsgRekey, []byte{1})
		if err != nil {
			return err
		}
		out = append(out, rekeyRaw...)
		if err := c.writeRawTracked(out); err != nil {
			return err
		}
		if err := c.sendCipher.Ratchet(); err != nil {
			return err
		}
		c.sendEpoch.Store(int32(c.sendCipher.Epoch))
		c.bytesSinceRekey = 0
	}
	return nil
}

func (c *TunnelConn) CloseWrite() error {
	if err := c.Handshake(context.Background()); err != nil {
		return err
	}
	c.sendMu.Lock()
	if c.localEOFSent || c.sendCipher == nil {
		c.sendMu.Unlock()
		return nil
	}
	c.localEOFSent = true
	var wire []byte
	if c.maxSmallPad > 0 {
		chaff, err := c.buildChaffLocked(8, 64)
		if err == nil {
			wire = append(wire, chaff...)
		}
	}
	eofRaw, err := c.sendCipher.EncryptFrame(MsgEOF, nil)
	if err != nil {
		c.sendMu.Unlock()
		return err
	}
	wire = append(wire, eofRaw...)
	werr := c.writeRawTracked(wire)
	c.sendMu.Unlock()

	c.maybeCloseRawTransport()
	return werr
}

func (c *TunnelConn) maybeCloseRawTransport() {
	c.sendMu.Lock()
	localDone := c.localEOFSent
	c.sendMu.Unlock()

	c.rxMu.Lock()
	remoteDone := c.remoteEOF
	c.rxMu.Unlock()

	if localDone && remoteDone {
		_ = closeWriteConn(c.rawConn)
	}
}

func (c *TunnelConn) abortWithError(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	c.finishHandshake(err)
	c.closeInternal(err)
}

func (c *TunnelConn) closeInternal(err error) {
	c.closeOnce.Do(func() {
		close(c.kaStopCh)
		c.kaMu.Lock()
		if c.pongDelayTm != nil {
			c.pongDelayTm.Stop()
			c.pongDelayTm = nil
		}
		c.kaMu.Unlock()

		c.stateMu.Lock()
		c.state = stateClosed
		c.zeroHandshakeSecretsLocked()
		c.stateMu.Unlock()

		c.parser.Stop()

		c.sendMu.Lock()
		if c.sendCipher != nil {
			c.sendCipher.Destroy()
			c.sendCipher = nil
		}
		c.sendMu.Unlock()

		c.rxMu.Lock()
		c.closed = true
		if err != nil && c.rxErr == nil {
			c.rxErr = err
		}
		if c.rDeadlineTm != nil {
			c.rDeadlineTm.Stop()
			c.rDeadlineTm = nil
		}
		c.rxCond.Broadcast()
		c.rxMu.Unlock()

		_ = c.rawConn.Close()
	})
}

func (c *TunnelConn) Close() error {
	// Best-effort send authenticated EOF if handshake is already open and not yet ended.
	select {
	case <-c.hsDone:
		if c.hsErr == nil {
			_ = c.CloseWrite()
		}
	default:
	}
	c.closeInternal(nil)
	return nil
}

func (c *TunnelConn) LocalAddr() net.Addr  { return c.rawConn.LocalAddr() }
func (c *TunnelConn) RemoteAddr() net.Addr { return c.rawConn.RemoteAddr() }

func (c *TunnelConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *TunnelConn) SetReadDeadline(t time.Time) error {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	c.rDeadline = t
	if c.rDeadlineTm != nil {
		c.rDeadlineTm.Stop()
		c.rDeadlineTm = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			c.rxCond.Broadcast()
		} else {
			c.rDeadlineTm = time.AfterFunc(d, func() {
				c.rxMu.Lock()
				c.rxCond.Broadcast()
				c.rxMu.Unlock()
			})
		}
	}
	return nil
}

func (c *TunnelConn) SetWriteDeadline(t time.Time) error {
	return c.rawConn.SetWriteDeadline(t)
}

// --- High-Level Client Dial & Server Listener ---

type DialOptions struct {
	Endpoint         string
	ParsedEndpoint   *Endpoint
	Key              *Identity
	ServerPublicKeys AuthorizedKeysMap
	AllowAnyServer   bool
	VerifyServer     func(spkiDER []byte, fingerprint string) bool
	TrafficPadding   *int
	HandshakeTimeout time.Duration
	KeepAlive        time.Duration
	TLSCA            string
	TLSServerName    string
	TLSInsecure      bool
}

func Dial(ctx context.Context, opts DialOptions) (*TunnelConn, error) {
	ep := opts.ParsedEndpoint
	if ep == nil {
		var err error
		ep, err = ParseEndpoint(opts.Endpoint, "127.0.0.1")
		if err != nil {
			return nil, err
		}
	}
	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, hsTimeout)
	defer cancel()

	rawConn, err := DialTransport(dialCtx, ep, TransportOptions{
		TLSCA:         opts.TLSCA,
		TLSServerName: opts.TLSServerName,
		TLSInsecure:   opts.TLSInsecure,
	})
	if err != nil {
		return nil, err
	}

	tc, err := NewTunnelConn(rawConn, TunnelOptions{
		Role:             "client",
		Key:              opts.Key,
		ServerPublicKeys: opts.ServerPublicKeys,
		AllowAnyServer:   opts.AllowAnyServer,
		VerifyServer:     opts.VerifyServer,
		TrafficPadding:   opts.TrafficPadding,
		HandshakeTimeout: hsTimeout,
		KeepAlive:        opts.KeepAlive,
	})
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	if err := tc.Handshake(dialCtx); err != nil {
		_ = tc.Close()
		return nil, err
	}
	return tc, nil
}

type ServerConfig struct {
	Listen                   string
	Key                      *Identity
	AuthorizedKeys           AuthorizedKeysMap
	AllowAnyClient           bool
	AuthorizeClient          func(spkiDER []byte, fingerprint string) (bool, string)
	AllowUnpinnedClientHello bool
	TrafficPadding           *int
	HandshakeTimeout         time.Duration
	KeepAlive                time.Duration
	TLSCert                  string
	TLSKey                   string
	Fallback                 string
	Protocol                 string
	WSPath                   string
	OnClientError            func(err error, remoteAddr net.Addr)
}

type TunnelServer struct {
	cfg         ServerConfig
	ep          *Endpoint
	rawListener net.Listener
	replayCache *ReplayCache
	Fingerprint string
	closeOnce   sync.Once
	closed      atomic.Bool
}

func ListenServer(cfg ServerConfig, onConn func(*TunnelConn)) (*TunnelServer, error) {
	if cfg.Key == nil {
		return nil, errors.New("ListenServer requires Key (*Identity)")
	}
	ep, err := ParseEndpoint(cfg.Listen, "")
	if err != nil {
		return nil, err
	}
	proto := cfg.Protocol
	if proto == "" {
		proto = ep.Protocol
	}
	if proto == "" {
		if cfg.TLSCert != "" || cfg.TLSKey != "" {
			proto = "tls"
		} else {
			proto = "tcp"
		}
	}
	wsPath := cfg.WSPath
	if wsPath == "" {
		wsPath = ep.WSPath
	}

	baseListener, err := ListenEndpointRaw(ep)
	if err != nil {
		return nil, err
	}

	listener := baseListener
	if proto == "tls" || proto == "wss" || cfg.TLSCert != "" || cfg.TLSKey != "" {
		if cfg.TLSCert == "" || cfg.TLSKey == "" {
			_ = baseListener.Close()
			return nil, errors.New("TLS/WSS server requires TLSCert and TLSKey")
		}
		tlsCfg, err := BuildServerTLSConfig(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			_ = baseListener.Close()
			return nil, err
		}
		listener = tls.NewListener(baseListener, tlsCfg)
	}

	if cfg.KeepAlive == 0 {
		cfg.KeepAlive = 30 * time.Second
	}

	srv := &TunnelServer{
		cfg:         cfg,
		ep:          ep,
		rawListener: listener,
		replayCache: NewReplayCache(0, 0),
		Fingerprint: cfg.Key.Fingerprint,
	}
	srv.ep.Protocol = proto
	srv.ep.WSPath = wsPath

	go srv.acceptLoop(proto, wsPath, onConn)
	return srv, nil
}

func (s *TunnelServer) acceptLoop(proto, wsPath string, onConn func(*TunnelConn)) {
	for {
		rawSock, err := s.rawListener.Accept()
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go func(sock net.Conn) {
			carrier, ok := AcceptCarrierUpgrade(sock, proto, wsPath, s.cfg.Fallback)
			if !ok {
				return
			}

			var probeFallbackFn func(net.Conn, []byte)
			if s.cfg.Fallback != "" {
				fb := s.cfg.Fallback
				probeFallbackFn = func(rc net.Conn, captured []byte) {
					HandleProbeFallback(rc, captured, fb)
				}
			}

			tc, err := NewTunnelConn(carrier, TunnelOptions{
				Role:                     "server",
				Key:                      s.cfg.Key,
				AuthorizedKeys:           s.cfg.AuthorizedKeys,
				AllowAnyClient:           s.cfg.AllowAnyClient,
				AuthorizeClient:          s.cfg.AuthorizeClient,
				AllowUnpinnedClientHello: s.cfg.AllowUnpinnedClientHello,
				ReplayCache:              s.replayCache,
				OnProbeFallback:          probeFallbackFn,
				TrafficPadding:           s.cfg.TrafficPadding,
				HandshakeTimeout:         s.cfg.HandshakeTimeout,
				KeepAlive:                s.cfg.KeepAlive,
			})
			if err != nil {
				_ = carrier.Close()
				return
			}

			if err := tc.Handshake(context.Background()); err != nil {
				if s.cfg.OnClientError != nil && !HasErrorCode(err, "ERR_HANDSHAKE_AUTH") {
					s.cfg.OnClientError(err, carrier.RemoteAddr())
				} else if s.cfg.OnClientError != nil && s.cfg.Fallback == "" {
					s.cfg.OnClientError(err, carrier.RemoteAddr())
				}
				return
			}
			if onConn != nil {
				onConn(tc)
			}
		}(rawSock)
	}
}

func (s *TunnelServer) Addr() net.Addr {
	return s.rawListener.Addr()
}

func (s *TunnelServer) EndpointString() string {
	return FormatNetAddr(s.rawListener.Addr(), s.ep.Protocol, s.ep.WSPath)
}

func (s *TunnelServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		err = s.rawListener.Close()
		if s.ep.Path != "" && !isWindowsNamedPipePath(s.ep.Path) {
			_ = PrepareUnixSocketPath(s.ep.Path)
		}
	})
	return err
}

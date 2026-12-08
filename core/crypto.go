package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	ProtocolID = "socket-tunnel-v2.1"

	MsgClientHello byte = 0x01
	MsgServerHello byte = 0x02
	MsgClientAuth  byte = 0x03
	MsgServerReady byte = 0x04
	MsgData        byte = 0x10
	MsgEOF         byte = 0x11
	MsgPing        byte = 0x12
	MsgPong        byte = 0x13
	MsgRekey       byte = 0x14
	MsgDataPad     byte = 0x15

	FrameHeaderSize    = 5
	AEADTagSize        = 16
	NonceSize          = 12
	HandshakeNonceSize = 16
	X25519RawSize      = 32
	Ed25519SPKISize    = 44
	Ed25519SigSize     = 64

	MaxKeySlots            = 8
	SHSeedSize             = 32
	CHTimestampSize        = 8
	CHSlotPlainSize        = 1 + 2 + SHSeedSize               // 35B
	CHSlotWireSize         = CHSlotPlainSize + AEADTagSize    // 51B
	SHHdrWireSize          = 2 + AEADTagSize                  // 18B
	DefaultMaxClockSkewSec = 120

	ClientHelloMinSize = CHTimestampSize + X25519RawSize               // 40B
	InnerAuthSize      = Ed25519SPKISize + Ed25519SigSize              // 108B
	ServerHelloMinSize = X25519RawSize + InnerAuthSize + AEADTagSize   // 156B
	ClientAuthMinSize  = InnerAuthSize + AEADTagSize                   // 124B
	ServerReadyMinSize = AEADTagSize                                   // 16B
	MaxHandshakePad    = 256

	ClientHelloMaxSize = ClientHelloMinSize + MaxHandshakePad
	ServerHelloMaxSize = ServerHelloMinSize + MaxHandshakePad
	ClientAuthMaxSize  = ClientAuthMinSize + MaxHandshakePad
	ServerReadyMaxSize = ServerReadyMinSize + MaxHandshakePad

	CHBodyMinEncSize = ClientHelloMinSize + AEADTagSize // 56B
	CHBodyMaxEncSize = ClientHelloMaxSize + AEADTagSize // 312B
	SHBodyMinEncSize = ServerHelloMinSize + AEADTagSize // 172B
	SHBodyMaxEncSize = ServerHelloMaxSize + AEADTagSize // 428B

	MaxPlaintextSize       = 65536
	MaxDataFrameSize       = MaxPlaintextSize + AEADTagSize
	MaxPaddedDataFrameSize = 1 + MaxPlaintextSize + 255 + AEADTagSize
	MaxControlFrameSize    = 128 + AEADTagSize
	RekeyFrameSize         = 1 + AEADTagSize

	maxSeq uint64 = 0xffff_ffff_ffff_fffe
)

var (
	serverSigContext     = []byte("socket-tunnel-v2.1/server-sig:")
	clientSigContext     = []byte("socket-tunnel-v2.1/client-sig:")
	UnpinnedHandshakeKey = func() []byte {
		sum := sha256.Sum256([]byte("socket-tunnel-v2.1/unpinned-discovery-key"))
		return sum[:]
	}()
)

type ProtocolError struct {
	Code    string
	Message string
}

func (e *ProtocolError) Error() string {
	return e.Message
}

func NewProtocolError(code, msg string) *ProtocolError {
	return &ProtocolError{Code: code, Message: msg}
}

func HasErrorCode(err error, code string) bool {
	var pe *ProtocolError
	if errors.As(err, &pe) {
		return pe.Code == code
	}
	return false
}

func randIntRange(minVal, maxExclusive int) int {
	if maxExclusive <= minVal+1 {
		return minVal
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxExclusive-minVal)))
	if err != nil {
		return minVal
	}
	return minVal + int(n.Int64())
}

func randomBytes(n int) []byte {
	if n <= 0 {
		return nil
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failure: %v", err))
	}
	return b
}

// ReplayCache provides an O(1) sliding-window anti-replay filter for CLIENT_HELLO salts.
type ReplayCache struct {
	mu           sync.Mutex
	window       time.Duration
	maxPerGen    int
	current      map[[HandshakeNonceSize]byte]struct{}
	previous     map[[HandshakeNonceSize]byte]struct{}
	lastRotation time.Time
}

func NewReplayCache(window time.Duration, maxEntriesPerGen int) *ReplayCache {
	if window < 5*time.Second {
		window = time.Duration(DefaultMaxClockSkewSec*2) * time.Second
	}
	if maxEntriesPerGen < 1024 {
		maxEntriesPerGen = 100_000
	}
	return &ReplayCache{
		window:       window,
		maxPerGen:    maxEntriesPerGen,
		current:      make(map[[HandshakeNonceSize]byte]struct{}),
		previous:     make(map[[HandshakeNonceSize]byte]struct{}),
		lastRotation: time.Now(),
	}
}

func (r *ReplayCache) CheckAndRecord(salt []byte, now time.Time) bool {
	if len(salt) != HandshakeNonceSize {
		return false
	}
	var key [HandshakeNonceSize]byte
	copy(key[:], salt)

	r.mu.Lock()
	defer r.mu.Unlock()

	elapsed := now.Sub(r.lastRotation)
	if elapsed >= r.window {
		if elapsed >= r.window*2 {
			r.previous = make(map[[HandshakeNonceSize]byte]struct{})
			r.current = make(map[[HandshakeNonceSize]byte]struct{})
		} else {
			r.previous = r.current
			r.current = make(map[[HandshakeNonceSize]byte]struct{})
		}
		r.lastRotation = now
	} else if len(r.current) >= r.maxPerGen {
		r.previous = r.current
		r.current = make(map[[HandshakeNonceSize]byte]struct{})
		r.lastRotation = now
	}

	if _, ok := r.current[key]; ok {
		return false
	}
	if _, ok := r.previous[key]; ok {
		return false
	}
	r.current[key] = struct{}{}
	return true
}

var DefaultServerReplayCache = NewReplayCache(0, 0)

// Identity & PublicKeyEntry represent Ed25519 tunnel identities compatible with SealPipe JS.
type Identity struct {
	PrivateKey    ed25519.PrivateKey
	PublicKey     ed25519.PublicKey
	SPKIDER       []byte
	PrivateKeyPEM string
	PublicKeyLine string
	Fingerprint   string
	Comment       string
}

type PublicKeyEntry struct {
	PublicKey   ed25519.PublicKey
	SPKIDER     []byte
	Fingerprint string
	Comment     string
}

type AuthorizedKeysMap map[string]*PublicKeyEntry

func ComputeFingerprint(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func GenerateIdentity(comment string) (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: pkcs8DER,
	}))

	cleanComment := strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(comment))), " ")
	b64 := base64.StdEncoding.EncodeToString(spkiDER)
	pubLine := "ed25519 " + b64
	if cleanComment != "" {
		pubLine += " " + cleanComment
	}

	return &Identity{
		PrivateKey:    priv,
		PublicKey:     pub,
		SPKIDER:       spkiDER,
		PrivateKeyPEM: privPEM,
		PublicKeyLine: pubLine,
		Fingerprint:   ComputeFingerprint(spkiDER),
		Comment:       cleanComment,
	}, nil
}

func LoadPrivateKey(spec string) (*Identity, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, NewProtocolError("ERR_INVALID_KEY", "Empty private key specification")
	}
	var raw []byte
	if strings.Contains(trimmed, "-----BEGIN ") {
		raw = []byte(trimmed)
	} else {
		var err error
		raw, err = os.ReadFile(trimmed)
		if err != nil {
			return nil, err
		}
	}
	return ParsePrivateKeyPEM(raw)
}

func ParsePrivateKeyPEM(pemBytes []byte) (*Identity, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, NewProtocolError("ERR_INVALID_KEY", "Failed to decode PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, NewProtocolError("ERR_INVALID_KEY", fmt.Sprintf("Invalid PKCS#8 private key: %v", err))
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, NewProtocolError("ERR_INVALID_KEY_TYPE", fmt.Sprintf("Expected ed25519 private key, got %T", parsed))
	}
	pub := priv.Public().(ed25519.PublicKey)
	spkiDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &Identity{
		PrivateKey:    priv,
		PublicKey:     pub,
		SPKIDER:       spkiDER,
		PrivateKeyPEM: string(pemBytes),
		PublicKeyLine: "ed25519 " + base64.StdEncoding.EncodeToString(spkiDER),
		Fingerprint:   ComputeFingerprint(spkiDER),
	}, nil
}

func ImportEd25519PublicKeyDER(der []byte) (ed25519.PublicKey, []byte, error) {
	if len(der) != Ed25519SPKISize {
		return nil, nil, NewProtocolError("ERR_HANDSHAKE_KEY", "Invalid Ed25519 public key length")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, nil, NewProtocolError("ERR_HANDSHAKE_KEY", "Malformed Ed25519 SPKI key")
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, nil, NewProtocolError("ERR_HANDSHAKE_KEY", "Unexpected public key algorithm (expected ed25519)")
	}
	canonical, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, nil, NewProtocolError("ERR_HANDSHAKE_KEY", "Non-canonical Ed25519 SPKI DER")
	}
	return pub, canonical, nil
}

func ParsePublicKey(rawInput string) (*PublicKeyEntry, error) {
	text := strings.TrimSpace(rawInput)
	if text == "" {
		return nil, NewProtocolError("ERR_INVALID_KEY", "Empty public key")
	}

	if strings.HasPrefix(text, "-----BEGIN PUBLIC KEY-----") {
		block, _ := pem.Decode([]byte(text))
		if block == nil {
			return nil, NewProtocolError("ERR_INVALID_KEY", "Malformed PEM public key")
		}
		pub, canonical, err := ImportEd25519PublicKeyDER(block.Bytes)
		if err != nil {
			return nil, err
		}
		return &PublicKeyEntry{
			PublicKey:   pub,
			SPKIDER:     canonical,
			Fingerprint: ComputeFingerprint(canonical),
		}, nil
	}

	fields := strings.Fields(text)
	if len(fields) < 2 || fields[0] != "ed25519" {
		return nil, NewProtocolError("ERR_INVALID_KEY", `Invalid public key format (expected "ed25519 <base64> [comment]" or PEM)`)
	}
	der, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		der, err = base64.RawStdEncoding.DecodeString(fields[1])
		if err != nil {
			return nil, NewProtocolError("ERR_INVALID_KEY", "Invalid base64 in ed25519 public key")
		}
	}
	pub, canonical, err := ImportEd25519PublicKeyDER(der)
	if err != nil {
		return nil, err
	}
	comment := ""
	if len(fields) > 2 {
		comment = strings.Join(fields[2:], " ")
	}
	return &PublicKeyEntry{
		PublicKey:   pub,
		SPKIDER:     canonical,
		Fingerprint: ComputeFingerprint(canonical),
		Comment:     comment,
	}, nil
}

func ParsePublicKeyDER(der []byte, comment string) (*PublicKeyEntry, error) {
	pub, canonical, err := ImportEd25519PublicKeyDER(der)
	if err != nil {
		return nil, err
	}
	return &PublicKeyEntry{
		PublicKey:   pub,
		SPKIDER:     canonical,
		Fingerprint: ComputeFingerprint(canonical),
		Comment:     comment,
	}, nil
}

func ParseAuthorizedKeys(content string) (AuthorizedKeysMap, error) {
	trimmed := strings.TrimSpace(content)
	out := make(AuthorizedKeysMap)
	if trimmed == "" {
		return out, nil
	}
	if strings.HasPrefix(trimmed, "-----BEGIN PUBLIC KEY-----") {
		entry, err := ParsePublicKey(trimmed)
		if err != nil {
			return nil, err
		}
		out[hex.EncodeToString(entry.SPKIDER)] = entry
		return out, nil
	}
	for _, rawLine := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		entry, err := ParsePublicKey(line)
		if err != nil {
			return nil, err
		}
		out[hex.EncodeToString(entry.SPKIDER)] = entry
	}
	return out, nil
}

func LoadAuthorizedKeys(specs ...string) (AuthorizedKeysMap, error) {
	merged := make(AuthorizedKeysMap)
	for _, spec := range specs {
		trimmed := strings.TrimSpace(spec)
		if trimmed == "" {
			continue
		}
		content := trimmed
		if !strings.Contains(trimmed, "BEGIN ") && !strings.HasPrefix(trimmed, "ed25519 ") && !strings.Contains(trimmed, "\n") {
			data, err := os.ReadFile(trimmed)
			if err != nil {
				return nil, err
			}
			content = string(data)
		}
		parsed, err := ParseAuthorizedKeys(content)
		if err != nil {
			return nil, err
		}
		for k, v := range parsed {
			merged[k] = v
		}
	}
	return merged, nil
}

func (m AuthorizedKeysMap) Clone() AuthorizedKeysMap {
	if m == nil {
		return nil
	}
	cp := make(AuthorizedKeysMap, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

func (m AuthorizedKeysMap) Entries() []*PublicKeyEntry {
	out := make([]*PublicKeyEntry, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// Ephemeral X25519 key agreement.
type EphemeralKeys struct {
	PrivateKey   *ecdh.PrivateKey
	PublicKeyRaw []byte
}

func GenerateEphemeralKeys() (*EphemeralKeys, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &EphemeralKeys{
		PrivateKey:   priv,
		PublicKeyRaw: priv.PublicKey().Bytes(),
	}, nil
}

func ComputeSharedSecret(priv *ecdh.PrivateKey, peerRaw32 []byte) ([]byte, error) {
	if len(peerRaw32) != X25519RawSize {
		return nil, NewProtocolError("ERR_HANDSHAKE_KEY", "Invalid raw X25519 key length")
	}
	peerPub, err := ecdh.X25519().NewPublicKey(peerRaw32)
	if err != nil {
		return nil, NewProtocolError("ERR_HANDSHAKE_KEY", "Malformed X25519 public key")
	}
	secret, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, NewProtocolError("ERR_ECDH_FAILED", "ECDH key agreement failed")
	}
	return secret, nil
}

// Ed25519 domain-separated transcript signing and verification.
func SignServerTranscript(th1, serverSPKIDER []byte, priv ed25519.PrivateKey) []byte {
	msg := make([]byte, 0, len(serverSigContext)+len(th1)+len(serverSPKIDER))
	msg = append(msg, serverSigContext...)
	msg = append(msg, th1...)
	msg = append(msg, serverSPKIDER...)
	return ed25519.Sign(priv, msg)
}

func VerifyServerTranscript(th1, serverSPKIDER, sig []byte, pub ed25519.PublicKey) bool {
	if len(sig) != Ed25519SigSize || len(pub) != ed25519.PublicKeySize {
		return false
	}
	msg := make([]byte, 0, len(serverSigContext)+len(th1)+len(serverSPKIDER))
	msg = append(msg, serverSigContext...)
	msg = append(msg, th1...)
	msg = append(msg, serverSPKIDER...)
	return ed25519.Verify(pub, msg, sig)
}

func SignClientTranscript(th2, clientSPKIDER []byte, priv ed25519.PrivateKey) []byte {
	msg := make([]byte, 0, len(clientSigContext)+len(th2)+len(clientSPKIDER))
	msg = append(msg, clientSigContext...)
	msg = append(msg, th2...)
	msg = append(msg, clientSPKIDER...)
	return ed25519.Sign(priv, msg)
}

func VerifyClientTranscript(th2, clientSPKIDER, sig []byte, pub ed25519.PublicKey) bool {
	if len(sig) != Ed25519SigSize || len(pub) != ed25519.PublicKeySize {
		return false
	}
	msg := make([]byte, 0, len(clientSigContext)+len(th2)+len(clientSPKIDER))
	msg = append(msg, clientSigContext...)
	msg = append(msg, th2...)
	msg = append(msg, clientSPKIDER...)
	return ed25519.Verify(pub, msg, sig)
}

// Transcript maintains length-prefixed SHA-256 handshake state.
type Transcript struct {
	buf []byte
}

func NewTranscript() *Transcript {
	t := &Transcript{buf: make([]byte, 0, 1024)}
	t.Update([]byte(ProtocolID))
	return t
}

func (t *Transcript) Update(b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	t.buf = append(t.buf, lenBuf[:]...)
	t.buf = append(t.buf, b...)
}

func (t *Transcript) Digest() []byte {
	sum := sha256.Sum256(t.buf)
	return sum[:]
}

func (t *Transcript) Clear() {
	for i := range t.buf {
		t.buf[i] = 0
	}
	t.buf = nil
}

// RFC 5869 HKDF-Extract + HKDF-Expand using SHA-256 (exact match to Node crypto.hkdfSync('sha256', ...)).
func hkdfDerive(secret, salt []byte, info string, length int) []byte {
	effectiveSalt := salt
	if len(effectiveSalt) == 0 {
		var zeroSalt [sha256.Size]byte
		effectiveSalt = zeroSalt[:]
	}
	extractor := hmac.New(sha256.New, effectiveSalt)
	extractor.Write(secret)
	prk := extractor.Sum(nil)

	infoBytes := []byte(info)
	out := make([]byte, 0, ((length+sha256.Size-1)/sha256.Size)*sha256.Size)
	var prev []byte
	var counter byte = 1
	for len(out) < length {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(infoBytes)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
		counter++
	}
	for i := range prk {
		prk[i] = 0
	}
	return out[:length]
}

func aes256GCMEncrypt(key, iv12, aad, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(plaintext)+AEADTagSize)
	return gcm.Seal(out, iv12, plaintext, aad), nil
}

func aes256GCMDecrypt(key, iv12, aad, payload []byte) ([]byte, error) {
	if len(payload) < AEADTagSize {
		return nil, NewProtocolError("ERR_DECRYPT_FAILED", "AEAD frame too short")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, iv12, payload, aad)
	if err != nil {
		return nil, NewProtocolError("ERR_DECRYPT_FAILED", "AEAD authentication failed")
	}
	return plain, nil
}

type EncodedClientHello struct {
	WireFrame    []byte
	CSalt        []byte
	SHSeed       []byte
	TimestampBuf []byte
	TimestampSec uint64
	Pad          []byte
}

type DecodedClientHello struct {
	CSalt        []byte
	SHSeed       []byte
	TimestampBuf []byte
	TimestampSec uint64
	CEphRaw      []byte
	Pad          []byte
}

func EncodeClientHelloFrame(serverSecrets [][]byte, clientEphRaw []byte, timestampSec uint64) (*EncodedClientHello, error) {
	if len(serverSecrets) < 1 || len(serverSecrets) > MaxKeySlots {
		return nil, NewProtocolError("ERR_INVALID_KEY", fmt.Sprintf("CLIENT_HELLO requires 1..%d candidate server keys", MaxKeySlots))
	}
	if len(clientEphRaw) != X25519RawSize {
		return nil, NewProtocolError("ERR_HANDSHAKE_KEY", "Invalid client X25519 raw key size")
	}

	cSalt := randomBytes(HandshakeNonceSize)
	shSeed := randomBytes(SHSeedSize)
	pad := randomBytes(randIntRange(16, MaxHandshakePad-16))

	tsBuf := make([]byte, CHTimestampSize)
	binary.BigEndian.PutUint64(tsBuf, timestampSec)

	plainBody := make([]byte, 0, CHTimestampSize+X25519RawSize+len(pad))
	plainBody = append(plainBody, tsBuf...)
	plainBody = append(plainBody, clientEphRaw...)
	plainBody = append(plainBody, pad...)

	bodyKey := hkdfDerive(shSeed, cSalt, "socket-tunnel-v2.1/ch-body/key", 32)
	bodyIV := hkdfDerive(shSeed, cSalt, "socket-tunnel-v2.1/ch-body/iv", NonceSize)
	encBody, err := aes256GCMEncrypt(bodyKey, bodyIV, cSalt, plainBody)
	if err != nil {
		return nil, err
	}

	slotCount := len(serverSecrets)
	var slotPlain [CHSlotPlainSize]byte
	slotPlain[0] = byte(slotCount)
	binary.BigEndian.PutUint16(slotPlain[1:3], uint16(len(encBody)))
	copy(slotPlain[3:], shSeed)

	totalLen := HandshakeNonceSize + slotCount*CHSlotWireSize + len(encBody)
	wire := make([]byte, 0, totalLen)
	wire = append(wire, cSalt...)
	for _, secret := range serverSecrets {
		slotKey := hkdfDerive(secret, cSalt, "socket-tunnel-v2.1/ch-slot/key", 32)
		slotIV := hkdfDerive(secret, cSalt, "socket-tunnel-v2.1/ch-slot/iv", NonceSize)
		encSlot, err := aes256GCMEncrypt(slotKey, slotIV, cSalt, slotPlain[:])
		if err != nil {
			return nil, err
		}
		wire = append(wire, encSlot...)
	}
	wire = append(wire, encBody...)

	return &EncodedClientHello{
		WireFrame:    wire,
		CSalt:        cSalt,
		SHSeed:       shSeed,
		TimestampBuf: tsBuf,
		TimestampSec: timestampSec,
		Pad:          pad,
	}, nil
}

type matchedCHSlot struct {
	slotCount  int
	bodyEncLen int
	shSeed     []byte
}

func tryDecryptClientHelloSlot(serverSecrets [][]byte, cSalt []byte, slotIdx int, encSlot []byte) *matchedCHSlot {
	for _, secret := range serverSecrets {
		slotKey := hkdfDerive(secret, cSalt, "socket-tunnel-v2.1/ch-slot/key", 32)
		slotIV := hkdfDerive(secret, cSalt, "socket-tunnel-v2.1/ch-slot/iv", NonceSize)
		plain, err := aes256GCMDecrypt(slotKey, slotIV, cSalt, encSlot)
		if err != nil || len(plain) != CHSlotPlainSize {
			continue
		}
		slotCount := int(plain[0])
		bodyEncLen := int(binary.BigEndian.Uint16(plain[1:3]))
		if slotCount < 1 || slotCount > MaxKeySlots || slotIdx >= slotCount ||
			bodyEncLen < CHBodyMinEncSize || bodyEncLen > CHBodyMaxEncSize {
			continue
		}
		seedCopy := make([]byte, SHSeedSize)
		copy(seedCopy, plain[3:35])
		return &matchedCHSlot{
			slotCount:  slotCount,
			bodyEncLen: bodyEncLen,
			shSeed:     seedCopy,
		}
	}
	return nil
}

func decryptClientHelloBody(shSeed, cSalt, encBody []byte) (*DecodedClientHello, error) {
	bodyKey := hkdfDerive(shSeed, cSalt, "socket-tunnel-v2.1/ch-body/key", 32)
	bodyIV := hkdfDerive(shSeed, cSalt, "socket-tunnel-v2.1/ch-body/iv", NonceSize)
	plainBody, err := aes256GCMDecrypt(bodyKey, bodyIV, cSalt, encBody)
	if err != nil {
		return nil, err
	}
	if len(plainBody) < ClientHelloMinSize || len(plainBody) > ClientHelloMaxSize {
		return nil, NewProtocolError("ERR_HANDSHAKE_FORMAT", "Invalid CLIENT_HELLO body length")
	}
	tsBuf := append([]byte(nil), plainBody[:CHTimestampSize]...)
	tsSec := binary.BigEndian.Uint64(tsBuf)
	cEph := append([]byte(nil), plainBody[CHTimestampSize:CHTimestampSize+X25519RawSize]...)
	pad := append([]byte(nil), plainBody[CHTimestampSize+X25519RawSize:]...)
	return &DecodedClientHello{
		CSalt:        append([]byte(nil), cSalt...),
		SHSeed:       append([]byte(nil), shSeed...),
		TimestampBuf: tsBuf,
		TimestampSec: tsSec,
		CEphRaw:      cEph,
		Pad:          pad,
	}, nil
}

func EncodeServerHelloFrame(shSeed, body, sSalt []byte) ([]byte, error) {
	if len(sSalt) == 0 {
		sSalt = randomBytes(HandshakeNonceSize)
	}
	bodyKey := hkdfDerive(shSeed, sSalt, "socket-tunnel-v2.1/sh-body/key", 32)
	bodyIV := hkdfDerive(shSeed, sSalt, "socket-tunnel-v2.1/sh-body/iv", NonceSize)
	encBody, err := aes256GCMEncrypt(bodyKey, bodyIV, sSalt, body)
	if err != nil {
		return nil, err
	}

	var lenPlain [2]byte
	binary.BigEndian.PutUint16(lenPlain[:], uint16(len(encBody)))
	hdrKey := hkdfDerive(shSeed, sSalt, "socket-tunnel-v2.1/sh-hdr/key", 32)
	hdrIV := hkdfDerive(shSeed, sSalt, "socket-tunnel-v2.1/sh-hdr/iv", NonceSize)
	encHdr, err := aes256GCMEncrypt(hdrKey, hdrIV, sSalt, lenPlain[:])
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, HandshakeNonceSize+SHHdrWireSize+len(encBody))
	out = append(out, sSalt...)
	out = append(out, encHdr...)
	out = append(out, encBody...)
	return out, nil
}

func decryptServerHelloHeader(shSeed, sSalt, encHdr18 []byte) (int, error) {
	hdrKey := hkdfDerive(shSeed, sSalt, "socket-tunnel-v2.1/sh-hdr/key", 32)
	hdrIV := hkdfDerive(shSeed, sSalt, "socket-tunnel-v2.1/sh-hdr/iv", NonceSize)
	plain, err := aes256GCMDecrypt(hdrKey, hdrIV, sSalt, encHdr18)
	if err != nil {
		return 0, err
	}
	if len(plain) != 2 {
		return 0, NewProtocolError("ERR_HANDSHAKE_FORMAT", "Malformed SERVER_HELLO header")
	}
	return int(binary.BigEndian.Uint16(plain)), nil
}

func decryptServerHelloBody(shSeed, sSalt, encBody []byte) ([]byte, error) {
	bodyKey := hkdfDerive(shSeed, sSalt, "socket-tunnel-v2.1/sh-body/key", 32)
	bodyIV := hkdfDerive(shSeed, sSalt, "socket-tunnel-v2.1/sh-body/iv", NonceSize)
	return aes256GCMDecrypt(bodyKey, bodyIV, sSalt, encBody)
}

// CipherState implements directional AES-256-GCM AEAD + continuous AES-256-CTR header encryption.
type CipherState struct {
	key       []byte
	ivSalt    []byte
	hdrKey    []byte
	hdrIV     []byte
	aead      cipher.AEAD
	hdrStream cipher.Stream
	seq       uint64
	Epoch     int
}

func NewCipherState(key, ivSalt, hdrKey, hdrIV []byte) (*CipherState, error) {
	if len(hdrKey) == 0 {
		hdrKey = hkdfDerive(key, ivSalt, "socket-tunnel-v2.1/default/hdr-key", 32)
	}
	if len(hdrIV) == 0 {
		hdrIV = hkdfDerive(key, ivSalt, "socket-tunnel-v2.1/default/hdr-iv", 16)
	}
	cs := &CipherState{
		key:    append([]byte(nil), key...),
		ivSalt: append([]byte(nil), ivSalt...),
		hdrKey: append([]byte(nil), hdrKey...),
		hdrIV:  append([]byte(nil), hdrIV...),
	}
	if err := cs.initPrimitives(); err != nil {
		return nil, err
	}
	return cs, nil
}

func (c *CipherState) initPrimitives() error {
	aeadBlock, err := aes.NewCipher(c.key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(aeadBlock)
	if err != nil {
		return err
	}
	hdrBlock, err := aes.NewCipher(c.hdrKey)
	if err != nil {
		return err
	}
	c.aead = gcm
	c.hdrStream = cipher.NewCTR(hdrBlock, c.hdrIV)
	return nil
}

func DeriveCipherPair(sharedSecret, transcriptHash []byte, phase string) (c2s *CipherState, s2c *CipherState, err error) {
	c2sKey := hkdfDerive(sharedSecret, transcriptHash, fmt.Sprintf("socket-tunnel-v2.1/%s/c2s/key", phase), 32)
	c2sIV := hkdfDerive(sharedSecret, transcriptHash, fmt.Sprintf("socket-tunnel-v2.1/%s/c2s/iv", phase), NonceSize)
	c2sHdrKey := hkdfDerive(sharedSecret, transcriptHash, fmt.Sprintf("socket-tunnel-v2.1/%s/c2s/hdr-key", phase), 32)
	c2sHdrIV := hkdfDerive(sharedSecret, transcriptHash, fmt.Sprintf("socket-tunnel-v2.1/%s/c2s/hdr-iv", phase), 16)

	s2cKey := hkdfDerive(sharedSecret, transcriptHash, fmt.Sprintf("socket-tunnel-v2.1/%s/s2c/key", phase), 32)
	s2cIV := hkdfDerive(sharedSecret, transcriptHash, fmt.Sprintf("socket-tunnel-v2.1/%s/s2c/iv", phase), NonceSize)
	s2cHdrKey := hkdfDerive(sharedSecret, transcriptHash, fmt.Sprintf("socket-tunnel-v2.1/%s/s2c/hdr-key", phase), 32)
	s2cHdrIV := hkdfDerive(sharedSecret, transcriptHash, fmt.Sprintf("socket-tunnel-v2.1/%s/s2c/hdr-iv", phase), 16)

	c2s, err = NewCipherState(c2sKey, c2sIV, c2sHdrKey, c2sHdrIV)
	if err != nil {
		return nil, nil, err
	}
	s2c, err = NewCipherState(s2cKey, s2cIV, s2cHdrKey, s2cHdrIV)
	if err != nil {
		return nil, nil, err
	}
	return c2s, s2c, nil
}

func (c *CipherState) Ratchet() error {
	nextKey := hkdfDerive(c.key, c.ivSalt, "socket-tunnel-v2.1/rekey/key", 32)
	nextIV := hkdfDerive(c.key, c.ivSalt, "socket-tunnel-v2.1/rekey/iv", NonceSize)
	nextHdrKey := hkdfDerive(c.hdrKey, c.ivSalt, "socket-tunnel-v2.1/rekey/hdr-key", 32)
	nextHdrIV := hkdfDerive(c.hdrKey, c.ivSalt, "socket-tunnel-v2.1/rekey/hdr-iv", 16)

	c.Destroy()
	c.key = nextKey
	c.ivSalt = nextIV
	c.hdrKey = nextHdrKey
	c.hdrIV = nextHdrIV
	c.seq = 0
	c.Epoch++
	return c.initPrimitives()
}

func (c *CipherState) nextNonceAndAAD(frameType byte, payloadLen uint32) (nonce [NonceSize]byte, aad [13]byte, err error) {
	if c.seq >= maxSeq {
		return nonce, aad, NewProtocolError("ERR_SEQ_EXHAUSTED", "AEAD sequence number exhausted")
	}
	seq := c.seq
	c.seq++

	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)

	copy(nonce[:], c.ivSalt)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= seqBuf[i]
	}

	aad[0] = frameType
	binary.BigEndian.PutUint32(aad[1:5], payloadLen)
	copy(aad[5:13], seqBuf[:])
	return nonce, aad, nil
}

func (c *CipherState) EncryptHeader(frameType byte, payloadLen uint32) [FrameHeaderSize]byte {
	var plain [FrameHeaderSize]byte
	var enc [FrameHeaderSize]byte
	plain[0] = frameType
	binary.BigEndian.PutUint32(plain[1:5], payloadLen)
	c.hdrStream.XORKeyStream(enc[:], plain[:])
	return enc
}

func (c *CipherState) DecryptHeader(encHdr []byte) (frameType byte, payloadLen uint32) {
	var plain [FrameHeaderSize]byte
	c.hdrStream.XORKeyStream(plain[:], encHdr[:FrameHeaderSize])
	return plain[0], binary.BigEndian.Uint32(plain[1:5])
}

func (c *CipherState) Encrypt(frameType byte, plaintext []byte) ([]byte, error) {
	payloadLen := uint32(len(plaintext) + AEADTagSize)
	nonce, aad, err := c.nextNonceAndAAD(frameType, payloadLen)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, int(payloadLen))
	return c.aead.Seal(out, nonce[:], plaintext, aad[:]), nil
}

func (c *CipherState) EncryptFrame(frameType byte, plaintext []byte) ([]byte, error) {
	payloadLen := uint32(len(plaintext) + AEADTagSize)
	nonce, aad, err := c.nextNonceAndAAD(frameType, payloadLen)
	if err != nil {
		return nil, err
	}
	out := make([]byte, FrameHeaderSize, FrameHeaderSize+int(payloadLen))
	encHdr := c.EncryptHeader(frameType, payloadLen)
	copy(out[:FrameHeaderSize], encHdr[:])
	out = c.aead.Seal(out, nonce[:], plaintext, aad[:])
	return out, nil
}

func (c *CipherState) Decrypt(frameType byte, payload []byte) ([]byte, error) {
	if len(payload) < AEADTagSize {
		return nil, NewProtocolError("ERR_DECRYPT_FAILED", "Encrypted frame too short")
	}
	nonce, aad, err := c.nextNonceAndAAD(frameType, uint32(len(payload)))
	if err != nil {
		return nil, err
	}
	plain, err := c.aead.Open(nil, nonce[:], payload, aad[:])
	if err != nil {
		return nil, NewProtocolError("ERR_DECRYPT_FAILED", "AEAD authentication failed")
	}
	return plain, nil
}

func (c *CipherState) Destroy() {
	for i := range c.key {
		c.key[i] = 0
	}
	for i := range c.ivSalt {
		c.ivSalt[i] = 0
	}
	for i := range c.hdrKey {
		c.hdrKey[i] = 0
	}
	for i := range c.hdrIV {
		c.hdrIV[i] = 0
	}
}

func ConstantTimeEqual(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}

func DefaultMaxFrameSize(frameType byte) int {
	switch frameType {
	case MsgClientHello:
		return ClientHelloMaxSize
	case MsgServerHello:
		return ServerHelloMaxSize
	case MsgClientAuth:
		return ClientAuthMaxSize
	case MsgServerReady:
		return ServerReadyMaxSize
	case MsgData:
		return MaxDataFrameSize
	case MsgDataPad:
		return MaxPaddedDataFrameSize
	case MsgEOF:
		return AEADTagSize
	case MsgPing, MsgPong:
		return MaxControlFrameSize
	case MsgRekey:
		return RekeyFrameSize
	default:
		return -1
	}
}

// FrameParser incrementally parses v2.1 CLIENT_HELLO, SERVER_HELLO, and post-hello encrypted frames.
type FrameHandler func(frameType byte, payload []byte, hello *DecodedClientHello, salt []byte) error

type FrameParser struct {
	mu            sync.Mutex
	buf           bytes.Buffer
	onFrame       FrameHandler
	maxPayloadFn  func(byte) int
	stopped       bool
	mode          string // "plain", "client-hello", "server-hello", "cipher"
	cipherState   *CipherState
	hasPendingHdr bool
	pendingType   byte
	pendingLen    int

	chSecrets      [][]byte
	chCheckedSlots int
	chMatched      *chMatchedState

	shSeed    []byte
	shPending *shPendingState
}

type chMatchedState struct {
	cSalt        []byte
	shSeed       []byte
	prefixLen    int
	bodyEncLen   int
	totalWireLen int
}

type shPendingState struct {
	sSalt      []byte
	bodyEncLen int
}

func NewFrameParser(onFrame FrameHandler, maxPayloadFn func(byte) int) *FrameParser {
	if maxPayloadFn == nil {
		maxPayloadFn = DefaultMaxFrameSize
	}
	return &FrameParser{
		onFrame:      onFrame,
		maxPayloadFn: maxPayloadFn,
		mode:         "plain",
	}
}

func (p *FrameParser) HasMatchedClientHello() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.chMatched != nil
}

func (p *FrameParser) SetClientHelloSecrets(secrets [][]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = "client-hello"
	p.chSecrets = secrets
	p.chCheckedSlots = 0
	p.chMatched = nil
}

func (p *FrameParser) SetServerHelloSeed(shSeed []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = "server-hello"
	p.shSeed = append([]byte(nil), shSeed...)
	p.shPending = nil
}

func (p *FrameParser) SetCipher(cs *CipherState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = "cipher"
	p.cipherState = cs
	p.chSecrets = nil
	p.chMatched = nil
	for i := range p.shSeed {
		p.shSeed[i] = 0
	}
	p.shSeed = nil
	p.shPending = nil
}

func (p *FrameParser) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopLocked()
}

func (p *FrameParser) stopLocked() {
	p.stopped = true
	p.buf.Reset()
	p.cipherState = nil
	p.chSecrets = nil
	p.chMatched = nil
	for i := range p.shSeed {
		p.shSeed[i] = 0
	}
	p.shSeed = nil
	p.shPending = nil
}

func (p *FrameParser) Push(chunk []byte) error {
	if len(chunk) == 0 {
		return nil
	}
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return nil
	}
	p.buf.Write(chunk)

	for !p.stopped {
		if p.mode == "client-hello" {
			for p.chMatched == nil {
				needed := HandshakeNonceSize + (p.chCheckedSlots+1)*CHSlotWireSize
				if p.buf.Len() < needed {
					p.mu.Unlock()
					return nil
				}
				peeked := p.buf.Bytes()[:needed]
				cSalt := peeked[:HandshakeNonceSize]
				slotIdx := p.chCheckedSlots
				slotOff := HandshakeNonceSize + slotIdx*CHSlotWireSize
				encSlot := peeked[slotOff : slotOff+CHSlotWireSize]

				if m := tryDecryptClientHelloSlot(p.chSecrets, cSalt, slotIdx, encSlot); m != nil {
					prefixLen := HandshakeNonceSize + m.slotCount*CHSlotWireSize
					p.chMatched = &chMatchedState{
						cSalt:        append([]byte(nil), cSalt...),
						shSeed:       m.shSeed,
						prefixLen:    prefixLen,
						bodyEncLen:   m.bodyEncLen,
						totalWireLen: prefixLen + m.bodyEncLen,
					}
					break
				}
				p.chCheckedSlots++
				if p.chCheckedSlots >= MaxKeySlots {
					p.stopLocked()
					p.mu.Unlock()
					return NewProtocolError("ERR_HANDSHAKE_AUTH", "Unauthenticated CLIENT_HELLO")
				}
			}

			m := p.chMatched
			if p.buf.Len() < m.totalWireLen {
				p.mu.Unlock()
				return nil
			}
			_ = p.buf.Next(m.prefixLen)
			encBody := append([]byte(nil), p.buf.Next(m.bodyEncLen)...)
			p.chMatched = nil
			p.chCheckedSlots = 0

			decoded, err := decryptClientHelloBody(m.shSeed, m.cSalt, encBody)
			if err != nil {
				p.stopLocked()
				p.mu.Unlock()
				return err
			}
			onFrame := p.onFrame
			p.mu.Unlock()
			err = onFrame(MsgClientHello, nil, decoded, m.cSalt)
			p.mu.Lock()
			if err != nil {
				p.stopLocked()
				p.mu.Unlock()
				return err
			}
			continue
		}

		if p.mode == "server-hello" {
			if p.shPending == nil {
				neededHdr := HandshakeNonceSize + SHHdrWireSize
				if p.buf.Len() < neededHdr {
					p.mu.Unlock()
					return nil
				}
				sSalt := append([]byte(nil), p.buf.Next(HandshakeNonceSize)...)
				encHdr := append([]byte(nil), p.buf.Next(SHHdrWireSize)...)
				bodyEncLen, err := decryptServerHelloHeader(p.shSeed, sSalt, encHdr)
				if err != nil {
					p.stopLocked()
					p.mu.Unlock()
					return err
				}
				if bodyEncLen < SHBodyMinEncSize || bodyEncLen > SHBodyMaxEncSize {
					p.stopLocked()
					p.mu.Unlock()
					return NewProtocolError("ERR_HANDSHAKE_FORMAT", "Invalid SERVER_HELLO body length")
				}
				p.shPending = &shPendingState{sSalt: sSalt, bodyEncLen: bodyEncLen}
			}

			if p.buf.Len() < p.shPending.bodyEncLen {
				p.mu.Unlock()
				return nil
			}
			sp := p.shPending
			p.shPending = nil
			encBody := append([]byte(nil), p.buf.Next(sp.bodyEncLen)...)
			decBody, err := decryptServerHelloBody(p.shSeed, sp.sSalt, encBody)
			if err != nil {
				p.stopLocked()
				p.mu.Unlock()
				return err
			}
			onFrame := p.onFrame
			p.mu.Unlock()
			err = onFrame(MsgServerHello, decBody, nil, sp.sSalt)
			p.mu.Lock()
			if err != nil {
				p.stopLocked()
				p.mu.Unlock()
				return err
			}
			continue
		}

		if !p.hasPendingHdr {
			if p.buf.Len() < FrameHeaderSize {
				p.mu.Unlock()
				return nil
			}
			hdrBytes := p.buf.Next(FrameHeaderSize)
			var fType byte
			var fLen uint32
			if p.mode == "cipher" {
				if p.cipherState == nil {
					p.stopLocked()
					p.mu.Unlock()
					return nil
				}
				fType, fLen = p.cipherState.DecryptHeader(hdrBytes)
			} else {
				fType = hdrBytes[0]
				fLen = binary.BigEndian.Uint32(hdrBytes[1:5])
			}
			maxLen := p.maxPayloadFn(fType)
			if maxLen < 0 {
				p.stopLocked()
				p.mu.Unlock()
				return NewProtocolError("ERR_UNKNOWN_FRAME", fmt.Sprintf("Unknown frame type: 0x%02x", fType))
			}
			if uint64(fLen) > uint64(maxLen) {
				p.stopLocked()
				p.mu.Unlock()
				return NewProtocolError("ERR_FRAME_TOO_LARGE", fmt.Sprintf("Frame length %d exceeds limit %d for type 0x%02x", fLen, maxLen, fType))
			}
			p.hasPendingHdr = true
			p.pendingType = fType
			p.pendingLen = int(fLen)
		}

		if p.buf.Len() < p.pendingLen {
			p.mu.Unlock()
			return nil
		}
		var rawBody []byte
		if p.pendingLen > 0 {
			rawBody = append([]byte(nil), p.buf.Next(p.pendingLen)...)
		}
		fType := p.pendingType
		p.hasPendingHdr = false
		p.pendingType = 0
		p.pendingLen = 0

		onFrame := p.onFrame
		p.mu.Unlock()
		err := onFrame(fType, rawBody, nil, nil)
		p.mu.Lock()
		if err != nil {
			p.stopLocked()
			p.mu.Unlock()
			return err
		}
	}
	p.mu.Unlock()
	return nil
}

package proxy

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Aser32-252/sealpipe-go/core"
)

const (
	CmdExtend      byte = 0x52 // 'R' — Onion relay extend
	CmdPTPChain    byte = 0x50 // 'P' — Point-to-Point relay chain
	CmdExitConnect byte = 0x45 // 'E' — Exit single-stream TCP connect
	CmdExitMux     byte = 0x4d // 'M' — Exit multiplexed session upgrade

	AtypIPv4   byte = 0x01
	AtypDomain byte = 0x03
	AtypIPv6   byte = 0x04

	StatusOK      byte = 0x00
	StatusErr     byte = 0x01
	MaxCmdPayload      = 8192
	MaxChainHops       = 32
)

func IPv4ToBytes(ipStr string) ([4]byte, error) {
	var out [4]byte
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return out, fmt.Errorf("invalid IPv4 address: %s", ipStr)
	}
	v4 := ip.To4()
	if v4 == nil || strings.Contains(ipStr, ":") {
		return out, fmt.Errorf("invalid IPv4 address: %s", ipStr)
	}
	copy(out[:], v4)
	return out, nil
}

func BytesToIPv4(b []byte) string {
	return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
}

func IPv6ToBytes(ipStr string) ([16]byte, error) {
	var out [16]byte
	clean, _, _ := strings.Cut(strings.TrimSpace(ipStr), "%")
	ip := net.ParseIP(clean)
	if ip == nil || !strings.Contains(clean, ":") {
		return out, fmt.Errorf("invalid IPv6 address: %s", ipStr)
	}
	v16 := ip.To16()
	if v16 == nil {
		return out, fmt.Errorf("invalid IPv6 address: %s", ipStr)
	}
	copy(out[:], v16)
	return out, nil
}

func BytesToIPv6(b []byte) string {
	return net.IP(b[:16]).String()
}

func EncodeUDPAddressHeader(host string, port int) ([]byte, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid UDP port: %d", port)
	}
	cleanHost := host
	if strings.HasPrefix(cleanHost, "[") && strings.HasSuffix(cleanHost, "]") {
		cleanHost = cleanHost[1 : len(cleanHost)-1]
	}

	if ip := net.ParseIP(cleanHost); ip != nil {
		if !strings.Contains(cleanHost, ":") {
			if v4 := ip.To4(); v4 != nil {
				out := make([]byte, 7)
				out[0] = AtypIPv4
				copy(out[1:5], v4)
				binary.BigEndian.PutUint16(out[5:7], uint16(port))
				return out, nil
			}
		}
		if v16 := ip.To16(); v16 != nil {
			out := make([]byte, 19)
			out[0] = AtypIPv6
			copy(out[1:17], v16)
			binary.BigEndian.PutUint16(out[17:19], uint16(port))
			return out, nil
		}
	}

	domainBytes := []byte(cleanHost)
	if len(domainBytes) == 0 || len(domainBytes) > 255 {
		return nil, fmt.Errorf("invalid UDP domain length: %d", len(domainBytes))
	}
	out := make([]byte, 4+len(domainBytes))
	out[0] = AtypDomain
	out[1] = byte(len(domainBytes))
	copy(out[2:], domainBytes)
	binary.BigEndian.PutUint16(out[2+len(domainBytes):], uint16(port))
	return out, nil
}

func EncodeUDPPacket(host string, port int, payload []byte) ([]byte, error) {
	hdr, err := EncodeUDPAddressHeader(host, port)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(hdr)+len(payload))
	copy(out, hdr)
	copy(out[len(hdr):], payload)
	return out, nil
}

type DecodedUDPPacket struct {
	Atyp         byte
	Host         string
	Port         int
	HeaderLength int
	Data         []byte
}

func DecodeUDPPacket(buf []byte) (*DecodedUDPPacket, error) {
	if len(buf) < 4 {
		return nil, errors.New("UDP packet too short")
	}
	atyp := buf[0]
	switch atyp {
	case AtypIPv4:
		if len(buf) < 7 {
			return nil, errors.New("truncated IPv4 UDP header")
		}
		return &DecodedUDPPacket{
			Atyp:         atyp,
			Host:         BytesToIPv4(buf[1:5]),
			Port:         int(binary.BigEndian.Uint16(buf[5:7])),
			HeaderLength: 7,
			Data:         buf[7:],
		}, nil
	case AtypDomain:
		dlen := int(buf[1])
		if dlen == 0 || len(buf) < 4+dlen {
			return nil, errors.New("truncated domain UDP header")
		}
		return &DecodedUDPPacket{
			Atyp:         atyp,
			Host:         string(buf[2 : 2+dlen]),
			Port:         int(binary.BigEndian.Uint16(buf[2+dlen : 4+dlen])),
			HeaderLength: 4 + dlen,
			Data:         buf[4+dlen:],
		}, nil
	case AtypIPv6:
		if len(buf) < 19 {
			return nil, errors.New("truncated IPv6 UDP header")
		}
		return &DecodedUDPPacket{
			Atyp:         atyp,
			Host:         BytesToIPv6(buf[1:17]),
			Port:         int(binary.BigEndian.Uint16(buf[17:19])),
			HeaderLength: 19,
			Data:         buf[19:],
		}, nil
	default:
		return nil, fmt.Errorf("unsupported UDP address type: 0x%02x", atyp)
	}
}

func EncodeControlRequest(cmd byte, obj any) ([]byte, error) {
	body, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	if len(body) > MaxCmdPayload {
		return nil, errors.New("control request payload too large")
	}
	frame := make([]byte, 3+len(body))
	frame[0] = cmd
	binary.BigEndian.PutUint16(frame[1:3], uint16(len(body)))
	copy(frame[3:], body)
	return frame, nil
}

type ControlRequest struct {
	Cmd      byte
	RawJSON  []byte
	Leftover []byte
}

func ReadControlRequest(conn net.Conn, allowedCmds []byte, timeout time.Duration) (*ControlRequest, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var buf bytes.Buffer
	var scratch [4096]byte
	for {
		n, err := conn.Read(scratch[:])
		if n > 0 {
			buf.Write(scratch[:n])
			if buf.Len() > 3+MaxCmdPayload {
				return nil, errors.New("control header exceeded maximum size")
			}
			if buf.Len() >= 3 {
				raw := buf.Bytes()
				cmd := raw[0]
				payloadLen := int(binary.BigEndian.Uint16(raw[1:3]))
				permitted := false
				for _, c := range allowedCmds {
					if c == cmd {
						permitted = true
						break
					}
				}
				if !permitted {
					return nil, fmt.Errorf("command 0x%02x is not permitted in this relay mode", cmd)
				}
				if payloadLen > MaxCmdPayload {
					return nil, errors.New("control payload length exceeded limit")
				}
				if len(raw) >= 3+payloadLen {
					jsonSlice := append([]byte(nil), raw[3:3+payloadLen]...)
					var check map[string]any
					if jerr := json.Unmarshal(jsonSlice, &check); jerr != nil {
						return nil, errors.New("malformed JSON in control header")
					}
					leftover := append([]byte(nil), raw[3+payloadLen:]...)
					return &ControlRequest{
						Cmd:      cmd,
						RawJSON:  jsonSlice,
						Leftover: leftover,
					}, nil
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("stream closed before control header arrived: %w", err)
		}
	}
}

func SendControlOK(conn net.Conn) error {
	_, err := conn.Write([]byte{StatusOK})
	return err
}

func SendControlError(conn net.Conn, msg string) {
	if len(msg) > 500 {
		msg = msg[:500]
	}
	if msg == "" {
		msg = "Unknown error"
	}
	msgBytes := []byte(msg)
	frame := make([]byte, 3+len(msgBytes))
	frame[0] = StatusErr
	binary.BigEndian.PutUint16(frame[1:3], uint16(len(msgBytes)))
	copy(frame[3:], msgBytes)
	_, _ = conn.Write(frame)
	_ = conn.Close()
}

func ReadControlResponse(conn net.Conn, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var buf bytes.Buffer
	var scratch [4096]byte
	for {
		n, err := conn.Read(scratch[:])
		if n > 0 {
			buf.Write(scratch[:n])
			raw := buf.Bytes()
			if raw[0] == StatusOK {
				leftover := append([]byte(nil), raw[1:]...)
				return core.NewPrefixedConn(conn, leftover), nil
			}
			if raw[0] == StatusErr {
				if len(raw) < 3 {
					goto readMore
				}
				errLen := int(binary.BigEndian.Uint16(raw[1:3]))
				if len(raw) < 3+errLen {
					goto readMore
				}
				msg := string(raw[3 : 3+errLen])
				return nil, fmt.Errorf("remote hop rejected circuit: %s", msg)
			}
			return nil, fmt.Errorf("invalid control status byte: 0x%02x", raw[0])
		}
	readMore:
		if err != nil {
			return nil, fmt.Errorf("hop closed connection before control response: %w", err)
		}
	}
}

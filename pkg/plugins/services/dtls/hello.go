// Copyright 2026 Praetorian Security, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package dtls

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const (
	versionDTLS10 uint16 = 0xFEFF
	versionDTLS12 uint16 = 0xFEFD
	versionDTLS13 uint16 = 0xFEFC
)

const (
	dtlsVersionMajor byte   = 0xFE
	initialEpoch     uint16 = 0

	contentTypeAlert     byte = 21
	contentTypeHandshake byte = 22

	handshakeTypeClientHello        byte = 1
	handshakeTypeServerHello        byte = 2
	handshakeTypeHelloVerifyRequest byte = 3

	recordHeaderLen    = 13
	handshakeHeaderLen = 12
	alertLen           = 2
	randomLen          = 32
	maxDatagramSize    = 65535
)

const (
	extServerName           uint16 = 0
	extSupportedGroups      uint16 = 10
	extECPointFormats       uint16 = 11
	extSignatureAlgorithms  uint16 = 13
	extExtendedMasterSecret uint16 = 23
	extSupportedVersions    uint16 = 43
	extKeyShare             uint16 = 51
)

var offeredCipherSuites = []uint16{
	0x1301, 0x1302, 0x1303,
	0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC0AC, 0xC0AE,
	0xC009, 0xC00A, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
	0x000A, 0xC0A8, 0xC0A4, 0x00A8, 0x008C, 0x00AE, 0x00FF,
}

var offeredSignatureAlgorithms = []uint16{
	0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
}

var uncompressedPointFormat = []byte{0x01, 0x00}

type helloOffer struct {
	versions []uint16
	groups   []tls.CurveID
}

func pqcOnlyOffer() helloOffer {
	return helloOffer{
		versions: []uint16{versionDTLS13},
		groups:   plugins.PQCHybridGroups(),
	}
}

func anyVersionOffer() helloOffer {
	return helloOffer{
		versions: []uint16{versionDTLS13, versionDTLS12, versionDTLS10},
		groups:   append(plugins.PQCHybridGroups(), plugins.ClassicalTLSGroups()...),
	}
}

type clientHello struct {
	offer      helloOffer
	sni        string
	random     [randomLen]byte
	cookie     []byte
	messageSeq uint16
	recordSeq  uint64
}

func newClientHello(offer helloOffer, sni string, recordSeq uint64) *clientHello {
	hello := &clientHello{offer: offer, sni: sni, recordSeq: recordSeq}
	_, _ = rand.Read(hello.random[:])
	return hello
}

func (h *clientHello) echoCookie(cookie []byte) {
	h.cookie = cookie
	h.messageSeq++
	h.recordSeq++
}

func (h *clientHello) marshal() []byte {
	body := binary.BigEndian.AppendUint16(nil, versionDTLS12)
	body = append(body, h.random[:]...)
	body = appendVector8(body, nil)
	body = appendVector8(body, h.cookie)
	body = appendVector16(body, uint16Bytes(offeredCipherSuites))
	body = appendVector8(body, []byte{0})
	body = appendVector16(body, h.extensions())

	msg := []byte{handshakeTypeClientHello}
	msg = appendUint24(msg, len(body))
	msg = binary.BigEndian.AppendUint16(msg, h.messageSeq)
	msg = appendUint24(msg, 0)
	msg = appendUint24(msg, len(body))
	msg = append(msg, body...)

	record := []byte{contentTypeHandshake}
	record = binary.BigEndian.AppendUint16(record, versionDTLS10)
	record = binary.BigEndian.AppendUint16(record, initialEpoch)
	record = appendUint48(record, h.recordSeq)
	record = appendVector16(record, msg)
	return record
}

func (h *clientHello) extensions() []byte {
	var ext []byte
	if h.sni != "" && net.ParseIP(h.sni) == nil {
		hostName := appendVector16([]byte{0}, []byte(h.sni))
		ext = appendExtension(ext, extServerName, appendVector16(nil, hostName))
	}
	ext = appendExtension(ext, extSupportedGroups, appendVector16(nil, groupBytes(h.offer.groups)))
	ext = appendExtension(ext, extECPointFormats, uncompressedPointFormat)
	ext = appendExtension(ext, extSignatureAlgorithms, appendVector16(nil, uint16Bytes(offeredSignatureAlgorithms)))
	ext = appendExtension(ext, extExtendedMasterSecret, nil)
	ext = appendExtension(ext, extSupportedVersions, appendVector8(nil, uint16Bytes(h.offer.versions)))
	ext = appendExtension(ext, extKeyShare, appendVector16(nil, nil))
	return ext
}

type serverReply struct {
	hello       bool
	alerted     bool
	alert       uint8
	version     uint16
	cipherSuite uint16
	group       tls.CurveID
}

func exchange(conn net.Conn, timeout time.Duration, hello *clientHello) serverReply {
	deadline := time.Now().Add(timeout)
	if !sendHello(conn, hello, deadline) {
		return serverReply{}
	}
	cookieEchoed := false
	datagram := make([]byte, maxDatagramSize)
	for {
		if err := conn.SetReadDeadline(deadline); err != nil {
			return serverReply{}
		}
		n, err := conn.Read(datagram)
		if err != nil {
			return serverReply{}
		}
		for _, record := range plaintextRecords(datagram[:n]) {
			if record.contentType == contentTypeAlert {
				if len(record.fragment) == alertLen {
					return serverReply{alerted: true, alert: record.fragment[1]}
				}
				continue
			}
			msg, ok := parseHandshakeMessage(record.fragment)
			if !ok || msg.messageSeq != hello.messageSeq {
				continue
			}
			switch msg.msgType {
			case handshakeTypeHelloVerifyRequest:
				cookie, ok := helloVerifyCookie(msg.body)
				if !ok || cookieEchoed {
					continue
				}
				cookieEchoed = true
				hello.echoCookie(cookie)
				if !sendHello(conn, hello, deadline) {
					return serverReply{}
				}
			case handshakeTypeServerHello:
				if reply, ok := parseServerHello(msg.body); ok {
					return reply
				}
			}
		}
	}
}

func sendHello(conn net.Conn, hello *clientHello, deadline time.Time) bool {
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return false
	}
	_, err := conn.Write(hello.marshal())
	return err == nil
}

type plaintextRecord struct {
	contentType byte
	fragment    []byte
}

func plaintextRecords(datagram []byte) []plaintextRecord {
	var records []plaintextRecord
	for len(datagram) >= recordHeaderLen {
		end := recordHeaderLen + int(binary.BigEndian.Uint16(datagram[11:13]))
		if len(datagram) < end {
			break
		}
		contentType := datagram[0]
		epoch := binary.BigEndian.Uint16(datagram[3:5])
		isPlaintext := datagram[1] == dtlsVersionMajor && epoch == initialEpoch
		if isPlaintext && (contentType == contentTypeAlert || contentType == contentTypeHandshake) {
			records = append(records, plaintextRecord{contentType: contentType, fragment: datagram[recordHeaderLen:end]})
		}
		datagram = datagram[end:]
	}
	return records
}

type handshakeMessage struct {
	msgType    byte
	messageSeq uint16
	body       []byte
}

func parseHandshakeMessage(fragment []byte) (handshakeMessage, bool) {
	if len(fragment) < handshakeHeaderLen {
		return handshakeMessage{}, false
	}
	length := uint24(fragment[1:4])
	fragmentOffset := uint24(fragment[6:9])
	fragmentLength := uint24(fragment[9:12])
	body := fragment[handshakeHeaderLen:]
	unfragmented := fragmentOffset == 0 && fragmentLength == length && len(body) >= length
	if !unfragmented {
		return handshakeMessage{}, false
	}
	return handshakeMessage{
		msgType:    fragment[0],
		messageSeq: binary.BigEndian.Uint16(fragment[4:6]),
		body:       body[:length],
	}, true
}

func helloVerifyCookie(body []byte) ([]byte, bool) {
	if len(body) < 3 {
		return nil, false
	}
	cookieLen := int(body[2])
	if len(body) < 3+cookieLen {
		return nil, false
	}
	return append([]byte(nil), body[3:3+cookieLen]...), true
}

func parseServerHello(body []byte) (serverReply, bool) {
	sessionIDAt := 2 + randomLen
	if len(body) <= sessionIDAt {
		return serverReply{}, false
	}
	suiteAt := sessionIDAt + 1 + int(body[sessionIDAt])
	extensionsAt := suiteAt + 3
	if len(body) < extensionsAt {
		return serverReply{}, false
	}
	reply := serverReply{
		hello:       true,
		version:     binary.BigEndian.Uint16(body[0:2]),
		cipherSuite: binary.BigEndian.Uint16(body[suiteAt : suiteAt+2]),
	}
	if len(body) >= extensionsAt+2 {
		extensions, ok := readVector16(body[extensionsAt:])
		if !ok {
			return serverReply{}, false
		}
		for len(extensions) >= 4 {
			extType := binary.BigEndian.Uint16(extensions[0:2])
			data, ok := readVector16(extensions[2:])
			if !ok {
				return serverReply{}, false
			}
			switch {
			case extType == extSupportedVersions && len(data) >= 2:
				reply.version = binary.BigEndian.Uint16(data[0:2])
			case extType == extKeyShare && len(data) >= 2:
				reply.group = tls.CurveID(binary.BigEndian.Uint16(data[0:2]))
			}
			extensions = extensions[4+len(data):]
		}
	}
	if dtlsVersionName(reply.version) == "" {
		return serverReply{}, false
	}
	return reply, true
}

func dtlsVersionName(version uint16) string {
	switch version {
	case versionDTLS13:
		return "DTLS 1.3"
	case versionDTLS12:
		return "DTLS 1.2"
	case versionDTLS10:
		return "DTLS 1.0"
	default:
		return ""
	}
}

func readVector16(b []byte) ([]byte, bool) {
	if len(b) < 2 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(b[0:2]))
	if len(b) < 2+n {
		return nil, false
	}
	return b[2 : 2+n], true
}

func uint24(b []byte) int {
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}

func appendUint24(b []byte, n int) []byte {
	return append(b, byte(n>>16), byte(n>>8), byte(n))
}

func appendUint48(b []byte, n uint64) []byte {
	return append(b, byte(n>>40), byte(n>>32), byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

func appendVector8(b, data []byte) []byte {
	b = append(b, byte(len(data)))
	return append(b, data...)
}

func appendVector16(b, data []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func appendExtension(b []byte, extType uint16, data []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, extType)
	return appendVector16(b, data)
}

func uint16Bytes(values []uint16) []byte {
	var out []byte
	for _, v := range values {
		out = binary.BigEndian.AppendUint16(out, v)
	}
	return out
}

func groupBytes(groups []tls.CurveID) []byte {
	var out []byte
	for _, g := range groups {
		out = binary.BigEndian.AppendUint16(out, uint16(g))
	}
	return out
}

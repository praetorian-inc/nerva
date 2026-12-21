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
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const (
	testExchangeTimeout = 300 * time.Millisecond
	probedGroups        = "probed_pqc_groups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024"
	suiteECDHEECDSAGCM  = 0xC02B
	suiteECDHEECDSACBC  = 0xC009
	suiteTLSAES128GCM   = 0x1301
)

var helloRetryRequestRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

type parsedClientHello struct {
	recordSeq  uint64
	messageSeq uint16
	random     []byte
	cookie     []byte
	versions   []uint16
	groups     []tls.CurveID
	sni        string
	keyShare   []byte
}

func parseClientHello(datagram []byte) (parsedClientHello, bool) {
	records := plaintextRecords(datagram)
	if len(records) != 1 || records[0].contentType != contentTypeHandshake {
		return parsedClientHello{}, false
	}
	msg, ok := parseHandshakeMessage(records[0].fragment)
	if !ok || msg.msgType != handshakeTypeClientHello {
		return parsedClientHello{}, false
	}
	hello := parsedClientHello{
		recordSeq:  uint64(binary.BigEndian.Uint16(datagram[5:7]))<<32 | uint64(binary.BigEndian.Uint32(datagram[7:11])),
		messageSeq: msg.messageSeq,
	}
	body := msg.body
	if len(body) < 2+randomLen+1 {
		return parsedClientHello{}, false
	}
	hello.random = body[2 : 2+randomLen]
	rest := body[2+randomLen:]
	rest = rest[1+int(rest[0]):]
	hello.cookie = rest[1 : 1+int(rest[0])]
	rest = rest[1+int(rest[0]):]
	suites, ok := readVector16(rest)
	if !ok {
		return parsedClientHello{}, false
	}
	rest = rest[2+len(suites):]
	rest = rest[1+int(rest[0]):]
	extensions, ok := readVector16(rest)
	if !ok {
		return parsedClientHello{}, false
	}
	for len(extensions) >= 4 {
		extType := binary.BigEndian.Uint16(extensions[0:2])
		data, ok := readVector16(extensions[2:])
		if !ok {
			return parsedClientHello{}, false
		}
		switch extType {
		case extServerName:
			list, _ := readVector16(data)
			name, _ := readVector16(list[1:])
			hello.sni = string(name)
		case extSupportedGroups:
			list, _ := readVector16(data)
			for i := 0; i+1 < len(list); i += 2 {
				hello.groups = append(hello.groups, tls.CurveID(binary.BigEndian.Uint16(list[i:])))
			}
		case extSupportedVersions:
			for i := 1; i+1 < len(data); i += 2 {
				hello.versions = append(hello.versions, binary.BigEndian.Uint16(data[i:]))
			}
		case extKeyShare:
			hello.keyShare = data
		}
		extensions = extensions[4+len(data):]
	}
	return hello, true
}

func (h parsedClientHello) offersOnlyHybrids() bool {
	return !slices.Contains(h.groups, tls.X25519)
}

func handshakeRecord(msgType byte, messageSeq uint16, body []byte) []byte {
	msg := []byte{msgType}
	msg = appendUint24(msg, len(body))
	msg = binary.BigEndian.AppendUint16(msg, messageSeq)
	msg = appendUint24(msg, 0)
	msg = appendUint24(msg, len(body))
	msg = append(msg, body...)
	record := []byte{contentTypeHandshake}
	record = binary.BigEndian.AppendUint16(record, versionDTLS12)
	record = binary.BigEndian.AppendUint16(record, initialEpoch)
	record = appendUint48(record, 0)
	return appendVector16(record, msg)
}

func helloVerifyRequest(messageSeq uint16, cookie []byte) []byte {
	body := binary.BigEndian.AppendUint16(nil, versionDTLS10)
	return handshakeRecord(handshakeTypeHelloVerifyRequest, messageSeq, appendVector8(body, cookie))
}

func serverHello(messageSeq, legacyVersion, suite uint16, random, extensions []byte) []byte {
	body := binary.BigEndian.AppendUint16(nil, legacyVersion)
	body = append(body, random...)
	body = appendVector8(body, nil)
	body = binary.BigEndian.AppendUint16(body, suite)
	body = append(body, 0)
	if extensions != nil {
		body = appendVector16(body, extensions)
	}
	return handshakeRecord(handshakeTypeServerHello, messageSeq, body)
}

func legacyServerHello(messageSeq, version, suite uint16) []byte {
	return serverHello(messageSeq, version, suite, make([]byte, randomLen), nil)
}

func dtls13HelloRetryRequest(messageSeq uint16, group tls.CurveID) []byte {
	ext := appendExtension(nil, extSupportedVersions, binary.BigEndian.AppendUint16(nil, versionDTLS13))
	ext = appendExtension(ext, extKeyShare, binary.BigEndian.AppendUint16(nil, uint16(group)))
	return serverHello(messageSeq, versionDTLS12, suiteTLSAES128GCM, helloRetryRequestRandom, ext)
}

func alertRecord(desc byte) []byte {
	record := []byte{contentTypeAlert}
	record = binary.BigEndian.AppendUint16(record, versionDTLS12)
	record = binary.BigEndian.AppendUint16(record, initialEpoch)
	record = appendUint48(record, 0)
	return appendVector16(record, []byte{2, desc})
}

type responder func(hello parsedClientHello) [][]byte

func startResponder(t *testing.T, respond responder) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	initialHellos := &atomic.Int32{}
	go func() {
		buf := make([]byte, maxDatagramSize)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hello, ok := parseClientHello(buf[:n])
			if !ok {
				continue
			}
			if len(hello.cookie) == 0 {
				initialHellos.Add(1)
			}
			for _, datagram := range respond(hello) {
				_, _ = pc.WriteTo(datagram, from)
			}
		}
	}()
	return pc.LocalAddr().String(), initialHellos
}

func runPlugin(t *testing.T, addr string, misconfigs bool) *plugins.Service {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	target := plugins.Target{Address: netip.MustParseAddrPort(addr), Misconfigs: misconfigs}
	service, err := (&Plugin{}).Run(conn, testExchangeTimeout, target)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return service
}

var testCookie = []byte{0xC0, 0x0C, 0x1E}

func dtls12WithCookie(rejectHybrids [][]byte) responder {
	return func(h parsedClientHello) [][]byte {
		switch {
		case len(h.cookie) == 0:
			return [][]byte{helloVerifyRequest(h.messageSeq, testCookie)}
		case h.offersOnlyHybrids():
			return rejectHybrids
		default:
			return [][]byte{legacyServerHello(h.messageSeq, versionDTLS12, suiteECDHEECDSAGCM)}
		}
	}
}

func dtls13(hybridReply [][]byte, anyGroup tls.CurveID) responder {
	return func(h parsedClientHello) [][]byte {
		if h.offersOnlyHybrids() {
			return hybridReply
		}
		return [][]byte{dtls13HelloRetryRequest(h.messageSeq, anyGroup)}
	}
}

func fixedReply(datagrams ...[]byte) responder {
	return func(parsedClientHello) [][]byte { return datagrams }
}

func TestDTLS_Run(t *testing.T) {
	noTLS13DTLS12 := map[string]string{
		plugins.FindingTLSNoTLS13: "negotiated_version=DTLS 1.2, negotiated_group=none",
		plugins.FindingTLSNoPQC:   "reason=tls13_not_supported, negotiated_version=DTLS 1.2, negotiated_group=none, " + probedGroups,
	}
	cases := []struct {
		name              string
		respond           responder
		wantVersion       string
		wantSuite         string
		wantFindings      map[string]string
		wantInitialHellos int32
		withoutMisconfigs bool
	}{
		{
			name:              "DTLS 1.2 with cookie, alert on hybrid-only hello",
			respond:           dtls12WithCookie([][]byte{alertRecord(40)}),
			wantVersion:       "DTLS 1.2",
			wantSuite:         "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
			wantFindings:      noTLS13DTLS12,
			withoutMisconfigs: true,
		},
		{
			name:         "DTLS 1.2 with cookie, silent on hybrid-only hello",
			respond:      dtls12WithCookie(nil),
			wantVersion:  "DTLS 1.2",
			wantSuite:    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
			wantFindings: noTLS13DTLS12,
		},
		{
			name: "DTLS 1.0 without cookie",
			respond: func(h parsedClientHello) [][]byte {
				if h.offersOnlyHybrids() {
					return nil
				}
				return [][]byte{legacyServerHello(h.messageSeq, versionDTLS10, suiteECDHEECDSACBC)}
			},
			wantVersion: "DTLS 1.0",
			wantSuite:   "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
			wantFindings: map[string]string{
				plugins.FindingTLSNoTLS13: "negotiated_version=DTLS 1.0, negotiated_group=none",
				plugins.FindingTLSNoPQC:   "reason=tls13_not_supported, negotiated_version=DTLS 1.0, negotiated_group=none, " + probedGroups,
			},
			withoutMisconfigs: true,
		},
		{
			name:              "DTLS 1.3 classical preferred, hybrid accepted alone",
			respond:           dtls13([][]byte{dtls13HelloRetryRequest(0, tls.X25519MLKEM768)}, tls.X25519),
			wantVersion:       "DTLS 1.3",
			wantSuite:         "TLS_AES_128_GCM_SHA256",
			wantInitialHellos: 1,
		},
		{
			name:        "DTLS 1.3 classical only, alert on hybrid-only hello",
			respond:     dtls13([][]byte{alertRecord(40)}, tls.X25519),
			wantVersion: "DTLS 1.3",
			wantSuite:   "TLS_AES_128_GCM_SHA256",
			wantFindings: map[string]string{
				plugins.FindingTLSNoPQC: "reason=pqc_not_supported, negotiated_version=DTLS 1.3, negotiated_group=X25519, " + probedGroups,
			},
			withoutMisconfigs: true,
		},
		{
			name:        "DTLS 1.3 classical only, silent on hybrid-only hello",
			respond:     dtls13(nil, tls.X25519),
			wantVersion: "DTLS 1.3",
			wantSuite:   "TLS_AES_128_GCM_SHA256",
		},
		{
			name:        "DTLS 1.3 classical only, unrecognized_name alert on hybrid-only hello",
			respond:     dtls13([][]byte{alertRecord(112)}, tls.X25519),
			wantVersion: "DTLS 1.3",
			wantSuite:   "TLS_AES_128_GCM_SHA256",
		},
		{
			name: "stale flight from another handshake",
			respond: func(h parsedClientHello) [][]byte {
				return [][]byte{legacyServerHello(h.messageSeq+1, versionDTLS12, suiteECDHEECDSAGCM)}
			},
		},
		{
			name:    "alert only",
			respond: fixedReply(alertRecord(40)),
		},
		{
			name:    "not DTLS",
			respond: fixedReply([]byte("HTTP/1.1 400 Bad Req")),
		},
		{
			name:              "silent",
			respond:           fixedReply(),
			withoutMisconfigs: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			t.Run("misconfigs", func(t *testing.T) {
				t.Parallel()
				addr, initialHellos := startResponder(t, tc.respond)
				service := runPlugin(t, addr, true)
				assertDTLSService(t, service, tc.wantVersion, tc.wantSuite)
				if service == nil {
					return
				}
				got := map[string]string{}
				for _, f := range service.SecurityFindings {
					got[f.ID] = f.Evidence
				}
				if len(service.SecurityFindings) != len(tc.wantFindings) {
					t.Fatalf("findings = %+v, want %v", service.SecurityFindings, tc.wantFindings)
				}
				for id, evidence := range tc.wantFindings {
					if got[id] != evidence {
						t.Errorf("%s evidence = %q, want %q", id, got[id], evidence)
					}
				}
				if tc.wantInitialHellos != 0 && initialHellos.Load() != tc.wantInitialHellos {
					t.Errorf("initial hellos = %d, want %d", initialHellos.Load(), tc.wantInitialHellos)
				}
			})
			if !tc.withoutMisconfigs {
				return
			}
			t.Run("no misconfigs", func(t *testing.T) {
				t.Parallel()
				addr, initialHellos := startResponder(t, tc.respond)
				service := runPlugin(t, addr, false)
				assertDTLSService(t, service, tc.wantVersion, tc.wantSuite)
				if service == nil {
					return
				}
				if len(service.SecurityFindings) != 0 {
					t.Errorf("findings without misconfigs: %+v", service.SecurityFindings)
				}
				if initialHellos.Load() != 1 {
					t.Errorf("initial hellos = %d, want 1", initialHellos.Load())
				}
			})
		})
	}
}

func assertDTLSService(t *testing.T, service *plugins.Service, wantVersion, wantSuite string) {
	t.Helper()
	if wantVersion == "" {
		if service != nil {
			t.Fatalf("service = %+v, want nil", service)
		}
		return
	}
	if service == nil {
		t.Fatalf("service = nil, want %s", wantVersion)
	}
	if service.Protocol != plugins.ProtoDTLS || service.Transport != "udp" || !service.TLS || service.Version != wantVersion {
		t.Errorf("service = protocol %q transport %q tls %v version %q", service.Protocol, service.Transport, service.TLS, service.Version)
	}
	metadata, ok := service.Metadata().(plugins.ServiceDTLS)
	if !ok {
		t.Fatalf("metadata = %T, want plugins.ServiceDTLS", service.Metadata())
	}
	if metadata.Version != wantVersion || metadata.CipherSuite != wantSuite {
		t.Errorf("metadata = %+v, want version %q suite %q", metadata, wantVersion, wantSuite)
	}
}

func TestClientHello_RoundTrip(t *testing.T) {
	hello := newClientHello(anyVersionOffer(), "example.test", 4)
	first, ok := parseClientHello(hello.marshal())
	if !ok {
		t.Fatal("parseClientHello rejected the built hello")
	}
	if first.messageSeq != 0 || first.recordSeq != 4 || len(first.cookie) != 0 {
		t.Errorf("first hello message_seq %d record_seq %d cookie %x", first.messageSeq, first.recordSeq, first.cookie)
	}
	if first.sni != "example.test" {
		t.Errorf("sni = %q", first.sni)
	}
	if !slices.Equal(first.versions, []uint16{versionDTLS13, versionDTLS12, versionDTLS10}) {
		t.Errorf("versions = %x", first.versions)
	}
	wantGroups := append(plugins.PQCHybridGroups(), plugins.ClassicalTLSGroups()...)
	if !slices.Equal(first.groups, wantGroups) {
		t.Errorf("groups = %v, want %v", first.groups, wantGroups)
	}
	if !bytes.Equal(first.keyShare, []byte{0, 0}) {
		t.Errorf("key_share = %x, want empty client_shares", first.keyShare)
	}

	hello.echoCookie(testCookie)
	second, ok := parseClientHello(hello.marshal())
	if !ok {
		t.Fatal("parseClientHello rejected the cookie hello")
	}
	if !bytes.Equal(second.random, first.random) {
		t.Error("cookie hello changed the random")
	}
	if !bytes.Equal(second.cookie, testCookie) || second.messageSeq != 1 || second.recordSeq != 5 {
		t.Errorf("cookie hello cookie %x message_seq %d record_seq %d", second.cookie, second.messageSeq, second.recordSeq)
	}

	pqc, ok := parseClientHello(newClientHello(pqcOnlyOffer(), "127.0.0.1", 0).marshal())
	if !ok {
		t.Fatal("parseClientHello rejected the hybrid-only hello")
	}
	if !slices.Equal(pqc.versions, []uint16{versionDTLS13}) || !slices.Equal(pqc.groups, plugins.PQCHybridGroups()) {
		t.Errorf("hybrid-only hello versions %x groups %v", pqc.versions, pqc.groups)
	}
	if pqc.sni != "" {
		t.Errorf("IP literal sent as SNI: %q", pqc.sni)
	}
}

func TestDTLS_PortPriority(t *testing.T) {
	p := &Plugin{}
	for _, port := range []uint16{443, 4433, 5684, 5349, 5061, 6514, 3391} {
		if !p.PortPriority(port) {
			t.Errorf("PortPriority(%d) = false", port)
		}
	}
	if p.PortPriority(53) {
		t.Error("PortPriority(53) = true")
	}
	if p.Type() != plugins.UDP {
		t.Errorf("Type() = %v, want UDP", p.Type())
	}
}

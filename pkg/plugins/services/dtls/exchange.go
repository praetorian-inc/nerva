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
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/crypto/elliptic"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/dtls/v4/pkg/protocol/alert"
	"github.com/pion/dtls/v4/pkg/protocol/extension"
	"github.com/pion/dtls/v4/pkg/protocol/extension/dtls12"
	"github.com/pion/dtls/v4/pkg/protocol/extension/dtls13"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
	"github.com/pion/dtls/v4/pkg/protocol/recordlayer"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const (
	maxDatagramSize        = 65535
	emptyRenegotiationSCSV = 0x00FF
	maxKeyExchangePrefix   = 1024 // More than any real identity hint and curve.
	helloAttempts          = 3    // Within one timeout, because a datagram may be lost.
)

var versionNames = map[protocol.Version]string{
	protocol.Version1_3: "DTLS 1.3",
	protocol.Version1_2: "DTLS 1.2",
	protocol.Version1_0: "DTLS 1.0",
}

// Suites that crypto/tls does not list. Constrained (CoAP, IoT) and older VPN
// servers may accept nothing else.
var extraCipherSuites = []ciphersuite.ID{
	ciphersuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
	ciphersuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
	ciphersuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
	ciphersuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256,
	ciphersuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
	ciphersuite.TLS_PSK_WITH_AES_128_GCM_SHA256,
	ciphersuite.TLS_PSK_WITH_AES_128_CCM,
	ciphersuite.TLS_PSK_WITH_AES_128_CCM_8,
	ciphersuite.TLS_PSK_WITH_AES_256_CCM_8,
	ciphersuite.TLS_PSK_WITH_AES_128_CBC_SHA256,
}

// Suites that neither crypto/tls nor pion can name.
var unnamedCipherSuites = map[ciphersuite.ID]string{
	0x1304: "TLS_AES_128_CCM_SHA256",
	0x1305: "TLS_AES_128_CCM_8_SHA256",
	0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
	0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
	0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
	0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
	0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
	0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
	0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
	0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
	0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
	0x00A9: "TLS_PSK_WITH_AES_256_GCM_SHA384",
	0x008C: "TLS_PSK_WITH_AES_128_CBC_SHA",
	0x008D: "TLS_PSK_WITH_AES_256_CBC_SHA",
}

func isTLS13Suite(id ciphersuite.ID) bool {
	return id >= 0x1301 && id <= 0x1305
}

func cipherSuiteName(id ciphersuite.ID) string {
	if name, ok := unnamedCipherSuites[id]; ok {
		return name
	}
	return id.String()
}

// offeredCipherSuites runs from strong to weak, so that a server following the
// client is not reported with a weaker suite than other clients would get.
var offeredCipherSuites = sync.OnceValue(func() []ciphersuite.ID {
	suites := slices.Concat(wireValues[ciphersuite.ID](plugins.AllCipherSuiteIDs()), extraCipherSuites, slices.Sorted(maps.Keys(unnamedCipherSuites)))
	slices.SortStableFunc(suites, func(a, b ciphersuite.ID) int { return offerRank(a) - offerRank(b) })
	return suites
})

func offerRank(id ciphersuite.ID) int {
	name := cipherSuiteName(id)
	rank := 0
	if strings.Contains(name, "_RC4_") || strings.Contains(name, "_3DES_") {
		rank += 4
	}
	if !isTLS13Suite(id) && !strings.Contains(name, "DHE_") { // No forward secrecy.
		rank += 2
	}
	if strings.Contains(name, "_CBC_") || strings.Contains(name, "_CCM_8") { // No AEAD, or a short tag.
		rank++
	}
	return rank
}

var signatureSchemes = []tls.SignatureScheme{
	tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512, tls.Ed25519,
	tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512,
	tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512,
	tls.ECDSAWithSHA1, tls.PKCS1WithSHA1,
}

type offer struct {
	versions []protocol.Version
	groups   []tls.CurveID
	suites   []ciphersuite.ID
}

func anyVersionOffer() offer {
	return offer{
		versions: []protocol.Version{protocol.Version1_3, protocol.Version1_2, protocol.Version1_0},
		groups:   slices.Concat(plugins.PQCGroups(), plugins.ClassicalTLSGroups()),
		suites:   offeredCipherSuites(),
	}
}

// pskOffer leaves out DTLS 1.3, which a server with only a PSK would select and
// then refuse, as no PSK identity is offered. Such a server still signals the
// downgrade, so it is not reported as lacking DTLS 1.3.
func pskOffer() offer {
	o := anyVersionOffer()
	o.versions = []protocol.Version{protocol.Version1_2, protocol.Version1_0}
	o.suites = slices.DeleteFunc(slices.Clone(o.suites), func(id ciphersuite.ID) bool {
		return !strings.Contains(cipherSuiteName(id), "_PSK_")
	})
	return o
}

func pqcOnlyOffer() offer {
	return offer{versions: []protocol.Version{protocol.Version1_3}, groups: plugins.PQCGroups(), suites: offeredCipherSuites()}
}

// certificateTypes prefers X.509 and also accepts a raw public key (RFC 7250),
// the only kind that tinydtls has. pion does not name these extensions.
var certificateTypes = []byte{2, 0, 2}

const (
	typeClientCertificateType extension.Type = 19
	typeServerCertificateType extension.Type = 20
)

// clientHello sends no key share, so a DTLS 1.3 server names the group it
// selects in a HelloRetryRequest and the hello fits in one datagram.
func (o offer) clientHello(host string) handshake.MessageClientHello {
	hello := handshake.MessageClientHello{
		Version:            protocol.Version1_2,
		CipherSuiteIDs:     append(wireValues[uint16](o.suites), emptyRenegotiationSCSV),
		CompressionMethods: []*protocol.CompressionMethod{{}},
		Extensions: []extension.Value{
			extension.SupportedGroups{Groups: wireValues[elliptic.Curve](o.groups)},
			dtls12.SupportedPointFormats{PointFormats: []elliptic.CurvePointFormat{elliptic.CurvePointFormatUncompressed}},
			extension.SignatureAlgorithms{Schemes: wireValues[uint16](signatureSchemes)},
			dtls12.ExtendedMasterSecret{},
			extension.Raw{Type: typeClientCertificateType, Data: certificateTypes},
			extension.Raw{Type: typeServerCertificateType, Data: certificateTypes},
			dtls13.OfferedVersions{Versions: o.versions},
			dtls13.ClientKeyShare{},
		},
	}
	name := strings.TrimSuffix(host, ".")
	if _, err := netip.ParseAddr(name); err != nil && name != "" {
		hello.Extensions = append(hello.Extensions, extension.ServerNameOffer{ServerName: name})
	}
	return hello
}

func wireValues[To, From ~uint16](values []From) []To {
	converted := make([]To, len(values))
	for i, v := range values {
		converted[i] = To(v)
	}
	return converted
}

type selection struct {
	version     protocol.Version
	cipherSuite ciphersuite.ID
	group       tls.CurveID
	downgraded  bool // The server signals that it supports a later version.
}

// allows rejects selections that do not answer this offer, such as a
// retransmitted answer to an earlier hello on the same socket. Any suite that is
// ever offered passes: the late answer to a first offer still describes the server.
func (o offer) allows(s selection) bool {
	return slices.Contains(o.versions, s.version) &&
		(s.group == 0 || slices.Contains(o.groups, s.group)) &&
		slices.Contains(offeredCipherSuites(), s.cipherSuite) &&
		isTLS13Suite(s.cipherSuite) == (s.version == protocol.Version1_3)
}

type message struct {
	header handshake.Header
	body   []byte
}

// exchange is one ClientHello and the plaintext messages that answer it. All of
// its reads share a single deadline.
type exchange struct {
	conn     net.Conn
	offer    offer
	hello    handshake.MessageClientHello
	flight   []byte // The latest hello, sent again at resendAt.
	hellos   uint16 // Without those sent again.
	repeated bool   // Whether any hello was sent again.
	records  uint64
	interval time.Duration
	resendAt time.Time
	deadline time.Time
	datagram []byte
	pending  []message
	fatal    *alert.Alert
	selected selection
}

func newExchange(conn net.Conn, timeout time.Duration, o offer, host string) *exchange {
	return &exchange{
		conn:     conn,
		offer:    o,
		hello:    o.clientHello(host),
		interval: timeout / helloAttempts,
		deadline: time.Now().Add(timeout),
		datagram: make([]byte, maxDatagramSize),
	}
}

// speaksDTLS reports whether the server sent a cookie request or a fatal alert.
func (e *exchange) speaksDTLS() bool {
	return e.hellos > 1 || e.fatal != nil
}

// negotiate sets what the server selects. A fatal alert is returned as an
// *alert.Alert error.
func (e *exchange) negotiate() error {
	if err := e.hello.Random.Populate(); err != nil {
		return err
	}
	if err := e.sendHello(); err != nil {
		return err
	}
	var body []byte // Of a ServerHello. Mbed TLS fragments it on links with a small MTU.
	for {
		msg, err := e.next()
		if err != nil {
			return err
		}
		switch msg.header.Type {
		case handshake.TypeHelloVerifyRequest:
			var verify handshake.MessageHelloVerifyRequest
			if len(msg.body) != int(msg.header.Length) || e.hellos > 1 || verify.Unmarshal(msg.body) != nil {
				continue
			}
			e.hello.Cookie = verify.Cookie
			if err := e.sendHello(); err != nil {
				return err
			}
		case handshake.TypeServerHello:
			if msg.header.FragmentOffset == 0 {
				body = nil
			}
			if int(msg.header.FragmentOffset) != len(body) || len(body)+len(msg.body) > maxDatagramSize {
				continue
			}
			body = append(body, msg.body...)
			if len(body) != int(msg.header.Length) {
				continue
			}
			whole := body
			body = nil // Or every empty fragment that follows would have it decoded again.
			if selected, ok := parseServerHello(whole); ok && e.offer.allows(selected) {
				e.resendAt = e.deadline // The server now resends what gets lost.
				e.selected = selected
				return nil
			}
		}
	}
}

// keyExchangeGroup returns the elliptic curve of a DTLS 1.0 or 1.2 key exchange,
// or zero when the selected suite uses none or the server's choice never arrives.
func (e *exchange) keyExchangeGroup() tls.CurveID {
	name := cipherSuiteName(e.selected.cipherSuite)
	if !strings.HasPrefix(name, "TLS_ECDHE_") {
		return 0
	}
	params := handshake.MessageServerKeyExchange{KeyExchangeAlgorithm: ciphersuite.KeyExchangeAlgorithmEcdhe}
	if strings.HasPrefix(name, "TLS_ECDHE_PSK_") {
		params.KeyExchangeAlgorithm |= ciphersuite.KeyExchangeAlgorithmPsk
	}
	var body []byte
	for {
		msg, err := e.next()
		if err != nil {
			return 0
		}
		known := len(body) - int(msg.header.FragmentOffset) // A resent fragment may start anywhere.
		if msg.header.Type != handshake.TypeServerKeyExchange || known < 0 || known >= len(msg.body) {
			continue
		}
		// OpenSSL fragments this message anywhere. The curve is decoded as soon
		// as it is complete, while Unmarshal still fails on the missing rest.
		body = append(body, msg.body[known:]...)
		_ = params.Unmarshal(body)
		if group := tls.CurveID(params.NamedCurve); group != 0 {
			if slices.Contains(plugins.ClassicalTLSGroups(), group) {
				return group
			}
			return 0
		}
		if len(body) >= maxKeyExchangePrefix {
			return 0 // Decoding again for every further fragment would let a server waste memory.
		}
	}
}

// close ends the association so that a server handling one peer at a time is
// free again. OpenSSL's s_server stays busy after a fatal user_canceled alert.
func (e *exchange) close() {
	notify := alert.Alert{Level: alert.Warning, Description: alert.CloseNotify}
	if payload, err := notify.Marshal(); err == nil {
		_ = e.send(protocol.ContentTypeAlert, payload)
	}
}

func (e *exchange) sendHello() error {
	msg := handshake.Handshake{Header: handshake.Header{MessageSequence: e.hellos}, Message: &e.hello}
	flight, err := msg.Marshal()
	if err != nil {
		return err
	}
	e.flight = flight
	e.hellos++
	return e.sendFlight()
}

func (e *exchange) sendFlight() error {
	e.resendAt = time.Now().Add(e.interval)
	return e.send(protocol.ContentTypeHandshake, e.flight)
}

func (e *exchange) send(contentType protocol.ContentType, payload []byte) error {
	record, err := recordlayer.MarshalRecord(recordlayer.RecordConfig{
		ContentType:    contentType,
		Version:        protocol.Version1_0,
		SequenceNumber: e.records,
	}, payload)
	if err != nil {
		return err
	}
	e.records++
	_, err = e.conn.Write(record)
	return err
}

// receive reads one datagram and sends the hello again while none arrives.
func (e *exchange) receive() (int, error) {
	for {
		wait := e.deadline
		if e.resendAt.Before(wait) {
			wait = e.resendAt
		}
		if err := e.conn.SetReadDeadline(wait); err != nil {
			return 0, err
		}
		n, err := e.conn.Read(e.datagram)
		if !errors.Is(err, os.ErrDeadlineExceeded) || !time.Now().Before(e.deadline) {
			return n, err
		}
		e.repeated = true
		if err := e.sendFlight(); err != nil {
			return 0, err
		}
	}
}

// next returns the next handshake message, reading datagrams as needed. The
// body is valid until the following call.
func (e *exchange) next() (message, error) {
	for len(e.pending) == 0 {
		if e.fatal != nil {
			return message{}, e.fatal
		}
		n, err := e.receive()
		if err != nil {
			return message{}, err
		}
		e.unpack(e.datagram[:n])
	}
	msg := e.pending[0]
	e.pending = e.pending[1:]
	return msg, nil
}

func (e *exchange) unpack(datagram []byte) {
	records, _ := recordlayer.UnpackDatagram(datagram, recordlayer.UnpackDatagramConfig{})
	for _, raw := range records {
		record, err := recordlayer.ParseRecord(raw, 0)
		if err != nil || record.Epoch() != 0 {
			continue
		}
		switch record.ContentType() {
		case protocol.ContentTypeAlert:
			// Cisco ASA appends five bytes to an alert, which Unmarshal rejects.
			payload := record.Payload()
			var received alert.Alert
			if received.Unmarshal(payload[:min(len(payload), 2)]) == nil && received.Level == alert.Fatal {
				e.fatal = &received
				return
			}
		case protocol.ContentTypeHandshake:
			e.pending = append(e.pending, splitMessages(record.Payload())...)
		}
	}
}

func splitMessages(payload []byte) []message {
	var messages []message
	for {
		var header handshake.Header
		if header.Unmarshal(payload) != nil {
			return messages
		}
		end := handshake.HeaderLength + int(header.FragmentLength)
		if end > len(payload) {
			return messages
		}
		messages = append(messages, message{header: header, body: payload[handshake.HeaderLength:end]})
		payload = payload[end:]
	}
}

func parseServerHello(body []byte) (selection, bool) {
	var hello handshake.MessageServerHello
	// Some servers send extensions that belong in a ClientHello. Unmarshal then
	// fails, but only after decoding everything up to the compression method.
	if hello.Unmarshal(body) != nil && hello.CompressionMethod == nil {
		return selection{}, false
	}
	selected := selection{
		version:     hello.Version,
		cipherSuite: ciphersuite.ID(*hello.CipherSuiteID),
		downgraded:  bytes.HasPrefix(hello.Random.RandomBytes[handshake.RandomBytesLength-8:], []byte("DOWNGRD")), // RFC 8446, section 4.1.3.
	}
	for _, value := range hello.Extensions {
		switch ext := value.(type) {
		case *dtls13.SelectedVersion:
			selected.version = ext.Version
		case *dtls13.RetryKeyShare:
			selected.group = tls.CurveID(ext.SelectedGroup)
		}
	}
	return selected, true
}

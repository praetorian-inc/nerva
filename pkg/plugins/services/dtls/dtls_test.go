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
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pion "github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/crypto/elliptic"
	"github.com/pion/dtls/v4/pkg/crypto/hash"
	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/pion/dtls/v4/pkg/crypto/signature"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/dtls/v4/pkg/protocol/alert"
	"github.com/pion/dtls/v4/pkg/protocol/extension"
	"github.com/pion/dtls/v4/pkg/protocol/extension/dtls13"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
	"github.com/pion/dtls/v4/pkg/protocol/recordlayer"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const (
	testHost    = "dtls.example.test"
	testTimeout = 3 * time.Second // For exchanges that are answered.
	waitTimeout = time.Second
	probedPQC   = ", probed_pqc_groups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024,MLKEM1024"
	suite13     = "TLS_AES_128_GCM_SHA256"
	suite12     = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
)

func pqcNotSupported(group string) []string {
	return []string{"tls-no-pqc: reason=pqc_not_supported, negotiated_version=DTLS 1.3, negotiated_group=" + group + probedPQC}
}

func tls13NotSupported(version, group string) []string {
	negotiated := "negotiated_version=" + version + ", negotiated_group=" + group
	return []string{"tls-no-tls13: " + negotiated, "tls-no-pqc: reason=tls13_not_supported, " + negotiated + probedPQC}
}

// scan runs the plugin as the engine does and counts the engine's dials. The
// target address is unusable, so a probe that bypasses DialUDP is never answered.
func scan(t *testing.T, addr, host string, timeout time.Duration, misconfigs bool) (*plugins.Service, int32) {
	t.Helper()
	var dialled []net.Conn
	dial := func(string, time.Duration) (net.Conn, error) {
		conn, err := net.Dial("udp", addr)
		dialled = append(dialled, conn)
		return conn, err
	}
	conn, err := dial(addr, timeout)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	service, err := (&Plugin{}).Run(conn, timeout, plugins.Target{
		Address:    netip.MustParseAddrPort("192.0.2.1:4433"),
		Host:       host,
		Misconfigs: misconfigs,
		DialUDP:    dial,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, conn := range dialled[1:] {
		if _, err := conn.Write(nil); !errors.Is(err, net.ErrClosed) {
			t.Errorf("connection opened by the plugin is not closed: %v", err)
		}
	}
	return service, int32(len(dialled))
}

// checkScan scans a server from start with and without misconfiguration checks
// and returns the number of dials of each scan.
func checkScan(t *testing.T, start func(*testing.T) string, timeout time.Duration, version, suite string, want []string) (detection, withMisconfigs int32) {
	t.Helper()
	for _, misconfigs := range []bool{false, true} {
		name, wantFindings := "detection", []string(nil)
		if misconfigs {
			name, wantFindings = "misconfigs", want
		}
		t.Run(name, func(t *testing.T) {
			service, n := scan(t, start(t), testHost, timeout, misconfigs)
			if service == nil {
				t.Fatal("no service detected")
			}
			if service.Protocol != "dtls" || service.Transport != "udp" || !service.TLS {
				t.Errorf("protocol, transport, TLS = %q, %q, %v", service.Protocol, service.Transport, service.TLS)
			}
			if got, wantMeta := service.Metadata(), (plugins.ServiceDTLS{Version: version, CipherSuite: suite}); got != wantMeta {
				t.Errorf("metadata = %+v, want %+v", got, wantMeta)
			}
			var got []string
			for _, f := range service.SecurityFindings {
				got = append(got, f.ID+": "+f.Evidence)
			}
			if !slices.Equal(got, wantFindings) {
				t.Errorf("findings = %q, want %q", got, wantFindings)
			}
			if misconfigs {
				withMisconfigs = n
			} else {
				detection = n
			}
		})
	}
	return detection, withMisconfigs
}

func startPion(t *testing.T, opts ...pion.ServerOption) string {
	t.Helper()
	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	opts = append(opts, pion.WithCertificates(cert))
	listener, err := pion.ListenAddr("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, opts...)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer conn.Close()
				_ = conn.(*pion.Conn).HandshakeContext(ctx) // The plugin never completes it.
			})
		}
	})
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		wg.Wait()
	})
	return listener.Addr().String()
}

type received struct {
	index    int // Position among the ClientHellos the server has read.
	peer     string
	datagram []byte
	hello    *handshake.MessageClientHello
}

type scripted struct {
	addr   string
	closed chan struct{} // Receives once for every alert the client sends.

	mu     sync.Mutex
	hellos []*handshake.MessageClientHello
}

// startScripted answers each ClientHello with reply, and each alert with onAlert.
func startScripted(t *testing.T, reply func(received) [][]byte, onAlert ...[]byte) *scripted {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &scripted{addr: conn.LocalAddr().String(), closed: make(chan struct{}, 8)}
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, maxDatagramSize)
		for {
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			datagram := bytes.Clone(buf[:n])
			record, err := recordlayer.ParseRecord(datagram, 0)
			if err == nil && record.ContentType() == protocol.ContentTypeAlert {
				select {
				case srv.closed <- struct{}{}:
				default:
				}
				for _, out := range onAlert {
					_, _ = conn.WriteToUDP(out, peer)
				}
				continue
			}
			var msg handshake.Handshake
			if err == nil {
				err = msg.Unmarshal(record.Payload())
			}
			hello, ok := msg.Message.(*handshake.MessageClientHello)
			if err != nil || !ok {
				t.Errorf("not a ClientHello (%v): %x", err, datagram)
				continue
			}
			srv.mu.Lock()
			index := len(srv.hellos)
			srv.hellos = append(srv.hellos, hello)
			srv.mu.Unlock()
			for _, out := range reply(received{index: index, peer: peer.String(), datagram: datagram, hello: hello}) {
				_, _ = conn.WriteToUDP(out, peer)
			}
		}
	})
	t.Cleanup(func() {
		_ = conn.Close()
		wg.Wait()
	})
	return srv
}

func (s *scripted) received() []*handshake.MessageClientHello {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.hellos)
}

// awaitAlerts waits until the server has received count alerts.
func awaitAlerts(t *testing.T, srv *scripted, count int) {
	t.Helper()
	for i := range count {
		select {
		case <-srv.closed:
		case <-time.After(testTimeout):
			t.Errorf("closing alerts = %d, want %d", i, count)
			return
		}
	}
}

// countExchanges ignores hellos sent again, which repeat their random.
func countExchanges(hellos []*handshake.MessageClientHello) int {
	randoms := map[handshake.Random]bool{}
	for _, hello := range hellos {
		randoms[hello.Random] = true
	}
	return len(randoms)
}

func always(datagrams ...[]byte) func(received) [][]byte {
	return func(received) [][]byte { return datagrams }
}

func record(t testing.TB, contentType protocol.ContentType, epoch uint16, payload ...[]byte) []byte {
	t.Helper()
	out, err := recordlayer.MarshalRecord(recordlayer.RecordConfig{
		ContentType: contentType,
		Version:     protocol.Version1_2,
		Epoch:       epoch,
	}, bytes.Join(payload, nil))
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	return out
}

func handshakeRecord(t testing.TB, messages ...[]byte) []byte {
	t.Helper()
	return record(t, protocol.ContentTypeHandshake, 0, messages...)
}

// fragmentRecord carries fragment as the bytes at offset of a message of length bytes.
func fragmentRecord(t testing.TB, kind handshake.Type, sequence uint16, length, offset int, fragment []byte) []byte {
	t.Helper()
	header, err := (&handshake.Header{
		Type:            kind,
		Length:          uint32(length),
		MessageSequence: sequence,
		FragmentOffset:  uint32(offset),
		FragmentLength:  uint32(len(fragment)),
	}).Marshal()
	if err != nil {
		t.Fatalf("fragment header: %v", err)
	}
	return handshakeRecord(t, header, fragment)
}

func alertRecord(t testing.TB, level alert.Level, description alert.Description) []byte {
	t.Helper()
	payload, err := (&alert.Alert{Level: level, Description: description}).Marshal()
	if err != nil {
		t.Fatalf("alert: %v", err)
	}
	return record(t, protocol.ContentTypeAlert, 0, payload)
}

func encode(t testing.TB, sequence uint16, body handshake.Message) []byte {
	t.Helper()
	msg := handshake.Handshake{Header: handshake.Header{MessageSequence: sequence}, Message: body}
	out, err := msg.Marshal()
	if err != nil {
		t.Fatalf("handshake message: %v", err)
	}
	return out
}

func serverHello(t testing.TB, version protocol.Version, extensions ...extension.Value) *handshake.MessageServerHello {
	t.Helper()
	suite := uint16(ciphersuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
	if len(extensions) > 0 {
		suite = tls.TLS_AES_128_GCM_SHA256
	}
	hello := &handshake.MessageServerHello{
		Version:           version,
		CipherSuiteID:     &suite,
		CompressionMethod: &protocol.CompressionMethod{},
		Extensions:        extensions,
	}
	if err := hello.Random.Populate(); err != nil {
		t.Fatalf("random: %v", err)
	}
	return hello
}

func helloRetry(t testing.TB, group elliptic.Curve) []byte {
	t.Helper()
	hello := serverHello(t, protocol.Version1_2,
		dtls13.SelectedVersion{Version: protocol.Version1_3}, dtls13.RetryKeyShare{SelectedGroup: group})
	hello.Random.UnmarshalFixed([handshake.RandomLength]byte(handshake.HelloRetryRequestRandom()))
	return handshakeRecord(t, encode(t, 0, hello))
}

func find[T extension.Value](hello *handshake.MessageClientHello) (T, bool) {
	for _, value := range hello.Extensions {
		if found, ok := value.(T); ok {
			return found, true
		}
	}
	var none T
	return none, false
}

func TestRun_PionServer(t *testing.T) {
	t.Parallel()
	version13 := []pion.ServerOption{pion.WithMinVersion(protocol.Version1_3), pion.WithMaxVersion(protocol.Version1_3)}
	cases := []struct {
		name    string
		options []pion.ServerOption
		version string
		suite   string
		want    []string
		dials   int32 // A second one is the ML-KEM probe.
	}{
		{
			"DTLS 1.3 with X25519MLKEM768",
			append(slices.Clone(version13), pion.WithEllipticCurves(elliptic.X25519MLKEM768)),
			"DTLS 1.3", suite13, nil, 1,
		},
		{
			"DTLS 1.3 with X25519 only",
			append(slices.Clone(version13), pion.WithEllipticCurves(elliptic.X25519)),
			"DTLS 1.3", suite13, pqcNotSupported("X25519"), 2,
		},
		{
			"DTLS 1.2 with a constrained suite",
			[]pion.ServerOption{
				pion.WithMinVersion(protocol.Version1_2), pion.WithMaxVersion(protocol.Version1_2),
				pion.WithCipherSuites(ciphersuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8),
				pion.WithEllipticCurves(elliptic.P384),
			},
			"DTLS 1.2", "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", tls13NotSupported("DTLS 1.2", "CurveP384"), 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			start := func(t *testing.T) string { return startPion(t, tc.options...) }
			if detection, dials := checkScan(t, start, testTimeout, tc.version, tc.suite, tc.want); detection != 1 || dials != tc.dials {
				t.Errorf("dials = %d and %d, want 1 and %d", detection, dials, tc.dials)
			}
		})
	}
}

func TestRun_AnswerToPQCOffer(t *testing.T) {
	t.Parallel()
	fatal := func(d alert.Description) [][]byte { return [][]byte{alertRecord(t, alert.Fatal, d)} }
	refused := pqcNotSupported("X25519")
	cases := []struct {
		name  string
		reply [][]byte
		want  []string
	}{
		{"fatal handshake_failure", fatal(alert.HandshakeFailure), refused},
		{"fatal illegal_parameter", fatal(alert.IllegalParameter), refused},
		{"fatal protocol_version", fatal(alert.ProtocolVersion), refused},
		{"fatal insufficient_security", fatal(alert.InsufficientSecurity), refused},
		{"late duplicate of the first answer", append([][]byte{helloRetry(t, elliptic.X25519)}, fatal(alert.HandshakeFailure)...), refused},
		{"fatal internal_error", fatal(alert.InternalError), nil},
		{"warning handshake_failure", [][]byte{alertRecord(t, alert.Warning, alert.HandshakeFailure)}, nil},
		{"retry selecting MLKEM1024", [][]byte{helloRetry(t, elliptic.Curve(tls.MLKEM1024))}, nil},
		{"not DTLS", [][]byte{[]byte("HTTP/1.1 400 Bad Request\r\n\r\n")}, nil},
		{"silence", nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			first := helloRetry(t, elliptic.X25519)
			start := func(t *testing.T) string {
				srv := startScripted(t, func(r received) [][]byte {
					if r.index == 0 {
						return [][]byte{first}
					}
					return tc.reply
				})
				t.Cleanup(func() { checkPQCOffer(t, srv.received()) })
				return srv.addr
			}
			checkScan(t, start, waitTimeout, "DTLS 1.3", suite13, tc.want)
		})
	}
}

// checkPQCOffer checks the second ClientHello, which only scans with
// misconfiguration checks send.
func checkPQCOffer(t *testing.T, hellos []*handshake.MessageClientHello) {
	if len(hellos) < 2 {
		return
	}
	groups, _ := find[*extension.SupportedGroups](hellos[1])
	if groups == nil || !slices.Equal(wireValues[tls.CurveID](groups.Groups), plugins.PQCGroups()) {
		t.Errorf("second hello groups = %+v, want %v", groups, plugins.PQCGroups())
	}
	versions, _ := find[*dtls13.OfferedVersions](hellos[1])
	if versions == nil || !slices.Equal(versions.Versions, []protocol.Version{protocol.Version1_3}) {
		t.Errorf("second hello versions = %+v, want DTLS 1.3 only", versions)
	}
}

func TestRun_PQCProbeConnection(t *testing.T) {
	t.Parallel()
	retry := helloRetry(t, elliptic.X25519)
	noGroup := handshakeRecord(t, encode(t, 0, serverHello(t, protocol.Version1_2, dtls13.SelectedVersion{Version: protocol.Version1_3})))
	refusal := alertRecord(t, alert.Fatal, alert.HandshakeFailure)
	failure := alertRecord(t, alert.Fatal, alert.InternalError)
	cases := []struct {
		name          string
		replies       [][]byte // By ClientHello, nil for silence; the last one repeats.
		onAlert       [][]byte
		firstPeerOnly bool
		wantDials     int32
		wantExchanges int
		want          []string
	}{
		{"refusal on a new connection", [][]byte{retry, refusal}, nil, false, 2, 2, pqcNotSupported("X25519")},
		{"server bound to its first peer", [][]byte{retry, refusal}, nil, true, 2, 2, nil},
		{"refusal left over from the first exchange", [][]byte{retry, nil}, [][]byte{refusal}, true, 2, 2, nil},
		{"another answer on the new connection ends the probe", [][]byte{retry, failure, refusal}, nil, false, 2, 2, nil},
		{"no probe when the first answer names no group", [][]byte{noGroup, refusal}, nil, false, 1, 1, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var srv *scripted
			start := func(t *testing.T) string {
				var firstPeer string
				srv = startScripted(t, func(r received) [][]byte {
					if r.index == 0 {
						firstPeer = r.peer
					}
					reply := tc.replies[min(r.index, len(tc.replies)-1)]
					if reply == nil || (tc.firstPeerOnly && r.peer != firstPeer) {
						return nil
					}
					return [][]byte{reply}
				}, tc.onAlert...)
				// Every exchange is closed, also one whose read deadline has passed.
				server := srv
				t.Cleanup(func() { awaitAlerts(t, server, countExchanges(server.received())) })
				return srv.addr
			}
			_, dials := checkScan(t, start, waitTimeout, "DTLS 1.3", suite13, tc.want)
			if exchanges := countExchanges(srv.received()); dials != tc.wantDials || exchanges != tc.wantExchanges {
				t.Errorf("dials, exchanges = %d, %d, want %d, %d", dials, exchanges, tc.wantDials, tc.wantExchanges)
			}
		})
	}
}

// TestRun_PQCProbeNotDialled checks that a late alert on the first connection is
// not taken for the answer to an offer that could not be made on a new one.
func TestRun_PQCProbeNotDialled(t *testing.T) {
	t.Parallel()
	srv := startScripted(t, always(helloRetry(t, elliptic.X25519)))
	conn, err := net.Dial("udp", srv.addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	service, err := (&Plugin{}).Run(conn, waitTimeout, plugins.Target{
		Address:    netip.MustParseAddrPort("192.0.2.1:4433"),
		Misconfigs: true,
		DialUDP:    func(string, time.Duration) (net.Conn, error) { return nil, net.ErrClosed },
	})
	if err != nil || service == nil || len(service.SecurityFindings) != 0 {
		t.Errorf("service, err = %+v, %v, want a service without findings", service, err)
	}
	if hellos := len(srv.received()); hellos != 1 {
		t.Errorf("hellos = %d, want none after the failed dial", hellos)
	}
}

func TestRun_DTLS12Flight(t *testing.T) {
	t.Parallel()
	const (
		ecdhe    = ciphersuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
		ecdhePSK = ciphersuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256
		rsa      = ciphersuite.ID(tls.TLS_RSA_WITH_AES_128_GCM_SHA256) // No ServerKeyExchange.
	)
	cookie := []byte("stateless-cookie")
	verify := handshakeRecord(t, encode(t, 0, &handshake.MessageHelloVerifyRequest{Version: protocol.Version1_2, Cookie: cookie}))
	helloMessage := func(suite ciphersuite.ID, randomTail string) []byte {
		msg := serverHello(t, protocol.Version1_2)
		*msg.CipherSuiteID = uint16(suite)
		copy(msg.Random.RandomBytes[handshake.RandomBytesLength-len(randomTail):], randomTail)
		return encode(t, 1, msg)
	}
	signed := func(curve elliptic.Curve) []byte {
		return encode(t, 2, &handshake.MessageServerKeyExchange{
			EllipticCurveType:  elliptic.CurveTypeNamedCurve,
			NamedCurve:         curve,
			PublicKey:          bytes.Repeat([]byte{4}, 65),
			HashAlgorithm:      hash.SHA256,
			SignatureAlgorithm: signature.ECDSA,
			Signature:          bytes.Repeat([]byte{1}, 70),
		})
	}
	keyExchange := signed(elliptic.P256)
	withHint := encode(t, 2, &handshake.MessageServerKeyExchange{
		IdentityHint:      []byte("gateway"),
		EllipticCurveType: elliptic.CurveTypeNamedCurve,
		NamedCurve:        elliptic.X25519,
		PublicKey:         bytes.Repeat([]byte{4}, 32),
	})
	doneMessage := encode(t, 3, &handshake.MessageServerHelloDone{})

	body := keyExchange[handshake.HeaderLength:]
	fragment := func(from, to int) []byte {
		return fragmentRecord(t, handshake.TypeServerKeyExchange, 2, len(body), from, body[from:to])
	}
	hello := handshakeRecord(t, helloMessage(ecdhe, ""))
	// pion does not encode supported_groups in a ServerHello, so it is appended.
	misplaced := append(helloMessage(ecdhe, ""), 0, 8, 0, 10, 0, 4, 0, 2, 0, 29)
	misplaced[3] += 10
	misplaced[11] += 10
	rsaHello := handshakeRecord(t, helloMessage(rsa, ""))
	rsaBody := helloMessage(rsa, "")[handshake.HeaderLength:]
	rsaFragment := func(from, to int) []byte {
		return fragmentRecord(t, handshake.TypeServerHello, 1, len(rsaBody), from, rsaBody[from:to])
	}
	// Far larger than any real ServerHello, because of an extension of an unknown type.
	largeBody := slices.Concat(rsaBody, []byte{0x40, 4, 0xff, 0xee, 0x40, 0}, make([]byte, 1<<14))
	largeFragment := func(from, to int) []byte {
		return fragmentRecord(t, handshake.TypeServerHello, 1, len(largeBody), from, largeBody[from:to])
	}
	done := handshakeRecord(t, doneMessage)
	fatal := alertRecord(t, alert.Fatal, alert.HandshakeFailure)
	const unrecognizedName = alert.Description(112) // pion does not name it.
	warning := alertRecord(t, alert.Warning, unrecognizedName)
	// A flight whose ServerHello random ends as RFC 8446 requires after a downgrade.
	downgraded := func(sentinel string) [][]byte {
		return [][]byte{handshakeRecord(t, helloMessage(ecdhe, sentinel)), handshakeRecord(t, keyExchange), done}
	}

	p256, none := tls13NotSupported("DTLS 1.2", "CurveP256"), tls13NotSupported("DTLS 1.2", "none")
	cases := []struct {
		name    string
		suite   ciphersuite.ID
		flight  [][]byte
		want    []string
		timeout time.Duration
	}{
		{"one message per datagram", ecdhe, [][]byte{hello, handshakeRecord(t, keyExchange), done}, p256, testTimeout},
		{"one record", ecdhe, [][]byte{handshakeRecord(t, helloMessage(ecdhe, ""), keyExchange, doneMessage)}, p256, testTimeout},
		{"three records in one datagram", ecdhe, [][]byte{slices.Concat(hello, handshakeRecord(t, keyExchange), done)}, p256, testTimeout},
		{"key exchange fragments reversed", ecdhe, [][]byte{hello, fragment(40, len(body)), fragment(0, 40), done}, p256, testTimeout},
		{"key exchange resent in other fragments", ecdhe, [][]byte{hello, fragment(0, 2), fragment(1, len(body)), done}, p256, testTimeout},
		{"key exchange fragment that adds nothing", ecdhe, [][]byte{hello, fragment(0, 2), fragment(0, 1), fragment(2, len(body)), done}, p256, testTimeout},
		{"first fragment of 2 bytes", ecdhe, [][]byte{hello, fragment(0, 2), fragment(2, len(body)), done}, p256, testTimeout},
		{
			"ECDHE_PSK with an identity hint", ecdhePSK,
			[][]byte{handshakeRecord(t, helloMessage(ecdhePSK, "")), handshakeRecord(t, withHint), done},
			tls13NotSupported("DTLS 1.2", "X25519"), testTimeout,
		},
		{"ML-KEM group under DTLS 1.2", ecdhe, [][]byte{hello, handshakeRecord(t, signed(elliptic.X25519MLKEM768)), done}, none, testTimeout},
		{"extension that belongs in a ClientHello", ecdhe, [][]byte{handshakeRecord(t, misplaced), handshakeRecord(t, keyExchange), done}, p256, testTimeout},
		{"downgraded to DTLS 1.2", ecdhe, downgraded("DOWNGRD\x01"), nil, testTimeout},
		{"downgraded without a key exchange", ecdhe, downgraded("DOWNGRD\x01")[:1], nil, testTimeout},
		{"downgraded below DTLS 1.2", ecdhe, downgraded("DOWNGRD\x00"), nil, testTimeout},
		{"fatal alert behind the ServerHello", ecdhe, [][]byte{slices.Concat(hello, fatal)}, none, testTimeout},
		{"warning before the ServerHello", rsa, [][]byte{slices.Concat(warning, rsaHello), done}, none, testTimeout},
		{"ServerHello in fragments", rsa, [][]byte{rsaFragment(0, 20), rsaFragment(20, 30), rsaFragment(30, len(rsaBody)), done}, none, testTimeout},
		{"large ServerHello in fragments", rsa, [][]byte{largeFragment(0, 9000), largeFragment(9000, len(largeBody)), done}, none, testTimeout},
		{
			"ServerHello fragments sent again after a loss", rsa,
			[][]byte{rsaFragment(0, 30), rsaFragment(0, 20), rsaFragment(20, len(rsaBody)), done}, none, testTimeout,
		},
		{"suite without ECDHE", rsa, [][]byte{rsaHello, done}, none, testTimeout},
		{
			"endless ServerKeyExchange", ecdhe,
			[][]byte{hello, fragmentRecord(t, handshake.TypeServerKeyExchange, 2, 1<<20, 0, bytes.Repeat([]byte{1}, maxKeyExchangePrefix))},
			none, testTimeout,
		},
		{"ServerKeyExchange never arrives", ecdhe, [][]byte{hello, done}, none, waitTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			start := func(t *testing.T) string {
				srv := startScripted(t, func(r received) [][]byte {
					if r.index == 0 {
						return [][]byte{verify, verify}
					}
					return tc.flight
				})
				t.Cleanup(func() { checkCookieExchange(t, srv, cookie) })
				return srv.addr
			}
			began := time.Now()
			checkScan(t, start, tc.timeout, "DTLS 1.2", tc.suite.String(), tc.want)
			// Only a missing ServerKeyExchange is waited for, and then only for waitTimeout.
			if elapsed := time.Since(began); elapsed >= testTimeout {
				t.Errorf("scans took %v", elapsed)
			}
		})
	}
}

func checkCookieExchange(t *testing.T, srv *scripted, cookie []byte) {
	// The closing alert follows every hello, so the count is final once it arrives.
	awaitAlerts(t, srv, 1)
	hellos := srv.received()
	if len(hellos) != 2 {
		t.Errorf("hellos = %d, want 2", len(hellos))
		return
	}
	if hellos[1].Random != hellos[0].Random || !bytes.Equal(hellos[1].Cookie, cookie) {
		t.Errorf("second hello: same random = %v, cookie = %q", hellos[1].Random == hellos[0].Random, hellos[1].Cookie)
	}
}

func TestRun_NoService(t *testing.T) {
	t.Parallel()
	hello := encode(t, 0, serverHello(t, protocol.Version1_2))
	body := hello[handshake.HeaderLength:]
	selecting := func(suite uint16, extensions ...extension.Value) []byte {
		msg := serverHello(t, protocol.Version1_2, extensions...)
		*msg.CipherSuiteID = suite
		return handshakeRecord(t, encode(t, 0, msg))
	}
	cases := []struct {
		name  string
		reply func(received) [][]byte
	}{
		{"silence", always()},
		{"UDP echo", func(r received) [][]byte { return [][]byte{r.datagram} }},
		{"HTTP text", always([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))},
		{"warning alert", always(alertRecord(t, alert.Warning, alert.HandshakeFailure))},
		{"encrypted alert", always(record(t, protocol.ContentTypeAlert, 1, []byte{2, 40}))},
		{"alert without a description", always(record(t, protocol.ContentTypeAlert, 0, []byte{2}))},
		{"fatal alert in a TLS record", always([]byte{21, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40})},
		{"truncated message", always(handshakeRecord(t, hello[:len(hello)-1]))},
		// A consistent header over a body that stops inside the random.
		{"malformed ServerHello", always(handshakeRecord(t, []byte{2, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0xfe, 0xfd, 0}))},
		{"ServerHello in epoch 1", always(record(t, protocol.ContentTypeHandshake, 1, hello))},
		{"unknown version", always(handshakeRecord(t, encode(t, 0, serverHello(t, protocol.Version(0x0303)))))},
		{"retry selecting an unoffered group", always(helloRetry(t, elliptic.Curve(0x001E)))},
		{"suite that was not offered", always(selecting(0x0001))},
		{"renegotiation signal as the suite", always(selecting(emptyRenegotiationSCSV))},
		{"DTLS 1.3 suite with DTLS 1.2", always(selecting(tls.TLS_AES_128_GCM_SHA256))},
		{"DTLS 1.2 suite with DTLS 1.3", always(selecting(
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, dtls13.SelectedVersion{Version: protocol.Version1_3}))},
		{"first fragment of a longer ServerHello", always(fragmentRecord(t, handshake.TypeServerHello, 0, len(body)+10, 0, body))},
		{"later fragment of a cookie request", always(fragmentRecord(t, handshake.TypeHelloVerifyRequest, 0, 35, 20, bytes.Repeat([]byte{4}, 15)))},
		{"later fragment of a ServerHello", always(fragmentRecord(t, handshake.TypeServerHello, 0, len(body), 1, body))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := startScripted(t, tc.reply)
			began := time.Now()
			service, dials := scan(t, srv.addr, testHost, waitTimeout, true)
			if elapsed := time.Since(began); elapsed >= 2*waitTimeout {
				t.Errorf("scan took %v with a %v timeout", elapsed, waitTimeout)
			}
			if service != nil || dials != 1 {
				t.Errorf("service = %+v, dials = %d, want none and 1", service, dials)
			}
		})
	}
}

func TestRun_ServerName(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, host, want string }{
		{"hostname", testHost, testHost},
		{"trailing dot", testHost + ".", testHost},
		{"empty", "", ""},
		{"IPv4", "192.0.2.7", ""},
		{"IPv6", "2001:db8::1", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sni, present := find[*extension.ServerNameOffer](firstHello(t, tc.host))
			if present != (tc.want != "") || (present && sni.ServerName != tc.want) {
				t.Errorf("server_name = %+v, want %q", sni, tc.want)
			}
		})
	}
}

// firstHello returns the ClientHello that a server receives from a scan of host.
func firstHello(t *testing.T, host string) *handshake.MessageClientHello {
	t.Helper()
	srv := startScripted(t, always(alertRecord(t, alert.Fatal, alert.HandshakeFailure)))
	scan(t, srv.addr, host, testTimeout, false)
	hellos := srv.received()
	if len(hellos) == 0 {
		t.Fatal("no hello received")
	}
	return hellos[0]
}

func TestRun_OfferedCipherSuites(t *testing.T) {
	t.Parallel()
	ids := firstHello(t, testHost).CipherSuiteIDs
	if len(ids) == 0 || ids[len(ids)-1] != emptyRenegotiationSCSV {
		t.Fatalf("offer does not end with the renegotiation SCSV: %#04x", ids)
	}
	var names []string
	for _, id := range ids[:len(ids)-1] {
		name := cipherSuiteName(ciphersuite.ID(id))
		if strings.HasPrefix(name, "0x") || slices.Contains(names, name) {
			t.Errorf("suite %s has no name or is offered twice", name)
		}
		names = append(names, name)
	}
	last := -1
	for _, name := range []string{
		"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_AES_128_CCM_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		"TLS_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_PSK_WITH_AES_256_GCM_SHA384",
		"TLS_RSA_WITH_AES_128_CBC_SHA",
		"TLS_PSK_WITH_AES_256_CCM_8",
		"TLS_ECDHE_RSA_WITH_RC4_128_SHA",
		"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
	} {
		position := slices.Index(names, name)
		if position <= last {
			t.Errorf("suite %s is at position %d, want it after position %d", name, position, last)
		}
		last = position
	}
}

func TestRun_OffersRawPublicKeys(t *testing.T) {
	t.Parallel()
	datagrams := make(chan []byte, helloAttempts)
	srv := startScripted(t, func(r received) [][]byte {
		datagrams <- r.datagram
		return nil
	})
	scan(t, srv.addr, testHost, waitTimeout, false)
	// pion does not decode these extensions. Each lists X.509, then raw public key.
	for _, want := range [][]byte{{0, 19, 0, 3, 2, 0, 2}, {0, 20, 0, 3, 2, 0, 2}} {
		if hello := <-datagrams; !bytes.Contains(hello, want) {
			t.Errorf("hello lacks extension %x: %x", want, hello)
		}
	}
}

func TestRun_LostDatagrams(t *testing.T) {
	t.Parallel()
	verify := handshakeRecord(t, encode(t, 0, &handshake.MessageHelloVerifyRequest{Version: protocol.Version1_2, Cookie: []byte("cookie")}))
	hello := handshakeRecord(t, encode(t, 1, serverHello(t, protocol.Version1_2)))
	retry := helloRetry(t, elliptic.X25519)
	mlkem := helloRetry(t, elliptic.X25519MLKEM768)
	refusal := alertRecord(t, alert.Fatal, alert.HandshakeFailure)
	noise := []byte("noise")
	legacy := tls13NotSupported("DTLS 1.2", "none")
	cases := []struct {
		name, version, suite string
		replies              [][]byte // By ClientHello, nil where a datagram is lost.
		want                 []string
	}{
		{"first hello", "DTLS 1.2", suite12, [][]byte{nil, verify, hello}, legacy},
		{"first hello twice", "DTLS 1.2", suite12, [][]byte{nil, nil, verify, hello}, legacy},
		{"hello with the cookie", "DTLS 1.2", suite12, [][]byte{verify, nil, hello}, legacy},
		{"ML-KEM offer", "DTLS 1.3", suite13, [][]byte{retry, nil, refusal, refusal}, pqcNotSupported("X25519")},
		{"ML-KEM offer, then only the repetition is refused", "DTLS 1.3", suite13, [][]byte{retry, nil, refusal, mlkem}, nil},
		{"ML-KEM offer on both connections", "DTLS 1.3", suite13, [][]byte{retry, nil, refusal, nil, refusal}, nil},
		{"answered with noise", "DTLS 1.2", suite12, [][]byte{noise, noise, hello}, legacy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			start := func(t *testing.T) string {
				var last []byte
				return startScripted(t, func(r received) [][]byte {
					// A repeated record would be dropped as a replay, a changed message as a new one.
					if r.index > 0 && r.index <= len(tc.replies) && tc.replies[r.index-1] == nil &&
						(bytes.Equal(r.datagram, last) || !bytes.Equal(r.datagram[recordlayer.FixedHeaderSize:], last[recordlayer.FixedHeaderSize:])) {
						t.Errorf("hello %d does not repeat the lost message in a new record", r.index)
					}
					last = r.datagram
					if r.index >= len(tc.replies) || tc.replies[r.index] == nil {
						return nil
					}
					return [][]byte{tc.replies[r.index]}
				}).addr
			}
			checkScan(t, start, waitTimeout, tc.version, tc.suite, tc.want)
		})
	}
}

// TestRun_ChattyServer checks that other datagrams neither delay nor add hellos.
func TestRun_ChattyServer(t *testing.T) {
	t.Parallel()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var hellos atomic.Int32
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, maxDatagramSize)
		for {
			_, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if protocol.ContentType(buf[0]) != protocol.ContentTypeHandshake || hellos.Add(1) > 1 {
				continue
			}
			wg.Go(func() {
				for {
					if _, err := conn.WriteToUDP([]byte("noise"), peer); err != nil {
						return
					}
					time.Sleep(waitTimeout / 50)
				}
			})
		}
	})
	service, _ := scan(t, conn.LocalAddr().String(), testHost, waitTimeout, false)
	_ = conn.Close()
	wg.Wait()
	if n := hellos.Load(); service != nil || n != helloAttempts {
		t.Errorf("service, hellos = %v, %d, want none and %d", service, n, helloAttempts)
	}
}

// TestRun_NoSelection covers servers that speak DTLS but accept no offer.
func TestRun_NoSelection(t *testing.T) {
	t.Parallel()
	verify := handshakeRecord(t, encode(t, 0, &handshake.MessageHelloVerifyRequest{Version: protocol.Version1_2, Cookie: []byte("cookie")}))
	fatal := alertRecord(t, alert.Fatal, alert.HandshakeFailure)
	cases := []struct {
		name          string
		first, cookie []byte // Answers to a hello without and with a cookie.
	}{
		{"alert", fatal, nil},
		{"alert from a Cisco ASA", []byte{21, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 2, 40, 0, 0, 0, 0, 0}, nil},
		{"alert before a ServerHello", slices.Concat(fatal, handshakeRecord(t, encode(t, 0, serverHello(t, protocol.Version1_2)))), nil},
		{"cookie request, then alert", verify, fatal},
		{"cookie request, then silence", verify, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			start := func(t *testing.T) string {
				return startScripted(t, func(r received) [][]byte {
					if len(r.hello.Cookie) == 0 {
						return [][]byte{tc.first}
					}
					return [][]byte{tc.cookie}
				}).addr
			}
			if detection, dials := checkScan(t, start, waitTimeout, "", "", nil); detection != 2 || dials != 2 {
				t.Errorf("dials = %d and %d, want 2 for the PSK offer", detection, dials)
			}
		})
	}
}

// deafConn accepts every write and has nothing to read.
type deafConn struct{ net.Conn }

func (deafConn) Write(b []byte) (int, error)     { return len(b), nil }
func (deafConn) SetReadDeadline(time.Time) error { return os.ErrDeadlineExceeded }

// TestExchange_HostileFragments checks that fragments cannot make the plugin
// decode or store much more than it receives. It is not parallel, because it
// measures the allocations of the whole process.
func TestExchange_HostileFragments(t *testing.T) {
	const limit = 1 << 20
	fragment := func(kind handshake.Type, length, offset int, body []byte) message {
		return message{header: handshake.Header{Type: kind, Length: uint32(length), FragmentOffset: uint32(offset)}, body: body}
	}
	thenEmpty := func(kind handshake.Type, body []byte) []message {
		empty := fragment(kind, len(body), len(body), nil)
		return append([]message{fragment(kind, len(body), 0, body)}, slices.Repeat([]message{empty}, 50_000)...)
	}
	rejected := serverHello(t, protocol.Version(0x0303))
	endless := func(length int) (fragments []message) {
		for i := range 100 {
			fragments = append(fragments, fragment(handshake.TypeServerHello, length, i*50_000, make([]byte, 50_000)))
		}
		return fragments
	}
	keyExchange := func(e *exchange) error {
		e.selected.cipherSuite = ciphersuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256
		e.keyExchangeGroup()
		return os.ErrDeadlineExceeded
	}
	cases := []struct {
		name    string
		pending []message
		read    func(*exchange) error
	}{
		{"empty after a rejected ServerHello", thenEmpty(handshake.TypeServerHello, encode(t, 0, rejected)[handshake.HeaderLength:]), (*exchange).negotiate},
		{"endless ServerHello", endless(1<<24 - 1), (*exchange).negotiate},
		{"ServerHello beyond its length", endless(100), (*exchange).negotiate},
		// The message ends behind an identity hint, which every decoding copies.
		{"empty after a partial ServerKeyExchange", thenEmpty(handshake.TypeServerKeyExchange, append([]byte{0, 98}, make([]byte, 98)...)), keyExchange},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newExchange(deafConn{}, testTimeout, anyVersionOffer(), testHost)
			e.pending = tc.pending
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			err := tc.read(e)
			runtime.ReadMemStats(&after)
			if !errors.Is(err, os.ErrDeadlineExceeded) || len(e.pending) != 0 {
				t.Errorf("error = %v with %d messages left", err, len(e.pending))
			}
			if got := after.TotalAlloc - before.TotalAlloc; got > limit {
				t.Errorf("allocated %d bytes, want at most %d", got, limit)
			}
		})
	}
}

func TestRun_PSKServer(t *testing.T) {
	t.Parallel()
	const psk = ciphersuite.TLS_PSK_WITH_AES_128_CCM_8
	verify := handshakeRecord(t, encode(t, 0, &handshake.MessageHelloVerifyRequest{Version: protocol.Version1_2, Cookie: []byte("cookie")}))
	pskHello := serverHello(t, protocol.Version1_2)
	*pskHello.CipherSuiteID = uint16(psk)
	pskAnswer := handshakeRecord(t, encode(t, 1, pskHello))
	copy(pskHello.Random.RandomBytes[handshake.RandomBytesLength-8:], "DOWNGRD\x01")
	downgraded := handshakeRecord(t, encode(t, 1, pskHello))
	late := handshakeRecord(t, encode(t, 1, serverHello(t, protocol.Version1_2)))
	fatal := alertRecord(t, alert.Fatal, alert.HandshakeFailure)
	legacy := tls13NotSupported("DTLS 1.2", "none")
	cases := []struct {
		name, suite string
		refusal     [][]byte // Answers an offer that is not limited to PSK suites up to DTLS 1.2.
		answer      []byte
		want        []string
	}{
		{"silent on other suites", psk.String(), nil, pskAnswer, legacy},
		{"refusing other suites", psk.String(), [][]byte{fatal}, pskAnswer, legacy},
		{"refusing them twice", psk.String(), [][]byte{fatal, fatal}, pskAnswer, legacy},
		{"supporting DTLS 1.3", psk.String(), [][]byte{fatal}, downgraded, nil},
		{"late answer to the first offer", suite12, nil, slices.Concat(late, fatal), legacy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			start := func(t *testing.T) string {
				associations := map[string]handshake.Random{}
				return startScripted(t, func(r received) [][]byte {
					if random, ok := associations[r.peer]; ok && random != r.hello.Random {
						return nil // A second hello from one port looks like a replay.
					}
					associations[r.peer] = r.hello.Random
					if len(r.hello.Cookie) == 0 {
						return [][]byte{verify}
					}
					versions, _ := find[*dtls13.OfferedVersions](r.hello)
					ids := r.hello.CipherSuiteIDs
					if slices.Contains(versions.Versions, protocol.Version1_3) ||
						slices.Contains(ids, tls.TLS_RSA_WITH_AES_128_GCM_SHA256) || slices.Contains(ids, tls.TLS_AES_128_GCM_SHA256) {
						return tc.refusal
					}
					return [][]byte{tc.answer}
				}).addr
			}
			checkScan(t, start, waitTimeout, "DTLS 1.2", tc.suite, tc.want)
		})
	}
}

func TestRun_DTLS10(t *testing.T) {
	t.Parallel()
	flight := handshakeRecord(t, encode(t, 0, serverHello(t, protocol.Version1_0)))
	fatal := alertRecord(t, alert.Fatal, alert.HandshakeFailure)
	start := func(t *testing.T) string { return startScripted(t, always(flight, fatal)).addr }
	checkScan(t, start, testTimeout, "DTLS 1.0", suite12, tls13NotSupported("DTLS 1.0", "none"))
}

func TestPortPriority(t *testing.T) {
	t.Parallel()
	var got []uint16
	for port := range 1 << 16 {
		if (&Plugin{}).PortPriority(uint16(port)) {
			got = append(got, uint16(port))
		}
	}
	if want := []uint16{443, 3391, 4433, 5061, 5349, 5684, 6514}; !slices.Equal(got, want) {
		t.Errorf("priority ports = %v, want %v", got, want)
	}
}

func FuzzNegotiate(f *testing.F) {
	f.Add(helloRetry(f, elliptic.X25519))
	f.Add(handshakeRecord(f, encode(f, 0, serverHello(f, protocol.Version1_2))))
	f.Add(alertRecord(f, alert.Fatal, alert.HandshakeFailure))
	f.Fuzz(func(t *testing.T, datagram []byte) {
		client, server := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer server.Close()
			if _, err := server.Read(make([]byte, maxDatagramSize)); err == nil {
				_, _ = server.Write(datagram)
			}
		}()
		exchange := newExchange(client, time.Second, anyVersionOffer(), testHost)
		err := exchange.negotiate()
		if err == nil {
			exchange.keyExchangeGroup()
		}
		_ = client.Close()
		<-done
		if err == nil && versionNames[exchange.selected.version] == "" {
			t.Errorf("accepted unnamed version %v", exchange.selected.version)
		}
	})
}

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

package plugins

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const wantProbedGroups = "probed_pqc_groups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024,MLKEM1024"

var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

type countingDialer struct {
	addr  string
	calls atomic.Int32
}

func (d *countingDialer) dial() (net.Conn, error) {
	d.calls.Add(1)
	return net.DialTimeout("tcp", d.addr, 3*time.Second)
}

func serveEach(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				handle(c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startKXServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	return serveEach(t, func(c net.Conn) {
		srv := tls.Server(c, cfg)
		if srv.Handshake() == nil {
			_, _ = io.Copy(io.Discard, srv)
		}
	})
}

func kxServerConfig(t *testing.T, groups ...tls.CurveID) *tls.Config {
	t.Helper()
	return &tls.Config{
		Certificates:     []tls.Certificate{generateSelfSignedTLSCert(t)},
		CurvePreferences: groups,
	}
}

func clientConfig(groups ...tls.CurveID) *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, CurvePreferences: groups} //nolint:gosec
}

func dialTLSConn(t *testing.T, addr string, cfg *tls.Config) *tls.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	cli := tls.Client(raw, cfg)
	if err := cli.Handshake(); err != nil {
		_ = raw.Close()
		t.Fatalf("handshake %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func idsOf(findings []SecurityFinding) []string {
	ids := make([]string, len(findings))
	for i, f := range findings {
		ids[i] = f.ID
	}
	return ids
}

func findingByID(findings []SecurityFinding, id string) (SecurityFinding, bool) {
	for _, f := range findings {
		if f.ID == id {
			return f, true
		}
	}
	return SecurityFinding{}, false
}

func TestKeyExchange_ProbedGroupAccepted(t *testing.T) {
	for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024} {
		t.Run(group.String(), func(t *testing.T) {
			addr := startKXServer(t, kxServerConfig(t, group))
			d := &countingDialer{addr: addr}
			if findings := keyExchangeFindings(nil, 0, d.dial, ""); findings != nil {
				t.Fatalf("probe: findings = %+v, want none", findings)
			}
			if n := d.calls.Load(); n != 1 {
				t.Fatalf("probe: dials = %d, want 1", n)
			}
			state := dialTLSConn(t, addr, clientConfig(group)).ConnectionState()
			if state.CurveID != group {
				t.Fatalf("negotiated group = %v, want %v", state.CurveID, group)
			}
			if findings := keyExchangeFindings(&state, 0, d.dial, ""); findings != nil {
				t.Fatalf("negotiated %v: findings = %+v, want none", group, findings)
			}
			if n := d.calls.Load(); n != 1 {
				t.Fatalf("negotiated %v: dials = %d, want no further dial", group, n)
			}
		})
	}
}

func TestKeyExchange_ClassicalPreferredAcceptsPQCOnly(t *testing.T) {
	cfg := kxServerConfig(t)
	classical := kxServerConfig(t, classicalGroups...)
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(hello.SupportedCurves, tls.X25519) {
			return classical, nil
		}
		return nil, nil
	}
	addr := startKXServer(t, cfg)
	state := dialTLSConn(t, addr, clientConfig()).ConnectionState()
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519 {
		t.Fatalf("initial = %s/%v, want TLS 1.3/X25519", TLSVersionName(state.Version), state.CurveID)
	}
	d := &countingDialer{addr: addr}
	if findings := keyExchangeFindings(&state, 0, d.dial, ""); findings != nil {
		t.Fatalf("findings = %+v, want none", findings)
	}
	if n := d.calls.Load(); n != 1 {
		t.Fatalf("dials = %d, want 1", n)
	}
}

func TestCheckTLS_TLS13ClassicalOnly(t *testing.T) {
	addr := startKXServer(t, kxServerConfig(t, classicalGroups...))
	findings := CheckTLS(dialTLSConn(t, addr, clientConfig()))
	if _, ok := findingByID(findings, FindingTLSNoTLS13); ok {
		t.Fatalf("unexpected tls-no-tls13 in %+v", findings)
	}
	pqc, ok := findingByID(findings, FindingTLSNoPQC)
	if !ok {
		t.Fatalf("missing tls-no-pqc in %+v", findings)
	}
	want := "reason=pqc_not_supported, negotiated_version=TLS 1.3, negotiated_group=X25519, " + wantProbedGroups
	if pqc.Evidence != want {
		t.Fatalf("evidence = %q, want %q", pqc.Evidence, want)
	}
}

func TestProbeTLSMisconfigs_WithoutInitialHandshake(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaCert := makeTLSCertWithKey(t, key, &key.PublicKey)
	cases := []struct {
		name       string
		maxVersion uint16
		suites     []uint16
		negotiated string
	}{
		{"TLS 1.2 ECDHE", tls.VersionTLS12, nil, "negotiated_version=TLS 1.2, negotiated_group=X25519"},
		{"TLS 1.2 static RSA", tls.VersionTLS12, []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}, "negotiated_version=TLS 1.2, negotiated_group=none"},
		{"TLS 1.1", tls.VersionTLS11, nil, "negotiated_version=TLS 1.1, negotiated_group=X25519"},
		{"TLS 1.0 to 1.3", tls.VersionTLS13, nil, "negotiated_version=TLS 1.3, negotiated_group=X25519"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := startKXServer(t, &tls.Config{
				Certificates:     []tls.Certificate{rsaCert},
				MinVersion:       tls.VersionTLS10,
				MaxVersion:       tc.maxVersion,
				CipherSuites:     tc.suites,
				CurvePreferences: classicalGroups,
			})
			findings := ProbeTLSMisconfigs((&countingDialer{addr: addr}).dial, "")
			wantPQC := "reason=tls13_not_supported, " + tc.negotiated + ", " + wantProbedGroups
			wantNoTLS13 := tc.negotiated
			if tc.maxVersion == tls.VersionTLS13 {
				wantPQC, wantNoTLS13 = "reason=pqc_not_supported, "+tc.negotiated+", "+wantProbedGroups, ""
				if _, ok := findingByID(findings, "tls-weak-version-10"); !ok {
					t.Fatalf("raw TLS 1.0 probe got no ServerHello: %+v", findings)
				}
			}
			if noTLS13, _ := findingByID(findings, FindingTLSNoTLS13); noTLS13.Evidence != wantNoTLS13 {
				t.Errorf("tls-no-tls13 evidence = %q, want %q", noTLS13.Evidence, wantNoTLS13)
			}
			if pqc, _ := findingByID(findings, FindingTLSNoPQC); pqc.Evidence != wantPQC {
				t.Errorf("tls-no-pqc evidence = %q, want %q", pqc.Evidence, wantPQC)
			}
		})
	}
}

func TestProbeTLSMisconfigs_WeakOnlyListener(t *testing.T) {
	bothFindings := []string{FindingTLSNoTLS13, FindingTLSNoPQC}
	weakOnly := func(tls13Alert byte, legacyHello bool) func(net.Conn, []byte) {
		return func(c net.Conn, rec []byte) {
			suites, _ := cipherSuitesFromClientHelloRecord(rec)
			switch {
			case clientHelloIsWeakOnly(rec):
				if legacyHello {
					_ = writeRawServerHello(c, 0x0034)
				}
			case !slices.ContainsFunc(suites, func(id uint16) bool { return id>>8 != 0x13 }):
				_ = writeTLSAlert(c, 0x02, tls13Alert)
			default:
				_ = writeTLSAlert(c, 0x02, 40)
			}
		}
	}
	cases := []struct {
		name    string
		reply   func(net.Conn, []byte)
		want    []string
		version string
	}{
		{"refuses TLS 1.3 and answers a weak hello", weakOnly(70, true), bothFindings, "TLS 1.2"},
		{"handshake_failure to a TLS 1.3 hello and answers a weak hello", weakOnly(40, true), nil, ""},
		{"refuses TLS 1.3 and answers no weak hello", weakOnly(70, false), nil, ""},
		{"answers every hello with an SSL 3.0 ServerHello", func(c net.Conn, _ []byte) {
			_, _ = c.Write(serverHelloRecord(versionSSL30))
		}, bothFindings, "SSL 3.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := serveEach(t, func(c net.Conn) {
				rec, err := readTLSRecord(c)
				if err != nil {
					return
				}
				tc.reply(c, rec)
				_, _ = io.Copy(io.Discard, c)
			})
			findings := ProbeTLSMisconfigs((&countingDialer{addr: addr}).dial, "")
			got := slices.DeleteFunc(idsOf(findings), func(id string) bool { return !slices.Contains(bothFindings, id) })
			if !slices.Equal(got, tc.want) {
				t.Fatalf("key-exchange findings = %v, want %v (all findings %+v)", got, tc.want, findings)
			}
			want := "reason=tls13_not_supported, negotiated_version=" + tc.version + ", negotiated_group=none, " + wantProbedGroups
			if pqc, ok := findingByID(findings, FindingTLSNoPQC); ok && pqc.Evidence != want {
				t.Errorf("tls-no-pqc evidence = %q, want %q", pqc.Evidence, want)
			}
		})
	}
}

func TestCheckTLS_RawDialConnPreamble(t *testing.T) {
	cfg := kxServerConfig(t)
	cfg.MaxVersion = tls.VersionTLS12
	addr := serveEach(t, func(c net.Conn) {
		if _, err := c.Write([]byte("220 ready\r\n")); err != nil {
			return
		}
		srv := tls.Server(c, cfg)
		if srv.Handshake() == nil {
			_, _ = io.Copy(io.Discard, srv)
		}
	})
	dial := func() (net.Conn, error) {
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(c, make([]byte, len("220 ready\r\n"))); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	}
	raw, err := dial()
	if err != nil {
		t.Fatalf("initial dial: %v", err)
	}
	tconn := tls.Client(raw, clientConfig())
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("initial handshake: %v", err)
	}
	t.Cleanup(func() { _ = tconn.Close() })

	findings := CheckTLS(&RawDialConn{Conn: tconn, Dial: dial})
	if got := idsOf(findings); !slices.Contains(got, FindingTLSNoTLS13) || !slices.Contains(got, FindingTLSNoPQC) {
		t.Fatalf("ids = %v, want tls-no-tls13 and tls-no-pqc", got)
	}
}

func TestCheckTLS_AbruptCloseOnPQCHello(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reset bool
	}{{"EOF", false}, {"reset", true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := kxServerConfig(t, classicalGroups...)
			cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				if !slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768) {
					return nil, nil
				}
				if tcp, ok := hello.Conn.(*net.TCPConn); ok && tc.reset {
					_ = tcp.SetLinger(0)
				}
				_ = hello.Conn.Close()
				return nil, errors.New("post-quantum hello dropped")
			}
			addr := startKXServer(t, cfg)
			findings := CheckTLS(dialTLSConn(t, addr, clientConfig(classicalGroups...)))
			pqc, ok := findingByID(findings, FindingTLSNoPQC)
			if !ok {
				t.Fatalf("missing tls-no-pqc in %+v", findings)
			}
			if !strings.Contains(pqc.Evidence, "reason=pqc_not_supported, negotiated_version=TLS 1.3, negotiated_group=X25519") {
				t.Fatalf("tls-no-pqc evidence = %q", pqc.Evidence)
			}
			if _, ok := findingByID(findings, FindingTLSNoTLS13); ok {
				t.Fatalf("unexpected tls-no-tls13 in %+v", findings)
			}
		})
	}
}

func TestKeyExchange_MTLS13(t *testing.T) {
	cases := []struct {
		name    string
		groups  []tls.CurveID
		wantIDs []string
	}{
		{name: "post-quantum capable"},
		{name: "classical only", groups: classicalGroups, wantIDs: []string{FindingTLSNoPQC}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := kxServerConfig(t, tc.groups...)
			cfg.ClientAuth = tls.RequireAnyClientCert
			addr := startKXServer(t, cfg)
			state := dialTLSConn(t, addr, clientConfig()).ConnectionState()
			findings := keyExchangeFindings(&state, 0, (&countingDialer{addr: addr}).dial, "")
			if got := idsOf(findings); !slices.Equal(got, tc.wantIDs) {
				t.Fatalf("ids = %v, want %v", got, tc.wantIDs)
			}
		})
	}
}

func TestKeyExchange_FailClosed(t *testing.T) {
	cases := []struct {
		name  string
		start func(t *testing.T) string
	}{
		{"banner writer", func(t *testing.T) string {
			return serveEach(t, func(c net.Conn) {
				_, _ = c.Write([]byte("220 smtp.example ESMTP ready\r\n"))
				_, _ = io.Copy(io.Discard, c)
			})
		}},
		{"stalls on a post-quantum hello", func(t *testing.T) string {
			cfg := kxServerConfig(t, classicalGroups...)
			cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				if slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768) {
					time.Sleep(weakCipherProbeTimeout + time.Second)
				}
				return nil, nil
			}
			return startKXServer(t, cfg)
		}},
		{"closes after hello", func(t *testing.T) string {
			return serveEach(t, func(c net.Conn) { _, _ = readTLSRecord(c) })
		}},
		{"closed port", func(t *testing.T) string {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			_ = ln.Close()
			return ln.Addr().String()
		}},
		{"SNI required", func(t *testing.T) string {
			cfg := kxServerConfig(t, classicalGroups...)
			cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				if hello.ServerName == "" {
					return nil, errors.New("sni required")
				}
				return nil, nil
			}
			return startKXServer(t, cfg)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			addr := tc.start(t)
			initial := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}
			if findings := keyExchangeFindings(&initial, 0, (&countingDialer{addr: addr}).dial, ""); findings != nil {
				t.Errorf("with initial handshake: findings = %+v, want none", findings)
			}
			if findings := keyExchangeFindings(nil, tls.VersionTLS12, (&countingDialer{addr: addr}).dial, ""); findings != nil {
				t.Errorf("with legacy ServerHello: findings = %+v, want none", findings)
			}
		})
	}
}

func TestProbeTLSMisconfigs_ForwardsSNI(t *testing.T) {
	cfg := kxServerConfig(t, classicalGroups...)
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName != "svc.example.com" {
			return nil, errors.New("wrong sni")
		}
		return nil, nil
	}
	addr := startKXServer(t, cfg)

	assert.Empty(t, ProbeTLSMisconfigs((&countingDialer{addr: addr}).dial, ""))

	findings := ProbeTLSMisconfigs((&countingDialer{addr: addr}).dial, "svc.example.com")
	_, hasNoTLS13 := findingByID(findings, FindingTLSNoTLS13)
	assert.False(t, hasNoTLS13)
	pqc, ok := findingByID(findings, FindingTLSNoPQC)
	require.True(t, ok)
	want := "reason=pqc_not_supported, negotiated_version=TLS 1.3, negotiated_group=X25519, " + wantProbedGroups
	assert.Equal(t, want, pqc.Evidence)
}

func TestProbeHandshake_PeerResponses(t *testing.T) {
	alert := func(desc byte) func(net.Conn) {
		return func(c net.Conn) { _ = writeTLSAlert(c, 0x02, desc) }
	}
	cases := []struct {
		name  string
		reply func(net.Conn)
		want  HandshakeOutcome
	}{
		{"handshake_failure", alert(40), HandshakeRejected},
		{"illegal_parameter", alert(47), HandshakeRejected},
		{"protocol_version", alert(70), HandshakeVersionRefused},
		{"insufficient_security", alert(71), HandshakeRejected},
		{"bad_certificate", alert(42), HandshakeInconclusive},
		{"unrecognized_name", alert(112), HandshakeInconclusive},
		{"certificate_required", alert(116), HandshakeInconclusive},
		{"TLS 1.2 ServerHello", func(c net.Conn) { _, _ = c.Write(serverHelloRecord(tls.VersionTLS12)) }, HandshakeVersionRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := serveEach(t, func(c net.Conn) {
				if _, err := readTLSRecord(c); err != nil {
					return
				}
				tc.reply(c)
				_, _ = io.Copy(io.Discard, c)
			})
			if _, got := probeHandshake((&countingDialer{addr: addr}).dial, pqcOnlyProbeConfig("")); got != tc.want {
				t.Fatalf("classified as %d, want %d", got, tc.want)
			}
		})
	}
}

func TestClassifyHandshakeError_WindowsResets(t *testing.T) {
	for _, errno := range []syscall.Errno{10053, 10054} {
		err := &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("wsarecv", errno)}
		if got := ClassifyHandshakeError(err); got != HandshakeAbrupt {
			t.Errorf("errno %d classified as %d, want %d", errno, got, HandshakeAbrupt)
		}
	}
}

func TestFindingCatalog_KeyExchangeEntries(t *testing.T) {
	svc := Service{SecurityFindings: NoPQCFindings("TLS 1.2", false, 0)}
	svc.EnrichFindings()
	for _, f := range svc.SecurityFindings {
		if f.Title == "" || f.Recommendation == "" {
			t.Errorf("%s has no catalog entry: %+v", f.ID, f)
		}
	}
}

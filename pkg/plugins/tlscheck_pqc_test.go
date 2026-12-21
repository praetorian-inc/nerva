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
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const wantProbedGroups = "probed_pqc_groups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024"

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

func scanLikeClientConfig() *tls.Config {
	var suites []uint16
	for _, s := range tls.CipherSuites() {
		suites = append(suites, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		suites = append(suites, s.ID)
	}
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
	}
}

func dialTLSState(t *testing.T, addr string, cfg *tls.Config) tls.ConnectionState {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	cli := tls.Client(raw, cfg)
	if err := cli.Handshake(); err != nil {
		t.Fatalf("handshake %s: %v", addr, err)
	}
	return cli.ConnectionState()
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

func classicalOnlyTLS13State() tls.ConnectionState {
	return tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}
}

func offersHybridGroup(hello *tls.ClientHelloInfo) bool {
	return slices.ContainsFunc(hello.SupportedCurves, IsPQCHybridGroup)
}

func startPQCIntolerantServer(t *testing.T, reset bool) string {
	t.Helper()
	cfg := kxServerConfig(t, ClassicalTLSGroups()...)
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if !offersHybridGroup(hello) {
			return nil, nil
		}
		if tcp, ok := hello.Conn.(*net.TCPConn); ok && reset {
			_ = tcp.SetLinger(0)
		}
		_ = hello.Conn.Close()
		return nil, errors.New("hybrid hello dropped")
	}
	return startKXServer(t, cfg)
}

func startAlertServer(t *testing.T, alert byte) string {
	t.Helper()
	return serveEach(t, func(c net.Conn) {
		if _, err := readTLSRecord(c); err != nil {
			return
		}
		_ = writeTLSAlert(c, 0x02, alert)
		_, _ = io.Copy(io.Discard, c)
	})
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

func TestNoPQCFindings_EvidenceFormat(t *testing.T) {
	cases := []struct {
		name      string
		version   string
		tls13     bool
		group     tls.CurveID
		wantIDs   []string
		wantPQC   string
		wantTLS13 string
	}{
		{
			name: "TLS 1.3 X25519", version: "TLS 1.3", tls13: true, group: tls.X25519,
			wantIDs: []string{FindingTLSNoPQC},
			wantPQC: "reason=pqc_not_supported, negotiated_version=TLS 1.3, negotiated_group=X25519, " + wantProbedGroups,
		},
		{
			name: "TLS 1.2 CurveP256", version: "TLS 1.2", group: tls.CurveP256,
			wantIDs:   []string{FindingTLSNoTLS13, FindingTLSNoPQC},
			wantPQC:   "reason=tls13_not_supported, negotiated_version=TLS 1.2, negotiated_group=CurveP256, " + wantProbedGroups,
			wantTLS13: "negotiated_version=TLS 1.2, negotiated_group=CurveP256",
		},
		{
			name: "TLS 1.2 static RSA", version: "TLS 1.2",
			wantIDs:   []string{FindingTLSNoTLS13, FindingTLSNoPQC},
			wantPQC:   "reason=tls13_not_supported, negotiated_version=TLS 1.2, negotiated_group=none, " + wantProbedGroups,
			wantTLS13: "negotiated_version=TLS 1.2, negotiated_group=none",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := NoPQCFindings(tc.version, tc.tls13, tc.group)
			if got := idsOf(findings); !slices.Equal(got, tc.wantIDs) {
				t.Fatalf("ids = %v, want %v", got, tc.wantIDs)
			}
			pqc, _ := findingByID(findings, FindingTLSNoPQC)
			if pqc.Evidence != tc.wantPQC {
				t.Errorf("tls-no-pqc evidence = %q, want %q", pqc.Evidence, tc.wantPQC)
			}
			if pqc.Severity != SeverityInfo {
				t.Errorf("tls-no-pqc severity = %q, want info", pqc.Severity)
			}
			if tc.wantTLS13 == "" {
				return
			}
			noTLS13, _ := findingByID(findings, FindingTLSNoTLS13)
			if noTLS13.Evidence != tc.wantTLS13 {
				t.Errorf("tls-no-tls13 evidence = %q, want %q", noTLS13.Evidence, tc.wantTLS13)
			}
		})
	}
}

func TestFindingCatalog_KeyExchangeEntries(t *testing.T) {
	svc := Service{SecurityFindings: NoPQCFindings("TLS 1.2", false, tls.X25519)}
	svc.EnrichFindings()
	if len(svc.SecurityFindings) != 2 {
		t.Fatalf("got %d findings after enrichment, want 2", len(svc.SecurityFindings))
	}
	for _, f := range svc.SecurityFindings {
		if f.Severity != SeverityInfo {
			t.Errorf("%s severity = %q, want info", f.ID, f.Severity)
		}
		if f.Title == "" || f.Impact == "" || f.Recommendation == "" || f.CVSS == "" {
			t.Errorf("%s not fully enriched: %+v", f.ID, f)
		}
	}
}

func TestKeyExchange_HybridInitialNoDial(t *testing.T) {
	for _, group := range PQCHybridGroups() {
		t.Run(group.String(), func(t *testing.T) {
			addr := startKXServer(t, kxServerConfig(t, group))
			state := dialTLSState(t, addr, scanLikeClientConfig())
			if state.CurveID != group {
				t.Fatalf("initial group = %v, want %v", state.CurveID, group)
			}
			d := &countingDialer{addr: addr}
			if findings := keyExchangeFindings(&state, 0, d.dial, ""); findings != nil {
				t.Fatalf("findings = %+v, want none", findings)
			}
			if n := d.calls.Load(); n != 0 {
				t.Fatalf("dials = %d, want 0", n)
			}
		})
	}
}

func TestKeyExchange_PQCOnlyProbeOffersEachHybridGroup(t *testing.T) {
	for _, group := range PQCHybridGroups() {
		t.Run(group.String(), func(t *testing.T) {
			addr := startKXServer(t, kxServerConfig(t, group))
			d := &countingDialer{addr: addr}
			if findings := keyExchangeFindings(nil, 0, d.dial, ""); findings != nil {
				t.Fatalf("findings = %+v, want none", findings)
			}
			if n := d.calls.Load(); n != 1 {
				t.Fatalf("dials = %d, want 1", n)
			}
		})
	}
}

func TestKeyExchange_ClassicalPreferredAcceptsPQCOnly(t *testing.T) {
	cert := generateSelfSignedTLSCert(t)
	classical := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: ClassicalTLSGroups()}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if slices.Contains(hello.SupportedCurves, tls.X25519) || slices.Contains(hello.SupportedCurves, tls.CurveP256) {
				return classical, nil
			}
			return nil, nil
		},
	}
	addr := startKXServer(t, cfg)
	state := dialTLSState(t, addr, scanLikeClientConfig())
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

func TestKeyExchange_TLS13ClassicalOnly(t *testing.T) {
	addr := startKXServer(t, kxServerConfig(t, ClassicalTLSGroups()...))
	conn := dialTLSConn(t, addr, scanLikeClientConfig())
	findings := CheckTLS(conn)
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

func TestKeyExchange_TLS12Only(t *testing.T) {
	cfg := kxServerConfig(t)
	cfg.MaxVersion = tls.VersionTLS12
	addr := startKXServer(t, cfg)
	state := dialTLSState(t, addr, scanLikeClientConfig())
	findings := keyExchangeFindings(&state, 0, (&countingDialer{addr: addr}).dial, "")
	if got := idsOf(findings); !slices.Equal(got, []string{FindingTLSNoTLS13, FindingTLSNoPQC}) {
		t.Fatalf("ids = %v, want [tls-no-tls13 tls-no-pqc]", got)
	}
	want := "reason=tls13_not_supported, negotiated_version=TLS 1.2, negotiated_group=X25519, " + wantProbedGroups
	if findings[1].Evidence != want {
		t.Fatalf("tls-no-pqc evidence = %q, want %q", findings[1].Evidence, want)
	}
}

func TestProbeTLSMisconfigs_LegacyServerHelloBase(t *testing.T) {
	addr := startWeakOnlyTLSServer(t, 0x0034)
	findings := ProbeTLSMisconfigs((&countingDialer{addr: addr}).dial, "")
	if _, ok := findingByID(findings, findingTLSAnonCipher); !ok {
		t.Fatalf("missing %s in %+v", findingTLSAnonCipher, findings)
	}
	noTLS13, ok := findingByID(findings, FindingTLSNoTLS13)
	if !ok {
		t.Fatalf("missing tls-no-tls13 in %+v", findings)
	}
	if noTLS13.Evidence != "negotiated_version=TLS 1.2, negotiated_group=none" {
		t.Errorf("tls-no-tls13 evidence = %q", noTLS13.Evidence)
	}
	pqc, ok := findingByID(findings, FindingTLSNoPQC)
	if !ok {
		t.Fatalf("missing tls-no-pqc in %+v", findings)
	}
	want := "reason=tls13_not_supported, negotiated_version=TLS 1.2, negotiated_group=none, " + wantProbedGroups
	if pqc.Evidence != want {
		t.Errorf("tls-no-pqc evidence = %q, want %q", pqc.Evidence, want)
	}
}

func TestProbeTLSMisconfigs_ClassicalTLS10To13NotReportedAsNoTLS13(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	addr := startKXServer(t, &tls.Config{
		Certificates:     []tls.Certificate{makeTLSCertWithKey(t, key, &key.PublicKey)},
		MinVersion:       tls.VersionTLS10,
		CurvePreferences: ClassicalTLSGroups(),
	})
	findings := ProbeTLSMisconfigs((&countingDialer{addr: addr}).dial, "")
	if _, ok := findingByID(findings, "tls-weak-version-10"); !ok {
		t.Fatalf("raw TLS 1.0 probe got no ServerHello, so the legacy base was not exercised: %+v", findings)
	}
	if _, ok := findingByID(findings, FindingTLSNoTLS13); ok {
		t.Fatalf("unexpected tls-no-tls13 in %+v", findings)
	}
	pqc, ok := findingByID(findings, FindingTLSNoPQC)
	if !ok {
		t.Fatalf("missing tls-no-pqc in %+v", findings)
	}
	if !strings.Contains(pqc.Evidence, "reason=pqc_not_supported, negotiated_version=TLS 1.3, negotiated_group=X25519") {
		t.Fatalf("tls-no-pqc evidence = %q", pqc.Evidence)
	}
}

func TestProbeTLSMisconfigs_TLS12OnlyWithoutInitialHandshake(t *testing.T) {
	cfg := kxServerConfig(t)
	cfg.MaxVersion = tls.VersionTLS12
	addr := startKXServer(t, cfg)
	d := &countingDialer{addr: addr}
	findings := ProbeTLSMisconfigs(d.dial, "")
	noTLS13, ok := findingByID(findings, FindingTLSNoTLS13)
	if !ok {
		t.Fatalf("missing tls-no-tls13 in %+v", findings)
	}
	if noTLS13.Evidence != "negotiated_version=TLS 1.2, negotiated_group=X25519" {
		t.Errorf("tls-no-tls13 evidence = %q", noTLS13.Evidence)
	}
	if _, ok := findingByID(findings, FindingTLSNoPQC); !ok {
		t.Fatalf("missing tls-no-pqc in %+v", findings)
	}
}

func startPreambleTLSServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	return serveEach(t, func(c net.Conn) {
		if _, err := c.Write([]byte("220 ready\r\n")); err != nil {
			return
		}
		srv := tls.Server(c, cfg)
		if srv.Handshake() == nil {
			_, _ = io.Copy(io.Discard, srv)
		}
	})
}

func TestCheckTLS_RawDialConnPreamble(t *testing.T) {
	cfg := kxServerConfig(t)
	cfg.MaxVersion = tls.VersionTLS12
	addr := startPreambleTLSServer(t, cfg)
	dial := func() (net.Conn, error) {
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			return nil, err
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := bufio.NewReader(io.LimitReader(c, 11)).ReadString('\n')
		if err != nil || line != "220 ready\r\n" {
			_ = c.Close()
			return nil, errors.New("preamble not received")
		}
		_ = c.SetReadDeadline(time.Time{})
		return c, nil
	}
	raw, err := dial()
	if err != nil {
		t.Fatalf("initial dial: %v", err)
	}
	tconn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("initial handshake: %v", err)
	}
	t.Cleanup(func() { _ = tconn.Close() })

	findings := CheckTLS(&RawDialConn{Conn: tconn, Dial: dial})
	if got := idsOf(findings); !slices.Contains(got, FindingTLSNoTLS13) || !slices.Contains(got, FindingTLSNoPQC) {
		t.Fatalf("ids = %v, want tls-no-tls13 and tls-no-pqc", got)
	}
}

func TestKeyExchange_AbruptCloseControlSucceeds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reset bool
	}{{"EOF", false}, {"reset", true}} {
		t.Run(tc.name, func(t *testing.T) {
			addr := startPQCIntolerantServer(t, tc.reset)
			conn := dialTLSConn(t, addr, &tls.Config{InsecureSkipVerify: true, CurvePreferences: ClassicalTLSGroups()}) //nolint:gosec
			findings := CheckTLS(conn)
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

func TestKeyExchange_AbruptCloseControlFails(t *testing.T) {
	var accepted atomic.Int32
	cfg := kxServerConfig(t, ClassicalTLSGroups()...)
	addr := serveEach(t, func(c net.Conn) {
		if accepted.Add(1) == 1 {
			s := tls.Server(c, cfg)
			if s.Handshake() == nil {
				_, _ = io.Copy(io.Discard, s)
			}
			return
		}
		_, _ = readTLSRecord(c)
	})
	state := dialTLSState(t, addr, scanLikeClientConfig())
	d := &countingDialer{addr: addr}
	if findings := keyExchangeFindings(&state, 0, d.dial, ""); findings != nil {
		t.Fatalf("findings = %+v, want none", findings)
	}
	if n := d.calls.Load(); n != 2 {
		t.Fatalf("dials = %d, want 2 (PQC-only probe and classical control)", n)
	}
}

func TestKeyExchange_MTLS13(t *testing.T) {
	cases := []struct {
		name    string
		groups  []tls.CurveID
		wantIDs []string
	}{
		{name: "hybrid capable", wantIDs: nil},
		{name: "classical only", groups: ClassicalTLSGroups(), wantIDs: []string{FindingTLSNoPQC}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := kxServerConfig(t, tc.groups...)
			cfg.ClientAuth = tls.RequireAnyClientCert
			addr := startKXServer(t, cfg)
			state := dialTLSState(t, addr, scanLikeClientConfig())
			findings := keyExchangeFindings(&state, 0, (&countingDialer{addr: addr}).dial, "")
			if got := idsOf(findings); !slices.Equal(got, tc.wantIDs) {
				t.Fatalf("with initial handshake: ids = %v, want %v", got, tc.wantIDs)
			}
			findings = keyExchangeFindings(nil, 0, (&countingDialer{addr: addr}).dial, "")
			if got := idsOf(findings); !slices.Equal(got, tc.wantIDs) {
				t.Fatalf("without initial handshake: ids = %v, want %v", got, tc.wantIDs)
			}
		})
	}
}

func TestKeyExchange_FailClosed(t *testing.T) {
	closedAddr := func(t *testing.T) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	cases := []struct {
		name  string
		start func(t *testing.T) string
	}{
		{"silent listener", func(t *testing.T) string {
			return serveEach(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
		}},
		{"banner writer", func(t *testing.T) string {
			return serveEach(t, func(c net.Conn) {
				_, _ = c.Write([]byte("220 smtp.example ESMTP ready\r\n"))
				_, _ = io.Copy(io.Discard, c)
			})
		}},
		{"closed port", closedAddr},
		{"SNI required", func(t *testing.T) string {
			cfg := kxServerConfig(t, ClassicalTLSGroups()...)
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
			initial := classicalOnlyTLS13State()
			if findings := keyExchangeFindings(&initial, 0, (&countingDialer{addr: addr}).dial, ""); findings != nil {
				t.Errorf("with initial handshake: findings = %+v, want none", findings)
			}
			if findings := keyExchangeFindings(nil, tls.VersionTLS12, (&countingDialer{addr: addr}).dial, ""); findings != nil {
				t.Errorf("with legacy ServerHello: findings = %+v, want none", findings)
			}
		})
	}
}

func TestClassifyHandshakeError_AlertNumbers(t *testing.T) {
	cases := []struct {
		alert byte
		want  handshakeOutcome
	}{
		{40, handshakeRejected},
		{47, handshakeRejected},
		{70, handshakeRejected},
		{71, handshakeRejected},
		{42, handshakeInconclusive},
		{48, handshakeInconclusive},
		{49, handshakeInconclusive},
		{80, handshakeInconclusive},
		{112, handshakeInconclusive},
		{116, handshakeInconclusive},
		{120, handshakeInconclusive},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("alert_%d", tc.alert), func(t *testing.T) {
			addr := startAlertServer(t, tc.alert)
			_, got := probeHandshake((&countingDialer{addr: addr}).dial, pqcOnlyProbeConfig(""))
			if got != tc.want {
				t.Fatalf("alert %d classified as %d, want %d", tc.alert, got, tc.want)
			}
		})
	}
}

func TestClassifyHandshakeError_TransportFailures(t *testing.T) {
	cases := []struct {
		name  string
		start func(t *testing.T) string
		want  handshakeOutcome
	}{
		{"reset", func(t *testing.T) string { return startPQCIntolerantServer(t, true) }, handshakeAbrupt},
		{"TLS 1.2 ServerHello to TLS 1.3 only hello", func(t *testing.T) string {
			return serveEach(t, func(c net.Conn) {
				if _, err := readTLSRecord(c); err != nil {
					return
				}
				_, _ = c.Write(serverHelloRecord(tls.VersionTLS12))
				_, _ = io.Copy(io.Discard, c)
			})
		}, handshakeRejected},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := tc.start(t)
			_, got := probeHandshake((&countingDialer{addr: addr}).dial, pqcOnlyProbeConfig(""))
			if got != tc.want {
				t.Fatalf("classified as %d, want %d", got, tc.want)
			}
		})
	}
}

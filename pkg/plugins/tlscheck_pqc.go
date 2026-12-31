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
	"crypto/tls"
	"errors"
	"io"
	"net"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	FindingTLSNoPQC   = "tls-no-pqc"
	FindingTLSNoTLS13 = "tls-no-tls13"
)

const (
	alertHandshakeFailure     uint8 = 40
	alertIllegalParameter     uint8 = 47
	alertProtocolVersion      uint8 = 70
	alertInsufficientSecurity uint8 = 71
)

const (
	wsaeConnAborted = syscall.Errno(10053)
	wsaeConnReset   = syscall.Errno(10054)
)

const unofferedVersionSelected = "server selected unsupported protocol version"

var abruptCloseErrors = []error{io.EOF, io.ErrUnexpectedEOF, syscall.ECONNRESET, syscall.EPIPE, wsaeConnReset, wsaeConnAborted}

func PQCGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}
}

func ClassicalTLSGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
}

func IsPQCGroup(g tls.CurveID) bool {
	return slices.Contains(PQCGroups(), g)
}

func IsPQCRejectionAlert(desc uint8) bool {
	return desc == alertHandshakeFailure || desc == alertIllegalParameter || desc == alertInsufficientSecurity
}

func NoPQCFindings(version string, tls13 bool, group tls.CurveID) []SecurityFinding {
	negotiated := "negotiated_version=" + version + ", negotiated_group=" + keyExchangeGroupName(group)
	noPQC := SecurityFinding{
		ID:          FindingTLSNoPQC,
		Severity:    SeverityInfo,
		Description: "Server does not negotiate any of the probed post-quantum (ML-KEM) key exchange groups",
	}
	probed := ", probed_pqc_groups=" + probedPQCGroupNames()
	if tls13 {
		noPQC.Evidence = "reason=pqc_not_supported, " + negotiated + probed
		return []SecurityFinding{noPQC}
	}
	noPQC.Evidence = "reason=tls13_not_supported, " + negotiated + probed
	noTLS13 := SecurityFinding{
		ID:          FindingTLSNoTLS13,
		Severity:    SeverityInfo,
		Description: "Server does not negotiate TLS 1.3",
		Evidence:    negotiated,
	}
	return []SecurityFinding{noTLS13, noPQC}
}

func keyExchangeGroupName(group tls.CurveID) string {
	if group == 0 {
		return "none"
	}
	return group.String()
}

func probedPQCGroupNames() string {
	groups := PQCGroups()
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = g.String()
	}
	return strings.Join(names, ",")
}

type HandshakeOutcome int

const (
	HandshakeCompleted HandshakeOutcome = iota
	HandshakeRejected
	HandshakeVersionRefused
	HandshakeAbrupt
	HandshakeInconclusive
)

func ClassifyHandshakeError(err error) HandshakeOutcome {
	if err == nil {
		return HandshakeCompleted
	}
	if alert, ok := RemoteTLSAlert(err); ok {
		switch {
		case alert == alertProtocolVersion:
			return HandshakeVersionRefused
		case IsPQCRejectionAlert(alert):
			return HandshakeRejected
		}
		return HandshakeInconclusive
	}
	if strings.Contains(err.Error(), unofferedVersionSelected) {
		return HandshakeVersionRefused
	}
	if slices.ContainsFunc(abruptCloseErrors, func(target error) bool { return errors.Is(err, target) }) {
		return HandshakeAbrupt
	}
	return HandshakeInconclusive
}

func RemoteTLSAlert(err error) (uint8, bool) {
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "remote error" || opErr.Err == nil {
		return 0, false
	}
	v := reflect.ValueOf(opErr.Err)
	if v.Kind() != reflect.Uint8 {
		return 0, false
	}
	return uint8(v.Uint()), true
}

func pqcOnlyProbeConfig(sni string) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
		ServerName:         sni,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   PQCGroups(),
	}
}

func AllCipherSuiteIDs() []uint16 {
	var suites []uint16
	for _, s := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		suites = append(suites, s.ID)
	}
	return suites
}

// ScanTLSConfig returns the permissive client config used to connect to scanned
// services, so that legacy TLS servers can still be fingerprinted.
func ScanTLSConfig(host string) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- scanner must probe targets regardless of cert validity
		ServerName:         host,
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       AllCipherSuiteIDs(),
		Renegotiation:      tls.RenegotiateFreelyAsClient,
	}
}

func classicalControlConfig(sni string) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
		ServerName:         sni,
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       AllCipherSuiteIDs(),
		CurvePreferences:   ClassicalTLSGroups(),
	}
}

func probeHandshake(dial func() (net.Conn, error), cfg *tls.Config) (tls.ConnectionState, HandshakeOutcome) {
	raw, err := dial()
	if err != nil {
		return tls.ConnectionState{}, HandshakeInconclusive
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(weakCipherProbeTimeout))
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		return tls.ConnectionState{}, ClassifyHandshakeError(err)
	}
	return conn.ConnectionState(), HandshakeCompleted
}

func findingsForHandshake(state tls.ConnectionState) []SecurityFinding {
	return NoPQCFindings(TLSVersionName(state.Version), state.Version == tls.VersionTLS13, state.CurveID)
}

func isLegacyServerHelloVersion(v uint16) bool {
	return v >= versionSSL30 && v <= tls.VersionTLS12
}

func keyExchangeFindings(initial *tls.ConnectionState, legacyVersion uint16, dial func() (net.Conn, error), sni string) []SecurityFinding {
	if initial != nil && initial.Version == tls.VersionTLS13 && IsPQCGroup(initial.CurveID) {
		return nil
	}
	if dial == nil {
		return nil
	}
	_, pqc := probeHandshake(dial, pqcOnlyProbeConfig(sni))
	if pqc == HandshakeCompleted || pqc == HandshakeInconclusive {
		return nil
	}
	if initial != nil && pqc != HandshakeAbrupt {
		return findingsForHandshake(*initial)
	}
	control, outcome := probeHandshake(dial, classicalControlConfig(sni))
	if outcome == HandshakeCompleted {
		return findingsForHandshake(control)
	}
	if pqc == HandshakeVersionRefused && isLegacyServerHelloVersion(legacyVersion) {
		return NoPQCFindings(TLSVersionName(legacyVersion), false, 0)
	}
	return nil
}

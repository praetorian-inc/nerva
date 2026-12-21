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

const unofferedVersionSelected = "server selected unsupported protocol version"

func PQCHybridGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
}

func ClassicalTLSGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
}

func IsPQCHybridGroup(g tls.CurveID) bool {
	return slices.Contains(PQCHybridGroups(), g)
}

func IsPQCRejectionAlert(desc uint8) bool {
	switch desc {
	case alertHandshakeFailure, alertIllegalParameter, alertProtocolVersion, alertInsufficientSecurity:
		return true
	default:
		return false
	}
}

func IsPQCIntolerantHandshakeError(err error) bool {
	outcome := classifyHandshakeError(err)
	return outcome == handshakeRejected || outcome == handshakeAbrupt
}

func NoPQCFindings(version string, tls13 bool, group tls.CurveID) []SecurityFinding {
	negotiated := "negotiated_version=" + version + ", negotiated_group=" + keyExchangeGroupName(group)
	noPQC := SecurityFinding{
		ID:          FindingTLSNoPQC,
		Severity:    SeverityInfo,
		Description: "Server does not negotiate a hybrid post-quantum (ML-KEM) key exchange group",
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
	groups := PQCHybridGroups()
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = g.String()
	}
	return strings.Join(names, ",")
}

type handshakeOutcome int

const (
	handshakeCompleted handshakeOutcome = iota
	handshakeRejected
	handshakeAbrupt
	handshakeInconclusive
)

func classifyHandshakeError(err error) handshakeOutcome {
	if err == nil {
		return handshakeCompleted
	}
	if alert, ok := remoteAlert(err); ok {
		if IsPQCRejectionAlert(alert) {
			return handshakeRejected
		}
		return handshakeInconclusive
	}
	if strings.Contains(err.Error(), unofferedVersionSelected) {
		return handshakeRejected
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return handshakeAbrupt
	}
	return handshakeInconclusive
}

func remoteAlert(err error) (uint8, bool) {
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
		CurvePreferences:   PQCHybridGroups(),
	}
}

func classicalControlConfig(sni string) *tls.Config {
	var suites []uint16
	for _, s := range tls.CipherSuites() {
		suites = append(suites, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		suites = append(suites, s.ID)
	}
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
		ServerName:         sni,
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
		CurvePreferences:   ClassicalTLSGroups(),
	}
}

func probeHandshake(dial func() (net.Conn, error), cfg *tls.Config) (tls.ConnectionState, handshakeOutcome) {
	raw, err := dial()
	if err != nil {
		return tls.ConnectionState{}, handshakeInconclusive
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(weakCipherProbeTimeout))
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		return tls.ConnectionState{}, classifyHandshakeError(err)
	}
	return conn.ConnectionState(), handshakeCompleted
}

func findingsForHandshake(state tls.ConnectionState) []SecurityFinding {
	return NoPQCFindings(TLSVersionName(state.Version), state.Version == tls.VersionTLS13, state.CurveID)
}

func isLegacyServerHelloVersion(v uint16) bool {
	return v >= versionSSL30 && v <= tls.VersionTLS12
}

func keyExchangeFindings(initial *tls.ConnectionState, legacyVersion uint16, dial func() (net.Conn, error), sni string) []SecurityFinding {
	if initial != nil && initial.Version == tls.VersionTLS13 && IsPQCHybridGroup(initial.CurveID) {
		return nil
	}
	if dial == nil {
		return nil
	}
	_, pqc := probeHandshake(dial, pqcOnlyProbeConfig(sni))
	switch pqc {
	case handshakeRejected:
		if initial != nil {
			return findingsForHandshake(*initial)
		}
		control, outcome := probeHandshake(dial, classicalControlConfig(sni))
		if outcome == handshakeCompleted {
			return findingsForHandshake(control)
		}
		if outcome == handshakeRejected && isLegacyServerHelloVersion(legacyVersion) {
			return NoPQCFindings(TLSVersionName(legacyVersion), false, 0)
		}
		return nil
	case handshakeAbrupt:
		control, outcome := probeHandshake(dial, classicalControlConfig(sni))
		if outcome == handshakeCompleted {
			return findingsForHandshake(control)
		}
		return nil
	default:
		return nil
	}
}

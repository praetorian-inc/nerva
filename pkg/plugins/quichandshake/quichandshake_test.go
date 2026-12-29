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

package quichandshake

import (
	"crypto/tls"
	"slices"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/praetorian-inc/nerva/pkg/plugins/quichandshake/quictest"
)

const (
	testSNI     = "quic.example.test"
	testTimeout = 3 * time.Second
)

func TestPQCFindings(t *testing.T) {
	cases := []struct {
		name        string
		groups      []tls.CurveID
		wantInitial tls.CurveID
		wantDials   int32
		want        []string
	}{
		{"classical only", []tls.CurveID{tls.X25519}, tls.X25519, 2, []string{"tls-no-pqc: reason=pqc_not_supported, negotiated_version=TLS 1.3, negotiated_group=X25519, probed_pqc_groups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024,MLKEM1024"}},
		{"post-quantum initial handshake", []tls.CurveID{tls.X25519MLKEM768}, tls.X25519MLKEM768, 1, nil},
		{"ML-KEM-1024 beside a classical group", []tls.CurveID{tls.MLKEM1024, tls.CurveP384}, tls.CurveP384, 2, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := quictest.Start(t, "h3", quictest.FixedGroups(tc.groups...))
			target := srv.Target(testSNI, true)
			state, err := Handshake(target, testTimeout, []string{"h3"})
			if err != nil {
				t.Fatalf("Handshake: %v", err)
			}
			if state.TLS.CurveID != tc.wantInitial {
				t.Fatalf("initial group = %v, want %v", state.TLS.CurveID, tc.wantInitial)
			}
			var got []string
			for _, f := range PQCFindings(target, testTimeout, state.TLS) {
				got = append(got, f.ID+": "+f.Evidence)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("findings = %q, want %q", got, tc.want)
			}
			srv.Check(t, tc.wantDials, testSNI)
		})
	}
}

func TestHandshake_FailsClosed(t *testing.T) {
	const shortTimeout = 300 * time.Millisecond
	cases := []struct {
		name  string
		start func(*testing.T) *quictest.Server
	}{
		{"ALPN mismatch", func(t *testing.T) *quictest.Server { return quictest.Start(t, "smb", quictest.FixedGroups()) }},
		{"silent endpoint", func(t *testing.T) *quictest.Server { return quictest.StartSilent(t) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := tc.start(t)
			target := srv.Target(testSNI, true)
			began := time.Now()
			if _, err := Handshake(target, shortTimeout, []string{"h3"}); err == nil {
				t.Fatal("Handshake succeeded")
			}
			classical := tls.ConnectionState{NegotiatedProtocol: "h3", CurveID: tls.X25519}
			if findings := PQCFindings(target, shortTimeout, classical); findings != nil {
				t.Fatalf("findings = %+v, want none", findings)
			}
			if elapsed := time.Since(began); elapsed > 2*time.Second {
				t.Fatalf("two handshakes took %v with a %v timeout", elapsed, shortTimeout)
			}
			srv.Check(t, 2, testSNI)
		})
	}
}

func TestHandshake_ClassicalRetry(t *testing.T) {
	cases := []struct {
		name        string
		onClassical []tls.CurveID
		wantErr     bool
	}{
		{"accepted on retry", []tls.CurveID{tls.X25519}, false},
		{"rejected twice", []tls.CurveID{tls.MLKEM1024}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := quictest.Start(t, "smb", func(hello *tls.ClientHelloInfo) []tls.CurveID {
				if slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768) {
					return []tls.CurveID{tls.MLKEM1024}
				}
				return tc.onClassical
			})
			state, err := Handshake(srv.Target(testSNI, false), testTimeout, []string{"smb"})
			if (err != nil) != tc.wantErr {
				t.Fatalf("Handshake error = %v, want an error: %v", err, tc.wantErr)
			}
			if err == nil && state.TLS.CurveID != tls.X25519 {
				t.Fatalf("negotiated group = %v, want X25519", state.TLS.CurveID)
			}
			srv.Check(t, 2, testSNI)
		})
	}
}

func TestIsKeyExchangeRejection(t *testing.T) {
	cases := []struct {
		name string
		err  *quic.TransportError
		want bool
	}{
		{"handshake_failure from the peer", &quic.TransportError{Remote: true, ErrorCode: 0x100 + 40}, true},
		{"handshake_failure raised locally", &quic.TransportError{ErrorCode: 0x100 + 40}, false},
		{"protocol_version from the peer", &quic.TransportError{Remote: true, ErrorCode: 0x100 + 70}, false},
	}
	for _, tc := range cases {
		if got := isKeyExchangeRejection(tc.err); got != tc.want {
			t.Errorf("%s: rejection = %v, want %v", tc.name, got, tc.want)
		}
	}
}

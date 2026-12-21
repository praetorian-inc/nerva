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
	"bytes"
	"context"
	"crypto/tls"
	"log"
	"slices"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins/quichandshake/quictest"
)

const testSNI = "quic.example.test"

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func startServer(t *testing.T, alpn string, groupsFor func(*tls.ClientHelloInfo) []tls.CurveID) *quictest.Server {
	t.Helper()
	srv := quictest.Start(t, alpn, groupsFor)
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() {
		log.SetOutput(previous)
		if logs.Len() > 0 {
			t.Errorf("handshakes logged %q", logs.String())
		}
	})
	return srv
}

func assertDials(t *testing.T, srv *quictest.Server, want int32) {
	t.Helper()
	if dials, hellos := srv.Dials(), srv.Hellos(); dials != want || hellos != want {
		t.Fatalf("dials = %d, server hellos = %d, want %d of each", dials, hellos, want)
	}
}

func TestPQCFindings(t *testing.T) {
	cases := []struct {
		name        string
		groups      []tls.CurveID
		wantInitial tls.CurveID
		wantDials   int32
		want        []string
	}{
		{
			name:        "classical only",
			groups:      []tls.CurveID{tls.X25519, tls.CurveP256},
			wantInitial: tls.X25519,
			wantDials:   2,
			want:        []string{"tls-no-pqc: reason=pqc_not_supported, negotiated_version=TLS 1.3, negotiated_group=X25519, probed_pqc_groups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024,MLKEM1024"},
		},
		{name: "post-quantum initial handshake", groups: []tls.CurveID{tls.X25519MLKEM768}, wantInitial: tls.X25519MLKEM768, wantDials: 1},
		{name: "ML-KEM-1024 beside a classical group", groups: []tls.CurveID{tls.MLKEM1024, tls.CurveP384}, wantInitial: tls.CurveP384, wantDials: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startServer(t, "h3", quictest.FixedGroups(tc.groups...))
			state, err := Handshake(testContext(t), srv.Dial, testSNI, []string{"h3"})
			if err != nil {
				t.Fatalf("Handshake: %v", err)
			}
			if state.TLS.CurveID != tc.wantInitial {
				t.Fatalf("initial group = %v, want %v", state.TLS.CurveID, tc.wantInitial)
			}
			var got []string
			for _, f := range PQCFindings(testContext(t), srv.Dial, testSNI, state.TLS) {
				got = append(got, f.ID+": "+f.Evidence)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("findings = %q, want %q", got, tc.want)
			}
			assertDials(t, srv, tc.wantDials)
			if names := srv.ServerNames(); slices.ContainsFunc(names, func(n string) bool { return n != testSNI }) {
				t.Fatalf("server names = %q, want only %q", names, testSNI)
			}
		})
	}
}

func TestHandshake_ALPNMismatchFailsClosed(t *testing.T) {
	srv := startServer(t, "smb", quictest.FixedGroups())
	if _, err := Handshake(testContext(t), srv.Dial, testSNI, []string{"h3"}); err == nil {
		t.Fatal("Handshake succeeded despite ALPN mismatch")
	}
	assertDials(t, srv, 1)
	if findings := PQCFindings(testContext(t), srv.Dial, testSNI, tls.ConnectionState{NegotiatedProtocol: "h3"}); findings != nil {
		t.Fatalf("findings = %+v, want none", findings)
	}
	assertDials(t, srv, 2)
}

func TestHandshake_ClassicalRetry(t *testing.T) {
	srv := startServer(t, "smb", func(hello *tls.ClientHelloInfo) []tls.CurveID {
		if slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768) {
			return []tls.CurveID{tls.MLKEM1024}
		}
		return []tls.CurveID{tls.X25519, tls.CurveP256}
	})
	state, err := Handshake(testContext(t), srv.Dial, testSNI, []string{"smb"})
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if state.TLS.CurveID != tls.X25519 {
		t.Fatalf("negotiated group = %v, want X25519", state.TLS.CurveID)
	}
	assertDials(t, srv, 2)
}

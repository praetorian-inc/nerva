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
	"context"
	"crypto/tls"
	"slices"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/praetorian-inc/nerva/pkg/plugins/quichandshake/quictest"
)

func offersHybrid(hello *tls.ClientHelloInfo) bool {
	return slices.ContainsFunc(hello.SupportedCurves, plugins.IsPQCHybridGroup)
}

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func dialState(t *testing.T, srv *quictest.Server, alpn string) tls.ConnectionState {
	t.Helper()
	conn, err := Dial(testContext(t), srv.Addr, "", []string{alpn})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.CloseWithError(0, "")
	return conn.ConnectionState().TLS
}

func findingIDs(findings []plugins.SecurityFinding) []string {
	var ids []string
	for _, f := range findings {
		ids = append(ids, f.ID)
	}
	return ids
}

func TestPQCFindings_HybridInitialNoRedial(t *testing.T) {
	for _, group := range plugins.PQCHybridGroups() {
		t.Run(group.String(), func(t *testing.T) {
			srv := quictest.Start(t, "h3", quictest.FixedGroups(group))
			state := dialState(t, srv, "h3")
			if state.CurveID != group {
				t.Fatalf("initial group = %v, want %v", state.CurveID, group)
			}
			before := srv.Hellos()
			if findings := PQCFindings(testContext(t), srv.Addr, "", state); findings != nil {
				t.Fatalf("findings = %+v, want none", findings)
			}
			if after := srv.Hellos(); after != before {
				t.Fatalf("PQCFindings sent %d hellos, want 0", after-before)
			}
		})
	}
}

func TestPQCFindings_ClassicalOnly(t *testing.T) {
	srv := quictest.Start(t, "h3", quictest.FixedGroups(plugins.ClassicalTLSGroups()...))
	state := dialState(t, srv, "h3")
	findings := PQCFindings(testContext(t), srv.Addr, "", state)
	if got := findingIDs(findings); !slices.Equal(got, []string{plugins.FindingTLSNoPQC}) {
		t.Fatalf("ids = %v, want [tls-no-pqc]", got)
	}
	want := "reason=pqc_not_supported, negotiated_version=TLS 1.3, negotiated_group=X25519, probed_pqc_groups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024"
	if findings[0].Evidence != want {
		t.Fatalf("evidence = %q, want %q", findings[0].Evidence, want)
	}
}

func TestPQCFindings_ClassicalPreferredAcceptsPQCOnly(t *testing.T) {
	for _, group := range plugins.PQCHybridGroups() {
		t.Run(group.String(), func(t *testing.T) {
			srv := quictest.Start(t, "h3", func(hello *tls.ClientHelloInfo) []tls.CurveID {
				if slices.Contains(hello.SupportedCurves, tls.X25519) || slices.Contains(hello.SupportedCurves, tls.CurveP256) {
					return plugins.ClassicalTLSGroups()
				}
				return []tls.CurveID{group}
			})
			state := dialState(t, srv, "h3")
			if state.CurveID != tls.X25519 {
				t.Fatalf("initial group = %v, want X25519", state.CurveID)
			}
			if findings := PQCFindings(testContext(t), srv.Addr, "", state); findings != nil {
				t.Fatalf("findings = %+v, want none", findings)
			}
		})
	}
}

func TestDial_ALPNMismatchFailsWithoutRetry(t *testing.T) {
	srv := quictest.Start(t, "smb", quictest.FixedGroups())
	if conn, err := Dial(testContext(t), srv.Addr, "", []string{"h3"}); err == nil {
		_ = conn.CloseWithError(0, "")
		t.Fatal("Dial succeeded despite ALPN mismatch")
	}
	if n := srv.Hellos(); n != 1 {
		t.Fatalf("server saw %d hellos, want 1", n)
	}
}

func TestQUICDial_ClassicalRetry(t *testing.T) {
	srv := quictest.Start(t, "smb", func(hello *tls.ClientHelloInfo) []tls.CurveID {
		if offersHybrid(hello) {
			return []tls.CurveID{tls.MLKEM1024}
		}
		return plugins.ClassicalTLSGroups()
	})
	state := dialState(t, srv, "smb")
	if plugins.IsPQCHybridGroup(state.CurveID) || state.CurveID == 0 {
		t.Fatalf("negotiated group = %v, want classical", state.CurveID)
	}
	if n := srv.Hellos(); n != 2 {
		t.Fatalf("server saw %d hellos, want 2", n)
	}
}

func TestQUICDial_SNI(t *testing.T) {
	srv := quictest.Start(t, "h3", quictest.FixedGroups())
	conn, err := Dial(testContext(t), srv.Addr, "quic.example.test", []string{"h3"})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = conn.CloseWithError(0, "")
	if got := srv.ServerNames(); !slices.Equal(got, []string{"quic.example.test"}) {
		t.Fatalf("server names = %q, want [quic.example.test]", got)
	}
}

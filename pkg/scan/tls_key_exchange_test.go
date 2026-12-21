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

package scan

import (
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func serveTLSHandshake(cfg *tls.Config) func(net.Conn) {
	return func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_ = tls.Server(c, cfg).Handshake()
	}
}

func classicalOnlyServerConfig(t *testing.T) *tls.Config {
	return &tls.Config{
		Certificates:     []tls.Certificate{generateBenchmarkTLSCert(t)},
		CurvePreferences: plugins.ClassicalTLSGroups(),
	}
}

func localTarget(port uint16) plugins.Target {
	return plugins.Target{Address: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
}

func findingIDs(svc *plugins.Service) []string {
	ids := make([]string, len(svc.SecurityFindings))
	for i, f := range svc.SecurityFindings {
		ids[i] = f.ID
	}
	return ids
}

func TestSimpleScanTarget_UnrecognizedTLSFallback(t *testing.T) {
	port := startUnclaimedTCPServer(t, serveTLSHandshake(classicalOnlyServerConfig(t)))
	config := &Config{DefaultTimeout: 500 * time.Millisecond, Misconfigs: true}

	services, err := config.SimpleScanTarget(localTarget(port))
	if err != nil {
		t.Fatalf("SimpleScanTarget: %v", err)
	}
	if len(services) != 1 {
		t.Fatalf("SimpleScanTarget returned %d services, want 1", len(services))
	}
	svc := services[0]
	if svc.Protocol != plugins.ProtoUnknown || svc.Transport != "tcp" || !svc.TLS || string(svc.Raw) != "null" {
		t.Fatalf("service shape = protocol %q transport %q tls %v metadata %s, want unknown/tcp/true/null",
			svc.Protocol, svc.Transport, svc.TLS, svc.Raw)
	}
	ids := findingIDs(svc)
	if !slices.Contains(ids, plugins.FindingTLSNoPQC) {
		t.Fatalf("missing tls-no-pqc in %v", ids)
	}
	if slices.Contains(ids, plugins.FindingTLSNoTLS13) {
		t.Fatalf("unexpected tls-no-tls13 in %v", ids)
	}
}

func TestSimpleScanTarget_UnrecognizedTLSFallbackSkippedInFastMode(t *testing.T) {
	port := startUnclaimedTCPServer(t, serveTLSHandshake(classicalOnlyServerConfig(t)))
	config := &Config{DefaultTimeout: 500 * time.Millisecond, Misconfigs: true, FastMode: true}

	services, err := config.SimpleScanTarget(localTarget(port))
	if err != nil {
		t.Fatalf("SimpleScanTarget: %v", err)
	}
	if len(services) != 0 {
		t.Fatalf("SimpleScanTarget returned %d services in fast mode, want none", len(services))
	}
}

func TestSimpleScanTarget_NoFallbackWithoutMisconfigs(t *testing.T) {
	port := startUnclaimedTCPServer(t, serveTLSHandshake(classicalOnlyServerConfig(t)))
	config := &Config{DefaultTimeout: 500 * time.Millisecond}

	services, err := config.SimpleScanTarget(localTarget(port))
	if err != nil {
		t.Fatalf("SimpleScanTarget: %v", err)
	}
	if len(services) != 0 {
		t.Fatalf("SimpleScanTarget returned %d services without misconfigs, want none", len(services))
	}
}

func TestDialTLS_ClassicalRetry(t *testing.T) {
	cfg := classicalOnlyServerConfig(t)
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if !slices.ContainsFunc(hello.SupportedCurves, plugins.IsPQCHybridGroup) {
			return nil, nil
		}
		_ = hello.Conn.(*net.TCPConn).SetLinger(0)
		_ = hello.Conn.Close()
		return nil, errors.New("hybrid hello dropped")
	}
	var accepts atomic.Int64
	handshake := serveTLSHandshake(cfg)
	port := startUnclaimedTCPServer(t, func(c net.Conn) {
		accepts.Add(1)
		handshake(c)
	})
	config := &Config{DefaultTimeout: 2 * time.Second}

	conn, err := config.DialTLS(localTarget(port))
	if err != nil {
		t.Fatalf("DialTLS: %v", err)
	}
	defer conn.Close()
	state := conn.(*tlsProbeConn).Conn.(*tls.Conn).ConnectionState()
	if plugins.IsPQCHybridGroup(state.CurveID) || state.CurveID == 0 {
		t.Fatalf("negotiated group = %v, want a classical group", state.CurveID)
	}
	if got := accepts.Load(); got != 2 {
		t.Fatalf("server accepted %d connections, want the default hello and one classical retry", got)
	}
}

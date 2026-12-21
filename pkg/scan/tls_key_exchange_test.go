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
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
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
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}

func localTarget(port uint16) plugins.Target {
	return plugins.Target{Address: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
}

func TestSimpleScanTarget_UnrecognizedTLSFallback(t *testing.T) {
	cases := []struct {
		name   string
		config *Config
		want   bool
	}{
		{"misconfigs", &Config{Misconfigs: true}, true},
		{"misconfigs in fast mode", &Config{Misconfigs: true, FastMode: true}, false},
		{"without misconfigs", &Config{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port := startUnclaimedTCPServer(t, serveTLSHandshake(classicalOnlyServerConfig(t)))
			tc.config.DefaultTimeout = 500 * time.Millisecond
			services, err := tc.config.SimpleScanTarget(localTarget(port))
			if err != nil {
				t.Fatalf("SimpleScanTarget: %v", err)
			}
			if !tc.want {
				if len(services) != 0 {
					t.Fatalf("SimpleScanTarget returned %d services, want none", len(services))
				}
				return
			}
			if len(services) != 1 {
				t.Fatalf("SimpleScanTarget returned %d services, want 1", len(services))
			}
			svc := services[0]
			if svc.Protocol != plugins.ProtoUnknown || svc.Transport != "tcp" || !svc.TLS || string(svc.Raw) != "null" {
				t.Fatalf("service shape = protocol %q transport %q tls %v metadata %s, want unknown/tcp/true/null",
					svc.Protocol, svc.Transport, svc.TLS, svc.Raw)
			}
			has := func(id string) bool {
				return slices.ContainsFunc(svc.SecurityFindings, func(f plugins.SecurityFinding) bool { return f.ID == id })
			}
			if !has(plugins.FindingTLSNoPQC) || has(plugins.FindingTLSNoTLS13) {
				t.Fatalf("findings = %+v, want tls-no-pqc without tls-no-tls13", svc.SecurityFindings)
			}
		})
	}
}

type helloReply func(*tls.ClientHelloInfo) (*tls.Config, error)

func resetHello(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	_ = hello.Conn.(*net.TCPConn).SetLinger(0)
	_ = hello.Conn.Close()
	return nil, errors.New("hello dropped")
}

func acceptHello(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil }

func splitByHello(t *testing.T, onDefault, onClassical helloReply) *tls.Config {
	cfg := classicalOnlyServerConfig(t)
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768) {
			return onDefault(hello)
		}
		return onClassical(hello)
	}
	return cfg
}

func TestDialTLS_ClassicalRetry(t *testing.T) {
	noSharedGroup := func(*tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := classicalOnlyServerConfig(t)
		cfg.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
		return cfg, nil
	}
	internalError := func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, errors.New("refused") }
	cases := []struct {
		name        string
		onDefault   helloReply
		onClassical helloReply
		wantAccepts int64
		want        plugins.HandshakeOutcome
	}{
		{"reset, then accepted", resetHello, acceptHello, 2, plugins.HandshakeCompleted},
		{"handshake_failure, then accepted", noSharedGroup, acceptHello, 2, plugins.HandshakeCompleted},
		{"reset, then handshake_failure returns the first error", resetHello, noSharedGroup, 2, plugins.HandshakeAbrupt},
		{"internal_error is not retried", internalError, acceptHello, 1, plugins.HandshakeInconclusive},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var accepts atomic.Int64
			handshake := serveTLSHandshake(splitByHello(t, tc.onDefault, tc.onClassical))
			port := startUnclaimedTCPServer(t, func(c net.Conn) {
				accepts.Add(1)
				handshake(c)
			})
			conn, err := (&Config{DefaultTimeout: 2 * time.Second}).DialTLS(localTarget(port))
			if got := plugins.ClassifyHandshakeError(err); got != tc.want {
				t.Fatalf("DialTLS error = %v (outcome %d), want outcome %d", err, got, tc.want)
			}
			if err == nil {
				defer conn.Close()
				if got := conn.(*tlsProbeConn).Conn.(*tls.Conn).ConnectionState().CurveID; got != tls.X25519 {
					t.Fatalf("negotiated group = %v, want X25519", got)
				}
			}
			if got := accepts.Load(); got != tc.wantAccepts {
				t.Fatalf("server accepted %d connections, want %d", got, tc.wantAccepts)
			}
		})
	}
}

func TestDialTLS_ClassicalRetryThroughProxy(t *testing.T) {
	backend := startUnclaimedTCPServer(t, serveTLSHandshake(splitByHello(t, resetHello, acceptHello)))
	var connects atomic.Int64
	proxy := startUnclaimedTCPServer(t, func(c net.Conn) {
		defer c.Close()
		br := bufio.NewReader(c)
		if req, err := http.ReadRequest(br); err != nil || req.Method != http.MethodConnect {
			return
		}
		upstream, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(backend))))
		if err != nil {
			return
		}
		defer upstream.Close()
		connects.Add(1)
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(upstream, br) }()
		_, _ = io.Copy(c, upstream)
	})
	config := &Config{DefaultTimeout: 2 * time.Second, Proxy: "http://127.0.0.1:" + strconv.Itoa(int(proxy))}
	unreachable := plugins.Target{Address: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), backend)}

	conn, err := config.DialTLS(unreachable)
	if err != nil {
		t.Fatalf("DialTLS through proxy: %v", err)
	}
	defer conn.Close()
	if got := connects.Load(); got != 2 {
		t.Fatalf("proxy relayed %d connections, want the default hello and one classical retry", got)
	}
}

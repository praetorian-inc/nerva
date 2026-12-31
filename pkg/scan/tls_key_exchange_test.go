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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func splitByHello(t *testing.T, onDefault, onRetry helloReply) *tls.Config {
	cfg := classicalOnlyServerConfig(t)
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768) {
			return onDefault(hello)
		}
		return onRetry(hello)
	}
	return cfg
}

func TestDialTLS_Retries(t *testing.T) {
	alert := func(description byte) helloReply {
		return func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			_, _ = hello.Conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description})
			_ = hello.Conn.Close()
			return nil, errors.New("alert sent")
		}
	}
	handshakeFailure, protocolVersion := alert(0x28), alert(0x46)
	internalError := func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, errors.New("refused") }
	cases := []struct {
		name        string
		onDefault   helloReply
		onRetry     helloReply
		wantAccepts int64
		want        plugins.HandshakeOutcome
		wantAlert   bool
	}{
		{"reset, then accepted", resetHello, acceptHello, 2, plugins.HandshakeCompleted, false},
		{"handshake_failure, then accepted", handshakeFailure, acceptHello, 2, plugins.HandshakeCompleted, false},
		{"reset, then handshake_failure returns the alert", resetHello, handshakeFailure, 3, plugins.HandshakeRejected, true},
		{"handshake_failure, then reset returns the first error", handshakeFailure, resetHello, 3, plugins.HandshakeRejected, true},
		{"reset, then protocol_version returns the alert", resetHello, protocolVersion, 2, plugins.HandshakeVersionRefused, true},
		{"reset, then reset returns the first error", resetHello, resetHello, 2, plugins.HandshakeAbrupt, false},
		{"protocol_version is not retried", protocolVersion, acceptHello, 1, plugins.HandshakeVersionRefused, true},
		{"internal_error is not retried", internalError, acceptHello, 1, plugins.HandshakeInconclusive, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var accepts atomic.Int64
			handshake := serveTLSHandshake(splitByHello(t, tc.onDefault, tc.onRetry))
			port := startUnclaimedTCPServer(t, func(c net.Conn) {
				accepts.Add(1)
				handshake(c)
			})
			conn, err := (&Config{DefaultTimeout: 2 * time.Second}).DialTLS(localTarget(port))
			require.Equal(t, tc.want, plugins.ClassifyHandshakeError(err), "DialTLS error = %v", err)
			assert.Equal(t, tc.wantAlert, isTLSHandshakeFailure(err), "DialTLS error = %v", err)
			if err == nil {
				defer conn.Close()
				assert.Equal(t, tls.X25519, conn.(*tlsProbeConn).Conn.(*tls.Conn).ConnectionState().CurveID)
			}
			assert.Equal(t, tc.wantAccepts, accepts.Load())
		})
	}
}

func TestSimpleScanTarget_ResetThenAlertReachesMisconfigFallback(t *testing.T) {
	cases := []struct {
		name       string
		misconfigs bool
		want       bool
	}{
		{"misconfigs", true, true},
		{"without misconfigs", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var resets atomic.Int64
			port := startUnclaimedTCPServer(t, func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				b, err := br.Peek(1)
				if err != nil || b[0] != 0x16 {
					return
				}
				rec, err := readTLSRecordForTest(br)
				if err != nil {
					return
				}
				suites, _ := cipherSuitesFromClientHelloForTest(rec)
				switch {
				case clientHelloIsWeakOnlyForTest(rec):
					if slices.Contains(suites, uint16(0x0034)) {
						_ = writeRawServerHelloForTest(c, 0x0034)
					}
				case len(suites) > 0 && !slices.ContainsFunc(suites, func(id uint16) bool { return id>>8 != 0x13 }):
					_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46})
				case len(rec) > 1000:
					resets.Add(1)
					_ = c.(*net.TCPConn).SetLinger(0)
				default:
					_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
				}
			})
			config := &Config{DefaultTimeout: 2 * time.Second, Misconfigs: tc.misconfigs}
			services, err := config.SimpleScanTarget(localTarget(port))
			require.NoError(t, err)
			assert.GreaterOrEqual(t, resets.Load(), int64(1))
			if !tc.want {
				assert.Empty(t, services)
				return
			}
			require.Len(t, services, 1)
			svc := services[0]
			assert.True(t, svc.TLS)
			assert.Equal(t, plugins.ProtoUnknown, svc.Protocol)
			has := func(id string) bool {
				return slices.ContainsFunc(svc.SecurityFindings, func(f plugins.SecurityFinding) bool { return f.ID == id })
			}
			assert.True(t, has(plugins.FindingTLSNoTLS13), "findings = %+v", svc.SecurityFindings)
			assert.True(t, has(plugins.FindingTLSNoPQC), "findings = %+v", svc.SecurityFindings)
			assert.True(t, has("tls-anon-cipher"), "findings = %+v", svc.SecurityFindings)
		})
	}
}

func startFixtureConnectProxy(t *testing.T, authority, upstreamAddr string) (string, *atomic.Int64) {
	t.Helper()
	var connects atomic.Int64
	proxy := startUnclaimedTCPServer(t, func(c net.Conn) {
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect || req.Host != authority {
			return
		}
		upstream, err := net.Dial("tcp", upstreamAddr)
		if err != nil {
			return
		}
		defer upstream.Close()
		connects.Add(1)
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(upstream, br) }()
		_, _ = io.Copy(c, upstream)
	})
	return "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(int(proxy))), &connects
}

func mlkem1024OnlyServerConfig(t *testing.T) *tls.Config {
	cfg := classicalOnlyServerConfig(t)
	cfg.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	return cfg
}

func TestDialTLS_RetriesThroughProxy(t *testing.T) {
	cases := []struct {
		name         string
		server       *tls.Config
		wantConnects int64
	}{
		{"classical", splitByHello(t, resetHello, acceptHello), 2},
		{"ML-KEM-1024", mlkem1024OnlyServerConfig(t), 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend := localTarget(startUnclaimedTCPServer(t, serveTLSHandshake(tc.server)))
			unreachable := plugins.Target{Address: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), backend.Address.Port()), Host: "scan.test"}
			proxy, connects := startFixtureConnectProxy(t, unreachable.Address.String(), backend.Address.String())
			conn, err := (&Config{DefaultTimeout: 2 * time.Second, Proxy: proxy}).DialTLS(unreachable)
			require.NoError(t, err)
			defer conn.Close()
			assert.Equal(t, tc.wantConnects, connects.Load())
			assert.Equal(t, "scan.test", conn.(*tlsProbeConn).Conn.(*tls.Conn).ConnectionState().ServerName)
		})
	}
}

// Listing any group in the first hello can change the key shares Go sends, and
// a server that refuses ML-KEM-1024 hellos would be reported as tls-no-pqc.
func TestDialTLS_FirstHelloKeepsGoDefaults(t *testing.T) {
	for _, group := range []tls.CurveID{tls.CurveP384, tls.X25519MLKEM768} {
		t.Run(group.String(), func(t *testing.T) {
			cfg := classicalOnlyServerConfig(t)
			cfg.CurvePreferences = []tls.CurveID{group}
			var hellos atomic.Int64
			cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				hellos.Add(1)
				if slices.Contains(hello.SupportedCurves, tls.MLKEM1024) {
					return resetHello(hello)
				}
				return nil, nil
			}
			target := localTarget(startUnclaimedTCPServer(t, serveTLSHandshake(cfg)))
			goDefault, err := tls.Dial("tcp", target.Address.String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec
			require.NoError(t, err)
			defer goDefault.Close()
			hellos.Store(0)
			conn, err := (&Config{DefaultTimeout: 2 * time.Second}).DialTLS(target)
			require.NoError(t, err)
			defer conn.Close()
			state := conn.(*tlsProbeConn).Conn.(*tls.Conn).ConnectionState()
			assert.Equal(t, group, state.CurveID)
			assert.Equal(t, goDefault.ConnectionState().HelloRetryRequest, state.HelloRetryRequest)
			assert.Equal(t, int64(1), hellos.Load())
		})
	}
}

func TestSimpleScanTarget_MLKEM1024Only(t *testing.T) {
	cfg := mlkem1024OnlyServerConfig(t)
	target := localTarget(startUnclaimedTCPServer(t, func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		conn := tls.Server(c, cfg)
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}
	}))
	config := &Config{DefaultTimeout: 500 * time.Millisecond, Misconfigs: true}
	services, err := config.SimpleScanTarget(target)
	require.NoError(t, err)
	require.Len(t, services, 1)
	assert.Equal(t, plugins.ProtoHTTPS, services[0].Protocol)
	assert.True(t, services[0].TLS)
	var findings []string
	for _, finding := range services[0].SecurityFindings {
		findings = append(findings, finding.ID)
	}
	assert.Contains(t, findings, "tls-self-signed")
	assert.NotContains(t, findings, plugins.FindingTLSNoPQC)
	assert.NotContains(t, findings, plugins.FindingTLSNoTLS13)
}

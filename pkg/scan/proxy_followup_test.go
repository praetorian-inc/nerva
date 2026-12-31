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
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
	"golang.org/x/time/rate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/emptypb"
)

// A CONNECT reply can share a segment with the server's first bytes.
func TestDialTCPKeepsBytesSentWithConnectReply(t *testing.T) {
	const banner = "SSH-2.0-fixture\r\n"
	proxy := startUnclaimedTCPServer(t, func(c net.Conn) {
		defer c.Close()
		if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"+banner)
		_, _ = io.Copy(io.Discard, c)
	})
	cfg := Config{Proxy: fmt.Sprintf("http://127.0.0.1:%d", proxy), DefaultTimeout: time.Second}

	conn, err := cfg.DialTCP(plugins.Target{Address: netip.MustParseAddrPort("192.0.2.1:22")})
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
	got := make([]byte, len(banner))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	assert.Equal(t, banner, string(got))
}

type followupTCPPlugin struct{ osEvidencePlugin }

func (followupTCPPlugin) Run(_ net.Conn, _ time.Duration, target plugins.Target) (*plugins.Service, error) {
	conn, err := target.FollowupTCP(target.Address.String(), 100*time.Millisecond)
	if err == nil {
		conn.Close()
	}
	return nil, err
}

// Under DNSOrder "pl" a proxy that uses up the deadline is bypassed; otherwise
// the dial fails without touching the target.
func TestPluginRunner_FollowupTCPHonoursItsTimeout(t *testing.T) {
	tests := []struct {
		name     string
		dnsOrder string
		direct   bool
	}{
		{name: "default order"},
		{name: "pl falls back to a direct dial", dnsOrder: "pl", direct: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			stalled := startUnclaimedTCPServer(t, func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			})
			var accepts atomic.Int64
			port := startUnclaimedTCPServer(t, func(c net.Conn) {
				accepts.Add(1)
				c.Close()
			})
			config := &Config{Proxy: fmt.Sprintf("socks5://127.0.0.1:%d", stalled), DNSOrder: test.dnsOrder, DefaultTimeout: 10 * time.Second}
			target := plugins.Target{Address: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))}
			client, server := net.Pipe()
			defer server.Close()

			done := make(chan error, 1)
			go func() {
				_, err := simplePluginRunner(client, target, config, followupTCPPlugin{osEvidencePlugin{plugins.TCP}})
				done <- err
			}()
			select {
			case err := <-done:
				if test.direct {
					require.NoError(t, err)
					assert.Eventually(t, func() bool { return accepts.Load() == 1 }, time.Second, 10*time.Millisecond)
				} else {
					require.Error(t, err)
					assert.Never(t, func() bool { return accepts.Load() > 0 }, 100*time.Millisecond, 10*time.Millisecond)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("follow-up dial ignored its 100ms timeout")
			}
		})
	}
}

// ctx is finished before the dial, so ctx.Err() does not depend on whether the
// proxy's socket deadline or ctx's timer fires first.
func TestProxyDialerPLFallbackByContextState(t *testing.T) {
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name   string
		ctx    context.Context
		direct bool
	}{
		{name: "expired deadline falls back", ctx: expired, direct: true},
		{name: "cancelled does not", ctx: cancelled},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var accepts atomic.Int64
			port := startUnclaimedTCPServer(t, func(c net.Conn) {
				accepts.Add(1)
				c.Close()
			})
			pd, err := NewProxyDialer(Config{Proxy: "http://127.0.0.1:1", DNSOrder: "pl", DefaultTimeout: time.Second})
			require.NoError(t, err)

			conn, err := pd.dialTCP(test.ctx, "127.0.0.1", port)
			if !test.direct {
				require.Error(t, err)
				assert.Never(t, func() bool { return accepts.Load() > 0 }, 100*time.Millisecond, 10*time.Millisecond)
				return
			}
			require.NoError(t, err)
			defer conn.Close()
			assert.Eventually(t, func() bool { return accepts.Load() == 1 }, time.Second, 10*time.Millisecond)
		})
	}
}

// fakeLookup makes every name resolve to ips, in that order, until the test
// ends; with no ips it never answers. It swaps a global, so its callers must not
// run in parallel.
func fakeLookup(t *testing.T, ips ...[4]byte) {
	t.Helper()
	answer := func(conn net.Conn) {
		defer conn.Close()
		// A Dial result that is not a PacketConn speaks DNS over TCP framing.
		var size uint16
		if binary.Read(conn, binary.BigEndian, &size) != nil {
			return
		}
		query := make([]byte, size)
		var message dnsmessage.Message
		if _, err := io.ReadFull(conn, query); err != nil || message.Unpack(query) != nil {
			return
		}
		if len(ips) == 0 {
			_, _ = io.Copy(io.Discard, conn) // until the resolver gives up
			return
		}
		message.Response = true
		question := message.Questions[0]
		if question.Type == dnsmessage.TypeA {
			for _, ip := range ips {
				message.Answers = append(message.Answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class},
					Body:   &dnsmessage.AResource{A: ip},
				})
			}
		}
		reply, err := message.Pack()
		if err == nil {
			_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
		}
	}
	original := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = original })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go answer(server)
		return client, nil
	}}
}

// Each address gets its own time, so a stalled one does not starve the next.
func TestProxyDialerPLFallbackTriesEveryAddress(t *testing.T) {
	port := startUnclaimedTCPServer(t, func(c net.Conn) { c.Close() })
	fakeLookup(t, [4]byte{127, 0, 0, 2}, [4]byte{127, 0, 0, 1})
	pd, err := NewProxyDialer(Config{Proxy: "http://127.0.0.1:1", DNSOrder: "pl", DefaultTimeout: 200 * time.Millisecond})
	require.NoError(t, err)
	var stalled atomic.Bool
	pd.baseDialer.ControlContext = func(ctx context.Context, _, address string, _ syscall.RawConn) error {
		if address != fmt.Sprintf("127.0.0.2:%d", port) {
			return nil
		}
		stalled.Store(true)
		<-ctx.Done()
		return ctx.Err()
	}

	conn, err := pd.dialTCP(context.Background(), "multi.test", port)
	require.NoError(t, err)
	defer conn.Close()
	assert.True(t, stalled.Load(), "the stalled address was not tried first")
}

// The fallback's lookup has its own limit: the caller's deadline is gone by then.
func TestProxyDialerPLFallbackBoundsLookup(t *testing.T) {
	fakeLookup(t)
	pd, err := NewProxyDialer(Config{Proxy: "http://127.0.0.1:1", DNSOrder: "pl", DefaultTimeout: 100 * time.Millisecond})
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		conn, err := pd.dialTCP(context.Background(), "stalled.test", 80)
		if err == nil {
			conn.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "fallback dns resolution failed")
	case <-time.After(2 * time.Second):
		t.Fatal("the fallback lookup ignored the 100ms dial timeout")
	}
}

// The fallback must happen before the gRPC timeout starts, which a stalled proxy
// would otherwise use up.
func TestGRPCFallsBackFromStalledProxy(t *testing.T) {
	stalled := startUnclaimedTCPServer(t, func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
	})
	port := startUnclaimedTCPServer(t, grpcFixture(t))
	candidates := plugins.Plugins[plugins.TCP]
	index := slices.IndexFunc(candidates, func(p plugins.Plugin) bool { return p.Name() == "grpc" })
	require.NotEqual(t, -1, index)

	config := &Config{Proxy: fmt.Sprintf("http://127.0.0.1:%d", stalled), DNSOrder: "pl", Misconfigs: true, DefaultTimeout: 500 * time.Millisecond}
	client, server := net.Pipe()
	defer server.Close()
	target := plugins.Target{Address: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))}

	service, err := simplePluginRunner(client, target, config, candidates[index])
	require.NoError(t, err)
	require.NotNil(t, service)
	assert.True(t, slices.ContainsFunc(service.SecurityFindings, func(f plugins.SecurityFinding) bool {
		return f.ID == "grpc-reflection-exposed"
	}), "findings: %v", service.SecurityFindings)
}

// Dialers are cached, and one made for "pl" must not serve the default order.
func TestProxyDialerCacheKeepsDNSOrder(t *testing.T) {
	proxy := fmt.Sprintf("http://127.0.0.1:%d", startUnclaimedTCPServer(t, func(c net.Conn) { c.Close() }))
	var accepts atomic.Int64
	port := startUnclaimedTCPServer(t, func(c net.Conn) {
		accepts.Add(1)
		c.Close()
	})
	target := plugins.Target{Address: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))}

	pl := &Config{Proxy: proxy, DNSOrder: "pl", DefaultTimeout: time.Second}
	conn, err := pl.DialTCP(target)
	require.NoError(t, err)
	conn.Close()
	require.Eventually(t, func() bool { return accepts.Load() == 1 }, time.Second, 10*time.Millisecond)

	_, err = (&Config{Proxy: proxy, DefaultTimeout: time.Second}).DialTCP(target)
	require.Error(t, err)
	assert.Never(t, func() bool { return accepts.Load() > 1 }, 100*time.Millisecond, 10*time.Millisecond)
}

// followupFixture is a fake server that records what one plugin run sent it.
type followupFixture struct {
	port    uint16
	accepts atomic.Int64

	mu       sync.Mutex
	received bytes.Buffer // plaintext, after TLS termination
	snis     []string
}

type recordingConn struct {
	net.Conn
	fixture *followupFixture
}

func (c recordingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.fixture.mu.Lock()
	defer c.fixture.mu.Unlock()
	c.fixture.received.Write(b[:n])
	return n, err
}

// maxTLS caps the server's TLS version; 0 leaves it uncapped.
func startFollowupFixture(t *testing.T, useTLS bool, maxTLS uint16, serve func(net.Conn)) *followupFixture {
	t.Helper()
	f := &followupFixture{}
	var tlsConfig *tls.Config
	if useTLS {
		cert := generateBenchmarkTLSCert(t)
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: maxTLS, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.snis = append(f.snis, hello.ServerName)
			return &cert, nil
		}}
	}
	f.port = startUnclaimedTCPServer(t, func(conn net.Conn) {
		f.accepts.Add(1)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if useTLS {
			conn = tls.Server(conn, tlsConfig)
		}
		defer conn.Close()
		serve(recordingConn{Conn: conn, fixture: f})
	})
	return f
}

// respond answers each request with reply(request); nil closes the connection.
func respond(reply func([]byte) []byte) func(net.Conn) {
	return func(conn net.Conn) {
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			response := reply(buf[:n])
			if response == nil {
				return
			}
			if _, err := conn.Write(response); err != nil {
				return
			}
		}
	}
}

// constantReader is non-zero because Diffie-Hellman rejects a zero exponent.
type constantReader struct{}

func (constantReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 1
	}
	return len(b), nil
}

// sshFixture is a real SSH server that rejects passwords. Its randomness is
// fixed so the KEXINIT cookie, which the plugin reports, is equal across runs.
func sshFixture(t *testing.T) func(net.Conn) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	config := &ssh.ServerConfig{
		Config: ssh.Config{Rand: constantReader{}},
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, errors.New("rejected")
		},
	}
	config.AddHostKey(signer)
	return func(conn net.Conn) {
		_, _, _, _ = ssh.NewServerConn(conn, config)
	}
}

func smbReply([]byte) []byte {
	return append([]byte{0, 0, 0, 0x24, 0xff, 'S', 'M', 'B', 0x72}, make([]byte, 31)...)
}

func nrpeReply([]byte) []byte {
	packet := make([]byte, 1036)
	binary.BigEndian.PutUint16(packet[0:2], 2) // version
	binary.BigEndian.PutUint16(packet[2:4], 2) // response
	copy(packet[10:], "NRPE v4.1.0")
	return packet
}

// kerberosReply is a KRB-ERROR for realm LAB.TEST.
func kerberosReply([]byte) []byte {
	fields := []byte{
		0xa0, 3, 2, 1, 5, // pvno
		0xa1, 3, 2, 1, 30, // msg-type
		0xa6, 3, 2, 1, 25, // error-code: preauth required
		0xa9, 10, 0x1b, 8, 'L', 'A', 'B', '.', 'T', 'E', 'S', 'T',
	}
	message := append([]byte{0x7e, byte(len(fields) + 2), 0x30, byte(len(fields))}, fields...)
	return append([]byte{0, 0, 0, byte(len(message))}, message...)
}

// amqpReply offers PLAIN and accepts only the guest credentials.
func amqpReply(request []byte) []byte {
	switch {
	case bytes.HasPrefix(request, []byte("AMQP")):
		return []byte{
			1, 0, 0, 0, 0, 0, 0x1c, 0, 0x0a, 0, 0x0a, 0, 9, 0, 0, 0, 0,
			0, 0, 0, 5, 'P', 'L', 'A', 'I', 'N', 0, 0, 0, 5, 'e', 'n', '_', 'U', 'S', 0xce,
		}
	case bytes.Contains(request, []byte("guest")):
		return []byte{1, 0, 0, 0, 0, 0, 0x0c, 0, 0x0a, 0, 0x1e, 8, 0, 0, 2, 0, 0, 0, 0x3c, 0xce}
	default:
		return nil
	}
}

// httpRoute serves body with status 200 for requests starting with prefix, and
// 404 for everything else. A body that opens a JSON object is labelled as JSON.
func httpRoute(prefix, body string) func([]byte) []byte {
	return func(request []byte) []byte {
		status, content, header := "404 Not Found", "", ""
		if bytes.HasPrefix(request, []byte(prefix)) {
			status, content = "200 OK", body
			if strings.HasPrefix(body, "{") {
				header = "Content-Type: application/json\r\n"
			}
		}
		return fmt.Appendf(nil, "HTTP/1.1 %s\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			status, header, len(content), content)
	}
}

// milvusGetVersion answers with a GetVersionResponse: status (field 1) and
// version (field 2). grpc-go answers Unimplemented for any other method.
var milvusGetVersion = grpc.ServiceDesc{
	ServiceName: "milvus.proto.milvus.MilvusService",
	Methods: []grpc.MethodDesc{{
		MethodName: "GetVersion",
		Handler: func(_ any, _ context.Context, decode func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
			if err := decode(&emptypb.Empty{}); err != nil {
				return nil, err
			}
			wire := protowire.AppendTag(nil, 1, protowire.BytesType)
			wire = protowire.AppendBytes(wire, nil) // success
			wire = protowire.AppendTag(wire, 2, protowire.BytesType)
			wire = protowire.AppendString(wire, "2.4.15")
			response := &emptypb.Empty{}
			response.ProtoReflect().SetUnknown(wire)
			return response, nil
		},
	}},
}

// grpcFixture serves gRPC with reflection and Milvus GetVersion, without REST.
func grpcFixture(t *testing.T) func(net.Conn) {
	t.Helper()
	server := grpc.NewServer()
	reflection.Register(server)
	server.RegisterService(&milvusGetVersion, nil)
	return serveGRPC(t, server)
}

// serveGRPC serves server on connections a fixture accepted.
func serveGRPC(t *testing.T, server *grpc.Server) func(net.Conn) {
	t.Helper()
	t.Cleanup(server.Stop)
	return func(conn net.Conn) {
		(&http2.Server{}).ServeConn(conn, &http2.ServeConnOpts{Handler: server})
	}
}

// TestFollowupDialsUseProxy runs plugins that open extra connections directly
// and then through an HTTP CONNECT proxy, and requires the same result from
// both with no connection bypassing the proxy.
func TestFollowupDialsUseProxy(t *testing.T) {
	const hostname = "fixture.invalid"
	weblogic := respond(httpRoute("GET /console/",
		"<html><head><title>Oracle WebLogic Server Administration Console</title></head></html>"))
	coherence := respond(httpRoute("GET /management/coherence/cluster",
		`{"clusterName":"lab","version":"22.06.10","licenseMode":"Production"}`))
	sshServer := sshFixture(t)

	tests := []struct {
		protocol string
		label    string // tells apart rows of one protocol
		useTLS   bool
		maxTLS   uint16
		serve    func(net.Conn)
		evidence string // what the direct run must report
	}{
		{protocol: "ssh", serve: sshServer, evidence: `"password_auth_enabled":true`},
		{protocol: "smb", serve: respond(smbReply), evidence: `"smb-v1-enabled"`},
		{protocol: "kerberos", serve: respond(kerberosReply), evidence: `"kerberos-weak-etypes"`},
		{protocol: "amqp", serve: respond(amqpReply), evidence: `"amqp-default-creds"`},
		{protocol: "amqps", useTLS: true, serve: respond(amqpReply), evidence: `"amqp-default-creds"`},
		{protocol: "amqps", label: " 1.1", useTLS: true, maxTLS: tls.VersionTLS11, serve: respond(amqpReply), evidence: `"amqp-default-creds"`},
		{protocol: "nrpe", serve: respond(nrpeReply), evidence: `"command_args_enabled":true`},
		{protocol: "nrpe", useTLS: true, serve: respond(nrpeReply), evidence: `"command_args_enabled":true`},
		{protocol: plugins.ProtoOracleWebLogic, serve: weblogic, evidence: `"oracle-weblogic-console-exposed"`},
		{protocol: plugins.ProtoOracleWebLogic, useTLS: true, serve: weblogic, evidence: `"oracle-weblogic-console-exposed"`},
		{protocol: "oracle_coherence_http", serve: coherence, evidence: `"oracle-coherence-exposed"`},
		{protocol: "oracle_coherence_http", useTLS: true, serve: coherence, evidence: `"oracle-coherence-exposed"`},
		{protocol: "grpc", serve: grpcFixture(t), evidence: `"grpc-reflection-exposed"`},
		{protocol: "milvus", serve: grpcFixture(t),
			evidence: `"version":"2.4.15","metadata":{"cpes":["cpe:2.3:a:milvus:milvus:2.4.15:*:*:*:*:*:*:*"]}`},
		// These make no follow-up: their requests must not name the proxy.
		{protocol: "milvus", label: " REST", serve: respond(httpRoute("GET /v1/vector/collections", `{"code":200,"data":[]}`)),
			evidence: `cpe:2.3:a:milvus:milvus:*`},
		{protocol: "milvus-metrics", serve: respond(httpRoute("GET /metrics", `milvus_build_info{version="v2.4.15"} 1`)),
			evidence: `cpe:2.3:a:milvus:milvus:2.4.15`},
		{protocol: "oracle_nosql_http", serve: respond(httpRoute("GET /V2/health", `{"beacon":"GREEN","info":"ALL OK"}`)),
			evidence: `cpe:2.3:a:oracle:nosql_database`},
	}

	for _, test := range tests {
		name, transport := test.protocol+test.label, plugins.TCP
		if test.useTLS {
			name, transport = name+" TLS", plugins.TCPTLS
		}
		t.Run(name, func(t *testing.T) {
			candidates := plugins.Plugins[transport]
			index := slices.IndexFunc(candidates, func(p plugins.Plugin) bool { return p.Name() == test.protocol })
			require.NotEqual(t, -1, index)

			// run returns the result without the fields that name the target.
			run := func(t *testing.T, proxy, address, host string) plugins.Service {
				t.Helper()
				// An exhausted limiter: a follow-up must not wait on --rate-limit.
				cfg := Config{Misconfigs: true, DefaultTimeout: time.Second, Proxy: proxy, probeRateLimiter: rate.NewLimiter(0, 0)}
				dial := cfg.DialTCP
				if test.useTLS {
					dial = cfg.DialTLS
				}
				target := plugins.Target{Address: netip.MustParseAddrPort(address), Host: host}
				conn, err := dial(target)
				require.NoError(t, err)
				service, err := simplePluginRunner(conn, target, &cfg, candidates[index])
				require.NoError(t, err)
				require.NotNil(t, service)
				result := *service
				result.Host, result.IP, result.Port = "", "", 0
				return result
			}

			// socks5h and --dns-order p leave the address unspecified and let
			// the proxy resolve the host name.
			modes := []struct{ name, ip, host string }{
				{name: "by IP", ip: "192.0.2.1"},
				{name: "by hostname", ip: "0.0.0.0", host: hostname},
			}
			for _, mode := range modes {
				t.Run(mode.name, func(t *testing.T) {
					direct := startFollowupFixture(t, test.useTLS, test.maxTLS, test.serve)
					want := run(t, "", fmt.Sprintf("127.0.0.1:%d", direct.port), mode.host)
					encoded, err := json.Marshal(want)
					require.NoError(t, err)
					require.Contains(t, string(encoded), test.evidence, "the direct run shows no follow-up evidence")

					proxied := startFollowupFixture(t, test.useTLS, test.maxTLS, test.serve)
					address := fmt.Sprintf("%s:%d", mode.ip, proxied.port)
					authority := address
					if mode.host != "" {
						authority = fmt.Sprintf("%s:%d", mode.host, proxied.port)
					}
					proxy, connects := startFixtureConnectProxy(t, authority, fmt.Sprintf("127.0.0.1:%d", proxied.port))

					assert.Equal(t, want, run(t, proxy, address, mode.host))
					assert.EventuallyWithT(t, func(c *assert.CollectT) {
						assert.Equal(c, direct.accepts.Load(), connects.Load(),
							"every connection must go through the proxy")
					}, time.Second, 10*time.Millisecond)

					proxied.mu.Lock()
					defer proxied.mu.Unlock()
					assert.NotContains(t, proxied.received.String(), strings.TrimPrefix(proxy, "http://"),
						"the target must not see the proxy's address")
					if test.useTLS && mode.host != "" {
						require.NotEmpty(t, proxied.snis)
						for _, sni := range proxied.snis {
							assert.Equal(t, hostname, sni)
						}
					}
				})
			}
		})
	}
}

// A server that accepts every RPC is not Milvus unless it reports a version.
func TestMilvusIgnoresEmptyGRPCReply(t *testing.T) {
	var calls atomic.Int64
	server := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		calls.Add(1)
		if err := stream.RecvMsg(&emptypb.Empty{}); err != nil {
			return err
		}
		return stream.SendMsg(&emptypb.Empty{})
	}))
	port := startUnclaimedTCPServer(t, serveGRPC(t, server))
	candidates := plugins.Plugins[plugins.TCP]
	index := slices.IndexFunc(candidates, func(p plugins.Plugin) bool { return p.Name() == "milvus" })
	require.NotEqual(t, -1, index)

	config := &Config{DefaultTimeout: time.Second}
	target := plugins.Target{Address: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))}
	conn, err := config.DialTCP(target)
	require.NoError(t, err)
	service, _ := simplePluginRunner(conn, target, config, candidates[index])
	require.Positive(t, calls.Load(), "GetVersion never reached the server")
	assert.Nil(t, service)
}

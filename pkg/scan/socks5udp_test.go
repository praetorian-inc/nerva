// Copyright 2022 Praetorian Security, Inc.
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
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// startMockSOCKS5UDPServer starts a minimal but *real* SOCKS5 server that
// implements the UDP ASSOCIATE command end-to-end: it performs the
// handshake, opens a relay socket, and actually forwards one datagram (and
// its reply) between the client and whatever target address is embedded in
// the SOCKS5 UDP header. This is deliberately more than a handshake stub
// (unlike startMockSOCKS5Server, which only completes the negotiation) so
// tests here can prove real data relay, not just a successful handshake.
// Each relayed datagram's source address is sent on sources.
func startMockSOCKS5UDPServer(t *testing.T, sources ...chan<- string) (string, func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				select {
				case <-done:
				default:
					handleMockSOCKS5UDPAssociate(conn, sources)
				}
			}()
		}
	}()

	cleanup := func() {
		close(done)
		ln.Close()
	}
	return ln.Addr().String(), cleanup
}

func handleMockSOCKS5UDPAssociate(ctrl net.Conn, sources []chan<- string) {
	defer ctrl.Close()

	buf := make([]byte, 256)
	n, err := ctrl.Read(buf)
	if err != nil || n < 2 || buf[0] != 0x05 {
		return
	}
	if _, err := ctrl.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	req := make([]byte, 10)
	if _, err := io.ReadFull(ctrl, req); err != nil || req[1] != 0x03 {
		return
	}

	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		return
	}
	defer relay.Close()

	relayPort := relay.LocalAddr().(*net.UDPAddr).Port
	reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(relayPort >> 8), byte(relayPort)}
	if _, err := ctrl.Write(reply); err != nil {
		return
	}

	relayBuf := make([]byte, 2048)
	_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, clientAddr, err := relay.ReadFromUDP(relayBuf)
	if err != nil {
		return
	}
	targetAddr, payload, err := parseSOCKS5UDPPacket(relayBuf[:n])
	if err != nil {
		return
	}

	// A domain target has no IP here; this proxy resolves every name to loopback.
	if targetAddr.IP == nil {
		targetAddr.IP = net.IPv4(127, 0, 0, 1)
	}

	// Unconnected, because a server may reply from another port.
	targetConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer targetConn.Close()
	for _, ch := range sources {
		ch <- targetConn.LocalAddr().String()
	}

	if _, err := targetConn.WriteToUDP(payload, targetAddr); err != nil {
		return
	}

	_ = targetConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	respBuf := make([]byte, 2048)
	n, from, err := targetConn.ReadFromUDP(respBuf)
	if err != nil {
		return
	}

	header, err := buildSOCKS5UDPHeader(from.IP.String(), uint16(from.Port))
	if err != nil {
		return
	}
	_, _ = relay.WriteToUDP(append(header, respBuf[:n]...), clientAddr)

	// Give the client a moment to read before the control connection (and
	// with it, the association) is torn down when this handler returns.
	time.Sleep(200 * time.Millisecond)
}

// TestIntegration_DialUDP_RealAssociateRoundTrip proves DialUDP performs an
// actual SOCKS5 UDP ASSOCIATE round trip through the proxy rather than
// failing outright or silently bypassing it. This is a regression test for
// the previous implementation, which used golang.org/x/net/proxy and always
// failed with "network not implemented" for *any* proxy (see
// golang.org/x/net/internal/socks.validateTarget), regardless of whether the
// configured proxy actually supported UDP ASSOCIATE.
func TestIntegration_DialUDP_RealAssociateRoundTrip(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	defer echoConn.Close()
	echoPort := echoConn.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 2048)
		n, from, err := echoConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		_, _ = echoConn.WriteToUDP(buf[:n], from)
	}()

	proxyAddr, cleanup := startMockSOCKS5UDPServer(t)
	defer cleanup()

	config := Config{
		Proxy:          fmt.Sprintf("socks5://%s", proxyAddr),
		DefaultTimeout: 2 * time.Second,
	}
	pd, err := NewProxyDialer(config)
	require.NoError(t, err)

	conn, err := pd.DialUDP("127.0.0.1", uint16(echoPort))
	require.NoError(t, err, "DialUDP should succeed against a proxy that genuinely supports UDP ASSOCIATE")
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	probe := []byte("udp-associate-roundtrip-probe")
	_, err = conn.Write(probe)
	require.NoError(t, err)

	respBuf := make([]byte, 2048)
	n, err := conn.Read(respBuf)
	require.NoError(t, err, "expected the echoed probe to come back through the proxy")
	require.Equal(t, probe, respBuf[:n])
}

// TestDialUDP_RejectsNonSOCKS5Proxy documents that HTTP/HTTPS proxies cannot
// relay UDP at all (they only tunnel TCP via CONNECT) - DialUDP should fail
// fast with a clear error instead of attempting anything.
func TestDialUDP_RejectsNonSOCKS5Proxy(t *testing.T) {
	t.Helper()

	config := Config{
		Proxy:          "http://127.0.0.1:8080",
		DefaultTimeout: 2 * time.Second,
	}
	pd, err := NewProxyDialer(config)
	require.NoError(t, err)

	_, err = pd.DialUDP("127.0.0.1", 53)
	require.Error(t, err)
	require.Contains(t, err.Error(), "socks5")
}

// TestResolveUnspecifiedRelayIP is a regression test for
// resolveUnspecifiedRelayIP, the helper that substitutes a 0.0.0.0 BND.ADDR
// reply with the SOCKS5 control connection's actual resolved remote address.
//
// This is deliberately a pure unit test rather than a live-network one: an
// earlier version dialed the (still-unspecified-on-bug) relay address with
// net.DialUDP and asserted the resulting RemoteAddr() was loopback, but on
// Linux, connecting a UDP socket to 0.0.0.0 is itself silently normalized to
// 127.0.0.1 by the kernel - so that test passed even against the pre-fix
// code, since the test's proxy also happened to be on loopback. Using a
// TEST-NET-3 address (RFC 5737, guaranteed non-loopback and non-routable)
// for the control connection's remote address sidesteps that OS-level
// quirk entirely and actually distinguishes fixed from broken.
func TestResolveUnspecifiedRelayIP(t *testing.T) {
	t.Helper()

	documentationIP := net.ParseIP("203.0.113.5") // RFC 5737 TEST-NET-3

	tests := []struct {
		name           string
		relayIP        net.IP
		ctrlRemoteAddr net.Addr
		want           net.IP
	}{
		{
			name:           "already-specified BND.ADDR is kept as-is",
			relayIP:        net.ParseIP("198.51.100.7"), // RFC 5737 TEST-NET-2
			ctrlRemoteAddr: &net.TCPAddr{IP: documentationIP, Port: 1080},
			want:           net.ParseIP("198.51.100.7"),
		},
		{
			name:           "unspecified IPv4 BND.ADDR is substituted with the control conn's remote IP",
			relayIP:        net.IPv4zero,
			ctrlRemoteAddr: &net.TCPAddr{IP: documentationIP, Port: 1080},
			want:           documentationIP,
		},
		{
			name:           "unspecified IPv6 BND.ADDR is substituted with the control conn's remote IP",
			relayIP:        net.IPv6zero,
			ctrlRemoteAddr: &net.TCPAddr{IP: documentationIP, Port: 1080},
			want:           documentationIP,
		},
		{
			name:           "non-TCPAddr remote (unexpected, but must not panic) leaves relayIP as-is",
			relayIP:        net.IPv4zero,
			ctrlRemoteAddr: &net.UDPAddr{IP: documentationIP, Port: 1080},
			want:           net.IPv4zero,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Helper()
			got := resolveUnspecifiedRelayIP(tt.relayIP, tt.ctrlRemoteAddr)
			require.True(t, tt.want.Equal(got), "got %s, want %s", got, tt.want)
		})
	}
}

type followupUDPPlugin struct {
	osEvidencePlugin
	conn net.Conn
}

func (p *followupUDPPlugin) Run(_ net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	conn, err := target.FollowupUDP("192.0.2.1:9", timeout)
	p.conn = conn
	return nil, err
}

func TestPluginRunner_FollowupUDPUsesEngineDial(t *testing.T) {
	proxyAddr, cleanup := startMockSOCKS5UDPServer(t)
	defer cleanup()

	config := &Config{Proxy: "socks5://" + proxyAddr, DefaultTimeout: 2 * time.Second}
	target := plugins.Target{Address: netip.MustParseAddrPort("0.0.0.0:443"), Host: "localhost"}
	client, server := net.Pipe()
	defer server.Close()
	plugin := &followupUDPPlugin{osEvidencePlugin: osEvidencePlugin{plugins.UDP}}

	_, err := simplePluginRunner(client, target, config, plugin)
	require.NoError(t, err)
	defer plugin.conn.Close()

	relayed, ok := plugin.conn.(*socks5UDPConn)
	require.True(t, ok, "follow-up UDP connection is %T, want *socks5UDPConn", plugin.conn)
	require.Equal(t, "localhost", relayed.targetHost)
	// localhost resolves here, so only skipping the local lookup leaves it nil.
	require.Nil(t, relayed.RemoteAddr().(*net.UDPAddr).IP, "the proxy resolves the name, not the scanner")
	require.Equal(t, uint16(443), relayed.targetPort)
}

// startMockTFTPServer answers a read request with an ERROR packet from a new
// port, as RFC 1350 servers do, and sends each request's source on sources.
func startMockTFTPServer(t *testing.T, sources chan<- string) uint16 {
	t.Helper()
	listen := func() *net.UDPConn {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	server, transfer := listen(), listen()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			sources <- from.String()
			if n >= 2 && buf[0] == 0 && buf[1] == 1 {
				_, _ = transfer.WriteToUDP([]byte("\x00\x05\x00\x01File not found\x00"), from)
			}
		}
	}()
	return uint16(server.LocalAddr().(*net.UDPAddr).Port)
}

// TFTP replies from another port, which the plugin must accept without opening
// a socket that bypasses the proxy.
func TestTFTPUsesEngineDial(t *testing.T) {
	candidates := plugins.Plugins[plugins.UDP]
	index := slices.IndexFunc(candidates, func(p plugins.Plugin) bool { return p.Name() == "tftp" })
	require.NotEqual(t, -1, index)

	// run returns the result without the fields that name the target.
	run := func(t *testing.T, proxy string, target plugins.Target) plugins.Service {
		t.Helper()
		config := &Config{Proxy: proxy, DefaultTimeout: time.Second}
		conn, err := config.DialUDP(target)
		require.NoError(t, err)
		service, err := simplePluginRunner(conn, target, config, candidates[index])
		require.NoError(t, err)
		require.NotNil(t, service)
		result := *service
		result.Host, result.IP, result.Port = "", "", 0
		return result
	}

	modes := []struct{ name, ip, host string }{
		{name: "by IP", ip: "127.0.0.1"},
		{name: "by proxy-resolved hostname", ip: "0.0.0.0", host: "fixture.invalid"},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			seen, relayed := make(chan string, 10), make(chan string, 10)
			port := startMockTFTPServer(t, seen)
			address := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))

			want := run(t, "", plugins.Target{Address: address})
			require.Equal(t, "tftp", want.Protocol)
			<-seen

			proxy, cleanup := startMockSOCKS5UDPServer(t, relayed)
			defer cleanup()
			target := plugins.Target{Address: netip.MustParseAddrPort(fmt.Sprintf("%s:%d", mode.ip, port)), Host: mode.host}

			require.Equal(t, want, run(t, "socks5://"+proxy, target))
			require.Len(t, relayed, 1)
			require.Len(t, seen, 1)
			require.Equal(t, <-relayed, <-seen, "the server must only hear from the proxy")
		})
	}
}

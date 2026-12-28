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

package nodeinspector

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// recordedVersionBody is the GET /json/version body recorded from Node v24.24.0.
const recordedVersionBody = "{\n  \"Browser\": \"node.js/v24.24.0\",\n  \"Protocol-Version\": \"1.1\"\n}"

const wildcardNodeCPE = "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*"

type recordedRequest struct {
	host string
	path string
}

type runResult struct {
	service  *plugins.Service
	err      error
	target   plugins.Target
	requests []recordedRequest
}

// inspectorBody marshals a /json/version body so that control characters in
// browser reach the plugin correctly JSON-escaped.
func inspectorBody(t *testing.T, browser string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"Browser": browser, "Protocol-Version": "1.1"})
	require.NoError(t, err)
	return string(body)
}

// runAgainst serves status and body through runHandler. "{{addr}}" in body is
// replaced with the server address so advertised URLs are followable.
func runAgainst(t *testing.T, status int, body string, host string, misconfigs bool) runResult {
	t.Helper()

	return runHandler(t, func(w http.ResponseWriter, r *http.Request) {
		addr := r.Context().Value(http.LocalAddrContextKey).(net.Addr).String()
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.WriteHeader(status)
		// The write fails when the client stops at its read cap; that is expected.
		_, _ = io.WriteString(w, strings.ReplaceAll(body, "{{addr}}", addr))
	}, host, misconfigs)
}

// runHandler calls Run on a real connection to a server running handler,
// recording every request the server receives.
func runHandler(t *testing.T, handler http.HandlerFunc, host string, misconfigs bool) runResult {
	t.Helper()

	var mu sync.Mutex
	var requests []recordedRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, recordedRequest{host: r.Host, path: r.URL.Path})
		mu.Unlock()

		handler(w, r)
	}))
	defer server.Close()

	addr := server.Listener.Addr().String()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()

	target := plugins.Target{
		Address:    netip.MustParseAddrPort(addr),
		Host:       host,
		Misconfigs: misconfigs,
	}
	service, err := (&NodeInspectorPlugin{}).Run(conn, 5*time.Second, target)

	mu.Lock()
	defer mu.Unlock()
	return runResult{service: service, err: err, target: target, requests: requests}
}

// assertNodeService checks the shape of a detected service, including the
// LAB-9094 AC1 invariants. An empty version expects the wildcard CPE.
func assertNodeService(t *testing.T, res runResult, version string) {
	t.Helper()
	require.NoError(t, res.err)
	require.NotNil(t, res.service)

	cpe := wildcardNodeCPE
	if version != "" {
		cpe = "cpe:2.3:a:nodejs:node.js:" + version + ":*:*:*:*:*:*:*"
	}

	assert.Equal(t, version, res.service.Version)
	assert.Equal(t, plugins.ProtoNodeInspector, res.service.Protocol)
	assert.Equal(t, plugins.ProtoHTTP, res.service.BaseProtocol)
	assert.Equal(t, int(res.target.Address.Port()), res.service.Port)
	assert.False(t, res.service.TLS)

	var payload plugins.ServiceNodeInspector
	require.NoError(t, json.Unmarshal(res.service.Raw, &payload))
	assert.Equal(t, "1.1", payload.ProtocolVersion)
	assert.Equal(t, []string{cpe}, payload.CPEs)

	// AC1: the exposed-inspector risk is owned by ENG-10746, not nerva.
	assert.False(t, res.service.AnonymousAccess, "AC1: AnonymousAccess must stay false")
	assert.Empty(t, res.service.SecurityFindings, "AC1: no SecurityFinding may be emitted")
}

func TestParseInspectorVersion(t *testing.T) {
	tests := []struct {
		name         string
		body         string
		wantVersion  string
		wantProtocol string
		wantDetected bool
	}{
		{"recorded fixture", recordedVersionBody, "24.24.0", "1.1", true},
		{"unparseable version", `{"Browser":"node.js/vNOT-A-VERSION"}`, "", "", true},
		{"invalid protocol version dropped", `{"Browser":"node.js/v24.24.0","Protocol-Version":"1.1-beta"}`, "24.24.0", "", true},
		{"Chrome DevTools", `{"Browser":"Chrome/127.0.0.0","Protocol-Version":"1.3","WebKit-Version":"537.36"}`, "", "", false},
		{"empty body", "", "", "", false},
		{"not JSON", "not json", "", "", false},
		{"JSON array", "[]", "", "", false},
		{"empty object", "{}", "", "", false},
		{"empty Browser", `{"Browser":""}`, "", "", false},
		{"no slash after node.js", `{"Browser":"node.jsv24.0.0"}`, "", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			version, protocol, detected := parseInspectorVersion([]byte(tt.body))

			assert.Equal(t, tt.wantVersion, version)
			assert.Equal(t, tt.wantProtocol, protocol)
			assert.Equal(t, tt.wantDetected, detected)
		})
	}
}

func TestPortPriority(t *testing.T) {
	plugin := &NodeInspectorPlugin{}

	assert.True(t, plugin.PortPriority(9229))
	for _, port := range []uint16{0, 80, 443, 9228, 9230, 65535} {
		assert.False(t, plugin.PortPriority(port), "port %d", port)
	}
}

func TestPluginMetadata(t *testing.T) {
	plugin := &NodeInspectorPlugin{}

	assert.Equal(t, NODEINSPECTOR, plugin.Name())
	assert.Equal(t, plugins.TCP, plugin.Type())
	assert.Equal(t, 100, plugin.Priority())
}

// The Node.js version grammar is deliberately duplicated in three packages:
// nodeVersionRe here, nodejsVersionRegex in
// pkg/plugins/fingerprinters/nodejs_metrics.go, and the copy embedded in
// nodejsVersionedCPERe in pkg/plugins/services/http/http.go. Each package tests
// its own copy against this corpus (LAB-9094 AC3). The three corpora MUST stay
// identical: change all of them together with all three grammars.
func TestNodeVersionGrammarLockstep(t *testing.T) {
	corpus := []struct {
		version string
		accept  bool
	}{
		{"24.24.0", true},
		{"0.10.48", true},
		{"23.0.0-pre", true},
		{"22.0.0-rc.1", true},
		{"23.0.0-nightly20240501abcdef1234", true},
		{"28.0.0-v8-canary20261222824905bca7", true},
		{"24.24.0-" + strings.Repeat("a", 32), true},
		{"24.24.0-" + strings.Repeat("a", 33), false},

		{"024.24.0", false},
		{"1234.0.0", false},
		{"-", false},
		{"24.24.0-a_b", false},
		{"24.24.0+build.1", false},
		{"24.0.0:*:*", false},
		{"v24.24.0", false},
		{"24.24.0\n", false},
	}

	for _, tt := range corpus {
		assert.Equal(t, tt.accept, nodeVersionRe.MatchString(tt.version), "version %q", tt.version)
	}
}

func TestBuildNodeJSCPE(t *testing.T) {
	assert.Equal(t, "cpe:2.3:a:nodejs:node.js:24.24.0:*:*:*:*:*:*:*", buildNodeJSCPE("24.24.0"))
	assert.Equal(t, wildcardNodeCPE, buildNodeJSCPE(""))
}

func TestRunDetectsNodeInspector(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		wantVersion string
	}{
		{"recorded fixture", recordedVersionBody, "24.24.0"},
		{"old 0.x release", inspectorBody(t, "node.js/v0.10.48"), "0.10.48"},
		{"pre tag", inspectorBody(t, "node.js/v23.0.0-pre"), "23.0.0-pre"},
		{"release candidate", inspectorBody(t, "node.js/v22.0.0-rc.1"), "22.0.0-rc.1"},
		{"nightly", inspectorBody(t, "node.js/v23.0.0-nightly20240501abcdef1234"), "23.0.0-nightly20240501abcdef1234"},
		{"v8-canary", inspectorBody(t, "node.js/v28.0.0-v8-canary20261222824905bca7"), "28.0.0-v8-canary20261222824905bca7"},
		{"uppercase prefix", inspectorBody(t, "Node.JS/v24.24.0"), "24.24.0"},

		// Detected as Node, but the version is rejected: wildcard CPE.
		{"not a version", inspectorBody(t, "node.js/vNOT-A-VERSION"), ""},
		{"asterisk", inspectorBody(t, "node.js/v*"), ""},
		{"dash", inspectorBody(t, "node.js/v-"), ""},
		{"question mark", inspectorBody(t, "node.js/v2?.24.0"), ""},
		{"CPE field injection", inspectorBody(t, "node.js/v24.0.0:*:*:*:*:*:*:*"), ""},
		{"leading zero", inspectorBody(t, "node.js/v024.24.0"), ""},
		{"four digit component", inspectorBody(t, "node.js/v1234.0.0"), ""},
		// Large, but the whole body still fits under maxResponseSize.
		{"oversized numeric version", inspectorBody(t, "node.js/v"+strings.Repeat("1", 60<<10)), ""},
		{"trailing NUL and bidi override", inspectorBody(t, "node.js/v24.24.0\u0000\u202E"), ""},
		{"trailing newline", inspectorBody(t, "node.js/v24.24.0\n"), ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Misconfigs on, so the AC1 assertions cover the mode that emits findings.
			res := runAgainst(t, http.StatusOK, tt.body, "", true)

			assertNodeService(t, res, tt.wantVersion)
		})
	}
}

func TestRunRejectsNonNodeInspector(t *testing.T) {
	// Valid Node JSON exactly one byte longer than maxResponseSize.
	const padPrefix = `{"Browser":"node.js/v24.24.0","Protocol-Version":"1.1","pad":"`
	const padSuffix = `"}`
	overCapBody := padPrefix +
		strings.Repeat("A", int(maxResponseSize)+1-len(padPrefix)-len(padSuffix)) + padSuffix

	tests := []struct {
		name   string
		status int
		body   string
	}{
		{
			name:   "Chrome DevTools",
			status: http.StatusOK,
			body: `{"Browser":"Chrome/128.0.6613.137","Protocol-Version":"1.3","V8-Version":"12.8.374.33",` +
				`"WebKit-Version":"537.36","webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/abc"}`,
		},
		{"Deno runtime", http.StatusOK, `{"Browser":"Deno/1.46.3","Protocol-Version":"1.3","V8-Version":"12.9.202.5-rusty"}`},
		{"HTTP 404 with a Node body", http.StatusNotFound, recordedVersionBody},
		{"HTTP 400 as sent for a DNS Host header", http.StatusBadRequest, ""},
		{"empty body", http.StatusOK, ""},
		{"invalid JSON", http.StatusOK, `{"Browser":"node.js/v24.24.0",`},
		{"JSON array", http.StatusOK, "[" + recordedVersionBody + "]"},
		{"absent Browser", http.StatusOK, `{"Protocol-Version":"1.1"}`},
		{"absent Protocol-Version", http.StatusOK, `{"Browser":"node.js/v24.24.0"}`},
		{"malformed Protocol-Version", http.StatusOK, `{"Browser":"node.js/v24.24.0","Protocol-Version":"1.1-beta"}`},
		// The read stops at maxResponseSize, and truncated JSON cannot
		// unmarshal, so no service at all is reported. This is the intended
		// bound on a hostile server: a genuine response is ~200 bytes.
		{"body over the read cap", http.StatusOK, overCapBody},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runAgainst(t, tt.status, tt.body, "", true)

			assert.NoError(t, res.err)
			assert.Nil(t, res.service)
		})
	}
}

// Node's inspector answers 400 to a DNS name in Host (LAB-9094 D3), so the
// scan target's hostname must never reach the wire.
func TestRunSendsIPLiteralHostHeader(t *testing.T) {
	res := runAgainst(t, http.StatusOK, recordedVersionBody, "evil.example.com", false)

	require.Len(t, res.requests, 1)
	assert.Equal(t, res.target.Address.String(), res.requests[0].host,
		"LAB-9094 D3: Host header must be the IP:port literal, never the target's DNS name")
	assertNodeService(t, res, "24.24.0")
}

// The URLs in an inspector response are attacker-controlled and must not be
// followed.
func TestRunMakesExactlyOneRequest(t *testing.T) {
	body := `{"Browser":"node.js/v24.24.0","Protocol-Version":"1.1",` +
		`"webSocketDebuggerUrl":"ws://{{addr}}/ws",` +
		`"devtoolsFrontendUrl":"http://{{addr}}/devtools"}`

	res := runAgainst(t, http.StatusOK, body, "", false)

	assertNodeService(t, res, "24.24.0")
	require.Len(t, res.requests, 1)
	assert.Equal(t, "/json/version", res.requests[0].path)
}

// The http.NewRequest error path in Run is intentionally left uncovered: it
// cannot occur with a real TCP connection, because the method is fixed and the
// URL is built from a valid "IP:port" RemoteAddr.

// A redirect is a non-match, not something to follow. The redirect target
// serves a valid Node body on the same keep-alive connection, so following it
// would produce a detection.
func TestRunDoesNotFollowRedirects(t *testing.T) {
	res := runHandler(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/json/version" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, recordedVersionBody)
	}, "", false)

	assert.NoError(t, res.err)
	assert.Nil(t, res.service)
	require.Len(t, res.requests, 1)
	assert.Equal(t, "/json/version", res.requests[0].path)
}

func TestRunReturnsRequestError(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()

	addr := server.Listener.Addr().String()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	target := plugins.Target{Address: netip.MustParseAddrPort(addr)}
	service, err := (&NodeInspectorPlugin{}).Run(conn, 5*time.Second, target)

	assert.ErrorIs(t, err, net.ErrClosed)
	assert.Nil(t, service)
}

// The bytes that do arrive are a complete Node body, so ignoring the read error
// would produce a detection.
func TestRunReturnsBodyReadError(t *testing.T) {
	res := runHandler(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if !assert.NoError(t, err) {
			return
		}
		defer conn.Close()

		_, err = fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s",
			len(recordedVersionBody)+1, recordedVersionBody)
		assert.NoError(t, err)
		assert.NoError(t, buf.Flush())
	}, "", false)

	assert.ErrorIs(t, res.err, io.ErrUnexpectedEOF)
	assert.Nil(t, res.service)
}

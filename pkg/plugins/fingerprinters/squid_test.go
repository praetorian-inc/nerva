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

package fingerprinters

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// loadSquidFixture parses a raw HTTP response captured from a real Squid (or
// negative-control) server. Container hostnames in the captures were replaced
// with the neutral placeholder "proxyhost-01".
func loadSquidFixture(t *testing.T, name string) (*http.Response, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "squid", name))
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	return resp, body
}

func newSquidTestResponse(status int, headers map[string]string) *http.Response {
	h := http.Header{}
	for k, v := range headers {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: status, Header: h}
}

func TestSquidFingerprinter_Name(t *testing.T) {
	assert.Equal(t, "squid", (&SquidFingerprinter{}).Name())
}

// The passive GET / response is definitive, so Squid must run in the passive
// phase. An ActiveHTTPFingerprinter with a non-root endpoint is skipped there.
func TestSquidFingerprinter_IsPassive(t *testing.T) {
	var fp HTTPFingerprinter = &SquidFingerprinter{}
	_, isActive := fp.(ActiveHTTPFingerprinter)
	assert.False(t, isActive)
}

func TestSquidFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		headers map[string]string
		want    bool
	}{
		{"400 Server squid/6.13", 400, map[string]string{"Server": "squid/6.13"}, true},
		{"400 Server squid no version", 400, map[string]string{"Server": "squid"}, true},
		{"400 Server uppercase Squid", 400, map[string]string{"Server": "Squid/4.10"}, true},
		{"403 access denied page", 403, map[string]string{"Server": "squid/5.9"}, true},
		{"407 proxy auth required", 407, map[string]string{"Server": "squid/5.9"}, true},
		{"200 squid", 200, map[string]string{"Server": "squid/6.13"}, true},
		{"X-Squid-Error only", 400, map[string]string{"X-Squid-Error": "ERR_INVALID_URL 0"}, true},
		{"500 rejected", 500, map[string]string{"Server": "squid/6.13"}, false},
		{"503 with X-Squid-Error rejected", 503, map[string]string{"Server": "squid/6.13", "X-Squid-Error": "ERR_CONNECT_FAIL 111"}, false},
		{"1xx rejected", 101, map[string]string{"Server": "squid/6.13"}, false},
		{"Via squid hop only", 200, map[string]string{"Server": "nginx/1.30.6", "Via": "1.1 proxyhost-01 (squid/6.13)"}, false},
		{"Server with squid prefix but different product", 200, map[string]string{"Server": "SquidGuard/1.6"}, false},
		{"nginx", 404, map[string]string{"Server": "nginx/1.30.6"}, false},
		{"Apache", 404, map[string]string{"Server": "Apache/2.4.62 (Debian)"}, false},
		{"Caddy", 404, map[string]string{"Server": "Caddy"}, false},
		{"IIS", 404, map[string]string{"Server": "Microsoft-IIS/10.0"}, false},
		{"no headers", 400, nil, false},
	}
	fp := &SquidFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, fp.Match(newSquidTestResponse(tt.status, tt.headers)))
		})
	}
}

func TestSquidFingerprinter_RealCaptures(t *testing.T) {
	tests := []struct {
		fixture string
		version string
	}{
		{"squid-5.9-get-root.http", "5.9"},
		{"squid-6.13-get-root.http", "6.13"},
		{"squid-7.7-get-root.http", "7.7"},
		{"squid-6.13-get-favicon.http", "6.13"},
	}
	fp := &SquidFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			resp, body := loadSquidFixture(t, tt.fixture)
			require.Equal(t, 400, resp.StatusCode)
			require.True(t, fp.Match(resp))

			result, err := fp.Fingerprint(resp, body)
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, "squid", result.Technology)
			assert.Equal(t, tt.version, result.Version)
			assert.Equal(t, []string{"cpe:2.3:a:squid-cache:squid:" + tt.version + ":*:*:*:*:*:*:*"}, result.CPEs)
			assert.Equal(t, "squid-cache", result.Metadata["vendor"])
			assert.Equal(t, "Squid", result.Metadata["product"])
			assert.Equal(t, "server_header", result.Metadata["detection_method"])
			assert.Equal(t, tt.version, result.Metadata["version"])
			assert.Equal(t, "squid/"+tt.version, result.Metadata["server_header"])
			assert.Equal(t, "ERR_INVALID_URL", result.Metadata["squid_error"])
			// An error page is not anonymous access: no severity, no findings.
			assert.Empty(t, result.Severity)
			assert.Empty(t, result.SecurityFindings)
		})
	}
}

// useOnlySquidRegistry isolates the global registry. Other tests set
// httpFingerprinters = nil without restoring it, so reading the live global is
// order-dependent. Save/restore and register explicitly.
func useOnlySquidRegistry(t *testing.T) {
	t.Helper()
	saved := httpFingerprinters
	t.Cleanup(func() { httpFingerprinters = saved })
	httpFingerprinters = nil
	Register(&SquidFingerprinter{})
}

// RunFingerprinters skips ActiveHTTPFingerprinters with a non-root endpoint;
// Squid must run in the passive root-response phase.
func TestSquidFingerprinter_RunsPassively(t *testing.T) {
	useOnlySquidRegistry(t)
	resp, body := loadSquidFixture(t, "squid-6.13-get-root.http")
	var found *FingerprintResult
	for _, r := range RunFingerprinters(resp, body) {
		if r.Technology == "squid" {
			found = r
		}
	}
	require.NotNil(t, found, "squid fingerprinter must run on the root response")
	assert.Equal(t, "6.13", found.Version)
}

func TestSquidFingerprinter_NegativeNginx404(t *testing.T) {
	useOnlySquidRegistry(t)
	resp, body := loadSquidFixture(t, "negative-nginx-404.http")
	fp := &SquidFingerprinter{}
	assert.False(t, fp.Match(resp))
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result)
	assert.Empty(t, RunFingerprinters(resp, body))
}

// A Via header naming Squid means a Squid hop somewhere upstream, not that
// this listener is Squid. Neither Via nor a Squid-looking body footer may fire
// on their own.
func TestSquidFingerprinter_ViaAndBodyAloneDoNotFire(t *testing.T) {
	_, squidBody := loadSquidFixture(t, "squid-6.13-get-root.http")
	tests := []struct {
		name    string
		headers map[string]string
		body    []byte
	}{
		{
			name:    "nginx behind Via squid hop",
			headers: map[string]string{"Server": "nginx/1.30.6", "Via": "1.1 proxyhost-01 (squid/6.13)", "Content-Type": "text/html"},
			body:    []byte("<html><body>hello</body></html>"),
		},
		{
			name:    "no Server, only Via squid",
			headers: map[string]string{"Via": "1.1 proxyhost-01 (squid/6.13)"},
			body:    []byte("ok"),
		},
		{
			name:    "Squid error page body relayed by Apache",
			headers: map[string]string{"Server": "Apache/2.4.62", "Content-Type": "text/html;charset=utf-8"},
			body:    squidBody,
		},
	}
	fp := &SquidFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := fp.Fingerprint(newSquidTestResponse(400, tt.headers), tt.body)
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestSquidFingerprinter_SuppressedVersion(t *testing.T) {
	// httpd_suppress_version_string on: no version in Server, Via, or footer.
	resp := newSquidTestResponse(400, map[string]string{
		"Server":        "squid",
		"X-Squid-Error": "ERR_INVALID_URL 0",
		"Via":           "1.1 proxyhost-01 (squid)",
	})
	body := []byte(`<body id=ERR_INVALID_URL><div id="footer"><p>Generated Tue, 08 Dec 2026 17:24:16 GMT by proxyhost-01 (squid)</p><!-- ERR_INVALID_URL --></div></body>`)

	result, err := (&SquidFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "squid", result.Technology)
	assert.Empty(t, result.Version)
	assert.Equal(t, []string{"cpe:2.3:a:squid-cache:squid:*:*:*:*:*:*:*:*"}, result.CPEs)
	_, hasVersion := result.Metadata["version"]
	assert.False(t, hasVersion)
}

func TestSquidFingerprinter_XSquidErrorOnly(t *testing.T) {
	resp := newSquidTestResponse(403, map[string]string{"X-Squid-Error": "ERR_ACCESS_DENIED 0"})
	result, err := (&SquidFingerprinter{}).Fingerprint(resp, nil)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "x_squid_error", result.Metadata["detection_method"])
	assert.Equal(t, "ERR_ACCESS_DENIED", result.Metadata["squid_error"])
	_, hasServer := result.Metadata["server_header"]
	assert.False(t, hasServer)
}

func TestSquidFingerprinter_FingerprintRejectsStatus(t *testing.T) {
	fp := &SquidFingerprinter{}
	for _, status := range []int{101, 500, 502, 503} {
		result, err := fp.Fingerprint(newSquidTestResponse(status, map[string]string{"Server": "squid/6.13", "X-Squid-Error": "ERR_CONNECT_FAIL 111"}), nil)
		require.NoError(t, err)
		assert.Nil(t, result, "status %d", status)
	}
}

func TestSquidFingerprinter_OversizedBodyRejected(t *testing.T) {
	resp := newSquidTestResponse(400, map[string]string{"Server": "squid/6.13"})
	result, err := (&SquidFingerprinter{}).Fingerprint(resp, make([]byte, 2*1024*1024+1))
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestExtractSquidVersion(t *testing.T) {
	footer := func(v string) string {
		return `<p>Generated Tue, 08 Dec 2026 by proxyhost-01 (squid/` + v + `)</p><!-- ERR_INVALID_URL -->`
	}
	tests := []struct {
		name   string
		server string
		via    string
		body   string
		want   string
	}{
		{"server header", "squid/6.13", "1.1 h (squid/5.9)", footer("4.10"), "6.13"},
		{"server uppercase", "Squid/4.10", "", "", "4.10"},
		{"via fallback when server suppressed", "squid", "1.1 proxyhost-01 (squid/6.13)", footer("4.10"), "6.13"},
		{"via among multiple hops", "squid", "1.1 a (nginx), 1.1 proxyhost-01 (squid/7.7)", "", "7.7"},
		{"body footer fallback", "squid", "", footer("5.9"), "5.9"},
		{"four groups", "squid/3.5.27.1", "", "", "3.5.27.1"},
		{"five groups rejected falls back", "squid/1.2.3.4.5", "1.1 h (squid/6.13)", "", "6.13"},
		{"cpe metachars rejected", "squid/6.13:*:*", "", "", ""},
		{"suffix rejected", "squid/7.0.0-VCS", "", "", ""},
		{"legacy STABLE rejected", "squid/2.7.STABLE9", "", "", ""},
		{"single group rejected", "squid/6", "", "", ""},
		{"body footer without error markup ignored", "squid", "", `<p>by host (squid/5.9)</p>`, ""},
		{"nothing", "squid", "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := newSquidTestResponse(400, map[string]string{"Server": tt.server, "Via": tt.via})
			assert.Equal(t, tt.want, extractSquidVersion(resp, []byte(tt.body)))
		})
	}
}

func TestExtractSquidErrorCode(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"ERR_INVALID_URL 0", "ERR_INVALID_URL"},
		{"ERR_ACCESS_DENIED 0", "ERR_ACCESS_DENIED"},
		{"ERR_CACHE_ACCESS_DENIED", "ERR_CACHE_ACCESS_DENIED"},
		{"", ""},
		{"garbage value", ""},
		{"ERR_x\x1b[31m 0", ""},
		{"ERR_" + strings.Repeat("A", 200) + " 0", ""},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, extractSquidErrorCode(tt.in), "input %q", tt.in)
	}
}

func TestSquidFingerprinter_ServerHeaderSanitized(t *testing.T) {
	resp := newSquidTestResponse(400, nil)
	resp.Header["Server"] = []string{"squid/6.13\x1b[31m\u202e" + strings.Repeat("x", 400)}
	result, err := (&SquidFingerprinter{}).Fingerprint(resp, nil)
	require.NoError(t, err)
	require.NotNil(t, result)
	sh, ok := result.Metadata["server_header"].(string)
	require.True(t, ok)
	assert.NotContains(t, sh, "\x1b")
	assert.NotContains(t, sh, "\u202e")
	assert.LessOrEqual(t, len(sh), 256)
}

func TestBuildSquidCPE(t *testing.T) {
	assert.Equal(t, "cpe:2.3:a:squid-cache:squid:6.13:*:*:*:*:*:*:*", buildSquidCPE("6.13"))
	assert.Equal(t, "cpe:2.3:a:squid-cache:squid:*:*:*:*:*:*:*:*", buildSquidCPE(""))
}

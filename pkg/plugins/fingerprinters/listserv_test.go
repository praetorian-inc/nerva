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
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ── Fixtures ────────────────────────────────────────────────────────────────

// Version page as served by LISTSERV 17.5 on Windows/IIS and on Linux/Apache
// (the two were byte-identical apart from the trailing host name).
const listservVersionPage = "WA version 17.5<br>\nBuild date: 6 May 2026 (64-bit)<br>\nlistserv.example.org"

// Same page with CRLF line endings.
const listservVersionPageCRLF = "WA version 17.5<br>\r\nBuild date: 6 May 2026 (64-bit)<br>\r\nlistserv.example.org"

// A build line without the architecture suffix.
const listservVersionPageNoArch = "WA version 16.5<br>\nBuild date: 14 Mar 2019<br>\nlists.example.org"

// A build line in a shape this fingerprinter does not parse.
const listservVersionPageOddBuild = "WA version 17.0<br>\nBuild date: sometime in 2021<br>\nlists.example.org"

// An unrelated HTML page that quotes both phrases mid-document.
const listservLookalikeHTML = `<!DOCTYPE html>
<html><head><title>Mailing list FAQ</title></head>
<body><p>The page shows "WA version 17.5<br>
Build date: 6 May 2026 (64-bit)<br>" at the top.</p></body></html>`

func listservResp(status int) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"text/html"}}}
}

// ── Identity ────────────────────────────────────────────────────────────────

func TestListservFingerprinter_Identity(t *testing.T) {
	win := &ListservFingerprinter{}
	cgi := &ListservCGIFingerprinter{}

	assert.Equal(t, "listserv", win.Name())
	assert.Equal(t, "listserv_cgi", cgi.Name())
	assert.NotEqual(t, win.Name(), cgi.Name(), "registry keys probe endpoints on Name()")

	assert.Equal(t, "/scripts/wa.exe?DEBUG-SHOW-VERSION", win.ProbeEndpoint())
	assert.Equal(t, "/cgi-bin/wa?DEBUG-SHOW-VERSION", cgi.ProbeEndpoint())

	assert.Equal(t, "text/html", win.ProbeAccept())
	assert.Equal(t, "text/html", cgi.ProbeAccept())
}

func TestListservFingerprinter_Registered(t *testing.T) {
	for _, name := range []string{"listserv", "listserv_cgi", "listserv_cgi_exe"} {
		fp := GetFingerprinterByName(name)
		require.NotNil(t, fp, "fingerprinter %q should be registered", name)
		_, ok := fp.(ActiveHTTPFingerprinter)
		assert.True(t, ok, "fingerprinter %q should be active", name)
	}
	endpoints := GetProbeEndpoints()
	assert.Equal(t, "/scripts/wa.exe?DEBUG-SHOW-VERSION", endpoints["listserv"])
	assert.Equal(t, "/cgi-bin/wa?DEBUG-SHOW-VERSION", endpoints["listserv_cgi"])
	assert.Equal(t, "/cgi-bin/wa.exe?DEBUG-SHOW-VERSION", endpoints["listserv_cgi_exe"])

	web := GetFingerprinterByName("listserv_web")
	require.NotNil(t, web, "fingerprinter listserv_web should be registered")
}

func TestListservCGIExeFingerprinter_Identity(t *testing.T) {
	exe := &ListservCGIExeFingerprinter{}

	assert.Equal(t, "listserv_cgi_exe", exe.Name())
	assert.NotEqual(t, (&ListservFingerprinter{}).Name(), exe.Name())
	assert.NotEqual(t, (&ListservCGIFingerprinter{}).Name(), exe.Name())
	assert.Equal(t, "/cgi-bin/wa.exe?DEBUG-SHOW-VERSION", exe.ProbeEndpoint())
	assert.Equal(t, "text/html", exe.ProbeAccept())
}

// ── Match ───────────────────────────────────────────────────────────────────

func TestListservFingerprinter_Match(t *testing.T) {
	tests := []struct {
		status int
		want   bool
	}{
		{http.StatusOK, true},
		{http.StatusFound, false},
		{http.StatusForbidden, false},
		{http.StatusNotFound, false},
		{http.StatusInternalServerError, false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, (&ListservFingerprinter{}).Match(listservResp(tt.status)), "status %d", tt.status)
		assert.Equal(t, tt.want, (&ListservCGIFingerprinter{}).Match(listservResp(tt.status)), "status %d (cgi)", tt.status)
	}
}

// ── Fingerprint: positives ──────────────────────────────────────────────────

func TestListservFingerprinter_Fingerprint_Detects(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		version   string
		cpe       string
		buildDate any
		arch      any
	}{
		{
			name:      "17.5 version page",
			body:      listservVersionPage,
			version:   "17.5",
			cpe:       "cpe:2.3:a:lsoft:listserv:17.5:*:*:*:*:*:*:*",
			buildDate: "6 May 2026",
			arch:      "64-bit",
		},
		{
			name:      "CRLF line endings",
			body:      listservVersionPageCRLF,
			version:   "17.5",
			cpe:       "cpe:2.3:a:lsoft:listserv:17.5:*:*:*:*:*:*:*",
			buildDate: "6 May 2026",
			arch:      "64-bit",
		},
		{
			name:      "leading whitespace",
			body:      "\n  " + listservVersionPage,
			version:   "17.5",
			cpe:       "cpe:2.3:a:lsoft:listserv:17.5:*:*:*:*:*:*:*",
			buildDate: "6 May 2026",
			arch:      "64-bit",
		},
		{
			name:      "no architecture suffix",
			body:      listservVersionPageNoArch,
			version:   "16.5",
			cpe:       "cpe:2.3:a:lsoft:listserv:16.5:*:*:*:*:*:*:*",
			buildDate: "14 Mar 2019",
			arch:      nil,
		},
		{
			name:      "unparsed build text is dropped, detection kept",
			body:      listservVersionPageOddBuild,
			version:   "17.0",
			cpe:       "cpe:2.3:a:lsoft:listserv:17.0:*:*:*:*:*:*:*",
			buildDate: nil,
			arch:      nil,
		},
		{
			name:      "version with release suffix",
			body:      "WA version 17.0-2021a<br>\nBuild date: 2 Feb 2021 (64-bit)<br>\nhost",
			version:   "17.0-2021a",
			cpe:       "cpe:2.3:a:lsoft:listserv:17.0-2021a:*:*:*:*:*:*:*",
			buildDate: "2 Feb 2021",
			arch:      "64-bit",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, fp := range []HTTPFingerprinter{&ListservFingerprinter{}, &ListservCGIFingerprinter{}} {
				result, err := fp.Fingerprint(listservResp(http.StatusOK), []byte(tt.body))
				require.NoError(t, err)
				require.NotNil(t, result)
				assert.Equal(t, "listserv", result.Technology)
				assert.Equal(t, tt.version, result.Version)
				assert.Equal(t, []string{tt.cpe}, result.CPEs)
				assert.Equal(t, "L-Soft", result.Metadata["vendor"])
				assert.Equal(t, "LISTSERV", result.Metadata["product"])
				assert.Equal(t, "wa", result.Metadata["component"])
				assert.Equal(t, tt.buildDate, result.Metadata["build_date"])
				assert.Equal(t, tt.arch, result.Metadata["architecture"])
				assert.Empty(t, result.SecurityFindings)
				assert.Empty(t, result.Severity)
			}
		})
	}
}

// A version string that could alter the CPE is not emitted; detection stands.
func TestListservFingerprinter_Fingerprint_UnsafeVersionWildcarded(t *testing.T) {
	for _, v := range []string{"17.5:*:evil", "17.5 beta", "v17", "17", "1.2.3.4", "17.5*"} {
		body := "WA version " + v + "<br>\nBuild date: 6 May 2026 (64-bit)<br>\nhost"
		result, err := (&ListservFingerprinter{}).Fingerprint(listservResp(http.StatusOK), []byte(body))
		require.NoError(t, err)
		require.NotNil(t, result, "version %q", v)
		assert.Empty(t, result.Version, "version %q", v)
		assert.Equal(t, []string{"cpe:2.3:a:lsoft:listserv:*:*:*:*:*:*:*:*"}, result.CPEs, "version %q", v)
		assert.NotContains(t, result.Metadata, "wa_version", "version %q", v)
	}
}

// ── Fingerprint: negatives ──────────────────────────────────────────────────

func TestListservFingerprinter_Fingerprint_Rejects(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"empty body", http.StatusOK, ""},
		{"non-200 with version page", http.StatusNotFound, listservVersionPage},
		{"phrases quoted mid-document", http.StatusOK, listservLookalikeHTML},
		{"version line only", http.StatusOK, "WA version 17.5<br>\nlistserv.example.org"},
		{"build line only", http.StatusOK, "Build date: 6 May 2026 (64-bit)<br>\nlistserv.example.org"},
		{"lines in the wrong order", http.StatusOK, "Build date: 6 May 2026<br>\nWA version 17.5<br>\n"},
		{"generic IIS 200 page", http.StatusOK, "<html><head><title>IIS Windows Server</title></head><body></body></html>"},
		{"soft-404 that echoes the query", http.StatusOK, "<html><body>Not found: /scripts/wa.exe?DEBUG-SHOW-VERSION</body></html>"},
		{"different product banner", http.StatusOK, "WAF version 17.5<br>\nBuild date: 6 May 2026<br>\n"},
		{"oversized body", http.StatusOK, listservVersionPage + strings.Repeat("A", listservMaxBodySize)},
		{"overlong version field", http.StatusOK, "WA version " + strings.Repeat("1", 64) + "<br>\nBuild date: 6 May 2026<br>\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, fp := range []HTTPFingerprinter{&ListservFingerprinter{}, &ListservCGIFingerprinter{}} {
				result, err := fp.Fingerprint(listservResp(tt.status), []byte(tt.body))
				require.NoError(t, err)
				assert.Nil(t, result)
			}
		})
	}
}

func TestBuildListservCPE(t *testing.T) {
	assert.Equal(t, "cpe:2.3:a:lsoft:listserv:17.5:*:*:*:*:*:*:*", buildListservCPE("17.5"))
	assert.Equal(t, "cpe:2.3:a:lsoft:listserv:*:*:*:*:*:*:*:*", buildListservCPE(""))
}

// ── Product version vs WA version ───────────────────────────────────────────

func TestListservProductVersion(t *testing.T) {
	tests := []struct {
		waVersion string
		want      string
	}{
		{"17.5", "17.5"},
		{"16.0", "16.0"},
		{"15.9", ""},
		{"2.3.42", ""},
		{"17.0-2021a", "17.0-2021a"},
		{"", ""},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, listservProductVersion(tt.waVersion), "WA version %q", tt.waVersion)
	}
}

// All three active fingerprinters, as exercised by the new behaviours below.
func listservActiveFingerprinters() []HTTPFingerprinter {
	return []HTTPFingerprinter{&ListservFingerprinter{}, &ListservCGIFingerprinter{}, &ListservCGIExeFingerprinter{}}
}

func TestListservFingerprinter_Fingerprint_OldWAVersion(t *testing.T) {
	body := "WA version 2.3.42<br>\nBuild date: 1 Mar 2007 (32-bit)<br>\nlists.example.org"
	for _, fp := range listservActiveFingerprinters() {
		result, err := fp.Fingerprint(listservResp(http.StatusOK), []byte(body))
		require.NoError(t, err)
		require.NotNil(t, result, "%s", fp.Name())
		assert.Equal(t, "listserv", result.Technology)
		assert.Empty(t, result.Version, "%s", fp.Name())
		assert.Equal(t, []string{"cpe:2.3:a:lsoft:listserv:*:*:*:*:*:*:*:*"}, result.CPEs, "%s", fp.Name())
		assert.Equal(t, "2.3.42", result.Metadata["wa_version"], "%s", fp.Name())
	}
}

func TestListservFingerprinter_Fingerprint_WAVersionMetadata(t *testing.T) {
	for _, fp := range listservActiveFingerprinters() {
		result, err := fp.Fingerprint(listservResp(http.StatusOK), []byte(listservVersionPage))
		require.NoError(t, err)
		require.NotNil(t, result, "%s", fp.Name())
		assert.Equal(t, "17.5", result.Version, "%s", fp.Name())
		assert.Equal(t, "17.5", result.Metadata["wa_version"], "%s", fp.Name())
	}
}

// ── Hostname metadata ───────────────────────────────────────────────────────

func TestListservFingerprinter_Fingerprint_Hostname(t *testing.T) {
	const head = "WA version 17.5<br>\nBuild date: 6 May 2026 (64-bit)<br>"
	tests := []struct {
		name string
		body string
		want any
	}{
		{"doc example", listservVersionPage, "listserv.example.org"},
		{"third line ends in br", head + "\nlistserv.example.org<br>", "listserv.example.org"},
		{"third line ends in CRLF", head + "\r\nlistserv.example.org\r\nmore", "listserv.example.org"},
		{"hostname at end of body", head + "\nlistserv.example.org", "listserv.example.org"},
		{"third line has other text", head + "\nnot a host line", nil},
		{"no third line", head, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, fp := range listservActiveFingerprinters() {
				result, err := fp.Fingerprint(listservResp(http.StatusOK), []byte(tt.body))
				require.NoError(t, err)
				require.NotNil(t, result, "%s", fp.Name())
				got, present := result.Metadata["hostname"]
				if tt.want == nil {
					assert.False(t, present, "%s: hostname key should be absent", fp.Name())
					continue
				}
				assert.Equal(t, tt.want, got, "%s", fp.Name())
			}
		})
	}
}

// ── ListservWebFingerprinter (passive) ──────────────────────────────────────

func listservWebResp(status int, contentType string) *http.Response {
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	return &http.Response{StatusCode: status, Header: h}
}

func TestListservWebFingerprinter_Identity(t *testing.T) {
	fp := &ListservWebFingerprinter{}
	assert.Equal(t, "listserv_web", fp.Name())

	var registered HTTPFingerprinter = fp
	_, active := registered.(ActiveHTTPFingerprinter)
	assert.False(t, active, "passive fingerprinter must not implement ActiveHTTPFingerprinter")
}

func TestListservWebFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		contentType string
		want        bool
	}{
		{"200 no content type", http.StatusOK, "", true},
		{"200 mixed-case html", http.StatusOK, "Text/HTML; charset=utf-8", true},
		{"200 text/plain", http.StatusOK, "text/plain", true},
		{"200 json", http.StatusOK, "application/json", false},
		{"404 html", http.StatusNotFound, "text/html", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, (&ListservWebFingerprinter{}).Match(listservWebResp(tt.status, tt.contentType)))
		})
	}
}

func TestListservWebFingerprinter_Fingerprint_Detects(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"powered by footer", "<html><body><p>Powered by LISTSERV</p></body></html>"},
		{"title text", "<html><head><title>LISTSERV email list manager</title></head></html>"},
		{"menu element id", `<html><body><img id="menu-listserv"></body></html>`},
		{"menu element id single quotes", `<html><body><img id='menu-listserv'></body></html>`},
		{"maestro and plain footers", "<p>Powered by LISTSERV Maestro</p>\n<p>Powered by LISTSERV</p>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&ListservWebFingerprinter{}).Fingerprint(listservWebResp(http.StatusOK, "text/html"), []byte(tt.body))
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, "listserv", result.Technology)
			assert.Empty(t, result.Version)
			assert.Empty(t, result.CPEs)
			assert.Equal(t, "web-interface", result.Metadata["component"])
			assert.Equal(t, "L-Soft", result.Metadata["vendor"])
			assert.Equal(t, "LISTSERV", result.Metadata["product"])
		})
	}
}

func TestListservWebFingerprinter_Fingerprint_Rejects(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"bare LISTSERV mention", "<html><body>We run a LISTSERV for our alumni.</body></html>"},
		{"xid attribute lookalike", `<html><body><img xid="menu-listserv"></body></html>`},
		{"data-id attribute lookalike", `<img data-id="menu-listserv">`},
		{"maestro footer", "Powered by LISTSERV Maestro"},
		{"maestro footer whitespace and case variant", "Powered by  listserv\nmaestro"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&ListservWebFingerprinter{}).Fingerprint(listservWebResp(http.StatusOK, "text/html"), []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestListservWebFingerprinter_Fingerprint_BodySizeCap(t *testing.T) {
	const marker = "Powered by LISTSERV"
	atCap := []byte(marker + strings.Repeat("A", listservWebMaxBodySize-len(marker)))
	require.Len(t, atCap, listservWebMaxBodySize)
	overCap := append(bytes.Clone(atCap), 'A')

	result, err := (&ListservWebFingerprinter{}).Fingerprint(listservWebResp(http.StatusOK, "text/html"), atCap)
	require.NoError(t, err)
	require.NotNil(t, result, "body of exactly the cap should be scanned")
	assert.Equal(t, "listserv", result.Technology)

	result, err = (&ListservWebFingerprinter{}).Fingerprint(listservWebResp(http.StatusOK, "text/html"), overCap)
	require.NoError(t, err)
	assert.Nil(t, result, "body one byte over the cap should be rejected")
}

func TestListservWebFingerprinter_Fingerprint_MatchGuard(t *testing.T) {
	const body = "<html><body><p>Powered by LISTSERV</p></body></html>"
	tests := []struct {
		name        string
		status      int
		contentType string
	}{
		{"404 html", http.StatusNotFound, "text/html"},
		{"200 json", http.StatusOK, "application/json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&ListservWebFingerprinter{}).Fingerprint(listservWebResp(tt.status, tt.contentType), []byte(body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

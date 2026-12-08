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
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const listservHomeHTML = `<html><body>
<div class="logo"><img alt="LISTSERV email list manager" title="LISTSERV email list manager" /></div>
<a href="https://www.lsoft.com/products/listserv-powered.asp"><img alt="Powered by LISTSERV" title="Powered by LISTSERV" /></a>
<img id="menu-listserv" alt="LISTSERV" />
</body></html>`

const listservDebugHTML = `<html><body>
WA version 17.5<br>
Build date: 6 May 2026 (64-bit)<br>
listserv.example.test
</body></html>`

const listservDebugText = "WA version 17.5 \r Build date: 6 May 2026 (64-bit) \r localhost"

func TestListservWebFingerprinter_NotActive(t *testing.T) {
	_, isActive := any(&ListservWebFingerprinter{}).(ActiveHTTPFingerprinter)
	assert.False(t, isActive, "a ProbeEndpoint would make the passive pass skip the web UI")
}

func TestListservWebFingerprinter_HomePage(t *testing.T) {
	fp := &ListservWebFingerprinter{}
	resp := newStatusResp(http.StatusOK, "text/html", listservHomeHTML)
	require.True(t, fp.Match(resp))
	result, err := fp.Fingerprint(resp, []byte(listservHomeHTML))
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "listserv", result.Technology)
	assert.Empty(t, result.Version)
	assert.Equal(t, "cpe:2.3:a:lsoft:listserv:*:*:*:*:*:*:*:*", result.CPEs[0])
	assert.Equal(t, "web-interface", result.Metadata["detection_method"])
	assert.Equal(t, "L-Soft", result.Metadata["vendor"])
	_, hasVersion := result.Metadata["wa_version"]
	assert.False(t, hasVersion)
}

func TestListservWebFingerprinter_DebugPageOnScannedURL(t *testing.T) {
	fp := &ListservWebFingerprinter{}
	resp := newStatusResp(http.StatusOK, "text/html", listservDebugHTML)
	result, err := fp.Fingerprint(resp, []byte(listservDebugHTML))
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "17.5", result.Version)
	assert.Equal(t, "cpe:2.3:a:lsoft:listserv:17.5:*:*:*:*:*:*:*", result.CPEs[0])
	assert.Equal(t, "debug-show-version", result.Metadata["detection_method"])
	assert.Equal(t, "17.5", result.Metadata["wa_version"])
	assert.Equal(t, "6 May 2026", result.Metadata["build_date"])
	assert.Equal(t, "64-bit", result.Metadata["arch"])
	assert.Equal(t, "listserv.example.test", result.Metadata["hostname"])
}

func TestListservWebFingerprinter_RejectsBareName(t *testing.T) {
	fp := &ListservWebFingerprinter{}
	body := []byte(`<html><body><p>A comparison of LISTSERV and other mailing-list software.</p></body></html>`)
	resp := newStatusResp(http.StatusOK, "text/html", string(body))
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestListservWAProbes(t *testing.T) {
	cases := []struct {
		name string
		fp   interface {
			Name() string
			ProbeEndpoint() string
			ProbeAccept() string
			Match(*http.Response) bool
			Fingerprint(*http.Response, []byte) (*FingerprintResult, error)
		}
		endpoint string
	}{
		{"scripts", &ListservWAScriptsFingerprinter{}, "/scripts/wa.exe?DEBUG-SHOW-VERSION"},
		{"cgi", &ListservWACGIFingerprinter{}, "/cgi-bin/wa?DEBUG-SHOW-VERSION"},
		{"cgi-exe", &ListservWACGIExeFingerprinter{}, "/cgi-bin/wa.exe?DEBUG-SHOW-VERSION"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.endpoint, tc.fp.ProbeEndpoint())
			assert.Equal(t, "text/html, */*", tc.fp.ProbeAccept())
			resp := newStatusResp(http.StatusOK, "text/html", listservDebugText)
			require.True(t, tc.fp.Match(resp))
			result, err := tc.fp.Fingerprint(resp, []byte(listservDebugText))
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, "listserv", result.Technology)
			assert.Equal(t, "17.5", result.Version)
			assert.Equal(t, "6 May 2026", result.Metadata["build_date"])
			assert.Equal(t, "64-bit", result.Metadata["arch"])
			assert.Equal(t, "localhost", result.Metadata["hostname"])
			assert.Equal(t, tc.endpoint, result.Metadata["debug_path"])
			assert.Equal(t, "debug-show-version", result.Metadata["detection_method"])
		})
	}
}

func TestListservWAProbe_RejectsHomePage(t *testing.T) {
	fp := &ListservWAScriptsFingerprinter{}
	resp := newStatusResp(http.StatusOK, "text/html", listservHomeHTML)
	result, err := fp.Fingerprint(resp, []byte(listservHomeHTML))
	require.NoError(t, err)
	assert.Nil(t, result, "the version probe must not treat the home page as a version page")
}

func TestListservWAProbe_RejectsNonOK(t *testing.T) {
	fp := &ListservWACGIFingerprinter{}
	resp := newStatusResp(http.StatusNotFound, "text/html", listservDebugHTML)
	assert.False(t, fp.Match(resp))
	result, err := fp.Fingerprint(resp, []byte(listservDebugHTML))
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestListservDebugPage_32Bit(t *testing.T) {
	body := []byte("WA version: 16.5<br>Build date: 2 Jan 2020 (32-bit)<br>")
	page, ok := parseListservDebugPage(body)
	require.True(t, ok)
	assert.Equal(t, "16.5", page.version)
	assert.Equal(t, "2 Jan 2020", page.buildDate)
	assert.Equal(t, "32-bit", page.arch)
}

func TestListservFingerprinters_RegisteredProbes(t *testing.T) {
	saved := httpFingerprinters
	t.Cleanup(func() { httpFingerprinters = saved })
	httpFingerprinters = nil
	Register(&ListservWAScriptsFingerprinter{})
	Register(&ListservWACGIFingerprinter{})
	Register(&ListservWACGIExeFingerprinter{})
	probes := GetProbeEndpoints()
	assert.Equal(t, "/scripts/wa.exe?DEBUG-SHOW-VERSION", probes["listserv-wa-scripts"])
	assert.Equal(t, "/cgi-bin/wa?DEBUG-SHOW-VERSION", probes["listserv-wa-cgi"])
	assert.Equal(t, "/cgi-bin/wa.exe?DEBUG-SHOW-VERSION", probes["listserv-wa-cgi-exe"])
}

func TestListservWAProbe_OldWAVersionNotProductVersion(t *testing.T) {
	fp := &ListservWAScriptsFingerprinter{}
	body := "WA version 2.3.42<br>Build date: 1 Mar 2007 (32-bit)<br>lists.example.test"
	resp := newStatusResp(http.StatusOK, "text/html", body)
	result, err := fp.Fingerprint(resp, []byte(body))
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "listserv", result.Technology)
	assert.Equal(t, "", result.Version)
	require.NotEmpty(t, result.CPEs)
	assert.Equal(t, "cpe:2.3:a:lsoft:listserv:*:*:*:*:*:*:*:*", result.CPEs[0])
	assert.Equal(t, "2.3.42", result.Metadata["wa_version"])
	assert.Equal(t, "1 Mar 2007", result.Metadata["build_date"])
}

func TestListservWAProbe_Version16IsProductVersion(t *testing.T) {
	fp := &ListservWAScriptsFingerprinter{}
	body := "WA version 16.0<br>Build date: 2 Jan 2018 (64-bit)<br>lists.example.test"
	resp := newStatusResp(http.StatusOK, "text/html", body)
	result, err := fp.Fingerprint(resp, []byte(body))
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "16.0", result.Version)
	require.NotEmpty(t, result.CPEs)
	assert.Equal(t, "cpe:2.3:a:lsoft:listserv:16.0:*:*:*:*:*:*:*", result.CPEs[0])
}

func TestListservWebFingerprinter_RejectsOWAVersion(t *testing.T) {
	fp := &ListservWebFingerprinter{}
	body := `<html><body>OWA version 15.2<br>Build date: 6 May 2026 (64-bit)<br>mail.example.test</body></html>`
	resp := newStatusResp(http.StatusOK, "text/html", body)
	result, err := fp.Fingerprint(resp, []byte(body))
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestListservWebFingerprinter_EachMarker(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"powered-by", `<html><body><p>Powered by LISTSERV</p></body></html>`},
		{"email-list-manager", `<html><body><p>LISTSERV email list manager</p></body></html>`},
		{"menu-logo", `<html><body><img id="menu-listserv" /></body></html>`},
	}
	fp := &ListservWebFingerprinter{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := newStatusResp(http.StatusOK, "text/html", tc.body)
			result, err := fp.Fingerprint(resp, []byte(tc.body))
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, "web-interface", result.Metadata["detection_method"])
		})
	}
}

func TestListservWebFingerprinter_MatchRejects(t *testing.T) {
	fp := &ListservWebFingerprinter{}
	assert.False(t, fp.Match(nil), "nil response")
	assert.False(t, fp.Match(newStatusResp(http.StatusOK, "application/json", listservHomeHTML)), "JSON content type")
	assert.False(t, fp.Match(newStatusResp(http.StatusInternalServerError, "text/html", listservHomeHTML)), "500 status")
	assert.True(t, fp.Match(newStatusResp(http.StatusOK, "text/plain", listservDebugText)), "text/plain")
	assert.True(t, fp.Match(newStatusResp(http.StatusOK, "", listservHomeHTML)), "empty Content-Type")
}

func TestListservDebugPage_NoHostname(t *testing.T) {
	page, ok := parseListservDebugPage([]byte("WA version 17.5<br>Build date: 6 May 2026 (64-bit)<br></body>"))
	require.True(t, ok)
	assert.Equal(t, "17.5", page.version)
	assert.Empty(t, page.hostname)
}

func TestListservDebugPage_HostnameMustBeOnOwnLine(t *testing.T) {
	page, ok := parseListservDebugPage([]byte("WA version 17.5<br>Build date: 6 May 2026 (64-bit) extra<br></body>"))
	require.True(t, ok)
	assert.Empty(t, page.hostname, "a word on the same line as the arch is not a hostname")
}

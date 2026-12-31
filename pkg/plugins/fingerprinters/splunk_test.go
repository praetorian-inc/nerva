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
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- SplunkFingerprinter (passive, header-based) ---

func TestSplunkFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name     string
		headers  http.Header
		expected bool
	}{
		{"X-Splunk-Version header", http.Header{"X-Splunk-Version": {"9.1.2"}}, true},
		{"Server: Splunkd", http.Header{"Server": {"Splunkd"}}, true},
		{"Server: Splunkd/9.1.2", http.Header{"Server": {"Splunkd/9.1.2"}}, true},
		{"Server: nginx", http.Header{"Server": {"nginx/1.21.0"}}, false},
		{"no relevant headers", http.Header{"Content-Type": {"text/html"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkFingerprinter{}
			resp := &http.Response{Header: tt.headers}
			assert.Equal(t, tt.expected, fp.Match(resp))
		})
	}
}

func TestSplunkFingerprinter_Fingerprint(t *testing.T) {
	tests := []struct {
		name    string
		headers http.Header
		version string
		nilOut  bool
	}{
		{"X-Splunk-Version", http.Header{"X-Splunk-Version": {"9.1.2"}}, "9.1.2", false},
		{"Splunkd/8.2.6", http.Header{"Server": {"Splunkd/8.2.6"}}, "8.2.6", false},
		{"Splunkd no version", http.Header{"Server": {"Splunkd"}}, "", false},
		{"invalid version", http.Header{"X-Splunk-Version": {"9.1.2:*:*"}}, "", true},
		{"nginx", http.Header{"Server": {"nginx"}}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkFingerprinter{}
			resp := &http.Response{StatusCode: 200, Header: tt.headers, Body: io.NopCloser(bytes.NewReader(nil))}
			result, err := fp.Fingerprint(resp, nil)
			require.NoError(t, err)
			if tt.nilOut {
				assert.Nil(t, result)
				return
			}
			require.NotNil(t, result)
			assert.Equal(t, "splunk", result.Technology)
			assert.Equal(t, tt.version, result.Version)
		})
	}
}

// --- SplunkWebFingerprinter (active, login page) ---

// Hand-written Splunk 10.9.0.3 login page fixture based on observed markers.
// Modern Splunk uses a build hash in asset URLs, not a version number.
const splunkLoginPage = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="author" content="Splunk Inc.">
<title>Login - Splunk</title>
<link rel="stylesheet" type="text/css" href="/static/@ea9017c935fa/build/css/bootstrap-enterprise.css">
</head>
<body>
<script type="text/json" id="splunkd-partials">
{"app":"launcher","page":"login","splunkd":{"servicesNS":"/services"},"config":{"MRSPARKLE_PORT_NUMBER":443}}
</script>
<div id="loginContent">
<form action="/en-US/account/login" method="post">
<input type="text" name="username" autocomplete="username">
<input type="password" name="password" autocomplete="current-password">
<button type="submit">Sign In</button>
</form>
</div>
</body>
</html>`

// Older Splunk 6.2.1 login page with version in splunkd-partials JSON.
const splunkLoginPageOldVersion = `<!DOCTYPE html>
<html lang="en">
<head>
<meta name="author" content="Splunk Inc.">
<title>Login - Splunk</title>
</head>
<body>
<script type="text/json" id="splunkd-partials">
{"version":"6.2.1","app":"launcher","page":"login"}
</script>
<form action="/en-US/account/login" method="post"></form>
</body>
</html>`

func TestSplunkWebFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		ct         string
		expected   bool
	}{
		{"200 text/html", 200, "text/html; charset=utf-8", true},
		{"302 redirect", 302, "text/html", false},
		{"200 application/json", 200, "application/json", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkWebFingerprinter{}
			resp := &http.Response{StatusCode: tt.statusCode, Header: http.Header{"Content-Type": {tt.ct}}}
			assert.Equal(t, tt.expected, fp.Match(resp))
		})
	}
}

func TestSplunkWebFingerprinter_Fingerprint_RealLoginPage(t *testing.T) {
	body := []byte(splunkLoginPage)
	fp := &SplunkWebFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "splunk_web", result.Technology)
	assert.Empty(t, result.Version, "10.9.0.3 login page has no version in body")
	assert.Empty(t, result.CPEs, "no version means no CPE")
	assert.Equal(t, "login_page", result.Metadata["detection_method"])
}

func TestSplunkWebFingerprinter_Fingerprint_OlderVersionInPartials(t *testing.T) {
	body := []byte(splunkLoginPageOldVersion)
	fp := &SplunkWebFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/html"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "6.2.1", result.Version)
	assert.Equal(t, "cpe:2.3:a:splunk:splunk:6.2.1:*:*:*:*:*:*:*", result.CPEs[0])
}

func TestSplunkWebFingerprinter_Fingerprint_VersionFromHeader(t *testing.T) {
	body := []byte(splunkLoginPage)
	fp := &SplunkWebFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header: http.Header{
			"Content-Type":     {"text/html"},
			"X-Splunk-Version": {"10.9.0.3"},
		},
		Body: io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "10.9.0.3", result.Version)
}

func TestSplunkWebFingerprinter_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"generic login page", `<html><body><form action="/login"><input name="user"/></form></body></html>`},
		{"empty page", ``},
		{"mentions Splunk but no markers", `<html><body><h1>Splunk Dashboard</h1></body></html>`},
		{"reflected probe path", `<html><body><p>404 Not Found: /en-US/account/login</p></body></html>`},
		{"author meta only (no partials)", `<html><head><meta name="author" content="Splunk Inc."></head><body></body></html>`},
		{"partials only (no author)", `<html><body><script type="text/json" id="splunkd-partials">{"app":"launcher"}</script></body></html>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkWebFingerprinter{}
			body := []byte(tt.body)
			resp := &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": {"text/html"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}
			result, err := fp.Fingerprint(resp, body)
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestSplunkWebFingerprinter_Fingerprint_BodySizeCap(t *testing.T) {
	body := []byte(splunkLoginPage + strings.Repeat(" ", 3*1024*1024))
	fp := &SplunkWebFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/html"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result)
}

// --- SplunkServerInfoFingerprinter (active, splunkd root Atom feed) ---

// Realistic splunkd root Atom feed (port 8089, unauthenticated).
const splunkdRootFeed = `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:s="http://dev.splunk.com/ns/rest">
  <title>splunkd</title>
  <id>https://splunk-prod-01:8089</id>
  <updated>2026-12-29T00:00:00+00:00</updated>
  <generator build="ea9017c935fa" version="10.9.0.3"/>
  <author><name>Splunk</name></author>
  <entry>
    <title>alerts</title>
    <id>https://splunk-prod-01:8089/services/alerts</id>
    <link href="/services/alerts" rel="alternate"/>
  </entry>
</feed>`

func TestSplunkServerInfoFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &SplunkServerInfoFingerprinter{}
	assert.Equal(t, "/", fp.ProbeEndpoint())
}

func TestSplunkServerInfoFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		ct         string
		expected   bool
	}{
		{"200 text/xml", 200, "text/xml; charset=utf-8", true},
		{"200 application/xml", 200, "application/xml", true},
		{"200 text/html", 200, "text/html", false},
		{"401 text/xml", 401, "text/xml", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkServerInfoFingerprinter{}
			resp := &http.Response{StatusCode: tt.statusCode, Header: http.Header{"Content-Type": {tt.ct}}}
			assert.Equal(t, tt.expected, fp.Match(resp))
		})
	}
}

func TestSplunkServerInfoFingerprinter_Fingerprint_RealAtomFeed(t *testing.T) {
	body := []byte(splunkdRootFeed)
	fp := &SplunkServerInfoFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/xml; charset=utf-8"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "splunk_server_info", result.Technology)
	assert.Equal(t, "10.9.0.3", result.Version)
	assert.Equal(t, "cpe:2.3:a:splunk:splunk:10.9.0.3:*:*:*:*:*:*:*", result.CPEs[0])
	assert.Equal(t, "splunkd_root_feed", result.Metadata["detection_method"])
}

func TestSplunkServerInfoFingerprinter_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"non-Splunk XML", `<?xml version="1.0"?><rss><channel><title>News</title></channel></rss>`},
		{"version but no Splunk namespace", `<?xml version="1.0"?><feed><generator version="1.2.3"/></feed>`},
		{"empty feed", `<?xml version="1.0"?><feed></feed>`},
		{"Splunk namespace but no generator", `<?xml version="1.0"?><feed xmlns:s="http://dev.splunk.com/ns/rest"><title>splunkd</title></feed>`},
		{"invalid XML", `not xml at all`},
		{"generator without version attr", `<?xml version="1.0"?><feed xmlns:s="http://dev.splunk.com/ns/rest"><generator build="abc"/></feed>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkServerInfoFingerprinter{}
			body := []byte(tt.body)
			resp := &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": {"text/xml"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}
			result, err := fp.Fingerprint(resp, body)
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

// --- Probe registration ---

func TestSplunk_ProbeRegistration(t *testing.T) {
	assert.Equal(t, "/en-US/account/login", (&SplunkWebFingerprinter{}).ProbeEndpoint())
	assert.Equal(t, "/", (&SplunkServerInfoFingerprinter{}).ProbeEndpoint())
}

// --- CPE builder ---

func TestBuildSplunkCPE(t *testing.T) {
	assert.Equal(t, "cpe:2.3:a:splunk:splunk:9.1.2:*:*:*:*:*:*:*", buildSplunkCPE("9.1.2"))
	assert.Equal(t, "cpe:2.3:a:splunk:splunk:*:*:*:*:*:*:*:*", buildSplunkCPE(""))
}

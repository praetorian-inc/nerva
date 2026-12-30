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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ── CiscoIOSXEPassiveFingerprinter ──────────────────────────────────────────

// Published IOS XE root page (Fox-IT capture).
const iosXERootPage = `<html>
<head><script>window.onload=function(){ url ='/webui';window.location.href=url;}</script></head>
<body></body>
</html>`

func TestCiscoIOSXEPassive_Match(t *testing.T) {
	tests := []struct {
		name   string
		status int
		ct     string
		want   bool
	}{
		{"200 text/html", 200, "text/html", true},
		{"302 rejected", 302, "text/html", false},
		{"200 application/json", 200, "application/json", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{"Content-Type": {tt.ct}}}
			assert.Equal(t, tt.want, (&CiscoIOSXEPassiveFingerprinter{}).Match(resp))
		})
	}
}

func TestCiscoIOSXEPassive_Fingerprint(t *testing.T) {
	fp := &CiscoIOSXEPassiveFingerprinter{}
	body := []byte(iosXERootPage)
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/html"}, "Server": {"nginx"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "cisco_ios_xe", result.Technology)
	assert.Equal(t, "root_redirect", result.Metadata["detection_method"])
}

func TestCiscoIOSXEPassive_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"plain nginx", `<html><head><title>Welcome to nginx!</title></head><body></body></html>`},
		{"generic redirect", `<html><script>window.location.href='/login'</script></html>`},
		{"empty", ``},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &CiscoIOSXEPassiveFingerprinter{}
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

// ── CiscoIOSXELoginFingerprinter ────────────────────────────────────────────

func TestCiscoIOSXELogin_Match(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		ct       string
		location string
		want     bool
	}{
		{"200 text/html", 200, "text/html", "", true},
		{"302 to /webui/", 302, "", "https://device/webui/", true},
		{"302 to /webui/login", 302, "", "/webui/login", true},
		{"302 to unrelated", 302, "", "/login", false},
		{"404 rejected", 404, "text/html", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{}}
			if tt.ct != "" {
				resp.Header.Set("Content-Type", tt.ct)
			}
			if tt.location != "" {
				resp.Header.Set("Location", tt.location)
			}
			assert.Equal(t, tt.want, (&CiscoIOSXELoginFingerprinter{}).Match(resp))
		})
	}
}

// Published IOS XE login page markers (from CVE-2023-20198 captures).
const iosXELoginPage = `<!DOCTYPE html>
<html>
<head>
<title id="loginTitle"></title>
<link rel="stylesheet" href="/webui/login/login.css">
<script src="/webui/login/login.js"></script>
</head>
<body>
<div class="webui-centerpanel-title">
<img src="/webui/login/cisco-logo.svg">
</div>
<form id="loginForm" action="/webui/loggedout.html" method="POST">
<div class="form-group"><input id="userInput" name="userName" type="text"></div>
<div class="form-group"><input id="passInput" name="password" type="password"></div>
</form>
</body>
</html>`

func TestCiscoIOSXELogin_Fingerprint_LoginPage(t *testing.T) {
	fp := &CiscoIOSXELoginFingerprinter{}
	body := []byte(iosXELoginPage)
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/html"}, "Server": {"nginx"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "cisco_ios_xe_login", result.Technology)
	assert.Equal(t, "login_page", result.Metadata["detection_method"])
	assert.Contains(t, result.CPEs[0], "cisco:ios_xe")
}

func TestCiscoIOSXELogin_Fingerprint_Redirect(t *testing.T) {
	fp := &CiscoIOSXELoginFingerprinter{}
	resp := &http.Response{
		StatusCode: 302,
		Header:     http.Header{"Location": {"https://device/webui/"}},
	}
	result, err := fp.Fingerprint(resp, nil)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "webui_redirect", result.Metadata["detection_method"])
}

func TestCiscoIOSXELogin_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"plain nginx", `<html><head><title>Welcome to nginx!</title></head><body></body></html>`},
		{"generic login", `<html><body><form action="/login"><input name="user"></form></body></html>`},
		{"Cisco but not XE", `<html><head><title>Cisco Web Device Manager</title></head><body></body></html>`},
		{"empty", ``},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &CiscoIOSXELoginFingerprinter{}
			body := []byte(tt.body)
			resp := &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": {"text/html"}, "Server": {"nginx"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}
			result, err := fp.Fingerprint(resp, body)
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestCiscoIOSXELogin_ProbeEndpoint(t *testing.T) {
	assert.Equal(t, "/webui", (&CiscoIOSXELoginFingerprinter{}).ProbeEndpoint())
}

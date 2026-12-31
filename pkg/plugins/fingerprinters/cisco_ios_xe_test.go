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

// Fox-IT capture: root page redirects to /webui.
const iosXERootPage = `<html>
<head><script>window.onload=function(){ url ='/webui';window.location.href=url;}</script></head>
<body></body>
</html>`

// FingerprintHub variant: root page redirects to /webui/.
const iosXERootPageSlash = `<html>
<head><script>window.onload=function(){ url ='/webui/';window.location.href=url;}</script></head>
<body></body>
</html>`

// Published IOS XE login page (CVE-2023-20198 captures).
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
<div>Cisco Systems, Inc.</div>
<form id="loginForm" action="/webui/loggedout.html" method="POST">
<div class="form-group"><input id="userInput" name="userName" type="text"></div>
<div class="form-group"><input id="passInput" name="password" type="password"></div>
</form>
</body>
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
		{"200 json rejected", 200, "application/json", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{"Content-Type": {tt.ct}}}
			assert.Equal(t, tt.want, (&CiscoIOSXEPassiveFingerprinter{}).Match(resp))
		})
	}
}

func TestCiscoIOSXEPassive_Fingerprint(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{"root /webui", iosXERootPage, true},
		{"root /webui/", iosXERootPageSlash, true},
		{"plain nginx", `<html><head><title>Welcome to nginx!</title></head></html>`, false},
		{"generic redirect", `<html><script>window.location.href='/login'</script></html>`, false},
		{"empty", ``, false},
	}
	fp := &CiscoIOSXEPassiveFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}, "Server": {"nginx"}}}
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if tt.want {
				require.NotNil(t, result)
				assert.Equal(t, "cisco-ios-xe", result.Technology)
				assert.Contains(t, result.CPEs[0], "cisco:ios_xe")
			} else {
				assert.Nil(t, result)
			}
		})
	}
}

func TestCiscoIOSXELogin_Match(t *testing.T) {
	tests := []struct {
		name   string
		status int
		ct     string
		want   bool
	}{
		{"200 text/html", 200, "text/html", true},
		{"302 rejected", 302, "text/html", false},
		{"404 rejected", 404, "text/html", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{"Content-Type": {tt.ct}}}
			assert.Equal(t, tt.want, (&CiscoIOSXELoginFingerprinter{}).Match(resp))
		})
	}
}

func TestCiscoIOSXELogin_Fingerprint(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{"real login page", iosXELoginPage, true},
		{"plain nginx", `<html><head><title>Welcome to nginx!</title></head></html>`, false},
		{"generic login", `<html><body><form action="/login"><input name="user"></form></body></html>`, false},
		{"loginTitle without Cisco", `<html><head><title id="loginTitle"></title></head><body>Some Corp</body></html>`, false},
		{"Cisco text without loginTitle", `<html><body>Cisco Systems, Inc.</body></html>`, false},
		{"empty", ``, false},
	}
	fp := &CiscoIOSXELoginFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}, "Server": {"nginx"}}}
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if tt.want {
				require.NotNil(t, result)
				assert.Equal(t, "cisco-ios-xe", result.Technology)
				assert.Contains(t, result.CPEs[0], "cisco:ios_xe")
			} else {
				assert.Nil(t, result)
			}
		})
	}
}

func TestCiscoIOSXELogin_ProbeEndpoint(t *testing.T) {
	assert.Equal(t, "/webui/", (&CiscoIOSXELoginFingerprinter{}).ProbeEndpoint())
}

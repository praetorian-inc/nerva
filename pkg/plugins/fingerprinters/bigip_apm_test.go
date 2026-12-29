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
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	bigIPAPMWildcardCPE = "cpe:2.3:a:f5:big-ip_access_policy_manager:*:*:*:*:*:*:*:*"

	syntheticAPMFormAction       = `<form id="logon" method="post" action="/my.policy">`
	syntheticAPMTableHeader      = `<td colspan=2 id="credentials_table_header">Secure Logon</td>`
	syntheticAPMTableUnifiedCell = `<td class="credentials_table_unified_cell">Username</td>`
	syntheticAPMTextInput        = `<input type="text" name="username" class="credentials_input_text">`
	syntheticAPMPasswordInput    = `<input type="password" class="credentials_input_password">`
	syntheticAPMAuthForm         = `<form id="auth_form" name="e1" method="post">`
)

func bigIPAPMResponse(status int, location string, cookies ...string) *http.Response {
	header := http.Header{}
	if location != "" {
		header.Set("Location", location)
	}
	for _, cookie := range cookies {
		header.Add("Set-Cookie", cookie)
	}
	return &http.Response{
		StatusCode: status,
		Header:     header,
		Request:    &http.Request{Host: "vpn.example.com"},
	}
}

func fingerprintBigIPAPM(t *testing.T, resp *http.Response, body string) *FingerprintResult {
	t.Helper()
	fp := &BigIPAPMFingerprinter{}
	if !fp.Match(resp) {
		return nil
	}
	result, err := fp.Fingerprint(resp, []byte(body))
	require.NoError(t, err)
	return result
}

func TestBigIPAPMFingerprinter_Detects(t *testing.T) {
	withServer := func(resp *http.Response) *http.Response {
		resp.Header.Set("Server", "BigIP")
		return resp
	}
	onHost := func(host string, resp *http.Response) *http.Response {
		resp.Request.Host = host
		return resp
	}
	withContentType := func(contentType string, resp *http.Response) *http.Response {
		resp.Header.Set("Content-Type", contentType)
		return resp
	}
	withoutRequest := func(resp *http.Response) *http.Response {
		resp.Request = nil
		return resp
	}

	tests := []struct {
		name        string
		resp        *http.Response
		body        string
		wantMarkers []string
		wantVersion string
	}{
		{
			name: "capture from github.com/dnkolegov/bigipsecurity README",
			resp: withServer(bigIPAPMResponse(302, "/my.policy",
				"LastMRH_Session=05da1fc5;path=/;secure",
				"MRHSession=03e47713f1a8ef1aaa71cd9d05da1fc5;path=/;secure",
				"MRHSHint=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/")),
			wantMarkers: []string{"cookie:LastMRH_Session", "cookie:MRHSession", "redirect:my.policy"},
		},
		{name: "MRHSession alone", resp: bigIPAPMResponse(200, "", "MRHSession=abc; path=/"), wantMarkers: []string{"cookie:MRHSession"}},
		{name: "LastMRH_Session alone", resp: bigIPAPMResponse(200, "", "LastMRH_Session=abc; path=/"), wantMarkers: []string{"cookie:LastMRH_Session"}},
		{name: "F5_ST alone", resp: bigIPAPMResponse(200, "", "F5_ST=abc; path=/"), wantMarkers: []string{"cookie:F5_ST"}},
		{name: "F5_fullWT alone", resp: bigIPAPMResponse(200, "", "F5_fullWT=1; path=/"), wantMarkers: []string{"cookie:F5_fullWT"}},
		{name: "F5_HT_shrinked alone", resp: bigIPAPMResponse(200, "", "F5_HT_shrinked=1; path=/"), wantMarkers: []string{"cookie:F5_HT_shrinked"}},
		{name: "repeated cookie reported once", resp: bigIPAPMResponse(200, "", "MRHSession=abc", "MRHSession=def"), wantMarkers: []string{"cookie:MRHSession"}},
		{name: "401 with cookie", resp: bigIPAPMResponse(401, "", "MRHSession=abc"), wantMarkers: []string{"cookie:MRHSession"}},
		{name: "499 with cookie", resp: bigIPAPMResponse(499, "", "MRHSession=abc"), wantMarkers: []string{"cookie:MRHSession"}},
		{name: "relative redirect", resp: bigIPAPMResponse(302, "/my.policy"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "relative redirect without a request", resp: withoutRequest(bigIPAPMResponse(302, "/my.policy")), wantMarkers: []string{"redirect:my.policy"}},
		{name: "relative redirect with a query", resp: bigIPAPMResponse(302, "/my.policy?lang=en"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "absolute redirect to same host", resp: bigIPAPMResponse(302, "https://vpn.example.com/my.policy"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "absolute redirect ignores port and case", resp: onHost("vpn.example.com:8080", bigIPAPMResponse(302, "https://VPN.Example.com:443/my.policy")), wantMarkers: []string{"redirect:my.policy"}},
		{name: "absolute redirect to same IPv6 host", resp: onHost("[2001:db8::1]:80", bigIPAPMResponse(302, "https://[2001:db8::1]/my.policy")), wantMarkers: []string{"redirect:my.policy"}},
		{name: "IPv4 scan redirected to a hostname by BIG-IP", resp: onHost("203.0.113.10:8443", withServer(bigIPAPMResponse(302, "https://vpn.example.com/my.policy"))), wantMarkers: []string{"redirect:my.policy"}},
		{name: "IPv6 scan redirected to a hostname by BIG-IP", resp: onHost("[2001:db8::1]", withServer(bigIPAPMResponse(302, "https://vpn.example.com/my.policy"))), wantMarkers: []string{"redirect:my.policy"}},
		{
			name:        "synthetic logon page with form action and table header",
			resp:        bigIPAPMResponse(200, ""),
			body:        syntheticAPMFormAction + syntheticAPMTableHeader,
			wantMarkers: []string{"form:my.policy", "html:credentials_table"},
		},
		{
			name:        "synthetic logon page served as HTML",
			resp:        withContentType("Text/HTML; charset=utf-8", bigIPAPMResponse(200, "")),
			body:        syntheticAPMFormAction + syntheticAPMTableHeader,
			wantMarkers: []string{"form:my.policy", "html:credentials_table"},
		},
		{
			name:        "cookie on a JSON response ignores logon markup",
			resp:        withContentType("application/json", bigIPAPMResponse(200, "", "MRHSession=abc")),
			body:        syntheticAPMFormAction + syntheticAPMTableHeader,
			wantMarkers: []string{"cookie:MRHSession"},
		},
		{
			name:        "synthetic logon page with unified cell and text input",
			resp:        bigIPAPMResponse(200, ""),
			body:        syntheticAPMTableUnifiedCell + syntheticAPMTextInput,
			wantMarkers: []string{"html:credentials_table", "html:credentials_input"},
		},
		{
			name:        "synthetic logon page with form action and password input",
			resp:        bigIPAPMResponse(200, ""),
			body:        syntheticAPMFormAction + syntheticAPMPasswordInput,
			wantMarkers: []string{"form:my.policy", "html:credentials_input"},
		},
		{
			name:        "synthetic logon page with auth form discloses version",
			resp:        bigIPAPMResponse(200, ""),
			body:        "<title>BIG-IP 17.1.3</title>" + syntheticAPMAuthForm + syntheticAPMTableHeader,
			wantMarkers: []string{"html:credentials_table", "html:auth_form"},
			wantVersion: "17.1.3",
		},
		{
			name:        "synthetic logon page with malformed version",
			resp:        bigIPAPMResponse(200, ""),
			body:        "<title>BIG-IP 17:*</title>" + syntheticAPMAuthForm + syntheticAPMTableHeader,
			wantMarkers: []string{"html:credentials_table", "html:auth_form"},
		},
		{
			name:        "version text on an application behind APM is ignored",
			resp:        bigIPAPMResponse(200, "", "MRHSession=abc"),
			body:        "<p>How we upgraded from BIG-IP 11.5.0</p>",
			wantMarkers: []string{"cookie:MRHSession"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := fingerprintBigIPAPM(t, tt.resp, tt.body)
			require.NotNil(t, result)

			wantCPE := bigIPAPMWildcardCPE
			if tt.wantVersion != "" {
				wantCPE = fmt.Sprintf("cpe:2.3:a:f5:big-ip_access_policy_manager:%s:*:*:*:*:*:*:*", tt.wantVersion)
			}
			assert.Equal(t, &FingerprintResult{
				Technology: "f5-bigip-apm",
				Version:    tt.wantVersion,
				CPEs:       []string{wantCPE},
				Metadata: map[string]any{
					"vendor":  "F5",
					"product": "BIG-IP Access Policy Manager",
					"markers": tt.wantMarkers,
				},
			}, result)
		})
	}
}

func TestBigIPAPMFingerprinter_Rejects(t *testing.T) {
	ltmWithServer := bigIPAPMResponse(200, "", "BIGipServerpool_web=335653056.20480.0000; path=/")
	ltmWithServer.Header.Set("Server", "BigIP")
	absoluteWithoutRequest := bigIPAPMResponse(302, "https://vpn.example.com/my.policy")
	absoluteWithoutRequest.Request = nil
	ipScanWithoutServer := bigIPAPMResponse(302, "https://vpn.example.com/my.policy")
	ipScanWithoutServer.Request.Host = "203.0.113.10"
	ipScanOtherServer := bigIPAPMResponse(302, "https://vpn.example.com/my.policy")
	ipScanOtherServer.Request.Host = "203.0.113.10"
	ipScanOtherServer.Header.Set("Server", "nginx")
	hostnameScanWithServer := bigIPAPMResponse(302, "https://other.example.com/my.policy")
	hostnameScanWithServer.Header.Set("Server", "BigIP")
	portOnlyWithoutHost := bigIPAPMResponse(302, "http://:443/my.policy")
	portOnlyWithoutHost.Request.Host = ""
	logonMarkupAsText := bigIPAPMResponse(200, "")
	logonMarkupAsText.Header.Set("Content-Type", "text/plain")

	tests := []struct {
		name string
		resp *http.Response
		body string
	}{
		{name: "nil response"},
		{name: "LTM persistence cookie alone", resp: bigIPAPMResponse(200, "", "BIGipServerpool_web=335653056.20480.0000; path=/")},
		{name: "LTM persistence cookie with Server header and HTML", resp: ltmWithServer, body: "<html><title>Shop</title><form action=\"/login\"></form></html>"},
		{name: "path only in query", resp: bigIPAPMResponse(302, "/login?next=/my.policy")},
		{name: "path with suffix", resp: bigIPAPMResponse(302, "/my.policy.html")},
		{name: "path with prefix", resp: bigIPAPMResponse(302, "/docs/my.policy")},
		{name: "absolute redirect to another host", resp: bigIPAPMResponse(302, "https://other.example.com/my.policy")},
		{name: "scheme-relative redirect to another host", resp: bigIPAPMResponse(302, "//other.example.com/my.policy")},
		{name: "absolute redirect without a request", resp: absoluteWithoutRequest},
		{name: "IP scan redirected to a hostname without a Server header", resp: ipScanWithoutServer},
		{name: "IP scan redirected to a hostname by another server", resp: ipScanOtherServer},
		{name: "hostname scan redirected to another host by BIG-IP", resp: hostnameScanWithServer},
		{name: "port-only redirect with an empty request host", resp: portOnlyWithoutHost},
		{name: "logon markup served as plain text", resp: logonMarkupAsText, body: syntheticAPMFormAction + syntheticAPMTableHeader},
		{name: "unsafe redirect scheme", resp: bigIPAPMResponse(302, "ftp://vpn.example.com/my.policy")},
		{name: "Location on a 200", resp: bigIPAPMResponse(200, "/my.policy")},
		{name: "Location on a 401", resp: bigIPAPMResponse(401, "/my.policy")},
		{name: "form action alone", resp: bigIPAPMResponse(200, ""), body: syntheticAPMFormAction},
		{name: "two fragments of the same marker", resp: bigIPAPMResponse(200, ""), body: syntheticAPMTableHeader + syntheticAPMTableUnifiedCell},
		{name: "generic markers together", resp: bigIPAPMResponse(200, ""), body: syntheticAPMAuthForm + syntheticAPMTextInput},
		{name: "form action lookalike path", resp: bigIPAPMResponse(200, ""), body: `<form id="auth_form" action="/my.policy.html">`},
		{name: "form action on another host", resp: bigIPAPMResponse(200, ""), body: `<form id="auth_form" action="https://other.example.com/my.policy">`},
		{name: "fragments with only the brackets escaped", resp: bigIPAPMResponse(200, ""), body: `&lt;td id="credentials_table_header"&gt;&lt;input class="credentials_input_text"&gt;`},
		{name: "marker names in prose", resp: bigIPAPMResponse(200, ""), body: "<p>Style credentials_table_header, credentials_input_text and auth_form for /my.policy</p>"},
		{name: "lookalike cookies", resp: bigIPAPMResponse(200, "", "XMRHSession=a", "mrhsession=a", "MRHSession2=a", "TIN=1", "MRHSHint=a", "MRHSequence=1")},
		{name: "cookie name inside another value", resp: bigIPAPMResponse(200, "", "note=MRHSession")},
		{name: "1xx with cookie", resp: bigIPAPMResponse(101, "", "MRHSession=abc")},
		{name: "5xx with cookie", resp: bigIPAPMResponse(500, "", "MRHSession=abc")},
	}

	fp := &BigIPAPMFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := fp.Fingerprint(tt.resp, []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

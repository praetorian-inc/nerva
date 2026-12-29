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
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const bigIPAPMWildcardCPE = "cpe:2.3:a:f5:big-ip_access_policy_manager:*:*:*:*:*:*:*:*"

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

func TestBigIPAPMFingerprinter_Identity(t *testing.T) {
	fp := &BigIPAPMFingerprinter{}
	assert.Equal(t, "bigip-apm", fp.Name())

	_, isActive := any(fp).(ActiveHTTPFingerprinter)
	assert.False(t, isActive)

	registered := GetFingerprinterByName("bigip-apm")
	require.NotNil(t, registered)
	assert.IsType(t, &BigIPAPMFingerprinter{}, registered)
}

func TestBigIPAPMFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name string
		resp *http.Response
		want bool
	}{
		{name: "nil response", resp: nil, want: false},
		{name: "status 101", resp: &http.Response{StatusCode: 101}, want: false},
		{name: "status 199", resp: &http.Response{StatusCode: 199}, want: false},
		{name: "status 200", resp: &http.Response{StatusCode: 200}, want: true},
		{name: "status 302", resp: &http.Response{StatusCode: 302}, want: true},
		{name: "status 499", resp: &http.Response{StatusCode: 499}, want: true},
		{name: "status 500", resp: &http.Response{StatusCode: 500}, want: false},
	}

	fp := &BigIPAPMFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, fp.Match(tt.resp))
		})
	}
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
	onURLHost := func(host string, resp *http.Response) *http.Response {
		resp.Request = &http.Request{URL: &url.URL{Scheme: "https", Host: host}}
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
		{name: "301 relative redirect", resp: bigIPAPMResponse(301, "/my.policy"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "302 relative redirect", resp: bigIPAPMResponse(302, "/my.policy"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "303 relative redirect", resp: bigIPAPMResponse(303, "/my.policy"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "307 relative redirect", resp: bigIPAPMResponse(307, "/my.policy"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "308 relative redirect", resp: bigIPAPMResponse(308, "/my.policy"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "relative redirect without a request", resp: withoutRequest(bigIPAPMResponse(302, "/my.policy")), wantMarkers: []string{"redirect:my.policy"}},
		{name: "relative redirect with a query", resp: bigIPAPMResponse(302, "/my.policy?lang=en"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "absolute redirect to same host", resp: bigIPAPMResponse(302, "https://vpn.example.com/my.policy"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "http absolute redirect to same host", resp: bigIPAPMResponse(302, "http://vpn.example.com/my.policy"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "scheme-relative redirect to same host", resp: bigIPAPMResponse(302, "//vpn.example.com/my.policy"), wantMarkers: []string{"redirect:my.policy"}},
		{name: "absolute redirect ignores port and case", resp: onHost("vpn.example.com:8080", bigIPAPMResponse(302, "https://VPN.Example.com:443/my.policy")), wantMarkers: []string{"redirect:my.policy"}},
		{name: "absolute redirect falls back to Request.URL.Host", resp: onURLHost("vpn.example.com:443", bigIPAPMResponse(302, "https://vpn.example.com/my.policy")), wantMarkers: []string{"redirect:my.policy"}},
		{name: "absolute redirect to same IPv4 host with port", resp: onHost("203.0.113.10:8443", bigIPAPMResponse(302, "https://203.0.113.10/my.policy")), wantMarkers: []string{"redirect:my.policy"}},
		{name: "absolute redirect to same bare IPv4 host", resp: onHost("203.0.113.10", bigIPAPMResponse(302, "https://203.0.113.10/my.policy")), wantMarkers: []string{"redirect:my.policy"}},
		{name: "absolute redirect to same bracketed IPv6 host with port", resp: onHost("[2001:db8::1]:80", bigIPAPMResponse(302, "https://[2001:db8::1]/my.policy")), wantMarkers: []string{"redirect:my.policy"}},
		{name: "absolute redirect to same bracketed IPv6 host", resp: onHost("[2001:db8::1]", bigIPAPMResponse(302, "https://[2001:db8::1]/my.policy")), wantMarkers: []string{"redirect:my.policy"}},
		{name: "absolute redirect to same unbracketed IPv6 host", resp: onHost("2001:db8::1", bigIPAPMResponse(302, "https://[2001:db8::1]/my.policy")), wantMarkers: []string{"redirect:my.policy"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := fingerprintBigIPAPM(t, tt.resp, tt.body)
			require.NotNil(t, result)

			assert.Equal(t, &FingerprintResult{
				Technology: "f5-bigip-apm",
				Version:    "",
				CPEs:       []string{bigIPAPMWildcardCPE},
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
	withServer := func(server string, resp *http.Response) *http.Response {
		resp.Header.Set("Server", server)
		return resp
	}
	onHost := func(host string, resp *http.Response) *http.Response {
		resp.Request.Host = host
		return resp
	}
	withRequest := func(req *http.Request, resp *http.Response) *http.Response {
		resp.Request = req
		return resp
	}

	tests := []struct {
		name string
		resp *http.Response
		body string
	}{
		{name: "nil response"},
		{name: "LTM persistence cookie alone", resp: bigIPAPMResponse(200, "", "BIGipServerpool_web=335653056.20480.0000; path=/")},
		{
			name: "LTM persistence cookie with Server header and HTML",
			resp: withServer("BigIP", bigIPAPMResponse(200, "", "BIGipServerpool_web=335653056.20480.0000; path=/")),
			body: `<html><title>Shop</title><form action="/login"></form></html>`,
		},
		{
			name: "raw logon HTML body without APM cookies or redirect",
			resp: bigIPAPMResponse(200, ""),
			body: `<form id="logon" method="post" action="/my.policy"><td colspan=2 id="credentials_table_header">Secure Logon</td></form>`,
		},
		{name: "302 without Location header", resp: bigIPAPMResponse(302, "")},
		{name: "path only in query", resp: bigIPAPMResponse(302, "/login?next=/my.policy")},
		{name: "path with suffix", resp: bigIPAPMResponse(302, "/my.policy.html")},
		{name: "path with prefix", resp: bigIPAPMResponse(302, "/docs/my.policy")},
		{name: "absolute redirect to another host", resp: bigIPAPMResponse(302, "https://other.example.com/my.policy")},
		{name: "scheme-relative redirect to another host", resp: bigIPAPMResponse(302, "//other.example.com/my.policy")},
		{name: "absolute redirect without a request", resp: withRequest(nil, bigIPAPMResponse(302, "https://vpn.example.com/my.policy"))},
		{name: "absolute redirect with empty request host and nil URL", resp: withRequest(&http.Request{}, bigIPAPMResponse(302, "https://vpn.example.com/my.policy"))},
		{name: "IPv4 scan redirected to another hostname with Server BigIP", resp: onHost("203.0.113.10:8443", withServer("BigIP", bigIPAPMResponse(302, "https://vpn.example.com/my.policy")))},
		{name: "IPv6 scan redirected to another hostname with Server BigIP", resp: onHost("[2001:db8::1]", withServer("BigIP", bigIPAPMResponse(302, "https://vpn.example.com/my.policy")))},
		{name: "hostname scan redirected to another host by BIG-IP", resp: withServer("BigIP", bigIPAPMResponse(302, "https://other.example.com/my.policy"))},
		{name: "scheme with empty host", resp: bigIPAPMResponse(302, "https:///my.policy")},
		{name: "port-only redirect with empty request host and nil URL", resp: withRequest(&http.Request{}, bigIPAPMResponse(302, "http://:443/my.policy"))},
		{name: "malformed Location", resp: bigIPAPMResponse(302, "http://[::1/my.policy")},
		{name: "unsafe redirect scheme", resp: bigIPAPMResponse(302, "ftp://vpn.example.com/my.policy")},
		{name: "Location on a 200", resp: bigIPAPMResponse(200, "/my.policy")},
		{name: "Location on a 300", resp: bigIPAPMResponse(300, "/my.policy")},
		{name: "Location on a 304", resp: bigIPAPMResponse(304, "/my.policy")},
		{name: "Location on a 401", resp: bigIPAPMResponse(401, "/my.policy")},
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

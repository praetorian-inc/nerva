// Copyright 2026 Praetorian Security, Inc.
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
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures are reconstructions, not captures: they combine the markers that
// public detection templates match on real appliances with invented markup.
const (
	ivantiSentryLoginPage = `<!DOCTYPE html>
<html><head><title>Ivanti System Manager: Sign In</title>
<link rel="stylesheet" href="/mics/css/login.css?10.5.1">
<script src="/mics/js/login.js?10.5.1"></script></head>
<body><img src="/mics/images/sentry-ivanti-logo.png">
<form action="/mics/login" method="post"></form></body></html>`

	ivantiEPMMLoginPage = `<!DOCTYPE html>
<html><head><title>Ivanti System Manager: Sign In</title>
<link rel="stylesheet" href="/mics/css/login.css?12.5.0.0"></head>
<body><div class="login product-version">12.5.0.0</div>
<p>Ivanti. All rights reserved.</p></body></html>`
)

func ivantiSentryResp(status int, contentType string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {contentType}}}
}

func fingerprintIvantiSentry(t *testing.T, body string) *FingerprintResult {
	t.Helper()
	result, err := (&IvantiSentryFingerprinter{}).Fingerprint(ivantiSentryResp(http.StatusOK, "text/html;charset=UTF-8"), []byte(body))
	require.NoError(t, err)
	return result
}

func TestIvantiSentryFingerprinter_Detects(t *testing.T) {
	want := &FingerprintResult{
		Technology: "ivanti-sentry",
		Version:    "10.5.1",
		CPEs: []string{
			"cpe:2.3:a:ivanti:standalone_sentry:10.5.1:*:*:*:*:*:*:*",
			"cpe:2.3:a:ivanti:mobileiron_sentry:10.5.1:*:*:*:*:*:*:*",
		},
		Metadata: map[string]any{
			"vendor":               "Ivanti",
			"product":              "Sentry",
			"management_interface": true,
			"version_source":       "login_page",
		},
	}
	assert.Equal(t, want, fingerprintIvantiSentry(t, ivantiSentryLoginPage))

	legacy := `<title>MobileIron System Manager</title>
<div class="login product-version left" id="v"> 9.13.0 </div>Note: Requires a local Sentry administrative user.`
	result := fingerprintIvantiSentry(t, legacy)
	require.NotNil(t, result, "older login page")
	assert.Equal(t, "9.13.0", result.Version, "older login page")
}

func TestIvantiSentryFingerprinter_Version(t *testing.T) {
	tests := []struct {
		name   string
		assets string
		want   string
	}{
		{"double quotes", `<link href="/mics/css/login.css?9.14.0">`, "9.14.0"},
		{"single quotes", `<link href='css/login.css?10.5.1'>`, "10.5.1"},
		{"fourth component dropped", `<link href="css/login.css?10.7.0.20260610">`, "10.7.0"},
		{"other assets ignored", `<script src="highlight.js?11.9.0"></script><link href="css/login.css?10.5.1">`, "10.5.1"},
		{"two components", `<link href="css/login.css?10.5">`, ""},
		{"five components", `<link href="css/login.css?10.5.1.2.3">`, ""},
		{"long major", `<link href="css/login.css?2026.5.1">`, ""},
		{"date stamp", `<link href="css/login.css?10.20260610.1">`, ""},
		{"text after the version", `<link href="css/login.css?10.5.1:*:evil">`, ""},
		{"near-miss paths", `"css/loginXcss?10.5.1" "js/login.css?10.5.1" "css/login.css#10.5.1" "highlight.js?11.9.0"`, ""},
		{"unclosed element", `<p>product-version</p>10.5.1 `, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := fingerprintIvantiSentry(t, "<title>Ivanti System Manager</title> Sentry "+tt.assets)
			require.NotNil(t, result, "an unusable version must not suppress detection")
			assert.Equal(t, tt.want, result.Version)
			assert.Equal(t, tt.want != "", result.Metadata["version_source"] != nil)
			if tt.want == "" {
				assert.Equal(t, []string{
					"cpe:2.3:a:ivanti:standalone_sentry:*:*:*:*:*:*:*:*",
					"cpe:2.3:a:ivanti:mobileiron_sentry:*:*:*:*:*:*:*:*",
				}, result.CPEs)
			}
		})
	}
}

func TestIvantiSentryFingerprinter_Rejects(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"EPMM", ivantiEPMMLoginPage},
		{"EPMM with a single-quoted class", "<title>Ivanti System Manager</title><div class='product-version'>12.5.0.0</div>Sentry"},
		{"EPMM with a spaced uppercase class", `<title>Ivanti System Manager</title><div CLASS = "product-version">12.5.0.0</div>Sentry`},
		{"EPMM with an unquoted class", "<title>Ivanti System Manager</title><div class=product-version>12.5.0.0</div>Sentry"},
		{"EPMM with a banner naming Sentry", strings.Replace(ivantiEPMMLoginPage, "<p>", "<p>Sentry admins: use port 9443. ", 1)},
		{"console name without product", strings.ReplaceAll(ivantiSentryLoginPage, "sentry", "")},
		{"product without console name", `<title>Ivanti System Status</title><img src="sentry-ivanti-logo.png">`},
		{"Connect Secure", `<title>Ivanti Connect Secure</title><link href="/dana-na/css/ds.css"> Sentry`},
		{"Tomcat 200 echoing the path", `<title>Apache Tomcat</title>/mics/login.jsp Sentry`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Nil(t, fingerprintIvantiSentry(t, tt.body))
		})
	}
}

func TestIvantiSentryFingerprinter_SentryDespiteVersionMarkup(t *testing.T) {
	result := fingerprintIvantiSentry(t, `<title>Ivanti System Manager</title><img src="sentry-ivanti-logo.png"><div class="product-version">10.5.2</div>`)
	require.NotNil(t, result, "the Sentry logo outranks EPMM's marker")
	assert.Equal(t, "10.5.2", result.Version, "the Sentry logo outranks EPMM's marker")

	noLogo := `<title>Ivanti System Manager</title> Sentry <style>.product-version{}</style><p class=a>product-version</p><p class="b" title="product-version">`
	assert.NotNil(t, fingerprintIvantiSentry(t, noLogo), "only a class attribute marks EPMM")
}

func TestIvantiSentryFingerprinter_ResponseGate(t *testing.T) {
	tests := []struct {
		name string
		resp *http.Response
		want bool
	}{
		{"HTML", ivantiSentryResp(http.StatusOK, "Text/HTML; charset=UTF-8"), true},
		{"no content type", &http.Response{StatusCode: http.StatusOK}, true},
		{"JSON", ivantiSentryResp(http.StatusOK, "application/json"), false},
		{"redirect", ivantiSentryResp(http.StatusFound, "text/html"), false},
		{"error page", ivantiSentryResp(http.StatusNotFound, "text/html"), false},
		{"nil response", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &IvantiSentryFingerprinter{}
			assert.Equal(t, tt.want, f.Match(tt.resp))
			result, err := f.Fingerprint(tt.resp, []byte(ivantiSentryLoginPage))
			require.NoError(t, err)
			assert.Equal(t, tt.want, result != nil)
		})
	}
}

// NVD applies unrelated CVEs to every mobileiron:sentry release up to 10.6, so only
// the releases CVE-2020-15505 affects may carry that name.
func TestBuildIvantiSentryCPEs_MobileIronName(t *testing.T) {
	for version, want := range map[string]bool{
		"9.7.0": true, "9.7.2": true, "9.8.0": true, "9.7.3": false, "9.8.1": false,
		"9.6.0": false, "9.7.10": false, "9.8.01": false, "19.7.0": false, "10.5.2": false,
	} {
		assert.Equal(t, want, slices.Contains(buildIvantiSentryCPEs(version), "cpe:2.3:a:mobileiron:sentry:"+version+":*:*:*:*:*:*:*"), version)
	}
}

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
<body><img src="/mics/images/ivanti_sentry_logo.png">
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

func TestIvantiSentryFingerprinter_Registered(t *testing.T) {
	// Other tests replace the registry, so register explicitly.
	saved := httpFingerprinters
	t.Cleanup(func() { httpFingerprinters = saved })
	httpFingerprinters = nil
	Register(&IvantiSentryFingerprinter{})

	assert.Equal(t, "/mics/login.jsp", GetProbeEndpoints()["ivanti-sentry"])
	provider, ok := GetFingerprinterByName("ivanti-sentry").(AcceptHeaderProvider)
	require.True(t, ok)
	assert.Equal(t, "text/html", provider.ProbeAccept())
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
			"version_source":       "asset_cache_buster",
		},
	}
	assert.Equal(t, want, fingerprintIvantiSentry(t, ivantiSentryLoginPage))

	legacy := strings.ReplaceAll(ivantiSentryLoginPage, "Ivanti System", "MobileIron System")
	assert.Equal(t, want, fingerprintIvantiSentry(t, legacy), "MobileIron branding")
}

func TestIvantiSentryFingerprinter_Version(t *testing.T) {
	tests := []struct {
		name   string
		assets string
		want   string
	}{
		{"lowest accepted major", `<script src="a.js?9.14.0"></script>`, "9.14.0"},
		{"highest rejected major", `<script src="a.js?8.99.9"></script>`, ""},
		{"single quotes", `<script src='a.js?10.5.1'></script>`, "10.5.1"},
		{"fourth component dropped", `<script src="a.js?10.7.0.20260610"></script>`, "10.7.0"},
		{"bundled library ignored", `<script src="jquery.js?3.7.1"></script><script src="a.js?10.7.1"></script>`, "10.7.1"},
		{"only a bundled library", `<script src="jquery.js?3.7.1"></script>`, ""},
		{"no versioned asset", `<script src="a.js"></script>`, ""},
		{"assets disagree", `<script src="a.js?10.5.1"></script><script src="b.js?10.7.1"></script>`, ""},
		{"first and last agree, middle differs", `"a?10.5.1" "b?10.7.1" "c?10.5.1"`, ""},
		{"two components", `<script src="a.js?10.5"></script>`, ""},
		{"five components", `<script src="a.js?10.5.1.2.3"></script>`, ""},
		{"three-digit major", `<script src="a.js?100.5.1"></script>`, ""},
		{"date stamp", `<script src="a.js?10.20260610.1"></script>`, ""},
		{"CPE injection", `<script src="a.js?10.5.1:*:evil"></script>`, ""},
		{"version outside an asset suffix", `<p title="10.5.1"></p>`, ""},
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
		{"EPMM with an unquoted class", "<title>Ivanti System Manager</title><div class=product-version>12.5.0.0</div>Sentry"},
		{"EPMM with a banner naming Sentry", strings.Replace(ivantiEPMMLoginPage, "<p>", "<p>Sentry admins: use port 9443. ", 1)},
		{"console name without product", strings.ReplaceAll(ivantiSentryLoginPage, "sentry", "")},
		{"product without console name", `<title>Sign in</title><script src="https://browser.sentry-cdn.com/7.1.1/bundle.js"></script>`},
		{"Connect Secure", `<title>Ivanti Connect Secure</title><link href="/dana-na/css/ds.css">`},
		{"Tomcat 200 echoing the path", `<title>Apache Tomcat</title>/mics/login.jsp`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Nil(t, fingerprintIvantiSentry(t, tt.body))
		})
	}
}

// A stylesheet rule is not the element EPMM renders its release in.
func TestIvantiSentryFingerprinter_EPMMMarkerIsAnElement(t *testing.T) {
	assert.NotNil(t, fingerprintIvantiSentry(t, ivantiSentryLoginPage+"<style>.product-version{color:red}</style>"))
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

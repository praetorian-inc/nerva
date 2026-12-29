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

// The Sentry fixtures are excerpts of real login pages; the EPMM one is
// reconstructed, with its path, console name and version element taken from
// public templates.
const (
	ivantiSentryLoginPage = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
    <title>Ivanti System Manager: Sign In</title>
    <link href="css/login.css?10.7.5" rel="stylesheet" type="text/css"/>
                <div class="logo" style="background-image:url(images/sentry-ivanti-logo-178x32.png)">
                    <a href="http://www.ivanti.com"></a>
                </div>
                <form method="post" action='/mics/j_spring_security_check'>
<div id="copyright">
    Copyright &copy; 2025 Ivanti. All rights reserved.
</div>`

	mobileIronSentryLoginPage = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
    	<title>MobileIron System Manager: Sign In</title>
        <link href="css/login.css?9.1.1" rel="stylesheet" type="text/css" />
	    <!--[if lte IE 8]><link href="css/login/login-ie.css?9.1.1" rel="stylesheet" type="text/css" /><![endif]-->
	    <!--[if gte IE 9]><link href="css/login/login-ie9.css?9.1.1" rel="stylesheet" type="text/css" /><![endif]-->
						<div class="logo" style="background-image:url(images/sentry-mi-logo-300x40.png)">
			        		<a href="http://www.mobileiron.com"></a>
			      		</div>
                            <div class="product-version">9.1.1</div>
			          	<form method="post" action='/mics/j_spring_security_check'>
								<label id="note">Note: Requires a local Sentry administrative user.</label>
	    <div id="copyright">
	    	Copyright &copy; 2017 MobileIron. All rights reserved.
	    </div>`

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
		Version:    "10.7.5",
		CPEs: []string{
			"cpe:2.3:a:ivanti:standalone_sentry:10.7.5:*:*:*:*:*:*:*",
			"cpe:2.3:a:ivanti:mobileiron_sentry:10.7.5:*:*:*:*:*:*:*",
		},
		Metadata: map[string]any{
			"vendor":               "Ivanti",
			"product":              "Sentry",
			"management_interface": true,
			"version_source":       "asset_cache_buster",
		},
	}
	assert.Equal(t, want, fingerprintIvantiSentry(t, ivantiSentryLoginPage))

	// The older page carries both markers; each one must be enough on its own.
	for name, body := range map[string]string{
		"both markers": mobileIronSentryLoginPage,
		"note only":    strings.Replace(mobileIronSentryLoginPage, "sentry-mi-logo", "", 1),
		"logo only":    strings.Replace(mobileIronSentryLoginPage, "local Sentry administrative user", "", 1),
	} {
		result := fingerprintIvantiSentry(t, body)
		require.NotNil(t, result, name)
		assert.Equal(t, "9.1.1", result.Version, name)
	}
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
		{"only in product-version", `<div class="product-version">9.1.1</div>`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := fingerprintIvantiSentry(t, `<title>Ivanti System Manager</title><img src="sentry-ivanti-logo.png">`+tt.assets)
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
		{"EPMM with a banner naming Sentry", strings.Replace(ivantiEPMMLoginPage, "<p>", "<p>Sentry admins: use port 9443. ", 1)},
		{"another vendor's console", `<title>Acme System Manager</title><img src="sentry-ivanti-logo.png">`},
		{"console name without product", strings.ReplaceAll(ivantiSentryLoginPage, "sentry", "")},
		{"product without console name", `<title>Ivanti System Status</title><img src="sentry-ivanti-logo.png">`},
		{"Connect Secure", `<title>Ivanti Connect Secure</title><img src="sentry-ivanti-logo.png">`},
		{"Tomcat 200 echoing the path", `<title>Apache Tomcat</title>/mics/login.jsp<img src="sentry-ivanti-logo.png">`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Nil(t, fingerprintIvantiSentry(t, tt.body))
		})
	}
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
// the releases NVD lists for CVE-2020-15505 may carry that name.
func TestBuildIvantiSentryCPEs_MobileIronName(t *testing.T) {
	for version, want := range map[string]bool{
		"9.7.0": true, "9.7.2": true, "9.8.0": true, "9.7.3": false, "9.8.1": false,
		"9.6.0": false, "9.7.10": false, "9.8.01": false, "19.7.0": false, "10.5.2": false,
	} {
		assert.Equal(t, want, slices.Contains(buildIvantiSentryCPEs(version), "cpe:2.3:a:mobileiron:sentry:"+version+":*:*:*:*:*:*:*"), version)
	}
}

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
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	asyncOSLoginButton   = `<input type="submit" name="action:Login" value="Login" />`
	asyncOSWildcardCPE   = "cpe:2.3:o:cisco:asyncos:*:*:*:*:*:*:*:*"
	asyncOS1001Build103  = "cpe:2.3:o:cisco:asyncos:10.0.1-103:*:*:*:*:*:*:*"
	asyncOS1604Build302  = "cpe:2.3:o:cisco:asyncos:16.0.4-302:*:*:*:*:*:*:*"
	esaTitle             = `<title>Cisco Email Security Appliance C680 (esa.example.com) - Welcome</title>`
	esaVirtualTitle      = `<title>Cisco Email Security Virtual Appliance C600V (esa.example.com) - Welcome</title>`
	asyncOSVersion1604   = `<p class="text_login_version">Version: 16.0.4-302</p>`
	asyncOSFavicon1604   = `<link rel="icon" href="/scfw/1y-16.0.4-302/images/ironport_favicon.ico" />`
	malformedVersionText = `<p class="text_login_version">Version: 1.0:*:evil</p>`
	malformedFavicon     = `<link rel="icon" href="/scfw/1y-1.0:*:evil/images/ironport_favicon.ico" />`
)

func ciscoSecureEmailGatewayTypes() []HTTPFingerprinter {
	return []HTTPFingerprinter{&CiscoSecureEmailGatewayFingerprinter{}, &CiscoSecureEmailGatewayLoginFingerprinter{}}
}

func readCiscoESALogin(t *testing.T) string {
	t.Helper()
	page, err := os.ReadFile("testdata/cisco_esa_login.html")
	require.NoError(t, err)
	return string(page)
}

func TestCiscoSecureEmailGateway_Detected(t *testing.T) {
	loginPage := readCiscoESALogin(t)
	tests := []struct {
		name        string
		body        string
		wantVersion string
		wantCPE     string
		wantModel   string
	}{
		{"physical appliance", loginPage, "10.0.1-103", asyncOS1001Build103, "C680"},
		{"virtual appliance", esaVirtualTitle + asyncOSVersion1604 + asyncOSLoginButton, "16.0.4-302", asyncOS1604Build302, "C600V"},
		{"x-series appliance", `<title>Cisco Email Security Appliance X1070 (esa.example.com)</title>` + asyncOSLoginButton, "", asyncOSWildcardCPE, "X1070"},
		{"quarantine without version", esaTitle + `<img alt="Cisco Spam Quarantine" />` + asyncOSLoginButton, "", asyncOSWildcardCPE, "C680"},
		{"unknown title with esa help link", `<title>Welcome</title><a href="/help/esa_help/login.html">Help</a>` + asyncOSVersion1604 + asyncOSLoginButton, "16.0.4-302", asyncOS1604Build302, ""},
		{"secure email gateway title", `<title>Cisco Secure Email Gateway C695 (esa.example.com) - Welcome</title>` + asyncOSVersion1604 + asyncOSLoginButton, "16.0.4-302", asyncOS1604Build302, "C695"},
		{"cloud gateway title", `<title>Cisco Secure Email Cloud Gateway (esa.example.com) - Welcome</title>` + asyncOSLoginButton, "", asyncOSWildcardCPE, ""},
		{"virtual gateway title", `<title>Cisco Secure Email Virtual Gateway C600V (esa.example.com) - Welcome</title>` + asyncOSLoginButton, "", asyncOSWildcardCPE, "C600V"},
		{"cloud email security appliance title", `<title>Cisco Cloud Email Security Appliance (esa.example.com) - Welcome</title>` + asyncOSLoginButton, "", asyncOSWildcardCPE, ""},
		{"title ends after model", `<title>Cisco Email Security Appliance C195</title>` + asyncOSLoginButton, "", asyncOSWildcardCPE, "C195"},
		{"ironport c-series title", `<title>Cisco IronPort C670 (esa.example.com) - Welcome</title>` + asyncOSVersion1604 + asyncOSLoginButton, "16.0.4-302", asyncOS1604Build302, "C670"},
		{"ironport x-series title", `<title>Cisco IronPort X1070</title>` + asyncOSLoginButton, "", asyncOSWildcardCPE, "X1070"},
		{"unknown title with c-series login model", `<title>Cisco Secure Email C695 (esa.example.com) - Welcome</title><p class="text_login_model">Cisco C695</p>` + asyncOSVersion1604 + asyncOSLoginButton, "16.0.4-302", asyncOS1604Build302, "C695"},
		{"unknown title with virtual login model", `<title>Welcome</title><p class="text_login_model">Cisco C600V</p>` + asyncOSLoginButton, "", asyncOSWildcardCPE, "C600V"},
		{"model from login field when title has none", `<title>Cisco Secure Email Gateway (esa.example.com)</title><p class="text_login_model">Cisco C395</p>` + asyncOSLoginButton, "", asyncOSWildcardCPE, "C395"},
		{"version from asset path", esaTitle + asyncOSFavicon1604 + asyncOSLoginButton, "16.0.4-302", asyncOS1604Build302, "C680"},
		{"displayed version preferred over asset path", esaTitle + `<link href="/scfw/1y-10.0.1-103/a.css" />` + asyncOSVersion1604 + asyncOSLoginButton, "16.0.4-302", asyncOS1604Build302, "C680"},
		{"malformed version", esaTitle + malformedFavicon + malformedVersionText + asyncOSLoginButton, "", asyncOSWildcardCPE, "C680"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantMetadata := map[string]any{"vendor": "Cisco", "product": "Secure Email Gateway"}
			if tt.wantModel != "" {
				wantMetadata["model"] = tt.wantModel
			}
			want := &FingerprintResult{
				Technology: "cisco-secure-email-gateway",
				Version:    tt.wantVersion,
				CPEs:       []string{tt.wantCPE},
				Metadata:   wantMetadata,
			}
			for _, fp := range ciscoSecureEmailGatewayTypes() {
				resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}
				require.True(t, fp.Match(resp), fp.Name())

				result, err := fp.Fingerprint(resp, []byte(tt.body))

				require.NoError(t, err, fp.Name())
				assert.Equal(t, want, result, fp.Name())
			}
		})
	}
}

func TestCiscoSecureEmailGateway_NotDetected(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"sma admin", `<title>Cisco Cloud Email and Web Manager M300V (sma.example.com) - Welcome</title><link href="/scfw/1y-16.0.2-088/a.css" /><script>popUp('/help/sma_help/login.html')</script><p class="text_login_version">Version: 16.0.2-088</p>` + asyncOSLoginButton},
		{"sma quarantine", `<title>Cisco Content Security Management Virtual Appliance M300V (sma.example.com) - Welcome</title><img alt="Cisco Spam Quarantine" /><a href="/help/enduser_help">Help</a>` + asyncOSLoginButton},
		{"secure email and web manager", `<title>Cisco Secure Email and Web Manager M695 (sma.example.com) - Welcome</title>` + asyncOSVersion1604 + asyncOSLoginButton},
		{"wsa", `<title>Cisco Web Security Virtual Appliance S300V (wsa.example.com) - Welcome</title><script>popUp('/help/wsa_help/login.html')</script>` + asyncOSVersion1604 + asyncOSLoginButton},
		{"ironport m-series", `<title>Cisco IronPort M670 (sma.example.com) - Welcome</title>` + asyncOSVersion1604 + asyncOSLoginButton},
		{"ironport s-series", `<title>Cisco IronPort S670 (wsa.example.com) - Welcome</title>` + asyncOSVersion1604 + asyncOSLoginButton},
		{"ironport without model", `<title>Cisco IronPort (appliance.example.com) - Welcome</title>` + asyncOSVersion1604 + asyncOSLoginButton},
		{"m-series login model", `<title>Welcome</title><p class="text_login_model">Cisco M300V</p>` + asyncOSVersion1604 + asyncOSLoginButton},
		{"s-series login model", `<title>Welcome</title><p class="text_login_model">Cisco S300V</p>` + asyncOSVersion1604 + asyncOSLoginButton},
		{"c-series login model without login button", `<title>Welcome</title><p class="text_login_model">Cisco C695</p>`},
		{"barracuda", `<title>Barracuda Email Security Gateway</title><form><input type="submit" name="login" /></form>`},
		{"zimbra", `<title>Zimbra Web Client Sign In</title><form name="loginForm"></form>`},
		{"cisco asa", `<title>SSL VPN Service</title><a href="/+CSCOE+/logon.html">Cisco ASA</a>`},
		{"article about the product", `<title>Cisco Email Security Appliance C680 review</title><p>The /help/esa_help/ pages are thorough.</p>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, fp := range ciscoSecureEmailGatewayTypes() {
				result, err := fp.Fingerprint(&http.Response{StatusCode: http.StatusOK}, []byte(tt.body))

				require.NoError(t, err, fp.Name())
				assert.Nil(t, result, fp.Name())
			}
		})
	}
}

func TestCiscoSecureEmailGateway_Match(t *testing.T) {
	for _, fp := range ciscoSecureEmailGatewayTypes() {
		for status, want := range map[int]bool{200: true, 302: true, 401: true, 500: false, 503: false} {
			assert.Equal(t, want, fp.Match(&http.Response{StatusCode: status}), "%s status %d", fp.Name(), status)
		}
		for contentType, want := range map[string]bool{"text/html": true, "Text/HTML; charset=utf-8": true, "application/xhtml+xml": true, "application/json": false, "image/png": false} {
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {contentType}}}
			assert.Equal(t, want, fp.Match(resp), "%s content type %s", fp.Name(), contentType)
		}
	}
}

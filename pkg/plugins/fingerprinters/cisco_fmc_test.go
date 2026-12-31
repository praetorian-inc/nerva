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
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	ciscoFMCFixtureBrand   = "Cisco Secure Firewall Management Center"
	ciscoFMCFixtureVersion = "'version': '7.4.2'"
)

func ciscoFMCLoginPage(t *testing.T, replacements ...string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "cisco_fmc_login_reconstructed.html"))
	require.NoError(t, err)
	page := string(body)
	for i := 0; i < len(replacements); i += 2 {
		require.Contains(t, page, replacements[i])
		page = strings.ReplaceAll(page, replacements[i], replacements[i+1])
	}
	return []byte(page)
}

func ciscoFMCResponse(status int) *http.Response {
	return &http.Response{StatusCode: status}
}

func ciscoFMCDetection(version, cpeVersion string) *FingerprintResult {
	return &FingerprintResult{
		Technology: "cisco-fmc",
		Version:    version,
		CPEs:       []string{"cpe:2.3:a:cisco:secure_firewall_management_center:" + cpeVersion + ":*:*:*:*:*:*:*"},
		Metadata: map[string]any{
			"vendor":  "Cisco",
			"product": "Secure Firewall Management Center",
		},
	}
}

func TestCiscoFMCFingerprinter_Versioned(t *testing.T) {
	tests := []struct {
		name         string
		replacements []string
		version      string
	}{
		{"current brand", nil, "7.4.2"},
		{"former brand", []string{ciscoFMCFixtureBrand, "Cisco Firepower Management Center"}, "7.4.2"},
		{"four part version", []string{"7.4.2", "7.0.6.3"}, "7.0.6.3"},
		{"two digit major", []string{"7.4.2", "10.0.1"}, "10.0.1"},
		{"double quoted object", []string{ciscoFMCFixtureVersion, `"version":"7.4.2"`}, "7.4.2"},
		{"device label only", []string{ciscoFMCFixtureBrand, "Login", "'build': '172'", `"deviceLabel": "Management Center"`}, "7.4.2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&CiscoFMCFingerprinter{}).Fingerprint(ciscoFMCResponse(200), ciscoFMCLoginPage(t, tt.replacements...))

			require.NoError(t, err)
			assert.Equal(t, ciscoFMCDetection(tt.version, tt.version), result)
		})
	}
}

func TestCiscoFMCFingerprinter_WithoutUsableVersion(t *testing.T) {
	tests := map[string]string{
		"absent":              "'locale': 'en'",
		"CPE field injection": "'version': '7.4.2:*'",
		"other version key":   "'schema_version': '7.4.2'",
	}
	for name, replacement := range tests {
		t.Run(name, func(t *testing.T) {
			result, err := (&CiscoFMCFingerprinter{}).Fingerprint(ciscoFMCResponse(200), ciscoFMCLoginPage(t, ciscoFMCFixtureVersion, replacement))

			require.NoError(t, err)
			assert.Equal(t, ciscoFMCDetection("", "*"), result)
		})
	}
}

func TestCiscoFMCFingerprinter_OtherPages(t *testing.T) {
	tests := map[string][]byte{
		"article naming the product": ciscoFMCLoginPage(t, "/img/cisco-icon.svg", "/favicon.ico"),
		"firepower device manager":   ciscoFMCLoginPage(t, ciscoFMCFixtureBrand, "Cisco Firepower Device Manager"),
		"device manager label":       ciscoFMCLoginPage(t, ciscoFMCFixtureBrand, "Login", "'build': '172'", `"deviceLabel": "Device Manager"`),
		"ftd login":                  []byte(`<html><title>Firepower Threat Defense</title><body>/+CSCOE+/logon.html Cisco Firepower</body></html>`),
		"asa webvpn":                 []byte(`<html><title>SSL VPN Service</title><body><form action="/+webvpn+/index.html">Cisco ASA</form></body></html>`),
		"generic single page app":    []byte(`<html><title>App</title><body><div id="root"></div><script src="/app.js"></script></body></html>`),
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			result, err := (&CiscoFMCFingerprinter{}).Fingerprint(ciscoFMCResponse(200), body)

			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestCiscoFMCFingerprinter_RequiresOKStatus(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			result, err := (&CiscoFMCFingerprinter{}).Fingerprint(ciscoFMCResponse(status), ciscoFMCLoginPage(t))

			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestCiscoFMCFingerprinter_ContentType(t *testing.T) {
	tests := []struct {
		name     string
		header   http.Header
		detected bool
	}{
		{"missing", nil, true},
		{"html with charset", http.Header{"Content-Type": {"Text/HTML; charset=utf-8"}}, true},
		{"json", http.Header{"Content-Type": {"application/json"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := ciscoFMCResponse(http.StatusOK)
			resp.Header = tt.header

			result, err := (&CiscoFMCFingerprinter{}).Fingerprint(resp, ciscoFMCLoginPage(t))

			require.NoError(t, err)
			assert.Equal(t, tt.detected, result != nil)
		})
	}
}

func ciscoFMCLegacyPage(assetQuery, content string) []byte {
	return []byte(`<html><head><title>Login</title><script src="/js/login.js` + assetQuery + `"></script></head><body>` + content + `</body></html>`)
}

func TestCiscoFMCLegacyFingerprinter(t *testing.T) {
	const content = `Cisco <script>askToClearSession();</script>`
	versioned := ciscoFMCDetection("6.4.0", "6.4.0")
	wildcard := ciscoFMCDetection("", "*")
	tests := []struct {
		name   string
		status int
		body   []byte
		want   *FingerprintResult
	}{
		{"askToClearSession with version", 200, ciscoFMCLegacyPage("?v=6.4.0-102", content), versioned},
		{"SF.Modal only", 200, ciscoFMCLegacyPage("?v=6.4.0-102", `Cisco <script>new SF.Modal();</script>`), versioned},
		{"four part version", 200, ciscoFMCLegacyPage("?v=6.4.0.9-62", content), ciscoFMCDetection("6.4.0.9", "6.4.0.9")},
		{"no asset version", 200, ciscoFMCLegacyPage("", content), wildcard},
		{"CPE field injection", 200, ciscoFMCLegacyPage("?v=6.4.0:*-1", content), wildcard},
		{"generic login page", 200, ciscoFMCLegacyPage("", `<form></form>`), nil},
		{"no script marker", 200, ciscoFMCLegacyPage("?v=6.4.0-102", `Cisco`), nil},
		{"no Cisco", 200, ciscoFMCLegacyPage("?v=6.4.0-102", `<script>askToClearSession(); new SF.Modal();</script>`), nil},
		{"not found", 404, ciscoFMCLegacyPage("?v=6.4.0-102", content), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&CiscoFMCLegacyFingerprinter{}).Fingerprint(ciscoFMCResponse(tt.status), tt.body)

			require.NoError(t, err)
			assert.Equal(t, tt.want, result)
		})
	}
}

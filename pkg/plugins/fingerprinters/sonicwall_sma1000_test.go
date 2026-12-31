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

func sma1000Response(status int, headers map[string]string) *http.Response {
	h := http.Header{}
	for name, value := range headers {
		h.Set(name, value)
	}
	return &http.Response{StatusCode: status, Header: h}
}

func TestSonicWallSMA1000_Detection(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		headers map[string]string
		body    string
		method  string
	}{
		{"lower-case server header", 200, map[string]string{"Server": "sma/12.4.3"}, "", "server-header"},
		{"server header on a 404", 404, map[string]string{"Server": "SMA/12.4.3"}, "not found", "server-header"},
		{"server header on JSON", 200, map[string]string{"Server": "SMA/12.4.3", "Content-Type": "application/json"}, "{}", "server-header"},
		{"cookie on a redirect", 302, map[string]string{"Set-Cookie": "EXTRAWEB_REFERER=%2F; path=/; secure", "Location": "/workplace/"}, "", "extraweb-cookie"},
		{"portal asset path without content type", 200, nil, `<img src="/__extraweb__/logo.gif" alt="SONICWALL">`, "extraweb-asset"},
		{"management console title", 200, map[string]string{"Content-Type": "text/html"}, `<title>SonicWall Appliance Management Console</title>`, "amc-title"},
		{"management console login title without branding", 200, map[string]string{"Content-Type": "text/html"}, `<title>Appliance Management Console Login</title>`, "amc-title"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &SonicWallSMA1000Fingerprinter{}
			resp := sma1000Response(tt.status, tt.headers)
			require.True(t, f.Match(resp))
			result, err := f.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, "sonicwall-sma1000", result.Technology)
			assert.Equal(t, tt.method, result.Metadata["detection_method"])
			assert.Equal(t, []string{"SMA 6210", "SMA 7210", "SMA 8200v"}, result.Metadata["model_candidates"])
		})
	}
}

func TestSonicWallSMA1000_Version(t *testing.T) {
	tests := []struct {
		name    string
		server  string
		version string
	}{
		{"full build", "SMA/12.4.3-03434", "12.4.3-03434"},
		{"partial version", "SMA/12.4", "12.4"},
		{"partial version 12.5", "SMA/12.5", "12.5"},
		{"trailing product token", "SMA/12.4.3 (Unix)", "12.4.3"},
		{"longest accepted version", "SMA/12.4.3-" + strings.Repeat("0", 25), "12.4.3-" + strings.Repeat("0", 25)},
		{"overlong version", "SMA/12.4.3-" + strings.Repeat("0", 26), ""},
		{"CPE metacharacters", "SMA/12.4:*:evil", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &SonicWallSMA1000Fingerprinter{}
			result, err := f.Fingerprint(sma1000Response(200, map[string]string{"Server": tt.server}), nil)
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, tt.version, result.Version)
			assert.Equal(t, buildSMA1000CPEs(tt.version), result.CPEs)
		})
	}
}

func TestSonicWallSMA1000_CPEs(t *testing.T) {
	assert.Equal(t, []string{
		"cpe:2.3:o:sonicwall:sma1000_firmware:12.4.3-03434:*:*:*:*:*:*:*",
		"cpe:2.3:o:sonicwall:sma6210_firmware:12.4.3-03434:*:*:*:*:*:*:*",
		"cpe:2.3:o:sonicwall:sma7210_firmware:12.4.3-03434:*:*:*:*:*:*:*",
		"cpe:2.3:a:sonicwall:sma8200v:12.4.3-03434:*:*:*:*:*:*:*",
	}, buildSMA1000CPEs("12.4.3-03434"))
	assert.Equal(t, []string{
		"cpe:2.3:o:sonicwall:sma1000_firmware:*:*:*:*:*:*:*:*",
		"cpe:2.3:o:sonicwall:sma6210_firmware:*:*:*:*:*:*:*:*",
		"cpe:2.3:o:sonicwall:sma7210_firmware:*:*:*:*:*:*:*:*",
		"cpe:2.3:a:sonicwall:sma8200v:*:*:*:*:*:*:*:*",
	}, buildSMA1000CPEs(""))
}

func TestSonicWallSMA1000_Negative(t *testing.T) {
	html := map[string]string{"Content-Type": "text/html"}
	withServer := func(server string) map[string]string {
		return map[string]string{"Server": server, "Content-Type": "text/html"}
	}
	tests := []struct {
		name    string
		status  int
		headers map[string]string
		body    string
	}{
		{"SonicOS login", 200, withServer("SonicWALL"), `<title>SonicWall - Authentication</title>SonicOS 7.0.1-5035`},
		{"SMA 200", 200, withServer("SonicWALL SSL-VPN Web Server"), `<title>SonicWall - Virtual Office</title>SMA 200`},
		{"SonicWall page echoing the probed path", 404, withServer("SonicWALL"), `SonicWall: /workplace/home.action was not found`},
		{"Quest KACE SMA", 200, withServer("Apache"), `<title>KACE Systems Management Appliance</title>Quest KACE SMA`},
		{"SMA token after another product", 200, withServer("Foo SMA/1"), ""},
		{"SMA token without a digit", 200, withServer("SMA/beta"), ""},
		{"asset path without branding", 200, html, `<script src="/__extraweb__/login.js"></script>`},
		{"management console without branding", 200, html, `<title>Appliance Management Console</title>`},
		{"unbranded title containing the login phrase", 200, html, `<title>Acme Appliance Management Console Login Help</title>`},
		{"management console outside the title", 200, html, `<title>News</title>SonicWall Appliance Management Console`},
		{"article about WorkPlace", 200, html, `<title>Using SonicWall WorkPlace</title>SonicWall SMA 1000 WorkPlace portal`},
		{"nginx", 200, withServer("nginx"), `<title>Welcome to nginx!</title>`},
		{"unrelated cookie", 200, map[string]string{"Set-Cookie": "NOT_EXTRAWEB_REFERER=/"}, ""},
		{"asset path in JSON", 200, map[string]string{"Content-Type": "application/json"}, `{"SonicWall":"/__extraweb__/"}`},
		{"server error", 500, withServer("SMA/12.4.3"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &SonicWallSMA1000Fingerprinter{}
			result, err := f.Fingerprint(sma1000Response(tt.status, tt.headers), []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestSonicWallSMA1000_WorkPlaceSkipsSMAServerHeader(t *testing.T) {
	f := &SonicWallSMA1000WorkPlaceFingerprinter{}
	body := []byte(`<title>SonicWall WorkPlace</title><script src="/__extraweb__/login.js"></script>`)

	result, err := f.Fingerprint(sma1000Response(200, map[string]string{"Server": "SMA/12.4.3-03434"}), body)
	require.NoError(t, err)
	assert.Nil(t, result)

	result, err = f.Fingerprint(sma1000Response(200, nil), body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "extraweb-asset", result.Metadata["detection_method"])
}

func TestSonicWallSMA1000_BodyCap(t *testing.T) {
	f := &SonicWallSMA1000Fingerprinter{}
	markup := `<title>SonicWall WorkPlace</title><script src="/__extraweb__/login.js"></script>`
	padding := strings.Repeat(" ", 1<<20)

	result, err := f.Fingerprint(sma1000Response(200, nil), []byte(padding+markup))
	require.NoError(t, err)
	assert.Nil(t, result)

	result, err = f.Fingerprint(sma1000Response(200, nil), []byte(markup+padding))
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "extraweb-asset", result.Metadata["detection_method"])
}

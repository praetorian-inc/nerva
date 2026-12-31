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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFortiManagerFingerprinter_Fingerprint(t *testing.T) {
	const loginTitle = `<html><head><title>FortiManager-VM64</title></head></html>`

	tests := []struct {
		name         string
		status       int
		body         string
		wantDetected bool
		wantPlatform string
	}{
		{name: "title with model", status: 200, body: loginTitle, wantDetected: true},
		{name: "title with hyphenated model", status: 200, body: `<title>FortiManager-VM64-KVM</title>`, wantDetected: true},
		{name: "title with model and host suffix", status: 200, body: `<title>FortiManager-VM64: None</title>`, wantDetected: true},
		{name: "bare title", status: 200, body: `<TITLE lang="en"> FortiManager </TITLE>`, wantDetected: true},
		{name: "platform span with product name", status: 200, body: `<title>Login</title><span class="platform">FortiManager-VM64</span>`, wantDetected: true, wantPlatform: "FortiManager-VM64"},
		{name: "platform span with FMG model", status: 200, body: `<span class="platform"> FMG-VM64-KVM </span>`, wantDetected: true, wantPlatform: "FMG-VM64-KVM"},
		{name: "title and platform span", status: 200, body: loginTitle + `<span class="platform">FMG-3000F</span>`, wantDetected: true, wantPlatform: "FMG-3000F"},
		{name: "FortiManager page mentioning FortiAnalyzer", status: 200, body: loginTitle + `<p>FortiAnalyzer features enabled</p>`, wantDetected: true},
		{name: "FortiAnalyzer login page", status: 200, body: `<title>FortiAnalyzer-VM64</title><span class="platform">FAZ-VM64</span>`},
		{name: "FortiAnalyzer title with host suffix", status: 200, body: `<title>FortiAnalyzer-VM64: None</title>`},
		{name: "FortiAnalyzer page mentioning FortiManager", status: 200, body: `<title>FortiAnalyzer</title><span class="platform">FortiAnalyzer-VM64</span><p>Managed by FortiManager-VM64</p>`},
		{name: "FortiGate login page", status: 200, body: `<title>FortiGate</title><script>top.location="/remote/login"</script>`},
		{name: "documentation title", status: 200, body: `<title>FortiManager Administration Guide</title>`},
		{name: "documentation title with model", status: 200, body: `<title>FortiManager-VM64 Administration Guide</title>`},
		{name: "body-only mention", status: 200, body: `<title>Blog</title><p>FortiManager</p>`},
		{name: "redirect", status: 302, body: loginTitle},
		{name: "not found", status: 404, body: loginTitle},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &FortiManagerFingerprinter{}
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{}}

			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if !tt.wantDetected {
				assert.Nil(t, result)
				return
			}

			wantMetadata := map[string]any{"vendor": "Fortinet", "product": "FortiManager"}
			if tt.wantPlatform != "" {
				wantMetadata["platform"] = tt.wantPlatform
			}
			assert.Equal(t, &FingerprintResult{
				Technology: "fortinet-fortimanager",
				CPEs:       []string{"cpe:2.3:a:fortinet:fortimanager:*:*:*:*:*:*:*:*"},
				Metadata:   wantMetadata,
			}, result)
		})
	}
}

func TestFortiManagerFingerprinter_ProbeAccept(t *testing.T) {
	assert.Equal(t, "text/html", (&FortiManagerFingerprinter{}).ProbeAccept())
}

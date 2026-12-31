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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	syntheticSwitchvoxAssetPage     = `<html><head><title>User Login</title><script src="/javascript/common/switchvox/lang/lang_keys-en_us.js"></script></head><body></body></html>`
	syntheticSwitchvoxNamespacePage = `<html><head><title>User Login</title><script>Object.extend(switchvox.lang._LANG.keys,{});</script></head></html>`
	syntheticSwitchvoxBrandedPage   = `<html><head><title>Digium Switchvox</title></head><body><form><input name="user"><input type="password" name="password"></form></body></html>`
	switchvoxWildcardCPE            = "cpe:2.3:a:sangoma:switchvox:*:*:*:*:*:*:*:*"
)

func TestSwitchvoxFingerprinter_DetectsPortal(t *testing.T) {
	captured, err := os.ReadFile("testdata/sangoma_switchvox_main.html")
	require.NoError(t, err)
	tests := []struct {
		name        string
		status      int
		body        string
		wantVersion string
		wantCPE     string
		wantBuild   string
	}{
		{"asset path", 200, syntheticSwitchvoxAssetPage, "", switchvoxWildcardCPE, ""},
		{"script namespace", 200, syntheticSwitchvoxNamespacePage, "", switchvoxWildcardCPE, ""},
		{"branded sign-in", 200, syntheticSwitchvoxBrandedPage, "", switchvoxWildcardCPE, ""},
		{"forbidden status", 403, syntheticSwitchvoxAssetPage, "", switchvoxWildcardCPE, ""},
		{"version with build", 200, syntheticSwitchvoxAssetPage + `<p>Switchvox Version 8.4.0.2 (105309)</p>`, "8.4.0.2", "cpe:2.3:a:sangoma:switchvox:8.4.0.2:*:*:*:*:*:*:*", ""},
		{"v-prefixed version", 200, syntheticSwitchvoxBrandedPage + `<p>Switchvox v8.3</p>`, "8.3", "cpe:2.3:a:sangoma:switchvox:8.3:*:*:*:*:*:*:*", ""},
		{"available update", 200, syntheticSwitchvoxAssetPage + `<p>Switchvox version 8.4.0.2 is available</p>`, "", switchvoxWildcardCPE, ""},
		{"library version", 200, syntheticSwitchvoxAssetPage + `<script src="/jquery.js?v=8.3"></script>`, "", switchvoxWildcardCPE, ""},
		{"captured portal", 200, string(captured), "8.4.0.2", "cpe:2.3:a:sangoma:switchvox:8.4.0.2:*:*:*:*:*:*:*", "105309"},
		{"unknown build", 200, syntheticSwitchvoxAssetPage + `<script>var gJSON = ({"switchvox_version":"104634"});</script>`, "", switchvoxWildcardCPE, "104634"},
		{"version text over build", 200, syntheticSwitchvoxAssetPage + `<p>Switchvox Version 8.3 (104997)</p><script>var gJSON = ({"switchvox_version":"104633"});</script>`, "8.3", "cpe:2.3:a:sangoma:switchvox:8.3:*:*:*:*:*:*:*", "104633"},
		{"non-numeric build", 200, syntheticSwitchvoxAssetPage + `<script>var gJSON = ({"switchvox_version":"beta"});</script>`, "", switchvoxWildcardCPE, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (&SangomaSwitchvoxFingerprinter{}).Fingerprint(&http.Response{StatusCode: tt.status}, []byte(tt.body))
			require.NoError(t, err)
			wantMetadata := map[string]any{"vendor": "Sangoma", "product": "Switchvox"}
			if tt.wantBuild != "" {
				wantMetadata["build"] = tt.wantBuild
			}
			assert.Equal(t, &FingerprintResult{
				Technology: "sangoma-switchvox",
				Version:    tt.wantVersion,
				CPEs:       []string{tt.wantCPE},
				Metadata:   wantMetadata,
			}, got)
		})
	}
}

func TestSwitchvoxFingerprinter_IgnoresOtherResponses(t *testing.T) {
	const loginForm = `<form><input name="username"><input type="password" name="password"></form>`
	ok := &http.Response{StatusCode: 200}
	tests := []struct {
		name string
		resp *http.Response
		body string
	}{
		{"FreePBX login", ok, `<html><head><title>FreePBX Administration</title></head><body>` + loginForm + `<p>FreePBX is a registered trademark of Sangoma Technologies Inc.</p></body></html>`},
		{"Asterisk page", ok, `<html><head><title>Asterisk HTTP Status</title></head><body>Asterisk/18.9.0</body></html>`},
		{"Apache default page", &http.Response{StatusCode: 200, Header: http.Header{"Server": {"Apache/2.4.58"}}}, `<html><head><title>Apache2 Ubuntu Default Page: It works</title></head><body>It works!</body></html>`},
		{"generic nginx login", &http.Response{StatusCode: 200, Header: http.Header{"Server": {"nginx"}}}, `<html><head><title>User Login</title></head><body>` + loginForm + `</body></html>`},
		{"Switchvox article", ok, `<html><head><title>Switchvox administration guide</title></head><body><input type="text" name="search"></body></html>`},
		{"Switchvox prose beside login", ok, `<html><head><title>Reseller Portal</title></head><body><p>Switchvox version 8.3</p>` + loginForm + `</body></html>`},
		{"marker beyond size cap", ok, strings.Repeat(" ", switchvoxMaxBodySize) + syntheticSwitchvoxAssetPage},
		{"status 500", &http.Response{StatusCode: 500}, syntheticSwitchvoxAssetPage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (&SangomaSwitchvoxFingerprinter{}).Fingerprint(tt.resp, []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, got)
		})
	}
}

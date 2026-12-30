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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Real FortiWeb 7.6 root page (title contains "FortiWeb - ").
const fortiWeb76Page = `<!DOCTYPE html>
<html>
<head><title>FortiWeb - </title></head>
<body><div class="login-container"></div></body>
</html>`

// Real FortiWeb 7.0 root page (ng-bind variant, empty rendered title).
const fortiWeb70Page = `<!DOCTYPE html>
<html ng-app>
<head><title ng-bind="'FortiWeb - ' + deviceState.admin.hostname"></title></head>
<body></body>
</html>`

func TestFortiWebFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name   string
		status int
		ct     string
		want   bool
	}{
		{"200 text/html", 200, "text/html", true},
		{"403 accepted", 403, "text/html", true},
		{"500 rejected", 500, "text/html", false},
		{"200 json rejected", 200, "application/json", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{"Content-Type": {tt.ct}}}
			assert.Equal(t, tt.want, (&FortiWebFingerprinter{}).Match(resp))
		})
	}
}

func TestFortiWebFingerprinter_Fingerprint(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{"7.6 title", fortiWeb76Page, true},
		{"7.0 ng-bind", fortiWeb70Page, true},
		{"APSCOOKIE_FWEB_", `<html><body><script>document.cookie="APSCOOKIE_FWEB_xyz=abc"</script></body></html>`, true},
		{"FortiGate page", `<html><head><title>FortiGate Login</title></head></html>`, false},
		{"generic login", `<html><head><title>Login</title></head></html>`, false},
		{"empty", ``, false},
	}
	fp := &FortiWebFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}}
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if tt.want {
				require.NotNil(t, result)
				assert.Equal(t, "fortinet-fortiweb", result.Technology)
				assert.Contains(t, result.CPEs[0], "fortinet:fortiweb")
			} else {
				assert.Nil(t, result)
			}
		})
	}
}

func TestFortiGateFingerprinter_ExcludesFortiWeb(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Server": {"xxxxxxxx-xxxxx"}}}
	result, err := (&FortiGateFingerprinter{}).Fingerprint(resp, []byte(fortiWeb76Page))
	require.NoError(t, err)
	assert.Nil(t, result)
}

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

// ── KestraAPIFingerprinter (pre-2.x) ───────────────────────────────────────

// Replayed from Kestra 1.3.54 /api/v1/configs (public, no auth).
const kestraAPI134 = `{"version":"1.3.54","isTaskRunEnabled":true,"isAnonymousUsageEnabled":true,"isTemplateEnabled":false}`

// Replayed from Kestra 0.23.0 /api/v1/configs.
const kestraAPI023 = `{"version":"0.23.0","isTaskRunEnabled":true,"isAnonymousUsageEnabled":true,"isTemplateEnabled":true}`

func TestKestraAPI_Fingerprint(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    bool
		version string
	}{
		{"1.3.54", kestraAPI134, true, "1.3.54"},
		{"0.23.0", kestraAPI023, true, "0.23.0"},
		{"rc snapshot", `{"version":"1.0.0-rc1-SNAPSHOT","isTaskRunEnabled":true}`, true, "1.0.0-rc1-SNAPSHOT"},
		{"no version", `{"isTaskRunEnabled":true}`, false, ""},
		{"non-string version", `{"version":{},"isAnonymousUsageEnabled":true}`, false, ""},
		{"no kestra keys", `{"version":"1.3.21","status":"ok"}`, false, ""},
		{"generic JSON", `{"name":"some-app","version":"3.0.0"}`, false, ""},
		{"non-JSON", `<html>Not JSON</html>`, false, ""},
	}
	fp := &KestraAPIFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: http.Header{}}
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if !tt.want {
				assert.Nil(t, result)
				return
			}
			require.NotNil(t, result)
			assert.Equal(t, "kestra", result.Technology)
			assert.Equal(t, tt.version, result.Version)
			assert.Contains(t, result.CPEs[0], "kestra:kestra")
		})
	}
}

func TestKestraAPI_WildcardCPE(t *testing.T) {
	body := `{"version":"unknown","isTaskRunEnabled":true}`
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	result, err := (&KestraAPIFingerprinter{}).Fingerprint(resp, []byte(body))
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "", result.Version)
	assert.Contains(t, result.CPEs[0], "kestra:kestra:*")
}

func TestKestraAPI_OversizedBody(t *testing.T) {
	body := make([]byte, 3*1024*1024)
	copy(body, []byte(`{"version":"1.0.0","isTaskRunEnabled":true, "pad":"`))
	for i := 50; i < len(body)-2; i++ {
		body[i] = ' '
	}
	copy(body[len(body)-2:], []byte(`"}`))
	result, err := (&KestraAPIFingerprinter{}).Fingerprint(&http.Response{StatusCode: 200, Header: http.Header{}}, body)
	require.NoError(t, err)
	assert.Nil(t, result)
}

// ── KestraUIFingerprinter (2.x) ────────────────────────────────────────────

// Replayed from Kestra 2.1.3 /ui/ (public, auth required for API but not UI).
const kestraUI213 = `<!DOCTYPE html>
<html>
<head><title>Kestra</title></head>
<body>
<script>window.KESTRA_UI_PATH="/ui/"</script>
<!-- chore(version): update to version '2.1.3' -->
</body>
</html>`

func TestKestraUI_Fingerprint(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    bool
		version string
	}{
		{"2.1.3 with version", kestraUI213, true, "2.1.3"},
		{"no version comment", `<html><head><title>Kestra</title></head><body><script>window.KESTRA_UI_PATH="/ui/"</script></body></html>`, true, ""},
		{"missing KESTRA_UI_PATH", `<html><head><title>Kestra</title></head><body></body></html>`, false, ""},
		{"missing title", `<html><head><title>Dashboard</title></head><body><script>window.KESTRA_UI_PATH="/ui/"</script></body></html>`, false, ""},
		{"empty", ``, false, ""},
	}
	fp := &KestraUIFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}}
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if !tt.want {
				assert.Nil(t, result)
				return
			}
			require.NotNil(t, result)
			assert.Equal(t, "kestra", result.Technology)
			assert.Equal(t, tt.version, result.Version)
			assert.Contains(t, result.CPEs[0], "kestra:kestra")
		})
	}
}

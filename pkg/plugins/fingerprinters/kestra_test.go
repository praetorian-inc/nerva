package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKestraFingerprinter_Fingerprint(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantNil bool
		version string
		edition string
	}{
		{"full config", `{"version":"1.0.45","edition":"OSS","isTaskRunEnabled":true,"isMultitenancyEnabled":false}`, false, "1.0.45", "OSS"},
		{"enterprise", `{"version":"2.0.0","edition":"ENTERPRISE","isMultitenancyEnabled":true}`, false, "2.0.0", "ENTERPRISE"},
		{"no CPE without valid version", `{"version":"unknown","edition":"OSS","isTaskRunEnabled":true}`, false, "", "OSS"},
		{"version only, no kestra keys", `{"version":"1.3.21","status":"ok"}`, true, "", ""},
		{"generic JSON", `{"name":"some-app","version":"3.0.0","uptime":12345}`, true, "", ""},
		{"non-JSON", `<html><body>Not JSON</body></html>`, true, "", ""},
		{"no version key", `{"isTaskRunEnabled":true}`, true, "", ""},
		{"null kestra keys", `{"version":"1.0.0","isTaskRunEnabled":null}`, true, "", ""},
		{"non-string version", `{"version":{},"isAnonymousEnabled":true}`, true, "", ""},
		{"string-typed kestra key", `{"version":"1.0.0","isAnonymousEnabled":"false"}`, true, "", ""},
		{"generic edition JSON", `{"version":"2.0.0","edition":"Community","name":"nextcloud"}`, true, "", ""},
	}
	fp := &KestraFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: http.Header{}}
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if tt.wantNil {
				assert.Nil(t, result)
				return
			}
			require.NotNil(t, result)
			assert.Equal(t, "kestra", result.Technology)
			assert.Equal(t, tt.version, result.Version)
			if tt.edition != "" {
				assert.Equal(t, tt.edition, result.Metadata["edition"])
			}
			if tt.version != "" {
				require.NotEmpty(t, result.CPEs)
				assert.Contains(t, result.CPEs[0], tt.version)
			} else {
				assert.Empty(t, result.CPEs)
			}
		})
	}
}

func TestKestraFingerprinter_Fingerprint_OversizedBody(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	payload := `{"version":"1.0.0","isTaskRunEnabled":true, "pad":"`
	body := make([]byte, 3*1024*1024)
	copy(body, []byte(payload))
	for i := len(payload); i < len(body)-2; i++ {
		body[i] = ' '
	}
	copy(body[len(body)-2:], []byte(`"}`))
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "body cap should reject before JSON parse")
}

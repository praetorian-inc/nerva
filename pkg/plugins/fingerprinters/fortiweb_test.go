package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFortiWebFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name   string
		status int
		server string
		want   bool
	}{
		{"obfuscated Fortinet header", 200, "xxxxxxxx-xxxxx", true},
		{"403 accepted", 403, "xxxxxxxx-xxxxx", true},
		{"nginx header", 200, "nginx", false},
		{"server error", 500, "xxxxxxxx-xxxxx", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{"Server": {tt.server}}}
			assert.Equal(t, tt.want, (&FortiWebFingerprinter{}).Match(resp))
		})
	}
}

func TestFortiWebFingerprinter_Fingerprint(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Server": {"xxxxxxxx-xxxxx"}}}
	tests := []struct {
		name    string
		body    string
		wantNil bool
	}{
		{"title match", `<html><head><title>FortiWeb Login</title></head></html>`, false},
		{"asset path /fwb/", `<html><body><script src="/fwb/static/app.js"></script></body></html>`, false},
		{"fortiweb-login path", `<html><body><link href="fortiweb-login.css"/></body></html>`, false},
		{"FortiGate page", `<html><head><title>FortiGate Login</title></head></html>`, true},
		{"generic Fortinet", `<html><head><title>Login</title></head><body>ftnt-fortinet-grid</body></html>`, true},
		{"marketing text", `<html><head><title>FortiGate Login</title></head><body>Also supports FortiWeb.</body></html>`, true},
	}
	fp := &FortiWebFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if tt.wantNil {
				assert.Nil(t, result)
			} else {
				require.NotNil(t, result)
				assert.Equal(t, "fortinet-fortiweb", result.Technology)
			}
		})
	}
}

func TestFortiGateFingerprinter_ExcludesFortiWeb(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Server": {"xxxxxxxx-xxxxx"}}}
	result, err := (&FortiGateFingerprinter{}).Fingerprint(resp, []byte(`<html><head><title>FortiWeb Login</title></head></html>`))
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestFortiGateFingerprinter_NotExcludedByMarketingText(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Server": {"xxxxxxxx-xxxxx"}}}
	body := []byte(`<html><head><title>FortiGate Login</title></head><body>Includes FortiWeb, FortiProxy and more.</body></html>`)
	result, err := (&FortiGateFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "fortinet-fortigate", result.Technology)
}

package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFortiProxyFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name   string
		status int
		server string
		want   bool
	}{
		{"obfuscated Fortinet header", 200, "xxxxxxxx-xxxxx", true},
		{"nginx header", 200, "nginx", false},
		{"server error", 500, "xxxxxxxx-xxxxx", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{"Server": {tt.server}}}
			assert.Equal(t, tt.want, (&FortiProxyFingerprinter{}).Match(resp))
		})
	}
}

func TestFortiProxyFingerprinter_Fingerprint(t *testing.T) {
	fortinet := http.Header{"Server": {"xxxxxxxx-xxxxx"}}
	tests := []struct {
		name    string
		header  http.Header
		body    string
		wantNil bool
	}{
		{"title match", fortinet, `<html><head><title>FortiProxy Login</title></head></html>`, false},
		{"asset path /fprx/", fortinet, `<html><body><script src="/fprx/static/app.js"></script></body></html>`, false},
		{"fortiproxy-login path", fortinet, `<html><body><link href="fortiproxy-login.css"/></body></html>`, false},
		{"FortiGate page", fortinet, `<html><head><title>FortiGate Login</title></head><body>/remote/login</body></html>`, true},
		{"generic Fortinet page", fortinet, `<html><head><title>Login</title></head><body>ftnt-fortinet-grid</body></html>`, true},
		{"marketing text only", fortinet, `<html><head><title>FortiGate Login</title></head><body>Also supports FortiProxy.</body></html>`, true},
	}
	fp := &FortiProxyFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: tt.header}
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if tt.wantNil {
				assert.Nil(t, result)
			} else {
				require.NotNil(t, result)
				assert.Equal(t, "fortinet-fortiproxy", result.Technology)
			}
		})
	}
}

func TestFortiGateFingerprinter_ExcludesFortiProxy(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Server": {"xxxxxxxx-xxxxx"}}}
	result, err := (&FortiGateFingerprinter{}).Fingerprint(resp, []byte(`<html><head><title>FortiProxy Login</title></head></html>`))
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestFortiGateFingerprinter_NotExcludedByProxyMarketingText(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Server": {"xxxxxxxx-xxxxx"}}}
	body := []byte(`<html><head><title>FortiGate Login</title></head><body>Includes FortiWeb, FortiProxy and more.</body></html>`)
	result, err := (&FortiGateFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "fortinet-fortigate", result.Technology)
}

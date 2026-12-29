package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCiscoIOSXEFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name   string
		status int
		server string
		want   bool
	}{
		{"cisco-IOS header", 200, "cisco-IOS", true},
		{"nginx header", 200, "nginx", false},
		{"server error", 500, "cisco-IOS", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{"Server": {tt.server}}}
			assert.Equal(t, tt.want, (&CiscoIOSXEFingerprinter{}).Match(resp))
		})
	}
}

func TestCiscoIOSXEFingerprinter_Fingerprint(t *testing.T) {
	tests := []struct {
		name    string
		server  string
		body    string
		wantNil bool
		version string
	}{
		{"IOS XE title + server", "cisco-IOS", `<html><head><title>Cisco IOS XE Web UI</title></head></html>`, false, ""},
		{"version extraction", "cisco-IOS", `<html><head><title>IOS XE Web Device Manager</title></head><body>Cisco IOS XE Version 17.9.4</body></html>`, false, "17.9.4"},
		{"letter suffix", "cisco-IOS", `<html><head><title>IOS XE Web Device Manager</title></head><body>Cisco IOS XE Version 17.9.4a</body></html>`, false, "17.9.4a"},
		{"server only, no title", "cisco-IOS", `<html><body>Some page</body></html>`, true, ""},
		{"classic IOS title", "cisco-IOS", `<html><head><title>Cisco Router</title></head><body>IOS 15.2</body></html>`, true, ""},
		{"wrong server", "nginx", `<html><head><title>Cisco IOS XE Web UI</title></head></html>`, true, ""},
		{"ASA server", "Cisco ASA ASDM/7.18(1)", `<html><head><title>CSCOE Login</title></head></html>`, true, ""},
	}
	fp := &CiscoIOSXEFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: http.Header{"Server": {tt.server}}}
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if tt.wantNil {
				assert.Nil(t, result)
				return
			}
			require.NotNil(t, result)
			assert.Equal(t, "cisco-ios-xe", result.Technology)
			assert.Equal(t, tt.version, result.Version)
		})
	}
}

func TestBuildCiscoIOSXECPE(t *testing.T) {
	assert.Equal(t, "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*", buildCiscoIOSXECPE(""))
	assert.Equal(t, "cpe:2.3:o:cisco:ios_xe:17.9.4:*:*:*:*:*:*:*", buildCiscoIOSXECPE("17.9.4"))
}

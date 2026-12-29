package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApacheAxisFingerprinter_Fingerprint(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	tests := []struct {
		name    string
		body    string
		wantNil bool
		version string
	}{
		{"title + body marker", `<html><head><title>Axis 2 - Home</title></head><body>org.apache.axis2 loaded</body></html>`, false, ""},
		{"version slash", `<html><head><title>Axis 2 - Home</title></head><body>axis2-web — Axis2/1.8.2</body></html>`, false, "1.8.2"},
		{"version space", `<html><head><title>Available services</title></head><body>org.apache.axis2 — Apache Axis2 version: 1.8.2</body></html>`, false, "1.8.2"},
		{"Axis 1 not extracted", `<html><head><title>Axis 2 - Home</title></head><body>axis2-web powered by Axis 1.4</body></html>`, false, ""},
		{"title only rejects", `<html><head><title>Axis 2 - Home</title></head><body>Welcome</body></html>`, true, ""},
		{"body marker only rejects", `<html><head><title>Error</title></head><body>org.apache.axis2.AxisFault</body></html>`, true, ""},
		{"soft-404 rejects", `<html><head><title>Not Found: /axis2/services/listServices</title></head><body>Page not found</body></html>`, true, ""},
		{"generic page", `<html><head><title>Welcome</title></head><body>Some app</body></html>`, true, ""},
	}
	fp := &ApacheAxisFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if tt.wantNil {
				assert.Nil(t, result)
				return
			}
			require.NotNil(t, result)
			assert.Equal(t, "apache-axis2", result.Technology)
			assert.Equal(t, tt.version, result.Version)
			if tt.version != "" {
				require.NotEmpty(t, result.CPEs)
				assert.Contains(t, result.CPEs[0], tt.version)
			} else {
				assert.Empty(t, result.CPEs)
			}
		})
	}
}

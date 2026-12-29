package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApacheAxisFingerprinter_Fingerprint(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		wantNil bool
		version string
	}{
		{"Axis 2 title", 200, `<html><head><title>Axis 2 - Home</title></head><body>Welcome</body></html>`, false, ""},
		{"List Services title", 200, `<html><head><title>List Services</title></head></html>`, false, ""},
		{"Available services title", 200, `<html><head><title>Available services</title></head></html>`, false, ""},
		{"body marker", 200, `<html><body>org.apache.axis2.AxisFault: service not found</body></html>`, false, ""},
		{"version slash format", 200, `<html><head><title>Axis 2 - Home</title></head><body>Axis2/1.8.2</body></html>`, false, "1.8.2"},
		{"version space format", 200, `<html><head><title>Available services</title></head><body>Apache Axis2 version: 1.8.2</body></html>`, false, "1.8.2"},
		{"no CPE without version", 200, `<html><head><title>Axis 2 - Home</title></head><body>Welcome</body></html>`, false, ""},
		{"Axis 1 version not extracted", 200, `<html><head><title>Axis 2 - Home</title></head><body>Powered by Axis 1.4</body></html>`, false, ""},
		{"generic page", 200, `<html><head><title>Welcome</title></head><body>Some app</body></html>`, true, ""},
		{"SOAP without Axis", 200, `<html><body>SOAP service endpoint</body></html>`, true, ""},
		{"404 response", 404, `<html><body>Not Found</body></html>`, true, ""},
	}
	fp := &ApacheAxisFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{}}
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

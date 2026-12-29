package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApacheAxisFingerprinter_Fingerprint_Axis2Title(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><head><title>Axis 2 - Home</title></head><body>Welcome</body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "apache-axis", result.Technology)
}

func TestApacheAxisFingerprinter_Fingerprint_ServiceListTitle(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><head><title>Axis2 - Services</title></head><body></body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
}

func TestApacheAxisFingerprinter_Fingerprint_Axis1Servlet(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><body><h1>Axis HTTP Servlet</h1><p>Some SOAP services here</p></body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
}

func TestApacheAxisFingerprinter_Fingerprint_WithVersion(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><head><title>Axis 2 - Home</title></head><body>Apache-Axis version: 1.8.2</body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "1.8.2", result.Version)
	assert.Contains(t, result.CPEs[0], "apache:axis2:1.8.2")
}

func TestApacheAxisFingerprinter_Fingerprint_NoCPEWithoutVersion(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><head><title>Axis 2 - Home</title></head><body>Welcome</body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Empty(t, result.CPEs, "No version should mean no CPE")
}

func TestApacheAxisFingerprinter_Fingerprint_GenericPage(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><head><title>Welcome</title></head><body>Some app</body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestApacheAxisFingerprinter_Fingerprint_SOAPWithoutAxis(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><body>SOAP service endpoint</body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "Generic SOAP without Axis markers should not match")
}

func TestApacheAxisFingerprinter_Fingerprint_404(t *testing.T) {
	resp := &http.Response{StatusCode: 404, Header: http.Header{}}
	body := []byte(`<html><body>Not Found</body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestApacheAxisFingerprinter_ProbeEndpoint(t *testing.T) {
	assert.Equal(t, "/axis2/services/listServices", (&ApacheAxisFingerprinter{}).ProbeEndpoint())
}

func TestApacheAxisFingerprinter_ProbeAccept(t *testing.T) {
	assert.Equal(t, "text/html", (&ApacheAxisFingerprinter{}).ProbeAccept())
}

func TestBuildApacheAxisCPE(t *testing.T) {
	assert.Equal(t, "cpe:2.3:a:apache:axis2:*:*:*:*:*:*:*:*", buildApacheAxisCPE(""))
	assert.Equal(t, "cpe:2.3:a:apache:axis2:1.8.2:*:*:*:*:*:*:*", buildApacheAxisCPE("1.8.2"))
}

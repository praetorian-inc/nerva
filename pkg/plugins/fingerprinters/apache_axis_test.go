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
	assert.Equal(t, "apache-axis2", result.Technology)
}

func TestApacheAxisFingerprinter_Fingerprint_ListServicesTitle(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><head><title>List Services</title></head><body></body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
}

func TestApacheAxisFingerprinter_Fingerprint_AvailableServicesTitle(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><head><title>Available services</title></head><body></body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
}

func TestApacheAxisFingerprinter_Fingerprint_BodyMarker(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><body>org.apache.axis2.AxisFault: service not found</body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
}

func TestApacheAxisFingerprinter_Fingerprint_VersionSlashFormat(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><head><title>Axis 2 - Home</title></head><body>Axis2/1.8.2</body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "1.8.2", result.Version)
	assert.Contains(t, result.CPEs[0], "apache:axis2:1.8.2")
}

func TestApacheAxisFingerprinter_Fingerprint_VersionSpaceFormat(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><head><title>Available services</title></head><body>Apache Axis2 version: 1.8.2</body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "1.8.2", result.Version)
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

func TestApacheAxisFingerprinter_Fingerprint_Axis1VersionNotExtracted(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><head><title>Axis 2 - Home</title></head><body>Powered by Axis 1.4</body></html>`)
	result, err := (&ApacheAxisFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Empty(t, result.Version, "Axis 1.x version string should not be extracted for Axis2 CPE")
	assert.Empty(t, result.CPEs, "Axis 1.x version should not emit Axis2 CPE")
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

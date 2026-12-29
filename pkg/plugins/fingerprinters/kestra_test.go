package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKestraFingerprinter_Fingerprint_FullConfig(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`{"version":"1.0.45","edition":"OSS","isTaskRunEnabled":true,"isMultitenancyEnabled":false}`)
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "kestra", result.Technology)
	assert.Equal(t, "1.0.45", result.Version)
	assert.Equal(t, "OSS", result.Metadata["edition"])
	assert.Contains(t, result.CPEs[0], "kestra:kestra:1.0.45")
}

func TestKestraFingerprinter_Fingerprint_Enterprise(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`{"version":"2.0.0","edition":"ENTERPRISE","isMultitenancyEnabled":true}`)
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "ENTERPRISE", result.Metadata["edition"])
}

func TestKestraFingerprinter_Fingerprint_VersionOnly(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`{"version":"1.3.21","status":"ok"}`)
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "version without Kestra-specific keys should not match")
}

func TestKestraFingerprinter_Fingerprint_GenericJSON(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`{"name":"some-app","version":"3.0.0","uptime":12345}`)
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "generic JSON with version should not match")
}

func TestKestraFingerprinter_Fingerprint_NonJSON(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`<html><body>Not JSON</body></html>`)
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestKestraFingerprinter_Fingerprint_Non200(t *testing.T) {
	resp := &http.Response{StatusCode: 401, Header: http.Header{}}
	body := []byte(`{"error":"unauthorized"}`)
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestKestraFingerprinter_Fingerprint_NoVersion(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`{"isTaskRunEnabled":true}`)
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "Kestra keys without version should not match")
}

func TestKestraFingerprinter_Fingerprint_NoCPEWithoutVersion(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`{"version":"unknown","edition":"OSS","isTaskRunEnabled":true}`)
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Empty(t, result.CPEs, "invalid version should not emit CPE")
}

func TestKestraFingerprinter_Fingerprint_GenericEditionJSON(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`{"version":"2.0.0","edition":"Community","name":"nextcloud"}`)
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "Generic JSON with version+edition but no Kestra keys should not match")
}

func TestKestraFingerprinter_Fingerprint_NullKestraKeys(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := []byte(`{"version":"1.0.0","isTaskRunEnabled":null}`)
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "Null Kestra-specific keys should not match")
}

func TestKestraFingerprinter_Fingerprint_OversizedBody(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	body := make([]byte, 3*1024*1024)
	copy(body, []byte(`{"version":"1.0.0","isTaskRunEnabled":true}`))
	result, err := (&KestraFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "Body over 2 MiB should be rejected")
}

func TestKestraFingerprinter_ProbeEndpoint(t *testing.T) {
	assert.Equal(t, "/api/v1/configs", (&KestraFingerprinter{}).ProbeEndpoint())
}

func TestBuildKestraCPE(t *testing.T) {
	assert.Equal(t, "cpe:2.3:a:kestra:kestra:*:*:*:*:*:*:*:*", buildKestraCPE(""))
	assert.Equal(t, "cpe:2.3:a:kestra:kestra:1.0.45:*:*:*:*:*:*:*", buildKestraCPE("1.0.45"))
}

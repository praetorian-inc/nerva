package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFortiWebFingerprinter_Match_ObfuscatedServer(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	assert.True(t, (&FortiWebFingerprinter{}).Match(resp))
}

func TestFortiWebFingerprinter_Match_NonFortinetServer(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"nginx"}},
	}
	assert.False(t, (&FortiWebFingerprinter{}).Match(resp))
}

func TestFortiWebFingerprinter_Fingerprint_WithTitle(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><head><title>FortiWeb Login</title></head><body></body></html>`)
	result, err := (&FortiWebFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "fortinet-fortiweb", result.Technology)
	assert.Contains(t, result.CPEs[0], "fortinet:fortiweb")
}

func TestFortiWebFingerprinter_Fingerprint_WithAssetPath(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><body><script src="/fwb/static/app.js"></script></body></html>`)
	result, err := (&FortiWebFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "fortinet-fortiweb", result.Technology)
}

func TestFortiWebFingerprinter_Fingerprint_FortiGateNotFortiWeb(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><head><title>FortiGate Login</title></head><body>/remote/login</body></html>`)
	result, err := (&FortiWebFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "FortiGate body should not match FortiWeb")
}

func TestFortiWebFingerprinter_Fingerprint_NoServerHeader(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"nginx"}},
	}
	body := []byte(`<html><head><title>FortiWeb Login</title></head></html>`)
	result, err := (&FortiWebFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "FortiWeb title without Fortinet server header should not match")
}

func TestFortiWebFingerprinter_Fingerprint_GenericFortinetPage(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><head><title>Login</title></head><body>ftnt-fortinet-grid</body></html>`)
	result, err := (&FortiWebFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "Generic Fortinet page without FortiWeb markers should not match")
}

func TestFortiGateFingerprinter_ExcludesFortiWeb(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><head><title>FortiWeb Login</title></head><body></body></html>`)
	result, err := (&FortiGateFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "FortiGate should not match when FortiWeb title present")
}

func TestFortiGateFingerprinter_NotExcludedByMarketingText(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><head><title>FortiGate Login</title></head><body>Fortinet Security Fabric includes FortiGate, FortiWeb, FortiProxy and more.</body></html>`)
	result, err := (&FortiGateFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result, "FortiGate page mentioning FortiWeb in body text should still match FortiGate")
	assert.Equal(t, "fortinet-fortigate", result.Technology)
}

func TestBuildFortiWebCPE(t *testing.T) {
	assert.Equal(t, "cpe:2.3:a:fortinet:fortiweb:*:*:*:*:*:*:*:*", buildFortiWebCPE(""))
	assert.Equal(t, "cpe:2.3:a:fortinet:fortiweb:7.4.1:*:*:*:*:*:*:*", buildFortiWebCPE("7.4.1"))
}

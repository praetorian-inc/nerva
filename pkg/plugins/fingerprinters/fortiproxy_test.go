package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFortiProxyFingerprinter_Match_ObfuscatedServer(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	assert.True(t, (&FortiProxyFingerprinter{}).Match(resp))
}

func TestFortiProxyFingerprinter_Match_NonFortinetServer(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"nginx"}},
	}
	assert.False(t, (&FortiProxyFingerprinter{}).Match(resp))
}

func TestFortiProxyFingerprinter_Fingerprint_WithTitle(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><head><title>FortiProxy Login</title></head><body></body></html>`)
	result, err := (&FortiProxyFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "fortinet-fortiproxy", result.Technology)
	assert.Contains(t, result.CPEs[0], "fortinet:fortiproxy")
}

func TestFortiProxyFingerprinter_Fingerprint_WithAssetPath(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><body><script src="/fprx/static/app.js"></script></body></html>`)
	result, err := (&FortiProxyFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "fortinet-fortiproxy", result.Technology)
}

func TestFortiProxyFingerprinter_Fingerprint_FortiGateNotProxy(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><head><title>FortiGate Login</title></head><body>/remote/login</body></html>`)
	result, err := (&FortiProxyFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "FortiGate body should not match FortiProxy")
}

func TestFortiProxyFingerprinter_Fingerprint_NoServerHeader(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"squid/5.0"}},
	}
	body := []byte(`<html><head><title>FortiProxy Login</title></head></html>`)
	result, err := (&FortiProxyFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestFortiProxyFingerprinter_Fingerprint_GenericFortinetPage(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><head><title>Login</title></head><body>ftnt-fortinet-grid</body></html>`)
	result, err := (&FortiProxyFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "Generic Fortinet page without FortiProxy markers should not match")
}

func TestFortiGateFingerprinter_ExcludesFortiProxy(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><head><title>FortiProxy Login</title></head><body></body></html>`)
	result, err := (&FortiGateFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "FortiGate should not match when FortiProxy title present")
}

func TestFortiGateFingerprinter_NotExcludedByMarketingText(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"xxxxxxxx-xxxxx"}},
	}
	body := []byte(`<html><head><title>FortiGate Login</title></head><body>Fortinet Security Fabric includes FortiGate, FortiWeb, FortiProxy and more.</body></html>`)
	result, err := (&FortiGateFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result, "FortiGate page mentioning FortiProxy in body text should still match FortiGate")
	assert.Equal(t, "fortinet-fortigate", result.Technology)
}

func TestBuildFortiProxyCPE(t *testing.T) {
	assert.Equal(t, "cpe:2.3:o:fortinet:fortiproxy:*:*:*:*:*:*:*:*", buildFortiProxyCPE(""))
	assert.Equal(t, "cpe:2.3:o:fortinet:fortiproxy:7.4.1:*:*:*:*:*:*:*", buildFortiProxyCPE("7.4.1"))
}

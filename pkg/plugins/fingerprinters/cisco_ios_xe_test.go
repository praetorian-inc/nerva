package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCiscoIOSXEFingerprinter_Match_ServerHeader(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"cisco-IOS"}},
	}
	assert.True(t, (&CiscoIOSXEFingerprinter{}).Match(resp))
}

func TestCiscoIOSXEFingerprinter_Match_NoServerHeader(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"nginx"}},
	}
	assert.False(t, (&CiscoIOSXEFingerprinter{}).Match(resp))
}

func TestCiscoIOSXEFingerprinter_Match_ServerError(t *testing.T) {
	resp := &http.Response{
		StatusCode: 500,
		Header:     http.Header{"Server": {"cisco-IOS"}},
	}
	assert.False(t, (&CiscoIOSXEFingerprinter{}).Match(resp))
}

func TestCiscoIOSXEFingerprinter_Fingerprint_WithTitle(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"cisco-IOS"}},
	}
	body := []byte(`<html><head><title>Cisco IOS XE Web UI</title></head><body></body></html>`)
	result, err := (&CiscoIOSXEFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "cisco-ios-xe", result.Technology)
	assert.Equal(t, "Cisco", result.Metadata["vendor"])
	assert.Contains(t, result.CPEs[0], "cisco:ios_xe")
}

func TestCiscoIOSXEFingerprinter_Fingerprint_WithVersion(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"cisco-IOS"}},
	}
	body := []byte(`<html><head><title>IOS XE Web Device Manager</title></head><body>Cisco IOS XE Version 17.9.4</body></html>`)
	result, err := (&CiscoIOSXEFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "17.9.4", result.Version)
	assert.Contains(t, result.CPEs[0], "17.9.4")
}

func TestCiscoIOSXEFingerprinter_Fingerprint_ServerOnlyNoTitle(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"cisco-IOS"}},
	}
	body := []byte(`<html><body>Some page</body></html>`)
	result, err := (&CiscoIOSXEFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "Server header alone should not match — could be classic IOS")
}

func TestCiscoIOSXEFingerprinter_Fingerprint_ClassicIOS(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"cisco-IOS"}},
	}
	body := []byte(`<html><head><title>Cisco Router</title></head><body>IOS 15.2</body></html>`)
	result, err := (&CiscoIOSXEFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "Classic IOS without IOS XE title should not match")
}

func TestCiscoIOSXEFingerprinter_Fingerprint_VersionWithLetterSuffix(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"cisco-IOS"}},
	}
	body := []byte(`<html><head><title>IOS XE Web Device Manager</title></head><body>Cisco IOS XE Version 17.9.4a</body></html>`)
	result, err := (&CiscoIOSXEFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "17.9.4a", result.Version)
}

func TestCiscoIOSXEFingerprinter_Fingerprint_NoServerHeader(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"nginx"}},
	}
	body := []byte(`<html><head><title>Cisco IOS XE Web UI</title></head></html>`)
	result, err := (&CiscoIOSXEFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "Title alone should not match without Server header")
}

func TestCiscoIOSXEFingerprinter_Fingerprint_RejectsASAServer(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": {"Cisco ASA ASDM/7.18(1)"}},
	}
	body := []byte(`<html><head><title>CSCOE Login</title></head></html>`)
	result, err := (&CiscoIOSXEFingerprinter{}).Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestCiscoIOSXEFingerprinter_ProbeEndpoint(t *testing.T) {
	assert.Equal(t, "/webui", (&CiscoIOSXEFingerprinter{}).ProbeEndpoint())
}

func TestCiscoIOSXEFingerprinter_ProbeAccept(t *testing.T) {
	assert.Equal(t, "text/html", (&CiscoIOSXEFingerprinter{}).ProbeAccept())
}

func TestBuildCiscoIOSXECPE(t *testing.T) {
	assert.Equal(t, "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*", buildCiscoIOSXECPE(""))
	assert.Equal(t, "cpe:2.3:o:cisco:ios_xe:17.9.4:*:*:*:*:*:*:*", buildCiscoIOSXECPE("17.9.4"))
}

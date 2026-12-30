package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	syntheticCiscoISELoginPage     = `<html><head><script>document.title ='Identity Services Engine';</script></head><body></body></html>`
	syntheticCiscoISEForbiddenPage = `<html><head><title>Identity Services Engine</title></head><body>Access denied</body></html>`
)

func fingerprintCiscoISE(t *testing.T, status int, header http.Header, body string) *FingerprintResult {
	t.Helper()
	result, err := (&CiscoISEFingerprinter{}).Fingerprint(&http.Response{StatusCode: status, Header: header}, []byte(body))
	require.NoError(t, err)
	return result
}

func ciscoISEDetection(version, cpeVersion string) *FingerprintResult {
	return &FingerprintResult{
		Technology: "cisco-ise",
		Version:    version,
		CPEs:       []string{"cpe:2.3:a:cisco:identity_services_engine:" + cpeVersion + ":*:*:*:*:*:*:*"},
		Metadata:   map[string]any{"detection_method": "admin_login_page"},
	}
}

func TestCiscoISEFingerprinter_Detects(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"login page with JavaScript title", http.StatusOK, syntheticCiscoISELoginPage},
		{"forbidden page with HTML title", http.StatusForbidden, syntheticCiscoISEForbiddenPage},
		{"double quotes and no spacing", http.StatusOK, `<script>document.title="Identity Services Engine";</script>`},
		{"padded lowercase HTML title", http.StatusOK, "<TITLE>\n  identity services engine\n</TITLE>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, ciscoISEDetection("", "*"), fingerprintCiscoISE(t, tt.status, http.Header{}, tt.body))
		})
	}
}

func TestCiscoISEFingerprinter_Version(t *testing.T) {
	tests := []struct {
		name       string
		header     string
		version    string
		cpeVersion string
	}{
		{"four parts", "3.2.0.542", "3.2.0.542", "3.2.0"},
		{"three parts", "3.4.0", "3.4.0", "3.4.0"},
		{"two parts", "3.4", "", "*"},
		{"CPE injection", "3.2.0.542:*", "", "*"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := http.Header{}
			header.Set("X-ISE-Version", tt.header)
			assert.Equal(t, ciscoISEDetection(tt.version, tt.cpeVersion), fingerprintCiscoISE(t, http.StatusOK, header, syntheticCiscoISELoginPage))
		})
	}
}

func TestCiscoISEFingerprinter_Rejects(t *testing.T) {
	tests := []struct {
		name   string
		status int
		header http.Header
		body   string
	}{
		{"ASA and FTD", http.StatusOK, nil, `<title>SSL VPN Service</title><form action="/+webvpn+/index.html">Cisco Secure Firewall</form>`},
		{"Expressway", http.StatusOK, nil, `<title>Cisco Expressway-E</title><h1>Cisco Expressway</h1>`},
		{"SD-WAN", http.StatusOK, nil, `<title>Cisco Catalyst SD-WAN Manager</title><form action="j_security_check"></form>`},
		{"IOS XE", http.StatusOK, nil, `<title>Cisco IOS XE</title><script>document.title = 'LOGIN';</script>`},
		{"Tomcat forbidden page", http.StatusForbidden, http.Header{"Server": {"Apache-Coyote/1.1"}}, `<title>HTTP Status 403 – Forbidden</title><h3>Apache Tomcat/9.0.71</h3>`},
		{"generic JSP login", http.StatusOK, http.Header{"Set-Cookie": {"JSESSIONID=abc; Path=/admin"}}, `<title>Login</title><form action="/admin/login.jsp"></form>`},
		{"ISE cookie and version without title", http.StatusOK, http.Header{"Set-Cookie": {"APPSESSIONID=abc; Path=/admin"}, "X-Ise-Version": {"3.2.0.542"}}, `<title>Login</title>`},
		{"HTML title containing product name", http.StatusOK, nil, `<title>Identity Services Engine Integration Guide</title>`},
		{"JavaScript title containing product name", http.StatusOK, nil, `<script>document.title = 'Identity Services Engine Integration Guide';</script>`},
		{"prose naming ISE", http.StatusOK, nil, `<title>Docs</title><p>Configure Cisco Identity Services Engine</p>`},
		{"redirect", http.StatusFound, nil, syntheticCiscoISELoginPage},
		{"not found", http.StatusNotFound, nil, syntheticCiscoISELoginPage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Nil(t, fingerprintCiscoISE(t, tt.status, tt.header, tt.body))
		})
	}
}

func TestCiscoISEPortalFingerprinter(t *testing.T) {
	const bundle = `require=(function(){})({"cisco/ise":[function(){}],"cisco/ise/portalSession":[function(){}]});`
	tests := []struct {
		name        string
		status      int
		contentType string
		body        string
		detected    bool
	}{
		{"portal script", http.StatusOK, "application/javascript", bundle, true},
		{"single quotes and no content type", http.StatusOK, "", `define('cisco/ise/portalSession', function(){});`, true},
		{"unrelated script of the same name", http.StatusOK, "application/javascript", `angular.module("guest.app", []);`, false},
		{"longer module name", http.StatusOK, "application/javascript", `require("cisco/ise/portalSessionMock");`, false},
		{"HTML page quoting the module", http.StatusOK, "text/html; charset=utf-8", `<pre>require('cisco/ise/portalSession')</pre>`, false},
		{"not found", http.StatusNotFound, "application/javascript", bundle, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := http.Header{}
			if tt.contentType != "" {
				header.Set("Content-Type", tt.contentType)
			}
			result, err := (&CiscoISEPortalFingerprinter{}).Fingerprint(&http.Response{StatusCode: tt.status, Header: header}, []byte(tt.body))
			require.NoError(t, err)
			if !tt.detected {
				assert.Nil(t, result)
				return
			}
			want := ciscoISEDetection("", "*")
			want.Technology = "cisco-ise-portal"
			want.Metadata = map[string]any{"detection_method": "portal_script"}
			assert.Equal(t, want, result)
		})
	}
}

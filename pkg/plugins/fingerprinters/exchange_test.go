// Copyright 2022 Praetorian Security, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fingerprinters

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExchangeFingerprinter_Name(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	if got := fp.Name(); got != "exchange" {
		t.Errorf("Name() = %q, want %q", got, "exchange")
	}
}

func TestExchangeFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	if got := fp.ProbeEndpoint(); got != "/owa/auth/logon.aspx" {
		t.Errorf("ProbeEndpoint() = %q, want %q", got, "/owa/auth/logon.aspx")
	}
}

func TestExchangeFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name     string
		headers  map[string]string
		want     bool
	}{
		{
			name: "X-OWA-Version present returns true",
			headers: map[string]string{
				"X-OWA-Version": "15.2.1544.11",
			},
			want: true,
		},
		{
			name: "X-FEServer present returns true",
			headers: map[string]string{
				"X-FEServer": "MAIL-SRV01",
			},
			want: true,
		},
		{
			name: "IIS with /owa/ redirect alone returns false",
			headers: map[string]string{
				"Server":   "Microsoft-IIS/10.0",
				"Location": "https://mail.example.com/owa/",
			},
			want: false,
		},
		{
			name: "IIS with X-AspNet-Version returns false",
			headers: map[string]string{
				"Server":           "Microsoft-IIS/10.0",
				"X-AspNet-Version": "4.0.30319",
			},
			want: false,
		},
		{
			name: "Plain IIS without Exchange indicators returns false",
			headers: map[string]string{
				"Server": "Microsoft-IIS/10.0",
			},
			want: false,
		},
		{
			name: "nginx returns false",
			headers: map[string]string{
				"Server": "nginx/1.18.0",
			},
			want: false,
		},
		{
			name: "No headers returns false",
			headers: map[string]string{},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ExchangeFingerprinter{}
			resp := &http.Response{
				Header: make(http.Header),
			}
			for k, v := range tt.headers {
				resp.Header.Set(k, v)
			}

			if got := fp.Match(resp); got != tt.want {
				t.Errorf("Match() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestExchangeFingerprinter_Fingerprint_Valid(t *testing.T) {
	tests := []struct {
		name             string
		headers          map[string]string
		wantVersion      string
		wantFEServer     string
		wantIISVersion   string
		wantASPNET       string
		wantEdition      string
		wantSource       string
	}{
		{
			name: "Full Exchange 2019 response (15.2.1544.11)",
			headers: map[string]string{
				"X-OWA-Version":    "15.2.1544.11",
				"X-FEServer":       "MAIL-SRV01",
				"Server":           "Microsoft-IIS/10.0",
				"X-AspNet-Version": "4.0.30319",
			},
			wantVersion:    "15.2.1544.11",
			wantFEServer:   "MAIL-SRV01",
			wantIISVersion: "Microsoft-IIS/10.0",
			wantASPNET:     "4.0.30319",
			wantEdition:    "Exchange Server 2019",
			wantSource:     "header",
		},
		{
			name: "Exchange 2016 response (15.1.2507.6)",
			headers: map[string]string{
				"X-OWA-Version": "15.1.2507.6",
				"X-FEServer":    "EX2016-01",
			},
			wantVersion:  "15.1.2507.6",
			wantFEServer: "EX2016-01",
			wantEdition:  "Exchange Server 2016",
			wantSource:   "header",
		},
		{
			name: "Exchange 2013 response (15.0.1497.2)",
			headers: map[string]string{
				"X-OWA-Version": "15.0.1497.2",
			},
			wantVersion: "15.0.1497.2",
			wantEdition: "Exchange Server 2013",
			wantSource:  "header",
		},
		{
			name: "Minimal Exchange response (version only)",
			headers: map[string]string{
				"X-OWA-Version": "15.2.1118.7",
			},
			wantVersion: "15.2.1118.7",
			wantEdition: "Exchange Server 2019",
			wantSource:  "header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ExchangeFingerprinter{}
			resp := &http.Response{
				Header: make(http.Header),
			}
			for k, v := range tt.headers {
				resp.Header.Set(k, v)
			}

			result, err := fp.Fingerprint(resp, []byte{})
			if err != nil {
				t.Fatalf("Fingerprint() error = %v", err)
			}
			if result == nil {
				t.Fatal("Fingerprint() returned nil result")
			}

			if result.Technology != "exchange_server" {
				t.Errorf("Technology = %q, want %q", result.Technology, "exchange_server")
			}
			if result.Version != tt.wantVersion {
				t.Errorf("Version = %q, want %q", result.Version, tt.wantVersion)
			}

			// Check metadata
			if tt.wantFEServer != "" {
				if feServer, ok := result.Metadata["fe_server"].(string); !ok || feServer != tt.wantFEServer {
					t.Errorf("Metadata[fe_server] = %v, want %v", feServer, tt.wantFEServer)
				}
			}
			if tt.wantIISVersion != "" {
				if iis, ok := result.Metadata["iis_version"].(string); !ok || iis != tt.wantIISVersion {
					t.Errorf("Metadata[iis_version] = %v, want %v", iis, tt.wantIISVersion)
				}
			}
			if tt.wantASPNET != "" {
				if aspnet, ok := result.Metadata["aspnet_version"].(string); !ok || aspnet != tt.wantASPNET {
					t.Errorf("Metadata[aspnet_version] = %v, want %v", aspnet, tt.wantASPNET)
				}
			}
			if tt.wantEdition != "" {
				if edition, ok := result.Metadata["exchange_edition"].(string); !ok || edition != tt.wantEdition {
					t.Errorf("Metadata[exchange_edition] = %v, want %v", edition, tt.wantEdition)
				}
			}

			if src, _ := result.Metadata["version_source"].(string); src != tt.wantSource {
				t.Errorf("Metadata[version_source] = %q, want %q", src, tt.wantSource)
			}

			// Check CPE
			if len(result.CPEs) == 0 {
				t.Error("Expected at least one CPE")
			}
			expectedCPE := "cpe:2.3:a:microsoft:exchange_server:" + tt.wantVersion + ":*:*:*:*:*:*:*"
			if result.CPEs[0] != expectedCPE {
				t.Errorf("CPE = %q, want %q", result.CPEs[0], expectedCPE)
			}
		})
	}
}

func TestExchangeFingerprinter_Fingerprint_Invalid(t *testing.T) {
	tests := []struct {
		name             string
		headers          map[string]string
		wantVersion      string
		wantNonNilResult bool
	}{
		{
			name: "Version with CPE injection attempt returns result with empty version",
			headers: map[string]string{
				"X-OWA-Version": "15.2.0:*:*:*:*:*:*:*",
			},
			wantVersion:      "",
			wantNonNilResult: true,
		},
		{
			name: "Malformed version returns result with empty version",
			headers: map[string]string{
				"X-OWA-Version": "invalid.version",
			},
			wantVersion:      "",
			wantNonNilResult: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ExchangeFingerprinter{}
			resp := &http.Response{
				Header: make(http.Header),
			}
			for k, v := range tt.headers {
				resp.Header.Set(k, v)
			}

			result, err := fp.Fingerprint(resp, []byte{})
			if err != nil {
				t.Fatalf("Fingerprint() unexpected error = %v", err)
			}

			if tt.wantNonNilResult && result == nil {
				t.Error("Fingerprint() returned nil, want non-nil result")
			}

			if result != nil {
				if result.Technology != "exchange_server" {
					t.Errorf("Technology = %q, want %q", result.Technology, "exchange_server")
				}
				if result.Version != tt.wantVersion {
					t.Errorf("Version = %q, want %q", result.Version, tt.wantVersion)
				}
				// With empty/invalid version, CPE should use wildcard
				expectedCPE := "cpe:2.3:a:microsoft:exchange_server:*:*:*:*:*:*:*:*"
				if len(result.CPEs) == 0 || result.CPEs[0] != expectedCPE {
					t.Errorf("CPE = %v, want %q", result.CPEs, expectedCPE)
				}
			}
		})
	}
}

func TestBuildExchangeCPE(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    string
	}{
		{
			name:    "With version",
			version: "15.2.1544.11",
			want:    "cpe:2.3:a:microsoft:exchange_server:15.2.1544.11:*:*:*:*:*:*:*",
		},
		{
			name:    "Empty version",
			version: "",
			want:    "cpe:2.3:a:microsoft:exchange_server:*:*:*:*:*:*:*:*",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := buildExchangeCPE(tt.version); got != tt.want {
				t.Errorf("buildExchangeCPE() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMapExchangeEdition(t *testing.T) {
	tests := []struct {
		name       string
		owaVersion string
		want       string
	}{
		{
			name:       "Exchange 2019 (15.2.x)",
			owaVersion: "15.2.1544.11",
			want:       "Exchange Server 2019",
		},
		{
			name:       "Exchange 2016 (15.1.x)",
			owaVersion: "15.1.2507.6",
			want:       "Exchange Server 2016",
		},
		{
			name:       "Exchange 2013 (15.0.x)",
			owaVersion: "15.0.1497.2",
			want:       "Exchange Server 2013",
		},
		{
			name:       "Exchange 2010 (14.3.x)",
			owaVersion: "14.3.123.4",
			want:       "Exchange Server 2010",
		},
		{
			name:       "Exchange 2010 (14.0.x)",
			owaVersion: "14.0.639.21",
			want:       "Exchange Server 2010",
		},
		{
			name:       "Exchange 2007 (8.3.x)",
			owaVersion: "8.3.83.6",
			want:       "Exchange Server 2007",
		},
		{
			name:       "Unknown version",
			owaVersion: "16.0.1000.0",
			want:       "",
		},
		{
			name:       "Malformed version",
			owaVersion: "invalid",
			want:       "",
		},
		{
			name:       "Empty version",
			owaVersion: "",
			want:       "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mapExchangeEdition(tt.owaVersion); got != tt.want {
				t.Errorf("mapExchangeEdition() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExchangeFingerprinter_Integration(t *testing.T) {
	fp := &ExchangeFingerprinter{}

	// Create a valid Exchange response
	resp := &http.Response{
		Header: make(http.Header),
	}
	resp.Header.Set("X-OWA-Version", "15.2.1544.11")
	resp.Header.Set("X-FEServer", "MAIL-SRV01")
	resp.Header.Set("Server", "Microsoft-IIS/10.0")

	require.True(t, fp.Match(resp))
	result, err := fp.Fingerprint(resp, []byte{})
	require.NoError(t, err)
	require.NotNil(t, result)
	if result.Version != "15.2.1544.11" {
		t.Errorf("Version = %q, want %q", result.Version, "15.2.1544.11")
	}
	if edition, ok := result.Metadata["exchange_edition"].(string); !ok || edition != "Exchange Server 2019" {
		t.Errorf("exchange_edition = %v, want %v", edition, "Exchange Server 2019")
	}
}

func TestExchangeFingerprinter_Fingerprint_NoVersionHeader(t *testing.T) {
	// Test the scenario where Match() succeeds via X-FEServer, but X-OWA-Version is absent
	// This is the bug reported for 173.209.208.128:443 which returns:
	// - Server: Microsoft-IIS/10.0
	// - X-FEServer: DA1P-ITS-EXH001
	// - Location: https://173.209.208.128/owa/
	// But NO X-OWA-Version header
	tests := []struct {
		name             string
		headers          map[string]string
		wantNonNil       bool
		wantTechnology   string
		wantVersion      string
		wantFEServer     string
		wantIISVersion   string
	}{
		{
			name: "X-FEServer without X-OWA-Version should still return result",
			headers: map[string]string{
				"X-FEServer": "DA1P-ITS-EXH001",
				"Server":     "Microsoft-IIS/10.0",
				"Location":   "https://173.209.208.128/owa/",
			},
			wantNonNil:     true,
			wantTechnology: "exchange_server",
			wantVersion:    "",
			wantFEServer:   "DA1P-ITS-EXH001",
			wantIISVersion: "Microsoft-IIS/10.0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ExchangeFingerprinter{}
			resp := &http.Response{
				Header: make(http.Header),
			}
			for k, v := range tt.headers {
				resp.Header.Set(k, v)
			}

			// First verify that Match() succeeds
			if !fp.Match(resp) {
				t.Fatal("Match() should return true for this test case")
			}

			// Now test Fingerprint()
			result, err := fp.Fingerprint(resp, []byte{})
			if err != nil {
				t.Fatalf("Fingerprint() unexpected error = %v", err)
			}

			if tt.wantNonNil && result == nil {
				t.Fatal("Fingerprint() returned nil result, expected non-nil when Match() succeeds")
			}

			if result != nil {
				if result.Technology != tt.wantTechnology {
					t.Errorf("Technology = %q, want %q", result.Technology, tt.wantTechnology)
				}
				if result.Version != tt.wantVersion {
					t.Errorf("Version = %q, want %q", result.Version, tt.wantVersion)
				}

				// Check metadata
				if tt.wantFEServer != "" {
					if feServer, ok := result.Metadata["fe_server"].(string); !ok || feServer != tt.wantFEServer {
						t.Errorf("Metadata[fe_server] = %v, want %v", feServer, tt.wantFEServer)
					}
				}
				if tt.wantIISVersion != "" {
					if iis, ok := result.Metadata["iis_version"].(string); !ok || iis != tt.wantIISVersion {
						t.Errorf("Metadata[iis_version] = %v, want %v", iis, tt.wantIISVersion)
					}
				}

				// Check CPE with wildcard version
				if len(result.CPEs) == 0 {
					t.Error("Expected at least one CPE")
				}
				expectedCPE := "cpe:2.3:a:microsoft:exchange_server:*:*:*:*:*:*:*:*"
				if result.CPEs[0] != expectedCPE {
					t.Errorf("CPE = %q, want %q", result.CPEs[0], expectedCPE)
				}
			}
		})
	}
}

// TestExchangeFingerprinter_Match_LogonPage covers the logon-page pre-filter:
// IIS-served HTML with no Exchange-specific headers must pass Match so the body
// can be inspected for versioned asset paths. A non-200 page must not.
func TestExchangeFingerprinter_Match_LogonPage(t *testing.T) {
	fp := &ExchangeFingerprinter{}

	resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
	resp.Header.Set("Server", "Microsoft-IIS/7.5")
	resp.Header.Set("Content-Type", "text/html; charset=utf-8")
	if !fp.Match(resp) {
		t.Error("Match() = false for IIS HTML logon page, want true")
	}

	resp404 := &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header)}
	resp404.Header.Set("Server", "Microsoft-IIS/7.5")
	resp404.Header.Set("Content-Type", "text/html")
	if fp.Match(resp404) {
		t.Error("Match() = true for IIS 404, want false")
	}

	if fp.Match(nil) {
		t.Error("Match(nil) = true, want false")
	}
}

// TestExchangeFingerprinter_Fingerprint_LogonPageBuild covers deployments that
// omit X-OWA-Version: the build is read from the versioned asset path the logon
// page references (e.g. /owa/auth/15.1.1979/themes/resources/favicon.ico).
func TestExchangeFingerprinter_Fingerprint_LogonPageBuild(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	body := []byte(`<html><head><title>Outlook</title>
<link rel="shortcut icon" href="/owa/auth/15.1.1979/themes/resources/favicon.ico" />
</head><body><form action="/owa/auth.owa" method="POST" name="logonForm"></form></body></html>`)
	resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
	resp.Header.Set("Server", "Microsoft-IIS/7.5")
	resp.Header.Set("Content-Type", "text/html; charset=utf-8")

	result, err := fp.Fingerprint(resp, body)
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil for OWA logon page")
	}
	if result.Version != "15.1.1979" {
		t.Errorf("Version = %q, want %q", result.Version, "15.1.1979")
	}
	expectedCPE := "cpe:2.3:a:microsoft:exchange_server:15.1.1979:*:*:*:*:*:*:*"
	if len(result.CPEs) == 0 || result.CPEs[0] != expectedCPE {
		t.Errorf("CPE = %v, want %q", result.CPEs, expectedCPE)
	}
	if edition, _ := result.Metadata["exchange_edition"].(string); edition != "Exchange Server 2016" {
		t.Errorf("Metadata[exchange_edition] = %q, want %q", edition, "Exchange Server 2016")
	}
	if src, _ := result.Metadata["version_source"].(string); src != "logon_page" {
		t.Errorf("Metadata[version_source] = %q, want %q", src, "logon_page")
	}
}

// TestExchangeFingerprinter_Fingerprint_LogonMarkers covers theme-stripped
// logon pages that reference no versioned asset path: each marker alternative
// alone is enough for detection, the version stays wildcard, and the detection
// path is recorded as detection_method (not version_source).
func TestExchangeFingerprinter_Fingerprint_LogonMarkers(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"owa auth.owa form action", `<form action="/owa/auth.owa" method="POST" name="logonForm">`},
		{"owalgn class", `<div class="owaLgnBdy">`},
		{"Outlook Web App title", `<title>Outlook Web App</title>`},
		{"Exchange Logon heading", `<h1>Exchange Logon</h1>`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ExchangeFingerprinter{}
			resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
			resp.Header.Set("Server", "Microsoft-IIS/10.0")
			resp.Header.Set("Content-Type", "text/html")

			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			require.NotNil(t, result)
			if result.Technology != "exchange_server" {
				t.Errorf("Technology = %q, want %q", result.Technology, "exchange_server")
			}
			if result.Version != "" {
				t.Errorf("Version = %q, want empty", result.Version)
			}
			if len(result.CPEs) == 0 || result.CPEs[0] != "cpe:2.3:a:microsoft:exchange_server:*:*:*:*:*:*:*:*" {
				t.Errorf("CPE = %v, want wildcard version", result.CPEs)
			}
			if method, _ := result.Metadata["detection_method"].(string); method != "logon_markers" {
				t.Errorf("Metadata[detection_method] = %q, want %q", method, "logon_markers")
			}
			if _, ok := result.Metadata["version_source"]; ok {
				t.Errorf("Metadata[version_source] = %v, want absent (no version)", result.Metadata["version_source"])
			}
		})
	}
}

// TestExchangeFingerprinter_Fingerprint_LogonMarkersNegative ensures near-miss
// markup on an IIS page is not mistaken for OWA.
func TestExchangeFingerprinter_Fingerprint_LogonMarkersNegative(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"Outlook without web app", `<p>Outlook</p>`},
		{"generic logonForm", `<form name="logonForm" action="/login">`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ExchangeFingerprinter{}
			resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
			resp.Header.Set("Server", "Microsoft-IIS/10.0")
			resp.Header.Set("Content-Type", "text/html")

			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if result != nil {
				t.Errorf("Fingerprint() = %+v, want nil", result)
			}
		})
	}
}

// TestExchangeFingerprinter_Fingerprint_HeaderEvidenceBodyVersion covers a
// header that proves Exchange but supplies no usable version: the build comes
// from the logon page asset path.
func TestExchangeFingerprinter_Fingerprint_HeaderEvidenceBodyVersion(t *testing.T) {
	tests := []struct {
		name         string
		header       string
		value        string
		wantFEServer string
	}{
		{"X-FEServer without X-OWA-Version", "X-FEServer", "MAIL01", "MAIL01"},
		{"invalid X-OWA-Version", "X-OWA-Version", "not-a-version", ""},
	}

	body := []byte(`<link href="/owa/auth/15.1.1979/themes/resources/favicon.ico">`)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ExchangeFingerprinter{}
			resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
			resp.Header.Set("Server", "Microsoft-IIS/10.0")
			resp.Header.Set("Content-Type", "text/html")
			resp.Header.Set(tt.header, tt.value)

			result, err := fp.Fingerprint(resp, body)
			require.NoError(t, err)
			require.NotNil(t, result)
			if result.Version != "15.1.1979" {
				t.Errorf("Version = %q, want %q", result.Version, "15.1.1979")
			}
			if src, _ := result.Metadata["version_source"].(string); src != "logon_page" {
				t.Errorf("Metadata[version_source] = %q, want %q", src, "logon_page")
			}
			if tt.wantFEServer != "" {
				if fe, _ := result.Metadata["fe_server"].(string); fe != tt.wantFEServer {
					t.Errorf("Metadata[fe_server] = %q, want %q", fe, tt.wantFEServer)
				}
			}
		})
	}
}

// TestExchangeFingerprinter_Fingerprint_NonExchangeIIS ensures the broadened
// Match does not turn every IIS page into an Exchange finding.
func TestExchangeFingerprinter_Fingerprint_NonExchangeIIS(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	body := []byte(`<html><body><h1>IIS Windows Server</h1></body></html>`)
	resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
	resp.Header.Set("Server", "Microsoft-IIS/10.0")
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, body)
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result != nil {
		t.Fatalf("Fingerprint() = %+v, want nil for non-Exchange IIS page", result)
	}
}

// TestExchangeFingerprinter_IISWithAspNetOnly_NotExchange covers the case that
// used to be evidence: IIS plus X-AspNet-Version with no Exchange signal.
func TestExchangeFingerprinter_IISWithAspNetOnly_NotExchange(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
	resp.Header.Set("Server", "Microsoft-IIS/10.0")
	resp.Header.Set("X-AspNet-Version", "4.0.30319")

	// A 200 with no Content-Type passes the Match pre-filter, but a non-Exchange
	// body must still yield no result.
	if !fp.Match(resp) {
		t.Error("Match() = false for 200 IIS response, want true (pre-filter)")
	}
	result, err := fp.Fingerprint(resp, []byte("<html><body>Welcome</body></html>"))
	require.NoError(t, err)
	if result != nil {
		t.Errorf("Fingerprint() = %+v, want nil", result)
	}
}

// TestExchangeFingerprinter_IIS404WithAspNet_NotExchange is the regression for
// ASP.NET sending X-AspNet-Version on a 404 for a path that does not exist.
func TestExchangeFingerprinter_IIS404WithAspNet_NotExchange(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	resp := &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header)}
	resp.Header.Set("Server", "Microsoft-IIS/10.0")
	resp.Header.Set("X-AspNet-Version", "4.0.30319")

	if fp.Match(resp) {
		t.Error("Match() = true for IIS 404 with X-AspNet-Version, want false")
	}
	result, err := fp.Fingerprint(resp, []byte("<html>Not Found</html>"))
	require.NoError(t, err)
	if result != nil {
		t.Errorf("Fingerprint() = %+v, want nil", result)
	}
}

// TestExchangeFingerprinter_Fingerprint_Non200BodyIgnored ensures a 404 that
// echoes versioned asset paths and logon markers is not treated as Exchange.
func TestExchangeFingerprinter_Fingerprint_Non200BodyIgnored(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	body := []byte(`<html><link href="/owa/auth/15.1.1979/themes/resources/favicon.ico" />
<form action="/owa/auth.owa" method="POST" name="logonForm"></form></html>`)
	resp := &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header)}
	resp.Header.Set("Server", "Microsoft-IIS/10.0")
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	if result != nil {
		t.Errorf("Fingerprint() = %+v, want nil for 404 body", result)
	}
}

// TestExchangeFingerprinter_Fingerprint_Exchange2010LogonPage covers the
// Exchange 2010 asset path, which has no auth/ segment.
func TestExchangeFingerprinter_Fingerprint_Exchange2010LogonPage(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	body := []byte(`<html><head><link href="/owa/14.3.123.4/themes/resources/favicon.ico"></head></html>`)
	resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
	resp.Header.Set("Server", "Microsoft-IIS/7.5")
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	if result.Version != "14.3.123.4" {
		t.Errorf("Version = %q, want %q", result.Version, "14.3.123.4")
	}
	if edition, _ := result.Metadata["exchange_edition"].(string); edition != "Exchange Server 2010" {
		t.Errorf("Metadata[exchange_edition] = %q, want %q", edition, "Exchange Server 2010")
	}
	expectedCPE := "cpe:2.3:a:microsoft:exchange_server:14.3.123.4:*:*:*:*:*:*:*"
	if len(result.CPEs) == 0 || result.CPEs[0] != expectedCPE {
		t.Errorf("CPE = %v, want %q", result.CPEs, expectedCPE)
	}
	if src, _ := result.Metadata["version_source"].(string); src != "logon_page" {
		t.Errorf("Metadata[version_source] = %q, want %q", src, "logon_page")
	}
}

// TestExchangeFingerprinter_Fingerprint_Exchange2007LogonPage covers the
// Exchange 2007 asset path (8.x build numbers).
func TestExchangeFingerprinter_Fingerprint_Exchange2007LogonPage(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	body := []byte(`<link href="/owa/8.3.83.6/themes/base/favicon.ico">`)
	resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
	resp.Header.Set("Server", "Microsoft-IIS/7.5")
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	if result.Version != "8.3.83.6" {
		t.Errorf("Version = %q, want %q", result.Version, "8.3.83.6")
	}
	if edition, _ := result.Metadata["exchange_edition"].(string); edition != "Exchange Server 2007" {
		t.Errorf("Metadata[exchange_edition] = %q, want %q", edition, "Exchange Server 2007")
	}
	if src, _ := result.Metadata["version_source"].(string); src != "logon_page" {
		t.Errorf("Metadata[version_source] = %q, want %q", src, "logon_page")
	}
}

// TestExchangeFingerprinters_Registered checks the probe is registered with its
// endpoint . GetProbeEndpoints only
// reads the registry, so no global state is modified.
func TestExchangeFingerprinters_Registered(t *testing.T) {
	endpoints := GetProbeEndpoints()
	require.Equal(t, "/owa/auth/logon.aspx", endpoints["exchange"])
}

// TestExchangeFingerprinter_IISOwaRedirect_NotExchange covers redirects that
// merely mention /owa/ in Location: IIS plus such a Location is not evidence.
func TestExchangeFingerprinter_IISOwaRedirect_NotExchange(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		headers map[string]string
	}{
		{
			name:   "HTTP to HTTPS redirect to OWA logon",
			status: http.StatusMovedPermanently,
			headers: map[string]string{
				"Server":   "Microsoft-IIS/10.0",
				"Location": "https://host.example/owa/auth/logon.aspx",
			},
		},
		{
			name:   "customErrors redirect carrying OWA path",
			status: http.StatusFound,
			headers: map[string]string{
				"Server":           "Microsoft-IIS/10.0",
				"X-AspNet-Version": "4.0.30319",
				"Location":         "/Error.aspx?aspxerrorpath=/owa/auth/logon.aspx",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ExchangeFingerprinter{}
			resp := &http.Response{StatusCode: tt.status, Header: make(http.Header)}
			for k, v := range tt.headers {
				resp.Header.Set(k, v)
			}

			if fp.Match(resp) {
				t.Error("Match() = true, want false")
			}
			result, err := fp.Fingerprint(resp, []byte{})
			require.NoError(t, err)
			if result != nil {
				t.Errorf("Fingerprint() = %+v, want nil", result)
			}
		})
	}
}

// TestExchangeFingerprinter_Fingerprint_GenericLogonForm ensures a generic
// login page with id="logonForm" is not mistaken for OWA.
func TestExchangeFingerprinter_Fingerprint_GenericLogonForm(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	body := []byte(`<form id="logonForm" action="/login" method="post">`)
	resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
	resp.Header.Set("Server", "Microsoft-IIS/10.0")
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	if result != nil {
		t.Errorf("Fingerprint() = %+v, want nil for generic login form", result)
	}
}

// TestExchangeFingerprinter_Match_NoServerHeader covers fronted deployments
// (proxy/WAF) that strip the Server header: the versioned asset path alone
// is enough.
func TestExchangeFingerprinter_Match_NoServerHeader(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	body := []byte(`<link rel="shortcut icon" href="/owa/auth/15.1.1979/themes/resources/favicon.ico" />`)
	resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "text/html")

	if !fp.Match(resp) {
		t.Fatal("Match() = false for 200 text/html without Server header, want true")
	}
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	if result.Version != "15.1.1979" {
		t.Errorf("Version = %q, want %q", result.Version, "15.1.1979")
	}
	if src, _ := result.Metadata["version_source"].(string); src != "logon_page" {
		t.Errorf("Metadata[version_source] = %q, want %q", src, "logon_page")
	}
}

func TestExchangeFingerprinter_ProbeAccept(t *testing.T) {
	fp := &ExchangeFingerprinter{}
	if got := fp.ProbeAccept(); got != "text/html" {
		t.Errorf("ProbeAccept() = %q, want %q", got, "text/html")
	}
}

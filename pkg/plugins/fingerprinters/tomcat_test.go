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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Style element of the error page of Tomcat 8.5.100, 9.0.98, 10.1.34 and 11.0.2
const tomcatStyle9098 = `body {font-family:Tahoma,Arial,sans-serif;} h1, h2, h3, b {color:white;background-color:#525D76;} h1 {font-size:22px;} h2 {font-size:16px;} h3 {font-size:14px;} p {font-size:12px;} a {color:black;} .line {height:1px;background-color:#525D76;border:none;}`

// Shortened copy of the 400 page a real Tomcat 9.0.98 returns for an illegal request target
const tomcatErrorPage9098 = `<!doctype html><html lang="en"><head><title>HTTP Status 400 – Bad Request</title><style type="text/css">` + tomcatStyle9098 + `</style></head><body><h1>HTTP Status 400 – Bad Request</h1>
<p><b>Message</b> Invalid character found in the request target [&#47;?a=[ ]. The valid characters are defined in RFC 7230 and RFC 3986</p>
<p><b>Note</b> The full stack trace of the root cause is available in the server logs.</p><hr class="line" /><h3>Apache Tomcat/9.0.98</h3></body></html>`

// Shortened copy of the 404 page of Tomcat 8.5.35 and 9.0.1 with server info hidden
const tomcatErrorPage901 = `<!doctype html><html lang="en"><head><title>HTTP Status 404 – Not Found</title><style type="text/css">h1 {font-family:Tahoma,Arial,sans-serif;color:white;background-color:#525D76;font-size:22px;} h2 {font-family:Tahoma,Arial,sans-serif;color:white;background-color:#525D76;font-size:16px;}</style></head><body><h1>HTTP Status 404 – Not Found</h1></body></html>`

// Shortened copies of the manager's own pages (webapps/manager/WEB-INF/jsp/401.jsp and 403.jsp)
const (
	tomcatManager401 = `<html><head><title>401 Unauthorized</title></head>
<body><h1>401 Unauthorized</h1>
<p>You are not authorized to view this page. If you have not changed
any configuration files, please examine the file
<tt>conf/tomcat-users.xml</tt> in your installation.</p></body></html>`
	tomcatManager403 = `<html><head><title>403 Access Denied</title></head>
<body><h1>403 Access Denied</h1>
<p>By default the Manager is only accessible from a browser running on the
same machine as Tomcat.</p>
<p>If you have not changed
any configuration files, please examine the file
<tt>conf/tomcat-users.xml</tt> in your installation.</p></body></html>`
)

func TestTomcatErrorPageProbes(t *testing.T) {
	const footer = "<h3>Apache Tomcat/9.0.98</h3>"
	withFooter := func(text string) string {
		return strings.Replace(tomcatErrorPage9098, footer, "<h3>"+text+"</h3>", 1)
	}
	hidden := strings.Replace(tomcatErrorPage9098, `<hr class="line" />`+footer, "", 1)
	localised := strings.NewReplacer(`lang="en"`, `lang="es"`, "HTTP Status 400 – Bad Request", "Estado HTTP 400 – Petición incorrecta").Replace(hidden)
	const (
		html     = "text/html;charset=utf-8"
		cpe9098  = "cpe:2.3:a:apache:tomcat:9.0.98:*:*:*:*:*:*:*"
		cpe10163 = "cpe:2.3:a:apache:tomcat:10.1.63:*:*:*:*:*:*:*"
		wildcard = "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*"
	)
	errorPage := &TomcatErrorPageFingerprinter{}
	manager := &TomcatManagerFingerprinter{}

	// A row with no cpe expects no detection.
	tests := []struct {
		name         string
		probe        HTTPFingerprinter
		status       int
		contentType  string
		body         string
		version      string
		cpe          string
		distribution string
	}{
		{name: "real 9.0.98 page", probe: errorPage, status: 400, contentType: html, body: tomcatErrorPage9098, version: "9.0.98", cpe: cpe9098},
		{name: "no content type", probe: errorPage, status: 400, body: tomcatErrorPage9098, version: "9.0.98", cpe: cpe9098},
		{name: "milestone", probe: errorPage, status: 400, contentType: html, body: withFooter("Apache Tomcat/11.0.0-M20"), version: "11.0.0-M20", cpe: "cpe:2.3:a:apache:tomcat:11.0.0:milestone20:*:*:*:*:*:*"},
		{name: "release candidate", probe: errorPage, status: 400, contentType: html, body: withFooter("Apache Tomcat/8.0.0-RC1"), version: "8.0.0-RC1", cpe: "cpe:2.3:a:apache:tomcat:8.0.0:rc1:*:*:*:*:*:*"},
		{name: "dot-form milestone", probe: errorPage, status: 400, contentType: html, body: withFooter("Apache Tomcat/9.0.0.M27"), version: "9.0.0.M27", cpe: "cpe:2.3:a:apache:tomcat:9.0.0:milestone27:*:*:*:*:*:*"},
		{name: "404 from early releases", probe: errorPage, status: 404, contentType: html, body: tomcatErrorPage9098, version: "9.0.98", cpe: cpe9098},
		{name: "distribution suffix", probe: errorPage, status: 400, contentType: html, body: withFooter("Apache Tomcat/10.1.63 (Ubuntu)") + "\n", version: "10.1.63", cpe: cpe10163, distribution: "Ubuntu"},
		{name: "overlong suffix", probe: errorPage, status: 400, contentType: html, body: withFooter("Apache Tomcat/10.1.63 (" + strings.Repeat("a", 33) + ")"), version: "10.1.63", cpe: cpe10163},
		{name: "odd suffix", probe: errorPage, status: 400, contentType: html, body: withFooter("Apache Tomcat/10.1.63 (Ubuntu:*)"), version: "10.1.63", cpe: cpe10163},
		{name: "TomEE", probe: errorPage, status: 400, contentType: html, body: withFooter("Apache Tomcat (TomEE)/9.0.82 (8.0.16)"), version: "9.0.82", cpe: "cpe:2.3:a:apache:tomcat:9.0.82:*:*:*:*:*:*:*"},
		{name: "Red Hat build", probe: errorPage, status: 400, contentType: html, body: withFooter("Apache Tomcat/9.0.87.redhat-00003"), version: "9.0.87", cpe: "cpe:2.3:a:apache:tomcat:9.0.87:*:*:*:*:*:*:*"},

		{name: "server info hidden", probe: errorPage, status: 400, contentType: html, body: hidden, cpe: wildcard},
		{name: "footer text replaced", probe: errorPage, status: 400, contentType: html, body: withFooter("Hidden"), cpe: wildcard},
		{name: "localised page", probe: errorPage, status: 400, contentType: html, body: localised, cpe: wildcard},
		{name: "script added after the footer", probe: errorPage, status: 400, contentType: html, body: tomcatErrorPage9098 + "<script></script>", cpe: wildcard},
		{name: "CPE metacharacters", probe: errorPage, status: 400, contentType: html, body: withFooter("Apache Tomcat/9.0.98:*"), cpe: wildcard},
		{name: "oversized number", probe: errorPage, status: 400, contentType: html, body: withFooter("Apache Tomcat/9.0.9800"), cpe: wildcard},

		{name: "status 200", probe: errorPage, status: 200, contentType: html, body: tomcatErrorPage9098},
		{name: "page quoted inside a longer page", probe: errorPage, status: 400, contentType: html, body: "<html><body>" + tomcatErrorPage9098 + "<p>Posted yesterday</p></body></html>"},
		{name: "same font, another colour", probe: errorPage, status: 400, contentType: html, body: strings.Replace(hidden, tomcatStyle9098, "body {font-family:Tahoma,Arial,sans-serif;}", 1)},
		{name: "same colour, another font", probe: errorPage, status: 400, contentType: html, body: strings.Replace(hidden, tomcatStyle9098, "body {font-family:Arial;background-color:#525D76;}", 1)},
		{name: "JBoss Web", probe: errorPage, status: 404, contentType: html, body: `<html><head><title>JBoss Web/7.0.13.Final - Error report</title><style><!--H1 {font-family:Tahoma,Arial,sans-serif;color:white;background-color:#525D76;font-size:22px;}--></style> </head><body><h1>HTTP Status 404 - /x</h1><HR size="1" noshade="noshade"><h3>JBoss Web/7.0.13.Final</h3></body></html>`},
		{name: "Payara", probe: errorPage, status: 404, contentType: html, body: `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd"><html xmlns="http://www.w3.org/1999/xhtml"><head><title>Payara Micro 6.2024.6 #badassmicrofish- Error report</title><style type="text/css"><!--H1 {font-family:Tahoma,Arial,sans-serif;color:white;background-color:#525D76;font-size:22px;}--></style> </head><body><h1>HTTP Status 404 - </h1><hr/><h3>Payara Micro 6.2024.6 #badassmicrofish</h3></body></html>`},
		{name: "not HTML", probe: errorPage, status: 400, contentType: "application/json", body: tomcatErrorPage9098},

		{name: "missing page", probe: &TomcatNotFoundFingerprinter{}, status: 404, contentType: html, body: tomcatErrorPage9098, version: "9.0.98", cpe: cpe9098},

		{name: "manager not deployed", probe: manager, status: 404, contentType: html, body: tomcatErrorPage9098, version: "9.0.98", cpe: cpe9098},
		{name: "manager not deployed, server info hidden", probe: manager, status: 404, contentType: html, body: tomcatErrorPage901, cpe: wildcard},
		{name: "manager asks for credentials", probe: manager, status: 401, contentType: html, body: tomcatManager401, cpe: wildcard},
		{name: "manager refuses remote clients", probe: manager, status: 403, contentType: html, body: tomcatManager403, cpe: wildcard},
		{name: "200 page showing the manager's text", probe: manager, status: 200, contentType: html, body: tomcatManager401},
		{name: "another product's 401", probe: manager, status: 401, contentType: html, body: "<html><body><h1>401 Unauthorized</h1></body></html>"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.probe
			resp := &http.Response{StatusCode: tt.status, Header: make(http.Header)}
			if tt.contentType != "" {
				resp.Header.Set("Content-Type", tt.contentType)
			}

			var result *FingerprintResult
			if f.Match(resp) {
				var err error
				result, err = f.Fingerprint(resp, []byte(tt.body))
				require.NoError(t, err)
			}

			if tt.cpe == "" {
				assert.Nil(t, result)
				return
			}
			want := &FingerprintResult{
				Technology: "tomcat",
				Version:    tt.version,
				CPEs:       []string{tt.cpe},
			}
			if tt.distribution != "" {
				want.Metadata = map[string]any{"distribution": tt.distribution}
			}
			assert.Equal(t, want, result)
		})
	}
}

func TestTomcatFingerprinter_Name(t *testing.T) {
	fp := &TomcatFingerprinter{}
	if got := fp.Name(); got != "tomcat" {
		t.Errorf("Name() = %q, want %q", got, "tomcat")
	}
}

func TestTomcatFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &TomcatFingerprinter{}
	if got := fp.ProbeEndpoint(); got != "" {
		t.Errorf("ProbeEndpoint() = %q, want empty string (use default)", got)
	}
}

func TestTomcatFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name   string
		server string
		body   string
		want   bool
	}{
		{
			name:   "Server: Apache-Coyote/1.1 returns true",
			server: "Apache-Coyote/1.1",
			want:   true,
		},
		{
			name:   "Server: Apache Tomcat/9.0.98 returns true",
			server: "Apache Tomcat/9.0.98",
			want:   true,
		},
		{
			name:   "Tomcat error page in body returns false (Match only checks headers)",
			server: "",
			body:   "<h3>Apache Tomcat/9.0.98</h3>",
			want:   false,
		},
		{
			name:   "Server: nginx returns false",
			server: "nginx",
			want:   false,
		},
		{
			name:   "No Server header and no Tomcat in body returns false",
			server: "",
			body:   "Generic error page",
			want:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &TomcatFingerprinter{}
			resp := &http.Response{
				Header: make(http.Header),
			}
			if tt.server != "" {
				resp.Header.Set("Server", tt.server)
			}

			if got := fp.Match(resp); got != tt.want {
				t.Errorf("Match() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestTomcatFingerprinter_Fingerprint_Valid(t *testing.T) {
	tests := []struct {
		name            string
		server          string
		xPoweredBy      string
		body            string
		wantVersion     string
		wantCoyote      string
		wantServlet     string
		wantJSP         string
		wantCPE         string
	}{
		{
			name:        "Version from Server header (Apache Tomcat/9.0.98)",
			server:      "Apache Tomcat/9.0.98",
			wantVersion: "9.0.98",
		},
		{
			name:        "Version from error page body",
			body:        "<html><head><title>Error</title></head><body><h3>Apache Tomcat/9.0.98</h3><p>Status: 404</p></body></html>",
			wantVersion: "9.0.98",
		},
		{
			name:        "Coyote version from Server header",
			server:      "Apache-Coyote/1.1",
			wantCoyote:  "1.1",
			wantVersion: "",
		},
		{
			name:        "Servlet version from X-Powered-By",
			xPoweredBy:  "Servlet/4.0 JSP/2.3",
			wantServlet: "4.0",
			wantJSP:     "2.3",
		},
		{
			name:        "Combined: Tomcat version + Coyote + Servlet/JSP",
			server:      "Apache Tomcat/10.1.34",
			xPoweredBy:  "Servlet/5.0 JSP/3.0",
			wantVersion: "10.1.34",
			wantServlet: "5.0",
			wantJSP:     "3.0",
		},
		{
			name:        "Tomcat 11.0.2 with Servlet 6.0",
			server:      "Apache Tomcat/11.0.2",
			xPoweredBy:  "Servlet/6.0 JSP/3.1",
			wantVersion: "11.0.2",
			wantServlet: "6.0",
			wantJSP:     "3.1",
		},
		{
			name:        "Release candidate keeps its suffix",
			server:      "Apache Tomcat/8.0.0-RC1",
			wantVersion: "8.0.0-RC1",
			wantCPE:     "cpe:2.3:a:apache:tomcat:8.0.0:rc1:*:*:*:*:*:*",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &TomcatFingerprinter{}
			resp := &http.Response{
				Header: make(http.Header),
			}
			if tt.server != "" {
				resp.Header.Set("Server", tt.server)
			}
			if tt.xPoweredBy != "" {
				resp.Header.Set("X-Powered-By", tt.xPoweredBy)
			}

			result, err := fp.Fingerprint(resp, []byte(tt.body))
			if err != nil {
				t.Fatalf("Fingerprint() error = %v", err)
			}
			if result == nil {
				t.Fatal("Fingerprint() returned nil result")
			}

			if result.Technology != "tomcat" {
				t.Errorf("Technology = %q, want %q", result.Technology, "tomcat")
			}
			if result.Version != tt.wantVersion {
				t.Errorf("Version = %q, want %q", result.Version, tt.wantVersion)
			}

			// Check metadata
			if tt.wantCoyote != "" {
				if coyote, ok := result.Metadata["coyote_version"].(string); !ok || coyote != tt.wantCoyote {
					t.Errorf("Metadata[coyote_version] = %v, want %v", coyote, tt.wantCoyote)
				}
			}
			if tt.wantServlet != "" {
				if servlet, ok := result.Metadata["servlet_version"].(string); !ok || servlet != tt.wantServlet {
					t.Errorf("Metadata[servlet_version] = %v, want %v", servlet, tt.wantServlet)
				}
			}
			if tt.wantJSP != "" {
				if jsp, ok := result.Metadata["jsp_version"].(string); !ok || jsp != tt.wantJSP {
					t.Errorf("Metadata[jsp_version] = %v, want %v", jsp, tt.wantJSP)
				}
			}

			// Check CPE
			if tt.wantVersion != "" {
				if len(result.CPEs) == 0 {
					t.Error("Expected at least one CPE")
				}
				expectedCPE := tt.wantCPE
				if expectedCPE == "" {
					expectedCPE = "cpe:2.3:a:apache:tomcat:" + tt.wantVersion + ":*:*:*:*:*:*:*"
				}
				if result.CPEs[0] != expectedCPE {
					t.Errorf("CPE = %q, want %q", result.CPEs[0], expectedCPE)
				}
			}
		})
	}
}

func TestTomcatFingerprinter_Fingerprint_Invalid(t *testing.T) {
	tests := []struct {
		name   string
		server string
		body   string
	}{
		{
			name:   "Non-Tomcat server",
			server: "nginx/1.21.0",
			body:   "",
		},
		{
			name:   "Empty response",
			server: "",
			body:   "",
		},
		{
			name:   "Invalid version format (letters in version)",
			server: "Apache Tomcat/9.0.x",
			body:   "",
		},
		{
			name:   "Oversized number is not truncated",
			server: "Apache Tomcat/9.0.9800",
		},
		{
			name:   "Very long digit run",
			server: "Apache Tomcat/9.0." + strings.Repeat("9", 1000),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &TomcatFingerprinter{}
			resp := &http.Response{
				Header: make(http.Header),
			}
			if tt.server != "" {
				resp.Header.Set("Server", tt.server)
			}

			result, err := fp.Fingerprint(resp, []byte(tt.body))
			if err != nil {
				t.Fatalf("Fingerprint() unexpected error = %v", err)
			}
			if result != nil {
				t.Errorf("Fingerprint() = %+v, want nil", result)
			}
		})
	}
}

func TestBuildTomcatCPE(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    string
	}{
		{
			name:    "With version 9.0.98",
			version: "9.0.98",
			want:    "cpe:2.3:a:apache:tomcat:9.0.98:*:*:*:*:*:*:*",
		},
		{
			name:    "With version 10.1.34",
			version: "10.1.34",
			want:    "cpe:2.3:a:apache:tomcat:10.1.34:*:*:*:*:*:*:*",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := buildTomcatCPE(tt.version); got != tt.want {
				t.Errorf("buildTomcatCPE() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTomcatFingerprinter_Integration(t *testing.T) {
	fp := &TomcatFingerprinter{}

	// Create a valid Tomcat response
	body := []byte(`<html><head><title>Error</title></head><body><h3>Apache Tomcat/9.0.98</h3></body></html>`)

	resp := &http.Response{
		Header: make(http.Header),
	}
	resp.Header.Set("Server", "Apache Tomcat/9.0.98")

	if !fp.Match(resp) {
		t.Error("Match() returned false, want true")
	}
	result, err := fp.Fingerprint(resp, body)
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil result")
	}
	if result.Technology != "tomcat" {
		t.Errorf("Technology = %q, want %q", result.Technology, "tomcat")
	}
	if result.Version != "9.0.98" {
		t.Errorf("Version = %q, want %q", result.Version, "9.0.98")
	}
}

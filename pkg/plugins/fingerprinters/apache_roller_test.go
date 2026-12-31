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
)

// ── ApacheRollerPassiveFingerprinter ────────────────────────────────────────

func TestApacheRollerPassiveFingerprinter_Name(t *testing.T) {
	fp := &ApacheRollerPassiveFingerprinter{}
	if got := fp.Name(); got != "apache_roller" {
		t.Errorf("Name() = %q, want %q", got, "apache_roller")
	}
}

func TestApacheRollerPassiveFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name        string
		statusCode  int
		contentType string
		want        bool
	}{
		{"200 text/html", 200, "text/html", true},
		{"200 text/html; charset=utf-8", 200, "text/html; charset=utf-8", true},
		{"200 application/xml (feed)", 200, "application/xml", true},
		{"302 text/html rejected", 302, "text/html", false},
		{"404 text/html rejected", 404, "text/html", false},
		{"200 application/json rejected", 200, "application/json", false},
		{"500 text/html rejected", 500, "text/html", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ApacheRollerPassiveFingerprinter{}
			resp := &http.Response{
				StatusCode: tt.statusCode,
				Header:     make(http.Header),
			}
			if tt.contentType != "" {
				resp.Header.Set("Content-Type", tt.contentType)
			}
			if got := fp.Match(resp); got != tt.want {
				t.Errorf("Match() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestApacheRollerPassive_Fingerprint_PoweredByWithVersion(t *testing.T) {
	body := `<!DOCTYPE html>
<html>
<head><title>My Blog</title>
<link rel="stylesheet" href="/roller-ui/theme/basic/weblog.css">
</head>
<body>
<div class="entries">Blog content here</div>
<div id="footer">
  Powered by <a href="https://roller.apache.org">Apache Roller</a> 6.1.2
</div>
</body>
</html>`

	fp := &ApacheRollerPassiveFingerprinter{}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if result.Technology != "apache_roller" {
		t.Errorf("Technology = %q, want %q", result.Technology, "apache_roller")
	}
	if result.Version != "6.1.2" {
		t.Errorf("Version = %q, want %q", result.Version, "6.1.2")
	}
	if len(result.CPEs) != 1 || result.CPEs[0] != "cpe:2.3:a:apache:roller:6.1.2:*:*:*:*:*:*:*" {
		t.Errorf("CPEs = %v, want [cpe:2.3:a:apache:roller:6.1.2:*:*:*:*:*:*:*]", result.CPEs)
	}
	if result.Metadata["detection_method"] != "powered_by_footer" {
		t.Errorf("detection_method = %v, want powered_by_footer", result.Metadata["detection_method"])
	}
}

func TestApacheRollerPassive_Fingerprint_PoweredByNoVersion(t *testing.T) {
	body := `<html><body>
<link rel="stylesheet" href="/roller-ui/rendering/page.css">
<div>Powered by <a href="https://roller.apache.org">Apache Roller</a></div>
</body></html>`

	fp := &ApacheRollerPassiveFingerprinter{}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if result.Version != "" {
		t.Errorf("Version = %q, want empty", result.Version)
	}
	if result.CPEs[0] != "cpe:2.3:a:apache:roller:*:*:*:*:*:*:*:*" {
		t.Errorf("CPE = %q, want wildcard version", result.CPEs[0])
	}
}

func TestApacheRollerPassive_Fingerprint_FeedGenerator(t *testing.T) {
	body := `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>My Blog</title>
  <generator>Apache Roller 6.1.2</generator>
  <entry><title>Post 1</title></entry>
</feed>`

	fp := &ApacheRollerPassiveFingerprinter{}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "application/xml")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if result.Metadata["detection_method"] != "feed_generator" {
		t.Errorf("detection_method = %v, want feed_generator", result.Metadata["detection_method"])
	}
	if result.Version != "6.1.2" {
		t.Errorf("Version = %q, want %q", result.Version, "6.1.2")
	}
}

func TestApacheRollerPassive_Fingerprint_ResourcePathsOnly(t *testing.T) {
	body := `<html><head>
<link rel="stylesheet" href="/roller-ui/theme/basic/weblog.css">
<script src="/roller-ui/rendering/commentForm.js"></script>
</head><body>Content</body></html>`

	fp := &ApacheRollerPassiveFingerprinter{}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if result.Metadata["detection_method"] != "roller_ui_resources" {
		t.Errorf("detection_method = %v, want roller_ui_resources", result.Metadata["detection_method"])
	}
	if result.Version != "" {
		t.Errorf("Version = %q, want empty (resource paths carry no version)", result.Version)
	}
}

func TestApacheRollerPassive_Fingerprint_NotRoller(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			"Generic blog",
			`<html><head><title>My Blog</title></head><body>Content</body></html>`,
		},
		{
			"WordPress",
			`<html><head><meta name="generator" content="WordPress 6.0"><title>Blog</title></head></html>`,
		},
		{
			"Empty body",
			``,
		},
		{
			"Generic Java app with /roller path but not /roller-ui/ resources",
			`<html><body><a href="/roller/something">Link</a></body></html>`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ApacheRollerPassiveFingerprinter{}
			resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
			resp.Header.Set("Content-Type", "text/html")

			result, err := fp.Fingerprint(resp, []byte(tt.body))
			if err != nil {
				t.Fatalf("Fingerprint() error = %v", err)
			}
			if result != nil {
				t.Errorf("Fingerprint() = %+v, want nil", result)
			}
		})
	}
}

func TestApacheRollerPassive_PoweredByPriorityOverResources(t *testing.T) {
	body := `<html><head>
<link href="/roller-ui/theme/basic/weblog.css" rel="stylesheet">
</head><body>
<div>Powered by <a href="https://roller.apache.org">Apache Roller</a> 6.1.2</div>
</body></html>`

	fp := &ApacheRollerPassiveFingerprinter{}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil")
	}
	if result.Metadata["detection_method"] != "powered_by_footer" {
		t.Errorf("detection_method = %v, want powered_by_footer (should take priority)", result.Metadata["detection_method"])
	}
	if result.Version != "6.1.2" {
		t.Errorf("Version = %q, want %q", result.Version, "6.1.2")
	}
}

// ── ApacheRollerLoginFingerprinter ──────────────────────────────────────────

func TestApacheRollerLoginFingerprinter_Name(t *testing.T) {
	fp := &ApacheRollerLoginFingerprinter{}
	if got := fp.Name(); got != "apache_roller_login" {
		t.Errorf("Name() = %q, want %q", got, "apache_roller_login")
	}
}

func TestApacheRollerLoginFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &ApacheRollerLoginFingerprinter{}
	if got := fp.ProbeEndpoint(); got != "/roller-ui/login.rol" {
		t.Errorf("ProbeEndpoint() = %q, want %q", got, "/roller-ui/login.rol")
	}
}

func TestApacheRollerLoginFingerprinter_ProbeAccept(t *testing.T) {
	fp := &ApacheRollerLoginFingerprinter{}
	if got := fp.ProbeAccept(); got != "text/html" {
		t.Errorf("ProbeAccept() = %q, want %q", got, "text/html")
	}
}

func TestApacheRollerLoginFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name        string
		statusCode  int
		contentType string
		location    string
		want        bool
	}{
		{"200 text/html", 200, "text/html", "", true},
		{"302 redirect to roller-ui", 302, "", "/roller-ui/login-redirect.jsp", true},
		{"302 redirect to unrelated", 302, "", "/other/page", false},
		{"301 HTTP-to-HTTPS echo of probe path", 301, "", "https://example.com/roller-ui/login.rol", false},
		{"302 SSO redirect with probe path in query", 302, "", "https://sso.example.com/authorize?redirect_uri=https://target.example.com/roller-ui/login.rol", false},
		{"302 OAuth redirect with return_url", 302, "", "/login?next=/roller-ui/login.rol", false},
		{"302 relative SSO with scheme in query", 302, "", "/login?return_url=https://target.example.com/roller-ui/login.rol&state=xyz", false},
		{"302 prefixed path echo", 302, "", "/en-US/roller-ui/login.rol", false},
		{"302 double-slash host prefix", 302, "", "//www.example.com/roller-ui/login.rol", false},
		{"404 text/html rejected", 404, "text/html", "", false},
		{"500 text/html rejected", 500, "text/html", "", false},
		{"200 application/json rejected", 200, "application/json", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ApacheRollerLoginFingerprinter{}
			resp := &http.Response{
				StatusCode: tt.statusCode,
				Header:     make(http.Header),
			}
			if tt.contentType != "" {
				resp.Header.Set("Content-Type", tt.contentType)
			}
			if tt.location != "" {
				resp.Header.Set("Location", tt.location)
			}
			if got := fp.Match(resp); got != tt.want {
				t.Errorf("Match() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestApacheRollerLogin_Fingerprint_RedirectToRollerUI(t *testing.T) {
	fp := &ApacheRollerLoginFingerprinter{}
	resp := &http.Response{
		StatusCode: 302,
		Header:     make(http.Header),
	}
	resp.Header.Set("Location", "/roller-ui/login-redirect.jsp")

	result, err := fp.Fingerprint(resp, nil)
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if result.Technology != "apache_roller_login" {
		t.Errorf("Technology = %q, want %q", result.Technology, "apache_roller_login")
	}
	if result.Metadata["detection_method"] != "login_redirect" {
		t.Errorf("detection_method = %v, want login_redirect", result.Metadata["detection_method"])
	}
}

func TestApacheRollerLogin_Fingerprint_RedirectNonRoller(t *testing.T) {
	fp := &ApacheRollerLoginFingerprinter{}
	resp := &http.Response{
		StatusCode: 302,
		Header:     make(http.Header),
	}
	resp.Header.Set("Location", "/other/login")

	result, err := fp.Fingerprint(resp, nil)
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result != nil {
		t.Errorf("Fingerprint() = %+v, want nil for non-Roller redirect", result)
	}
}

func TestApacheRollerLogin_Fingerprint_LoginPage(t *testing.T) {
	body := `<!DOCTYPE html>
<html>
<head><title>Roller - Login</title>
<link rel="stylesheet" href="/roller-ui/theme/basic/login.css">
</head>
<body>
<form method="POST" action="/roller-ui/roller_j_security_check"
      name="loginForm">
  <input type="text" name="j_username">
  <input type="password" name="j_password">
  <input type="submit" value="Login">
</form>
<div id="footer">
  Powered by <a href="https://roller.apache.org">Apache Roller</a> 6.1.2
</div>
</body>
</html>`

	fp := &ApacheRollerLoginFingerprinter{}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if result.Technology != "apache_roller_login" {
		t.Errorf("Technology = %q, want %q", result.Technology, "apache_roller_login")
	}
	if result.Metadata["detection_method"] != "login_form" {
		t.Errorf("detection_method = %v, want login_form", result.Metadata["detection_method"])
	}
	if result.Version != "6.1.2" {
		t.Errorf("Version = %q, want %q", result.Version, "6.1.2")
	}
}

func TestApacheRollerLogin_Fingerprint_RollerUIPathOnlyNoForm(t *testing.T) {
	body := `<html><head><title>Roller</title>
<link href="/roller-ui/theme/basic/login.css" rel="stylesheet">
</head><body>Content with /roller-ui/ resources but no login form</body></html>`

	fp := &ApacheRollerLoginFingerprinter{}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result != nil {
		t.Errorf("Fingerprint() = %+v, want nil (requires both form and resources)", result)
	}
}

func TestApacheRollerLogin_Fingerprint_524_Jsessionid(t *testing.T) {
	// 5.2.4 appends ;jsessionid=... to the form action.
	body := `<!DOCTYPE html>
<html>
<head><title>Roller - Login</title>
<link rel="stylesheet" href="/roller-ui/theme/basic/login.css">
</head>
<body>
<form method="POST" action="/roller_j_security_check;jsessionid=A1B2C3D4E5F6">
  <input type="text" name="j_username">
  <input type="password" name="j_password">
</form>
<div id="footer">
  <a href="https://roller.apache.org">Apache Roller Weblogger</a> Version 5.2.4
</div>
</body></html>`

	fp := &ApacheRollerLoginFingerprinter{}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result for 5.2.4 with jsessionid")
	}
	if result.Technology != "apache_roller_login" {
		t.Errorf("Technology = %q, want %q", result.Technology, "apache_roller_login")
	}
}

func TestApacheRollerLogin_Fingerprint_NoVersionNoCPE(t *testing.T) {
	body := `<!DOCTYPE html>
<html><head><title>Roller - Login</title>
<link rel="stylesheet" href="/roller-ui/theme/basic/login.css">
</head>
<body>
<form method="POST" action="/roller_j_security_check">
  <input name="j_username"><input name="j_password">
</form>
</body></html>`

	fp := &ApacheRollerLoginFingerprinter{}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if len(result.CPEs) != 0 {
		t.Errorf("CPEs = %v, want empty (no wildcard CPE without version)", result.CPEs)
	}
}

func TestApacheRollerLogin_Fingerprint_GenericJSecurityCheck(t *testing.T) {
	body := `<html><body>
<form action="/some-app/j_security_check" method="POST">
  <input name="j_username"><input name="j_password">
</form>
</body></html>`

	fp := &ApacheRollerLoginFingerprinter{}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result != nil {
		t.Errorf("Fingerprint() = %+v, want nil (j_security_check without /roller-ui/ is not Roller)", result)
	}
}

func TestApacheRollerLogin_Fingerprint_RedirectEchoProbePathHTTPS(t *testing.T) {
	fp := &ApacheRollerLoginFingerprinter{}
	resp := &http.Response{
		StatusCode: 301,
		Header:     make(http.Header),
	}
	resp.Header.Set("Location", "https://example.com/roller-ui/login.rol")

	result, err := fp.Fingerprint(resp, nil)
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result != nil {
		t.Errorf("Fingerprint() = %+v, want nil (probe path echo, not a real Roller redirect)", result)
	}
}

func TestApacheRollerLogin_Fingerprint_NotRoller(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			"Generic login page",
			`<html><body><form action="/login" method="post"><input name="user"><input name="pass"></form></body></html>`,
		},
		{
			"Empty body",
			``,
		},
		{
			"JSON response",
			`{"error":"not found"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ApacheRollerLoginFingerprinter{}
			resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
			resp.Header.Set("Content-Type", "text/html")

			result, err := fp.Fingerprint(resp, []byte(tt.body))
			if err != nil {
				t.Fatalf("Fingerprint() error = %v", err)
			}
			if result != nil {
				t.Errorf("Fingerprint() = %+v, want nil", result)
			}
		})
	}
}

func TestBuildApacheRollerCPE(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    string
	}{
		{"With version", "6.1.2", "cpe:2.3:a:apache:roller:6.1.2:*:*:*:*:*:*:*"},
		{"Two-part version", "6.1", "cpe:2.3:a:apache:roller:6.1:*:*:*:*:*:*:*"},
		{"Empty version", "", "cpe:2.3:a:apache:roller:*:*:*:*:*:*:*:*"},
		{"Invalid version", "abc", "cpe:2.3:a:apache:roller:*:*:*:*:*:*:*:*"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := buildApacheRollerCPE(tt.version); got != tt.want {
				t.Errorf("buildApacheRollerCPE() = %q, want %q", got, tt.want)
			}
		})
	}
}

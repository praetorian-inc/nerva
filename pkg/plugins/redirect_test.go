// Copyright 2026 Praetorian Security, Inc.
// Licensed under the Apache License, Version 2.0.
// See LICENSE for license information.

package plugins

import "testing"

func TestRedirectChangesPath(t *testing.T) {
	tests := []struct {
		name        string
		requestPath string
		location    string
		want        bool
	}{
		{"same path, apex to canonical host (1.1.1.1 shape)", "/mftconsole/faces/login", "https://one.one.one.one/mftconsole/faces/login", false},
		{"same path, dns.google shape", "/ouaf/cis.jsp", "https://dns.google/ouaf/cis.jsp", false},
		{"same path, www shape (amfam)", "/mftconsole", "https://www.amfam.com/mftconsole", false},
		{"scheme, host and port all change", "/uta/login.html", "http://h.example:8443/uta/login.html", false},
		{"relative absolute-path Location, same", "/mftconsole", "/mftconsole", false},
		{"trailing slash added", "/mftconsole", "https://www.amfam.com/mftconsole/", false},
		{"trailing slash removed", "/mftapp/rest/v1/", "https://www.amfam.com/mftapp/rest/v1", false},
		{"query string kept", "/mftconsole", "/mftconsole?a=1", false},
		{"query added on another host", "/OA_HTML/AppsLogin", "https://h.example/OA_HTML/AppsLogin?lang=US", false},
		{"relative Location, no leading slash, same", "/mftconsole/faces/login", "login", false},
		{"relative ./ Location, same", "/mftconsole/faces/login", "./login", false},
		{"scheme-less //host/path, same", "/mftconsole", "//other.example.test/mftconsole", false},
		{"dot-dot segment resolves to same (absolute)", "/mftconsole", "/a/../mftconsole", false},
		{"dot-dot segment resolves to same (relative)", "/mftconsole/faces/login", "../faces/login", false},
		{"dot segment", "/ouaf/cis.jsp", "/ouaf/./cis.jsp", false},
		{"percent-encoded letter", "/mftconsole", "/mft%63onsole", false},
		{"percent-encoded dot segments", "/mftconsole", "/mftconsole/%2e%2e/mftconsole", false},
		{"empty Location resolves to the request URL", "/mftconsole", "", false},
		{"host-only Location, root request", "/", "https://www.example.com", false},
		{"case-only change, lowercase-enforcing redirector (OUAF)", "/ouaf/loginPage.jsp", "https://www.example.com/ouaf/loginpage.jsp", false},
		{"case-only change, lowercase-enforcing redirector (EBS)", "/OA_HTML/AppsLogin", "/oa_html/appslogin", false},
		{"case-only change, uppercase-enforcing redirector", "/ouaf/loginPage.jsp", "https://h/OUAF/LOGINPAGE.JSP", false},
		{"case-only change plus trailing slash", "/ouaf/loginPage.jsp", "/ouaf/loginpage.jsp/", false},
		{"different path still true (cis.jsp to loginPage.jsp)", "/ouaf/cis.jsp", "/ouaf/loginPage.jsp", true},
		{"different path (MFT login)", "/mftconsole", "/mftconsole/faces/login", true},
		{"different path (root to MFT)", "/", "/mftconsole/", true},
		{"different path (OUAF)", "/ouaf/cis.jsp", "/ouaf/loginPage.jsp", true},
		{"different path (EBS root)", "/", "/OA_HTML/AppsLogin", true},
		{"different path (EBS R12)", "/OA_HTML/AppsLogin", "/OA_HTML/AppsLocalLogin.jsp", true},
		{"different path on another host", "/mftconsole", "https://other.example.test/mftconsole/faces/login", true},
		{"scheme-less, different path", "/mftconsole", "//other.example.test/mftconsole/faces/login", true},
		{"relative, different path", "/mftconsole", "faces/login", true},
		{"dot-dot resolves to a different path", "/mftconsole/faces/login", "../other", true},
		{"unparseable Location: unterminated IPv6 host", "/mftconsole", "http://[::1", false},
		{"unparseable Location: bad escape", "/mftconsole", "%zz", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RedirectChangesPath(tt.requestPath, tt.location); got != tt.want {
				t.Errorf("RedirectChangesPath(%q, %q) = %v, want %v", tt.requestPath, tt.location, got, tt.want)
			}
		})
	}
}

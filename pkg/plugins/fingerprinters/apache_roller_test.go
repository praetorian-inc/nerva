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

func TestApacheRollerFingerprinter_Name(t *testing.T) {
	fp := &ApacheRollerFingerprinter{}
	if got := fp.Name(); got != "apache-roller" {
		t.Errorf("Name() = %q, want %q", got, "apache-roller")
	}
}

func TestApacheRollerFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &ApacheRollerFingerprinter{}
	if got := fp.ProbeEndpoint(); got != "/roller-ui/" {
		t.Errorf("ProbeEndpoint() = %q, want %q", got, "/roller-ui/")
	}
}

func TestApacheRollerFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name        string
		statusCode  int
		contentType string
		want        bool
	}{
		{"200 text/html", 200, "text/html", true},
		{"200 text/html; charset=utf-8", 200, "text/html; charset=utf-8", true},
		{"302 text/html", 302, "text/html", true},
		{"200 application/json", 200, "application/json", false},
		{"500 text/html", 500, "text/html", false},
		{"200 no content-type", 200, "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ApacheRollerFingerprinter{}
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

func TestApacheRollerFingerprinter_Fingerprint_MetaGenerator_WithVersion(t *testing.T) {
	body := `<!DOCTYPE html>
<html>
<head>
<meta name="generator" content="Apache Roller 6.1.2">
<title>My Blog</title>
</head>
<body>Welcome to my blog</body>
</html>`

	fp := &ApacheRollerFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
	}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if result.Technology != "apache-roller" {
		t.Errorf("Technology = %q, want %q", result.Technology, "apache-roller")
	}
	if result.Version != "6.1.2" {
		t.Errorf("Version = %q, want %q", result.Version, "6.1.2")
	}
	if len(result.CPEs) != 1 || result.CPEs[0] != "cpe:2.3:a:apache:roller:6.1.2:*:*:*:*:*:*:*" {
		t.Errorf("CPEs = %v, want [cpe:2.3:a:apache:roller:6.1.2:*:*:*:*:*:*:*]", result.CPEs)
	}
	if dm, ok := result.Metadata["detection_method"].(string); !ok || dm != "meta_generator" {
		t.Errorf("detection_method = %q, want %q", dm, "meta_generator")
	}
}

func TestApacheRollerFingerprinter_Fingerprint_MetaGenerator_NoVersion(t *testing.T) {
	body := `<!DOCTYPE html>
<html>
<head>
<meta name="generator" content="Apache Roller">
<title>My Blog</title>
</head>
<body>Welcome</body>
</html>`

	fp := &ApacheRollerFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
	}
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

func TestApacheRollerFingerprinter_Fingerprint_BodyMarkers(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			"roller-ui login path",
			`<html><head><title>Login</title></head><body><a href="/roller-ui/login">Login</a></body></html>`,
		},
		{
			"roller-ui authoring path",
			`<html><head><title>Blog</title></head><body><script src="/roller-ui/authoring/app.js"></script></body></html>`,
		},
		{
			"roller-ui theme path",
			`<html><head><title>Blog</title></head><body><link href="/roller-ui/theme/style.css"></body></html>`,
		},
		{
			"Apache Roller Weblogger text",
			`<html><head><title>Blog</title></head><body>Powered by Apache Roller Weblogger</body></html>`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ApacheRollerFingerprinter{}
			resp := &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
			}
			resp.Header.Set("Content-Type", "text/html")

			result, err := fp.Fingerprint(resp, []byte(tt.body))
			if err != nil {
				t.Fatalf("Fingerprint() error = %v", err)
			}
			if result == nil {
				t.Fatal("Fingerprint() returned nil, want result")
			}
			if result.Technology != "apache-roller" {
				t.Errorf("Technology = %q, want %q", result.Technology, "apache-roller")
			}
			if dm, ok := result.Metadata["detection_method"].(string); !ok || dm != "roller_ui_markers" {
				t.Errorf("detection_method = %q, want %q", dm, "roller_ui_markers")
			}
		})
	}
}

func TestApacheRollerFingerprinter_Fingerprint_NotRoller(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			"Generic Tomcat page",
			`<html><head><title>Apache Tomcat</title></head><body>Tomcat is running</body></html>`,
		},
		{
			"WordPress blog",
			`<html><head><meta name="generator" content="WordPress 6.0"><title>My Blog</title></head><body>Welcome</body></html>`,
		},
		{
			"Empty body",
			``,
		},
		{
			"Generic Java app",
			`<html><head><title>App</title></head><body><form action="/login" method="post"><input name="user"><input name="pass"></form></body></html>`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &ApacheRollerFingerprinter{}
			resp := &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
			}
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

func TestApacheRollerFingerprinter_Fingerprint_MetaGeneratorPriority(t *testing.T) {
	body := `<!DOCTYPE html>
<html>
<head>
<meta name="generator" content="Apache Roller 6.1.2">
<title>Blog</title>
</head>
<body><a href="/roller-ui/login">Login</a></body>
</html>`

	fp := &ApacheRollerFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
	}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if dm, ok := result.Metadata["detection_method"].(string); !ok || dm != "meta_generator" {
		t.Errorf("detection_method = %q, want %q — meta_generator should take priority", dm, "meta_generator")
	}
	if result.Version != "6.1.2" {
		t.Errorf("Version = %q, want %q", result.Version, "6.1.2")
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

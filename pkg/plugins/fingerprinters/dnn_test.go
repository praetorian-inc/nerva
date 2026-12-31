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

func TestDNNFingerprinter_Name(t *testing.T) {
	if got := (&DNNFingerprinter{}).Name(); got != "dnn" {
		t.Errorf("Name() = %q, want dnn", got)
	}
}

func TestDNNFingerprinter_Match(t *testing.T) {
	tests := []struct {
		status int
		want   bool
	}{
		{200, true},
		{302, true},
		{404, true},
		{499, true},
		{100, false},
		{500, false},
	}
	for _, tt := range tests {
		resp := &http.Response{StatusCode: tt.status, Header: make(http.Header)}
		if got := (&DNNFingerprinter{}).Match(resp); got != tt.want {
			t.Errorf("Match(%d) = %v, want %v", tt.status, got, tt.want)
		}
	}
}

func TestDNNFingerprinter_Fingerprint_Valid(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		header    map[string]string
		cookies   [][2]string
		body      string
		version   string
		cpe       string
		detection string
	}{
		{
			name:      "generator with version",
			status:    200,
			body:      `<html><head><meta name="generator" content="DotNetNuke 5.6.8" /></head></html>`,
			version:   "5.6.8",
			cpe:       "cpe:2.3:a:dnnsoftware:dotnetnuke:5.6.8:*:*:*:*:*:*:*",
			detection: "generator",
		},
		{
			name:      "DNN Platform generator",
			status:    200,
			body:      `<html><head><meta name="generator" content="DNN Platform 9.13.3" /></head></html>`,
			version:   "9.13.3",
			cpe:       "cpe:2.3:a:dnnsoftware:dotnetnuke:9.13.3:*:*:*:*:*:*:*",
			detection: "generator",
		},
		{
			name:      "generator without version",
			status:    200,
			body:      `<html><head><meta name="generator" content="DotNetNuke" /></head></html>`,
			cpe:       "cpe:2.3:a:dnnsoftware:dotnetnuke:*:*:*:*:*:*:*:*",
			detection: "generator",
		},
		{
			name:      "compressed-by header",
			status:    200,
			header:    map[string]string{"X-Compressed-By": "DotNetNuke"},
			body:      "<html><body>Welcome</body></html>",
			cpe:       "cpe:2.3:a:dnnsoftware:dotnetnuke:*:*:*:*:*:*:*:*",
			detection: "header",
		},
		{
			name:      "dnn_IsMobile cookie",
			status:    200,
			cookies:   [][2]string{{"dnn_IsMobile", "False"}},
			body:      "<html><body>Welcome</body></html>",
			cpe:       "cpe:2.3:a:dnnsoftware:dotnetnuke:*:*:*:*:*:*:*:*",
			detection: "cookies",
		},
		{
			name:      "desktop modules and dnn.js",
			status:    200,
			body:      `<html><script src="/Resources/Shared/scripts/dnn.js"></script><a href="/DesktopModules/Admin/">admin</a></html>`,
			cpe:       "cpe:2.3:a:dnnsoftware:dotnetnuke:*:*:*:*:*:*:*:*",
			detection: "body_path",
		},
		{
			name:      "generator beats cookie",
			status:    200,
			cookies:   [][2]string{{"dnn_IsMobile", "False"}},
			body:      `<meta name="generator" content="DotNetNuke 7.4.2" />`,
			version:   "7.4.2",
			cpe:       "cpe:2.3:a:dnnsoftware:dotnetnuke:7.4.2:*:*:*:*:*:*:*",
			detection: "generator",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := make(http.Header)
			for k, v := range tt.header {
				header.Set(k, v)
			}
			for _, c := range tt.cookies {
				header.Add("Set-Cookie", (&http.Cookie{Name: c[0], Value: c[1]}).String())
			}
			resp := &http.Response{StatusCode: tt.status, Header: header}
			result, err := (&DNNFingerprinter{}).Fingerprint(resp, []byte(tt.body))
			if err != nil {
				t.Fatalf("Fingerprint() error = %v", err)
			}
			if result == nil {
				t.Fatal("Fingerprint() returned nil")
			}
			if result.Technology != "dotnetnuke" {
				t.Errorf("Technology = %q", result.Technology)
			}
			if result.Version != tt.version {
				t.Errorf("Version = %q, want %q", result.Version, tt.version)
			}
			if len(result.CPEs) == 0 || result.CPEs[0] != tt.cpe {
				t.Errorf("CPE = %v, want %s", result.CPEs, tt.cpe)
			}
			if result.Metadata["detection_method"] != tt.detection {
				t.Errorf("detection_method = %v, want %s", result.Metadata["detection_method"], tt.detection)
			}
		})
	}
}

func TestDNNFingerprinter_Fingerprint_Invalid(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "generic page", status: 200, body: "<html><title>Welcome</title></html>"},
		{name: "wordpress generator", status: 200, body: `<meta name="generator" content="WordPress 6.5" />`},
		{name: "desktopmodules alone", status: 200, body: `<a href="/DesktopModules/Admin/">x</a>`},
		{name: "dnn.js alone", status: 200, body: `<script src="/js/dnn.js"></script>`},
		{name: "cpe injection", status: 200, body: `<meta name="generator" content="DotNetNuke 9.1.1" />:*:bad`},
		{name: "status 500", status: 500, body: `<meta name="generator" content="DotNetNuke 9.1.1" />`},
		{name: "empty", status: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: make(http.Header)}
			result, err := (&DNNFingerprinter{}).Fingerprint(resp, []byte(tt.body))
			if err != nil {
				t.Fatalf("unexpected error %v", err)
			}
			if result != nil {
				t.Errorf("Fingerprint() = %+v, want nil", result)
			}
		})
	}
}

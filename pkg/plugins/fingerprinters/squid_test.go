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

func TestSquidFingerprinterName(t *testing.T) {
	f := &SquidFingerprinter{}
	if f.Name() != "squid" {
		t.Errorf("expected name 'squid', got %q", f.Name())
	}
}

func TestSquidMatch_ServerHeader(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": []string{"squid/6.10"}},
	}
	f := &SquidFingerprinter{}
	if !f.Match(resp) {
		t.Error("expected Match=true for Server: squid/6.10")
	}
}

func TestSquidMatch_ServerHeaderNoVersion(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": []string{"squid"}},
	}
	f := &SquidFingerprinter{}
	if !f.Match(resp) {
		t.Error("expected Match=true for Server: squid")
	}
}

func TestSquidMatch_ViaHeader(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Via": []string{"1.1 proxy.example.com (squid/5.7)"}},
	}
	f := &SquidFingerprinter{}
	if !f.Match(resp) {
		t.Error("expected Match=true for Via header with squid")
	}
}

func TestSquidMatch_XSquidError(t *testing.T) {
	resp := &http.Response{
		StatusCode: 403,
		Header:     http.Header{"X-Squid-Error": []string{"ERR_ACCESS_DENIED 0"}},
	}
	f := &SquidFingerprinter{}
	if !f.Match(resp) {
		t.Error("expected Match=true for X-Squid-Error header")
	}
}

func TestSquidMatch_HTMLContentType(t *testing.T) {
	resp := &http.Response{
		StatusCode: 403,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
	}
	f := &SquidFingerprinter{}
	if !f.Match(resp) {
		t.Error("expected Match=true for text/html Content-Type")
	}
}

func TestSquidMatch_NonHTTPStatus(t *testing.T) {
	resp := &http.Response{
		StatusCode: 100,
		Header:     http.Header{"Server": []string{"squid/6.10"}},
	}
	f := &SquidFingerprinter{}
	if f.Match(resp) {
		t.Error("expected Match=false for status 100")
	}
}

func TestSquidMatch_NonSquidServer(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": []string{"nginx/1.25.0"}},
	}
	f := &SquidFingerprinter{}
	if f.Match(resp) {
		t.Error("expected Match=false for Server: nginx (no HTML content-type)")
	}
}

func TestSquidFingerprint_ServerHeaderWithVersion(t *testing.T) {
	resp := &http.Response{
		StatusCode: 403,
		Header:     http.Header{"Server": []string{"squid/6.10"}},
	}
	f := &SquidFingerprinter{}
	result, err := f.Fingerprint(resp, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if result.Technology != "squid" {
		t.Errorf("expected technology 'squid', got %q", result.Technology)
	}
	if result.Version != "6.10" {
		t.Errorf("expected version '6.10', got %q", result.Version)
	}
	if len(result.CPEs) != 1 || result.CPEs[0] != "cpe:2.3:a:squid-cache:squid:6.10:*:*:*:*:*:*:*" {
		t.Errorf("unexpected CPEs: %v", result.CPEs)
	}
	if result.Metadata["detection_method"] != "server_header" {
		t.Errorf("expected detection_method 'server_header', got %v", result.Metadata["detection_method"])
	}
}

func TestSquidFingerprint_ServerHeaderNoVersion(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": []string{"squid"}},
	}
	f := &SquidFingerprinter{}
	result, err := f.Fingerprint(resp, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if result.Version != "" {
		t.Errorf("expected empty version, got %q", result.Version)
	}
	if len(result.CPEs) != 1 || result.CPEs[0] != "cpe:2.3:a:squid-cache:squid:*:*:*:*:*:*:*:*" {
		t.Errorf("unexpected CPEs: %v", result.CPEs)
	}
}

func TestSquidFingerprint_ViaHeader(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Via": []string{"1.1 proxy.local (squid/5.7)"}},
	}
	f := &SquidFingerprinter{}
	result, err := f.Fingerprint(resp, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if result.Version != "5.7" {
		t.Errorf("expected version '5.7', got %q", result.Version)
	}
	if result.Metadata["detection_method"] != "via_header" {
		t.Errorf("expected detection_method 'via_header', got %v", result.Metadata["detection_method"])
	}
}

func TestSquidFingerprint_XSquidErrorHeader(t *testing.T) {
	resp := &http.Response{
		StatusCode: 403,
		Header: http.Header{
			"X-Squid-Error": []string{"ERR_ACCESS_DENIED 0"},
			"Content-Type":  []string{"text/html"},
		},
	}
	f := &SquidFingerprinter{}
	result, err := f.Fingerprint(resp, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if result.Metadata["detection_method"] != "x_squid_error_header" {
		t.Errorf("expected detection_method 'x_squid_error_header', got %v", result.Metadata["detection_method"])
	}
	if result.Metadata["squid_error"] != "ERR_ACCESS_DENIED 0" {
		t.Errorf("expected squid_error 'ERR_ACCESS_DENIED 0', got %v", result.Metadata["squid_error"])
	}
}

func TestSquidFingerprint_ErrorPageBody(t *testing.T) {
	body := []byte(`<html>
<head><title>ERROR: The requested URL could not be retrieved</title></head>
<body>
<p>Access Denied.</p>
<p>Generated Sun, 28 Dec 2026 12:00:00 GMT by proxy.example.com (squid/6.10)</p>
</body>
</html>`)
	resp := &http.Response{
		StatusCode: 403,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
	}
	f := &SquidFingerprinter{}
	result, err := f.Fingerprint(resp, body)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if result.Version != "6.10" {
		t.Errorf("expected version '6.10', got %q", result.Version)
	}
	if result.Metadata["detection_method"] != "error_page" {
		t.Errorf("expected detection_method 'error_page', got %v", result.Metadata["detection_method"])
	}
}

func TestSquidFingerprint_NoSquidSignals(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header: http.Header{
			"Server":       []string{"nginx/1.25.0"},
			"Content-Type": []string{"text/html"},
		},
	}
	body := []byte("<html><body>Welcome to nginx</body></html>")
	f := &SquidFingerprinter{}
	result, err := f.Fingerprint(resp, body)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result != nil {
		t.Errorf("expected nil result for non-Squid server, got %+v", result)
	}
}

func TestSquidFingerprint_ServerHeaderPriority(t *testing.T) {
	// Server header should take priority over Via header.
	resp := &http.Response{
		StatusCode: 200,
		Header: http.Header{
			"Server": []string{"squid/6.10"},
			"Via":    []string{"1.1 proxy (squid/5.7)"},
		},
	}
	f := &SquidFingerprinter{}
	result, err := f.Fingerprint(resp, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if result.Version != "6.10" {
		t.Errorf("expected version '6.10' from Server header, got %q", result.Version)
	}
	if result.Metadata["detection_method"] != "server_header" {
		t.Errorf("expected detection_method 'server_header', got %v", result.Metadata["detection_method"])
	}
}

func TestSquidFingerprint_ThreePartVersion(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": []string{"squid/4.13.1"}},
	}
	f := &SquidFingerprinter{}
	result, err := f.Fingerprint(resp, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if result.Version != "4.13.1" {
		t.Errorf("expected version '4.13.1', got %q", result.Version)
	}
	if result.CPEs[0] != "cpe:2.3:a:squid-cache:squid:4.13.1:*:*:*:*:*:*:*" {
		t.Errorf("unexpected CPE: %s", result.CPEs[0])
	}
}

func TestBuildSquidCPE(t *testing.T) {
	tests := []struct {
		version  string
		expected string
	}{
		{"6.10", "cpe:2.3:a:squid-cache:squid:6.10:*:*:*:*:*:*:*"},
		{"4.13.1", "cpe:2.3:a:squid-cache:squid:4.13.1:*:*:*:*:*:*:*"},
		{"", "cpe:2.3:a:squid-cache:squid:*:*:*:*:*:*:*:*"},
		{"invalid", "cpe:2.3:a:squid-cache:squid:*:*:*:*:*:*:*:*"},
	}
	for _, tc := range tests {
		got := buildSquidCPE(tc.version)
		if got != tc.expected {
			t.Errorf("buildSquidCPE(%q) = %q, want %q", tc.version, got, tc.expected)
		}
	}
}

func TestSquidFingerprint_CaseInsensitiveServer(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Server": []string{"Squid/6.10"}},
	}
	f := &SquidFingerprinter{}
	result, err := f.Fingerprint(resp, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected result, got nil for case-insensitive Server header")
	}
	if result.Version != "6.10" {
		t.Errorf("expected version '6.10', got %q", result.Version)
	}
}

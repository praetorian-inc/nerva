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

func TestGeoServerWebFingerprinter_Name(t *testing.T) {
	fp := &GeoServerWebFingerprinter{}
	if got := fp.Name(); got != "geoserver_web" {
		t.Errorf("Name() = %q, want %q", got, "geoserver_web")
	}
}

func TestGeoServerWebFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &GeoServerWebFingerprinter{}
	if got := fp.ProbeEndpoint(); got != "/geoserver/web/" {
		t.Errorf("ProbeEndpoint() = %q, want %q", got, "/geoserver/web/")
	}
}

func TestGeoServerWebFingerprinter_ProbeAccept(t *testing.T) {
	fp := &GeoServerWebFingerprinter{}
	if got := fp.ProbeAccept(); got != "text/html" {
		t.Errorf("ProbeAccept() = %q, want %q", got, "text/html")
	}
}

func TestGeoServerWebFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name        string
		statusCode  int
		contentType string
		want        bool
	}{
		{"200 text/html", 200, "text/html", true},
		{"200 text/html; charset=utf-8", 200, "text/html; charset=utf-8", true},
		{"302 text/html rejected (not 2xx)", 302, "text/html", false},
		{"404 text/html rejected", 404, "text/html", false},
		{"200 application/json", 200, "application/json", false},
		{"500 text/html", 500, "text/html", false},
		{"200 no content-type", 200, "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GeoServerWebFingerprinter{}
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

func TestGeoServerWebFingerprinter_Fingerprint_WithVersion(t *testing.T) {
	// Uses the real GeoServer footer pattern with <strong> version tag
	// and Wicket markers for secondary confirmation.
	body := `<!DOCTYPE html>
<html>
<head><title>GeoServer: Welcome</title></head>
<body>
<div wicket:id="header">
<span>This GeoServer instance is running version <strong>2.23.1</strong></span>
</div>
</body>
</html>`

	fp := &GeoServerWebFingerprinter{}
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
	if result.Technology != "geoserver_web" {
		t.Errorf("Technology = %q, want %q", result.Technology, "geoserver_web")
	}
	if result.Version != "2.23.1" {
		t.Errorf("Version = %q, want %q", result.Version, "2.23.1")
	}
	if len(result.CPEs) != 1 || result.CPEs[0] != "cpe:2.3:a:osgeo:geoserver:2.23.1:*:*:*:*:*:*:*" {
		t.Errorf("CPEs = %v, want [cpe:2.3:a:osgeo:geoserver:2.23.1:*:*:*:*:*:*:*]", result.CPEs)
	}
	if result.Metadata["detection_method"] != "web_admin" {
		t.Errorf("detection_method = %v, want web_admin", result.Metadata["detection_method"])
	}
}

func TestGeoServerWebFingerprinter_Fingerprint_NoVersion(t *testing.T) {
	body := `<!DOCTYPE html>
<html>
<head><title>GeoServer: Welcome</title></head>
<body><div wicket:id="main">Welcome to GeoServer</div></body>
</html>`

	fp := &GeoServerWebFingerprinter{}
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
	if result.CPEs[0] != "cpe:2.3:a:osgeo:geoserver:*:*:*:*:*:*:*:*" {
		t.Errorf("CPE = %q, want wildcard version", result.CPEs[0])
	}
}

func TestGeoServerWebFingerprinter_Fingerprint_NotGeoServer(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			"Generic Jetty page",
			`<html><head><title>Jetty</title></head><body>Jetty server</body></html>`,
		},
		{
			"Generic Tomcat page",
			`<html><head><title>Apache Tomcat</title></head><body>Tomcat</body></html>`,
		},
		{
			"Empty body",
			``,
		},
		{
			"Reflected probe path in 404 (lowercase geoserver)",
			`<html><head><title>404 Not Found - /geoserver/web/</title></head><body>Not Found</body></html>`,
		},
		{
			"GeoServer in title but no secondary markers",
			`<html><head><title>GeoServer: Welcome</title></head><body>Some page</body></html>`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GeoServerWebFingerprinter{}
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

func TestGeoServerWebFingerprinter_Fingerprint_FallbackVersionRegex(t *testing.T) {
	body := `<!DOCTYPE html>
<html>
<head><title>GeoServer: Welcome</title></head>
<body>
<div wicket:id="header">
<span>GeoServer 2.25.0</span>
</div>
</body>
</html>`

	fp := &GeoServerWebFingerprinter{}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "text/html")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if result.Version != "2.25.0" {
		t.Errorf("Version = %q, want %q (fallback regex path)", result.Version, "2.25.0")
	}
}

func TestGeoServerOWSFingerprinter_Name(t *testing.T) {
	fp := &GeoServerOWSFingerprinter{}
	if got := fp.Name(); got != "geoserver_ows" {
		t.Errorf("Name() = %q, want %q", got, "geoserver_ows")
	}
}

func TestGeoServerOWSFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &GeoServerOWSFingerprinter{}
	want := "/geoserver/ows?service=WMS&version=1.1.1&request=GetCapabilities"
	if got := fp.ProbeEndpoint(); got != want {
		t.Errorf("ProbeEndpoint() = %q, want %q", got, want)
	}
}

func TestGeoServerOWSFingerprinter_ProbeAccept(t *testing.T) {
	fp := &GeoServerOWSFingerprinter{}
	if got := fp.ProbeAccept(); got != "application/xml, text/xml" {
		t.Errorf("ProbeAccept() = %q, want %q", got, "application/xml, text/xml")
	}
}

func TestGeoServerOWSFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name        string
		statusCode  int
		contentType string
		want        bool
	}{
		{"200 text/xml", 200, "text/xml", true},
		{"200 application/xml", 200, "application/xml", true},
		{"200 application/vnd.ogc.wms_xml", 200, "application/vnd.ogc.wms_xml", true},
		{"200 text/html", 200, "text/html", false},
		{"404 text/xml", 404, "text/xml", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GeoServerOWSFingerprinter{}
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

func TestGeoServerOWSFingerprinter_Fingerprint_WMS(t *testing.T) {
	body := `<?xml version="1.0" encoding="UTF-8"?>
<WMT_MS_Capabilities version="1.1.1">
  <Service>
    <Name>OGC:WMS</Name>
    <Title>GeoServer Web Map Service</Title>
    <Abstract>A compliant implementation of WMS plus GeoServer 2.23.1</Abstract>
  </Service>
</WMT_MS_Capabilities>`

	fp := &GeoServerOWSFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
	}
	resp.Header.Set("Content-Type", "application/xml")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if result.Technology != "geoserver_ows" {
		t.Errorf("Technology = %q, want %q", result.Technology, "geoserver_ows")
	}
	if result.Version != "2.23.1" {
		t.Errorf("Version = %q, want %q", result.Version, "2.23.1")
	}
	if result.Metadata["detection_method"] != "ows_capabilities" {
		t.Errorf("detection_method = %v, want ows_capabilities", result.Metadata["detection_method"])
	}
}

func TestGeoServerOWSFingerprinter_Fingerprint_WMS_Capabilities(t *testing.T) {
	body := `<?xml version="1.0" encoding="UTF-8"?>
<WMS_Capabilities version="1.3.0">
  <Service>
    <Title>GeoServer Web Map Service</Title>
  </Service>
</WMS_Capabilities>`

	fp := &GeoServerOWSFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
	}
	resp.Header.Set("Content-Type", "text/xml")

	result, err := fp.Fingerprint(resp, []byte(body))
	if err != nil {
		t.Fatalf("Fingerprint() error = %v", err)
	}
	if result == nil {
		t.Fatal("Fingerprint() returned nil, want result")
	}
	if result.Technology != "geoserver_ows" {
		t.Errorf("Technology = %q, want %q", result.Technology, "geoserver_ows")
	}
}

func TestGeoServerOWSFingerprinter_Fingerprint_NotGeoServer(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			"MapServer WMS",
			`<?xml version="1.0"?><WMS_Capabilities><Service><Title>MapServer WMS</Title></Service></WMS_Capabilities>`,
		},
		{
			"Non-WMS XML",
			`<?xml version="1.0"?><root>GeoServer mentioned but not a WMS capabilities doc</root>`,
		},
		{
			"GeoServer in operator metadata only",
			`<?xml version="1.0"?><WMS_Capabilities><Service><Title>Our Corporate WMS</Title><Abstract>Migrated from GeoServer 2.23.1</Abstract></Service></WMS_Capabilities>`,
		},
		{
			"GeoServer in layer Title only",
			`<?xml version="1.0"?><WMS_Capabilities><Service><Title>Corporate WMS</Title></Service><Capability><Layer><Title>GeoServer migration basemap</Title></Layer></Capability></WMS_Capabilities>`,
		},
		{
			"Empty",
			``,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GeoServerOWSFingerprinter{}
			resp := &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
			}
			resp.Header.Set("Content-Type", "application/xml")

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

func TestBuildGeoServerCPE(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    string
	}{
		{"With version", "2.23.1", "cpe:2.3:a:osgeo:geoserver:2.23.1:*:*:*:*:*:*:*"},
		{"Two-part version", "2.23", "cpe:2.3:a:osgeo:geoserver:2.23:*:*:*:*:*:*:*"},
		{"Empty version", "", "cpe:2.3:a:osgeo:geoserver:*:*:*:*:*:*:*:*"},
		{"Invalid version", "abc", "cpe:2.3:a:osgeo:geoserver:*:*:*:*:*:*:*:*"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := buildGeoServerCPE(tt.version); got != tt.want {
				t.Errorf("buildGeoServerCPE() = %q, want %q", got, tt.want)
			}
		})
	}
}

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
	"bytes"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ── GeoServerWebFingerprinter ────────────────────────────────────────────────

func TestGeoServerWebFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		ct         string
		want       bool
	}{
		{"200 text/html", 200, "text/html", true},
		{"302 rejected", 302, "text/html", false},
		{"200 application/json", 200, "application/json", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GeoServerWebFingerprinter{}
			resp := &http.Response{StatusCode: tt.statusCode, Header: http.Header{"Content-Type": {tt.ct}}}
			assert.Equal(t, tt.want, fp.Match(resp))
		})
	}
}

// Real /geoserver/index.html response (all tested versions return this).
const geoserverIndexPage = `<!DOCTYPE html>
<html>
<head><title>GeoServer: Redirecting</title>
<meta http-equiv="refresh" content="0;url=web/">
</head>
<body>
<p>If you are not redirected automatically, follow the <a href="web/">link to GeoServer</a>.</p>
</body>
</html>`

func TestGeoServerWebFingerprinter_Fingerprint(t *testing.T) {
	fp := &GeoServerWebFingerprinter{}
	body := []byte(geoserverIndexPage)
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/html"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "geoserver_web", result.Technology)
	assert.Equal(t, "cpe:2.3:a:osgeo:geoserver:*:*:*:*:*:*:*:*", result.CPEs[0])
	assert.Equal(t, "index_page", result.Metadata["detection_method"])
}

func TestGeoServerWebFingerprinter_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"generic page", `<html><head><title>Welcome</title></head></html>`},
		{"empty", ``},
		{"reflected probe path lowercase", `<html><head><title>/geoserver/index.html</title></head></html>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GeoServerWebFingerprinter{}
			body := []byte(tt.body)
			resp := &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": {"text/html"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}
			result, err := fp.Fingerprint(resp, body)
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestGeoServerWebFingerprinter_ProbeEndpoint(t *testing.T) {
	assert.Equal(t, "/geoserver/index.html", (&GeoServerWebFingerprinter{}).ProbeEndpoint())
}

// ── GeoServerOWSFingerprinter ────────────────────────────────────────────────

func TestGeoServerOWSFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		ct         string
		want       bool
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
			resp := &http.Response{StatusCode: tt.statusCode, Header: http.Header{"Content-Type": {tt.ct}}}
			assert.Equal(t, tt.want, fp.Match(resp))
		})
	}
}

// 2.x capabilities: "GeoServer" in <Service><Title>.
func TestGeoServerOWSFingerprinter_Fingerprint_2x(t *testing.T) {
	body := []byte(`<?xml version="1.0"?>
<WMT_MS_Capabilities version="1.1.1">
  <Service>
    <Name>OGC:WMS</Name>
    <Title>GeoServer Web Map Service</Title>
  </Service>
</WMT_MS_Capabilities>`)

	fp := &GeoServerOWSFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"application/xml"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "geoserver_ows", result.Technology)
	assert.Equal(t, "cpe:2.3:a:osgeo:geoserver:*:*:*:*:*:*:*:*", result.CPEs[0])
}

// 3.x capabilities: title is "Maps", detected via <Keyword>GEOSERVER</Keyword>.
func TestGeoServerOWSFingerprinter_Fingerprint_3x_Keyword(t *testing.T) {
	body := []byte(`<?xml version="1.0"?>
<WMS_Capabilities version="1.3.0">
  <Service>
    <Title>Maps</Title>
    <KeywordList><Keyword>GEOSERVER</Keyword><Keyword>WMS</Keyword></KeywordList>
  </Service>
</WMS_Capabilities>`)

	fp := &GeoServerOWSFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/xml"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "geoserver_ows", result.Technology)
}

// 3.x capabilities: detected via /geoserver/schemas/ in DOCTYPE.
func TestGeoServerOWSFingerprinter_Fingerprint_3x_Schema(t *testing.T) {
	body := []byte(`<?xml version="1.0"?>
<!DOCTYPE WMS_Capabilities SYSTEM "http://host/geoserver/schemas/wms/1.3.0/capabilities_1_3_0.xsd">
<WMS_Capabilities version="1.3.0">
  <Service><Title>Maps</Title></Service>
</WMS_Capabilities>`)

	fp := &GeoServerOWSFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/xml"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
}

func TestGeoServerOWSFingerprinter_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"MapServer WMS", `<?xml version="1.0"?><WMS_Capabilities><Service><Title>MapServer WMS</Title></Service></WMS_Capabilities>`},
		{"non-WMS XML", `<?xml version="1.0"?><root>something</root>`},
		{"GeoServer in operator Abstract only", `<?xml version="1.0"?><WMS_Capabilities><Service><Title>Corporate WMS</Title><Abstract>Powered by GeoServer</Abstract></Service></WMS_Capabilities>`},
		{"GeoServer in layer Title only", `<?xml version="1.0"?><WMS_Capabilities><Service><Title>Corporate WMS</Title></Service><Capability><Layer><Title>GeoServer basemap</Title></Layer></Capability></WMS_Capabilities>`},
		{"empty", ``},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GeoServerOWSFingerprinter{}
			body := []byte(tt.body)
			resp := &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": {"application/xml"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}
			result, err := fp.Fingerprint(resp, body)
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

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
	"regexp"
	"strings"
)

type GeoServerWebFingerprinter struct{}

type GeoServerOWSFingerprinter struct{}

var geoserverRedirectTitleRegex = regexp.MustCompile(`<title>[^<]*GeoServer[^<]*</title>`)

var geoserverServiceBlockRegex = regexp.MustCompile(`(?is)<Service>.*?</Service>`)

var geoserverServiceTitleRegex = regexp.MustCompile(`(?i)<Title>[^<]*GeoServer[^<]*</Title>`)

var geoserverKeywordRegex = regexp.MustCompile(`(?i)<Keyword>\s*GEOSERVER\s*</Keyword>`)
var geoserverSchemaRegex = regexp.MustCompile(`/geoserver/schemas/`)

func init() {
	Register(&GeoServerWebFingerprinter{})
	Register(&GeoServerOWSFingerprinter{})
}

func (f *GeoServerWebFingerprinter) Name() string {
	return "geoserver_web"
}

func (f *GeoServerWebFingerprinter) ProbeEndpoint() string {
	return "/geoserver/index.html"
}

func (f *GeoServerWebFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *GeoServerWebFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/html")
}

func (f *GeoServerWebFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) == 0 || len(body) > 2*1024*1024 {
		return nil, nil
	}
	if !geoserverRedirectTitleRegex.Match(body) {
		return nil, nil
	}
	return &FingerprintResult{
		Technology: "geoserver_web",
		CPEs:       []string{"cpe:2.3:a:osgeo:geoserver:*:*:*:*:*:*:*:*"},
		Metadata:   map[string]any{"detection_method": "index_page"},
	}, nil
}

// ── GeoServerOWSFingerprinter ────────────────────────────────────────────────

func (f *GeoServerOWSFingerprinter) Name() string {
	return "geoserver_ows"
}

func (f *GeoServerOWSFingerprinter) ProbeEndpoint() string {
	return "/geoserver/ows?service=WMS&version=1.1.1&request=GetCapabilities"
}

func (f *GeoServerOWSFingerprinter) ProbeAccept() string {
	return "application/xml, text/xml"
}

func (f *GeoServerOWSFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "xml") || strings.Contains(ct, "application/vnd.ogc")
}

func (f *GeoServerOWSFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) == 0 || len(body) > 4*1024*1024 {
		return nil, nil
	}

	bodyStr := string(body)

	if !strings.Contains(bodyStr, "WMS_Capabilities") && !strings.Contains(bodyStr, "WMT_MS_Capabilities") {
		return nil, nil
	}

	// Accept any GeoServer-specific marker to handle all versions:
	// 2.x uses "GeoServer" in <Service><Title>, 3.x uses "Maps".
	// <Keyword>GEOSERVER</Keyword> and /geoserver/schemas/ are stable across versions.
	serviceBlock := geoserverServiceBlockRegex.FindString(bodyStr)
	hasServiceTitle := serviceBlock != "" && geoserverServiceTitleRegex.MatchString(serviceBlock)
	hasKeyword := geoserverKeywordRegex.Match(body)
	hasSchema := geoserverSchemaRegex.Match(body)
	if !hasServiceTitle && !hasKeyword && !hasSchema {
		return nil, nil
	}

	return &FingerprintResult{
		Technology: "geoserver_ows",
		CPEs:       []string{"cpe:2.3:a:osgeo:geoserver:*:*:*:*:*:*:*:*"},
		Metadata:   map[string]any{"detection_method": "ows_capabilities"},
	}, nil
}

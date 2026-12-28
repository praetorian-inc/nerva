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

/*
Package fingerprinters provides HTTP fingerprinting for GeoServer.

# Detection Strategy

GeoServer is an open-source geospatial data server. Detection uses
the web admin interface at /geoserver/web/ which contains a distinctive
HTML page with "GeoServer" in the title.

A secondary active probe hits the OWS GetCapabilities endpoint which
returns XML with a GeoServer-specific service identification block.

# CPE

cpe:2.3:a:osgeo:geoserver:{version}:*:*:*:*:*:*:*
*/
package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// GeoServerWebFingerprinter actively probes /geoserver/web/ for the
// GeoServer admin interface.
type GeoServerWebFingerprinter struct{}

// GeoServerOWSFingerprinter actively probes the OWS GetCapabilities
// endpoint for GeoServer-specific XML markers.
type GeoServerOWSFingerprinter struct{}

var geoserverTitleRegex = regexp.MustCompile(`(?i)<title>[^<]*GeoServer[^<]*</title>`)

var geoserverVersionRegex = regexp.MustCompile(`(?i)GeoServer\s+(\d+\.\d+(?:\.\d+)?)`)

var geoserverCPEVersionRegex = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?$`)

func init() {
	Register(&GeoServerWebFingerprinter{})
	Register(&GeoServerOWSFingerprinter{})
}

func buildGeoServerCPE(version string) string {
	if version == "" || !geoserverCPEVersionRegex.MatchString(version) {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:osgeo:geoserver:%s:*:*:*:*:*:*:*", version)
}

// ── GeoServerWebFingerprinter ────────────────────────────────────────────────

func (f *GeoServerWebFingerprinter) Name() string {
	return "geoserver-web"
}

func (f *GeoServerWebFingerprinter) ProbeEndpoint() string {
	return "/geoserver/web/"
}

func (f *GeoServerWebFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode > 499 {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/html")
}

func (f *GeoServerWebFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode > 499 {
		return nil, nil
	}
	if len(body) == 0 || len(body) > 2*1024*1024 {
		return nil, nil
	}

	if !geoserverTitleRegex.Match(body) {
		return nil, nil
	}

	version := ""
	if m := geoserverVersionRegex.FindSubmatch(body); m != nil {
		version = string(m[1])
	}

	return &FingerprintResult{
		Technology: "geoserver",
		Version:    version,
		CPEs:       []string{buildGeoServerCPE(version)},
		Metadata: map[string]any{
			"detection_method": "web_admin",
		},
	}, nil
}

// ── GeoServerOWSFingerprinter ────────────────────────────────────────────────

func (f *GeoServerOWSFingerprinter) Name() string {
	return "geoserver-ows"
}

func (f *GeoServerOWSFingerprinter) ProbeEndpoint() string {
	return "/geoserver/ows?service=WMS&version=1.1.1&request=GetCapabilities"
}

func (f *GeoServerOWSFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "xml") || strings.Contains(ct, "text/xml") || strings.Contains(ct, "application/vnd.ogc")
}

func (f *GeoServerOWSFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	if len(body) == 0 || len(body) > 4*1024*1024 {
		return nil, nil
	}

	bodyStr := string(body)
	if !strings.Contains(bodyStr, "GeoServer") {
		return nil, nil
	}

	// Look for GeoServer in the Title or Abstract elements of WMS capabilities.
	if !strings.Contains(bodyStr, "WMS_Capabilities") && !strings.Contains(bodyStr, "WMT_MS_Capabilities") {
		return nil, nil
	}

	version := ""
	if m := geoserverVersionRegex.FindStringSubmatch(bodyStr); m != nil {
		version = m[1]
	}

	return &FingerprintResult{
		Technology: "geoserver",
		Version:    version,
		CPEs:       []string{buildGeoServerCPE(version)},
		Metadata: map[string]any{
			"detection_method": "ows_capabilities",
		},
	}, nil
}

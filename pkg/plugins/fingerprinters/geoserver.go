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
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

type GeoServerWebFingerprinter struct{}

type GeoServerOWSFingerprinter struct{}

// Case-sensitive title match prevents path-reflection false positives
// since the probe path /geoserver/web/ is lowercase.
var geoserverTitleRegex = regexp.MustCompile(`<title>[^<]*GeoServer[^<]*</title>`)

// Matches the real GeoServer admin page footer: "running version <strong>2.27.0</strong>"
var geoserverVersionStrongRegex = regexp.MustCompile(`running version\s*<strong>(\d+\.\d+(?:\.\d+)?)</strong>`)

// Fallback version extraction from XML or other contexts.
var geoserverVersionRegex = regexp.MustCompile(`GeoServer\s+(\d+\.\d+(?:\.\d+)?)`)

var geoserverCPEVersionRegex = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?$`)

// Requires "GeoServer" inside a WMS <Title> element. The <Abstract> is
// operator-controlled and may mention GeoServer without the server
// actually being GeoServer.
var geoserverOWSServiceRegex = regexp.MustCompile(`(?i)<Title>[^<]*GeoServer[^<]*</Title>`)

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
	return "geoserver_web"
}

func (f *GeoServerWebFingerprinter) ProbeEndpoint() string {
	return "/geoserver/web/"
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
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil
	}
	if len(body) == 0 {
		return nil, nil
	}
	if len(body) > 2*1024*1024 {
		body = body[:2*1024*1024]
	}

	bodyStr := string(body)

	// Require case-sensitive "GeoServer" in <title> (probe path is lowercase,
	// so reflected 404 pages won't match).
	if !geoserverTitleRegex.Match(body) {
		return nil, nil
	}

	// Require a secondary GeoServer-specific marker to avoid false positives
	// from pages that happen to have "GeoServer" in the title.
	hasWicket := strings.Contains(bodyStr, "org.apache.wicket") ||
		strings.Contains(bodyStr, "wicket:id=")
	hasGeoServerFooter := strings.Contains(bodyStr, "running version")
	hasGeoServerClass := strings.Contains(bodyStr, "GeoServerApplication") ||
		strings.Contains(bodyStr, "geoserver-web")
	if !hasWicket && !hasGeoServerFooter && !hasGeoServerClass {
		return nil, nil
	}

	// Try the real GeoServer footer pattern first.
	version := ""
	if m := geoserverVersionStrongRegex.FindStringSubmatch(bodyStr); m != nil {
		version = m[1]
	} else if m := geoserverVersionRegex.FindStringSubmatch(bodyStr); m != nil {
		version = m[1]
	}

	return &FingerprintResult{
		Technology: "geoserver_web",
		Version:    version,
		CPEs:       []string{buildGeoServerCPE(version)},
		Metadata: map[string]any{
			"detection_method": "web_admin",
		},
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
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	if len(body) == 0 {
		return nil, nil
	}
	if len(body) > 4*1024*1024 {
		body = body[:4*1024*1024]
	}

	bodyStr := string(body)

	if !strings.Contains(bodyStr, "WMS_Capabilities") && !strings.Contains(bodyStr, "WMT_MS_Capabilities") {
		return nil, nil
	}

	// Require "GeoServer" inside a <Title> or <Abstract> element to avoid
	// false positives from operator metadata that merely mentions GeoServer.
	if !geoserverOWSServiceRegex.MatchString(bodyStr) {
		return nil, nil
	}

	version := ""
	if m := geoserverVersionRegex.FindStringSubmatch(bodyStr); m != nil {
		version = m[1]
	}

	return &FingerprintResult{
		Technology: "geoserver_ows",
		Version:    version,
		CPEs:       []string{buildGeoServerCPE(version)},
		Metadata: map[string]any{
			"detection_method": "ows_capabilities",
		},
	}, nil
}

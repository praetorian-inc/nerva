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
Package fingerprinters provides HTTP fingerprinting for Splunk Enterprise/Cloud.

Three complementary fingerprinters detect Splunk services:

SplunkFingerprinter: passive header analysis
  - X-Splunk-Version header (definitive indicator)
  - Server: Splunkd header (with optional version)

SplunkWebFingerprinter: /en-US/account/login
  - Detects Splunk Web interface login page
  - Extracts version from page content or static asset URLs

SplunkServerInfoFingerprinter: /services/server/info
  - Detects Splunkd management API (default port 8089)
  - Extracts version, build, OS, server roles from XML/JSON response
*/
package fingerprinters

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// SplunkFingerprinter detects Splunk Enterprise/Cloud via HTTP headers.
type SplunkFingerprinter struct{}

// SplunkWebFingerprinter detects Splunk Web via the login page at /en-US/account/login.
type SplunkWebFingerprinter struct{}

// SplunkServerInfoFingerprinter detects Splunkd management API via /services/server/info.
type SplunkServerInfoFingerprinter struct{}

// splunkVersionRegex validates Splunk version format (prevents CPE injection).
// Accepts: 9.1.2, 8.2.6, 9.0.0
var splunkVersionRegex = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

// splunkLoginVersionRegex extracts version from Splunk Web login page static asset URLs.
// Matches patterns like /static/@9.1.2/ or build_id references containing versions.
var splunkLoginVersionRegex = regexp.MustCompile(`/static/@(\d+\.\d+\.\d+)/`)

// splunkServerInfoEntry represents a single <s:key> element in the Splunk server/info XML.
type splunkServerInfoEntry struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

// splunkServerInfoContent represents the <content> element in the Splunk server/info XML.
type splunkServerInfoContent struct {
	Dict struct {
		Keys []splunkServerInfoEntry `xml:"key"`
	} `xml:"dict"`
}

// splunkServerInfoResponse represents the Splunk /services/server/info XML response.
type splunkServerInfoResponse struct {
	XMLName xml.Name                `xml:"feed"`
	Entry   struct {
		Content splunkServerInfoContent `xml:"content"`
	} `xml:"entry"`
}

func init() {
	Register(&SplunkFingerprinter{})
	Register(&SplunkWebFingerprinter{})
	Register(&SplunkServerInfoFingerprinter{})
}

func (f *SplunkFingerprinter) Name() string {
	return "splunk"
}

func (f *SplunkFingerprinter) Match(resp *http.Response) bool {
	// Signal 1: X-Splunk-Version header (definitive)
	if resp.Header.Get("X-Splunk-Version") != "" {
		return true
	}

	// Signal 2: Server header starts with "Splunkd"
	serverHeader := resp.Header.Get("Server")
	if strings.HasPrefix(serverHeader, "Splunkd") {
		return true
	}

	return false
}

func (f *SplunkFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	var version string
	metadata := make(map[string]any)

	// Try to extract version from X-Splunk-Version header first
	xSplunkVersion := resp.Header.Get("X-Splunk-Version")
	if xSplunkVersion != "" {
		version = xSplunkVersion
	}

	// If no X-Splunk-Version, try extracting from Server header
	serverHeader := resp.Header.Get("Server")
	if version == "" && strings.HasPrefix(serverHeader, "Splunkd/") {
		// Extract version from "Splunkd/9.1.2" format
		parts := strings.SplitN(serverHeader, "/", 2)
		if len(parts) == 2 {
			version = parts[1]
		}
	}

	// Store server header in metadata if present
	if serverHeader != "" {
		metadata["server"] = serverHeader
	}

	// Must have at least one confirmed Splunk signal
	if xSplunkVersion == "" && !strings.HasPrefix(serverHeader, "Splunkd") {
		return nil, nil // Not Splunk
	}

	// Validate version format if present (prevent CPE injection)
	if version != "" && !splunkVersionRegex.MatchString(version) {
		return nil, nil // Invalid version format
	}

	return &FingerprintResult{
		Technology: "splunk",
		Version:    version,
		CPEs:       []string{buildSplunkCPE(version)},
		Metadata:   metadata,
	}, nil
}

// buildSplunkCPE generates a CPE string for Splunk.
// When edition is known (e.g. "enterprise"), it goes in the sw_edition field.
func buildSplunkCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:splunk:splunk:%s:*:*:*:*:*:*:*", version)
}

func buildSplunkEnterpriseCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:splunk:splunk:%s:*:*:*:enterprise:*:*:*", version)
}

// --- SplunkWebFingerprinter ---

func (f *SplunkWebFingerprinter) Name() string {
	return "splunk-web"
}

func (f *SplunkWebFingerprinter) ProbeEndpoint() string {
	return "/en-US/account/login"
}

func (f *SplunkWebFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode != 200 {
		return false
	}
	return strings.Contains(resp.Header.Get("Content-Type"), "text/html")
}

func (f *SplunkWebFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	bodyStr := string(body)

	// The Splunk Web login page contains distinctive markers.
	hasSplunkLogin := strings.Contains(bodyStr, "Splunk") &&
		(strings.Contains(bodyStr, "account/login") || strings.Contains(bodyStr, "splunk-login"))

	if !hasSplunkLogin {
		return nil, nil
	}

	metadata := map[string]any{
		"detection_method": "login_page",
	}

	// Try to extract version from static asset URLs like /static/@9.1.2/
	var version string
	if matches := splunkLoginVersionRegex.FindStringSubmatch(bodyStr); len(matches) == 2 {
		if splunkVersionRegex.MatchString(matches[1]) {
			version = matches[1]
		}
	}

	// Also check X-Splunk-Version header on the login page response
	if version == "" {
		if hdrVersion := resp.Header.Get("X-Splunk-Version"); hdrVersion != "" && splunkVersionRegex.MatchString(hdrVersion) {
			version = hdrVersion
		}
	}

	cpes := []string{buildSplunkEnterpriseCPE(version)}

	return &FingerprintResult{
		Technology: "splunk",
		Version:    version,
		CPEs:       cpes,
		Metadata:   metadata,
	}, nil
}

// --- SplunkServerInfoFingerprinter ---

func (f *SplunkServerInfoFingerprinter) Name() string {
	return "splunk-server-info"
}

func (f *SplunkServerInfoFingerprinter) ProbeEndpoint() string {
	return "/services/server/info"
}

func (f *SplunkServerInfoFingerprinter) Match(resp *http.Response) bool {
	ct := resp.Header.Get("Content-Type")
	return strings.Contains(ct, "text/xml") || strings.Contains(ct, "application/xml")
}

func (f *SplunkServerInfoFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	var info splunkServerInfoResponse
	if err := xml.Unmarshal(body, &info); err != nil {
		return nil, nil
	}

	// Build a map from the <s:key> entries for easy lookup.
	keys := make(map[string]string)
	for _, k := range info.Entry.Content.Dict.Keys {
		keys[k.Name] = k.Value
	}

	// Require at least the "version" or "serverName" key to confirm this is Splunk.
	version := keys["version"]
	serverName := keys["serverName"]
	if version == "" && serverName == "" {
		return nil, nil
	}

	if version != "" && !splunkVersionRegex.MatchString(version) {
		version = ""
	}

	metadata := map[string]any{
		"detection_method": "server_info_api",
	}
	if serverName != "" {
		metadata["server_name"] = serverName
	}
	if build := keys["build"]; build != "" {
		metadata["build"] = build
	}
	if osName := keys["os_name"]; osName != "" {
		metadata["os_name"] = osName
	}
	if roles := keys["server_roles"]; roles != "" {
		metadata["server_roles"] = roles
	}
	if product := keys["product_type"]; product != "" {
		metadata["product_type"] = product
	}

	cpes := []string{buildSplunkEnterpriseCPE(version)}

	return &FingerprintResult{
		Technology: "splunk",
		Version:    version,
		CPEs:       cpes,
		Metadata:   metadata,
	}, nil
}

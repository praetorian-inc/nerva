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
// Accepts 3-part (9.1.2) and 4-part maintenance releases (9.0.4.1, 9.2.0.1).
var splunkVersionRegex = regexp.MustCompile(`^\d+\.\d+\.\d+(?:\.\d+)?$`)

// splunkLoginVersionRegex extracts version from Splunk Web login page static asset URLs.
// Matches patterns like /static/@9.1.2/ or /static/@9.0.4.1/.
var splunkLoginVersionRegex = regexp.MustCompile(`/static/@(\d+\.\d+\.\d+(?:\.\d+)?)/`)

const splunkMaxBodySize = 2 * 1024 * 1024

// splunkServerInfoList represents a <s:list> element containing <s:item> children.
type splunkServerInfoList struct {
	Items []string `xml:"item"`
}

// splunkServerInfoEntry represents a single <s:key> element in the Splunk server/info XML.
// Handles both scalar values (chardata) and nested <s:list><s:item> values.
type splunkServerInfoEntry struct {
	Name  string               `xml:"name,attr"`
	Value string               `xml:",chardata"`
	List  splunkServerInfoList `xml:"list"`
}

// splunkServerInfoContent represents the <content> element in the Splunk server/info XML.
type splunkServerInfoContent struct {
	Dict struct {
		Keys []splunkServerInfoEntry `xml:"key"`
	} `xml:"dict"`
}

// splunkServerInfoResponse represents the Splunk /services/server/info XML response.
type splunkServerInfoResponse struct {
	XMLName xml.Name `xml:"feed"`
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
	return "splunk_web"
}

func (f *SplunkWebFingerprinter) ProbeEndpoint() string {
	return "/en-US/account/login"
}

func (f *SplunkWebFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *SplunkWebFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode != 200 {
		return false
	}
	return strings.Contains(resp.Header.Get("Content-Type"), "text/html")
}

func (f *SplunkWebFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) > splunkMaxBodySize {
		return nil, nil
	}

	bodyStr := string(body)

	// Require Splunk-specific markers that cannot be produced by path reflection.
	// "splunkd_port" is a Splunk Web config variable present in the login page JS.
	// "splunk-login" is the CSS class on the Splunk login form container.
	// "X-Splunk-Version" header is a definitive indicator.
	hasSplunkWeb := strings.Contains(bodyStr, "splunkd_port") ||
		strings.Contains(bodyStr, "splunk-login") ||
		resp.Header.Get("X-Splunk-Version") != ""

	if !hasSplunkWeb {
		return nil, nil
	}

	metadata := map[string]any{
		"detection_method": "login_page",
	}

	// Try X-Splunk-Version header first (most reliable).
	var version string
	if hdrVersion := resp.Header.Get("X-Splunk-Version"); hdrVersion != "" && splunkVersionRegex.MatchString(hdrVersion) {
		version = hdrVersion
	}

	// Fall back to static asset URLs like /static/@9.1.2/
	if version == "" {
		if matches := splunkLoginVersionRegex.FindStringSubmatch(bodyStr); len(matches) == 2 {
			if splunkVersionRegex.MatchString(matches[1]) {
				version = matches[1]
			}
		}
	}

	var cpes []string
	if version != "" {
		cpes = []string{buildSplunkEnterpriseCPE(version)}
	}

	return &FingerprintResult{
		Technology: "splunk_web",
		Version:    version,
		CPEs:       cpes,
		Metadata:   metadata,
	}, nil
}

// --- SplunkServerInfoFingerprinter ---

func (f *SplunkServerInfoFingerprinter) Name() string {
	return "splunk_server_info"
}

func (f *SplunkServerInfoFingerprinter) ProbeEndpoint() string {
	return "/services/server/info"
}

func (f *SplunkServerInfoFingerprinter) ProbeAccept() string {
	return "application/xml, text/xml"
}

func (f *SplunkServerInfoFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode != 200 {
		return false
	}
	ct := resp.Header.Get("Content-Type")
	return strings.Contains(ct, "text/xml") || strings.Contains(ct, "application/xml")
}

func (f *SplunkServerInfoFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) > splunkMaxBodySize {
		return nil, nil
	}

	var info splunkServerInfoResponse
	if err := xml.Unmarshal(body, &info); err != nil {
		return nil, nil
	}

	// Build maps from the <s:key> entries for easy lookup.
	scalarKeys := make(map[string]string)
	listKeys := make(map[string][]string)
	for _, k := range info.Entry.Content.Dict.Keys {
		trimmed := strings.TrimSpace(k.Value)
		if trimmed != "" {
			scalarKeys[k.Name] = trimmed
		}
		if len(k.List.Items) > 0 {
			listKeys[k.Name] = k.List.Items
		}
	}

	// Validate version format before using it as a signal.
	version := scalarKeys["version"]
	if version != "" && !splunkVersionRegex.MatchString(version) {
		version = ""
	}

	// Require a valid version or serverName to confirm this is Splunk.
	serverName := scalarKeys["serverName"]
	if version == "" && serverName == "" {
		return nil, nil
	}

	metadata := map[string]any{
		"detection_method": "server_info_api",
	}
	if serverName != "" {
		metadata["server_name"] = sanitizeHTTPHeaderValue(serverName)
	}
	if build := scalarKeys["build"]; build != "" {
		metadata["build"] = sanitizeHTTPHeaderValue(build)
	}
	if osName := scalarKeys["os_name"]; osName != "" {
		metadata["os_name"] = sanitizeHTTPHeaderValue(osName)
	}
	if roles, ok := listKeys["server_roles"]; ok && len(roles) > 0 {
		sanitizedRoles := make([]string, 0, len(roles))
		for _, r := range roles {
			s := sanitizeHTTPHeaderValue(strings.TrimSpace(r))
			if s != "" {
				sanitizedRoles = append(sanitizedRoles, s)
			}
		}
		if len(sanitizedRoles) > 0 {
			metadata["server_roles"] = sanitizedRoles
		}
	}

	productType := scalarKeys["product_type"]
	if productType != "" {
		metadata["product_type"] = sanitizeHTTPHeaderValue(productType)
	}

	// Use enterprise CPE only when product_type confirms it; generic CPE otherwise.
	var cpes []string
	if productType == "enterprise" {
		cpes = []string{buildSplunkEnterpriseCPE(version)}
	} else {
		cpes = []string{buildSplunkCPE(version)}
	}

	return &FingerprintResult{
		Technology: "splunk_server_info",
		Version:    version,
		CPEs:       cpes,
		Metadata:   metadata,
	}, nil
}

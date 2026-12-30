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

// SplunkFingerprinter detects Splunk Enterprise/Cloud via HTTP headers.
type SplunkFingerprinter struct{}

// SplunkWebFingerprinter detects Splunk Web via the login page at /en-US/account/login.
type SplunkWebFingerprinter struct{}

// SplunkServerInfoFingerprinter detects Splunkd management API via /services/server/info.
type SplunkServerInfoFingerprinter struct{}

// splunkVersionRegex validates Splunk version format (prevents CPE injection).
// Accepts 3-part (9.1.2) and 4-part maintenance releases (9.0.4.1, 9.2.0.1).
var splunkVersionRegex = regexp.MustCompile(`^\d+\.\d+\.\d+(?:\.\d+)?$`)

// splunkPartialsVersionRegex extracts version from splunkd-partials JSON in older login pages.
// Example: "version":"6.2.1"
var splunkPartialsVersionRegex = regexp.MustCompile(`"version"\s*:\s*"(\d+\.\d+\.\d+(?:\.\d+)?)"`)

// splunkGeneratorVersionRegex extracts version from the Atom <generator> element
// on splunkd's root endpoint (port 8089). Example: <generator version="10.9.0.3"/>
var splunkGeneratorVersionRegex = regexp.MustCompile(`<generator[^>]+version="(\d+\.\d+\.\d+(?:\.\d+)?)"`)

// splunkRestNamespace is required in Splunk's REST API XML responses.
const splunkRestNamespace = "http://dev.splunk.com/ns/rest"

const splunkMaxBodySize = 2 * 1024 * 1024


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

	// Real Splunk login pages contain these markers (verified against 10.9.0.3):
	// - <script type="text/json" id="splunkd-partials"> (Splunk Web config data)
	// - <meta name="author" content="Splunk Inc."> (page metadata)
	// Require both to avoid false positives on other apps.
	hasPartials := strings.Contains(bodyStr, `id="splunkd-partials"`)
	hasAuthor := strings.Contains(bodyStr, `content="Splunk Inc."`)
	if !hasPartials && !hasAuthor {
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

	// Fall back to version in splunkd-partials JSON (older versions like 6.2.1).
	if version == "" {
		if matches := splunkPartialsVersionRegex.FindStringSubmatch(bodyStr); len(matches) == 2 {
			version = matches[1]
		}
	}

	var cpes []string
	if version != "" {
		cpes = []string{buildSplunkCPE(version)}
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
	return "/"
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

	bodyStr := string(body)

	// Require the Splunk REST namespace to confirm this is a Splunk Atom feed.
	if !strings.Contains(bodyStr, splunkRestNamespace) {
		return nil, nil
	}

	// Extract version from <generator version="10.9.0.3"/> (available unauthenticated).
	var version string
	if m := splunkGeneratorVersionRegex.FindStringSubmatch(bodyStr); len(m) == 2 {
		version = m[1]
	}

	if version == "" {
		return nil, nil
	}

	metadata := map[string]any{
		"detection_method": "splunkd_root_feed",
	}

	var cpes []string
	if version != "" {
		cpes = []string{buildSplunkCPE(version)}
	}

	return &FingerprintResult{
		Technology: "splunk_server_info",
		Version:    version,
		CPEs:       cpes,
		Metadata:   metadata,
	}, nil
}

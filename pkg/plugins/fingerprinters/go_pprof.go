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
Package fingerprinters provides HTTP fingerprinting for Go debug endpoints.

Three complementary fingerprinters detect Go runtime debug endpoints:

GoPprofFingerprinter: /debug/pprof/
  - Detects Go's net/http/pprof handler
  - Extracts available profile types and Go version
  - Signal: HTML page containing "Types of profiles available"

GoExpvarFingerprinter: /debug/vars
  - Detects Go's expvar handler
  - Extracts exposed variable names and memstats/cmdline presence
  - Signal: JSON object containing "memstats" or "cmdline" keys

GoNetTraceFingerprinter: /debug/requests
  - Detects Go's x/net/trace handler
  - Extracts trace family names
  - Signal: HTML page containing "/debug/requests" title and trace families
*/
package fingerprinters

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// goVersionRegex matches Go version in pprof page content.
// Patterns: go1.21.5, go1.20.0
var goVersionRegex = regexp.MustCompile(`go(\d+\.\d+\.\d+)`)

// pprofProfileRegex extracts profile names from href links.
// Real Go pprof uses single quotes: href='goroutine?debug=2'
var pprofProfileRegex = regexp.MustCompile(`href=['"]([a-z]+)\?`)

// GoPprofFingerprinter detects Go pprof debug endpoints via /debug/pprof/ index page.
type GoPprofFingerprinter struct{}

// GoExpvarFingerprinter detects Go expvar debug endpoints via /debug/vars.
type GoExpvarFingerprinter struct{}

// GoNetTraceFingerprinter detects Go x/net/trace endpoints via /debug/requests.
type GoNetTraceFingerprinter struct{}

// netTraceFamilyRegex extracts trace family names from the /debug/requests HTML.
// Real x/net/trace renders: <td class="family">familyName</td>
var netTraceFamilyRegex = regexp.MustCompile(`<td class="family">([^<]+)</td>`)

// maxMetadataEntries caps the number of entries stored in metadata lists
// to prevent attacker-controlled responses from inflating scan output.
const maxMetadataEntries = 100

func init() {
	Register(&GoPprofFingerprinter{})
	Register(&GoExpvarFingerprinter{})
	Register(&GoNetTraceFingerprinter{})
}

func (f *GoPprofFingerprinter) Name() string {
	return "go_pprof"
}

// ProbeEndpoint returns the path used for active detection.
// Go's pprof package serves an HTML index at /debug/pprof/ listing available profiles.
func (f *GoPprofFingerprinter) ProbeEndpoint() string {
	return "/debug/pprof/"
}

// Match returns true if this fingerprinter should attempt detection.
// Called for the probe "/debug/pprof/" response.
//
// Returns true if:
//  1. Status is 200 AND Content-Type is text/html (allows Fingerprint to
//     validate the pprof index page body)
func (f *GoPprofFingerprinter) Match(resp *http.Response) bool {
	// Status 200 with text/html — may be pprof index page.
	// Fingerprint() will validate the body contains "Types of profiles available"
	if resp.StatusCode == 200 && strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		return true
	}

	return false
}

// Fingerprint performs full detection and extracts Go pprof metadata.
// Must validate the actual pprof signature before returning a result,
// since Match() may produce false positives (e.g., any 200 text/html page).
func (f *GoPprofFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	metadata := make(map[string]any)

	// Must contain the distinctive pprof index page text
	bodyStr := string(body)
	hasProfilesText := strings.Contains(bodyStr, "Types of profiles available")

	// Must have confirmed pprof signal
	if !hasProfilesText {
		return nil, nil
	}

	// Signal 2: Extract exposed profiles from href links
	matches := pprofProfileRegex.FindAllStringSubmatch(bodyStr, -1)
	if len(matches) > 0 {
		profiles := make([]string, 0, len(matches))
		seen := make(map[string]bool)
		for _, match := range matches {
			if len(match) == 2 {
				profile := match[1]
				if !seen[profile] {
					profiles = append(profiles, profile)
					seen[profile] = true
				}
			}
		}
		if len(profiles) > 0 {
			metadata["exposed_profiles"] = profiles
		}
	}

	// Signal 3: Version extraction from Go version string (e.g., go1.21.5)
	version := ""
	if versionMatches := goVersionRegex.FindStringSubmatch(bodyStr); len(versionMatches) == 2 {
		version = versionMatches[1]
	}

	return &FingerprintResult{
		Technology: "go_pprof",
		Version:    version,
		CPEs:       []string{buildGoPprofCPE(version)},
		Metadata:   metadata,
	}, nil
}

func buildGoPprofCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:golang:go:%s:*:*:*:*:*:*:*", version)
}

// --- GoExpvarFingerprinter ---

func (f *GoExpvarFingerprinter) Name() string {
	return "go_expvar"
}

func (f *GoExpvarFingerprinter) ProbeEndpoint() string {
	return "/debug/vars"
}

func (f *GoExpvarFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode != 200 {
		return false
	}
	ct := resp.Header.Get("Content-Type")
	return strings.Contains(ct, "application/json") || strings.Contains(ct, "text/plain")
}

func (f *GoExpvarFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	var vars map[string]json.RawMessage
	if err := json.Unmarshal(body, &vars); err != nil {
		return nil, nil
	}

	memstatsRaw, hasMemstats := vars["memstats"]
	cmdlineRaw, hasCmdline := vars["cmdline"]

	// Go's expvar handler always publishes both memstats (object) and cmdline (array).
	// Require both to avoid false positives on generic JSON endpoints.
	memstatsValid := hasMemstats && len(memstatsRaw) > 0 && memstatsRaw[0] == '{'
	cmdlineValid := hasCmdline && len(cmdlineRaw) > 0 && cmdlineRaw[0] == '['
	if !memstatsValid || !cmdlineValid {
		return nil, nil
	}

	metadata := map[string]any{
		"has_memstats": memstatsValid,
		"has_cmdline":  cmdlineValid,
	}

	exposedVars := make([]string, 0, len(vars))
	for k := range vars {
		sanitized := sanitizeHTTPHeaderValue(k)
		if sanitized != "" {
			exposedVars = append(exposedVars, sanitized)
		}
	}
	sort.Strings(exposedVars)
	if len(exposedVars) > maxMetadataEntries {
		exposedVars = exposedVars[:maxMetadataEntries]
	}
	metadata["exposed_vars"] = exposedVars

	return &FingerprintResult{
		Technology: "go_expvar",
		CPEs:       []string{buildGoPprofCPE("")},
		Metadata:   metadata,
	}, nil
}

// --- GoNetTraceFingerprinter ---

func (f *GoNetTraceFingerprinter) Name() string {
	return "go_nettrace"
}

func (f *GoNetTraceFingerprinter) ProbeEndpoint() string {
	return "/debug/requests"
}

func (f *GoNetTraceFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *GoNetTraceFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode == 200 && strings.Contains(resp.Header.Get("Content-Type"), "text/html")
}

func (f *GoNetTraceFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	bodyStr := string(body)

	// Go's x/net/trace serves a page with <title>/debug/requests</title>
	// and a status table with id="tr-status". Both are distinctive markers.
	hasTitle := strings.Contains(bodyStr, "<title>/debug/requests</title>")
	hasTable := strings.Contains(bodyStr, `id="tr-status"`)
	if !hasTitle || !hasTable {
		return nil, nil
	}

	// Extract trace families from <td class="family">familyName</td>.
	// An idle server with no recorded traces has zero families — still a valid detection.
	matches := netTraceFamilyRegex.FindAllStringSubmatch(bodyStr, -1)

	families := make([]string, 0, len(matches))
	seen := make(map[string]bool)
	for _, match := range matches {
		if len(match) == 2 {
			sanitized := sanitizeHTTPHeaderValue(strings.TrimSpace(match[1]))
			if sanitized != "" && !seen[sanitized] {
				families = append(families, sanitized)
				seen[sanitized] = true
			}
			if len(families) >= maxMetadataEntries {
				break
			}
		}
	}

	metadata := map[string]any{
		"trace_families": families,
	}

	return &FingerprintResult{
		Technology: "go_nettrace",
		CPEs:       []string{buildGoPprofCPE("")},
		Metadata:   metadata,
	}, nil
}

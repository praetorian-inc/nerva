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
Package fingerprinters provides HTTP fingerprinting for DNN (formerly DotNetNuke).

# What We Detect

DNN is an ASP.NET content management system. This fingerprinter detects it
from a page response via the generator tag, DNN cookies, the
X-Compressed-By header, or DNN script and module paths.

# Detection Strategy

Tier-1 (any one alone is sufficient), priority order:
  - Meta generator: content starts with "DotNetNuke", "DNN Platform", or "DNN" plus a version
  - Response header: X-Compressed-By contains "DotNetNuke"
  - Cookies: .DOTNETNUKE or dnn_IsMobile
  - Body path: /DesktopModules/ together with a DNN script marker

Detection method priority for metadata:
generator > header > cookies > body_path

# Version Extraction

The meta generator tag carries the version when the site publishes one:

	<meta name="generator" content="DotNetNuke 5.6.8" />
	<meta name="generator" content="DNN Platform 9.13.3" />

A generator of "DotNetNuke" with no version still identifies the product.

# CPE

cpe:2.3:a:dnnsoftware:dotnetnuke:*:*:*:*:*:*:*:*
*/
package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// DNNFingerprinter detects DNN / DotNetNuke instances.
type DNNFingerprinter struct{}

// dnnGeneratorDetectRegex matches a DNN generator tag without requiring a version.
var dnnGeneratorDetectRegex = regexp.MustCompile(
	`(?i)<meta[^>]{0,200}?name=["']?generator["']?[^>]{0,200}?content=["'](?:DotNetNuke|DNN Platform|DNN)(?:\s|[0-9"'])`,
)

// dnnVersionRegex extracts a dotted version from the generator content.
var dnnVersionRegex = regexp.MustCompile(
	`(?i)content=["'](?:DotNetNuke|DNN Platform|DNN)\s+([0-9]+(?:\.[0-9]+){1,3})`,
)

// dnnVersionValidateRegex is the anchored validation gate.
var dnnVersionValidateRegex = regexp.MustCompile(
	`^[0-9]+(?:\.[0-9]+){1,3}$`,
)

func init() {
	Register(&DNNFingerprinter{})
}

// Name returns the fingerprinter identifier.
func (f *DNNFingerprinter) Name() string {
	return "dnn"
}

// Match returns true when the response status is in the 200-499 range.
func (f *DNNFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return false
	}
	return true
}

// Fingerprint performs detection and extracts technology information.
func (f *DNNFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return nil, nil
	}
	if len(body) > 2*1024*1024 {
		return nil, nil
	}
	if strings.Contains(string(body), ":*:") {
		return nil, nil
	}

	hasGenerator := dnnGeneratorDetectRegex.Match(body)
	hasHeader := dnnCompressedBy(resp)
	hasCookies := dnnHasCookies(resp)
	hasBodyPath := dnnBodyPath(body)

	if !hasGenerator && !hasHeader && !hasCookies && !hasBodyPath {
		return nil, nil
	}

	detectionMethod := "body_path"
	if hasCookies {
		detectionMethod = "cookies"
	}
	if hasHeader {
		detectionMethod = "header"
	}
	if hasGenerator {
		detectionMethod = "generator"
	}

	version := extractDNNVersion(body)
	metadata := map[string]any{
		"vendor":           "DNN Software",
		"product":          "DotNetNuke",
		"detection_method": detectionMethod,
	}
	if version != "" {
		metadata["version"] = version
	}

	return &FingerprintResult{
		Technology: "dotnetnuke",
		Version:    version,
		CPEs:       []string{buildDNNCPE(version)},
		Metadata:   metadata,
	}, nil
}

func dnnCompressedBy(resp *http.Response) bool {
	return strings.Contains(strings.ToLower(resp.Header.Get("X-Compressed-By")), "dotnetnuke")
}

func dnnHasCookies(resp *http.Response) bool {
	for _, c := range resp.Cookies() {
		if c.Name == ".DOTNETNUKE" || strings.EqualFold(c.Name, "dnn_IsMobile") {
			return true
		}
	}
	for _, raw := range resp.Header.Values("Set-Cookie") {
		low := strings.ToLower(raw)
		if strings.Contains(low, ".dotnetnuke=") || strings.HasPrefix(low, "dnn_ismobile=") {
			return true
		}
	}
	return false
}

func dnnBodyPath(body []byte) bool {
	low := strings.ToLower(string(body))
	if !strings.Contains(low, "/desktopmodules/") {
		return false
	}
	return strings.Contains(low, "dnn.js") ||
		strings.Contains(low, "dnncore.js") ||
		strings.Contains(low, "dnn.personabar") ||
		strings.Contains(low, "tabid=")
}

func extractDNNVersion(body []byte) string {
	m := dnnVersionRegex.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	version := string(m[1])
	if !dnnVersionValidateRegex.MatchString(version) {
		return ""
	}
	return version
}

func buildDNNCPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:dnnsoftware:dotnetnuke:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:a:dnnsoftware:dotnetnuke:%s:*:*:*:*:*:*:*", version)
}

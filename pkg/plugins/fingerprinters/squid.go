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
Package fingerprinters provides HTTP fingerprinting for Squid proxy.

# Detection Strategy

Squid is an HTTP forward/reverse proxy. Detection uses two complementary
signals from the root-page response:

  - Server header: "squid" or "squid/{version}" (case-insensitive)
  - Via header: "1.1 <host> (squid/{version})" pattern
  - Error page body: Squid's default error pages contain a footer with
    "Generated ... by <hostname> (squid/{version})" or the X-Squid-Error
    response header

A generic HTTP server that happens to return 200 OK with no Squid signals
is never identified as Squid (acceptance criterion #2).

# CPE

cpe:2.3:a:squid-cache:squid:{version}:*:*:*:*:*:*:*
*/
package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// SquidFingerprinter passively detects Squid proxy from the root-page
// response via Server/Via headers and error page body patterns.
type SquidFingerprinter struct{}

// squidServerRegex extracts the version from Server: squid/X.Y.Z headers.
var squidServerRegex = regexp.MustCompile(`(?i)^squid(?:/(\d+\.\d+(?:\.\d+)?))?$`)

// squidViaRegex extracts the version from Via: 1.1 hostname (squid/X.Y.Z).
var squidViaRegex = regexp.MustCompile(`(?i)\(squid/(\d+\.\d+(?:\.\d+)?)\)`)

// squidBodyRegex matches Squid's default error page footer:
// "Generated ... by hostname (squid/X.Y.Z)"
var squidBodyRegex = regexp.MustCompile(`(?i)Generated\b[^<]*\bby\b[^<]*\(squid/(\d+\.\d+(?:\.\d+)?)\)`)

// squidVersionRegex validates extracted version strings for CPE inclusion.
var squidVersionRegex = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?$`)

func init() {
	Register(&SquidFingerprinter{})
}

func (f *SquidFingerprinter) Name() string {
	return "squid"
}

func (f *SquidFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode > 599 {
		return false
	}
	server := resp.Header.Get("Server")
	if squidServerRegex.MatchString(server) {
		return true
	}
	via := resp.Header.Get("Via")
	if squidViaRegex.MatchString(via) {
		return true
	}
	if resp.Header.Get("X-Squid-Error") != "" {
		return true
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/html")
}

func (f *SquidFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode > 599 {
		return nil, nil
	}

	if len(body) > 2*1024*1024 {
		return nil, nil
	}

	version := ""
	detectionMethod := ""

	// Check Server header first (strongest signal).
	if m := squidServerRegex.FindStringSubmatch(resp.Header.Get("Server")); m != nil {
		detectionMethod = "server_header"
		if len(m) > 1 && m[1] != "" {
			version = m[1]
		}
	}

	// Check Via header as secondary signal.
	if detectionMethod == "" {
		if m := squidViaRegex.FindStringSubmatch(resp.Header.Get("Via")); m != nil {
			detectionMethod = "via_header"
			if len(m) > 1 && m[1] != "" {
				version = m[1]
			}
		}
	}

	// Check X-Squid-Error header.
	if detectionMethod == "" && resp.Header.Get("X-Squid-Error") != "" {
		detectionMethod = "x_squid_error_header"
	}

	// Check body for Squid error page footer.
	if detectionMethod == "" && len(body) > 0 {
		if m := squidBodyRegex.FindSubmatch(body); m != nil {
			detectionMethod = "error_page"
			if len(m) > 1 && len(m[1]) > 0 {
				version = string(m[1])
			}
		}
	}

	if detectionMethod == "" {
		return nil, nil
	}

	metadata := map[string]any{
		"detection_method": detectionMethod,
	}
	if squidError := resp.Header.Get("X-Squid-Error"); squidError != "" {
		metadata["squid_error"] = sanitizeHTTPHeaderValue(squidError)
	}

	return &FingerprintResult{
		Technology: "squid",
		Version:    version,
		CPEs:       []string{buildSquidCPE(version)},
		Metadata:   metadata,
	}, nil
}

func buildSquidCPE(version string) string {
	if version == "" || !squidVersionRegex.MatchString(version) {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:squid-cache:squid:%s:*:*:*:*:*:*:*", version)
}

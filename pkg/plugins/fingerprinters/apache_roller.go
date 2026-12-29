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

// ApacheRollerPassiveFingerprinter detects Roller on any page via
// /roller-ui/ resource paths, the "Powered by" footer, and feed
// generator tags. No ProbeEndpoint: runs on the root-page response.
type ApacheRollerPassiveFingerprinter struct{}

// ApacheRollerLoginFingerprinter actively probes /roller-ui/login.rol,
// the non-redirecting login page. Also detects Roller from a 302
// redirect on /roller-ui/ by inspecting the Location header.
type ApacheRollerLoginFingerprinter struct{}

// Matches the footer: "Powered by <a ...>Apache Roller</a> 6.1.2" or
// "Powered by Apache Roller 6.1.2" with optional version.
var rollerPoweredByRegex = regexp.MustCompile(`(?i)Powered\s+by\s+(?:<a[^>]*>)?Apache\s+Roller(?:</a>)?\s*(\d+\.\d+(?:\.\d+)?)?\b`)

// Matches Atom/RSS feed generator: <generator>Apache Roller 6.1.2</generator>
var rollerGeneratorRegex = regexp.MustCompile(`(?i)<generator[^>]*>Apache\s+Roller\s*(\d+\.\d+(?:\.\d+)?)?</generator>`)

// Matches the Roller login form: action="...j_security_check" with
// Roller-specific form fields.
var rollerLoginFormRegex = regexp.MustCompile(`(?i)<form[^>]*action=["'][^"']*j_security_check["'][^>]*>`)

var rollerCPEVersionRegex = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?$`)

func init() {
	Register(&ApacheRollerPassiveFingerprinter{})
	Register(&ApacheRollerLoginFingerprinter{})
}

func buildApacheRollerCPE(version string) string {
	if version == "" || !rollerCPEVersionRegex.MatchString(version) {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:apache:roller:%s:*:*:*:*:*:*:*", version)
}

// ── ApacheRollerPassiveFingerprinter ────────────────────────────────────────

func (f *ApacheRollerPassiveFingerprinter) Name() string {
	return "apache_roller"
}

func (f *ApacheRollerPassiveFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/html") || strings.Contains(ct, "xml")
}

func (f *ApacheRollerPassiveFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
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
	version := ""
	detectionMethod := ""

	// Check for /roller-ui/ resource paths (CSS, rendering, theme).
	// These are distinctive to Roller and appear in every themed page.
	hasRollerResources := strings.Contains(bodyStr, "/roller-ui/rendering/") ||
		strings.Contains(bodyStr, "/roller-ui/theme/") ||
		strings.Contains(bodyStr, "/roller-ui/images/")

	// Check for "Powered by Apache Roller" footer (may include version).
	if m := rollerPoweredByRegex.FindStringSubmatch(bodyStr); m != nil {
		detectionMethod = "powered_by_footer"
		if len(m) > 1 && m[1] != "" {
			version = m[1]
		}
	}

	// Check feed generator tag.
	if detectionMethod == "" {
		if m := rollerGeneratorRegex.FindStringSubmatch(bodyStr); m != nil {
			detectionMethod = "feed_generator"
			if len(m) > 1 && m[1] != "" {
				version = m[1]
			}
		}
	}

	// Fall back to resource path detection (no version available).
	if detectionMethod == "" && hasRollerResources {
		detectionMethod = "roller_ui_resources"
	}

	if detectionMethod == "" {
		return nil, nil
	}

	return &FingerprintResult{
		Technology: "apache_roller",
		Version:    version,
		CPEs:       []string{buildApacheRollerCPE(version)},
		Metadata: map[string]any{
			"detection_method": detectionMethod,
		},
	}, nil
}

// ── ApacheRollerLoginFingerprinter ──────────────────────────────────────────

func (f *ApacheRollerLoginFingerprinter) Name() string {
	return "apache_roller_login"
}

func (f *ApacheRollerLoginFingerprinter) ProbeEndpoint() string {
	return "/roller-ui/login.rol"
}

func (f *ApacheRollerLoginFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *ApacheRollerLoginFingerprinter) Match(resp *http.Response) bool {
	// Accept 2xx (login page served) and 3xx (Roller-specific redirect).
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		if resp.StatusCode >= 300 {
			return isRollerRedirect(resp.Header.Get("Location"))
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		return strings.Contains(ct, "text/html")
	}
	return false
}

// isRollerRedirect returns true when the Location header points to a
// Roller-specific path that is NOT just the probe path echoed back
// (e.g., HTTP→HTTPS upgrade preserving /roller-ui/login.rol).
func isRollerRedirect(loc string) bool {
	// Extract the path from the Location (may be absolute or relative).
	path := loc
	if idx := strings.Index(loc, "://"); idx >= 0 {
		rest := loc[idx+3:]
		if slashIdx := strings.Index(rest, "/"); slashIdx >= 0 {
			path = rest[slashIdx:]
		}
	}
	// Strip query string — /roller-ui/ in a query param (e.g., SSO
	// redirect_uri) is not evidence of Roller.
	if idx := strings.Index(path, "?"); idx >= 0 {
		path = path[:idx]
	}
	if !strings.Contains(path, "/roller-ui/") {
		return false
	}
	// Reject if the redirect is just echoing the probe path back.
	return path != "/roller-ui/login.rol"
}

func (f *ApacheRollerLoginFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if isRollerRedirect(resp.Header.Get("Location")) {
			return &FingerprintResult{
				Technology: "apache_roller_login",
				CPEs:       []string{buildApacheRollerCPE("")},
				Metadata: map[string]any{
					"detection_method": "login_redirect",
				},
			}, nil
		}
		return nil, nil
	}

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

	// Require BOTH j_security_check form AND /roller-ui/ resource paths
	// to avoid false positives from generic Java container-managed auth.
	hasLoginForm := rollerLoginFormRegex.MatchString(bodyStr)
	hasRollerResources := strings.Contains(bodyStr, "/roller-ui/")

	if !hasLoginForm || !hasRollerResources {
		return nil, nil
	}

	version := ""
	if m := rollerPoweredByRegex.FindStringSubmatch(bodyStr); m != nil {
		if len(m) > 1 && m[1] != "" {
			version = m[1]
		}
	}

	detectionMethod := "login_page"
	if hasLoginForm {
		detectionMethod = "login_form"
	}

	return &FingerprintResult{
		Technology: "apache_roller_login",
		Version:    version,
		CPEs:       []string{buildApacheRollerCPE(version)},
		Metadata: map[string]any{
			"detection_method": detectionMethod,
		},
	}, nil
}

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
Package fingerprinters provides HTTP fingerprinting for the Squid caching proxy.

# What We Detect

  - Squid forward/caching proxy (verified against 5.9, 6.13, and 7.7 with
    default configuration) listening on the scanned port.
  - Squid with httpd_suppress_version_string on ("Server: squid" with no
    version); reported with a wildcard-version CPE.

A plain origin-form GET / sent to a Squid proxy port is not a valid proxy
request, so Squid answers with its own error page:

	HTTP/1.1 400 Bad Request
	Server: squid/6.13
	X-Squid-Error: ERR_INVALID_URL 0
	Via: 1.1 <hostname> (squid/6.13)

and a body footer "Generated <date> by <hostname> (squid/6.13)".

# What We Do NOT Detect

  - Responses that only carry a Squid Via header. "Via: 1.1 host (squid/x)"
    behind a different Server header means a Squid hop somewhere upstream,
    not that this listener is Squid.
  - Squid error-page markup in a body served under a different Server header
    with no X-Squid-Error header (the body is a corroborating signal only).
  - Squid 5xx responses (e.g. ERR_CONNECT_FAIL 503). They are rejected to stay
    consistent with the other fingerprinters; the GET / probe returns 400 on a
    stock Squid, so 5xx carries no extra identity.
  - Other proxies (Varnish, Apache Traffic Server, nginx, HAProxy) and
    Squid add-ons with a Squid-like name (e.g. SquidGuard).

# Security Context

PCI DSS ASV scanning requires internet-exposed proxy servers to be reported.
An internet-reachable forward proxy can be abused as an open relay to reach
internal networks or to launder attacker traffic when its http_access rules
are permissive. This fingerprinter only identifies the product and version;
it does not test relaying, and an error page alone is not evidence of
anonymous access, so no severity or finding is emitted.

# Active Probe Safety

No active probe is used. Detection runs passively on the response to the
standard GET / issued by the HTTP plugin.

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

// SquidFingerprinter detects Squid caching proxy instances.
type SquidFingerprinter struct{}

// squidServerSignalRegex matches a Server header that identifies Squid itself:
// "squid", "squid/6.13", "Squid 4.10". The boundary after "squid" rejects
// look-alike products such as "SquidGuard".
var squidServerSignalRegex = regexp.MustCompile(`(?i)^squid(?:[/\s]|$)`)

// squidServerVersionRegex captures the raw version token from the Server header.
// The token is validated by squidVersionValidateRegex before use.
var squidServerVersionRegex = regexp.MustCompile(`(?i)^squid/([^\s()]+)`)

// squidCommentVersionRegex captures the version from "(squid/<v>)", which
// appears in the Via header and in the error-page footer.
var squidCommentVersionRegex = regexp.MustCompile(`(?i)\(squid/([^\s()]+)\)`)

// squidVersionValidateRegex is the anchored validation gate applied after
// extraction: digits and dots, 2 to 4 groups. Rejects "7.0.0-VCS",
// "2.7.STABLE9", "6.13:*:*", and single-group values.
var squidVersionValidateRegex = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,3}$`)

// squidErrorCodeRegex validates the error code token of X-Squid-Error
// ("ERR_INVALID_URL 0" -> "ERR_INVALID_URL").
var squidErrorCodeRegex = regexp.MustCompile(`^ERR_[A-Z0-9_]{1,60}$`)

func init() {
	Register(&SquidFingerprinter{})
}

// Name returns the fingerprinter identifier.
func (f *SquidFingerprinter) Name() string {
	return "squid"
}

// Match returns true when a definitive Squid header is present: a Server
// header naming Squid, or an X-Squid-Error header. 4xx is accepted because the
// Squid signature page for GET / is a 400. 5xx and 1xx are rejected.
func (f *SquidFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return false
	}
	return hasSquidHeaderSignal(resp)
}

// Fingerprint performs full detection and extracts technology information.
//
// Detection requires a definitive header signal (see Match). Via headers and
// the body footer never fire on their own; they are only used as version
// fallbacks once the listener has been identified as Squid.
//
// Version extraction priority: Server header, then Via, then the error-page
// footer. Empty version yields a wildcard CPE.
func (f *SquidFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return nil, nil
	}
	// Squid error pages are a few KiB; larger bodies are not a Squid page.
	if len(body) > 2*1024*1024 {
		return nil, nil
	}

	serverHeader := resp.Header.Get("Server")
	hasServerSignal := squidServerSignalRegex.MatchString(serverHeader)
	squidError := resp.Header.Get("X-Squid-Error")
	if !hasServerSignal && squidError == "" {
		return nil, nil
	}

	detectionMethod := "server_header"
	if !hasServerSignal {
		detectionMethod = "x_squid_error"
	}

	version := extractSquidVersion(resp, body)

	metadata := map[string]any{
		"vendor":           "squid-cache",
		"product":          "Squid",
		"detection_method": detectionMethod,
	}
	if version != "" {
		metadata["version"] = version
	}
	if serverHeader != "" {
		metadata["server_header"] = sanitizeHTTPHeaderValue(serverHeader)
	}
	if code := extractSquidErrorCode(squidError); code != "" {
		metadata["squid_error"] = code
	}

	return &FingerprintResult{
		Technology: "squid",
		Version:    version,
		CPEs:       []string{buildSquidCPE(version)},
		Metadata:   metadata,
	}, nil
}

// hasSquidHeaderSignal reports whether the response carries a definitive
// Squid header: Server naming Squid, or a non-empty X-Squid-Error.
func hasSquidHeaderSignal(resp *http.Response) bool {
	return squidServerSignalRegex.MatchString(resp.Header.Get("Server")) ||
		resp.Header.Get("X-Squid-Error") != ""
}

// extractSquidVersion returns a validated version from, in priority order,
// the Server header, the Via header, and the error-page footer. The footer is
// only consulted when the body also contains Squid error-page markup (ERR_).
// Returns "" when no valid version is found.
func extractSquidVersion(resp *http.Response, body []byte) string {
	if m := squidServerVersionRegex.FindStringSubmatch(resp.Header.Get("Server")); m != nil {
		if squidVersionValidateRegex.MatchString(m[1]) {
			return m[1]
		}
	}

	// The nearest hop is appended last, so prefer the last Squid entry.
	if all := squidCommentVersionRegex.FindAllStringSubmatch(resp.Header.Get("Via"), -1); len(all) > 0 {
		if v := all[len(all)-1][1]; squidVersionValidateRegex.MatchString(v) {
			return v
		}
	}

	if strings.Contains(string(body), "ERR_") {
		if m := squidCommentVersionRegex.FindSubmatch(body); m != nil {
			if v := string(m[1]); squidVersionValidateRegex.MatchString(v) {
				return v
			}
		}
	}

	return ""
}

// extractSquidErrorCode returns the validated error code token from an
// X-Squid-Error header value ("ERR_INVALID_URL 0" -> "ERR_INVALID_URL"), or ""
// when the value is empty or does not look like a Squid error code.
func extractSquidErrorCode(headerValue string) string {
	fields := strings.Fields(headerValue)
	if len(fields) == 0 || !squidErrorCodeRegex.MatchString(fields[0]) {
		return ""
	}
	return fields[0]
}

// buildSquidCPE constructs a CPE 2.3 string for Squid.
// NVD vendor/product: squid-cache:squid.
// When version is empty, a wildcard CPE is emitted.
func buildSquidCPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:squid-cache:squid:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:a:squid-cache:squid:%s:*:*:*:*:*:*:*", version)
}

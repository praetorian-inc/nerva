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
Package fingerprinters provides HTTP fingerprinting for L-Soft LISTSERV, the
email list management server, via its web interface CGI ("wa").

# What We Detect

  - The LISTSERV web interface CGI on Windows/IIS, where the installer
    publishes it as /scripts/wa.exe.
  - The LISTSERV web interface CGI on Unix/Apache, where it is conventionally
    installed as /cgi-bin/wa.
  - The web interface version (for example "17.5"), its build date and, when
    reported, the build architecture.

# What We Do NOT Detect

  - LISTSERV servers whose web interface is not installed, or is published
    under a non-default path (the CGI location is chosen by the site).
  - Deployments where a reverse proxy or web application firewall blocks the
    version query string.
  - The LISTSERV mail engine itself (lsv / LSV.EXE); that speaks SMTP and is
    out of scope for an HTTP fingerprinter.
  - LISTSERV Maestro, a separate Java product.

# Detection Strategy

The web interface answers the query string "DEBUG-SHOW-VERSION" with a short
unauthenticated page of exactly this shape:

	WA version 17.5<br>
	Build date: 6 May 2026 (64-bit)<br>
	listserv.example.org

Detection requires an HTTP 200 whose body begins with the "WA version" line
followed immediately by the "Build date:" line. Both lines are required and
the match is anchored to the start of the body, so an unrelated page that
merely quotes either phrase does not match.

# Version Extraction

The version is taken from the "WA version" line and validated against a strict
pattern before it is placed in a CPE. A value that fails validation still
counts as a detection, with the CPE version wildcarded. The build date is
reported as metadata only; it is not part of the CPE.

# Deployment Shapes and Probe Safety

Two fingerprinters share the detection logic, one per conventional CGI path.
Both report the same Technology ("listserv") because they describe the same
product reached by a different path. Each sends a single unauthenticated GET
with no request body. No write operations or authentication attempts are made.

# CPE

cpe:2.3:a:lsoft:listserv:{version}:*:*:*:*:*:*:*
*/
package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
)

// listservMaxBodySize caps the body scanned by fingerprintListserv. The version
// page is well under 1 KiB; anything much larger is some other page.
const listservMaxBodySize = 16 * 1024

// listservVersionQuery is the query string that makes wa print its version page.
const listservVersionQuery = "?DEBUG-SHOW-VERSION"

// listservVersionPageRegex matches the start of the wa version page and
// captures the version (1) and the raw build-date text (2).
// Example: "WA version 17.5<br>\nBuild date: 6 May 2026 (64-bit)<br>\nhost"
var listservVersionPageRegex = regexp.MustCompile(
	`\A\s*WA version ([^<\r\n]{1,32}?)\s*<br>\s*Build date: ([^<\r\n]{1,64}?)\s*<br>`)

// listservVersionValidateRegex is the anchored validator applied before a
// version is emitted into a CPE. Examples: "17.5", "16.5", "17.0-2021a".
var listservVersionValidateRegex = regexp.MustCompile(`^[0-9]{1,3}(?:\.[0-9]{1,3}){1,2}(?:-[0-9A-Za-z]{1,12})?$`)

// listservBuildRegex splits the build-date text into the date (1) and the
// optional architecture in bits (2). Example: "6 May 2026 (64-bit)".
var listservBuildRegex = regexp.MustCompile(`^([0-9]{1,2} [A-Za-z]{3,9} [0-9]{4})(?: \(([0-9]{2})-bit\))?$`)

func init() {
	Register(&ListservFingerprinter{})
	Register(&ListservCGIFingerprinter{})
}

// ── FP1: ListservFingerprinter (Windows/IIS, /scripts/wa.exe) ─────────────────

// ListservFingerprinter detects the LISTSERV web interface at the path used by
// the Windows installer.
type ListservFingerprinter struct{}

// Name returns the fingerprinter identifier.
func (f *ListservFingerprinter) Name() string { return "listserv" }

// ProbeEndpoint returns the Windows web interface path with the version query.
func (f *ListservFingerprinter) ProbeEndpoint() string {
	return "/scripts/wa.exe" + listservVersionQuery
}

// ProbeAccept requests HTML; the version page is served as text/html.
func (f *ListservFingerprinter) ProbeAccept() string { return "text/html" }

// Match is a fast pre-filter shared with ListservCGIFingerprinter.
func (f *ListservFingerprinter) Match(resp *http.Response) bool { return matchListserv(resp) }

// Fingerprint performs LISTSERV detection, shared with ListservCGIFingerprinter.
func (f *ListservFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	return fingerprintListserv(resp, body)
}

// ── FP2: ListservCGIFingerprinter (Unix/Apache, /cgi-bin/wa) ──────────────────

// ListservCGIFingerprinter detects the LISTSERV web interface at the
// conventional Unix CGI path.
//
// Name is distinct from ListservFingerprinter's because the registry keys probe
// endpoints on Name(); Technology is "listserv" for both.
type ListservCGIFingerprinter struct{}

// Name returns the fingerprinter identifier.
func (f *ListservCGIFingerprinter) Name() string { return "listserv_cgi" }

// ProbeEndpoint returns the Unix web interface path with the version query.
func (f *ListservCGIFingerprinter) ProbeEndpoint() string {
	return "/cgi-bin/wa" + listservVersionQuery
}

// ProbeAccept requests HTML; the version page is served as text/html.
func (f *ListservCGIFingerprinter) ProbeAccept() string { return "text/html" }

// Match is a fast pre-filter shared with ListservFingerprinter.
func (f *ListservCGIFingerprinter) Match(resp *http.Response) bool { return matchListserv(resp) }

// Fingerprint performs LISTSERV detection, shared with ListservFingerprinter.
func (f *ListservCGIFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	return fingerprintListserv(resp, body)
}

// ── Shared detection logic ────────────────────────────────────────────────────

// matchListserv is the pre-filter: the version page is always an HTTP 200.
func matchListserv(resp *http.Response) bool {
	return resp.StatusCode == http.StatusOK
}

// fingerprintListserv confirms the wa version page and extracts the version
// and build metadata.
func fingerprintListserv(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	if len(body) == 0 || len(body) > listservMaxBodySize {
		return nil, nil
	}

	m := listservVersionPageRegex.FindSubmatch(body)
	if m == nil {
		return nil, nil
	}

	metadata := map[string]any{
		"vendor":    "L-Soft",
		"product":   "LISTSERV",
		"component": "wa",
	}

	version := string(m[1])
	if !listservVersionValidateRegex.MatchString(version) {
		version = ""
	}

	if b := listservBuildRegex.FindStringSubmatch(string(m[2])); b != nil {
		metadata["build_date"] = b[1]
		if b[2] != "" {
			metadata["architecture"] = b[2] + "-bit"
		}
	}

	return &FingerprintResult{
		Technology: "listserv",
		Version:    version,
		CPEs:       []string{buildListservCPE(version)},
		Metadata:   metadata,
	}, nil
}

// buildListservCPE returns the LISTSERV CPE, wildcarding an unknown version.
func buildListservCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:lsoft:listserv:%s:*:*:*:*:*:*:*", version)
}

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
    installed as /cgi-bin/wa, or as /cgi-bin/wa.exe on some installs.
  - The web interface version (for example "17.5"), its build date, the server
    hostname and, when reported, the build architecture.
  - LISTSERV web interface pages already fetched by the scan (passively), via
    the "Powered by LISTSERV" footer (but not "Powered by LISTSERV Maestro"),
    the "LISTSERV email list manager" title text, or the menu-listserv
    element id.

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

A passive fingerprinter also inspects ordinary pages returned by the scan
(HTTP 200, HTML or plain text) for LISTSERV-specific web interface markers. A
bare mention of the word "LISTSERV" is not enough; one of the specific markers
listed above is required. A "Powered by LISTSERV" footer counts only when it
is not followed by "Maestro", since LISTSERV Maestro is a separate product.
Bodies larger than 2 MiB are not scanned.

Passive detections carry no version and no CPE. The page markers reveal no
version, so the only possible CPE would be a wildcard. The HTTP engine
concatenates CPEs from every matching fingerprinter without reconciling them,
so a wildcard alongside the versioned CPE from an active probe would match
every LISTSERV CVE regardless of version. Technology and metadata still
record the passive detection.

# Version Extraction

The version is taken from the "WA version" line and validated against a strict
pattern. A value that fails validation still counts as a detection, with the
CPE version wildcarded. A validated value is always reported as the
"wa_version" metadata field.

LISTSERV renumbered from 1.8e straight to 14.0, so every product release
before 14.0 is 1.x, and the separately numbered WA versions seen on older
releases are low numbers (LISTSERV 14.5 can report "WA version 2.3.42"). A WA
major number of 14 or more can therefore only be a product-aligned version, and
is used as the product version and CPE version. Anything lower is ambiguous:
the version is left empty and the CPE version wildcarded.

The build date is reported as metadata only; it is not part of the CPE. The
line following the build date, when it is exactly a hostname, is reported as
the "hostname" metadata field.

# Deployment Shapes and Probe Safety

Three active fingerprinters share the detection logic, one per conventional
CGI path (/scripts/wa.exe, /cgi-bin/wa, /cgi-bin/wa.exe). All report the same
Technology ("listserv") because they describe the same product reached by a
different path. Each sends a single unauthenticated GET with no request body.
The passive web interface fingerprinter sends no requests of its own. No write
operations or authentication attempts are made.

# CPE

cpe:2.3:a:lsoft:listserv:{version}:*:*:*:*:*:*:*

Emitted by the active fingerprinters only; the passive fingerprinter emits no
CPE.
*/
package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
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

// listservHostnameRegex captures the server hostname (1) when it is the whole
// line following the build-date line. Example: "\nlistserv.example.org<br>".
var listservHostnameRegex = regexp.MustCompile(`\A\s*([A-Za-z0-9][A-Za-z0-9.-]{0,252})[ \t]*(?:<|\r|\n|\z)`)

// listservProductMinMajor is the lowest WA major number treated as the
// LISTSERV product version. LISTSERV renumbered from 1.8e straight to 14.0, so
// every product release before 14.0 is 1.x, and separately numbered WA
// versions on older releases are low numbers such as 2.3.42 (LISTSERV 14.5).
// A WA major of 14 or more can only be product-aligned; anything lower is
// ambiguous and gets a wildcard CPE.
const listservProductMinMajor = 14

// listservWebMaxBodySize caps the body scanned by ListservWebFingerprinter.
// Larger bodies are rejected, matching the sibling passive HTML fingerprinters.
const listservWebMaxBodySize = 2 * 1024 * 1024 // 2 MiB

// listservWebMarkers are LISTSERV-specific web interface markers. Any one is
// sufficient for passive detection; a bare "LISTSERV" mention is not. The
// "Powered by LISTSERV" footer is checked separately by listservPoweredByRegex.
//
// The id marker requires whitespace before "id=" because an HTML attribute is
// always preceded by whitespace; this rejects data-id="menu-listserv", where
// "-" would satisfy a \b word boundary.
var listservWebMarkers = []*regexp.Regexp{
	regexp.MustCompile(`(?i)LISTSERV email list manager`),
	regexp.MustCompile(`(?i)\sid=["']menu-listserv["']`),
}

// listservPoweredByRegex matches the "Powered by LISTSERV" footer. An
// occurrence counts only when listservMaestroSuffixRegex does not match the
// text after it, since Go regexp has no negative lookahead.
var listservPoweredByRegex = regexp.MustCompile(`(?i)Powered by LISTSERV`)

// listservMaestroSuffixRegex matches the "Maestro" suffix that marks the
// separate LISTSERV Maestro product. Example: " Maestro" after the footer.
var listservMaestroSuffixRegex = regexp.MustCompile(`(?i)\A\s*Maestro`)

func init() {
	Register(&ListservFingerprinter{})
	Register(&ListservCGIFingerprinter{})
	Register(&ListservCGIExeFingerprinter{})
	Register(&ListservWebFingerprinter{})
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

// ── FP3: ListservCGIExeFingerprinter (/cgi-bin/wa.exe) ────────────────────────

// ListservCGIExeFingerprinter detects the LISTSERV web interface published
// under /cgi-bin with the Windows executable name.
//
// Name is distinct from the other active fingerprinters' because the registry
// keys probe endpoints on Name(); Technology is "listserv" for all of them.
type ListservCGIExeFingerprinter struct{}

// Name returns the fingerprinter identifier.
func (f *ListservCGIExeFingerprinter) Name() string { return "listserv_cgi_exe" }

// ProbeEndpoint returns the /cgi-bin/wa.exe path with the version query.
func (f *ListservCGIExeFingerprinter) ProbeEndpoint() string {
	return "/cgi-bin/wa.exe" + listservVersionQuery
}

// ProbeAccept requests HTML; the version page is served as text/html.
func (f *ListservCGIExeFingerprinter) ProbeAccept() string { return "text/html" }

// Match is a fast pre-filter shared with the other active fingerprinters.
func (f *ListservCGIExeFingerprinter) Match(resp *http.Response) bool { return matchListserv(resp) }

// Fingerprint performs LISTSERV detection, shared with the other active
// fingerprinters.
func (f *ListservCGIExeFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	return fingerprintListserv(resp, body)
}

// ── FP4: ListservWebFingerprinter (passive web interface markers) ────────────

// ListservWebFingerprinter passively detects LISTSERV web interface pages
// already fetched by the scan. It sends no probe of its own.
type ListservWebFingerprinter struct{}

// Name returns the fingerprinter identifier.
func (f *ListservWebFingerprinter) Name() string { return "listserv_web" }

// Match accepts HTTP 200 responses that are HTML, plain text, or untyped.
func (f *ListservWebFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "html") || strings.Contains(ct, "text/plain")
}

// Fingerprint reports LISTSERV when the body carries a web interface marker.
func (f *ListservWebFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) {
		return nil, nil
	}
	if len(body) > listservWebMaxBodySize {
		return nil, nil
	}
	if !listservHasWebMarker(body) {
		return nil, nil
	}
	// No CPE: the markers carry no version, and a wildcard CPE would sit
	// unreconciled beside the active probe's versioned CPE (see package doc).
	return &FingerprintResult{
		Technology: "listserv",
		Version:    "",
		Metadata: map[string]any{
			"vendor":    "L-Soft",
			"product":   "LISTSERV",
			"component": "web-interface",
		},
	}, nil
}

// listservHasWebMarker reports whether body contains any LISTSERV web
// interface marker.
func listservHasWebMarker(body []byte) bool {
	for _, re := range listservWebMarkers {
		if re.Match(body) {
			return true
		}
	}
	return listservHasPoweredBy(body)
}

// listservHasPoweredBy reports whether body contains a "Powered by LISTSERV"
// footer that is not "Powered by LISTSERV Maestro". Every occurrence is
// checked, so a page naming both products still matches.
func listservHasPoweredBy(body []byte) bool {
	for _, loc := range listservPoweredByRegex.FindAllIndex(body, -1) {
		if !listservMaestroSuffixRegex.Match(body[loc[1]:]) {
			return true
		}
	}
	return false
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
	if version != "" {
		metadata["wa_version"] = version
	}
	version = listservProductVersion(version)

	if b := listservBuildRegex.FindStringSubmatch(string(m[2])); b != nil {
		metadata["build_date"] = b[1]
		if b[2] != "" {
			metadata["architecture"] = b[2] + "-bit"
		}
	}

	if h := listservHostnameRegex.FindSubmatch(body[len(m[0]):]); h != nil {
		metadata["hostname"] = string(h[1])
	}

	return &FingerprintResult{
		Technology: "listserv",
		Version:    version,
		CPEs:       []string{buildListservCPE(version)},
		Metadata:   metadata,
	}, nil
}

// listservProductVersion returns waVersion when it is also the LISTSERV
// product version (major number >= 14), and "" otherwise. Example: "17.0-2021a"
// returns "17.0-2021a"; "2.3.42" returns "".
func listservProductVersion(waVersion string) string {
	majorStr, _, _ := strings.Cut(waVersion, ".")
	major, err := strconv.Atoi(majorStr)
	if err != nil || major < listservProductMinMajor {
		return ""
	}
	return waVersion
}

// buildListservCPE returns the LISTSERV CPE, wildcarding an unknown version.
func buildListservCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:lsoft:listserv:%s:*:*:*:*:*:*:*", version)
}

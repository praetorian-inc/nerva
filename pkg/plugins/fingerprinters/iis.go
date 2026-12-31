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
Package fingerprinters provides HTTP fingerprinting for Microsoft Internet
Information Services (IIS).

# What We Detect

Microsoft Internet Information Services (IIS) — all versions from IIS 6.0+
(Windows Server 2003+). Detection is fully header-driven: no active probe is
needed because IIS is reliably identified via the Server and X-Powered-By
response headers that it emits by default.

# What We Do NOT Detect

  - IIS Express: a development server distributed with Visual Studio. It is a
    separate product with a different CPE and distinct security characteristics.
  - Azure App Service: although Azure App Service runs on IIS internally, its
    responses are fronted by Azure's infrastructure. The Server header does not
    report "Microsoft-IIS" in the standard way, and the security characteristics
    differ from on-premises IIS.

# Security Context

IIS version directly maps to Windows Server version, enabling OS-level
vulnerability assessment without additional probing. The mapping is encoded in
iisWindowsVersionMap. IIS combined with ASP.NET is a frequent target for .NET
deserialization attacks (e.g., ViewState deserialization, gadget chains against
ObjectStateFormatter). Exposed IIS instances may also be affected by historical
CVEs such as CVE-2017-7269 (IIS 6.0 WebDAV buffer overflow, CVSS 9.8).

# Detection Signals

Definitive signals (at least one required to fire):

  - Server: Microsoft-IIS/{version} — present on nearly all IIS versions.
  - X-Powered-By: ASP.NET — ASP.NET runs exclusively on IIS in production.
  - X-AspNet-Version: {version} — only IIS/ASP.NET emits this header.

Corroborating signal (not sufficient alone):

  - Default welcome page body: title contains "IIS Windows Server" or
    "Internet Information Services".

# CPE

cpe:2.3:a:microsoft:internet_information_services:{version}:*:*:*:*:*:*:*
*/
package fingerprinters

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/html"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// IISFingerprinter detects Microsoft Internet Information Services via HTTP
// response headers. No active probe is required.
type IISFingerprinter struct{}

// iisServerVersionRegex extracts the IIS version from the Server response header.
// Examples: "Microsoft-IIS/10.0", "Microsoft-IIS/8.5", "microsoft-iis/7.5".
// Capture group 1 = version string (1–4 dotted digit groups).
var iisServerVersionRegex = regexp.MustCompile(
	`(?i)Microsoft-IIS/([0-9]+(?:\.[0-9]+){0,3})`,
)

// iisVersionValidateRegex is the anchored second-stage validator applied after
// iisServerVersionRegex. Rejects partial matches, dot-edge cases, and any
// value that does not consist solely of digits and dots.
var iisVersionValidateRegex = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){0,3}$`)

// iisAspNetVersionRegex validates the X-AspNet-Version header value.
// The header value IS the version (e.g., "4.0.30319"), so we validate it
// directly with an anchored pattern.
var iisAspNetVersionRegex = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+){1,3})$`)

// iisDefaultPageRegex detects the IIS default welcome page in a response body
// by matching the title element content.
var iisDefaultPageRegex = regexp.MustCompile(
	`(?i)<title[^>]*>\s*(?:IIS\s+Windows\s+Server|Internet\s+Information\s+Services)\s*</title>`,
)

// iisDotNetCLRVersionRegex extracts a .NET or .NET CLR version from the
// X-Powered-By header. Examples: "ASP.NET", "ASP.NET (.NET CLR 4.0.30319)",
// ".NET 8.0", ".NET CLR 2.0.50727".
var iisDotNetCLRVersionRegex = regexp.MustCompile(
	`(?i)\.NET(?:\s+CLR)?\s+([0-9]+(?:\.[0-9]+){1,3})`,
)

// iisWindowsVersionMap maps IIS major.minor version to the Windows Server
// release(s) that ship with that IIS version.
var iisWindowsVersionMap = map[string]string{
	"6.0":  "Windows Server 2003",
	"7.0":  "Windows Server 2008",
	"7.5":  "Windows Server 2008 R2",
	"8.0":  "Windows Server 2012",
	"8.5":  "Windows Server 2012 R2",
	"10.0": "Windows Server 2016/2019/2022",
}

func init() {
	Register(&IISFingerprinter{})
}

// Name returns the fingerprinter identifier.
func (f *IISFingerprinter) Name() string {
	return "iis"
}

// Match returns true when the response carries at least one IIS-correlated
// signal. It is a fast pre-filter; heavy body analysis happens in Fingerprint.
//
// Signals checked (any one is sufficient):
//   - Status in 200–499 AND Server header contains "microsoft-iis" (definitive).
//   - Status in 200–499 AND X-Powered-By header contains "asp.net" (strong).
//   - Status in 200–499 AND X-AspNet-Version header is non-empty (definitive).
func (f *IISFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return false
	}

	serverLower := strings.ToLower(resp.Header.Get("Server"))
	if strings.Contains(serverLower, "microsoft-iis") {
		return true
	}

	poweredByLower := strings.ToLower(resp.Header.Get("X-Powered-By"))
	if strings.Contains(poweredByLower, "asp.net") {
		return true
	}

	if resp.Header.Get("X-AspNet-Version") != "" {
		return true
	}

	return false
}

// Fingerprint performs full IIS detection and metadata extraction.
//
// Gates applied before analysis:
//  1. Status filter: 200–499 (mirrors boa.go / checkpoint.go pattern).
//  2. Body cap: 2 MiB — legitimate IIS pages are far smaller.
//
// At least one definitive signal must be present:
//   - Server header contains "microsoft-iis" (case-insensitive).
//   - X-Powered-By header contains "asp.net" (case-insensitive).
//   - X-AspNet-Version header is non-empty.
//
// Version is extracted exclusively from the Server header. The detection_method
// metadata key reflects whether the Server header, another header, or body
// corroboration contributed to detection.
func (f *IISFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	// Gate 1: status filter.
	if resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return nil, nil
	}

	// Gate 2: 2 MiB body cap.
	if len(body) > 2*1024*1024 {
		return nil, nil
	}

	serverHeader := resp.Header.Get("Server")
	serverLower := strings.ToLower(serverHeader)
	poweredByHeader := resp.Header.Get("X-Powered-By")
	poweredByLower := strings.ToLower(poweredByHeader)
	aspNetVersionHeader := resp.Header.Get("X-AspNet-Version")

	hasServerSignal := strings.Contains(serverLower, "microsoft-iis")
	hasPoweredBySignal := strings.Contains(poweredByLower, "asp.net")
	hasAspNetVersionSignal := aspNetVersionHeader != ""

	// At least one definitive signal must be present.
	if !hasServerSignal && !hasPoweredBySignal && !hasAspNetVersionSignal {
		return nil, nil
	}

	// Detect default welcome page in body (corroborating).
	hasDefaultPage := isIISDefaultPage(body)

	// Determine detection method.
	var detectionMethod string
	switch {
	case hasServerSignal:
		detectionMethod = "server_header"
	case hasPoweredBySignal || hasAspNetVersionSignal:
		detectionMethod = "header"
	}

	// Extract IIS version from Server header (primary source).
	version := extractIISVersion(serverHeader)
	// Defense-in-depth: discard version if it somehow contains CPE metacharacters.
	// The extraction regex only captures digits and dots, so this should never trigger.
	if strings.ContainsAny(version, ":*") {
		version = ""
	}

	// Extract ASP.NET version from X-AspNet-Version header.
	aspNetVersion := extractASPNetVersion(aspNetVersionHeader)

	// Extract .NET CLR version from X-Powered-By header.
	dotNetCLRVersion := extractDotNetCLRVersion(poweredByHeader)

	// Map IIS version to Windows Server version.
	windowsVersion := mapIISToWindowsVersion(version)

	// Build metadata — only include non-empty values.
	metadata := map[string]any{
		"vendor":           "Microsoft",
		"product":          "IIS",
		"detection_method": detectionMethod,
	}
	if version != "" {
		metadata["version"] = version
	}
	if windowsVersion != "" {
		metadata["windows_version"] = windowsVersion
	}
	if aspNetVersion != "" {
		metadata["aspnet_version"] = aspNetVersion
	}
	if dotNetCLRVersion != "" {
		metadata["dotnet_clr_version"] = dotNetCLRVersion
	}
	if hasDefaultPage {
		metadata["default_page"] = true
	}
	if serverHeader != "" {
		metadata["server_header"] = sanitizeIISHeaderValue(serverHeader)
	}
	if poweredByHeader != "" {
		metadata["powered_by"] = sanitizeIISHeaderValue(poweredByHeader)
	}

	return &FingerprintResult{
		Technology: "iis",
		Version:    version,
		CPEs:       []string{buildIISCPE(version)},
		Metadata:   metadata,
	}, nil
}

// iisBleedRange asks for a range past the end of the file, then for the first
// byte. Unpatched HTTP.sys drops the first range but still returns two parts,
// the second a copy of the last range. The last range must stay closed and in
// bounds, or that copy reads past the end of the file.
const iisBleedRange = "bytes=99999999999-,0-0"

// iisStaticExtensions are file types IIS normally serves from disk.
var iisStaticExtensions = map[string]bool{
	".css": true, ".js": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".ico": true, ".webp": true, ".woff": true, ".woff2": true,
}

// CheckMisconfigs tests for iis2bleed (CVE-2026-145705) without reading
// out-of-bounds memory. Only static files over HTTP/2 can show the bug, so it
// first finds one over HTTP/1.1: the home page, a file linked from it, or a
// file IIS sites often have.
func (f *IISFingerprinter) CheckMisconfigs(client *http.Client, baseURL, host string) []plugins.SecurityFinding {
	if !strings.HasPrefix(baseURL, "https://") {
		return nil
	}
	uri := "/"
	resp, body, err := iisGetRange(client, baseURL, host, uri, "bytes=0-0")
	if err != nil {
		return nil
	}
	if target := iisSameSitePath(resp, resp.Header.Get("Location")); target != "" {
		uri = target
		if resp, body, err = iisGetRange(client, baseURL, host, uri, "bytes=0-0"); err != nil {
			return nil
		}
	}
	for _, file := range append(iisStaticLinks(resp, body), "/favicon.ico", "/iisstart.png") {
		if iisIsFirstByte(resp) {
			break
		}
		uri = file
		if resp, _, err = iisGetRange(client, baseURL, host, uri, "bytes=0-0"); err != nil {
			return nil
		}
	}
	if !iisIsFirstByte(resp) {
		return nil
	}

	http2 := iisHTTP2Client(client, host)
	defer http2.CloseIdleConnections()
	resp, body, err = iisGetRange(http2, baseURL, host, uri, iisBleedRange)
	if err != nil || resp.ProtoMajor != 2 || !iisIsFirstByteTwice(resp, body) {
		return nil
	}
	return []plugins.SecurityFinding{{
		ID:          "iis-cve-2026-145705",
		Severity:    plugins.SeverityHigh,
		Description: "HTTP.sys returned the same one-byte range twice for a request with one satisfiable range, which shows the bug behind CVE-2026-145705 (iis2bleed)",
		Evidence:    fmt.Sprintf("GET %s over HTTP/2 with Range: %s returned 206 with bytes 0-0 twice", uri, iisBleedRange),
	}}
}

// iisHTTP2Client returns a client that opens its own HTTP/2 connection to the
// target, because the scan's client only speaks HTTP/1.1.
func iisHTTP2Client(client *http.Client, host string) *http.Client {
	transport := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: host}, //#nosec G402 -- scanner must probe targets regardless of cert validity
	}
	if scan, ok := client.Transport.(*http.Transport); ok {
		transport.DialContext = scan.DialContext
	}
	return &http.Client{Transport: transport, Timeout: client.Timeout, CheckRedirect: client.CheckRedirect}
}

// iisGetRange requests a byte range and returns the reply with the start of its
// body. A random query parameter avoids the HTTP.sys cache, which hides the bug.
func iisGetRange(client *http.Client, baseURL, host, uri, byteRange string) (*http.Response, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, baseURL+uri+"?x="+rand.Text(), nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Range", byteRange)
	if host != "" {
		req.Host = host
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return resp, body, err
}

// iisSameSitePath returns the path a link in resp points to, or "" when it
// leads to another site.
func iisSameSitePath(resp *http.Response, link string) string {
	page := *resp.Request.URL
	page.Host = resp.Request.Host
	target, err := page.Parse(link)
	if err != nil || link == "" || len(link) > 1024 || !strings.EqualFold(target.Hostname(), page.Hostname()) {
		return ""
	}
	return target.EscapedPath()
}

// iisStaticLinks returns up to two same-site static files that a page loads.
func iisStaticLinks(resp *http.Response, body []byte) []string {
	var files []string
	tokens := html.NewTokenizer(bytes.NewReader(body))
	for len(files) < 2 && tokens.Next() != html.ErrorToken {
		token := tokens.Token()
		for _, attr := range token.Attr {
			if attr.Key != "src" && (token.Data != "link" || attr.Key != "href") {
				continue
			}
			if file := iisSameSitePath(resp, attr.Val); iisStaticExtensions[strings.ToLower(path.Ext(file))] && !slices.Contains(files, file) {
				files = append(files, file)
			}
		}
	}
	return files
}

// iisIsFirstByte reports whether a reply is a single range holding the first byte.
func iisIsFirstByte(resp *http.Response) bool {
	return resp.StatusCode == http.StatusPartialContent && strings.HasPrefix(resp.Header.Get("Content-Range"), "bytes 0-0/")
}

// iisIsFirstByteTwice reports whether a reply is multipart with the first byte twice.
func iisIsFirstByteTwice(resp *http.Response, body []byte) bool {
	return resp.StatusCode == http.StatusPartialContent &&
		strings.HasPrefix(resp.Header.Get("Content-Type"), "multipart/byteranges") &&
		bytes.Count(body, []byte("Content-Range: bytes 0-0/")) == 2
}

// extractIISVersion extracts and validates the IIS version from a Server header
// value. Returns empty string when no valid version is found.
func extractIISVersion(serverHeader string) string {
	m := iisServerVersionRegex.FindStringSubmatch(serverHeader)
	if len(m) < 2 {
		return ""
	}
	v := m[1]
	if !iisVersionValidateRegex.MatchString(v) {
		return ""
	}
	return v
}

// extractASPNetVersion extracts and validates the ASP.NET version from the
// X-AspNet-Version header value. Returns empty string when the value is absent
// or does not match the expected dotted-digit format.
func extractASPNetVersion(header string) string {
	if header == "" {
		return ""
	}
	m := iisAspNetVersionRegex.FindStringSubmatch(header)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// extractDotNetCLRVersion extracts a .NET CLR version from the X-Powered-By
// header. Returns empty string when no version is found.
func extractDotNetCLRVersion(poweredBy string) string {
	m := iisDotNetCLRVersionRegex.FindStringSubmatch(poweredBy)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// mapIISToWindowsVersion returns the Windows Server version(s) that correspond
// to the given IIS major.minor version string. Returns empty string for unknown
// versions or when version is empty.
func mapIISToWindowsVersion(iisVersion string) string {
	if iisVersion == "" {
		return ""
	}
	// Normalize to major.minor (first two components).
	parts := strings.SplitN(iisVersion, ".", 3)
	if len(parts) < 2 {
		return iisWindowsVersionMap[iisVersion]
	}
	majorMinor := parts[0] + "." + parts[1]
	return iisWindowsVersionMap[majorMinor]
}

// isIISDefaultPage returns true when the response body appears to be the IIS
// default welcome page, identified by a title element containing "IIS Windows
// Server" or "Internet Information Services".
func isIISDefaultPage(body []byte) bool {
	return iisDefaultPageRegex.Match(body)
}

// sanitizeIISHeaderValue strips control characters and caps output at 256 bytes
// to prevent log injection or oversized metadata values from attacker-controlled
// headers. Only printable, non-DEL runes (0x20 ≤ r < 0x7F) are retained.
func sanitizeIISHeaderValue(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 256 {
			break
		}
		if r >= 0x20 && r != 0x7F {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// buildIISCPE constructs a CPE 2.3 string for Microsoft IIS. When version is
// empty, a wildcard CPE is emitted.
//
// NVD vendor/product: microsoft:internet_information_services
func buildIISCPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:microsoft:internet_information_services:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf(
		"cpe:2.3:a:microsoft:internet_information_services:%s:*:*:*:*:*:*:*",
		version,
	)
}

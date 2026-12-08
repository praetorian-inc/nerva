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
	"strconv"
	"strings"
)

// ListServ's web interface is the wa CGI. Windows installs it at
// /scripts/wa.exe (IIS) or /cgi-bin/wa.exe; the Linux kit installs it at
// /cgi-bin/wa. Each answers GET <cgi>?DEBUG-SHOW-VERSION without
// authentication and prints:
//
//	WA version 17.5
//	Build date: 6 May 2026 (64-bit)
//	<hostname>
//
// The scanned page is matched passively (Powered by LISTSERV, the menu logo,
// or that version page). Three active probes request the version page on the
// documented CGI paths and store the WA version, build date, and arch as
// metadata.
// A WA version with major >= 16 (e.g. 17.5) is the product and CPE version;
// older releases number WA separately, so their CPE version is a wildcard. The
// build date stays metadata because several builds share one product version.

const listservTechnology = "listserv"

var (
	listservWebMarkers = []*regexp.Regexp{
		regexp.MustCompile(`(?i)Powered by LISTSERV`),
		regexp.MustCompile(`(?i)LISTSERV email list manager`),
		regexp.MustCompile(`(?i)\bid=["']menu-listserv["']`),
	}
	listservWAVersionPattern = regexp.MustCompile(`(?i)\bWA version:?\s*([0-9]+(?:\.[0-9]+){0,3})\b`)
	listservBuildDatePattern = regexp.MustCompile(`(?i)Build date:\s*([0-9]{1,2}\s+[A-Za-z]+\s+[0-9]{4})`)
	listservArchPattern      = regexp.MustCompile(`(?i)\((32-bit|64-bit)\)`)
	listservHostPattern      = regexp.MustCompile(`(?i)Build date:\s*[0-9]{1,2}\s+[A-Za-z]+\s+[0-9]{4}\s*\((?:32|64)-bit\)[ \t]*(?:<br\s*/?>|\r|\n)(?:\s|<br\s*/?>)*([A-Za-z0-9][A-Za-z0-9.-]{0,252})`)
)

// ListservWebFingerprinter matches a LISTSERV web page already in the scan
// response. It does not implement ActiveHTTPFingerprinter: a ProbeEndpoint
// other than "" or "/" would make the passive pass skip it.
type ListservWebFingerprinter struct{}

func init() {
	Register(&ListservWebFingerprinter{})
	Register(&ListservWAScriptsFingerprinter{})
	Register(&ListservWACGIFingerprinter{})
	Register(&ListservWACGIExeFingerprinter{})
}

func (f *ListservWebFingerprinter) Name() string { return listservTechnology }

func (f *ListservWebFingerprinter) Match(resp *http.Response) bool {
	return listservHTMLMatch(resp)
}

func (f *ListservWebFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !listservHTMLMatch(resp) {
		return nil, nil
	}
	if page, ok := parseListservDebugPage(body); ok {
		return buildListservResult(page, "debug-show-version", ""), nil
	}
	if !listservWebPage(body) {
		return nil, nil
	}
	return buildListservResult(listservDebugPage{}, "web-interface", ""), nil
}

// ListservWAScriptsFingerprinter probes the Windows IIS default CGI.
type ListservWAScriptsFingerprinter struct{}

func (f *ListservWAScriptsFingerprinter) Name() string { return "listserv-wa-scripts" }

func (f *ListservWAScriptsFingerprinter) ProbeEndpoint() string {
	return "/scripts/wa.exe?DEBUG-SHOW-VERSION"
}

func (f *ListservWAScriptsFingerprinter) ProbeAccept() string { return "text/html, */*" }

func (f *ListservWAScriptsFingerprinter) Match(resp *http.Response) bool {
	return listservOK(resp)
}

func (f *ListservWAScriptsFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	return fingerprintListservProbe(resp, body, f.ProbeEndpoint())
}

// ListservWACGIFingerprinter probes the Linux kit's default CGI.
type ListservWACGIFingerprinter struct{}

func (f *ListservWACGIFingerprinter) Name() string { return "listserv-wa-cgi" }

func (f *ListservWACGIFingerprinter) ProbeEndpoint() string {
	return "/cgi-bin/wa?DEBUG-SHOW-VERSION"
}

func (f *ListservWACGIFingerprinter) ProbeAccept() string { return "text/html, */*" }

func (f *ListservWACGIFingerprinter) Match(resp *http.Response) bool {
	return listservOK(resp)
}

func (f *ListservWACGIFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	return fingerprintListservProbe(resp, body, f.ProbeEndpoint())
}

// ListservWACGIExeFingerprinter probes the Windows CGI under /cgi-bin, the
// other documented Windows path.
type ListservWACGIExeFingerprinter struct{}

func (f *ListservWACGIExeFingerprinter) Name() string { return "listserv-wa-cgi-exe" }

func (f *ListservWACGIExeFingerprinter) ProbeEndpoint() string {
	return "/cgi-bin/wa.exe?DEBUG-SHOW-VERSION"
}

func (f *ListservWACGIExeFingerprinter) ProbeAccept() string { return "text/html, */*" }

func (f *ListservWACGIExeFingerprinter) Match(resp *http.Response) bool {
	return listservOK(resp)
}

func (f *ListservWACGIExeFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	return fingerprintListservProbe(resp, body, f.ProbeEndpoint())
}

func fingerprintListservProbe(resp *http.Response, body []byte, endpoint string) (*FingerprintResult, error) {
	if !listservOK(resp) {
		return nil, nil
	}
	page, ok := parseListservDebugPage(body)
	if !ok {
		return nil, nil
	}
	return buildListservResult(page, "debug-show-version", endpoint), nil
}

func listservOK(resp *http.Response) bool {
	return resp != nil && resp.StatusCode == http.StatusOK
}

func listservHTMLMatch(resp *http.Response) bool {
	if !listservOK(resp) {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "html") || strings.Contains(ct, "text/plain")
}

func listservWebPage(body []byte) bool {
	for _, re := range listservWebMarkers {
		if re.Match(body) {
			return true
		}
	}
	return false
}

type listservDebugPage struct {
	version   string
	buildDate string
	arch      string
	hostname  string
}

func parseListservDebugPage(body []byte) (listservDebugPage, bool) {
	ver := listservWAVersionPattern.FindSubmatch(body)
	date := listservBuildDatePattern.FindSubmatch(body)
	if ver == nil || date == nil {
		return listservDebugPage{}, false
	}
	page := listservDebugPage{
		version:   string(ver[1]),
		buildDate: strings.TrimSpace(string(date[1])),
	}
	if arch := listservArchPattern.FindSubmatch(body); arch != nil {
		page.arch = strings.ToLower(string(arch[1]))
	}
	if host := listservHostPattern.FindSubmatch(body); host != nil {
		page.hostname = string(host[1])
	}
	return page, true
}

func buildListservResult(page listservDebugPage, method, debugPath string) *FingerprintResult {
	meta := map[string]any{
		"vendor":           "L-Soft",
		"product":          "LISTSERV",
		"detection_method": method,
	}
	if page.version != "" {
		meta["wa_version"] = page.version
	}
	if page.buildDate != "" {
		meta["build_date"] = page.buildDate
	}
	if page.arch != "" {
		meta["arch"] = page.arch
	}
	if page.hostname != "" {
		meta["hostname"] = page.hostname
	}
	if debugPath != "" {
		meta["debug_path"] = debugPath
	}
	version := listservProductVersion(page.version)
	return &FingerprintResult{
		Technology: listservTechnology,
		Version:    version,
		CPEs:       []string{buildListservCPE(version)},
		Metadata:   meta,
	}
}

// listservProductVersion returns waVersion when it is also the LISTSERV
// product version, else "". Older releases numbered the WA interface
// separately (LISTSERV 14.5 can report WA version 2.3.42); 16 is the first
// release known to report the product version as the WA version.
func listservProductVersion(waVersion string) string {
	major, _, _ := strings.Cut(waVersion, ".")
	n, err := strconv.Atoi(major)
	if err != nil || n < 16 {
		return ""
	}
	return waVersion
}

func buildListservCPE(version string) string {
	if version == "" || strings.ContainsAny(version, ":*") {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:lsoft:listserv:%s:*:*:*:*:*:*:*", version)
}

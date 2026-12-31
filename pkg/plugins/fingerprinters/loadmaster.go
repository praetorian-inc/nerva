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
Package fingerprinters provides HTTP fingerprinting for the Progress (formerly
Kemp) LoadMaster load balancer, via its management web user interface (WUI) or
its API.

# Detection Strategy

The WUI answers GET / with a frame shell that holds the Kemp logo and loads the
login page from /progs/homepage. LMOS 7.2.63.3 serves both without
authentication before licensing, during setup, and once deployed, with the API on
or off. The EyeWitness signature for LoadMaster pairs the logo with a "LoadMaster
Login" heading and does not mention the frame, so the logo is required together
with either the frame or that heading.

The API can listen on a port of its own, where GET / answers a 404 page that does
not identify the product. That page only makes the target a candidate: one GET
/accessv2 must then answer the API's own 400 JSON error, or nothing is reported.

Both requests that follow the root page run in Followup, not as a ProbeEndpoint.
A LoadMaster refuses new connections after some tens of them in quick succession,
so a request sent among the active probes usually arrives too late.

# What We Do NOT Detect

  - Applications published through a LoadMaster. Its Edge Security Pack puts a
    login form titled "Kemp Login Screen" in front of them; that title marks a
    published application, not the WUI, and must not be used as a marker.
  - A LoadMaster set to require Basic authentication. Every path, /accessv2
    included, answers with a generic 401 and realm "user", which do not identify
    the product.
  - An API port with the API turned off, where /accessv2 is a 404 as well.

# Version Extraction

Between the acceptance of the license agreement and licensing, the setup page at
/progs/homepage links to the vendor's offline licensing form with the version in
an encoded query. Only the version is read. In every other state no version is
shown before login. The four numeric parts are reported, as NVD writes them,
without the build suffix.

# CPE

cpe:2.3:o:progress:loadmaster:<version>:*:*:*:*:*:*:*, with * for an unknown
version.

NVD deprecated the a:progress and a:kemptechnologies forms of this name.
*/
package fingerprinters

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// loadMasterMaxBodySize caps every body scanned. The largest, the setup page, is
// about 12 KiB.
const loadMasterMaxBodySize = 64 * 1024

// The setup page usually took about 2 s, but some loads, such as the first after a
// boot, took up to 27 s while the appliance could not reach the vendor's licensing
// server.
const loadMasterSetupPageMinTimeout = 30 * time.Second

// The markers match whole tags, so a page that quotes the WUI source as escaped
// text does not match.
var (
	loadMasterLogoRegex    = regexp.MustCompile(`(?i)<img\s(?:[^>]*\s)?id=["']?kemplogo["'\s>]`)
	loadMasterFrameRegex   = regexp.MustCompile(`(?i)<iframe\s(?:[^>]*\s)?src=["']?/progs/homepage["'\s>]`)
	loadMasterHeadingRegex = regexp.MustCompile(`(?i)<span\s(?:[^>]*\s)?id=["']?topline(?:["'\s][^>]*)?>\s*LoadMaster Login\s*</span>`)
)

var (
	loadMasterLicenseLinkRegex = regexp.MustCompile(`https://licensing\.kemp\.ax/offLine\.php\?([A-Za-z0-9+/]+={0,2})"`)
	loadMasterVersionRegex     = regexp.MustCompile(`^([0-9]{1,5}(?:\.[0-9]{1,5}){3})(?:\.|$)`)
)

// LoadMasterFingerprinter detects the Progress LoadMaster WUI and API.
type LoadMasterFingerprinter struct{}

func init() {
	Register(&LoadMasterFingerprinter{})
}

func (f *LoadMasterFingerprinter) Name() string { return "progress-loadmaster" }

// Match accepts HTML responses with status 200 (the WUI) or 404 (the root
// of an API port).
func (f *LoadMasterFingerprinter) Match(resp *http.Response) bool {
	return (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound) &&
		strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
}

// Fingerprint reports LoadMaster when the body is the WUI root page, and an empty
// candidate for Followup when it is the 404 page of an API port.
func (f *LoadMasterFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || len(body) > loadMasterMaxBodySize {
		return nil, nil
	}
	if resp.StatusCode == http.StatusNotFound {
		if bytes.Contains(body, []byte("<TITLE>404 Not found</TITLE>")) &&
			bytes.Contains(body, []byte("Document is not accessible.")) {
			return &FingerprintResult{}, nil
		}
		return nil, nil
	}
	if !loadMasterLogoRegex.Match(body) ||
		(!loadMasterFrameRegex.Match(body) && !loadMasterHeadingRegex.Match(body)) {
		return nil, nil
	}
	return f.detected(), nil
}

// Followup confirms a candidate through the API, or adds the version to a
// detected WUI.
func (f *LoadMasterFingerprinter) Followup(client *http.Client, baseURL, host string, result *FingerprintResult) {
	if result.Technology == "" {
		if isLoadMasterAPI(client, baseURL, host) {
			*result = *f.detected()
		}
		return
	}
	if version := queryLoadMasterVersion(client, baseURL, host); version != "" {
		result.Version = version
		result.CPEs = []string{loadMasterCPE(version)}
	}
}

func (f *LoadMasterFingerprinter) detected() *FingerprintResult {
	return &FingerprintResult{
		Technology: f.Name(),
		CPEs:       []string{loadMasterCPE("*")},
		Metadata: map[string]any{
			"vendor":  "Progress",
			"product": "LoadMaster",
		},
	}
}

func loadMasterCPE(version string) string {
	return "cpe:2.3:o:progress:loadmaster:" + version + ":*:*:*:*:*:*:*"
}

func isLoadMasterAPI(client *http.Client, baseURL, host string) bool {
	body := getLoadMasterBody(client, baseURL+"/accessv2", host, http.StatusBadRequest, "text/json")
	var reply struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
	}
	return json.Unmarshal(body, &reply) == nil &&
		reply.Code == http.StatusBadRequest && reply.Message == "Unknown command" && reply.Status == "fail"
}

func queryLoadMasterVersion(client *http.Client, baseURL, host string) string {
	patient := *client
	patient.Timeout = max(client.Timeout, loadMasterSetupPageMinTimeout)
	body := getLoadMasterBody(&patient, baseURL+"/progs/homepage", host, http.StatusOK, "text/html")
	link := loadMasterLicenseLinkRegex.FindSubmatch(body)
	if link == nil {
		return ""
	}
	query, err := base64.StdEncoding.DecodeString(string(link[1]))
	if err != nil {
		return ""
	}
	// ParseQuery returns the valid pairs even when another field is malformed.
	values, _ := url.ParseQuery(string(query))
	version := loadMasterVersionRegex.FindStringSubmatch(values.Get("xvers"))
	if version == nil {
		return ""
	}
	return version[1]
}

// getLoadMasterBody returns nil unless the response has the given status and
// content type.
func getLoadMasterBody(client *http.Client, target, host string, status int, contentType string) []byte {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil
	}
	if host != "" {
		req.Host = host
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != status ||
		!strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), contentType) {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, loadMasterMaxBodySize))
	if err != nil {
		return nil
	}
	return body
}

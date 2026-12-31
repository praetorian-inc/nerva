// Copyright 2026 Praetorian Security, Inc.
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
	"bytes"
	"io"
	"net/http"
	"regexp"
	"strings"
)

const ciscoFMCMaxBodySize = 1 << 20

var (
	// FMC 10.x may show only the deviceLabel, not the full product name.
	ciscoFMCBrand         = regexp.MustCompile(`(?i)(?:Firepower|Secure Firewall) Management Center|"deviceLabel"\s*:\s*"Management Center"`)
	ciscoFMCIcon          = []byte("/img/cisco-icon.svg")
	ciscoFMCDottedVersion = regexp.MustCompile(`['"]version['"]\s*:\s*['"]([0-9]{1,3}(?:\.[0-9]{1,3}){2,3})['"]`)

	ciscoFMCLegacyTitle   = []byte("<title>Login</title>")
	ciscoFMCLegacyVersion = regexp.MustCompile(`\?v=([0-9]{1,3}(?:\.[0-9]{1,3}){2,3})-[0-9]`)
)

type CiscoFMCFingerprinter struct{}

// CiscoFMCLegacyFingerprinter covers older releases whose /ui/login page is missing
// or shows no version. Their /login.cgi page carries it in asset links such as
// "?v=6.4.0-102".
type CiscoFMCLegacyFingerprinter struct{}

func init() {
	Register(&CiscoFMCFingerprinter{})
	Register(&CiscoFMCLegacyFingerprinter{})
}

func (f *CiscoFMCFingerprinter) Name() string {
	return "cisco-fmc"
}

func (f *CiscoFMCFingerprinter) ProbeEndpoint() string {
	return "/ui/login"
}

func (f *CiscoFMCFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *CiscoFMCFingerprinter) Match(resp *http.Response) bool {
	if resp == nil || resp.StatusCode != http.StatusOK {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "text/html")
}

func (f *CiscoFMCFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || !bytes.Contains(body, ciscoFMCIcon) || !ciscoFMCBrand.Match(body) {
		return nil, nil
	}
	return ciscoFMCResult(ciscoFMCDottedVersion.FindSubmatch(body)), nil
}

func (f *CiscoFMCLegacyFingerprinter) Name() string {
	return "cisco-fmc-legacy"
}

func (f *CiscoFMCLegacyFingerprinter) ProbeEndpoint() string {
	return "/login.cgi"
}

func (f *CiscoFMCLegacyFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *CiscoFMCLegacyFingerprinter) Match(resp *http.Response) bool {
	return (&CiscoFMCFingerprinter{}).Match(resp)
}

func (f *CiscoFMCLegacyFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || !bytes.Contains(body, ciscoFMCLegacyTitle) || !bytes.Contains(body, []byte("Cisco")) ||
		(!bytes.Contains(body, []byte("askToClearSession")) && !bytes.Contains(body, []byte("SF.Modal"))) {
		return nil, nil
	}
	return ciscoFMCResult(ciscoFMCLegacyVersion.FindSubmatch(body)), nil
}

// Followup takes the version from /login.cgi when /ui/login shows none.
func (f *CiscoFMCFingerprinter) Followup(client *http.Client, baseURL, host string, result *FingerprintResult) {
	if result.Version != "" {
		return
	}
	if legacy := probeCiscoFMC(client, baseURL, host, &CiscoFMCLegacyFingerprinter{}); legacy != nil {
		*result = *legacy
	}
}

// Followup clears the result when /ui/login also identifies the host. Releases can
// serve both pages, and the HTTP engine does not deduplicate their results.
func (f *CiscoFMCLegacyFingerprinter) Followup(client *http.Client, baseURL, host string, result *FingerprintResult) {
	if probeCiscoFMC(client, baseURL, host, &CiscoFMCFingerprinter{}) != nil {
		*result = FingerprintResult{}
	}
}

func probeCiscoFMC(client *http.Client, baseURL, host string, fp ActiveHTTPFingerprinter) *FingerprintResult {
	req, err := http.NewRequest(http.MethodGet, baseURL+fp.ProbeEndpoint(), nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "text/html")
	if host != "" {
		req.Host = host
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, ciscoFMCMaxBodySize))
	if err != nil {
		return nil
	}
	result, err := fp.Fingerprint(resp, body)
	if err != nil {
		return nil
	}
	return result
}

func ciscoFMCResult(versionMatch [][]byte) *FingerprintResult {
	version, cpeVersion := "", "*"
	if versionMatch != nil {
		version = string(versionMatch[1])
		cpeVersion = version
	}
	return &FingerprintResult{
		Technology: "cisco-fmc",
		Version:    version,
		CPEs:       []string{"cpe:2.3:a:cisco:secure_firewall_management_center:" + cpeVersion + ":*:*:*:*:*:*:*"},
		Metadata: map[string]any{
			"vendor":  "Cisco",
			"product": "Secure Firewall Management Center",
		},
	}
}

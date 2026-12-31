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
	"net/http"
	"regexp"
	"strings"
)

var (
	// FMC 10.x may show only the deviceLabel, not the full product name.
	ciscoFMCBrand         = regexp.MustCompile(`(?i)(?:Firepower|Secure Firewall) Management Center|"deviceLabel"\s*:\s*"Management Center"`)
	ciscoFMCIcon          = []byte("/img/cisco-icon.svg")
	ciscoFMCDottedVersion = regexp.MustCompile(`['"]version['"]\s*:\s*['"]([0-9]{1,3}(?:\.[0-9]{1,3}){2,3})['"]`)
)

type CiscoFMCFingerprinter struct{}

func init() {
	Register(&CiscoFMCFingerprinter{})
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
	version, cpeVersion := "", "*"
	if m := ciscoFMCDottedVersion.FindSubmatch(body); m != nil {
		version = string(m[1])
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
	}, nil
}

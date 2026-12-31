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
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

const (
	sma1000MaxVersionLen = 32
	sma1000MaxBodySize   = 1 << 20
)

var (
	sma1000ServerPattern   = regexp.MustCompile(`(?i)^SMA/([0-9]\S*)`)
	sma1000BrandPattern    = regexp.MustCompile(`(?i)sonicwall`)
	sma1000AMCTitlePattern = regexp.MustCompile(`(?i)<title[^>]{0,200}>[^<]{0,200}Appliance Management Console[^<]{0,200}</title>`)
	// runZero's SMA1000 signature matches this exact title alone, so it needs no SonicWall branding.
	sma1000AMCLoginTitlePattern = regexp.MustCompile(`(?i)<title[^>]{0,200}>\s{0,200}Appliance Management Console Login\s{0,200}</title>`)
	sma1000AssetPath            = []byte("/__extraweb__/")
)

type SonicWallSMA1000Fingerprinter struct{}

type SonicWallSMA1000WorkPlaceFingerprinter struct{ SonicWallSMA1000Fingerprinter }

func init() {
	Register(&SonicWallSMA1000Fingerprinter{})
	Register(&SonicWallSMA1000WorkPlaceFingerprinter{})
}

func (f *SonicWallSMA1000Fingerprinter) Name() string { return "sonicwall-sma1000" }

func (f *SonicWallSMA1000WorkPlaceFingerprinter) Name() string { return "sonicwall-sma1000-workplace" }
func (f *SonicWallSMA1000WorkPlaceFingerprinter) ProbeEndpoint() string {
	return "/workplace/home.action"
}
func (f *SonicWallSMA1000WorkPlaceFingerprinter) ProbeAccept() string { return "text/html" }

func (f *SonicWallSMA1000Fingerprinter) Match(resp *http.Response) bool {
	if resp == nil || resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return false
	}
	if sma1000HeaderEvidence(resp.Header) != "" {
		return true
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "html")
}

func (f *SonicWallSMA1000Fingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) {
		return nil, nil
	}
	evidence := sma1000HeaderEvidence(resp.Header)
	if evidence == "" {
		evidence = sma1000BodyEvidence(body)
	}
	if evidence == "" {
		return nil, nil
	}
	version := sma1000Version(resp.Header)
	return &FingerprintResult{
		Technology: "sonicwall-sma1000",
		Version:    version,
		CPEs:       buildSMA1000CPEs(version),
		Metadata: map[string]any{
			"vendor":           "SonicWall",
			"product":          "SMA 1000 Series",
			"detection_method": evidence,
			"model_candidates": []string{"SMA 6210", "SMA 7210", "SMA 8200v"},
		},
	}, nil
}

// Fingerprint skips responses with an SMA Server header. That header is normally sent on every path,
// so the root fingerprinter has already reported the host, and the HTTP engine does not deduplicate.
func (f *SonicWallSMA1000WorkPlaceFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp != nil && sma1000ServerPattern.MatchString(resp.Header.Get("Server")) {
		return nil, nil
	}
	return f.SonicWallSMA1000Fingerprinter.Fingerprint(resp, body)
}

func sma1000HeaderEvidence(h http.Header) string {
	if sma1000ServerPattern.MatchString(h.Get("Server")) {
		return "server-header"
	}
	for _, c := range h.Values("Set-Cookie") {
		if strings.HasPrefix(c, "EXTRAWEB_REFERER=") {
			return "extraweb-cookie"
		}
	}
	return ""
}

func sma1000BodyEvidence(body []byte) string {
	if len(body) > sma1000MaxBodySize {
		body = body[:sma1000MaxBodySize]
	}
	hasAsset := bytes.Contains(body, sma1000AssetPath)
	if !hasAsset && !sma1000AMCTitlePattern.Match(body) {
		return ""
	}
	if !sma1000BrandPattern.Match(body) {
		if sma1000AMCLoginTitlePattern.Match(body) {
			return "amc-title"
		}
		return ""
	}
	if hasAsset {
		return "extraweb-asset"
	}
	return "amc-title"
}

func sma1000Version(h http.Header) string {
	m := sma1000ServerPattern.FindStringSubmatch(h.Get("Server"))
	if m == nil || len(m[1]) > sma1000MaxVersionLen || !sonicWallVersionRegex.MatchString(m[1]) {
		return ""
	}
	return m[1]
}

func buildSMA1000CPEs(version string) []string {
	if version == "" {
		version = "*"
	}
	products := []string{"o:sonicwall:sma1000_firmware", "o:sonicwall:sma6210_firmware", "o:sonicwall:sma7210_firmware", "a:sonicwall:sma8200v"}
	cpes := make([]string, 0, len(products))
	for _, p := range products {
		cpes = append(cpes, fmt.Sprintf("cpe:2.3:%s:%s:*:*:*:*:*:*:*", p, version))
	}
	return cpes
}

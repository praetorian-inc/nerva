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
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

type BigIPAPMFingerprinter struct{}

func init() {
	Register(&BigIPAPMFingerprinter{})
}

var bigIPAPMCookieNames = []string{
	"MRHSession",
	"LastMRH_Session",
	"F5_ST",
	"F5_fullWT",
	"F5_HT_shrinked",
}

var bigIPAPMLogonPatterns = []struct {
	marker     string
	f5Specific bool
	pattern    *regexp.Regexp
}{
	{"form:my.policy", true, regexp.MustCompile(`(?i)<form\s(?:[^>]*\s)?action\s*=\s*["']?/my\.policy(?:["'?\s>])`)},
	{"html:credentials_table", true, regexp.MustCompile(`(?i)<[a-z][a-z0-9]*\s(?:[^>]*\s)?(?:id|class)\s*=\s*["'](?:[^"'<>]*\s)?credentials_table_(?:header|unified_cell)[\s"']`)},
	{"html:credentials_input", false, regexp.MustCompile(`(?i)<[a-z][a-z0-9]*\s(?:[^>]*\s)?(?:id|class)\s*=\s*["'](?:[^"'<>]*\s)?credentials_input_(?:text|password)[\s"']`)},
	{"html:auth_form", false, regexp.MustCompile(`(?i)<form\s(?:[^>]*\s)?(?:id|name)\s*=\s*["']auth_form["']`)},
}

func (f *BigIPAPMFingerprinter) Name() string {
	return "bigip-apm"
}

func (f *BigIPAPMFingerprinter) Match(resp *http.Response) bool {
	return resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 500
}

func (f *BigIPAPMFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) {
		return nil, nil
	}

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if contentType != "" && !strings.Contains(contentType, "html") {
		body = nil
	}

	logonMarkers := bigIPAPMLogonMarkers(body)
	markers := append(bigIPAPMHeaderMarkers(resp), logonMarkers...)
	if len(markers) == 0 {
		return nil, nil
	}

	version := ""
	if len(logonMarkers) > 0 {
		version = extractBigIPVersionFromHTML(body)
	}

	return &FingerprintResult{
		Technology: "f5-bigip-apm",
		Version:    version,
		CPEs:       []string{buildBigIPAPMCPE(version)},
		Metadata: map[string]any{
			"vendor":  "F5",
			"product": "BIG-IP Access Policy Manager",
			"markers": markers,
		},
	}, nil
}

func bigIPAPMHeaderMarkers(resp *http.Response) []string {
	var markers []string
	for _, cookie := range resp.Cookies() {
		marker := "cookie:" + cookie.Name
		if slices.Contains(bigIPAPMCookieNames, cookie.Name) && !slices.Contains(markers, marker) {
			markers = append(markers, marker)
		}
	}
	if isBigIPAPMPolicyRedirect(resp) {
		markers = append(markers, "redirect:my.policy")
	}
	return markers
}

func isBigIPAPMPolicyRedirect(resp *http.Response) bool {
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return false
	}
	location := resp.Header.Get("Location")
	if normalizeLocationPath(location) != "/my.policy" {
		return false
	}
	target, err := url.Parse(location)
	if err != nil {
		return false
	}
	if target.Host == "" {
		return true
	}
	if resp.Request == nil {
		return false
	}
	if target.Hostname() == "" {
		return false
	}
	scanned := url.URL{Host: resp.Request.Host}
	if _, err := netip.ParseAddr(scanned.Hostname()); err == nil && strings.EqualFold(resp.Header.Get("Server"), "BigIP") {
		return true
	}
	return strings.EqualFold(target.Hostname(), scanned.Hostname())
}

func bigIPAPMLogonMarkers(body []byte) []string {
	var markers []string
	f5Specific := false
	for _, logon := range bigIPAPMLogonPatterns {
		if logon.pattern.Match(body) {
			markers = append(markers, logon.marker)
			f5Specific = f5Specific || logon.f5Specific
		}
	}
	if len(markers) < 2 || !f5Specific {
		return nil
	}
	return markers
}

func buildBigIPAPMCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:f5:big-ip_access_policy_manager:%s:*:*:*:*:*:*:*", version)
}

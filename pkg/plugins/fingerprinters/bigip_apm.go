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
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

const bigIPAPMCPE = "cpe:2.3:a:f5:big-ip_access_policy_manager:*:*:*:*:*:*:*:*"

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

func (f *BigIPAPMFingerprinter) Name() string {
	return "bigip-apm"
}

func (f *BigIPAPMFingerprinter) Match(resp *http.Response) bool {
	return resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 500
}

func (f *BigIPAPMFingerprinter) Fingerprint(resp *http.Response, _ []byte) (*FingerprintResult, error) {
	if !f.Match(resp) {
		return nil, nil
	}

	markers := bigIPAPMHeaderMarkers(resp)
	if len(markers) == 0 {
		return nil, nil
	}

	return &FingerprintResult{
		Technology: "f5-bigip-apm",
		CPEs:       []string{bigIPAPMCPE},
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
	if !isRedirectStatus(resp.StatusCode) {
		return false
	}
	location := resp.Header.Get("Location")
	if location == "" {
		return false
	}
	target, err := url.Parse(location)
	if err != nil {
		return false
	}
	switch target.Scheme {
	case "", "http", "https":
	default:
		return false
	}
	if target.Path != "/my.policy" {
		return false
	}
	if target.Scheme == "" && target.Host == "" {
		return true
	}
	if target.Hostname() == "" {
		return false
	}
	scannedHost := requestHostname(resp.Request)
	if scannedHost == "" {
		return false
	}
	return strings.EqualFold(target.Hostname(), scannedHost)
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func requestHostname(req *http.Request) string {
	if req == nil {
		return ""
	}
	rawHost := req.Host
	if rawHost == "" && req.URL != nil {
		rawHost = req.URL.Host
	}
	if rawHost == "" {
		return ""
	}
	if _, err := netip.ParseAddr(rawHost); err == nil {
		return rawHost
	}
	return (&url.URL{Host: rawHost}).Hostname()
}

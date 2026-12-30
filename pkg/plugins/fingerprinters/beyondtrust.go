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

const beyondtrustMaxBodySize = 1 << 20

type beyondtrustProduct string

const (
	beyondtrustPRA beyondtrustProduct = "Privileged Remote Access"
	beyondtrustRS  beyondtrustProduct = "Remote Support"
)

// beyondtrustGap is what can separate the words of a product name in text or a URL.
const beyondtrustGap = `(?:[\s\x{a0}-]|&(?:nbsp|#160|#xa0);)+`

var (
	beyondtrustPoweredByPattern     = regexp.MustCompile(`(?i)<\w+\s(?:[^>]*\s)?id\s*=\s*["']?powered_by_text(?:["'\s][^>]*)?>[^<]*`)
	beyondtrustVendorLinkPattern    = regexp.MustCompile(`(?i)\shref\s*=\s*["']?(?:https?:)?//(?:[\w-]+\.)*(?:bomgar|beyondtrust)\.com[/"'?#:\s>]`)
	beyondtrustRemoteSupportPattern = regexp.MustCompile(`(?i)remote` + beyondtrustGap + `support`)
	// The second name is the one used before 19.1. "Privileged access" alone is a generic term.
	beyondtrustPRANamePattern       = regexp.MustCompile(`(?i)(?:privileged` + beyondtrustGap + `remote|bomgar` + beyondtrustGap + `privileged)` + beyondtrustGap + `access`)
	beyondtrustAppliancePathPattern = regexp.MustCompile(`(?i)\s(?:href|src|action)\s*=\s*["']?/(?:appliance|api/client_script)[/"'?#\s>]`)
)

func isBeyondtrustCandidate(resp *http.Response) bool {
	return resp != nil &&
		resp.StatusCode >= 200 && resp.StatusCode < 500 &&
		strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
}

// classifyBeyondtrust returns the product a page belongs to, or "". Both
// fingerprinters use it, so one page is never reported as both. The page needs a brand,
// BeyondTrust or Bomgar; then the first rule that applies decides:
//
//  1. The "powered_by_text" element links to the vendor, as on 11 of 11 archived RS
//     portals: RS if the element says remote support and does not name PRA; otherwise PRA
//     if the page names PRA; otherwise RS, because 5 of the 11 have only the link and no
//     product name.
//  2. The page says remote support and does not name PRA: RS with a root-relative
//     appliance path (articles and embedding sites lack one), otherwise "".
//  3. Generic markers, BeyondTrust with an appliance path or Bomgar with a "powered by"
//     marker, or the phrase "BeyondTrust Privileged Remote Access": PRA.
func classifyBeyondtrust(body []byte) beyondtrustProduct {
	if len(body) > beyondtrustMaxBodySize {
		body = body[:beyondtrustMaxBodySize]
	}

	// Every rule needs a brand, and most pages have none. This runs on every HTML page,
	// so it uses a substring search, which is faster than a regexp.
	lower := bytes.ToLower(body)
	hasBeyondtrust := bytes.Contains(lower, []byte("beyondtrust"))
	hasBomgar := bytes.Contains(lower, []byte("bomgar"))
	if !hasBeyondtrust && !hasBomgar {
		return ""
	}
	contains := func(s string) bool { return bytes.Contains(body, []byte(s)) }

	namesPRA := beyondtrustPRANamePattern.Match
	saysRS := func(b []byte) bool { return beyondtrustRemoteSupportPattern.Match(b) && !namesPRA(b) }

	poweredBy := beyondtrustPoweredByPattern.Find(body)
	if beyondtrustVendorLinkPattern.Match(poweredBy) {
		if !saysRS(poweredBy) && namesPRA(body) {
			return beyondtrustPRA
		}
		return beyondtrustRS
	}

	if saysRS(body) {
		if beyondtrustAppliancePathPattern.Match(body) {
			return beyondtrustRS
		}
		return ""
	}

	if hasBeyondtrust && (contains("/appliance") || contains("/api/client_script")) ||
		hasBomgar && (contains("powered_by_text") || contains("%POWERED_BY%")) ||
		contains("BeyondTrust Privileged Remote Access") {
		return beyondtrustPRA
	}
	return ""
}

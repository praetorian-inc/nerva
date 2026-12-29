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

/*
Package fingerprinters provides HTTP fingerprinting for Ivanti Sentry.

# Detection Strategy

Ivanti Sentry (formerly MobileIron Sentry) serves its management portal, MICS, on
port 8443. The unauthenticated login page at /mics/login.jsp carries the console
name "Ivanti System Manager" ("MobileIron System Manager" before the rebrand) and
the product name "Sentry". Both are required.

Ivanti EPMM (formerly MobileIron Core) serves the same path with the same console
name, so the console name alone does not identify Sentry. Public templates read
EPMM's release from a "product-version" element on that page; a page with that
element is never reported as Sentry, even if a login banner on it mentions Sentry.

# Version Extraction

Public templates read the release from a cache-buster on the page's asset URLs,
for example "?10.5.1". Bundled libraries can carry one too, so only majors from 9
up count (NVD's Sentry list starts at 9.14.0), and all of those must agree. A
fourth component is dropped because NVD lists Sentry releases with three.

# What We Do NOT Detect

  - Sentry's ActiveSync and AppTunnel gateway ports, which do not serve MICS.
  - Pages that name the console but not the product, which may be EPMM. Older
    MobileIron-branded Sentry pages may be among them.

# Active Probe Safety

One GET of the public login page. The MICS API, where CVE-2026-10520 and
CVE-2023-38035 are exploited, is never requested.

# CPE

	cpe:2.3:a:ivanti:standalone_sentry:{version}:*:*:*:*:*:*:*
	cpe:2.3:a:ivanti:mobileiron_sentry:{version}:*:*:*:*:*:*:*

NVD lists CVE-2026-10520 only under the first name and CVE-2023-38035 only under
the second, so both are emitted.
*/
package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

var (
	micsConsoleRegex = regexp.MustCompile(`\b(?:Ivanti|MobileIron) System Manager\b`)
	micsSentryRegex  = regexp.MustCompile(`(?i)sentry`)
	micsEPMMRegex    = regexp.MustCompile(`(?i)\bclass\s*=\s*["']?[^"'>]*\bproduct-version\b`)

	// micsAssetVersionRegex captures only digits and dots, so a match is safe in a CPE.
	micsAssetVersionRegex = regexp.MustCompile(`\?((?:9|[1-9]\d)(?:\.\d{1,3}){2})(?:\.\d+)?["']`)
)

// IvantiSentryFingerprinter detects the Ivanti Sentry management portal (MICS).
type IvantiSentryFingerprinter struct{}

func init() { Register(&IvantiSentryFingerprinter{}) }

func (f *IvantiSentryFingerprinter) Name() string { return "ivanti-sentry" }

func (f *IvantiSentryFingerprinter) ProbeEndpoint() string { return "/mics/login.jsp" }

func (f *IvantiSentryFingerprinter) ProbeAccept() string { return "text/html" }

func (f *IvantiSentryFingerprinter) Match(resp *http.Response) bool {
	if resp == nil || resp.StatusCode != http.StatusOK {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "text/html")
}

func (f *IvantiSentryFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) ||
		!micsConsoleRegex.Match(body) ||
		!micsSentryRegex.Match(body) ||
		micsEPMMRegex.Match(body) {
		return nil, nil
	}

	metadata := map[string]any{
		"vendor":               "Ivanti",
		"product":              "Sentry",
		"management_interface": true,
	}
	version := extractIvantiSentryVersion(body)
	if version != "" {
		metadata["version_source"] = "asset_cache_buster"
	}

	return &FingerprintResult{
		Technology: "ivanti-sentry",
		Version:    version,
		CPEs:       buildIvantiSentryCPEs(version),
		Metadata:   metadata,
	}, nil
}

// extractIvantiSentryVersion returns the release shared by every asset URL that
// carries one, or "" when there is none or they disagree. It walks the body rather
// than collecting all matches, so a hostile page cannot grow the memory held.
func extractIvantiSentryVersion(body []byte) string {
	version := ""
	for {
		loc := micsAssetVersionRegex.FindSubmatchIndex(body)
		if loc == nil {
			return version
		}
		found := string(body[loc[2]:loc[3]])
		if version != "" && found != version {
			return ""
		}
		version = found
		body = body[loc[1]:]
	}
}

func buildIvantiSentryCPEs(version string) []string {
	if version == "" {
		version = "*"
	}
	return []string{
		fmt.Sprintf("cpe:2.3:a:ivanti:standalone_sentry:%s:*:*:*:*:*:*:*", version),
		fmt.Sprintf("cpe:2.3:a:ivanti:mobileiron_sentry:%s:*:*:*:*:*:*:*", version),
	}
}

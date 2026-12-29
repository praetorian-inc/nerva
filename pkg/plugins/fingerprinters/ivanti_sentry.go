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
port 8443. Ivanti EPMM (formerly MobileIron Core) serves the same login page path,
/mics/login.jsp, with the same console name, "Ivanti System Manager", so the
console name alone does not identify Sentry.

With the console name, the Sentry logo file is enough. Without the logo, the page
must mention Sentry and must not contain a "product-version" element, where public
templates read EPMM's release. One Sentry template looks for that element too, so
the logo takes precedence over it.

# Version Extraction

The release is the cache-buster on the login stylesheet, "css/login.css?10.5.1".
Other assets are ignored because their versions may not be Sentry's. A fourth
component is dropped because NVD lists Sentry releases with three.

# What We Do NOT Detect

  - Pages that name the console but not the product, which may be EPMM. Older
    MobileIron-branded Sentry pages may be among them.
  - Pages with a "product-version" element but no Sentry logo.

The markers come from public detection templates, not from a captured page.

# Active Probe Safety

One GET of the public login page. The MICS API, where CVE-2026-10520 is exploited,
is never requested.

# CPE

	cpe:2.3:a:ivanti:standalone_sentry:{version}:*:*:*:*:*:*:*
	cpe:2.3:a:ivanti:mobileiron_sentry:{version}:*:*:*:*:*:*:*

NVD files CVE-2026-10520 under the first name and CVE-2023-38035 only under the
second. The older name mobileiron:sentry is left out: under it NVD applies
CVE-2020-15506 and CVE-2020-15507 to every release up to 10.6, although neither
describes Sentry, so patched releases would match.
*/
package fingerprinters

import (
	"bytes"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

var (
	micsConsoleRegex = regexp.MustCompile(`(?:Ivanti|MobileIron) System Manager`)
	micsSentryRegex  = regexp.MustCompile(`(?i)sentry`)
	micsEPMMRegex    = regexp.MustCompile(`(?i)class\s*=\s*["']?[^"'>]*product-version`)

	// micsVersionRegex captures only digits and dots, so a match is safe in a CPE.
	micsVersionRegex = regexp.MustCompile(`css/login\.css\?(\d{1,3}(?:\.\d{1,3}){2})(?:\.\d+)?["']`)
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
	if !f.Match(resp) || !micsConsoleRegex.Match(body) || !isIvantiSentry(body) {
		return nil, nil
	}

	metadata := map[string]any{
		"vendor":               "Ivanti",
		"product":              "Sentry",
		"management_interface": true,
	}
	version := ""
	if m := micsVersionRegex.FindSubmatch(body); m != nil {
		version = string(m[1])
		metadata["version_source"] = "asset_cache_buster"
	}

	return &FingerprintResult{
		Technology: "ivanti-sentry",
		Version:    version,
		CPEs:       buildIvantiSentryCPEs(version),
		Metadata:   metadata,
	}, nil
}

// isIvantiSentry tells Sentry from EPMM on a page that carries the console name.
func isIvantiSentry(body []byte) bool {
	return bytes.Contains(body, []byte("sentry-ivanti-logo")) ||
		micsSentryRegex.Match(body) && !micsEPMMRegex.Match(body)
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

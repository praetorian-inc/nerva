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

Sentry is identified by its logo file, "sentry-ivanti-logo" or, on
MobileIron-branded releases, "sentry-mi-logo", or by the sentence "Requires a
local Sentry administrative user" that those older releases also show. The markers
were checked against real login pages of releases 9.1.1 and 10.7.5.

# Version Extraction

The release is the cache-buster on the login stylesheet, "css/login.css?10.7.5".
Other assets are ignored because their versions may not be Sentry's. A fourth
component is dropped because NVD lists Sentry releases with three.

# What We Do NOT Detect

  - Login pages with neither marker, because they cannot be told from EPMM.
  - The version on a page that shows it only in its "product-version" element.

# Active Probe Safety

One GET of the public login page. The MICS API, where CVE-2026-10520 is exploited,
is never requested.

# CPE

	cpe:2.3:a:ivanti:standalone_sentry:{version}:*:*:*:*:*:*:*
	cpe:2.3:a:ivanti:mobileiron_sentry:{version}:*:*:*:*:*:*:*
	cpe:2.3:a:mobileiron:sentry:{version}:*:*:*:*:*:*:*  (9.7.0 to 9.7.2 and 9.8.0 only)

NVD files CVE-2026-10520 under the first name, CVE-2023-38035 only under the second
and CVE-2020-15505 only under the third. The third is limited to the releases NVD
lists for that CVE, because NVD also applies CVE-2020-15506 and CVE-2020-15507 to
every release up to 10.6 under it, although neither describes Sentry. CVE-2020-15505
is therefore not matched when the version is unknown, nor on releases before 9.7.0,
which its description includes but NVD's range does not.
*/
package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

var (
	micsConsoleRegex = regexp.MustCompile(`(?:Ivanti|MobileIron) System Manager`)
	micsSentryRegex  = regexp.MustCompile(`sentry-(?:ivanti|mi)-logo|local Sentry administrative user`)

	// micsVersionRegex captures only digits and dots, so a match is safe in a CPE.
	micsVersionRegex = regexp.MustCompile(`css/login\.css\?(\d{1,3}(?:\.\d{1,3}){2})(?:\.\d+)?["']`)

	// These are the releases NVD lists for CVE-2020-15505, which it files only under
	// mobileiron:sentry.
	mobileIronSentryRegex = regexp.MustCompile(`^9\.(?:7\.[0-2]|8\.0)$`)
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
	if !f.Match(resp) || !micsConsoleRegex.Match(body) || !micsSentryRegex.Match(body) {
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

func buildIvantiSentryCPEs(version string) []string {
	if version == "" {
		version = "*"
	}
	cpes := []string{
		fmt.Sprintf("cpe:2.3:a:ivanti:standalone_sentry:%s:*:*:*:*:*:*:*", version),
		fmt.Sprintf("cpe:2.3:a:ivanti:mobileiron_sentry:%s:*:*:*:*:*:*:*", version),
	}
	if mobileIronSentryRegex.MatchString(version) {
		cpes = append(cpes, fmt.Sprintf("cpe:2.3:a:mobileiron:sentry:%s:*:*:*:*:*:*:*", version))
	}
	return cpes
}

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
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const (
	drupalInstallPath       = "/core/install.php"
	drupalLegacyInstallPath = "/install.php"
	drupalChangelogPath     = "/CHANGELOG.txt"

	drupalMaxScannedBytes       = 2 << 20
	drupalChangelogHeadingBytes = 1024
)

var (
	drupalGeneratorRegex     = regexp.MustCompile(`^Drupal ([0-9]{1,2})(?:\s|$)`)
	drupalMetaGeneratorRegex = regexp.MustCompile(`(?i)<meta\s(?:[^>]{0,200}\s)?name=["']?generator["']?\s[^>]{0,200}?content=["']Drupal ([0-9]{1,2})[\s"']`)
	drupalSettingsRegex      = regexp.MustCompile(`(?i)<script\s[^>]{0,200}?data-drupal-selector=["']?drupal-settings-json["'\s>]`)
	drupalCoreAssetRegex     = regexp.MustCompile(`(?i)<script\s[^>]{0,200}?src=["'][^"'>]{0,200}/core/misc/drupal(?:SettingsLoader|\.init)?\.js\?v=([0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,3}(?:-(?:alpha|beta|rc)[0-9]{1,2})?)["'&]`)
	drupalLegacyAssetRegex   = regexp.MustCompile(`(?i)<script\s[^>]{0,200}?src=["'][^"'>]{0,200}/misc/(?:form-single-submit|drupal)\.js\?v=(7\.[0-9]{1,3})["'&]`)
	drupalInstallFormRegex   = regexp.MustCompile(`(?i)<input\s[^>]{0,200}?name=["']form_id["']\s[^>]{0,200}?value=["']install_(?:select_language|select_locale|select_profile|settings|configure)_form["']`)
	drupalRedirectTitleRegex = regexp.MustCompile(`<title>Redirecting to [^<]{0,200}/core/install\.php(?:\?[^<]{0,200})?</title>`)
	drupalChangelogRegex     = regexp.MustCompile(`(?m)^Drupal ([0-9]{1,2}\.[0-9]{1,3}(?:\.[0-9]{1,3})?), [0-9]{4}-[0-9]{2}-[0-9]{2}\r?\n-{5,}`)
)

func init() {
	Register(&DrupalFingerprinter{})
	Register(&DrupalInstallFingerprinter{})
	Register(&DrupalLegacyInstallFingerprinter{})
	Register(&DrupalChangelogFingerprinter{})
}

type DrupalFingerprinter struct{}

func (f *DrupalFingerprinter) Name() string { return "drupal" }

func (f *DrupalFingerprinter) Match(resp *http.Response) bool { return true }

func (f *DrupalFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.Header.Get("Content-Type") != "" && !hasDrupalHTMLContentType(resp.Header) {
		body = nil
	}
	body = truncateDrupalBody(body, drupalMaxScannedBytes)
	if redirectsToDrupalInstaller(resp, body) {
		return drupalResult("", true), nil
	}
	major := drupalMajorFromHeader(resp.Header)
	if major == "" {
		major = firstDrupalSubmatch(drupalMetaGeneratorRegex, body)
	}
	if major == "" && !hasUnversionedDrupalMarker(resp.Header, body) {
		return nil, nil
	}
	return drupalResult(major, false), nil
}

type DrupalInstallFingerprinter struct{}

func (f *DrupalInstallFingerprinter) Name() string { return "drupal_install" }

func (f *DrupalInstallFingerprinter) ProbeEndpoint() string { return drupalInstallPath }

func (f *DrupalInstallFingerprinter) ProbeAccept() string { return "text/html" }

func (f *DrupalInstallFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode == http.StatusOK
}

func (f *DrupalInstallFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	body = truncateDrupalBody(body, drupalMaxScannedBytes)
	version := firstDrupalSubmatch(drupalCoreAssetRegex, body)
	if version == "" {
		version = firstDrupalSubmatch(drupalMetaGeneratorRegex, body)
	}
	if version == "" {
		return nil, nil
	}
	return drupalResult(version, drupalInstallFormRegex.Match(body)), nil
}

type DrupalLegacyInstallFingerprinter struct{}

func (f *DrupalLegacyInstallFingerprinter) Name() string { return "drupal_legacy_install" }

func (f *DrupalLegacyInstallFingerprinter) ProbeEndpoint() string { return drupalLegacyInstallPath }

func (f *DrupalLegacyInstallFingerprinter) ProbeAccept() string { return "text/html" }

func (f *DrupalLegacyInstallFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode == http.StatusOK
}

func (f *DrupalLegacyInstallFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	body = truncateDrupalBody(body, drupalMaxScannedBytes)
	major := drupalMajorFromHeader(resp.Header)
	if major == "" {
		major = firstDrupalSubmatch(drupalMetaGeneratorRegex, body)
	}
	if major != "7" {
		return nil, nil
	}
	version := firstDrupalSubmatch(drupalLegacyAssetRegex, body)
	if version == "" {
		version = major
	}
	return drupalResult(version, drupalInstallFormRegex.Match(body)), nil
}

type DrupalChangelogFingerprinter struct{}

func (f *DrupalChangelogFingerprinter) Name() string { return "drupal_changelog" }

func (f *DrupalChangelogFingerprinter) ProbeEndpoint() string { return drupalChangelogPath }

func (f *DrupalChangelogFingerprinter) ProbeAccept() string { return "text/plain" }

func (f *DrupalChangelogFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode == http.StatusOK && !hasDrupalHTMLContentType(resp.Header)
}

func (f *DrupalChangelogFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	version := firstDrupalSubmatch(drupalChangelogRegex, truncateDrupalBody(body, drupalChangelogHeadingBytes))
	if version == "" {
		return nil, nil
	}
	return drupalResult(version, false), nil
}

func hasDrupalHTMLContentType(header http.Header) bool {
	return strings.Contains(strings.ToLower(header.Get("Content-Type")), "html")
}

func redirectsToDrupalInstaller(resp *http.Response, body []byte) bool {
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		return false
	}
	location, err := url.Parse(resp.Header.Get("Location"))
	return err == nil && strings.HasSuffix(location.Path, drupalInstallPath) && drupalRedirectTitleRegex.Match(body)
}

func drupalMajorFromHeader(header http.Header) string {
	for _, generator := range header.Values("X-Generator") {
		if major := firstDrupalSubmatch(drupalGeneratorRegex, []byte(generator)); major != "" {
			return major
		}
	}
	return ""
}

func hasUnversionedDrupalMarker(header http.Header, body []byte) bool {
	return header.Get("X-Drupal-Cache") != "" ||
		header.Get("X-Drupal-Dynamic-Cache") != "" ||
		drupalSettingsRegex.Match(body)
}

func drupalResult(version string, installerExposed bool) *FingerprintResult {
	result := &FingerprintResult{
		Technology: "drupal",
		Version:    version,
		CPEs:       []string{buildDrupalCPE(version)},
	}
	if installerExposed {
		result.Metadata = map[string]any{"installer_exposed": true}
	}
	return result
}

func buildDrupalCPE(version string) string {
	release, update, isPrerelease := strings.Cut(version, "-")
	if release == "" {
		release = "*"
	}
	if !isPrerelease {
		update = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:drupal:drupal:%s:%s:*:*:*:*:*:*", release, update)
}

func truncateDrupalBody(body []byte, limit int) []byte {
	return body[:min(len(body), limit)]
}

func firstDrupalSubmatch(re *regexp.Regexp, text []byte) string {
	if match := re.FindSubmatch(text); match != nil {
		return string(match[1])
	}
	return ""
}

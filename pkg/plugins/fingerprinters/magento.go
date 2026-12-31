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
	"bytes"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

const (
	MagentoCPEPrefix       = "cpe:2.3:a:adobe:magento:"
	AdobeCommerceCPEPrefix = "cpe:2.3:a:adobe:commerce:"

	magentoVersionMaxBodySize = 256
	magentoWebMaxBodySize     = 2 * 1024 * 1024
	magentoVaryCookie         = "X-Magento-Vary"
	magentoSetupLogo          = "/setup/pub/images/magento-logo.svg"
	magentoCommerceEdition    = "Enterprise"
)

var (
	magentoHeaders      = []string{"X-Magento-Tags", "X-Magento-Cache-Debug", "X-Magento-Cache-Control"}
	magentoVersionRegex = regexp.MustCompile(
		`\A\s*Magento/([0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?) \(([A-Za-z0-9 ]{1,32})\)` +
			`(?: with Elasticsuite/[A-Za-z0-9.+-]{1,32} \([A-Za-z0-9 ]{1,32}\))?\s*\z`)
	magentoSetupVersionRegex = regexp.MustCompile(
		`<p class="text-version">\s*Version ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})(?:-((?:p|alpha|beta|rc)[0-9]{1,3}))?\s*</p>`)
	magentoInitRegex   = regexp.MustCompile(`(?i)<script\s[^>]*type=["']text/x-magento-init["']`)
	magentoMarkerRegex = regexp.MustCompile(`"mage/cookies"|\sdata-mage-init=`)
)

func init() {
	Register(&MagentoFingerprinter{})
	Register(&MagentoWebFingerprinter{})
	Register(&MagentoSetupFingerprinter{})
}

type MagentoFingerprinter struct{}

func (f *MagentoFingerprinter) Name() string { return "magento" }

func (f *MagentoFingerprinter) ProbeEndpoint() string { return "/magento_version" }

func (f *MagentoFingerprinter) ProbeAccept() string { return "*/*" }

func (f *MagentoFingerprinter) Match(resp *http.Response) bool {
	return resp != nil && resp.StatusCode == http.StatusOK
}

func (f *MagentoFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || len(body) > magentoVersionMaxBodySize {
		return nil, nil
	}
	match := magentoVersionRegex.FindSubmatch(body)
	if match == nil {
		return nil, nil
	}
	return magentoResult(string(match[1]), string(match[2]), "version_endpoint"), nil
}

// MagentoSetupFingerprinter reads the exact release from the setup landing page,
// which Magento 2.4.3 and later serve without authentication when /setup/ is
// reachable. The page in 2.4.0 to 2.4.2 does not show a version.
type MagentoSetupFingerprinter struct{}

func (f *MagentoSetupFingerprinter) Name() string { return "magento_setup" }

func (f *MagentoSetupFingerprinter) ProbeEndpoint() string { return "/setup/" }

func (f *MagentoSetupFingerprinter) ProbeAccept() string { return "*/*" }

func (f *MagentoSetupFingerprinter) Match(resp *http.Response) bool {
	return resp != nil && resp.StatusCode == http.StatusOK
}

func (f *MagentoSetupFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || len(body) > magentoWebMaxBodySize || !bytes.Contains(body, []byte(magentoSetupLogo)) {
		return nil, nil
	}
	match := magentoSetupVersionRegex.FindSubmatch(body)
	if match == nil {
		return nil, nil
	}
	// NVD keeps the patch level in the CPE update field and uses "-" for an unpatched release.
	version, update := string(match[1]), "-"
	fullVersion := version
	if len(match[2]) > 0 {
		update = string(match[2])
		fullVersion += "-" + update
	}
	// Metadata is keyed by technology and probes run in random order, so setting it
	// here could overwrite the edition reported by MagentoFingerprinter.
	return &FingerprintResult{
		Technology: "magento",
		Version:    fullVersion,
		CPEs:       []string{fmt.Sprintf("%s%s:%s:*:*:*:*:*:*", MagentoCPEPrefix, version, update)},
	}, nil
}

type MagentoWebFingerprinter struct{}

func (f *MagentoWebFingerprinter) Name() string { return "magento_web" }

func (f *MagentoWebFingerprinter) Match(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	return magentoHasHeader(resp) || magentoHasVaryCookie(resp) || magentoMayBeStorefront(resp)
}

func (f *MagentoWebFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	switch {
	case resp == nil:
		return nil, nil
	case magentoHasHeader(resp):
		return magentoResult("", "", "response_header"), nil
	case magentoHasVaryCookie(resp):
		return magentoResult("", "", "vary_cookie"), nil
	case magentoMayBeStorefront(resp) && magentoHasStorefrontMarkup(body):
		return magentoResult("", "", "storefront_html"), nil
	}
	return nil, nil
}

func magentoHasHeader(resp *http.Response) bool {
	for _, name := range magentoHeaders {
		if resp.Header.Get(name) != "" {
			return true
		}
	}
	return false
}

func magentoHasVaryCookie(resp *http.Response) bool {
	for _, cookie := range resp.Cookies() {
		if cookie.Name == magentoVaryCookie {
			return true
		}
	}
	return false
}

func magentoMayBeStorefront(resp *http.Response) bool {
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	return resp.StatusCode == http.StatusOK && (contentType == "" || strings.Contains(contentType, "html"))
}

func magentoHasStorefrontMarkup(body []byte) bool {
	return len(body) <= magentoWebMaxBodySize && magentoInitRegex.Match(body) && magentoMarkerRegex.Match(body)
}

func magentoResult(version, edition, detectionMethod string) *FingerprintResult {
	technology, cpePrefix := "magento", MagentoCPEPrefix
	if edition == magentoCommerceEdition {
		technology, cpePrefix = "adobe-commerce", AdobeCommerceCPEPrefix
	}
	cpeVersion := version
	if cpeVersion == "" {
		cpeVersion = "*"
	}
	metadata := map[string]any{
		"vendor":           "Adobe",
		"detection_method": detectionMethod,
	}
	if edition != "" {
		metadata["edition"] = edition
	}
	return &FingerprintResult{
		Technology: technology,
		Version:    version,
		CPEs:       []string{fmt.Sprintf("%s%s:*:*:*:*:*:*:*", cpePrefix, cpeVersion)},
		Metadata:   metadata,
	}
}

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
	"regexp"
	"strings"
)

const (
	ciscoSecureEmailGatewayMaxScannedBytes = 2 << 20

	asyncOSVersionPattern = `([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}-[0-9]{3,4})`
)

var (
	// The Gateway titles follow the product names in Cisco's AsyncOS 14 documentation; only "Email Security
	// Appliance" has been seen on a real page.
	ciscoSecureEmailGatewayTitleRegex = regexp.MustCompile(`(?i)<title>\s*Cisco\s+(?:(?:Cloud\s+)?Email\s+Security\s+(?:Virtual\s+)?Appliance|(?:Secure\s+)?(?:Cloud\s+)?Email\s+(?:(?:Cloud|Virtual)\s+)?Gateway)(?:\s+([CX][0-9]{2,4}V?))?[\s<]`)
	// The SMA (M-series) and WSA (S-series) share this login page, so only C and X models identify an ESA.
	ironPortEmailTitleRegex              = regexp.MustCompile(`(?i)<title>\s*Cisco\s+IronPort\s+([CX][0-9]{2,4}V?)[\s<]`)
	asyncOSLoginModelRegex               = regexp.MustCompile(`(?i)text_login_model["']>\s*Cisco\s+(?:IronPort\s+)?([CX][0-9]{2,4}V?)\s*<`)
	ciscoSecureEmailGatewayHelpLinkRegex = regexp.MustCompile(`(?i)["']/help/esa_help/`)
	asyncOSLoginButtonRegex              = regexp.MustCompile(`(?i)\sname=["']action:Login["']`)
	asyncOSDisplayedVersionRegex         = regexp.MustCompile(`(?i)text_login_version["']>\s*Version:\s*` + asyncOSVersionPattern + `\s*<`)
	asyncOSAssetVersionRegex             = regexp.MustCompile(`/scfw/1y-` + asyncOSVersionPattern + `/`)
)

func init() {
	Register(&CiscoSecureEmailGatewayFingerprinter{})
	Register(&CiscoSecureEmailGatewayLoginFingerprinter{})
}

// CiscoSecureEmailGatewayFingerprinter detects a Cisco Secure Email Gateway login page served at the root path.
type CiscoSecureEmailGatewayFingerprinter struct{}

func (f *CiscoSecureEmailGatewayFingerprinter) Name() string { return "cisco-secure-email-gateway" }

func (f *CiscoSecureEmailGatewayFingerprinter) Match(resp *http.Response) bool {
	return isPossibleAsyncOSPage(resp)
}

func (f *CiscoSecureEmailGatewayFingerprinter) Fingerprint(_ *http.Response, body []byte) (*FingerprintResult, error) {
	return detectCiscoSecureEmailGateway(body), nil
}

// CiscoSecureEmailGatewayLoginFingerprinter probes the login page, which the root path usually redirects to.
type CiscoSecureEmailGatewayLoginFingerprinter struct{}

func (f *CiscoSecureEmailGatewayLoginFingerprinter) Name() string {
	return "cisco-secure-email-gateway-login"
}

// ProbeEndpoint includes the redirects query because Nerva does not follow redirects. Other detectors
// that do not follow them, such as Nessus, request the login page the same way.
func (f *CiscoSecureEmailGatewayLoginFingerprinter) ProbeEndpoint() string {
	return "/login?redirects=10"
}

func (f *CiscoSecureEmailGatewayLoginFingerprinter) ProbeAccept() string { return "text/html" }

func (f *CiscoSecureEmailGatewayLoginFingerprinter) Match(resp *http.Response) bool {
	return isPossibleAsyncOSPage(resp)
}

func (f *CiscoSecureEmailGatewayLoginFingerprinter) Fingerprint(_ *http.Response, body []byte) (*FingerprintResult, error) {
	return detectCiscoSecureEmailGateway(body), nil
}

func isPossibleAsyncOSPage(resp *http.Response) bool {
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	isHTML := contentType == "" || strings.Contains(contentType, "text/html") || strings.Contains(contentType, "application/xhtml+xml")
	return isHTML && resp.StatusCode < http.StatusInternalServerError
}

func detectCiscoSecureEmailGateway(body []byte) *FingerprintResult {
	body = body[:min(len(body), ciscoSecureEmailGatewayMaxScannedBytes)]
	if !asyncOSLoginButtonRegex.Match(body) {
		return nil
	}
	model := firstCapture(body, ciscoSecureEmailGatewayTitleRegex, ironPortEmailTitleRegex, asyncOSLoginModelRegex)
	if model == "" && !ciscoSecureEmailGatewayTitleRegex.Match(body) && !ciscoSecureEmailGatewayHelpLinkRegex.Match(body) {
		return nil
	}

	metadata := map[string]any{"vendor": "Cisco", "product": "Secure Email Gateway"}
	if model != "" {
		metadata["model"] = model
	}
	version := firstCapture(body, asyncOSDisplayedVersionRegex, asyncOSAssetVersionRegex)
	return &FingerprintResult{
		Technology: "cisco-secure-email-gateway",
		Version:    version,
		CPEs:       []string{buildAsyncOSCPE(version)},
		Metadata:   metadata,
	}
}

// firstCapture returns the first non-empty capture group, trying the patterns in order.
func firstCapture(body []byte, patterns ...*regexp.Regexp) string {
	for _, pattern := range patterns {
		if match := pattern.FindSubmatch(body); match != nil && len(match[1]) > 0 {
			return string(match[1])
		}
	}
	return ""
}

// buildAsyncOSCPE uses the asyncos product because NVD lists it as the vulnerable product for
// CVE-2026-76461. The build suffix is kept because NVD's fixed versions include it.
func buildAsyncOSCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:o:cisco:asyncos:%s:*:*:*:*:*:*:*", version)
}

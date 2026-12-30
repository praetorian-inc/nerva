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
)

const (
	ciscoSecureEmailGatewayMaxScannedBytes = 2 << 20

	asyncOSVersionPattern = `([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}-[0-9]{3,4})`
)

var (
	ciscoSecureEmailGatewayTitleRegex    = regexp.MustCompile(`(?i)<title>\s*Cisco\s+(?:Email\s+Security\s+(?:Virtual\s+)?Appliance|(?:Secure\s+)?(?:Cloud\s+)?Email\s+Gateway)(?:\s+([CX][0-9]{2,4}V?))?[\s<]`)
	ironPortEmailTitleRegex              = regexp.MustCompile(`(?i)<title>\s*Cisco\s+IronPort\s+([CX][0-9]{2,4}V?)[\s<]`)
	ciscoSecureEmailGatewayHelpLinkRegex = regexp.MustCompile(`(?i)["']/help/esa_help/`)
	asyncOSLoginButtonRegex              = regexp.MustCompile(`(?i)\sname=["']action:Login["']`)
	asyncOSDisplayedVersionRegex         = regexp.MustCompile(`(?i)text_login_version["']>\s*Version:\s*` + asyncOSVersionPattern + `\s*<`)
	asyncOSAssetVersionRegex             = regexp.MustCompile(`/scfw/1y-` + asyncOSVersionPattern + `/`)
)

func init() {
	Register(&CiscoSecureEmailGatewayFingerprinter{})
	Register(&CiscoSecureEmailGatewayLoginFingerprinter{})
}

type CiscoSecureEmailGatewayFingerprinter struct{}

func (f *CiscoSecureEmailGatewayFingerprinter) Name() string { return "cisco-secure-email-gateway" }

func (f *CiscoSecureEmailGatewayFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode < http.StatusInternalServerError
}

func (f *CiscoSecureEmailGatewayFingerprinter) Fingerprint(_ *http.Response, body []byte) (*FingerprintResult, error) {
	return detectCiscoSecureEmailGateway(body), nil
}

type CiscoSecureEmailGatewayLoginFingerprinter struct{}

func (f *CiscoSecureEmailGatewayLoginFingerprinter) Name() string {
	return "cisco-secure-email-gateway-login"
}

func (f *CiscoSecureEmailGatewayLoginFingerprinter) ProbeEndpoint() string {
	return "/login?redirects=10"
}

func (f *CiscoSecureEmailGatewayLoginFingerprinter) ProbeAccept() string { return "text/html" }

func (f *CiscoSecureEmailGatewayLoginFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode < http.StatusInternalServerError
}

func (f *CiscoSecureEmailGatewayLoginFingerprinter) Fingerprint(_ *http.Response, body []byte) (*FingerprintResult, error) {
	return detectCiscoSecureEmailGateway(body), nil
}

func detectCiscoSecureEmailGateway(body []byte) *FingerprintResult {
	body = body[:min(len(body), ciscoSecureEmailGatewayMaxScannedBytes)]
	if !asyncOSLoginButtonRegex.Match(body) {
		return nil
	}
	title := ciscoSecureEmailGatewayTitleRegex.FindSubmatch(body)
	if title == nil {
		// IronPort M-series and S-series titles belong to the SMA and WSA, so only C and X models count.
		title = ironPortEmailTitleRegex.FindSubmatch(body)
	}
	if title == nil && !ciscoSecureEmailGatewayHelpLinkRegex.Match(body) {
		return nil
	}

	metadata := map[string]any{"vendor": "Cisco", "product": "Secure Email Gateway"}
	if title != nil && len(title[1]) > 0 {
		metadata["model"] = string(title[1])
	}
	version := extractAsyncOSVersion(body)
	return &FingerprintResult{
		Technology: "cisco-secure-email-gateway",
		Version:    version,
		CPEs:       []string{buildAsyncOSCPE(version)},
		Metadata:   metadata,
	}
}

func extractAsyncOSVersion(body []byte) string {
	for _, versionRegex := range []*regexp.Regexp{asyncOSDisplayedVersionRegex, asyncOSAssetVersionRegex} {
		if match := versionRegex.FindSubmatch(body); match != nil {
			return string(match[1])
		}
	}
	return ""
}

func buildAsyncOSCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:o:cisco:asyncos:%s:*:*:*:*:*:*:*", version)
}

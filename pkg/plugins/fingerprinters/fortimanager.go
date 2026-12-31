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
	"net/http"
	"regexp"
)

const fortiManagerCPE = "cpe:2.3:a:fortinet:fortimanager:*:*:*:*:*:*:*:*"

var (
	fortiManagerTitlePattern    = regexp.MustCompile(`(?i)<title[^>]*>\s*FortiManager(?:-[a-z0-9-]{1,64}(?::[^<]{0,128})?)?\s*</title>`)
	fortiManagerPlatformPattern = regexp.MustCompile(`(?i)<span\s+class="platform"\s*>\s*((?:FortiManager|FMG)-[a-z0-9-]{1,64})\s*</span>`)
)

type FortiManagerFingerprinter struct{}

func init() {
	Register(&FortiManagerFingerprinter{})
}

func (f *FortiManagerFingerprinter) Name() string {
	return "fortinet-fortimanager"
}

func (f *FortiManagerFingerprinter) ProbeEndpoint() string {
	return "/p/login/"
}

func (f *FortiManagerFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *FortiManagerFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode == http.StatusOK
}

func (f *FortiManagerFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) {
		return nil, nil
	}

	platform := fortiManagerPlatformPattern.FindSubmatch(body)
	if platform == nil && !fortiManagerTitlePattern.Match(body) {
		return nil, nil
	}

	metadata := map[string]any{
		"vendor":  "Fortinet",
		"product": "FortiManager",
	}
	if platform != nil {
		metadata["platform"] = string(platform[1])
	}

	return &FingerprintResult{
		Technology: f.Name(),
		CPEs:       []string{fortiManagerCPE},
		Metadata:   metadata,
	}, nil
}

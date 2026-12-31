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

var (
	aviatrixTitleRegex   = regexp.MustCompile(`(?i)<title[^>]*>\s*Aviatrix\s+(?:Cloud\s+)?Controller\s*</title>`)
	aviatrixVersionRegex = regexp.MustCompile(`\bUserConnect-(\d{1,3}\.\d{1,3})(?:-\d{1,6})?(\.\d{1,6})\b`)
)

type AviatrixControllerFingerprinter struct{}

func init() { Register(&AviatrixControllerFingerprinter{}) }

func (f *AviatrixControllerFingerprinter) Name() string { return "aviatrix-controller" }

func (f *AviatrixControllerFingerprinter) Match(resp *http.Response) bool {
	if resp == nil || resp.StatusCode != http.StatusOK {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "text/html")
}

func (f *AviatrixControllerFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || !aviatrixTitleRegex.Match(body) {
		return nil, nil
	}

	version := ""
	if m := aviatrixVersionRegex.FindSubmatch(body); m != nil {
		version = string(m[1]) + string(m[2])
	}

	return &FingerprintResult{
		Technology: "aviatrix-controller",
		Version:    version,
		CPEs:       []string{buildAviatrixControllerCPE(version)},
		Metadata: map[string]any{
			"vendor":               "Aviatrix",
			"product":              "Controller",
			"management_interface": true,
		},
	}, nil
}

func buildAviatrixControllerCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:aviatrix:controller:%s:*:*:*:*:*:*:*", version)
}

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
	"fmt"
	"net/http"
	"strings"
)

type FortiWebFingerprinter struct{}

func init() {
	Register(&FortiWebFingerprinter{})
}

// IsFortiWeb checks for FortiWeb markers in a page body. Used by both
// detection and FortiGate exclusion so the patterns stay in sync.
func IsFortiWeb(body string) bool {
	return strings.Contains(body, "FortiWeb - ") ||
		strings.Contains(body, "APSCOOKIE_FWEB_")
}

func (f *FortiWebFingerprinter) Name() string { return "fortinet-fortiweb" }

func (f *FortiWebFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/html")
}

func (f *FortiWebFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) == 0 || len(body) > 2*1024*1024 {
		return nil, nil
	}
	if !IsFortiWeb(string(body)) {
		return nil, nil
	}
	return &FingerprintResult{
		Technology: "fortinet-fortiweb",
		CPEs:       []string{buildFortiWebCPE("")},
		Metadata:   map[string]any{"vendor": "Fortinet", "product": "FortiWeb"},
	}, nil
}

func buildFortiWebCPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:fortinet:fortiweb:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:a:fortinet:fortiweb:%s:*:*:*:*:*:*:*", version)
}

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
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// KestraAPIFingerprinter detects Kestra <= 1.x via /api/v1/configs (public).
type KestraAPIFingerprinter struct{}

// KestraUIFingerprinter detects Kestra 2.x via /ui/ (public even with auth).
type KestraUIFingerprinter struct{}

func init() {
	Register(&KestraAPIFingerprinter{})
	Register(&KestraUIFingerprinter{})
}

const kestraMaxBodySize = 2 * 1024 * 1024

var kestraVersionRegex = regexp.MustCompile(`^\d+\.\d+\.\d+(?:[.\-]\w+)*$`)
var kestraUIVersionRegex = regexp.MustCompile(`chore\(version\): update to version '([^']+)'`)

func buildKestraCPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:kestra:kestra:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:a:kestra:kestra:%s:*:*:*:*:*:*:*", version)
}

// ── KestraAPIFingerprinter (pre-2.x) ───────────────────────────────────────

func (f *KestraAPIFingerprinter) Name() string          { return "kestra-api" }
func (f *KestraAPIFingerprinter) ProbeEndpoint() string { return "/api/v1/configs" }

func (f *KestraAPIFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode == 200
}

func (f *KestraAPIFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) > kestraMaxBodySize {
		return nil, nil
	}

	var data map[string]any
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, nil
	}
	if _, ok := data["version"].(string); !ok {
		return nil, nil
	}
	if !hasKestraSpecificKey(data) {
		return nil, nil
	}

	version := ""
	if v, ok := data["version"].(string); ok && kestraVersionRegex.MatchString(v) {
		version = v
	}

	return &FingerprintResult{
		Technology: "kestra",
		Version:    version,
		CPEs:       []string{buildKestraCPE(version)},
	}, nil
}

func hasKestraSpecificKey(data map[string]any) bool {
	for _, k := range []string{"isTaskRunEnabled", "isTemplateEnabled", "isAnonymousUsageEnabled"} {
		if _, ok := data[k].(bool); ok {
			return true
		}
	}
	return false
}

// ── KestraUIFingerprinter (2.x) ────────────────────────────────────────────

func (f *KestraUIFingerprinter) Name() string          { return "kestra-ui" }
func (f *KestraUIFingerprinter) ProbeEndpoint() string { return "/ui/" }
func (f *KestraUIFingerprinter) ProbeAccept() string   { return "text/html" }

func (f *KestraUIFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
}

func (f *KestraUIFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) == 0 || len(body) > kestraMaxBodySize {
		return nil, nil
	}
	bodyStr := string(body)

	if !strings.Contains(bodyStr, "<title>Kestra</title>") {
		return nil, nil
	}
	if !strings.Contains(bodyStr, "KESTRA_UI_PATH") {
		return nil, nil
	}

	version := ""
	if m := kestraUIVersionRegex.FindStringSubmatch(bodyStr); m != nil {
		version = m[1]
	}

	return &FingerprintResult{
		Technology: "kestra",
		Version:    version,
		CPEs:       []string{buildKestraCPE(version)},
	}, nil
}

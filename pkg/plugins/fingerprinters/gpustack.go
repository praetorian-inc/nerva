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

const gpustackProbePath = "/openapi.json"

var (
	gpustackVersionRe     = regexp.MustCompile(`^v?(\d{1,4}\.\d{1,4}\.\d{1,4})(rc\d{1,4})?$`)
	gpustackTitleRe       = regexp.MustCompile(`(?i)<title>\s*GPUStack\s*</title>`)
	gpustackHTMLVersionRe = regexp.MustCompile(`(?i)<html\b[^>]*\sdata-version="([^"]*)"`)
)

type GPUStackFingerprinter struct{}
type GPUStackHTMLFingerprinter struct{}

func init() {
	Register(&GPUStackFingerprinter{})
	Register(&GPUStackHTMLFingerprinter{})
}

func (f *GPUStackFingerprinter) Name() string          { return "gpustack" }
func (f *GPUStackFingerprinter) ProbeEndpoint() string { return gpustackProbePath }

func (f *GPUStackFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode == http.StatusOK &&
		strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json")
}

func (f *GPUStackFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) {
		return nil, nil
	}
	var spec openAPISpec
	if err := json.Unmarshal(body, &spec); err != nil {
		return nil, nil
	}
	if !strings.HasPrefix(spec.OpenAPI, "3.") || spec.Info.Title != "GPUStack" {
		return nil, nil
	}
	return buildGPUStackResult(spec.Info.Version, "openapi_spec", gpustackProbePath), nil
}

func (f *GPUStackHTMLFingerprinter) Name() string { return "gpustack-html" }

func (f *GPUStackHTMLFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode == http.StatusOK &&
		strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
}

func (f *GPUStackHTMLFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || !gpustackTitleRe.Match(body) {
		return nil, nil
	}
	m := gpustackHTMLVersionRe.FindSubmatch(body)
	if m == nil {
		return nil, nil
	}
	result := buildGPUStackResult(string(m[1]), "html_title", "/")
	// data-version is the web UI build, which can differ from the server version.
	// The HTTP engine appends CPEs from every match without reconciling them, so
	// a wildcard or mismatched CPE here could make a patched server correlate as
	// vulnerable. Only the /openapi.json detector reports a CPE.
	result.CPEs = nil
	return result, nil
}

func buildGPUStackResult(rawVersion, method, path string) *FingerprintResult {
	version, cpe := parseGPUStackVersion(rawVersion)
	metadata := map[string]any{
		"vendor":           "GPUStack",
		"product":          "GPUStack",
		"detection_method": method,
		"probe_path":       path,
	}
	if version != "" {
		metadata["version"] = version
	}
	return &FingerprintResult{
		Technology: "gpustack",
		Version:    version,
		CPEs:       []string{cpe},
		Metadata:   metadata,
	}
}

func parseGPUStackVersion(raw string) (version, cpe string) {
	release, update := "*", "*"
	// 0.0.0 is a development build. 0.1.0 is FastAPI's default, which servers up to
	// 0.3.0 report because they never set their own version.
	if m := gpustackVersionRe.FindStringSubmatch(raw); m != nil && m[1] != "0.0.0" && m[1] != "0.1.0" {
		version, release = m[1]+m[2], m[1]
		if m[2] != "" {
			update = m[2]
		}
	}
	return version, fmt.Sprintf("cpe:2.3:a:gpustack:gpustack:%s:%s:*:*:*:*:*:*", release, update)
}

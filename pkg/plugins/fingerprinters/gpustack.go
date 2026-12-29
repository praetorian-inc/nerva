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
	return buildGPUStackResult(string(m[1]), "html_title", "/"), nil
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
	if m := gpustackVersionRe.FindStringSubmatch(raw); m != nil && m[1] != "0.0.0" {
		version, release = m[1]+m[2], m[1]
		if m[2] != "" {
			update = m[2]
		}
	}
	return version, fmt.Sprintf("cpe:2.3:a:gpustack:gpustack:%s:%s:*:*:*:*:*:*", release, update)
}

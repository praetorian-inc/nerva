package fingerprinters

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
)

type KestraFingerprinter struct{}

func init() {
	Register(&KestraFingerprinter{})
}

const kestraMaxBodySize = 2 * 1024 * 1024

var kestraVersionRegex = regexp.MustCompile(`^\d+\.\d+\.\d+(?:[.\-]\w+)?$`)

func (f *KestraFingerprinter) Name() string                    { return "kestra" }
func (f *KestraFingerprinter) ProbeEndpoint() string           { return "/api/v1/configs" }
func (f *KestraFingerprinter) Match(resp *http.Response) bool  { return resp.StatusCode == 200 }

func (f *KestraFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode != 200 || len(body) > kestraMaxBodySize {
		return nil, nil
	}

	var data map[string]any
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, nil
	}
	if _, ok := data["version"]; !ok {
		return nil, nil
	}
	if !hasKestraSpecificKey(data) {
		return nil, nil
	}

	metadata := map[string]any{}
	version := ""
	if v, ok := data["version"].(string); ok && kestraVersionRegex.MatchString(v) {
		version = v
	}
	if edition, ok := data["edition"].(string); ok && len(edition) < 64 {
		metadata["edition"] = sanitizeHTTPHeaderValue(edition)
	}

	var cpes []string
	if version != "" {
		cpes = []string{buildKestraCPE(version)}
	}

	return &FingerprintResult{
		Technology: "kestra",
		Version:    version,
		CPEs:       cpes,
		Metadata:   metadata,
	}, nil
}

func hasKestraSpecificKey(data map[string]any) bool {
	for _, k := range []string{"isTaskRunEnabled", "isMultitenancyEnabled", "isTemplateEnabled", "isAnonymousEnabled"} {
		if v, ok := data[k]; ok && v != nil {
			return true
		}
	}
	return false
}

func buildKestraCPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:kestra:kestra:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:a:kestra:kestra:%s:*:*:*:*:*:*:*", version)
}

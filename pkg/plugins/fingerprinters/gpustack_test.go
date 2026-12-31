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
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	gpustackSchema211 = `{"openapi":"3.1.0","info":{"title":"GPUStack","version":"v2.1.1"},"paths":{}}`

	gpustackUntitledPage211 = `<!DOCTYPE html>
<html data-env="production" data-version="v2.1.1">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, user-scalable=no, initial-scale=1.0, maximum-scale=1.0, minimum-scale=1.0">
<meta http-equiv="X-UA-Compatible" content="ie=edge">
<link rel="shortcut icon" href="/static/favicon.png">
<link rel="stylesheet" href="/css/umi.1774505994247.css">

</head>
<body>
<div id="root"></div>
<script src="/js/umi.1774505994247.js"></script>
</body>
</html>`

	gpustackTitledPage232 = `<!DOCTYPE html>
<html lang="en" data-env="production" data-version="v2.3.2">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, user-scalable=no, initial-scale=1.0, maximum-scale=1.0, minimum-scale=1.0">
<meta http-equiv="X-UA-Compatible" content="ie=edge">
<link rel="shortcut icon" href="/static/favicon.png">
<title>GPUStack</title>
<link rel="stylesheet" href="/css/umi.27e34136.css">

</head>
<body>
<div id="root"></div>
<script src="/js/umi.b6b60eaa.js"></script></body>
</html>`
)

func gpustackResponse(status int, contentType string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{contentType}},
	}
}

func TestGPUStackFingerprinter_Fingerprint(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		wantVersion string
		wantCPE     string
	}{
		{"release 2.1.1", gpustackSchema211, "2.1.1", "cpe:2.3:a:gpustack:gpustack:2.1.1:*:*:*:*:*:*:*"},
		{"missing version", `{"openapi":"3.1.0","info":{"title":"GPUStack"},"paths":{}}`, "", "cpe:2.3:a:gpustack:gpustack:*:*:*:*:*:*:*:*"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&GPUStackFingerprinter{}).Fingerprint(gpustackResponse(200, "application/json"), []byte(tt.body))
			require.NoError(t, err)
			require.NotNil(t, result)

			wantMetadata := map[string]any{
				"vendor":           "GPUStack",
				"product":          "GPUStack",
				"detection_method": "openapi_spec",
				"probe_path":       "/openapi.json",
			}
			if tt.wantVersion != "" {
				wantMetadata["version"] = tt.wantVersion
			}
			assert.Equal(t, &FingerprintResult{
				Technology: "gpustack",
				Version:    tt.wantVersion,
				CPEs:       []string{tt.wantCPE},
				Metadata:   wantMetadata,
			}, result)
		})
	}
}

func TestGPUStackFingerprinter_Negative(t *testing.T) {
	schemaTitled := func(title string) string {
		return `{"openapi":"3.1.0","info":{"title":"` + title + `","version":"2.1.1"},"paths":{}}`
	}
	tests := []struct {
		name        string
		status      int
		contentType string
		body        string
	}{
		{"GPUStack worker", 200, "application/json", schemaTitled("GPUStack Worker")},
		{"lowercase title", 200, "application/json", schemaTitled("gpustack")},
		{"LiteLLM", 200, "application/json", schemaTitled("LiteLLM API")},
		{"Open WebUI", 200, "application/json", schemaTitled("Open WebUI")},
		{"vLLM models", 200, "application/json", `{"object":"list","data":[{"id":"meta-llama/Llama-3.1-8B","object":"model","owned_by":"vllm"}]}`},
		{"Ollama models", 200, "application/json", `{"object":"list","data":[{"id":"llama3:latest","object":"model","owned_by":"library"}]}`},
		{"empty object", 200, "application/json", `{}`},
		{"Swagger 2.0", 200, "application/json", `{"swagger":"2.0","info":{"title":"GPUStack","version":"v2.1.1"}}`},
		{"malformed", 200, "application/json", `not json`},
		{"unauthorized", 401, "application/json", gpustackSchema211},
		{"HTML content type", 200, "text/html", gpustackSchema211},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&GPUStackFingerprinter{}).Fingerprint(gpustackResponse(tt.status, tt.contentType), []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestGPUStackHTMLFingerprinter_Fingerprint(t *testing.T) {
	result, err := (&GPUStackHTMLFingerprinter{}).Fingerprint(gpustackResponse(200, "text/html; charset=utf-8"), []byte(gpustackTitledPage232))
	require.NoError(t, err)
	assert.Equal(t, &FingerprintResult{
		Technology: "gpustack",
		Version:    "2.3.2",
		Metadata: map[string]any{
			"vendor":           "GPUStack",
			"product":          "GPUStack",
			"detection_method": "html_title",
			"probe_path":       "/",
			"version":          "2.3.2",
		},
	}, result)
}

func TestGPUStackHTMLFingerprinter_UnparseableVersion(t *testing.T) {
	for _, raw := range []string{"main", "v0.0.0", ""} {
		t.Run(raw, func(t *testing.T) {
			page := strings.Replace(gpustackTitledPage232, "v2.3.2", raw, 1)
			result, err := (&GPUStackHTMLFingerprinter{}).Fingerprint(gpustackResponse(200, "text/html"), []byte(page))
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, "gpustack", result.Technology)
			assert.Empty(t, result.Version)
			assert.Empty(t, result.CPEs)
			assert.NotContains(t, result.Metadata, "version")
		})
	}
}

func TestGPUStackHTMLFingerprinter_Negative(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		contentType string
		body        string
	}{
		{"untitled 2.1.1 page never names the product", 200, "text/html", gpustackUntitledPage211},
		{"documentation site", 200, "text/html", `<!doctype html><html lang=en class=no-js><head><title>GPUStack</title></head></html>`},
		{"longer title", 200, "text/html", `<html data-version="v2.3.2"><head><title>GPUStack - Docs</title></head></html>`},
		{"Open WebUI", 200, "text/html", `<!doctype html><html lang="en"><head><title>Open WebUI</title></head></html>`},
		{"data-version outside the html element", 200, "text/html", `<html lang="en"><head><title>GPUStack</title></head><body><div data-version="v2.3.2"></div></body></html>`},
		{"not found", 404, "text/html", gpustackTitledPage232},
		{"JSON content type", 200, "application/json", gpustackTitledPage232},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&GPUStackHTMLFingerprinter{}).Fingerprint(gpustackResponse(tt.status, tt.contentType), []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestParseGPUStackVersion(t *testing.T) {
	const unknownVersionCPE = "cpe:2.3:a:gpustack:gpustack:*:*:*:*:*:*:*:*"
	tests := []struct {
		raw         string
		wantVersion string
		wantCPE     string
	}{
		{"2.1.1", "2.1.1", "cpe:2.3:a:gpustack:gpustack:2.1.1:*:*:*:*:*:*:*"},
		{"v2.2.0rc1", "2.2.0rc1", "cpe:2.3:a:gpustack:gpustack:2.2.0:rc1:*:*:*:*:*:*"},
		{"v0.0.0", "", unknownVersionCPE},
		{"0.1.0", "", unknownVersionCPE},
		{"0.3.1", "0.3.1", "cpe:2.3:a:gpustack:gpustack:0.3.1:*:*:*:*:*:*:*"},
		{"main", "", unknownVersionCPE},
		{"2.1.1:*:*", "", unknownVersionCPE},
		{"2.1", "", unknownVersionCPE},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			version, cpe := parseGPUStackVersion(tt.raw)
			assert.Equal(t, tt.wantVersion, version)
			assert.Equal(t, tt.wantCPE, cpe)
		})
	}
}

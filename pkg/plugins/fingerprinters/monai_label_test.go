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
	monaiLabelWildcardCPE = "cpe:2.3:a:monai:monai_label:*:*:*:*:*:*:*:*"

	monaiLabelRadiologyInfo = `{"name":"MONAILabel - Radiology (0.8.5)","description":"DeepLearning models for radiology","version":"0.8.5","labels":["spleen"],"models":{"segmentation_spleen":{"type":"segmentation","labels":{"spleen":1},"dimension":3,"config":{"device":["cpu"]}}},"trainers":{"segmentation_spleen":{"description":"Train Spleen Segmentation Model"}},"strategies":{"random":{"description":"Random Strategy"},"first":{"description":"Get First Sample"},"last":{"description":"Get Last Sample"}},"scoring":{},"train_stats":{"segmentation_spleen":{}},"datastore":{"total":1,"completed":0,"label_tags":{}}}`

	monaiLabelOpenSpec = `{"openapi":"3.1.0","info":{"title":"MONAILabel","version":"0.1.0"},"paths":{"/info/":{"get":{"tags":["App"],"summary":"Get App Info","operationId":"api_app_info_info__get"}},"/activelearning/{strategy}":{"post":{}},"/infer/{model}":{"post":{}},"/datastore/label":{"get":{},"put":{}}}}`
)

func monaiLabelInfoWithIdentity(name, version string) string {
	return strings.NewReplacer(
		`"name":"MONAILabel - Radiology (0.8.5)"`, `"name":"`+name+`"`,
		`"version":"0.8.5"`, `"version":"`+version+`"`,
	).Replace(monaiLabelRadiologyInfo)
}

func monaiLabelSpecWithAuth() string {
	return strings.Replace(monaiLabelOpenSpec, `"tags":["App"]`, `"security":[{"OAuth2PasswordBearer":[]}],"tags":["App"]`, 1)
}

func monaiLabelSpecWithPrefix(prefix string) string {
	return strings.NewReplacer(
		`"/info/"`, `"`+prefix+`/info/"`,
		`"/activelearning/`, `"`+prefix+`/activelearning/`,
		`"/infer/`, `"`+prefix+`/infer/`,
		`"/datastore/`, `"`+prefix+`/datastore/`,
	).Replace(monaiLabelOpenSpec)
}

func TestMONAILabelMatch(t *testing.T) {
	tests := []struct {
		name        string
		statusCode  int
		contentType string
		want        bool
	}{
		{"json", http.StatusOK, "application/json", true},
		{"json with charset", http.StatusOK, "Application/JSON; charset=utf-8", true},
		{"unauthorized", http.StatusUnauthorized, "application/json", false},
		{"redirect", http.StatusTemporaryRedirect, "application/json", false},
		{"server error", http.StatusInternalServerError, "application/json", false},
		{"html", http.StatusOK, "text/html; charset=utf-8", false},
		{"no content type", http.StatusOK, "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.statusCode, Header: http.Header{"Content-Type": {tt.contentType}}}
			assert.Equal(t, tt.want, (&MONAILabelInfoFingerprinter{}).Match(resp))
			assert.Equal(t, tt.want, (&MONAILabelOpenAPIFingerprinter{}).Match(resp))
		})
	}
}

func TestMONAILabelInfoDetection(t *testing.T) {
	tests := []struct {
		name            string
		appName         string
		appVersion      string
		expectedVersion string
		expectedCPE     string
	}{
		{"bundled radiology app", "MONAILabel - Radiology (0.8.5)", "0.8.5", "0.8.5", "cpe:2.3:a:monai:monai_label:0.8.5:*:*:*:*:*:*:*"},
		{"bundled zoo app", "MONAILabel - Zoo/Bundle (0.8.10)", "0.8.10", "0.8.10", "cpe:2.3:a:monai:monai_label:0.8.10:*:*:*:*:*:*:*"},
		{"bundled app with base class default version", "MONAILabel - Radiology", "2.0", "", monaiLabelWildcardCPE},
		{"custom app with its own version", "DeepEdit", "3.1.4", "", monaiLabelWildcardCPE},
		{"name and version disagree", "MONAILabel - Radiology (0.8.5)", "0.8.6", "", monaiLabelWildcardCPE},
		{"release candidate", "MONAILabel - Radiology (0.8.5rc1)", "0.8.5rc1", "", monaiLabelWildcardCPE},
		{"development build", "MONAILabel - Radiology (0.8.5+3.gabc)", "0.8.5+3.gabc", "", monaiLabelWildcardCPE},
		{"cpe metacharacters", "MONAILabel - Radiology (0.8.5:*:x)", "0.8.5:*:x", "", monaiLabelWildcardCPE},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := monaiLabelInfoWithIdentity(tt.appName, tt.appVersion)
			result, err := (&MONAILabelInfoFingerprinter{}).Fingerprint(nil, []byte(body))
			require.NoError(t, err)
			assert.Equal(t, &FingerprintResult{
				Technology: "monai-label",
				Version:    tt.expectedVersion,
				CPEs:       []string{tt.expectedCPE},
				Metadata:   map[string]any{"app_name": tt.appName, "app_version": tt.appVersion},
			}, result)
		})
	}
}

func TestMONAILabelInfoRejectsIncompleteSchema(t *testing.T) {
	tests := []struct {
		name        string
		original    string
		replacement string
	}{
		{"missing models", `"models":`, `"other":`},
		{"missing trainers", `"trainers":`, `"other":`},
		{"missing strategies", `"strategies":`, `"other":`},
		{"missing scoring", `"scoring":`, `"other":`},
		{"missing train_stats", `"train_stats":`, `"other":`},
		{"missing datastore", `"datastore":`, `"other":`},
		{"null scoring", `"scoring":{}`, `"scoring":null`},
		{"array scoring", `"scoring":{}`, `"scoring":[]`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := strings.Replace(monaiLabelRadiologyInfo, tt.original, tt.replacement, 1)
			result, err := (&MONAILabelInfoFingerprinter{}).Fingerprint(nil, []byte(body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestMONAILabelInfoRejectsUnrelatedBodies(t *testing.T) {
	tests := map[string]string{
		"generic info": `{"name":"inventory","version":"1.2.3","status":"ok"}`,
		"malformed":    `{"name":`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			result, err := (&MONAILabelInfoFingerprinter{}).Fingerprint(nil, []byte(body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestMONAILabelOpenAPIDetection(t *testing.T) {
	tests := []struct {
		name             string
		body             string
		expectedCPEs     []string
		expectedMetadata map[string]any
	}{
		{"open server leaves metadata to info probe", monaiLabelOpenSpec, []string{monaiLabelWildcardCPE}, nil},
		{"renamed project", strings.Replace(monaiLabelOpenSpec, `"title":"MONAILabel"`, `"title":"Hospital Annotation"`, 1), []string{monaiLabelWildcardCPE}, nil},
		{"auth enabled", monaiLabelSpecWithAuth(), []string{monaiLabelWildcardCPE}, map[string]any{"info_path": "/info/", "auth_required": true}},
		{"prefixed", monaiLabelSpecWithPrefix("/api/v1"), []string{monaiLabelWildcardCPE}, map[string]any{"info_path": "/api/v1/info/", "auth_required": false}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&MONAILabelOpenAPIFingerprinter{}).Fingerprint(nil, []byte(tt.body))
			require.NoError(t, err)
			assert.Equal(t, &FingerprintResult{
				Technology: "monai-label",
				CPEs:       tt.expectedCPEs,
				Metadata:   tt.expectedMetadata,
			}, result)
		})
	}
}

func TestMONAILabelMetadataIsSanitized(t *testing.T) {
	hostile := `\u001b[31m\u202e` + strings.Repeat("a", 300)

	info, err := (&MONAILabelInfoFingerprinter{}).Fingerprint(nil, []byte(monaiLabelInfoWithIdentity(hostile, hostile)))
	require.NoError(t, err)
	require.NotNil(t, info)
	bounded := "[31m" + strings.Repeat("a", 252)
	assert.Equal(t, map[string]any{"app_name": bounded, "app_version": bounded}, info.Metadata)

	spec, err := (&MONAILabelOpenAPIFingerprinter{}).Fingerprint(nil, []byte(monaiLabelSpecWithPrefix("/"+hostile)))
	require.NoError(t, err)
	require.NotNil(t, spec)
	assert.Equal(t, "/[31m"+strings.Repeat("a", 251), spec.Metadata["info_path"])
}

func TestMONAILabelInfoIgnoresOversizedVersion(t *testing.T) {
	version := "0.8." + strings.Repeat("5", 300)
	result, err := (&MONAILabelInfoFingerprinter{}).Fingerprint(nil, []byte(monaiLabelInfoWithIdentity("MONAILabel - Radiology ("+version+")", version)))
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Empty(t, result.Version)
	assert.Equal(t, []string{monaiLabelWildcardCPE}, result.CPEs)
}

func TestMONAILabelOpenAPIRejectsUnrelatedSpecs(t *testing.T) {
	tests := map[string]string{
		"generic fastapi":           `{"openapi":"3.1.0","info":{"title":"FastAPI","version":"0.1.0"},"paths":{"/info/":{"get":{}},"/items/{item_id}":{"get":{}}}}`,
		"branded without routes":    `{"openapi":"3.1.0","info":{"title":"MONAILabel","version":"0.1.0"},"paths":{}}`,
		"missing active learning":   strings.Replace(monaiLabelOpenSpec, "/activelearning/{strategy}", "/other", 1),
		"missing infer":             strings.Replace(monaiLabelOpenSpec, "/infer/{model}", "/other", 1),
		"missing datastore label":   strings.Replace(monaiLabelOpenSpec, "/datastore/label", "/other", 1),
		"missing info":              strings.Replace(monaiLabelOpenSpec, `"/info/"`, `"/other"`, 1),
		"info without get":          strings.Replace(monaiLabelOpenSpec, `"/info/":{"get"`, `"/info/":{"post"`, 1),
		"routes under two prefixes": strings.Replace(monaiLabelOpenSpec, "/infer/{model}", "/v2/infer/{model}", 1),
		"malformed":                 `{"paths":`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			result, err := (&MONAILabelOpenAPIFingerprinter{}).Fingerprint(nil, []byte(body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

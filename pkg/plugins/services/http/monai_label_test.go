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

package http

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

type monaiLabelStubResponse struct {
	status int
	body   string
}

func scanMONAILabelStub(t *testing.T, responses map[string]monaiLabelStubResponse) plugins.ServiceHTTP {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response, ok := responses[r.URL.Path]
		if !ok {
			response = monaiLabelStubResponse{http.StatusNotFound, `{"detail":"Not Found"}`}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(response.status)
		_, _ = w.Write([]byte(response.body))
	}))
	t.Cleanup(server.Close)

	service := runHTTPPluginAgainst(t, server.Listener.Addr().String())

	var payload plugins.ServiceHTTP
	require.NoError(t, json.Unmarshal(service.Raw, &payload))
	return payload
}

func onlyContaining(values []string, substring string) []string {
	var matches []string
	for _, value := range values {
		if strings.Contains(value, substring) {
			matches = append(matches, value)
		}
	}
	return matches
}

func TestMONAILabelEndToEnd(t *testing.T) {
	const (
		info        = `{"name":"MONAILabel - Radiology (0.8.5)","version":"0.8.5","models":{},"trainers":{},"strategies":{},"scoring":{},"train_stats":{},"datastore":{}}`
		customInfo  = `{"name":"DeepEdit","version":"3.1.4","models":{},"trainers":{},"strategies":{},"scoring":{},"train_stats":{},"datastore":{}}`
		openSpec    = `{"openapi":"3.1.0","info":{"title":"MONAILabel","version":"0.1.0"},"paths":{"/info/":{"get":{}},"/activelearning/{strategy}":{},"/infer/{model}":{},"/datastore/label":{}}}`
		authSpec    = `{"openapi":"3.1.0","info":{"title":"MONAILabel","version":"0.1.0"},"paths":{"/info/":{"get":{"security":[{"OAuth2PasswordBearer":[]}]}},"/activelearning/{strategy}":{},"/infer/{model}":{},"/datastore/label":{}}}`
		wildcardCPE = "cpe:2.3:a:monai:monai_label:*:*:*:*:*:*:*:*"
	)

	tests := []struct {
		name                 string
		responses            map[string]monaiLabelStubResponse
		expectedTechnologies []string
		expectedCPEs         []string
		expectedMetadata     map[string]any
	}{
		{
			name: "open",
			responses: map[string]monaiLabelStubResponse{
				"/info/":        {http.StatusOK, info},
				"/openapi.json": {http.StatusOK, openSpec},
			},
			expectedTechnologies: []string{"monai-label", "monai-label:0.8.5"},
			expectedCPEs:         []string{"cpe:2.3:a:monai:monai_label:0.8.5:*:*:*:*:*:*:*"},
			expectedMetadata:     map[string]any{"app_name": "MONAILabel - Radiology (0.8.5)", "app_version": "0.8.5"},
		},
		{
			name: "open with custom app",
			responses: map[string]monaiLabelStubResponse{
				"/info/":        {http.StatusOK, customInfo},
				"/openapi.json": {http.StatusOK, openSpec},
			},
			expectedTechnologies: []string{"monai-label", "monai-label"},
			expectedCPEs:         []string{wildcardCPE},
			expectedMetadata:     map[string]any{"app_name": "DeepEdit", "app_version": "3.1.4"},
		},
		{
			name: "open with failing info",
			responses: map[string]monaiLabelStubResponse{
				"/info/":        {http.StatusInternalServerError, `{"detail":"Internal Server Error"}`},
				"/openapi.json": {http.StatusOK, openSpec},
			},
			expectedTechnologies: []string{"monai-label"},
			expectedCPEs:         []string{wildcardCPE},
		},
		{
			name: "auth enabled",
			responses: map[string]monaiLabelStubResponse{
				"/info/":        {http.StatusUnauthorized, `{"detail":"Not authenticated"}`},
				"/openapi.json": {http.StatusOK, authSpec},
			},
			expectedTechnologies: []string{"monai-label"},
			expectedCPEs:         []string{wildcardCPE},
			expectedMetadata:     map[string]any{"info_path": "/info/", "auth_required": true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := scanMONAILabelStub(t, tt.responses)

			assert.ElementsMatch(t, tt.expectedTechnologies, onlyContaining(payload.Technologies, "monai-label"))
			assert.Equal(t, tt.expectedCPEs, onlyContaining(payload.CPEs, "monai_label"))
			assert.Equal(t, tt.expectedMetadata, payload.FingerprintMetadata["monai-label"])
		})
	}
}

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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func syntheticAviatrixPage(title, content string) string {
	return `<!DOCTYPE html><html><head><title>` + title + `</title></head><body>` + content + `</body></html>`
}

func aviatrixResponse(status int, contentType string) *http.Response {
	header := http.Header{}
	if contentType != "" {
		header.Set("Content-Type", contentType)
	}
	return &http.Response{StatusCode: status, Header: header}
}

func TestAviatrixController_Detects(t *testing.T) {
	const wildcardCPE = "cpe:2.3:a:aviatrix:controller:*:*:*:*:*:*:*:*"

	tests := []struct {
		name        string
		contentType string
		body        string
		wantVersion string
		wantCPE     string
	}{
		{"cloud controller title", "text/html; charset=UTF-8", syntheticAviatrixPage("Aviatrix Cloud Controller", ""), "", wildcardCPE},
		{"mixed case title with attributes and line breaks", "Text/HTML", "<TITLE data-app=\"ui\">\n  aviatrix\n  CONTROLLER\n</TITLE>", "", wildcardCPE},
		{"missing content type", "", syntheticAviatrixPage("Aviatrix Controller", ""), "", wildcardCPE},
		{"three part release", "text/html", syntheticAviatrixPage("Aviatrix Controller", "UserConnect-7.2.4996"), "7.2.4996", "cpe:2.3:a:aviatrix:controller:7.2.4996:*:*:*:*:*:*:*"},
		{"release with build number", "text/html", syntheticAviatrixPage("Aviatrix Controller", "UserConnect-6.5-1804.1922"), "6.5.1922", "cpe:2.3:a:aviatrix:controller:6.5.1922:*:*:*:*:*:*:*"},
		{"two part release", "text/html", syntheticAviatrixPage("Aviatrix Controller", "UserConnect-7.2"), "", wildcardCPE},
		{"unrelated asset version", "text/html", syntheticAviatrixPage("Aviatrix Controller", `<script src="jquery-3.6.0.js"></script>`), "", wildcardCPE},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&AviatrixControllerFingerprinter{}).Fingerprint(aviatrixResponse(http.StatusOK, tt.contentType), []byte(tt.body))
			require.NoError(t, err)
			assert.Equal(t, &FingerprintResult{
				Technology: "aviatrix-controller",
				Version:    tt.wantVersion,
				CPEs:       []string{tt.wantCPE},
				Metadata: map[string]any{
					"vendor":               "Aviatrix",
					"product":              "Controller",
					"management_interface": true,
				},
			}, result)
		})
	}
}

func TestAviatrixController_Rejects(t *testing.T) {
	controllerPage := syntheticAviatrixPage("Aviatrix Controller", "UserConnect-7.2.4996")

	tests := []struct {
		name string
		resp *http.Response
		body string
	}{
		{"nil response", nil, controllerPage},
		{"generic page", aviatrixResponse(http.StatusOK, "text/html"), syntheticAviatrixPage("Welcome", "It works!")},
		{"JSON error sent as HTML", aviatrixResponse(http.StatusOK, "text/html"), `{"return":false,"reason":"valid action required"}`},
		{"bare vendor title", aviatrixResponse(http.StatusOK, "text/html"), syntheticAviatrixPage("Aviatrix", "")},
		{"CoPilot title", aviatrixResponse(http.StatusOK, "text/html"), syntheticAviatrixPage("Aviatrix CoPilot", "")},
		{"documentation title", aviatrixResponse(http.StatusOK, "text/html"), syntheticAviatrixPage("Aviatrix Controller Documentation", "")},
		{"other vendor controller", aviatrixResponse(http.StatusOK, "text/html"), syntheticAviatrixPage("Omada Controller", "")},
		{"product name outside title", aviatrixResponse(http.StatusOK, "text/html"), syntheticAviatrixPage("Blog", "Aviatrix Controller")},
		{"release string without title", aviatrixResponse(http.StatusOK, "text/html"), syntheticAviatrixPage("Release notes", "UserConnect-7.2.4996")},
		{"redirect", aviatrixResponse(http.StatusFound, "text/html"), controllerPage},
		{"not found", aviatrixResponse(http.StatusNotFound, "text/html"), controllerPage},
		{"controller page sent as JSON", aviatrixResponse(http.StatusOK, "application/json"), controllerPage},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&AviatrixControllerFingerprinter{}).Fingerprint(tt.resp, []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

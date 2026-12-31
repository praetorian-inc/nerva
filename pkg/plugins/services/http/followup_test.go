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

package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins/fingerprinters"
)

const (
	// confirmHeader limits confirmFingerprinter to this file's server, because
	// the registry is global and has no unregister.
	confirmHeader      = "X-Nerva-Followup-Confirm-Test"
	confirmName        = "followup-confirm-test"
	confirmTechnology  = "followup-confirmed-tech"
	confirmCPE         = "cpe:2.3:a:nerva_test:followup_confirm:*:*:*:*:*:*:*:*"
	confirmMetadataKey = "marker"
)

// confirmFingerprinter returns a candidate (no Technology) that Followup
// completes only if the server confirms it.
type confirmFingerprinter struct{}

func (confirmFingerprinter) Name() string { return confirmName }

func (confirmFingerprinter) Match(resp *http.Response) bool {
	return resp.Header.Get(confirmHeader) != ""
}

func (confirmFingerprinter) Fingerprint(*http.Response, []byte) (*fingerprinters.FingerprintResult, error) {
	return &fingerprinters.FingerprintResult{
		CPEs:     []string{confirmCPE},
		Metadata: map[string]any{confirmMetadataKey: true},
	}, nil
}

func (confirmFingerprinter) Followup(client *http.Client, baseURL, _ string, result *fingerprinters.FingerprintResult) {
	resp, err := client.Get(baseURL + "/confirm")
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK {
		result.Technology = confirmTechnology
	}
}

func init() {
	fingerprinters.Register(confirmFingerprinter{})
}

func TestFingerprint_FollowupCandidate(t *testing.T) {
	tests := []struct {
		name          string
		confirmStatus int
		nilFollowup   bool
		wantReported  bool
	}{
		{name: "confirmed", confirmStatus: http.StatusOK, wantReported: true},
		{name: "not confirmed", confirmStatus: http.StatusNotFound},
		// The server would confirm, so only the missing client rejects it.
		{name: "nil followup client", confirmStatus: http.StatusOK, nilFollowup: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/confirm" {
					w.WriteHeader(tt.confirmStatus)
					return
				}
				w.Header().Set(confirmHeader, "1")
			}))
			t.Cleanup(server.Close)
			resp, err := server.Client().Get(server.URL)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			followup := server.Client()
			if tt.nilFollowup {
				followup = nil
			}

			technologies, cpes, metadata, _, _, _, _, err := fingerprint(resp, newHTTPSPlugin(t).analyzer, nil, server.URL, "", false, followup)

			require.NoError(t, err)
			// An unconfirmed result has no Technology, so its metadata would be
			// stored under Name().
			assert.NotContains(t, metadata, confirmName)
			if tt.wantReported {
				assert.Contains(t, technologies, confirmTechnology)
				assert.Equal(t, []string{confirmCPE}, cpesContaining(cpes, "nerva_test"))
				assert.Equal(t, map[string]any{confirmMetadataKey: true}, metadata[confirmTechnology])
			} else {
				assert.NotContains(t, technologies, confirmTechnology)
				assert.Empty(t, cpesContaining(cpes, "nerva_test"))
				assert.NotContains(t, metadata, confirmTechnology)
			}
		})
	}
}

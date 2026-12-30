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
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func TestCiscoFMC_LoginPage(t *testing.T) {
	loginPage, err := os.ReadFile("../../fingerprinters/testdata/cisco_fmc_login_reconstructed.html")
	require.NoError(t, err)
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Mojolicious (Perl)")
		http.Redirect(w, r, "/ui/login", http.StatusFound)
	})
	mux.HandleFunc("/ui/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Mojolicious (Perl)")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(loginPage)
	})
	tests := []struct {
		name      string
		newServer func(http.Handler) *httptest.Server
	}{
		{"http", httptest.NewServer},
		{"https", httptest.NewTLSServer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := tt.newServer(mux)
			defer server.Close()

			service, payload := runAgainst(t, server, plugins.Target{Misconfigs: true})

			assert.ElementsMatch(t, []string{"Mojolicious", "Perl", "cisco-fmc:7.4.2"}, payload.Technologies)
			assert.Equal(t, []string{"cpe:2.3:a:perl:perl:*:*:*:*:*:*:*:*", "cpe:2.3:a:cisco:secure_firewall_management_center:7.4.2:*:*:*:*:*:*:*"}, payload.CPEs)
			assert.Equal(t, map[string]any{"vendor": "Cisco", "product": "Secure Firewall Management Center"}, payload.FingerprintMetadata["cisco-fmc"])
			assert.False(t, service.AnonymousAccess)
		})
	}
}

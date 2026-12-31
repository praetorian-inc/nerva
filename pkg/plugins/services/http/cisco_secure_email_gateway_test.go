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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func serveCiscoESALogin(t *testing.T) http.HandlerFunc {
	t.Helper()
	loginPage, err := os.ReadFile("../../fingerprinters/testdata/cisco_esa_login.html")
	require.NoError(t, err)
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(loginPage)
	}
}

func redirectingCiscoESAHandler(t *testing.T) http.Handler {
	t.Helper()
	serveLogin := serveCiscoESALogin(t)
	mux := http.NewServeMux()
	mux.Handle("/{$}", http.RedirectHandler("/login", http.StatusSeeOther))
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.Query().Has("redirects") {
			http.Redirect(w, r, "/login?redirects=1", http.StatusSeeOther)
			return
		}
		serveLogin(w, r)
	})
	return mux
}

func assertCiscoSecureEmailGateway(t *testing.T, server *httptest.Server) {
	t.Helper()
	_, payload := runAgainst(t, server, plugins.Target{})

	assert.Contains(t, payload.Technologies, "cisco-secure-email-gateway:10.0.1-103")
	var asyncOSCPEs []string
	for _, cpe := range payload.CPEs {
		if strings.Contains(cpe, "cisco:asyncos") {
			asyncOSCPEs = append(asyncOSCPEs, cpe)
		}
	}
	assert.Equal(t, []string{"cpe:2.3:o:cisco:asyncos:10.0.1-103:*:*:*:*:*:*:*"}, asyncOSCPEs)
	assert.Equal(t,
		map[string]any{"vendor": "Cisco", "product": "Secure Email Gateway", "model": "C680"},
		payload.FingerprintMetadata["cisco-secure-email-gateway"])
}

func TestCiscoSecureEmailGateway_HTTP(t *testing.T) {
	server := httptest.NewServer(redirectingCiscoESAHandler(t))
	defer server.Close()

	assertCiscoSecureEmailGateway(t, server)
}

func TestCiscoSecureEmailGateway_HTTPS(t *testing.T) {
	server := httptest.NewTLSServer(redirectingCiscoESAHandler(t))
	defer server.Close()

	assertCiscoSecureEmailGateway(t, server)
}

func TestCiscoSecureEmailGateway_LoginPageAtRoot(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", serveCiscoESALogin(t))
	server := httptest.NewServer(mux)
	defer server.Close()

	assertCiscoSecureEmailGateway(t, server)
}

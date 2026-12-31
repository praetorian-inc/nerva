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
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const (
	beyondtrustRSPage      = `<a id="powered_by_text" href="https://www.beyondtrust.com/remote-support" class="inverse" target="_blank">BeyondTrust Remote Support</a>`
	beyondtrustRSWildcard  = "cpe:2.3:a:beyondtrust:remote_support:*:*:*:*:*:*:*:*"
	beyondtrustRSVersioned = "cpe:2.3:a:beyondtrust:remote_support:24.1.2:*:*:*:*:*:*:*"
)

func serveBeyondtrustRDF(status int, version string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte("0 Successful\nen-us\n1700000000\nBRDF\x00\x00\x01\x91" + string([]byte{byte(len(version) + 1)}) + "\x81" + version))
	}
}

func beyondtrustServer(t *testing.T, page string, serveRDF http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(page))
		case r.URL.RequestURI() == "/get_rdf?comp=sdcust&locale_code=en-us":
			serveRDF(w, r)
		case r.URL.Path == "/elsewhere":
			serveBeyondtrustRDF(http.StatusOK, "24.1.2")(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func TestBeyondtrustRS_Version(t *testing.T) {
	var rdfHost, rdfUserAgent atomic.Value
	serveRDF := serveBeyondtrustRDF(http.StatusOK, "24.1.2")
	server := beyondtrustServer(t, beyondtrustRSPage, func(w http.ResponseWriter, r *http.Request) {
		rdfHost.Store(r.Host)
		rdfUserAgent.Store(r.UserAgent())
		serveRDF(w, r)
	})

	_, payload := runAgainst(t, server, plugins.Target{Host: "support.example.com"})

	assert.Contains(t, payload.Technologies, "beyondtrust-rs:24.1.2")
	assert.Equal(t, []string{beyondtrustRSVersioned}, cpesContaining(payload.CPEs, "beyondtrust"))
	assert.Equal(t, "support.example.com", rdfHost.Load())
	assert.Equal(t, USERAGENT, rdfUserAgent.Load())
}

func TestBeyondtrustRS_NilFollowupClient(t *testing.T) {
	server := beyondtrustServer(t, beyondtrustRSPage, serveBeyondtrustRDF(http.StatusOK, "24.1.2"))
	resp, err := server.Client().Get(server.URL)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	_, cpes, _, _, _, _, _, err := fingerprint(resp, newHTTPSPlugin(t).analyzer, server.Client(), server.URL, "", false, nil)

	require.NoError(t, err)
	assert.Equal(t, []string{beyondtrustRSWildcard}, cpesContaining(cpes, "beyondtrust"))
}

func TestBeyondtrustRS_NoVersion(t *testing.T) {
	tests := []struct {
		name     string
		serveRDF http.HandlerFunc
	}{
		// The valid body proves the status alone rejects it.
		{"partial content", serveBeyondtrustRDF(http.StatusPartialContent, "24.1.2")},
		{"redirect", http.RedirectHandler("/elsewhere", http.StatusFound).ServeHTTP},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := beyondtrustServer(t, beyondtrustRSPage, tt.serveRDF)

			_, payload := runAgainst(t, server, plugins.Target{})

			assert.Contains(t, payload.Technologies, "beyondtrust-rs")
			assert.Equal(t, []string{beyondtrustRSWildcard}, cpesContaining(payload.CPEs, "beyondtrust"))
		})
	}
}

func TestBeyondtrust_RDFOnlyRequestedForRS(t *testing.T) {
	tests := []struct {
		name     string
		page     string
		wantCPEs []string
	}{
		{"PRA", `<h1>BeyondTrust Privileged Remote Access</h1>`, []string{"cpe:2.3:a:beyondtrust:privileged_remote_access:*:*:*:*:*:*:*:*"}},
		{"article", `<title>BeyondTrust Remote Support flaw</title><p>Patch /appliance now.</p>`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requested atomic.Bool
			server := beyondtrustServer(t, tt.page, func(http.ResponseWriter, *http.Request) { requested.Store(true) })

			_, payload := runAgainst(t, server, plugins.Target{})

			assert.Equal(t, tt.wantCPEs, cpesContaining(payload.CPEs, "beyondtrust"))
			assert.False(t, requested.Load(), "/get_rdf requested")
		})
	}
}

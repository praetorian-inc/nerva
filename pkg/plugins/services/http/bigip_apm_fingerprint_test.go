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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const (
	bigIPAPMCPE = "cpe:2.3:a:f5:big-ip_access_policy_manager:*:*:*:*:*:*:*:*"
	bigIPLTMCPE = "cpe:2.3:a:f5:big-ip_local_traffic_manager:*:*:*:*:*:*:*:*"
)

func writeBigIPAPMRedirect(w http.ResponseWriter) {
	w.Header().Set("Server", "BigIP")
	w.Header().Set("Location", "/my.policy")
	w.Header().Add("Set-Cookie", "LastMRH_Session=05da1fc5;path=/;secure")
	w.Header().Add("Set-Cookie", "MRHSession=03e47713f1a8ef1aaa71cd9d05da1fc5;path=/;secure")
	w.Header().Add("Set-Cookie", "MRHSHint=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/")
	w.WriteHeader(http.StatusFound)
}

func bigIPAPMRootOnly(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	writeBigIPAPMRedirect(w)
}

func bigIPAPMEveryPath(w http.ResponseWriter, _ *http.Request) {
	writeBigIPAPMRedirect(w)
}

func scanBigIPServer(t *testing.T, newServer func(http.Handler) *httptest.Server, handler http.HandlerFunc) (*plugins.Service, httpPayload) {
	t.Helper()
	server := newServer(handler)
	defer server.Close()
	return runAgainst(t, server, plugins.Target{Host: "example.com", Misconfigs: true})
}

func countOf(values []string, want string) int {
	count := 0
	for _, value := range values {
		if value == want {
			count++
		}
	}
	return count
}

func TestRun_BigIPAPMPortalWithoutManagementPaths(t *testing.T) {
	servers := map[string]func(http.Handler) *httptest.Server{HTTP: httptest.NewServer, HTTPS: httptest.NewTLSServer}
	for scheme, newServer := range servers {
		t.Run(scheme, func(t *testing.T) {
			service, payload := scanBigIPServer(t, newServer, bigIPAPMRootOnly)

			assert.Contains(t, payload.Technologies, "f5-bigip-apm")
			assert.Equal(t, 1, countOf(payload.CPEs, bigIPAPMCPE))
			assert.NotContains(t, payload.Technologies, "f5-bigip")
			assert.Equal(t, map[string]any{
				"vendor":  "F5",
				"product": "BIG-IP Access Policy Manager",
				"markers": []any{"cookie:LastMRH_Session", "cookie:MRHSession", "redirect:my.policy"},
			}, payload.FingerprintMetadata["f5-bigip-apm"])

			assert.False(t, service.AnonymousAccess)
		})
	}
}

func TestRun_BigIPAPMCoexistsWithBigIP(t *testing.T) {
	_, payload := scanBigIPServer(t, httptest.NewServer, bigIPAPMEveryPath)

	assert.Contains(t, payload.Technologies, "f5-bigip-apm")
	assert.Contains(t, payload.Technologies, "f5-bigip")
	assert.Equal(t, 1, countOf(payload.CPEs, bigIPAPMCPE))
	assert.Contains(t, payload.CPEs, bigIPLTMCPE)
}

func TestRun_BigIPAPMBareIPScan(t *testing.T) {
	t.Run("APM portal without Server header", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Location", "/my.policy")
			w.Header().Add("Set-Cookie", "LastMRH_Session=05da1fc5;path=/;secure")
			w.Header().Add("Set-Cookie", "MRHSession=03e47713f1a8ef1aaa71cd9d05da1fc5;path=/;secure")
			w.WriteHeader(http.StatusFound)
		}))
		defer server.Close()

		service, payload := runAgainst(t, server, plugins.Target{Host: "", Misconfigs: true})

		assert.Contains(t, payload.Technologies, "f5-bigip-apm")
		assert.Equal(t, 1, countOf(payload.CPEs, bigIPAPMCPE))
		assert.NotContains(t, payload.Technologies, "f5-bigip")
		assert.Equal(t, map[string]any{
			"vendor":  "F5",
			"product": "BIG-IP Access Policy Manager",
			"markers": []any{"cookie:LastMRH_Session", "cookie:MRHSession", "redirect:my.policy"},
		}, payload.FingerprintMetadata["f5-bigip-apm"])
		assert.False(t, service.AnonymousAccess)
	})

	t.Run("non-APM BIG-IP LTM cross-host redirect", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Server", "BigIP")
			w.Header().Set("Location", "https://vpn.example.com/my.policy")
			w.WriteHeader(http.StatusFound)
		}))
		defer server.Close()

		_, payload := runAgainst(t, server, plugins.Target{Host: "", Misconfigs: true})

		assert.NotContains(t, payload.Technologies, "f5-bigip-apm")
		assert.NotContains(t, payload.CPEs, bigIPAPMCPE)
	})
}

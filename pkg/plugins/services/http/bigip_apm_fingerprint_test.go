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
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

func scanBigIPServer(t *testing.T, scheme string, handler http.HandlerFunc) (*plugins.Service, plugins.ServiceHTTP) {
	t.Helper()
	analyzer, err := wappalyzer.New()
	require.NoError(t, err)

	server := httptest.NewUnstartedServer(handler)
	var plugin plugins.Plugin
	var dial func(context.Context) (net.Conn, error)
	address := server.Listener.Addr().String()
	if scheme == HTTPS {
		server.StartTLS()
		plugin = &HTTPSPlugin{analyzer: analyzer}
		trusted := server.Client().Transport.(*http.Transport).TLSClientConfig
		dialer := tls.Dialer{Config: &tls.Config{RootCAs: trusted.RootCAs, ServerName: "example.com"}}
		dial = func(ctx context.Context) (net.Conn, error) { return dialer.DialContext(ctx, "tcp", address) }
	} else {
		server.Start()
		plugin = &HTTPPlugin{analyzer: analyzer}
		dial = func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		}
	}
	t.Cleanup(server.Close)

	conn, err := dial(context.Background())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	service, err := plugin.Run(conn, 10*time.Second, plugins.Target{
		Address:      netip.MustParseAddrPort(address),
		Host:         "example.com",
		Misconfigs:   true,
		DialFollowup: dial,
	})
	require.NoError(t, err)
	require.NotNil(t, service)

	var payload plugins.ServiceHTTP
	require.NoError(t, json.Unmarshal(service.Raw, &payload))
	return service, payload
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
	for _, scheme := range []string{HTTP, HTTPS} {
		t.Run(scheme, func(t *testing.T) {
			service, payload := scanBigIPServer(t, scheme, bigIPAPMRootOnly)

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
	_, payload := scanBigIPServer(t, HTTP, bigIPAPMEveryPath)

	assert.Contains(t, payload.Technologies, "f5-bigip-apm")
	assert.Contains(t, payload.Technologies, "f5-bigip")
	assert.Equal(t, 1, countOf(payload.CPEs, bigIPAPMCPE))
	assert.Contains(t, payload.CPEs, bigIPLTMCPE)
}

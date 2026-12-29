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
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func newSwitchvoxPortal(t *testing.T) http.Handler {
	t.Helper()
	page, err := os.ReadFile("../../fingerprinters/testdata/sangoma_switchvox_main.html")
	require.NoError(t, err)
	mux := http.NewServeMux()
	mux.Handle("/{$}", http.RedirectHandler("/main", http.StatusMovedPermanently))
	mux.HandleFunc("/main", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "text/html" {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(page)
	})
	return mux
}

func TestSwitchvoxServiceOutput_HTTP(t *testing.T) {
	srv := httptest.NewServer(newSwitchvoxPortal(t))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	analyzer, err := wappalyzer.New()
	require.NoError(t, err)

	svc, err := (&HTTPPlugin{analyzer: analyzer}).Run(conn, 5*time.Second, switchvoxTarget(srv))
	require.NoError(t, err)
	assertSwitchvoxService(t, svc, "http")
}

func TestSwitchvoxServiceOutput_HTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(newSwitchvoxPortal(t))
	defer srv.Close()
	trustedConfig := srv.Client().Transport.(*http.Transport).TLSClientConfig
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), trustedConfig)
	require.NoError(t, err)
	defer conn.Close()
	analyzer, err := wappalyzer.New()
	require.NoError(t, err)

	svc, err := (&HTTPSPlugin{analyzer: analyzer}).Run(conn, 5*time.Second, switchvoxTarget(srv))
	require.NoError(t, err)
	assertSwitchvoxService(t, svc, "https")
}

func switchvoxTarget(srv *httptest.Server) plugins.Target {
	return plugins.Target{Address: netip.MustParseAddrPort(srv.Listener.Addr().String())}
}

func assertSwitchvoxService(t *testing.T, svc *plugins.Service, wantProtocol string) {
	t.Helper()
	require.NotNil(t, svc)
	assert.Equal(t, wantProtocol, svc.Protocol)
	var out plugins.ServiceHTTP
	require.NoError(t, json.Unmarshal(svc.Raw, &out))
	assert.Equal(t, []string{"cpe:2.3:a:sangoma:switchvox:8.4.0.2:*:*:*:*:*:*:*"}, out.CPEs)
	assert.Contains(t, out.Technologies, "sangoma-switchvox:8.4.0.2")
	assert.Equal(t, map[string]any{"vendor": "Sangoma", "product": "Switchvox", "build": "105309"}, out.FingerprintMetadata["sangoma-switchvox"])
}

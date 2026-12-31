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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFingerprint_SonicWallSMA1000(t *testing.T) {
	wappalyzerClient, err := wappalyzer.New()
	require.NoError(t, err)

	tests := []struct {
		name       string
		handler    http.HandlerFunc
		technology string
		version    string
		method     string
	}{
		{
			name: "server header on the root response",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Server", "SMA/12.4.3-03434")
			},
			technology: "sonicwall-sma1000:12.4.3-03434",
			version:    "12.4.3-03434",
			method:     "server-header",
		},
		{
			name: "portal reached only by the WorkPlace probe",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					http.Redirect(w, r, "/workplace/home.action", http.StatusFound)
				case "/workplace/home.action":
					if r.Header.Get("Accept") != "text/html" {
						http.NotFound(w, r)
						return
					}
					w.Header().Set("Content-Type", "text/html")
					_, _ = io.WriteString(w, `<title>SonicWall WorkPlace</title><script src="/__extraweb__/login.js"></script>`)
				default:
					http.NotFound(w, r)
				}
			},
			technology: "sonicwall-sma1000",
			version:    "*",
			method:     "extraweb-asset",
		},
		{
			name: "server header on every response and portal on the WorkPlace probe",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Server", "SMA/12.4.3-03434")
				if r.URL.Path != "/workplace/home.action" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				_, _ = io.WriteString(w, `<title>SonicWall WorkPlace</title><script src="/__extraweb__/login.js"></script>`)
			},
			technology: "sonicwall-sma1000:12.4.3-03434",
			version:    "12.4.3-03434",
			method:     "server-header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			technologies, cpes, metadata, techs := scanSMA1000TestServer(t, wappalyzerClient, tt.handler)

			assert.Contains(t, technologies, tt.technology)
			smaCount := 0
			for _, technology := range technologies {
				if strings.HasPrefix(technology, "sonicwall-sma1000") {
					smaCount++
				}
			}
			require.Equal(t, 1, smaCount, "technologies: %v", technologies)
			assert.Equal(t, []string{
				"cpe:2.3:o:sonicwall:sma1000_firmware:" + tt.version + ":*:*:*:*:*:*:*",
				"cpe:2.3:o:sonicwall:sma6210_firmware:" + tt.version + ":*:*:*:*:*:*:*",
				"cpe:2.3:o:sonicwall:sma7210_firmware:" + tt.version + ":*:*:*:*:*:*:*",
				"cpe:2.3:a:sonicwall:sma8200v:" + tt.version + ":*:*:*:*:*:*:*",
			}, cpes)
			require.Contains(t, metadata, "sonicwall-sma1000")
			assert.Equal(t, tt.method, metadata["sonicwall-sma1000"]["detection_method"])
			assert.Empty(t, techs)
		})
	}
}

func scanSMA1000TestServer(t *testing.T, analyzer *wappalyzer.Wappalyze, handler http.HandlerFunc) ([]string, []string, map[string]map[string]any, []fingerprintedTech) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Get(server.URL + "/")
	require.NoError(t, err)
	defer resp.Body.Close()

	technologies, cpes, metadata, techs, _, _, _, err := fingerprint(resp, analyzer, client, server.URL, "", true, nil, nil)
	require.NoError(t, err)
	return technologies, cpes, metadata, techs
}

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
	"cmp"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func TestRun_Tomcat(t *testing.T) {
	const (
		versionedCPE  = "cpe:2.3:a:apache:tomcat:9.0.98:*:*:*:*:*:*:*"
		wildcardCPE   = "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*"
		managerDenied = `<h1>401 Unauthorized</h1><p>please examine the file <tt>conf/tomcat-users.xml</tt> in your installation.</p>`
	)
	errorPage := func(footer string) string {
		return `<!doctype html><html lang="en"><head><title>HTTP Status</title></head><body><h1>HTTP Status</h1>` + footer + `</body></html>`
	}
	const wafBlockPage = `<html><body><h1>403 Forbidden</h1></body></html>`

	tests := []struct {
		name            string
		tls             bool // run HTTPSPlugin against a TLS server
		rootHeader      [2]string
		managerStatus   int
		managerPage     string
		errorStatus     int // 400 if zero
		errorPage       string
		missingPage     string // http.NotFound if empty
		wantTechnology  string
		wantCPE         string
		wantMetadata    map[string]any
		wantMisconfigID string
		noFollowup      bool // leave Target.DialFollowup nil
	}{
		{
			name:            "Jenkins on Tomcat: the version replaces the manager's versionless entry",
			rootHeader:      [2]string{"X-Jenkins", "2.440.1"},
			managerStatus:   http.StatusUnauthorized,
			managerPage:     managerDenied,
			errorPage:       errorPage("<h3>Apache Tomcat/9.0.98</h3>"),
			wantTechnology:  "tomcat:9.0.98",
			wantCPE:         versionedCPE,
			wantMisconfigID: "jenkins-script-console",
		},
		{
			name:           "both probes report one version, merged with the Server header's metadata",
			rootHeader:     [2]string{"Server", "Apache-Coyote/1.1"},
			managerStatus:  http.StatusNotFound,
			managerPage:    errorPage("<h3>Apache Tomcat/9.0.98 (Ubuntu)</h3>"),
			errorPage:      errorPage("<h3>Apache Tomcat/9.0.98 (Ubuntu)</h3>"),
			wantTechnology: "tomcat:9.0.98",
			wantCPE:        versionedCPE,
			wantMetadata:   map[string]any{"coyote_version": "1.1", "distribution": "Ubuntu"},
		},
		{
			name:           "HTTPS, version hidden behind a proxy: the manager alone gives a versionless entry",
			tls:            true,
			rootHeader:     [2]string{"Server", "nginx"},
			managerStatus:  http.StatusUnauthorized,
			managerPage:    managerDenied,
			errorPage:      errorPage(""),
			wantTechnology: "tomcat",
			wantCPE:        wildcardCPE,
		},
		{
			name:           "WAF blocks both probe paths: the missing page gives the version",
			rootHeader:     [2]string{"Server", "nginx"},
			managerStatus:  http.StatusForbidden,
			managerPage:    wafBlockPage,
			errorStatus:    http.StatusForbidden,
			errorPage:      wafBlockPage,
			missingPage:    errorPage("<h3>Apache Tomcat/9.0.98</h3>"),
			wantTechnology: "tomcat:9.0.98",
			wantCPE:        versionedCPE,
		},
		{
			name:           "no DialFollowup: deep probes keep the connection for the closing probe",
			noFollowup:     true,
			rootHeader:     [2]string{"Server", "nginx"},
			managerStatus:  http.StatusForbidden,
			managerPage:    wafBlockPage,
			errorPage:      errorPage("<h3>Apache Tomcat/9.0.98</h3>"),
			wantTechnology: "tomcat:9.0.98",
			wantCPE:        versionedCPE,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var requests []string
			newServer := httptest.NewServer
			if tt.tls {
				newServer = httptest.NewTLSServer
			}
			server := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests = append(requests, r.RequestURI)
				mu.Unlock()

				switch r.RequestURI {
				case "/":
					w.Header().Set(tt.rootHeader[0], tt.rootHeader[1])
				case "/script":
					_, _ = io.WriteString(w, `<textarea name="script"></textarea>`)
				case "/phpmyadmin/":
				case "/manager/html":
					w.Header().Set("Content-Type", "text/html;charset=utf-8")
					w.WriteHeader(tt.managerStatus)
					_, _ = io.WriteString(w, tt.managerPage)
				case "/[?a=[":
					w.Header().Set("Content-Type", "text/html;charset=utf-8")
					w.Header().Set("Connection", "close")
					w.WriteHeader(cmp.Or(tt.errorStatus, http.StatusBadRequest))
					_, _ = io.WriteString(w, tt.errorPage)
				case "/nerva-fp-nonexistent-path":
					if tt.missingPage == "" {
						http.NotFound(w, r)
						return
					}
					w.Header().Set("Content-Type", "text/html;charset=utf-8")
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, tt.missingPage)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			// The shared connection cannot be redialed (no DialFollowup, or one failing as it
			// can under --rate-limit), so anything sent on it after the server closes it is lost.
			target := plugins.Target{Misconfigs: true, Deep: true}
			if !tt.noFollowup {
				target.DialFollowup = func(context.Context) (net.Conn, error) {
					return nil, net.ErrClosed
				}
			}
			service, payload := runAgainst(t, server, target)

			var technologies, cpes, findings []string
			for _, technology := range payload.Technologies {
				if technology == "tomcat" || strings.HasPrefix(technology, "tomcat:") {
					technologies = append(technologies, technology)
				}
			}
			for _, cpe := range payload.CPEs {
				if strings.HasPrefix(cpe, "cpe:2.3:a:apache:tomcat:") {
					cpes = append(cpes, cpe)
				}
			}
			for _, finding := range service.SecurityFindings {
				findings = append(findings, finding.ID)
			}

			assert.Equal(t, []string{tt.wantTechnology}, technologies)
			assert.Equal(t, []string{tt.wantCPE}, cpes)
			assert.Equal(t, tt.wantMetadata, payload.FingerprintMetadata["tomcat"])
			assert.Contains(t, findings, "http-admin-path-phpmyadmin")
			if tt.wantMisconfigID != "" {
				assert.Contains(t, findings, tt.wantMisconfigID)
			}

			mu.Lock()
			defer mu.Unlock()
			require.NotEmpty(t, requests)
			assert.Equal(t, "/[?a=[", requests[len(requests)-1], "requests: %q", requests)
		})
	}
}

func TestRemoveDuplicates(t *testing.T) {
	assert.Equal(t, []string{"b", "a", "c"}, removeDuplicates([]string{"b", "a", "b", "c", "a"}))
}

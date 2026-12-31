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
	"sync/atomic"
	"testing"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const testNodeMetricsBody = "# HELP nodejs_version_info Node.js version info.\n" +
	"# TYPE nodejs_version_info gauge\n" +
	`nodejs_version_info{version="v24.24.0",major="24",minor="24",patch="0"} 1` + "\n"

// TestFingerprint_NodeJSVersionCPE drives fingerprint() with real wappalyzergo
// and the real registry, active probes included (LAB-9094 AC3). X-Powered-By:
// Express makes wappalyzer imply an unversioned Node.js; /metrics carries the
// version. The server also poses as an open Jenkins, giving the AC1 checks a
// non-Node.js technology and finding to see.
func TestFingerprint_NodeJSVersionCPE(t *testing.T) {
	wappalyzerClient, err := wappalyzer.New()
	require.NoError(t, err)

	// misconfigs is on so that the findings returned are the ones a
	// misconfiguration scan would report.
	scan := func(t *testing.T, serveMetrics bool) ([]string, []fingerprintedTech, []plugins.SecurityFinding) {
		t.Helper()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				w.Header().Set("X-Powered-By", "Express")
				w.Header().Set("X-Jenkins", "2.440.3")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = io.WriteString(w, "<!DOCTYPE html><html><head><title>app</title></head><body>ok</body></html>")
			case r.URL.Path == "/script":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = io.WriteString(w, `<textarea name="script"></textarea>`)
			case r.URL.Path == "/metrics" && serveMetrics:
				w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
				_, _ = io.WriteString(w, testNodeMetricsBody)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		resp, err := server.Client().Get(server.URL + "/")
		require.NoError(t, err)
		defer resp.Body.Close()

		_, cpes, _, techs, findings, _, _, err := fingerprint(resp, wappalyzerClient, server.Client(), server.URL, "", true, nil, nil)
		require.NoError(t, err)
		return cpes, techs, findings
	}

	// Other active fingerprinters also probe the server, so assertions are
	// scoped to the Node.js and Express CPEs rather than the whole slice.
	withPrefix := func(cpes []string, prefix string) []string {
		var matched []string
		for _, cpe := range cpes {
			if strings.HasPrefix(cpe, prefix) {
				matched = append(matched, cpe)
			}
		}
		return matched
	}
	const (
		nodePrefix    = "cpe:2.3:a:nodejs:node.js:"
		expressPrefix = "cpe:2.3:a:expressjs:express:"
		expressCPE    = "cpe:2.3:a:expressjs:express:*:*:*:*:*:*:*:*"
	)

	baseline, _, _ := scan(t, false)
	versioned, techs, findings := scan(t, true)

	// Run turns every fingerprintedTech into anonymous access plus an
	// "<tech>-anon-access" finding, so Node.js must not be among them.
	t.Run("detection via /metrics raises no finding or anonymous access", func(t *testing.T) {
		require.Contains(t, versioned, testNodeVersionedCPE, "Node.js must have been detected via /metrics")

		// Positive controls: without them both loops below pass on empty slices.
		var techNames, findingIDs []string
		for _, tech := range techs {
			techNames = append(techNames, tech.name)
		}
		for _, finding := range findings {
			findingIDs = append(findingIDs, finding.ID)
		}
		require.Contains(t, techNames, "jenkins:2.440.3")
		require.Contains(t, findingIDs, "jenkins-script-console")

		for _, tech := range techs {
			assert.NotContains(t, strings.ToLower(tech.name), "node", "AC1: %q would set AnonymousAccess", tech.name)
		}
		for _, finding := range findings {
			attributed := strings.ToLower(finding.ID + " " + finding.Description + " " + finding.Evidence)
			assert.NotContains(t, attributed, "node", "AC1: no Node.js finding may be emitted: %+v", finding)
		}
	})

	t.Run("without /metrics the wildcard is kept", func(t *testing.T) {
		assert.Equal(t, []string{testNodeWildcardCPE}, withPrefix(baseline, nodePrefix))
		assert.Contains(t, baseline, expressCPE)
	})

	t.Run("with /metrics only the versioned CPE is reported", func(t *testing.T) {
		assert.Equal(t, []string{testNodeVersionedCPE}, withPrefix(versioned, nodePrefix))
	})

	t.Run("Express CPEs are the same in both scans", func(t *testing.T) {
		assert.Contains(t, versioned, expressCPE)
		assert.ElementsMatch(t, withPrefix(baseline, expressPrefix), withPrefix(versioned, expressPrefix))
	})
}

// TestRun_NodeJSOpenMetrics runs the whole HTTP plugin, where AnonymousAccess
// is set: an OpenMetrics Content-Type must survive the wire into Match, and
// every /metrics probe must send Accept: text/plain.
func TestRun_NodeJSOpenMetrics(t *testing.T) {
	// nodejs_metrics and tgi_metrics both probe /metrics with Accept: text/plain,
	// and the handler cannot tell them apart. This assertion therefore covers
	// BOTH probes, so a TGI change fails this Node.js test too. That is deliberate:
	// the constant's unit pin in nodejs_metrics_test.go does not prove that
	// services/http puts the value on the wire. LAB-10687, which reworks the probe
	// loop, is the natural point to give the /metrics contract its own test.
	var wrongAccept atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<!DOCTYPE html><html><body>ok</body></html>")
		case "/metrics":
			if accept := r.Header.Get("Accept"); accept != "text/plain" {
				wrongAccept.Store(accept)
			}
			w.Header().Set("Content-Type", "application/openmetrics-text; version=1.0.0; charset=utf-8")
			_, _ = io.WriteString(w, testNodeMetricsBody)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	service, payload := runAgainst(t, server, plugins.Target{Misconfigs: true})

	assert.Contains(t, payload.CPEs, testNodeVersionedCPE)
	require.Equal(t, "24.24.0", payload.FingerprintMetadata["Node.js"]["version"])
	assert.Nil(t, wrongAccept.Load(), "a /metrics probe (nodejs_metrics or tgi_metrics) did not send Accept: text/plain")

	// LAB-9094 AC1.
	assert.False(t, service.AnonymousAccess)
	for _, finding := range service.SecurityFindings {
		attributed := strings.ToLower(finding.ID + " " + finding.Description + " " + finding.Evidence)
		assert.NotContains(t, attributed, "node", "AC1: no Node.js finding may be emitted: %+v", finding)
	}
}

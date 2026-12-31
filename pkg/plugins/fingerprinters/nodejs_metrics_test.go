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

package fingerprinters

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// nodeMetricsFixture was measured against node v24.24.0 with prom-client's
// default registry.
const nodeMetricsFixture = `# HELP nodejs_version_info Node.js version info.
# TYPE nodejs_version_info gauge
nodejs_version_info{version="v24.24.0",major="24",minor="24",patch="0"} 1
`

func nodeMetricsResponse(status int, contentType string) *http.Response {
	resp := &http.Response{StatusCode: status, Header: make(http.Header)}
	if contentType != "" {
		resp.Header.Set("Content-Type", contentType)
	}
	return resp
}

func nodeMetricsOK() *http.Response {
	return nodeMetricsResponse(http.StatusOK, "text/plain; version=0.0.4; charset=utf-8")
}

func nodeMetricsSample(labels string) string {
	return "nodejs_version_info{" + labels + "} 1\n"
}

func labelSetOfLength(length int) string {
	const head, tail = `version="v24.24.0",app="`, `"`
	return head + strings.Repeat("a", length-len(head)-len(tail)) + tail
}

// longestLabelSet is what the line cap leaves after "nodejs_version_info{...} 1".
var longestLabelSet = nodeMetricsMaxLine - len(strings.TrimSuffix(nodeMetricsSample(""), "\n"))

// assertNodeJSDetection checks everything a positive result must satisfy,
// including LAB-9094 AC1: http.go turns any non-empty Severity into an
// anonymous-access finding.
func assertNodeJSDetection(t *testing.T, result *FingerprintResult, version string) {
	t.Helper()
	require.NotNil(t, result)
	assert.Equal(t, "Node.js", result.Technology)
	assert.Equal(t, version, result.Version)
	assert.Equal(t, []string{"cpe:2.3:a:nodejs:node.js:" + version + ":*:*:*:*:*:*:*"}, result.CPEs)
	assert.Equal(t, map[string]any{
		"version":          version,
		"version_source":   "prometheus:/metrics",
		"version_verified": false,
	}, result.Metadata)
	assert.Zero(t, result.Severity)
	assert.Nil(t, result.SecurityFindings)
}

// fingerprintNodeMetrics runs the fingerprinter over body; an empty want means
// no result at all, so no wildcard CPE either.
func fingerprintNodeMetrics(t *testing.T, body, want string) {
	t.Helper()
	result, err := (&NodeJSMetricsFingerprinter{}).Fingerprint(nodeMetricsOK(), []byte(body))
	require.NoError(t, err)
	if want == "" {
		assert.Nil(t, result)
		return
	}
	assertNodeJSDetection(t, result, want)
}

func TestNodeJSMetricsFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		contentType string
		want        bool
	}{
		{"prometheus text exposition", 200, "text/plain; version=0.0.4; charset=utf-8", true},
		{"mixed-case media type", 200, "Text/Plain", true},
		// Measured: what a registry set to OPENMETRICS_CONTENT_TYPE serves,
		// ignoring Accept.
		{"openmetrics exposition", 200, "application/openmetrics-text; version=1.0.0; charset=utf-8", true},
		{"openmetrics without parameters", 200, "application/openmetrics-text", true},
		{"mixed-case openmetrics", 200, "Application/OpenMetrics-Text; Version=1.0.0", true},
		{"openmetrics not found", 404, "application/openmetrics-text", false},
		{"openmetrics unauthorized", 401, "application/openmetrics-text", false},
		{"not found", 404, "text/plain", false},
		{"unauthorized", 401, "text/plain", false},
		{"json", 200, "application/json", false},
		{"html", 200, "text/html", false},
		{"no content type", 200, "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &NodeJSMetricsFingerprinter{}
			assert.Equal(t, tt.want, fp.Match(nodeMetricsResponse(tt.status, tt.contentType)))
		})
	}
}

// The version grammar itself is tested in pkg/plugins; these rows exercise the
// detector.
func TestNodeJSMetricsFingerprinter_Fingerprint_Valid(t *testing.T) {
	// Padded after the value, isolating the line cap from the label set.
	paddedLine := func(length int) string {
		line := `nodejs_version_info{version="v24.24.0"} 1`
		return line + strings.Repeat(" ", length-len(line)) + "\n"
	}
	paddedBody := func(size int) string {
		return nodeMetricsFixture + strings.Repeat("#", size-len(nodeMetricsFixture))
	}
	// The label set closes on the last byte inside the 1 MiB cap.
	closingAtCap := func() string {
		sample := `nodejs_version_info{version="v24.24.0"}`
		return strings.Repeat("#", (1<<20)-len(sample)-1) + "\n" + sample + " 1\n"
	}

	// A realistic Kubernetes setDefaultLabels deployment: a 294-byte label set,
	// which a 256-byte label bound would lose.
	k8sLabels := `cluster="prod-us-east-1-eks-payments-primary",` +
		`namespace="payments-platform-production-tier1",` +
		`pod="checkout-api-gateway-deployment-7d9f8b6c5d-x2kqp",` +
		`node="ip-10-42-117-203.us-east-1.compute.internal",` +
		`container="checkout-api-gateway-server-main",` +
		`version="v24.24.0",major="24",minor="24",patch="0"`
	require.Len(t, k8sLabels, 294)
	require.Len(t, nodeMetricsSample(k8sLabels), 318)

	tests := []struct {
		name    string
		body    string
		version string
	}{
		{"measured prom-client fixture", nodeMetricsFixture, "24.24.0"},
		{"sample on the first line, no trailing newline", `nodejs_version_info{version="v24.24.0"} 1`, "24.24.0"},
		{"CRLF line endings", strings.ReplaceAll(nodeMetricsFixture, "\n", "\r\n"), "24.24.0"},
		// prom-client computes the numeric labels with .map(Number), so a
		// pre-release build really does report patch="NaN".
		{"pre-release with patch NaN", nodeMetricsSample(`version="v23.0.0-pre",major="23",minor="0",patch="NaN"`), "23.0.0-pre"},
		{"v8-canary", nodeMetricsSample(`version="v28.0.0-v8-canary20261222824905bca7",major="28",minor="0",patch="NaN"`), "28.0.0-v8-canary20261222824905bca7"},
		{"labels reordered", nodeMetricsSample(`patch="0",minor="24",major="24",version="v24.24.0"`), "24.24.0"},
		{"extra user-defined labels", nodeMetricsSample(`app="api",env="prod",version="v24.24.0",major="24",minor="24",patch="0",instance="10.0.0.1:3000"`), "24.24.0"},
		{"underscore is part of a label name", nodeMetricsSample(`app_version="9.9.9",version="v24.24.0"`), "24.24.0"},
		// A match must not start inside a longer token: first name wins.
		{"version after a hyphen is not the label", nodeMetricsSample(`app-version="9.9.9",version="v24.24.0"`), "24.24.0"},
		{"version after a leading digit is not the label", nodeMetricsSample(`1version="9.9.9",version="v24.24.0"`), "24.24.0"},
		{"version after a space is not the label", nodeMetricsSample(`my version="9.9.9",version="v24.24.0"`), "24.24.0"},
		{"first of a duplicated label name wins", nodeMetricsSample(`version="v9.9.9",version="v24.24.0"`), "9.9.9"},
		{"whitespace after a separating comma is tolerated", nodeMetricsSample(`app="api", version="v24.24.0"`), "24.24.0"},
		{"escaped quotes in an earlier label value", nodeMetricsSample(`note="say \"hi\"",version="v24.24.0"`), "24.24.0"},
		{"version inside an escaped value is not the label", nodeMetricsSample(`note="say \"hi\",version=\"9.9.9\"",version="v24.24.0"`), "24.24.0"},
		{"major minor patch labels absent", nodeMetricsSample(`version="v24.24.0"`), "24.24.0"},
		{"version without leading v", nodeMetricsSample(`version="24.24.0",major="24",minor="24",patch="0"`), "24.24.0"},
		{"genuine sample after a decoy in another label value", `other{x="nodejs_version_info{"} 1` + "\n" + nodeMetricsFixture, "24.24.0"},
		{"genuine sample after a decoy carrying a different version", `other{x="nodejs_version_info{version=\"v9.9.9\"}"} 1` + "\n" + nodeMetricsFixture, "24.24.0"},
		{"Kubernetes default labels", nodeMetricsSample(k8sLabels), "24.24.0"},
		{"longest usable label set", nodeMetricsSample(labelSetOfLength(longestLabelSet)), "24.24.0"},
		{"line of exactly 512 bytes", paddedLine(512), "24.24.0"},
		{"body of exactly 1 MiB", paddedBody(1 << 20), "24.24.0"},
		// Oversized bodies are truncated, not discarded.
		{"body of 1 MiB plus one byte", paddedBody((1 << 20) + 1), "24.24.0"},
		{"sample closing exactly on the 1 MiB cap", closingAtCap(), "24.24.0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fingerprintNodeMetrics(t, tt.body, tt.version)
		})
	}
}

// The len(groups) < 5 branch of nodeMetricsLabelsAgree is left uncovered: it is
// dead through Fingerprint, which only passes versions the same regex accepted.
func TestNodeJSMetricsFingerprinter_Fingerprint_Invalid(t *testing.T) {
	line := `nodejs_version_info{version="v24.24.0"} 1`
	sampleOnly := nodeMetricsFixture[strings.Index(nodeMetricsFixture, "nodejs_version_info{"):]

	tests := []struct {
		name string
		body string
	}{
		{"empty body", ""},
		{"metrics without nodejs_version_info", "process_cpu_seconds_total 12.5\nhttp_requests_total{code=\"200\"} 3\n"},
		{"HELP and TYPE lines only", "# HELP nodejs_version_info Node.js version info.\n# TYPE nodejs_version_info gauge\n"},
		{"commented-out sample", "# " + sampleOnly},
		{"renamed by registry prefix", "app_" + line + "\n"},
		{"marker only inside another label value", `other{x="nodejs_version_info{"} 1` + "\n"},
		{"full sample inside another label value", `some_metric{note="nodejs_version_info{version=\"v9.9.9\"}"} 1` + "\n"},
		{"no version label", nodeMetricsSample(`major="24",minor="24",patch="0"`)},
		{"empty label set", nodeMetricsSample("")},
		// Deliberate: only a comma separates labels. Accepting whitespace would
		// read `my version="9.9.9"` as the version label.
		{"comma-less label pairs are rejected on purpose", nodeMetricsSample(`app="api" version="v24.24.0"`)},
		{"unterminated label set", `nodejs_version_info{version="v24.24.0"`},
		{"closing brace on a later line", "nodejs_version_info{\nversion=\"v0.0.1\"} 1\n"},
		// Not desired behaviour: the label set is cut at the first '}', even
		// one inside a quoted value.
		{"known limitation: brace in a value before version hides it", nodeMetricsSample(`route="/users/{id}",version="v24.24.0"`)},

		{"empty version", nodeMetricsSample(`version=""`)},
		{"CPE wildcards appended", nodeMetricsSample(`version="v1.2.3:*:*"`)},

		{"major mismatch", nodeMetricsSample(`version="v24.24.0",major="99",minor="24",patch="0"`)},
		{"minor mismatch", nodeMetricsSample(`version="v24.24.0",major="24",minor="99",patch="0"`)},
		{"patch mismatch", nodeMetricsSample(`version="v24.24.0",major="24",minor="24",patch="7"`)},
		{"patch NaN on a final release", nodeMetricsSample(`version="v24.24.0",major="24",minor="24",patch="NaN"`)},
		{"major mismatch on a pre-release", nodeMetricsSample(`version="v23.0.0-pre",major="99",minor="0",patch="NaN"`)},

		{"label set one byte past the line cap", nodeMetricsSample(labelSetOfLength(longestLabelSet + 1))},
		{"line of 513 bytes", line + strings.Repeat(" ", 513-len(line)) + "\n"},
		{"sample starting beyond the 1 MiB cap", strings.Repeat("#", (1<<20)-1) + "\n" + sampleOnly},
		{"sample closing one byte past the 1 MiB cap", strings.Repeat("#", (1<<20)-len(line[:strings.Index(line, "}")])-1) + "\n" + line + "\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fingerprintNodeMetrics(t, tt.body, "")
		})
	}
}

// A sample that fails version or label validation must not suppress a later,
// usable one. Only nodeMetricsMaxCandidates such samples are examined; lines
// that fail the syntactic checks do not count.
func TestNodeJSMetricsFingerprinter_Fingerprint_CandidateResume(t *testing.T) {
	junk := nodeMetricsSample(`version="0"`)
	broken := `nodejs_version_info{version="v9.9.9"` + "\n"
	overLong := nodeMetricsSample(`version="v9.9.9",app="` + strings.Repeat("a", nodeMetricsMaxLine) + `"`)

	tests := []struct {
		name    string
		before  string
		version string // empty means no detection
	}{
		{"unusable version label first", junk, "24.24.0"},
		{"disagreeing major label first", nodeMetricsSample(`version="v24.24.0",major="99"`), "24.24.0"},
		{"one fewer unusable samples than the cap", strings.Repeat(junk, nodeMetricsMaxCandidates-1), "24.24.0"},
		{"as many unusable samples as the cap", strings.Repeat(junk, nodeMetricsMaxCandidates), ""},
		// Not derived from the constant, so raising the cap far fails here.
		{"64 unusable samples", strings.Repeat(junk, 64), ""},
		{"unterminated lines do not use up the cap", strings.Repeat(broken, 4*nodeMetricsMaxCandidates), "24.24.0"},
		{"over-long lines do not use up the cap", strings.Repeat(overLong, 4*nodeMetricsMaxCandidates), "24.24.0"},
		{"mid-line markers do not use up the cap", strings.Repeat("x "+junk, 4*nodeMetricsMaxCandidates), "24.24.0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fingerprintNodeMetrics(t, tt.before+nodeMetricsFixture, tt.version)
		})
	}
}

// Hostile bodies must be rejected quickly; a hang is caught by -timeout. The
// 10 MiB rows are stopped by the body cap, the others reach the line scan.
func TestNodeJSMetricsFingerprinter_Fingerprint_Bounded(t *testing.T) {
	// A newline in the marker would make the label-set slice panic mid-scan.
	assert.NotContains(t, string(nodeVersionInfoMarker), "\n")

	tests := []struct {
		name string
		body string
	}{
		{"10 MiB of newlines", strings.Repeat("\n", 10<<20)},
		{"unclosed brace, version 10 MiB later", "nodejs_version_info{" + strings.Repeat("\n", 10<<20) + `version="v0.0.1"}`},
		{"1 MiB of mid-line markers", strings.Repeat("x nodejs_version_info{", (1<<20)/22)},
		{"1 MiB single unterminated line", "nodejs_version_info{" + strings.Repeat("a", (1<<20)-20)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fingerprintNodeMetrics(t, tt.body, "")
		})
	}
}

func TestNodeJSMetricsFingerprinter_Integration(t *testing.T) {
	// "/metrics" is shared with tgi_metrics; both must remain distinct
	// registry entries.
	nodeFP := GetFingerprinterByName("nodejs_metrics")
	tgiFP := GetFingerprinterByName("tgi_metrics")
	require.NotNil(t, nodeFP)
	require.NotNil(t, tgiFP)
	assert.IsType(t, &NodeJSMetricsFingerprinter{}, nodeFP)
	assert.IsType(t, &TGIMetricsFingerprinter{}, tgiFP)

	endpoints := GetProbeEndpoints()
	assert.Equal(t, "/metrics", endpoints["nodejs_metrics"])
	assert.Equal(t, "/metrics", endpoints["tgi_metrics"])
	assert.Equal(t, "text/plain", (&NodeJSMetricsFingerprinter{}).ProbeAccept())

	resp := nodeMetricsOK()
	require.True(t, nodeFP.Match(resp))
	result, err := nodeFP.Fingerprint(resp, []byte(nodeMetricsFixture))
	require.NoError(t, err)
	assertNodeJSDetection(t, result, "24.24.0")

	// It is an active fingerprinter, so the passive pass must not run it
	// against whatever page it happens to be given.
	for _, passive := range RunFingerprinters(resp, []byte(nodeMetricsFixture)) {
		assert.NotEqual(t, "Node.js", passive.Technology)
	}
}

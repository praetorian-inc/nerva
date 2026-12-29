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

// nodeMetricsFixture is the exposition measured against node v24.24.0 with
// prom-client's default registry.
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

// nodeMetricsSample builds a single sample line from a raw label set.
func nodeMetricsSample(labels string) string {
	return "nodejs_version_info{" + labels + "} 1\n"
}

// assertNodeJSDetection checks everything a positive result must satisfy,
// including LAB-9094 AC1: a zero Severity and no SecurityFindings, since
// http.go turns any non-empty Severity into an anonymous-access finding.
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

func TestNodeJSMetricsFingerprinter_Name(t *testing.T) {
	fp := &NodeJSMetricsFingerprinter{}
	assert.Equal(t, "nodejs_metrics", fp.Name())
}

func TestNodeJSMetricsFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &NodeJSMetricsFingerprinter{}
	assert.Equal(t, "/metrics", fp.ProbeEndpoint())
}

func TestNodeJSMetricsFingerprinter_ProbeAccept(t *testing.T) {
	fp := &NodeJSMetricsFingerprinter{}
	assert.Equal(t, "text/plain", fp.ProbeAccept())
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

func TestNodeJSMetricsFingerprinter_Fingerprint_Valid(t *testing.T) {
	// A sample line padded after the value to an exact length, isolating the
	// line cap from the label-set cap.
	paddedLine := func(length int) string {
		line := `nodejs_version_info{version="v24.24.0"} 1`
		return line + strings.Repeat(" ", length-len(line)) + "\n"
	}
	// A valid body padded with comment lines to an exact size.
	paddedBody := func(size int) string {
		return nodeMetricsFixture + strings.Repeat("#", size-len(nodeMetricsFixture))
	}
	// A sample whose label set closes on the last byte inside the 1 MiB cap,
	// with the rest of its line beyond it.
	closingAtCap := func() string {
		sample := `nodejs_version_info{version="v24.24.0"}`
		return strings.Repeat("#", (1<<20)-len(sample)-1) + "\n" + sample + " 1\n"
	}

	tests := []struct {
		name    string
		body    string
		version string
	}{
		{"measured prom-client fixture", nodeMetricsFixture, "24.24.0"},
		{"sample on the first line, no trailing newline", `nodejs_version_info{version="v24.24.0"} 1`, "24.24.0"},
		{"CRLF line endings", strings.ReplaceAll(nodeMetricsFixture, "\n", "\r\n"), "24.24.0"},
		{"legacy 0.10.48", nodeMetricsSample(`version="v0.10.48",major="0",minor="10",patch="48"`), "0.10.48"},
		// prom-client computes the numeric labels with .map(Number), so a
		// pre-release build really does report patch="NaN".
		{"pre-release with patch NaN", nodeMetricsSample(`version="v23.0.0-pre",major="23",minor="0",patch="NaN"`), "23.0.0-pre"},
		{"release candidate", nodeMetricsSample(`version="v22.0.0-rc.1",major="22",minor="0",patch="NaN"`), "22.0.0-rc.1"},
		{"nightly", nodeMetricsSample(`version="v23.0.0-nightly20240501abcdef1234",major="23",minor="0",patch="NaN"`), "23.0.0-nightly20240501abcdef1234"},
		{"longest accepted pre-release suffix", nodeMetricsSample(`version="v999.999.999-` + strings.Repeat("a", 32) + `"`), "999.999.999-" + strings.Repeat("a", 32)},
		{"labels reordered", nodeMetricsSample(`patch="0",minor="24",major="24",version="v24.24.0"`), "24.24.0"},
		{"extra user-defined labels", nodeMetricsSample(`app="api",env="prod",version="v24.24.0",major="24",minor="24",patch="0",instance="10.0.0.1:3000"`), "24.24.0"},
		{"label whose name ends in version", nodeMetricsSample(`app_version="9.9.9",version="v24.24.0"`), "24.24.0"},
		{"major minor patch labels absent", nodeMetricsSample(`version="v24.24.0"`), "24.24.0"},
		{"version without leading v", nodeMetricsSample(`version="24.24.0",major="24",minor="24",patch="0"`), "24.24.0"},
		{"genuine sample after a decoy in another label value", `other{x="nodejs_version_info{"} 1` + "\n" + nodeMetricsFixture, "24.24.0"},
		{"genuine sample after a decoy carrying a different version", `other{x="nodejs_version_info{version=\"v9.9.9\"}"} 1` + "\n" + nodeMetricsFixture, "24.24.0"},
		{"sample at the end of a large metrics body", strings.Repeat("http_requests_total{code=\"200\"} 1\n", 500) + nodeMetricsFixture, "24.24.0"},
		{"line of exactly 512 bytes", paddedLine(512), "24.24.0"},
		{"body of exactly 1 MiB", paddedBody(1 << 20), "24.24.0"},
		// Oversized bodies are truncated, not discarded.
		{"body of 1 MiB plus one byte", paddedBody((1 << 20) + 1), "24.24.0"},
		{"sample closing exactly on the 1 MiB cap", closingAtCap(), "24.24.0"},
		{"v8-canary", nodeMetricsSample(`version="v28.0.0-v8-canary20261222824905bca7",major="28",minor="0",patch="NaN"`), "28.0.0-v8-canary20261222824905bca7"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &NodeJSMetricsFingerprinter{}
			result, err := fp.Fingerprint(nodeMetricsOK(), []byte(tt.body))
			require.NoError(t, err)
			assertNodeJSDetection(t, result, tt.version)
		})
	}
}

func TestNodeJSMetricsFingerprinter_Fingerprint_Invalid(t *testing.T) {
	version := func(v string) string { return nodeMetricsSample(`version="` + v + `"`) }
	line := `nodejs_version_info{version="v24.24.0"} 1`

	tests := []struct {
		name string
		body string
	}{
		{"empty body", ""},
		{"metrics without nodejs_version_info", "process_cpu_seconds_total 12.5\nhttp_requests_total{code=\"200\"} 3\n"},
		{"HELP and TYPE lines only", "# HELP nodejs_version_info Node.js version info.\n# TYPE nodejs_version_info gauge\n"},
		{"commented-out sample", "# " + nodeMetricsFixture[strings.Index(nodeMetricsFixture, "nodejs_version_info{"):]},
		{"renamed by registry prefix", "app_" + line + "\n"},
		{"marker only inside another label value", `other{x="nodejs_version_info{"} 1` + "\n"},
		{"full sample inside another label value", `some_metric{note="nodejs_version_info{version=\"v9.9.9\"}"} 1` + "\n"},
		{"no version label", nodeMetricsSample(`major="24",minor="24",patch="0"`)},
		{"empty label set", nodeMetricsSample("")},
		{"unterminated label set", `nodejs_version_info{version="v24.24.0"`},
		{"closing brace on a later line", "nodejs_version_info{\nversion=\"v0.0.1\"} 1\n"},
		{"newline inside version label", version("v24.24\n.0")},
		{"trailing newline inside version label", version("v24.24.0\n")},

		{"leading zero", version("024.24.0")},
		{"four-digit component", version("1234.0.0")},
		{"underscore in suffix", version("24.24.0-a_b")},
		{"build metadata", version("24.24.0+build.1")},
		{"CPE wildcards appended", version("v1.2.3:*:*")},
		{"bare wildcard", version("v*")},
		{"NA marker", version("v-")},
		{"question mark", version("v2?.24.0")},
		{"not a version", version("abc")},
		{"empty version", version("")},
		{"two components", version("24.24")},
		{"leading spaces", version("  24.24.0")},
		{"double v", version("vv24.24.0")},
		{"suffix one byte too long", version("24.24.0-" + strings.Repeat("a", 33))},
		{"200-byte version", version(strings.Repeat("1", 200))},

		{"major mismatch", nodeMetricsSample(`version="v24.24.0",major="99",minor="24",patch="0"`)},
		{"minor mismatch", nodeMetricsSample(`version="v24.24.0",major="24",minor="99",patch="0"`)},
		{"patch mismatch", nodeMetricsSample(`version="v24.24.0",major="24",minor="24",patch="7"`)},
		{"patch NaN on a final release", nodeMetricsSample(`version="v24.24.0",major="24",minor="24",patch="NaN"`)},
		{"major mismatch on a pre-release", nodeMetricsSample(`version="v23.0.0-pre",major="99",minor="0",patch="NaN"`)},

		{"long label line", nodeMetricsSample(`version="v24.24.0",app="` + strings.Repeat("a", 512) + `"`)},
		{"line of 513 bytes", line + strings.Repeat(" ", 513-len(line)) + "\n"},
		// The other side of the truncation boundary: see the "closing exactly
		// on the 1 MiB cap" row in the Valid table.
		{"sample starting beyond the 1 MiB cap", strings.Repeat("#", (1<<20)-1) + "\n" + nodeMetricsFixture[strings.Index(nodeMetricsFixture, "nodejs_version_info{"):]},
		{"sample closing one byte past the 1 MiB cap", strings.Repeat("#", (1<<20)-len(line[:strings.Index(line, "}")])-1) + "\n" + line + "\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &NodeJSMetricsFingerprinter{}
			result, err := fp.Fingerprint(nodeMetricsOK(), []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

// A label set from a Kubernetes deployment using setDefaultLabels. It is 294
// bytes, making a 318-byte line including the newline: well inside the line
// cap, but over the former 256-byte label bound, which lost the detection.
func TestNodeJSMetricsFingerprinter_Fingerprint_KubernetesLabels(t *testing.T) {
	labels := `cluster="prod-us-east-1-eks-payments-primary",` +
		`namespace="payments-platform-production-tier1",` +
		`pod="checkout-api-gateway-deployment-7d9f8b6c5d-x2kqp",` +
		`node="ip-10-42-117-203.us-east-1.compute.internal",` +
		`container="checkout-api-gateway-server-main",` +
		`version="v24.24.0",major="24",minor="24",patch="0"`
	line := nodeMetricsSample(labels)
	require.Len(t, labels, 294)
	require.Len(t, line, 318)

	fp := &NodeJSMetricsFingerprinter{}
	result, err := fp.Fingerprint(nodeMetricsOK(), []byte(line))
	require.NoError(t, err)
	assertNodeJSDetection(t, result, "24.24.0")
}

// A first sample that cannot be used must not suppress a later, well-formed
// one.
func TestNodeJSMetricsFingerprinter_Fingerprint_SecondLineRecovery(t *testing.T) {
	tests := []struct {
		name  string
		first string
	}{
		// Under the line cap, so it is the sample regex that rejects it.
		{"unterminated label set", `nodejs_version_info{version="v9.9.9"` + "\n"},
		// Rejected by the line cap before the regex sees it.
		{"over-long label set", nodeMetricsSample(`version="v9.9.9",app="` + strings.Repeat("a", nodeMetricsMaxLabelSet) + `"`)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &NodeJSMetricsFingerprinter{}
			result, err := fp.Fingerprint(nodeMetricsOK(), []byte(tt.first+nodeMetricsFixture))
			require.NoError(t, err)
			assertNodeJSDetection(t, result, "24.24.0")
		})
	}
}

// A sample that is valid Prometheus text but fails version or label validation
// must not suppress a later, usable one. Only nodeMetricsMaxCandidates such
// samples are examined; lines that fail the syntactic checks do not count.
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
		// Deliberately not derived from the constant, so that raising the cap
		// far enough to matter fails here.
		{"64 unusable samples", strings.Repeat(junk, 64), ""},
		{"unterminated lines do not use up the cap", strings.Repeat(broken, 4*nodeMetricsMaxCandidates), "24.24.0"},
		{"over-long lines do not use up the cap", strings.Repeat(overLong, 4*nodeMetricsMaxCandidates), "24.24.0"},
		{"mid-line markers do not use up the cap", strings.Repeat("x "+junk, 4*nodeMetricsMaxCandidates), "24.24.0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &NodeJSMetricsFingerprinter{}
			result, err := fp.Fingerprint(nodeMetricsOK(), []byte(tt.before+nodeMetricsFixture))
			require.NoError(t, err)
			if tt.version == "" {
				assert.Nil(t, result)
				return
			}
			assertNodeJSDetection(t, result, tt.version)
		})
	}
}

// labelSetOfLength builds a valid label set of exactly length bytes.
func labelSetOfLength(length int) string {
	const head, tail = `version="v24.24.0",app="`, `"`
	return head + strings.Repeat("a", length-len(head)-len(tail)) + tail
}

func TestNodeMetricsLineRe_LabelSetBound(t *testing.T) {
	line := func(length int) []byte {
		return []byte("nodejs_version_info{" + labelSetOfLength(length) + "}")
	}

	assert.True(t, nodeMetricsLineRe.Match(line(nodeMetricsMaxLabelSet)))
	assert.False(t, nodeMetricsLineRe.Match(line(nodeMetricsMaxLabelSet+1)))
}

// Through Fingerprint the line cap is reached before the label-set bound, so
// the longest usable label set is what is left of the line cap after the
// "nodejs_version_info{...} 1" wrapper.
func TestNodeJSMetricsFingerprinter_Fingerprint_LongestLabelSet(t *testing.T) {
	longest := nodeMetricsMaxLine - len(strings.TrimSuffix(nodeMetricsSample(""), "\n"))
	fp := &NodeJSMetricsFingerprinter{}

	result, err := fp.Fingerprint(nodeMetricsOK(), []byte(nodeMetricsSample(labelSetOfLength(longest))))
	require.NoError(t, err)
	assertNodeJSDetection(t, result, "24.24.0")

	result, err = fp.Fingerprint(nodeMetricsOK(), []byte(nodeMetricsSample(labelSetOfLength(longest+1))))
	require.NoError(t, err)
	assert.Nil(t, result)
}

// The len(groups) < 5 branch of nodeMetricsLabelsAgree is intentionally left
// uncovered. It is dead through Fingerprint: plugins.NormalizeNodeJSVersion
// applies the same regex and returns "" on failure, and Fingerprint returns
// early on "", so a version that reaches nodeMetricsLabelsAgree always matches.

// Hostile bodies must be rejected quickly; a hang is caught by -timeout. The
// 10 MiB rows are stopped by the body cap, the others stay under it so that
// the line scan itself is exercised.
func TestNodeJSMetricsFingerprinter_Fingerprint_Bounded(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"10 MiB of newlines", strings.Repeat("\n", 10<<20)},
		{"unclosed brace, version 10 MiB later", "nodejs_version_info{" + strings.Repeat("\n", 10<<20) + `version="v0.0.1"}`},
		{"1 MiB of newlines", strings.Repeat("\n", 1<<20)},
		{"1 MiB of mid-line markers", strings.Repeat("x nodejs_version_info{", (1<<20)/22)},
		{"1 MiB single unterminated line", "nodejs_version_info{" + strings.Repeat("a", (1<<20)-20)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &NodeJSMetricsFingerprinter{}
			result, err := fp.Fingerprint(nodeMetricsOK(), []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestNodeJSMetricsFingerprinter_VersionExtraction(t *testing.T) {
	tests := []struct {
		name  string
		label string
		want  string
	}{
		{"leading v stripped", "v24.24.0", "24.24.0"},
		{"no leading v", "24.24.0", "24.24.0"},
		{"all zero", "v0.0.0", "0.0.0"},
		{"unsafe value yields no version", "v24.24.0:*", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &NodeJSMetricsFingerprinter{}
			body := []byte(nodeMetricsSample(`version="` + tt.label + `"`))
			result, err := fp.Fingerprint(nodeMetricsOK(), body)
			require.NoError(t, err)
			if tt.want == "" {
				assert.Nil(t, result)
				return
			}
			assertNodeJSDetection(t, result, tt.want)
		})
	}
}

// The fingerprinter has no separate CPE builder, so the CPE is checked through
// Fingerprint. An empty version must not turn into a wildcard CPE: there is no
// result at all, leaving wappalyzer's unversioned Node.js CPE as the only one.
func TestBuildNodeJSCPE(t *testing.T) {
	tests := []struct {
		name  string
		label string
		want  []string
	}{
		{"version", "v24.24.0", []string{"cpe:2.3:a:nodejs:node.js:24.24.0:*:*:*:*:*:*:*"}},
		{"empty version emits no wildcard CPE", "", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &NodeJSMetricsFingerprinter{}
			body := []byte(nodeMetricsSample(`version="` + tt.label + `"`))
			result, err := fp.Fingerprint(nodeMetricsOK(), body)
			require.NoError(t, err)
			if tt.want == nil {
				assert.Nil(t, result)
				return
			}
			require.NotNil(t, result)
			assert.Equal(t, tt.want, result.CPEs)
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

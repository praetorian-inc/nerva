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

/*
Package fingerprinters provides HTTP fingerprinting for the Node.js runtime
version exposed through a Prometheus metrics endpoint.

# Detection Strategy

prom-client registers nodejs_version_info as soon as collectDefaultMetrics()
is called:

	nodejs_version_info{version="v24.24.0",major="24",minor="24",patch="0"} 1

The version label is process.version verbatim, so it keeps the leading "v".
Label order is not guaranteed - prom-client allows extra user-supplied labels
alongside the four built-in ones - so labels are parsed by name, never by
position.

# What We Do NOT Detect

  - Node.js services that never call collectDefaultMetrics(): nothing
    registers the gauge, so there is no version to read.
  - Services using a custom prom-client registry prefix, which renames the
    metric out from under the nodejs_version_info marker.

# Active Probe Safety

GET /metrics is a read-only Prometheus scrape with no request body: it
triggers no application work and transmits no authentication material.

# Security Context

Severity is deliberately left at its zero value and SecurityFindings nil. A
non-empty Severity makes services/http push this result into
fingerprintedTechs, which then sets AnonymousAccess and synthesises a
"<tech>-anon-access" finding; LAB-9094 AC1 forbids that here, and ENG-10746
owns the risk.

# CPE

cpe:2.3:a:nodejs:node.js:{version}:*:*:*:*:*:*:*

No wildcard CPE is ever emitted: when the version fails validation the
fingerprinter returns no result at all, leaving wappalyzer's existing
unversioned Node.js CPE as the only one on the service (AC3).
*/
package fingerprinters

import (
	"bytes"
	"net/http"
	"regexp"
	"strings"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// nodeMetricsMaxBody bounds the scan. The caller already caps the probe body
// at 10 MiB (services/http/http.go, io.ReadAll over a LimitReader), so this
// is a WINDOW, not a limit: discarding instead of truncating would silently
// skip every exposition between 1 and 10 MiB, and expositions routinely pass
// 1 MiB - that large deployment is what AC2 targets, while
// nodejs_version_info sits near the top. Safe because nodeVersionInfoLabelSet
// needs a line-start boundary, so at worst a half-copied final line is
// skipped.
const nodeMetricsMaxBody = 1 << 20

// nodeMetricsMaxLine caps the line scanned for a label set; measured, 74
// bytes. It is also what bounds the label set, which is a slice of the line,
// so no separate label-set cap exists to disagree with it.
const nodeMetricsMaxLine = 512

// nodeMetricsMaxCandidates caps how many SEMANTICALLY invalid samples
// Fingerprint walks, which is only ONE of the two costs a hostile body can
// buy: syntactically invalid lines never become candidates, and are bounded
// instead by nodeMetricsMaxBody and the '}' scan in
// nodeVersionInfoLabelSet. Needed because Fingerprint resumes past a failed
// sample instead of returning. 16 covers prom-client's AggregatorRegistry
// (one series per worker) and matches maxSearchReads in oracledirectory. It
// is measured, not guessed: the smallest syntactically valid sample is ~35
// bytes, so ~29,960 fit in nodeMetricsMaxBody, at ~854 ns each - ~25 ms
// uncapped against ~15 us capped.
const nodeMetricsMaxCandidates = 16

// nodeVersionInfoMarker is the literal O(n) prefilter. The opening brace is
// part of it on purpose: it excludes the "# HELP" and "# TYPE" lines. It must
// never contain a '\n': nodeVersionInfoLabelSet slices
// body[start+len(marker):end], where end is the FIRST '\n' at or after start,
// so a newline inside the marker would put end before start+len(marker) and
// that slice would panic.
var nodeVersionInfoMarker = []byte("nodejs_version_info{")

// nodeMetricsLabelRegex reads name="value" pairs out of a bounded label set.
//
// The leading (?:^|,)\s* is load-bearing. The name class stops at any byte
// outside [A-Za-z0-9_], so WITHOUT it a match could begin INSIDE a longer
// token: `app-version="9.9.9",version="v24.24.0"` used to yield TWO version
// pairs, "9.9.9" first, and since nodeMetricsLabels keeps the FIRST
// occurrence of a name the bogus one won and the fingerprinter reported
// Node.js 9.9.9 - a wrong version interpolated into a CVE-matching CPE. That
// is the history of the fix, not a description of current mechanics: with the
// anchor the same label set yields a single version pair, "v24.24.0", so the
// bogus token produces no version key at all and first-wins is never what
// protects us here. Anchoring each pair to the start of the label set or to a
// separating comma (prom's required separator; \s* tolerates whitespace after
// it) is what makes the name a WHOLE label name.
// The group is non-capturing so nodeMetricsLabels keeps using match[1] and
// match[2].
var nodeMetricsLabelRegex = regexp.MustCompile(`(?:^|,)\s*([a-zA-Z_][a-zA-Z0-9_]*)="([^"]*)"`)

// NodeJSMetricsFingerprinter reads the nodejs_version_info gauge.
type NodeJSMetricsFingerprinter struct{}

func init() {
	Register(&NodeJSMetricsFingerprinter{})
}

// Name is "nodejs_metrics", not "nodejs": the registry keys on Name() and
// "/metrics" is already probed by "tgi_metrics", so a clash would lose one.
// Keeping both costs scan footprint rather than buying a shared probe:
// services/http walks GetProbeEndpoints() one entry at a time, so every HTTP
// target nerva scans now receives two identical GET /metrics requests and
// performs two body reads where it previously did one (dedup is separately
// ticketed).
func (f *NodeJSMetricsFingerprinter) Name() string {
	return "nodejs_metrics"
}

func (f *NodeJSMetricsFingerprinter) ProbeEndpoint() string {
	return "/metrics"
}

// ProbeAccept stays "text/plain" deliberately, even though Match accepts
// OpenMetrics too. Measured against three prom-client servers probed with
// Accept: text/plain - a default registry and an Accept-negotiating one both
// answer text/plain, and only a registry hardcoded to OpenMetrics answers
// application/openmetrics-text. Widening the Accept header would flip the
// negotiating server to OpenMetrics, changing a case that already works, and
// would change what the other /metrics claimant (tgi_metrics) receives on
// this shared endpoint. Match is the right place to widen; this is not.
func (f *NodeJSMetricsFingerprinter) ProbeAccept() string {
	return "text/plain"
}

// Match accepts both Prometheus exposition media types. Substring, not
// equality: both carry version= and charset= parameters in the wild, e.g.
// "text/plain; version=0.0.4; charset=utf-8" and
// "application/openmetrics-text; version=1.0.0; charset=utf-8". The gauge
// line is byte-identical between the two formats, so the parser is unchanged.
func (f *NodeJSMetricsFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/plain") ||
		strings.Contains(ct, "application/openmetrics-text")
}

func (f *NodeJSMetricsFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) > nodeMetricsMaxBody {
		body = body[:nodeMetricsMaxBody]
	}

	// Resume rather than abandon: returning on the first unusable sample would
	// let one bad series suppress a good later one, and AggregatorRegistry
	// emits one per worker, so a mixed-version rolling restart can put the
	// disagreeing one first. O(len(body)): each call returns a strictly
	// greater offset, so successive calls scan disjoint regions.
	offset := 0
	for candidate := 0; candidate < nodeMetricsMaxCandidates; candidate++ {
		labelSet, next, ok := nodeVersionInfoLabelSet(body, offset)
		if !ok {
			return nil, nil
		}
		offset = next

		labels := nodeMetricsLabels(labelSet)

		version := plugins.NormalizeNodeJSVersion(labels["version"])
		if version == "" {
			continue
		}
		if !nodeMetricsLabelsAgree(version, labels) {
			continue
		}

		// No raw response text is carried forward; it is attacker-controlled.
		// version_verified is false: the value is self-reported.
		return &FingerprintResult{
			Technology: "Node.js",
			Version:    version,
			CPEs:       []string{plugins.NodeJSCPE(version)},
			Metadata: map[string]any{
				"version":          version,
				"version_source":   "prometheus:/metrics",
				"version_verified": false,
			},
		}, nil
	}

	// Severity stays zero and SecurityFindings nil on every path above (AC1).
	return nil, nil
}

// nodeVersionInfoLabelSet returns the label set of the next SYNTACTICALLY
// valid nodejs_version_info sample at or after from, without copying, plus the
// offset to resume at. Content is Fingerprint's business, not this function's.
//
// A syntactically bad candidate is SKIPPED, not returned: one malformed or
// over-long line must not suppress a later good one, nor spend Fingerprint's
// candidate budget. Every path strictly increases the offset.
//
// strings.Split would allocate ~16 MB of string headers on a 1 MiB body, and
// bufio.Scanner silently yields nothing past a 64 KiB line - a free evasion.
func nodeVersionInfoLabelSet(body []byte, from int) (labelSet []byte, next int, ok bool) {
	for offset := from; offset < len(body); {
		index := bytes.Index(body[offset:], nodeVersionInfoMarker)
		if index < 0 {
			return nil, len(body), false
		}
		start := offset + index

		// A line boundary, so the marker cannot match inside a label value.
		if start > 0 && body[start-1] != '\n' {
			offset = start + 1
			continue
		}

		end := bytes.IndexByte(body[start:], '\n')
		if end < 0 {
			end = len(body)
		} else {
			end += start
		}
		if end-start > nodeMetricsMaxLine {
			offset = end + 1
			continue
		}

		// By here the line starts with the marker, holds no '\n' (end is the
		// first one) and is within nodeMetricsMaxLine, so all that is left of
		// parsing is "up to the first '}'" - a byte scan, not a regex. The
		// label set needs no cap of its own: nodeMetricsMaxLine bounds it
		// structurally, to 492 bytes once the marker is spent.
		afterMarker := body[start+len(nodeVersionInfoMarker) : end]
		brace := bytes.IndexByte(afterMarker, '}')
		if brace < 0 {
			offset = end + 1
			continue
		}
		return afterMarker[:brace], end + 1, true
	}
	return nil, len(body), false
}

// nodeMetricsLabels parses a bounded label set into a map, first name wins.
func nodeMetricsLabels(labelSet []byte) map[string]string {
	labels := make(map[string]string, 4)
	for _, match := range nodeMetricsLabelRegex.FindAllSubmatch(labelSet, -1) {
		name := string(match[1])
		if _, seen := labels[name]; !seen {
			labels[name] = string(match[2])
		}
	}
	return labels
}

// nodeMetricsLabelsAgree cross-checks major/minor/patch against the validated
// version label. Data quality, not defence: all four come from one response,
// so whoever forges one forges all. Textual; an absent label is no mismatch.
//
// patch is skipped for pre-releases: prom-client derives the numeric labels
// with process.version.slice(1).split('.').map(Number), so "v23.0.0-pre"
// yields Number("0-pre") === NaN and the label is emitted as "NaN".
func nodeMetricsLabelsAgree(version string, labels map[string]string) bool {
	groups := plugins.NodeJSVersionRegex.FindStringSubmatch(version)
	// groups[4] couples this to the grammar's four capture groups across a
	// package boundary; without the guard, making the suffix group
	// non-capturing in pkg/plugins would panic here rather than fail.
	if len(groups) < 5 {
		return false
	}
	if !nodeMetricsLabelAgrees(labels, "major", groups[1]) {
		return false
	}
	if !nodeMetricsLabelAgrees(labels, "minor", groups[2]) {
		return false
	}
	if groups[4] == "" && !nodeMetricsLabelAgrees(labels, "patch", groups[3]) {
		return false
	}
	return true
}

func nodeMetricsLabelAgrees(labels map[string]string, name, want string) bool {
	got, present := labels[name]
	return !present || got == want
}

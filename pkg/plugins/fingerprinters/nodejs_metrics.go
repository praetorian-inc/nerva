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

# What We Detect

prom-client, the de-facto Prometheus client for Node.js, registers a default
metric named "nodejs_version_info" as soon as collectDefaultMetrics() is
called. The gauge carries the runtime version in its labels. Measured
against node v24.24.0 with prom-client's default registry:

	Content-Type: text/plain; version=0.0.4; charset=utf-8

	# HELP nodejs_version_info Node.js version info.
	# TYPE nodejs_version_info gauge
	nodejs_version_info{version="v24.24.0",major="24",minor="24",patch="0"} 1

The version label carries process.version verbatim, so it keeps the leading
"v". Label order is not guaranteed - prom-client allows extra user-supplied
labels alongside the four built-in ones - so labels are parsed by name, not
by position.

# What We Do NOT Detect

  - Node.js services that do not call collectDefaultMetrics(), or that use a
    custom registry prefix, which renames the metric.
  - Metrics endpoints behind authentication, or served with a Content-Type
    other than text/plain.

# Active Probe Safety

GET /metrics is a read-only Prometheus scrape with no request body. It
triggers no application work and transmits no authentication material.

# No Security Finding

Severity is deliberately left at its zero value and SecurityFindings nil.
A non-empty Severity makes services/http/http.go push this result into
fingerprintedTechs, which in turn makes it set AnonymousAccess and
synthesise a "<tech>-anon-access" finding. LAB-9094 AC1 forbids a
nerva-emitted finding on this path (ENG-10746 owns that risk).

# CPE

cpe:2.3:a:nodejs:node.js:{version}:*:*:*:*:*:*:*

No wildcard CPE is ever emitted here. If the version fails validation the
fingerprinter returns no result at all, which leaves wappalyzer's existing
unversioned Node.js CPE as the only one on the service - exactly the
no-version behaviour LAB-9094 AC3 asks for. Emitting a second unversioned
CPE would merely duplicate it.
*/
package fingerprinters

import (
	"bytes"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// nodeMetricsMaxBody caps how much of the /metrics body this fingerprinter
// will look at. Bounding it keeps the scan below from touching an
// attacker-chosen amount of memory.
//
// prom-client's default registry serialises to roughly 10-20 KB, but a real
// production exposition is not bounded by that: per-route histograms across
// hundreds of routes routinely run past 1 MiB. So the cap truncates rather
// than discards (see Fingerprint) - a body larger than this is exactly the
// large deployment LAB-9094 AC2 targets, and dropping it would fail
// detection on it. nodejs_version_info is emitted by the default registry
// and so sits near the top of the exposition, well inside the first 1 MiB.
//
// This is deliberately tighter than maxResponseSize in
// pkg/plugins/services/nodeinspector/nodeinspector.go (10 MiB): a single
// exposition is read line-by-line and the marker sits near the top, so a
// 1 MiB window is ample, whereas that plugin follows the house bound.
const nodeMetricsMaxBody = 1 << 20

// nodeMetricsMaxLine caps the single metric line the regex is run against.
// The measured line is 74 bytes.
const nodeMetricsMaxLine = 512

// nodeMetricsMaxCandidates caps how many syntactically valid
// nodejs_version_info samples Fingerprint will semantically validate before
// giving up.
//
// The bound exists because Fingerprint resumes past a sample that fails
// semantic validation (see there). Without a cap, a hostile body packed with
// minimal junk samples would be walked in full: the smallest syntactically
// valid sample line, `nodejs_version_info{version="0"} 1`, measures 35 bytes
// with its newline, so 29,960 of them fit inside nodeMetricsMaxBody, and each
// would cost a label-map build plus a NodeJSVersionRegex run. Measured, that
// is ~854ns per candidate, so ~25ms of CPU per probed host versus ~15us with
// the cap in place. That is a cheap amplification against a scanner that
// connects to hosts it does not control, and resuming must not introduce it.
//
// 16 is adequate for every realistic case: the only legitimate way to see
// more than one nodejs_version_info series is prom-client's
// AggregatorRegistry in cluster mode (one series per worker) or a sidecar
// re-exposing several services, and a handful covers both. The value matches
// the house bound used for the same "stop after a handful of iterations"
// purpose elsewhere in the tree - maxSearchReads in
// pkg/plugins/services/oracledirectory/oracledirectory.go and
// maxRegistryListReads in
// pkg/plugins/services/oracleprotocoldb/oracleprotocoldb.go are both 16.
//
// On exhausting the cap without a valid sample, Fingerprint reports no
// detection, exactly as it did before resuming was introduced.
const nodeMetricsMaxCandidates = 16

// nodeMetricsMaxLabelSet bounds the label set nodeMetricsLineRe will
// capture. It is defined as nodeMetricsMaxLine rather than as an independent
// number, and must stay that way.
//
// The point is that the bound can never reject a line the line cap admits.
// The two caps used to disagree - the regex allowed 256 bytes of labels
// inside a line the locator allowed to reach 512 - and a realistic
// Kubernetes label set (cluster/namespace/pod/node/container) runs to ~300
// bytes on its own, so a perfectly ordinary gauge line under the line cap
// was silently dropped with no CPE emitted at all.
//
// Equality, not nodeMetricsMaxLine minus the `nodejs_version_info{...} 1`
// wrapper, is what makes that safe: a wrapper-sized subtraction has to
// assume a wrapper size, and a sample line carrying no value ("...}" with
// nothing after it) has a smaller wrapper than the assumed one, so the
// arithmetic reopens the same gap a few bytes further along. Since the
// capture class excludes "}" and "\n" and nodeVersionInfoLabelSet has
// already capped the subject line at nodeMetricsMaxLine, the capture can
// never reach this bound - it stays a finite, explicit backstop that is
// provably never the thing doing the rejecting.
const nodeMetricsMaxLabelSet = nodeMetricsMaxLine

// nodeVersionInfoMarker is the literal used as an O(n) prefilter. The opening
// brace is part of the marker on purpose: it excludes the "# HELP
// nodejs_version_info ..." and "# TYPE nodejs_version_info gauge" comment
// lines, where the metric name is not followed by a label set.
var nodeVersionInfoMarker = []byte("nodejs_version_info{")

// nodeMetricsLineRe captures the label set of a nodejs_version_info sample.
// It is anchored at the start of a single, length-capped line that the caller
// has already proven begins at a line boundary, so it cannot match inside a
// comment or inside another metric's label value. The in-brace class excludes
// both "}" and "\n", so the capture can neither run past the label set nor
// cross into the next line.
var nodeMetricsLineRe = regexp.MustCompile(
	`^nodejs_version_info\{([^}\n]{0,` + strconv.Itoa(nodeMetricsMaxLabelSet) + `})\}`)

// nodeMetricsLabelRe pulls name="value" pairs out of an already-bounded label
// set, so labels can be read by name regardless of the order prom-client (or
// a user-supplied label) happens to emit them in.
var nodeMetricsLabelRe = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="([^"]*)"`)

// NodeJSMetricsFingerprinter detects the Node.js runtime version via the
// nodejs_version_info gauge on a Prometheus /metrics endpoint.
type NodeJSMetricsFingerprinter struct{}

func init() {
	Register(&NodeJSMetricsFingerprinter{})
}

// Name is "nodejs_metrics" rather than "nodejs" or "node" because the
// registry (GetProbeEndpoints/GetFingerprinterByName) keys on Name(), not
// Technology, and "/metrics" is already probed by "tgi_metrics". Two
// fingerprinters sharing a Name() would collide: only one
// would survive in GetProbeEndpoints() and GetFingerprinterByName would
// always resolve to whichever registered first. Technology stays "Node.js"
// so the result is reported under the product name.
func (f *NodeJSMetricsFingerprinter) Name() string {
	return "nodejs_metrics"
}

func (f *NodeJSMetricsFingerprinter) ProbeEndpoint() string {
	return "/metrics"
}

func (f *NodeJSMetricsFingerprinter) ProbeAccept() string {
	return "text/plain"
}

func (f *NodeJSMetricsFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/plain")
}

func (f *NodeJSMetricsFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	// Truncate rather than discard. The caller already caps the probe body
	// at 10 MiB, so discarding here would silently skip every exposition
	// between 1 and 10 MiB - which is precisely the large deployment AC2
	// targets. Truncating is safe because nodeVersionInfoLabelSet requires a
	// line-start boundary and caps the candidate line at
	// nodeMetricsMaxLine: the worst case is that a final, half-copied line
	// is skipped.
	if len(body) > nodeMetricsMaxBody {
		body = body[:nodeMetricsMaxBody]
	}

	// Semantic validation resumes rather than abandons. nodeVersionInfoLabelSet
	// already skips samples that fail SYNTACTIC checks, but a sample can be
	// perfectly well-formed Prometheus text and still be unusable - an
	// unparseable version label, or major/minor/patch that disagree with it.
	// Returning on the first such sample would let one bad series suppress a
	// good later one, which is not hypothetical: prom-client's
	// AggregatorRegistry in cluster mode emits one nodejs_version_info series
	// per worker, and during a rolling restart with mixed versions the
	// disagreeing series can come first.
	//
	// Two properties hold on every path through this loop:
	//   - Termination: nodeVersionInfoLabelSet returns a next offset strictly
	//     greater than the one it was given whenever ok is true, and the
	//     iteration count is capped at nodeMetricsMaxCandidates regardless.
	//   - Linearity: successive calls scan disjoint regions, because each
	//     resumes at the byte after the previous candidate's line, so the
	//     whole loop stays O(len(body)).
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

		// Metadata deliberately holds no raw, response-derived free text: the
		// matched line, the label set and any user-supplied labels are all
		// attacker-controlled and are never carried forward. version_verified is
		// false because the value is self-reported by the scanned service and
		// was not corroborated against anything independent.
		return &FingerprintResult{
			Technology: "Node.js",
			Version:    version,
			CPEs:       []string{"cpe:2.3:a:nodejs:node.js:" + version + ":*:*:*:*:*:*:*"},
			Metadata: map[string]any{
				"version":          version,
				"version_source":   "prometheus:/metrics",
				"version_verified": false,
			},
		}, nil
	}

	// Cap exhausted with no usable sample. Severity stays at its zero value
	// and SecurityFindings stays nil on every return path above, because AC1
	// forbids this fingerprinter emitting any finding.
	return nil, nil
}

// nodeVersionInfoLabelSet returns the label set of the next SYNTACTICALLY
// valid nodejs_version_info sample line at or after from, without copying it,
// together with the offset at which a caller should resume to get the one
// after it.
//
// "Syntactically valid" means exactly three things: the line starts at a line
// boundary, it is within nodeMetricsMaxLine, and it matches
// nodeMetricsLineRe. A candidate failing any of those is skipped and the scan
// continues within this call, so no single malformed or over-long sample can
// suppress a later, well-formed one.
//
// This function makes no judgement about the CONTENT of the label set - an
// unparseable version label or disagreeing major/minor/patch labels are
// semantic matters for Fingerprint, which resumes here at the returned offset
// to try the next candidate. Keeping the scanner and the validation separable
// is what lets that resumption exist without duplicating either. The number
// of candidates is bounded by Fingerprint (nodeMetricsMaxCandidates), not
// here.
//
// Termination: every path strictly increases the offset - the
// not-at-a-line-boundary skip advances to start+1 where start >= offset, the
// two line-level skips advance to end+1 where end >= start >= offset, and a
// successful match returns end+1 on the same reasoning. Linearity: bytes.Index
// only ever scans forward from offset, so one call is O(len(body)-from) and
// successive calls cover disjoint regions.
//
// strings.Split is avoided on purpose: splitting a 1 MiB body of newlines
// would allocate ~16 MB of string headers. bufio.Scanner is avoided too: it
// silently yields nothing once a single line exceeds 64 KiB, which would be
// a free detection evasion. Instead the marker is located with an O(n)
// literal search, the match is required to start at a line boundary, and the
// resulting line is length-capped before any regex sees it.
func nodeVersionInfoLabelSet(body []byte, from int) (labelSet []byte, next int, ok bool) {
	for offset := from; offset < len(body); {
		index := bytes.Index(body[offset:], nodeVersionInfoMarker)
		if index < 0 {
			return nil, len(body), false
		}
		start := offset + index

		// Require a line boundary so the marker cannot be matched inside
		// another metric's label value.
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
		// Skip this line and keep scanning rather than abandoning the body.
		// Returning here would let a single over-long junk line - whether a
		// deliberate one-line evasion or an exporter with many user labels -
		// suppress detection of every later line.
		//
		// Termination still holds: end >= start >= offset, so offset = end+1
		// strictly increases on every iteration, and the pass stays O(n)
		// because bytes.Index only ever scans forward from offset.
		if end-start > nodeMetricsMaxLine {
			offset = end + 1
			continue
		}

		// Same reasoning one step further in: a line that passes the length
		// cap but fails the label-set grammar is skipped rather than
		// returned. Both of these syntactic skips stay inside this call
		// rather than being surfaced as candidates, which means they do not
		// consume Fingerprint's candidate budget - a body of grammatically
		// broken marker lines cannot exhaust the cap and crowd out a real
		// sample further down. Each such line costs one anchored regex over
		// at most nodeMetricsMaxLine bytes, so the pass stays linear.
		//
		// Termination is unchanged: end >= start >= offset, so offset = end+1
		// strictly increases on every path through the loop.
		match := nodeMetricsLineRe.FindSubmatch(body[start:end])
		if match == nil {
			offset = end + 1
			continue
		}
		// end+1 > start >= offset, so a caller resuming here always makes
		// progress and never re-examines this line.
		return match[1], end + 1, true
	}
	return nil, len(body), false
}

// nodeMetricsLabels parses an already length-bounded Prometheus label set
// into a name/value map, keeping the first occurrence of each name.
func nodeMetricsLabels(labelSet []byte) map[string]string {
	labels := make(map[string]string, 4)
	for _, match := range nodeMetricsLabelRe.FindAllSubmatch(labelSet, -1) {
		name := string(match[1])
		if _, seen := labels[name]; !seen {
			labels[name] = string(match[2])
		}
	}
	return labels
}

// nodeMetricsLabelsAgree cross-checks the major/minor/patch labels against
// the components of the already-validated version label.
//
// This is a data-quality check, not a defence against a deliberate
// adversary: all four values come from the same attacker-controlled
// response, so anyone able to forge one can forge all of them. Its value is
// catching a mislabelled or non-prom-client exporter that happens to reuse
// the metric name, before the version reaches a CPE.
//
// The comparison is textual. strconv.Atoi is not used: a 20-digit label
// would return ErrRange and the error handling would be more code than the
// check. Labels that are absent are skipped rather than treated as a
// mismatch, since only the version label is required.
//
// The patch label is skipped for pre-release versions. prom-client derives
// the three numeric labels with
//
//	process.version.slice(1).split('.').map(Number)
//
// (prom-client/lib/metrics/version.js), so for "v23.0.0-pre" the third
// segment is Number("0-pre") === NaN and the label is emitted as "NaN".
// Comparing it against the regex's patch group would reject every
// pre-release build.
func nodeMetricsLabelsAgree(version string, labels map[string]string) bool {
	groups := plugins.NodeJSVersionRegex.FindStringSubmatch(version)
	// groups[4] below couples this function to the shared grammar having
	// four capture groups, and that coupling now crosses a package boundary:
	// making the suffix group non-capturing in pkg/plugins would panic here
	// with "index out of range [4] with length 4". The length guard returns
	// the same "cannot cross-check, so do not trust it" answer as the no-match
	// path rather than letting a change over there crash a scan.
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

// nodeMetricsLabelAgrees reports whether a label is absent or matches want.
func nodeMetricsLabelAgrees(labels map[string]string, name, want string) bool {
	got, present := labels[name]
	return !present || got == want
}

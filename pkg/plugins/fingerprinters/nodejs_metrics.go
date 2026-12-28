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
	"strings"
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

// nodeJSVersionMaxLen bounds a version candidate before any regex runs. The
// longest real Node.js version string is a nightly tag at ~34 bytes.
const nodeJSVersionMaxLen = 48

// nodeVersionInfoMarker is the literal used as an O(n) prefilter. The opening
// brace is part of the marker on purpose: it excludes the "# HELP
// nodejs_version_info ..." and "# TYPE nodejs_version_info gauge" comment
// lines, where the metric name is not followed by a label set.
var nodeVersionInfoMarker = []byte("nodejs_version_info{")

// nodejsVersionRegex validates a Node.js runtime version for CPE safety.
//
// Each component is a bounded run of digits with no leading zero, so
// "024.24.0" and an unbounded digit run are both rejected; the optional
// pre-release suffix allows only [0-9A-Za-z.-], so "_" cannot appear. The
// "-" sits last in the class so it is a literal, not a range.
//
// The suffix class must include "-": nodejs.org's v8-canary dist index
// currently lists builds such as 28.0.0-v8-canary20261222824905bca7, whose
// suffix contains interior hyphens. Without "-" every canary build is
// rejected.
//
// Versions known to pass: 0.10.48, 23.0.0-pre, 22.0.0-rc.1,
// 23.0.0-nightly20240501abcdef1234 and 28.0.0-v8-canary20261222824905bca7.
// Versions deliberately rejected: anything with a leading zero component, a
// component over three digits, a suffix over 32 bytes, or any character
// outside the classes above.
//
// The whole grammar stays a strict subset of cpeVersionToken
// (^[A-Za-z0-9._-]+$) in pkg/plugins/services/http/http.go, so CPE safety is
// unaffected by the "-".
//
// Go's regexp is RE2: "$" means end of text, not end of line, so a trailing
// newline is rejected. Do not add (?m).
//
// There are three copies of this grammar and they MUST change together, or
// detection silently regresses for whichever build shapes only some of them
// accept: nodeVersionRe in
// pkg/plugins/services/nodeinspector/nodeinspector.go and the embedded CPE
// grammar in nodejsVersionedCPERe in pkg/plugins/services/http/http.go
// (LAB-9094).
var nodejsVersionRegex = regexp.MustCompile(
	`^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})(-[0-9A-Za-z.-]{1,32})?$`)

// nodeMetricsLineRe captures the label set of a nodejs_version_info sample.
// It is anchored at the start of a single, length-capped line that the caller
// has already proven begins at a line boundary, so it cannot match inside a
// comment or inside another metric's label value. The in-brace class excludes
// both "}" and "\n", so the capture can neither run past the label set nor
// cross into the next line.
var nodeMetricsLineRe = regexp.MustCompile(`^nodejs_version_info\{([^}\n]{0,256})\}`)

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
	// targets. Truncating is safe because nodeVersionInfoLine requires a
	// line-start boundary and caps the candidate line at
	// nodeMetricsMaxLine: the worst case is that a final, half-copied line
	// is skipped.
	if len(body) > nodeMetricsMaxBody {
		body = body[:nodeMetricsMaxBody]
	}

	line, ok := nodeVersionInfoLine(body)
	if !ok {
		return nil, nil
	}

	match := nodeMetricsLineRe.FindSubmatch(line)
	if match == nil {
		return nil, nil
	}
	labels := nodeMetricsLabels(match[1])

	version := normalizeNodeJSVersion(labels["version"])
	if version == "" {
		return nil, nil
	}
	if !nodeMetricsLabelsAgree(version, labels) {
		return nil, nil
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

// nodeVersionInfoLine returns the first nodejs_version_info sample line in
// body, without copying it.
//
// strings.Split is avoided on purpose: splitting a 1 MiB body of newlines
// would allocate ~16 MB of string headers. bufio.Scanner is avoided too: it
// silently yields nothing once a single line exceeds 64 KiB, which would be
// a free detection evasion. Instead the marker is located with an O(n)
// literal search, the match is required to start at a line boundary, and the
// resulting line is length-capped before any regex sees it.
func nodeVersionInfoLine(body []byte) ([]byte, bool) {
	for offset := 0; offset < len(body); {
		index := bytes.Index(body[offset:], nodeVersionInfoMarker)
		if index < 0 {
			return nil, false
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
		return body[start:end], true
	}
	return nil, false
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
	groups := nodejsVersionRegex.FindStringSubmatch(version)
	if groups == nil {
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

// normalizeNodeJSVersion strips one optional leading "v" from a raw version
// label and returns it only if it is a safe, well-formed Node.js version.
// It returns "" for anything else.
//
// The length check runs first and deliberately so: the label is
// attacker-controlled, and neither ContainsAny nor the regex should ever see
// an oversized candidate.
func normalizeNodeJSVersion(raw string) string {
	version := strings.TrimPrefix(raw, "v")
	if len(version) > nodeJSVersionMaxLen {
		return ""
	}
	// Redundant with the anchored regex below, but kept as the explicit CPE
	// metacharacter guard used elsewhere in this package (tgi.go).
	if strings.ContainsAny(version, `:*?\`) {
		return ""
	}
	if !nodejsVersionRegex.MatchString(version) {
		return ""
	}
	return version
}

// Copyright 2026 Praetorian Security, Inc.
// Licensed under the Apache License, Version 2.0.
// See LICENSE for license information.

package plugins

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNodeJSVersionGrammar is the single corpus for the Node.js version
// grammar shared by both fingerprinters and the CPE filter (LAB-9094 AC3).
// normalized is what NormalizeNodeJSVersion returns; it differs from the
// regex verdict only for the optional leading "v".
func TestNodeJSVersionGrammar(t *testing.T) {
	longest := "999.999.999-" + strings.Repeat("a", 32)

	corpus := []struct {
		version    string
		accept     bool
		normalized string
	}{
		{"24.24.0", true, "24.24.0"},
		{"0.10.48", true, "0.10.48"},
		{"23.0.0-pre", true, "23.0.0-pre"},
		{"22.0.0-rc.1", true, "22.0.0-rc.1"},
		{"23.0.0-nightly20240501abcdef1234", true, "23.0.0-nightly20240501abcdef1234"},
		{"28.0.0-v8-canary20261222824905bca7", true, "28.0.0-v8-canary20261222824905bca7"},
		{longest, true, longest},
		{"24.24.0-" + strings.Repeat("a", 33), false, ""},
		{"0.0.0", true, "0.0.0"},
		// Each component's upper bound needs its own 3-digit row.
		{"100.0.0", true, "100.0.0"},
		{"0.100.0", true, "0.100.0"},
		{"0.0.100", true, "0.0.100"},

		{"024.24.0", false, ""},
		{"1234.0.0", false, ""},
		{"-", false, ""},
		{"24.24.0-a_b", false, ""},
		{"24.24.0+build.1", false, ""},
		// "+" inside the suffix class, not in the separator position.
		{"24.24.0-a+b", false, ""},
		{"24.0.0:*:*", false, ""},
		{"v24.24.0", false, "24.24.0"},
		{"24.24.0\n", false, ""},
		// A suffix far past the grammar's bound. This does not pin
		// nodeJSMaxVersionLen, which changes cost rather than results: see
		// TestNormalizeNodeJSVersionDoesNotScanOversizedInput.
		{"24.24.0-" + strings.Repeat("a", 48), false, ""},
		{"", false, ""},
		{"abc", false, ""},
		{"*", false, ""},
		{"24.24", false, ""},
		{"2?.24.0", false, ""},
		{"  24.24.0", false, ""},
		{"vv24.24.0", false, ""},
		{"24.24\n.0", false, ""},
		{"24.24.0\u0000\u202E", false, ""},
	}

	for _, tt := range corpus {
		assert.Equal(t, tt.accept, NodeJSVersionRegex.MatchString(tt.version), "version %q", tt.version)
		assert.Equal(t, tt.normalized, NormalizeNodeJSVersion(tt.version), "version %q", tt.version)
	}
}

// The literals pin the CPE shape that both detectors and the CPE filter rely on.
func TestNodeJSCPE(t *testing.T) {
	assert.Equal(t, "cpe:2.3:a:nodejs:node.js:24.24.0:*:*:*:*:*:*:*", NodeJSCPE("24.24.0"))
	assert.Equal(t, "cpe:2.3:a:nodejs:node.js:22.0.0-rc.1:*:*:*:*:*:*:*", NodeJSCPE("22.0.0-rc.1"))
	assert.Equal(t, "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", NodeJSCPE(""))
	assert.Equal(t, NodeJSCPE(""), NodeJSWildcardCPE)
}

// nodeMetricsLabelsAgree in fingerprinters/nodejs_metrics.go indexes
// groups[1] to groups[4], so the shared pattern must keep four capture groups.
func TestNodeJSVersionRegexCaptureGroups(t *testing.T) {
	require.Len(t, NodeJSVersionRegex.FindStringSubmatch("23.0.0-pre"), 5)
}

// The length check changes no result, only cost: rejecting an attacker-sized
// candidate must be far cheaper than one pass over it. The limit is relative,
// so it holds on slow runners and under -race.
func TestNormalizeNodeJSVersionDoesNotScanOversizedInput(t *testing.T) {
	huge := strings.Repeat("a", 16<<20)

	fastest := func(f func()) time.Duration {
		best := time.Duration(math.MaxInt64)
		for range 5 {
			start := time.Now()
			f()
			best = min(best, time.Since(start))
		}
		return best
	}

	onePass := fastest(func() { assert.False(t, strings.ContainsAny(huge, `:*?\`)) })
	rejection := fastest(func() { assert.Empty(t, NormalizeNodeJSVersion(huge)) })

	assert.Less(t, rejection, onePass/10)
}

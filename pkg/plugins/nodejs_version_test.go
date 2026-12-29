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
	longestSuffix := "24.24.0-" + strings.Repeat("a", 32)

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
		{longestSuffix, true, longestSuffix},
		{"24.24.0-" + strings.Repeat("a", 33), false, ""},
		// Keep all three 3-digit rows: each pins one component's upper bound
		// independently. 100.0.0 covers only the major; without the other two,
		// narrowing the minor or patch bound passes this test.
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
		{"24.24.0-" + strings.Repeat("a", NodeJSVersionMaxLen), false, ""},
	}

	for _, tt := range corpus {
		assert.Equal(t, tt.accept, NodeJSVersionRegex.MatchString(tt.version), "version %q", tt.version)
		assert.Equal(t, tt.normalized, NormalizeNodeJSVersion(tt.version), "version %q", tt.version)
	}
}

// nodeMetricsLabelsAgree in fingerprinters/nodejs_metrics.go indexes
// groups[1] to groups[4], so the shared pattern must keep four capture groups.
func TestNodeJSVersionRegexCaptureGroups(t *testing.T) {
	require.Len(t, NodeJSVersionRegex.FindStringSubmatch("23.0.0-pre"), 5)
}

// The length check changes no result, because the anchored regex rejects long
// input too. What it does is keep an attacker-sized candidate from being
// scanned, so that is what this measures: rejection must cost far less than one
// pass over the input. The limit is relative to a pass timed on the same
// machine, so it holds on slow runners and under -race.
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

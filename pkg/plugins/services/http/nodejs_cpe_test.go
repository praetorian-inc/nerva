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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

const (
	testNodeWildcardCPE  = "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*"
	testNodeVersionedCPE = "cpe:2.3:a:nodejs:node.js:24.24.0:*:*:*:*:*:*:*"
)

func TestDropNodeJSWildcardCPE(t *testing.T) {
	const (
		undici     = "cpe:2.3:a:nodejs:undici:*:*:*:*:*:*:*:*"
		express    = "cpe:2.3:a:expressjs:express:*:*:*:*:*:*:*:*"
		nginxAny   = "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"
		nginx      = "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*"
		wappalyzer = "cpe:2.3:a:nodejs:node.js:18.20.4:*:*:*:*:*:*:*"
		osWildcard = "cpe:2.3:o:nodejs:node.js:*:*:*:*:*:*:*:*"
		prerelease = "cpe:2.3:a:nodejs:node.js:22.0.0-rc.1:*:*:*:*:*:*:*"
		oldVersion = "cpe:2.3:a:nodejs:node.js:0.10.48:*:*:*:*:*:*:*"
	)

	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "wildcard then versioned drops the wildcard",
			in:   []string{testNodeWildcardCPE, testNodeVersionedCPE},
			want: []string{testNodeVersionedCPE},
		},
		{
			name: "versioned then wildcard drops the wildcard",
			in:   []string{testNodeVersionedCPE, testNodeWildcardCPE},
			want: []string{testNodeVersionedCPE},
		},
		{
			name: "every copy of the wildcard is dropped",
			in:   []string{testNodeWildcardCPE, testNodeVersionedCPE, testNodeWildcardCPE},
			want: []string{testNodeVersionedCPE},
		},
		{
			name: "pre-release version arms the filter",
			in:   []string{testNodeWildcardCPE, prerelease},
			want: []string{prerelease},
		},
		{
			name: "zero major version arms the filter",
			in:   []string{testNodeWildcardCPE, oldVersion},
			want: []string{oldVersion},
		},
		{
			name: "wildcard alone is untouched",
			in:   []string{testNodeWildcardCPE},
			want: []string{testNodeWildcardCPE},
		},
		{
			name: "wildcard with other products and no version is untouched",
			in:   []string{express, testNodeWildcardCPE, undici, express},
			want: []string{express, testNodeWildcardCPE, undici, express},
		},
		{
			name: "versioned alone is untouched",
			in:   []string{testNodeVersionedCPE},
			want: []string{testNodeVersionedCPE},
		},
		{
			name: "undici shares the vendor but survives",
			in:   []string{undici, testNodeWildcardCPE, testNodeVersionedCPE},
			want: []string{undici, testNodeVersionedCPE},
		},
		{
			name: "disagreeing versions both survive",
			in:   []string{wappalyzer, testNodeWildcardCPE, testNodeVersionedCPE},
			want: []string{wappalyzer, testNodeVersionedCPE},
		},
		{
			name: "order of survivors is preserved",
			in:   []string{nginxAny, testNodeWildcardCPE, express, testNodeVersionedCPE, nginx, express},
			want: []string{nginxAny, express, testNodeVersionedCPE, nginx, express},
		},
		{
			name: "malformed entries are preserved",
			in:   []string{"", testNodeWildcardCPE, "cpe:2.3", "cpe:2.3:a:nodejs", testNodeVersionedCPE, "garbage"},
			want: []string{"", "cpe:2.3", "cpe:2.3:a:nodejs", testNodeVersionedCPE, "garbage"},
		},
		{
			name: "OS-part wildcard is preserved",
			in:   []string{osWildcard, testNodeWildcardCPE, testNodeVersionedCPE},
			want: []string{osWildcard, testNodeVersionedCPE},
		},
		{
			name: "nil slice stays nil",
			in:   nil,
			want: nil,
		},
		{
			name: "empty slice stays empty",
			in:   []string{},
			want: []string{},
		},
		{
			name: "no Node.js CPEs is untouched",
			in:   []string{express, nginx},
			want: []string{express, nginx},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, dropNodeJSWildcardCPE(tt.in))
		})
	}
}

// The Node.js version grammar is deliberately duplicated in three packages:
// the copy embedded in nodejsVersionedCPERe here (http.go), nodeVersionRe in
// pkg/plugins/services/nodeinspector/nodeinspector.go, and nodejsVersionRegex
// in pkg/plugins/fingerprinters/nodejs_metrics.go. Each package tests its own
// copy against this corpus (LAB-9094 AC3). The three corpora MUST stay
// identical: change all of them together with all three grammars.
func TestNodeVersionGrammarLockstep(t *testing.T) {
	corpus := []struct {
		version string
		accept  bool
	}{
		{"24.24.0", true},
		{"0.10.48", true},
		{"23.0.0-pre", true},
		{"22.0.0-rc.1", true},
		{"23.0.0-nightly20240501abcdef1234", true},
		{"28.0.0-v8-canary20261222824905bca7", true},
		{"24.24.0-" + strings.Repeat("a", 32), true},
		{"24.24.0-" + strings.Repeat("a", 33), false},

		{"024.24.0", false},
		{"1234.0.0", false},
		{"-", false},
		{"24.24.0-a_b", false},
		{"24.24.0+build.1", false},
		{"24.0.0:*:*", false},
		{"v24.24.0", false},
		{"24.24.0\n", false},
	}

	for _, tt := range corpus {
		cpe := "cpe:2.3:a:nodejs:node.js:" + tt.version + ":*:*:*:*:*:*:*"
		assert.Equal(t, tt.accept, nodejsVersionedCPERe.MatchString(cpe), "version %q", tt.version)
	}
}

// A CPE that is not a complete, well-formed, versioned Node.js application CPE
// must not arm the filter, otherwise a malformed version could be used to push
// the wildcard out and leave the service with no usable Node.js CPE.
func TestDropNodeJSWildcardCPE_MalformedVersionKeepsWildcard(t *testing.T) {
	tests := []struct {
		name string
		cpe  string
	}{
		{"leading zero", "cpe:2.3:a:nodejs:node.js:024.24.0:*:*:*:*:*:*:*"},
		{"four digit component", "cpe:2.3:a:nodejs:node.js:1234.0.0:*:*:*:*:*:*:*"},
		{"two components", "cpe:2.3:a:nodejs:node.js:24.24:*:*:*:*:*:*:*"},
		{"leading v", "cpe:2.3:a:nodejs:node.js:v24.24.0:*:*:*:*:*:*:*"},
		{"underscore in pre-release", "cpe:2.3:a:nodejs:node.js:24.24.0-rc_1:*:*:*:*:*:*:*"},
		{"pre-release over 32 characters", "cpe:2.3:a:nodejs:node.js:24.24.0-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:*:*:*:*:*:*:*"},
		{"trailing extra field", testNodeVersionedCPE + ":extra"},
		{"trailing newline", testNodeVersionedCPE + "\n"},
		{"missing field", "cpe:2.3:a:nodejs:node.js:24.24.0:*:*:*:*:*:*"},
		{"prefixed variant", "x" + testNodeVersionedCPE},
		{"OS part", "cpe:2.3:o:nodejs:node.js:24.24.0:*:*:*:*:*:*:*"},
		{"unescaped dot lookalike product", "cpe:2.3:a:nodejs:nodexjs:24.24.0:*:*:*:*:*:*:*"},
		{"sibling product with a version", "cpe:2.3:a:nodejs:undici:24.24.0:*:*:*:*:*:*:*"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := []string{testNodeWildcardCPE, tt.cpe}
			assert.Equal(t, []string{testNodeWildcardCPE, tt.cpe}, dropNodeJSWildcardCPE(in))
		})
	}
}

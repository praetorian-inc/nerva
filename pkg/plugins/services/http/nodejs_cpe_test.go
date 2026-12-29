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

	"github.com/praetorian-inc/nerva/pkg/plugins"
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
		canary     = "cpe:2.3:a:nodejs:node.js:28.0.0-v8-canary20261222824905bca7:*:*:*:*:*:*:*"
		longSuffix = "cpe:2.3:a:nodejs:node.js:24.24.0-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:*:*:*:*:*:*:*"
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
			name: "v8-canary version with interior hyphens arms the filter",
			in:   []string{testNodeWildcardCPE, canary},
			want: []string{canary},
		},
		{
			name: "32-byte suffix arms the filter",
			in:   []string{testNodeWildcardCPE, longSuffix},
			want: []string{longSuffix},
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

// The grammar's doc comment claims it is a strict subset of cpeVersionToken,
// because a matched version is interpolated into a CPE 2.3 version field. In
// the other direction, every version the grammar accepts must also arm the
// wildcard filter, or a narrowed nodejsVersionedCPERe would leave both CPEs on
// the service. The seeds run under plain "go test".
func FuzzNodeJSVersionIsCPESafe(f *testing.F) {
	for _, s := range []string{"24.24.0", "0.10.48", "28.0.0-v8-canary20261222824905bca7",
		"24.24.0-" + strings.Repeat("a", 32),
		"24.24.0-a+b", "-", "024.24.0", "24.0.0:*:*", "24.24.0\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if plugins.NodeJSVersionRegex.MatchString(s) && !cpeVersionToken.MatchString(s) {
			t.Fatalf("grammar accepts %q but the CPE version field rejects it", s)
		}
		if plugins.NodeJSVersionRegex.MatchString(s) &&
			!nodejsVersionedCPERe.MatchString("cpe:2.3:a:nodejs:node.js:"+s+":*:*:*:*:*:*:*") {
			t.Fatalf("grammar accepts %q but nodejsVersionedCPERe rejects its CPE", s)
		}
	})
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

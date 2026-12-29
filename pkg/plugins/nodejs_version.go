// Copyright 2026 Praetorian Security, Inc.
// Licensed under the Apache License, Version 2.0.
// See LICENSE for license information.

package plugins

import (
	"regexp"
	"strings"
)

// NodeJSVersionPattern is the single source of truth for the Node.js runtime
// version grammar: <major>.<minor>.<patch> with an optional pre-release or
// nightly/canary suffix. Unanchored and capturing, so callers compose it --
// pkg/plugins/services/http embeds it inside a full CPE pattern.
//
// Each component is a bounded run of digits with no leading zero, so
// "024.24.0" and an unbounded digit run are both rejected. The "-" sits last
// in the suffix class so it is a literal, not a range; it must stay there
// because nodejs.org's v8-canary dist index lists builds such as
// 28.0.0-v8-canary20261222824905bca7, whose suffix carries interior hyphens.
//
// Versions known to pass: 0.10.48, 23.0.0-pre, 22.0.0-rc.1,
// 23.0.0-nightly20240501abcdef1234 and 28.0.0-v8-canary20261222824905bca7.
// Versions deliberately rejected: anything with a leading zero component, a
// component over three digits, a suffix over 32 bytes, or any character
// outside the classes above.
//
// Deliberately a strict subset of cpeVersionToken (^[A-Za-z0-9._-]+$) in
// pkg/plugins/services/http: the matched text is interpolated into the
// version field of a CPE 2.3 identifier, so ':' and '*' must never appear.
// Do NOT widen the suffix class -- adding '+' in particular breaks the
// subset property, since cpeVersionToken rejects '+'.
//
// Four capture groups: major, minor, patch, suffix (suffix includes its
// leading '-' and is empty when absent). Callers index groups[4] for the
// suffix; adding or reordering a group breaks them.
//
// ANCHORING IS THE CONSUMER'S OBLIGATION. Because this pattern is unanchored
// and exported from a very widely imported package, every consumer MUST
// anchor it on both sides -- as NodeJSVersionRegex below and
// nodejsVersionedCPERe in pkg/plugins/services/http do. It must never be
// matched unanchored against response text: an unanchored match over
// attacker-controlled bytes will happily extract a well-formed version
// substring out of surrounding junk, which is a detection-forging primitive
// rather than a parse.
const NodeJSVersionPattern = `(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})(-[0-9A-Za-z.-]{1,32})?`

// NodeJSVersionRegex matches a bare, whole version string.
//
// Go's regexp is RE2: "$" means end of text, not end of line, so a trailing
// newline is rejected. Do not add (?m).
var NodeJSVersionRegex = regexp.MustCompile(`^` + NodeJSVersionPattern + `$`)

// NodeJSVersionMaxLen bounds a version candidate before any regex runs. The
// longest string the grammar accepts is 44 bytes (3+1+3+1+3 + '-' + 32), so
// this is pure defence-in-depth against an attacker-sized candidate.
const NodeJSVersionMaxLen = 48

// NormalizeNodeJSVersion strips one optional leading "v" and returns the
// version only if it is safe and well-formed; "" otherwise, which callers
// render as a wildcard CPE version.
//
// Order matters: the length check runs FIRST because the candidate is
// attacker-controlled and may be megabytes long -- neither ContainsAny nor
// the regex should ever see it.
func NormalizeNodeJSVersion(raw string) string {
	version := strings.TrimPrefix(raw, "v")
	if len(version) > NodeJSVersionMaxLen {
		return ""
	}
	// Redundant with the anchored regex below, but kept as an explicit CPE
	// metacharacter guard. This is the guard in fingerprinters/tgi.go:137
	// (":*?") plus a backslash -- deliberately one character stricter, so do
	// not read the two as identical.
	if strings.ContainsAny(version, `:*?\`) {
		return ""
	}
	if !NodeJSVersionRegex.MatchString(version) {
		return ""
	}
	return version
}

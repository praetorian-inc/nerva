// Copyright 2026 Praetorian Security, Inc.
// Licensed under the Apache License, Version 2.0.
// See LICENSE for license information.

package plugins

import (
	"regexp"
	"strings"
)

// nodeJSVersionPattern is the single source of truth for the Node.js version
// grammar. Four capture groups (major, minor, patch, suffix); callers index
// groups[4], so do not add or reorder one.
//
// '-' sits LAST in the suffix class so it is a literal, not a range, which
// v8-canary builds like 28.0.0-v8-canary20261222824905bca7 need. The grammar
// is a deliberate strict subset of cpeVersionToken (^[A-Za-z0-9._-]+$) in
// services/http because a match is interpolated into a CPE 2.3 version field;
// widening the class breaks that, '+' above all, which cpeVersionToken rejects.
//
// Unanchored on purpose; both anchored consumers live in this file. Anchoring
// is the consumer's obligation, so every future consumer MUST anchor it on
// both sides too: an unanchored match over attacker-controlled bytes will
// happily extract a well-formed version substring out of surrounding junk,
// which is a detection-forging primitive rather than a parse.
const nodeJSVersionPattern = `(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})(-[0-9A-Za-z.-]{1,32})?`

// NodeJSVersionRegex matches a bare, whole version. Go's RE2 "$" is end of
// text, not end of line, so a trailing newline is rejected; no (?m).
var NodeJSVersionRegex = regexp.MustCompile(`^` + nodeJSVersionPattern + `$`)

const (
	nodeJSCPEPrefix = "cpe:2.3:a:nodejs:node.js:"
	nodeJSCPESuffix = ":*:*:*:*:*:*:*"
)

// NodeJSCPE renders the CPE 2.3 identifier for a Node.js version; "" yields
// nerva's "version unknown" wildcard form.
func NodeJSCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return nodeJSCPEPrefix + version + nodeJSCPESuffix
}

// NodeJSWildcardCPE is the unversioned CPE wappalyzergo emits for Node.js.
// Const, not var: it is exported from the most widely imported package in the
// tree, so it stays immutable and usable in const context. Sharing the
// affixes is what keeps it from drifting from NodeJSCPE; TestNodeJSCPE pins
// NodeJSCPE("") == NodeJSWildcardCPE.
const NodeJSWildcardCPE = nodeJSCPEPrefix + "*" + nodeJSCPESuffix

// NodeJSVersionedCPERegex matches exactly what NodeJSCPE builds from a version
// NormalizeNodeJSVersion accepts; sharing affixes and grammar with the builder
// is what stops emitter and matcher drifting apart.
var NodeJSVersionedCPERegex = regexp.MustCompile(
	`^` + regexp.QuoteMeta(nodeJSCPEPrefix) + nodeJSVersionPattern + regexp.QuoteMeta(nodeJSCPESuffix) + `$`)

// nodeJSMaxVersionLen bounds a candidate before any regex runs; the grammar's
// longest accepted string is 44 bytes, so this is defence in depth.
const nodeJSMaxVersionLen = 48

// NormalizeNodeJSVersion strips one leading "v" and returns the version only
// if well-formed, "" otherwise. The length check runs FIRST because the
// candidate is attacker-controlled and may be megabytes long; ContainsAny is
// redundant with the anchored regex, kept as an explicit CPE metacharacter
// guard. It is fingerprinters/tgi.go:137's ContainsAny(version, ":*?") plus a
// backslash - deliberately one character stricter, not a typo in either.
func NormalizeNodeJSVersion(raw string) string {
	version := strings.TrimPrefix(raw, "v")
	if len(version) > nodeJSMaxVersionLen {
		return ""
	}
	if strings.ContainsAny(version, `:*?\`) {
		return ""
	}
	if !NodeJSVersionRegex.MatchString(version) {
		return ""
	}
	return version
}

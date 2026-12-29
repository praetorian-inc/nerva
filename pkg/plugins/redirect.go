// Copyright 2026 Praetorian Security, Inc.
// Licensed under the Apache License, Version 2.0.
// See LICENSE for license information.

package plugins

import (
	"net/url"
	"path"
	"strings"
)

// RedirectChangesPath reports whether a 3xx Location header moves the request
// for requestPath to a different path. Location is resolved against the request
// (relative, scheme-less "//host/path" and absolute forms), the decoded paths
// are cleaned of "." and ".." segments, and host, scheme, port, query string,
// fragment, letter case and a trailing slash are ignored. A redirect that repeats the
// requested path is generic server behavior (apex to www, IP to canonical host,
// TLS to plain HTTP, slash normalization), not product evidence. A Location
// that does not parse returns false: there is no proof the path changed.
func RedirectChangesPath(requestPath, location string) bool {
	ref, err := url.Parse(location)
	if err != nil {
		return false
	}
	resolved := (&url.URL{Path: requestPath}).ResolveReference(ref)
	return !strings.EqualFold(cleanRedirectPath(resolved.Path), cleanRedirectPath(requestPath))
}

// cleanRedirectPath canonicalizes a decoded URL path for comparison. An empty
// path is the root (RFC 3986 section 6.2.3), and path.Clean drops "." and ".."
// segments and a trailing slash.
func cleanRedirectPath(p string) string {
	if p == "" {
		p = "/"
	}
	return path.Clean(p)
}

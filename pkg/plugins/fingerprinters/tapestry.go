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

/*
Package fingerprinters provides HTTP fingerprinting for Apache Tapestry.

# Detection Strategy

Tapestry is a Java web framework, so the pages it serves belong to custom
applications. Many remove the generator tag, so markup that the framework itself
writes is used as well. Markers are tried in this order:

 1. The generator tag: "Tapestry Application Framework, version 3.0.4" (3.x and
    4.x) or "Apache Tapestry Framework (version 5.4.1)" (5.x).
 2. A 4.x form: the hidden fields formids, submitmode and submitname. 4.1 adds
    seedids, which 4.0 does not write.
 3. A 3.x form: a hidden "service" field that joins the service and its context
    with slashes, such as "direct/1/Home/loginForm", and the hidden field Form<n>,
    where <n> is a hexadecimal action id. 4.x sends the context as separate fields.
 4. A 3.x link: "?service=direct/<0|1>/<page>/<component>". The page name is there
    twice when the component belongs to another page.
 5. The generator tag without a usable version.

The markers are looked for on the root page and at /app, the default servlet mapping.
If neither shows any, up to two paths ending in /app that the root response points to
are tried, such as /portal/app. A redirect, by header or by meta tag, to a directory
such as /portal/ also counts as pointing to /portal/app.

Only HTML elements are examined, so scripts, comments and prose cannot match. Every
status code is accepted because Tapestry's exception page carries the same markup.

# Version Extraction

The generator tag gives the full version. A suffix is dropped: the 4.1.6 release
calls itself "4.1.6-SNAPSHOT". Forms and links give only the major version.

# What We Do NOT Detect

  - PaperCut, which is built on Tapestry and has its own fingerprinter.
  - Pages with neither a generator tag nor a Tapestry form or 3.x direct link.
  - 5.x applications without the generator tag.
  - Applications at a path other than / or /app that the root response does not point
    to, or whose servlet is not mapped to "app".

# Active Probe Safety

One GET of /app and at most two more of linked paths, always on the scanned host and
port. A link's query is dropped, so the "sp" parameter, which 3.x and 4.x deserialize
(CVE-2022-46366 and CVE-2020-17531), is never sent. Redirects are not followed.

# CPE

	cpe:2.3:a:apache:tapestry:{version}:*:*:*:*:*:*:*
*/
package fingerprinters

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

const (
	tapestryTechnology  = "apache-tapestry"
	tapestryAppPath     = "/app"
	tapestryMaxBodySize = 1 << 20
)

var (
	tapestryGeneratorRegex = regexp.MustCompile(`^(?:Tapestry Application Framework, version|Apache Tapestry Framework \(version)(?: ([^)]*)\)?)?$`)

	// tapestryVersionRegex captures only digits and dots, so a match is safe in a CPE.
	tapestryVersionRegex = regexp.MustCompile(`^([0-9]{1,3}(?:\.[0-9]{1,3}){1,3})(?:-[A-Za-z0-9.-]{1,20})?$`)

	tapestry3ServiceRegex  = regexp.MustCompile(`^(?:direct/[01](?:/[^/]+){2,3}|action/[01](?:/[^/]+){3,4})$`)
	tapestry3FormNameRegex = regexp.MustCompile(`^Form[0-9a-f]{1,8}$`)
	tapestry3LinkRegex     = regexp.MustCompile(`\?service=direct/[01](?:/[^/?&#\s]+){2,3}(?:[&#]|$)`)

	tapestryRefreshRegex = regexp.MustCompile(`(?i)^[^;,]*[;,]\s*url\s*=\s*["']?([^"']+)`)

	// tapestryPathRegex allows no escapes or empty segments, so a linked path is
	// requested exactly as it was checked.
	tapestryPathRegex = regexp.MustCompile(`^(?:/[A-Za-z0-9._~-]{1,64}){1,8}$`)
)

// TapestryFingerprinter detects Apache Tapestry on the root page.
type TapestryFingerprinter struct{}

// TapestryAppFingerprinter detects Apache Tapestry at its default servlet mapping.
type TapestryAppFingerprinter struct{ TapestryFingerprinter }

func init() {
	Register(&TapestryFingerprinter{})
	Register(&TapestryAppFingerprinter{})
}

func (f *TapestryFingerprinter) Name() string { return "tapestry" }

func (f *TapestryAppFingerprinter) Name() string { return "tapestry_app" }

func (f *TapestryAppFingerprinter) ProbeEndpoint() string { return tapestryAppPath }

func (f *TapestryAppFingerprinter) ProbeAccept() string { return "text/html" }

func (f *TapestryAppFingerprinter) Technology() string { return tapestryTechnology }

// LinkedPaths returns the paths ending in /app that the root response points to:
// redirects first, then meta refreshes, then links.
func (f *TapestryAppFingerprinter) LinkedPaths(resp *http.Response, body []byte) []string {
	if resp == nil {
		return nil
	}
	var redirects, links []string
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		redirects = append(redirects, resp.Header.Get("Location"))
	}
	if f.Match(resp) {
		forEachTapestryElement(body, func(element string, attrs map[string]string) {
			switch element {
			case "meta":
				if m := tapestryRefreshRegex.FindStringSubmatch(attrs["content"]); m != nil && strings.EqualFold(attrs["http-equiv"], "refresh") {
					redirects = append(redirects, m[1])
				}
			case "a", "form", "frame", "iframe", "link", "script":
				links = append(links, attrs["href"], attrs["action"], attrs["src"])
			}
		})
	}

	var paths []string
	seen := map[string]bool{"": true, tapestryAppPath: true}
	for i, ref := range append(redirects, links...) {
		path := tapestryLinkedPath(resp.Request, ref, i < len(redirects))
		if !seen[path] {
			seen[path] = true
			paths = append(paths, path)
		}
	}
	return paths
}

func (f *TapestryFingerprinter) Match(resp *http.Response) bool {
	return resp != nil && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
}

func (f *TapestryFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || isPaperCutPage(body) {
		return nil, nil
	}

	markers := &tapestryMarkers{}
	forEachTapestryElement(body, markers.addElement)
	version, marker := markers.identify()
	if marker == "" {
		return nil, nil
	}

	cpeVersion := version
	if cpeVersion == "" {
		cpeVersion = "*"
	}
	return &FingerprintResult{
		Technology: tapestryTechnology,
		Version:    version,
		CPEs:       []string{fmt.Sprintf("cpe:2.3:a:apache:tapestry:%s:*:*:*:*:*:*:*", cpeVersion)},
		Metadata: map[string]any{
			"vendor":  "Apache",
			"product": "Tapestry",
			"marker":  marker,
		},
	}, nil
}

type tapestryMarkers struct {
	generator        bool
	generatorVersion string
	formIDs          bool
	submitMode       bool
	submitName       bool
	v3Service        bool
	v3FormName       bool
	v3Link           bool
}

// identify returns the version and the marker that proved it, best marker first.
func (m *tapestryMarkers) identify() (version, marker string) {
	switch {
	case m.generatorVersion != "":
		return m.generatorVersion, "generator"
	case m.formIDs && m.submitMode && m.submitName:
		return "4", "form"
	case m.v3Service && m.v3FormName:
		return "3", "form"
	case m.v3Link:
		return "3", "link"
	case m.generator:
		return "", "generator"
	}
	return "", ""
}

func (m *tapestryMarkers) addElement(element string, attrs map[string]string) {
	if tapestry3LinkRegex.MatchString(attrs["href"]) || tapestry3LinkRegex.MatchString(attrs["action"]) {
		m.v3Link = true
	}
	switch {
	case element == "meta" && strings.EqualFold(attrs["name"], "generator"):
		m.addGenerator(attrs["content"])
	case element == "input" && strings.EqualFold(attrs["type"], "hidden"):
		m.addHiddenField(attrs["name"], attrs["value"])
	}
}

func (m *tapestryMarkers) addGenerator(content string) {
	match := tapestryGeneratorRegex.FindStringSubmatch(strings.TrimSpace(content))
	if match == nil {
		return
	}
	m.generator = true
	if version := tapestryVersionRegex.FindStringSubmatch(match[1]); version != nil {
		m.generatorVersion = version[1]
	}
}

func (m *tapestryMarkers) addHiddenField(name, value string) {
	switch name {
	case "formids":
		m.formIDs = true
	case "submitmode":
		m.submitMode = true
	case "submitname":
		m.submitName = true
	case "service":
		m.v3Service = m.v3Service || tapestry3ServiceRegex.MatchString(value)
	default:
		m.v3FormName = m.v3FormName || tapestry3FormNameRegex.MatchString(name)
	}
}

// tapestryLinkedPath returns the servlet path that ref points to on the scanned host, or
// "" if there is none. A redirect to a directory points to the servlet inside it.
func tapestryLinkedPath(root *http.Request, ref string, isRedirect bool) string {
	target, err := url.Parse(strings.TrimSpace(ref))
	if err != nil || strings.Contains(target.Path, "..") {
		return ""
	}
	if target.IsAbs() || target.Host != "" {
		if root == nil || root.URL == nil || !isTapestryScanTarget(root, root.URL.ResolveReference(target)) {
			return ""
		}
	}

	path := (&url.URL{Path: "/"}).ResolveReference(&url.URL{Path: target.Path, RawPath: target.RawPath}).EscapedPath()
	if i := strings.LastIndexByte(path, '/'); strings.Contains(path[i:], ";") {
		path = path[:i+strings.IndexByte(path[i:], ';')]
	}
	if isRedirect && !strings.HasSuffix(path, tapestryAppPath) && !strings.Contains(path[strings.LastIndexByte(path, '/'):], ".") {
		path = strings.TrimSuffix(path, "/") + tapestryAppPath
	}
	if !strings.HasSuffix(path, tapestryAppPath) || !tapestryPathRegex.MatchString(path) {
		return ""
	}
	return path
}

// isTapestryScanTarget reports whether target has the scheme and port of the root request
// and either its address or its Host header, which differ when a scan pins an address.
func isTapestryScanTarget(root *http.Request, target *url.URL) bool {
	port := func(u *url.URL) string {
		if u.Port() == "" && u.Scheme == "https" {
			return "443"
		}
		if u.Port() == "" {
			return "80"
		}
		return u.Port()
	}
	pinned := &url.URL{Host: root.Host}
	return target.Scheme == root.URL.Scheme && port(target) == port(root.URL) &&
		(strings.EqualFold(target.Hostname(), root.URL.Hostname()) || strings.EqualFold(target.Hostname(), pinned.Hostname()))
}

func forEachTapestryElement(body []byte, visit func(element string, attrs map[string]string)) {
	tokenizer := html.NewTokenizer(bytes.NewReader(body[:min(len(body), tapestryMaxBodySize)]))
	for {
		switch tokenizer.Next() {
		case html.ErrorToken:
			return
		case html.StartTagToken, html.SelfClosingTagToken:
			token := tokenizer.Token()
			attrs := make(map[string]string, len(token.Attr))
			for _, attr := range token.Attr {
				attrs[attr.Key] = attr.Val
			}
			visit(token.Data, attrs)
		}
	}
}

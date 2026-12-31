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
Package fingerprinters provides HTTP fingerprinting for Apache Tomcat.

# Detection Strategy

Apache Tomcat is an open-source Java Servlet container. Exposed instances
represent a security concern due to:
  - Manager application with deployment capabilities
  - Potential remote code execution via WAR deployment
  - Default credentials on manager/admin applications
  - Known CVEs in older versions

TomcatFingerprinter is passive and matches only on the Server header. The other two
signals add detail (see Active Probes for servers without that header):
  - Server header: "Apache Tomcat/X.Y.Z" or "Apache-Coyote/X.Y"
  - X-Powered-By header: "Servlet/X.Y JSP/X.Y"
  - Home page body: Contains "Apache Tomcat/X.Y.Z"

# Server Header Patterns

Tomcat exposes version information through multiple headers:

	Server: Apache Tomcat/9.0.98
	Server: Apache-Coyote/1.1 (Coyote is Tomcat's HTTP connector)
	X-Powered-By: Servlet/4.0 JSP/2.3

Error pages also leak version information:

	<h3>Apache Tomcat/9.0.98</h3>

# Active Probes

Tomcat stopped sending a Server header early in 8.5, so three probes read the version from
the footer that ends its default error page. They can also add the version of older
releases, which match TomcatFingerprinter, when the home page does not show it.

TomcatErrorPageFingerprinter requests /[?a=[. The illegal "[" is in the path because
early 8.5 and 9.0 releases accept it in a query, and in the query because Apache httpd
re-encodes the path. Recent releases reject it in the connector with a 400 before any
application runs, so a custom 404 page does not hide the version. Early 8.5 and 9.0
releases answer 404, where it does. The probe also works through nginx, Apache httpd and
HAProxy.

TomcatManagerFingerprinter requests /manager/html. If the manager is not deployed, the
404 shows the version. If it is deployed, its 401 page, or the 403 page remote clients get
by default, identifies Tomcat without a version.

TomcatNotFoundFingerprinter requests an ordinary page that does not exist. The 404 shows
the version even if the manager is deployed, also on 7.0.109 and 8.5.31 to 8.5.38, which
answer /[?a=[ with an empty 400. A custom 404 page hides it. WAFs that block the other
probes let this one through: OWASP CRS blocks /[?a=[ at paranoia level 4, and CRS 4 blocks
the reply of recent releases at every level because it contains a stack trace. NAXSI's core
rules block the brackets, and its optional rules block /manager/html.

If the error page hides the version, or has content after the footer, its opening markup
and style identify Tomcat without a version.

Not detected:
  - The version of 7.0.109 (still identified by its Server header) and 8.5.31 to 8.5.38
    behind a custom 404 page.
  - The version of servers with a custom 404 page and a WAF that blocks /[?a=[.
  - The version when content follows the footer.
  - Early 8.5 releases and early 9.0 milestones that hide the version, because JBoss Web and
    GlassFish share their older error page template.
  - Servers that hide the version and use a custom 404 page, if the manager is not deployed
    and the release does not answer /[?a=[ with a default error page, such as 8.5.35.

Probe safety: three GETs without credentials. /[?a=[ is sent last because Tomcat closes
the connection.

# Version to Servlet Mapping

Different Tomcat versions support different Servlet specifications:
  - Tomcat 11.x: Servlet 6.0, JSP 3.1
  - Tomcat 10.x: Servlet 5.0, JSP 3.0
  - Tomcat 9.x:  Servlet 4.0, JSP 2.3
  - Tomcat 8.x:  Servlet 3.1, JSP 2.3
  - Tomcat 7.x:  Servlet 3.0, JSP 2.2

# Port Configuration

Tomcat typically runs on:
  - 8080: Default HTTP port
  - 8443: Default HTTPS port
  - 443:  HTTPS in production

# Example Usage

	fp := &TomcatFingerprinter{}
	if fp.Match(resp) {
		result, err := fp.Fingerprint(resp, body)
		if err == nil && result != nil {
			fmt.Printf("Detected: %s version %s\n", result.Technology, result.Version)
		}
	}
*/
package fingerprinters

import (
	"bytes"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

const (
	TomcatTechnology = "tomcat"

	TomcatCPEPrefix   = "cpe:2.3:a:apache:tomcat:"
	TomcatWildcardCPE = TomcatCPEPrefix + "*:*:*:*:*:*:*:*"

	// tomcatRelease matches "9.0.98", "9.0.0.M27", "11.0.0-M20" and "8.0.0-RC1", using
	// only characters that are safe in a CPE.
	tomcatRelease = `\d{1,3}(?:\.\d{1,3}){2}(?:[.-](?:M|RC)\d{1,3})?`

	// tomcatManagerMarker is on the manager's own 401 and 403 pages.
	tomcatManagerMarker = "<tt>conf/tomcat-users.xml</tt>"
)

// TomcatFingerprinter detects Apache Tomcat instances via headers and body
type TomcatFingerprinter struct{}

// tomcatVersionRegex extracts version from "Apache Tomcat/X.Y.Z" format
var tomcatVersionRegex = regexp.MustCompile(`Apache Tomcat/(` + tomcatRelease + `)\b`)

// coyoteVersionRegex extracts version from "Apache-Coyote/X.Y" format
var coyoteVersionRegex = regexp.MustCompile(`Apache-Coyote/(\d+\.\d+)`)

// servletVersionRegex extracts Servlet version from X-Powered-By header
var servletVersionRegex = regexp.MustCompile(`Servlet/(\d+\.\d+)`)

// jspVersionRegex extracts JSP version from X-Powered-By header
var jspVersionRegex = regexp.MustCompile(`JSP/(\d+\.\d+)`)

// tomcatErrorPageRegex is anchored to the end of the body so a page that only mentions
// Tomcat cannot match. It captures the version and, from a suffix such as "(Ubuntu)",
// the distribution. Any other suffix, such as TomEE's "(8.0.16)" or Red Hat's
// ".redhat-00003", is ignored.
var tomcatErrorPageRegex = regexp.MustCompile(`<h3>Apache Tomcat(?: \(TomEE\))?/(` + tomcatRelease + `)(?:[.-][A-Za-z][\w.-]{0,31})?(?: \((?:([A-Za-z][\w .-]{0,31})|[^<>]*)\))?</h3></body></html>\s*$`)

// tomcatErrorPageOpeningRegex matches the start of the default error page, which stays the
// same when the version is hidden. JBoss Web and GlassFish pages do not match: they open
// with "<html><head>" or an XHTML doctype, and have "<!--" in the style.
var tomcatErrorPageOpeningRegex = regexp.MustCompile(`^<!doctype html><html lang="[\w-]+"><head><title>[^<]{0,256}</title><style type="text/css">(?:h1|body) \{font-family:Tahoma,Arial,sans-serif;[^<]*background-color:#525D76;`)

// tomcatErrorPageProbe holds what the probes for the default error page share.
type tomcatErrorPageProbe struct{}

// TomcatErrorPageFingerprinter detects Apache Tomcat from its reply to an illegal request
type TomcatErrorPageFingerprinter struct{ tomcatErrorPageProbe }

// TomcatManagerFingerprinter detects Apache Tomcat from the path of its manager application
type TomcatManagerFingerprinter struct{ tomcatErrorPageProbe }

// TomcatNotFoundFingerprinter detects Apache Tomcat from its default 404 page
type TomcatNotFoundFingerprinter struct{ tomcatErrorPageProbe }

func init() {
	Register(&TomcatFingerprinter{})
	Register(&TomcatErrorPageFingerprinter{})
	Register(&TomcatManagerFingerprinter{})
	Register(&TomcatNotFoundFingerprinter{})
}

func (f *TomcatFingerprinter) Name() string {
	return "tomcat"
}

func (f *TomcatFingerprinter) ProbeEndpoint() string {
	// Use default "/" endpoint - Tomcat leaks info on default page and error responses
	return ""
}

func (f *TomcatFingerprinter) Match(resp *http.Response) bool {
	server := resp.Header.Get("Server")

	// Check for Apache-Coyote (Tomcat's HTTP connector)
	if strings.Contains(server, "Apache-Coyote") {
		return true
	}

	// Check for Apache Tomcat
	if strings.Contains(server, "Apache Tomcat") {
		return true
	}

	return false
}

func (f *TomcatFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	server := resp.Header.Get("Server")
	xPoweredBy := resp.Header.Get("X-Powered-By")
	bodyStr := string(body)

	var version string
	var coyoteVersion string
	var servletVersion string
	var jspVersion string

	// Extract Tomcat version from Server header
	if matches := tomcatVersionRegex.FindStringSubmatch(server); len(matches) > 1 {
		version = matches[1]
	}

	// Extract Tomcat version from error page body if not found in header
	if version == "" {
		if matches := tomcatVersionRegex.FindStringSubmatch(bodyStr); len(matches) > 1 {
			version = matches[1]
		}
	}

	// Extract Coyote version from Server header
	if matches := coyoteVersionRegex.FindStringSubmatch(server); len(matches) > 1 {
		coyoteVersion = matches[1]
	}

	// Extract Servlet version from X-Powered-By header
	if matches := servletVersionRegex.FindStringSubmatch(xPoweredBy); len(matches) > 1 {
		servletVersion = matches[1]
	}

	// Extract JSP version from X-Powered-By header
	if matches := jspVersionRegex.FindStringSubmatch(xPoweredBy); len(matches) > 1 {
		jspVersion = matches[1]
	}

	// Return nil if we have no identification information at all
	// Coyote, Servlet, or JSP versions are all sufficient signals for Tomcat
	if version == "" && coyoteVersion == "" && servletVersion == "" && jspVersion == "" {
		return nil, nil
	}

	// Build metadata
	metadata := make(map[string]any)
	if coyoteVersion != "" {
		metadata["coyote_version"] = coyoteVersion
	}
	if servletVersion != "" {
		metadata["servlet_version"] = servletVersion
	}
	if jspVersion != "" {
		metadata["jsp_version"] = jspVersion
	}

	// Build CPE only if we have a Tomcat version
	var cpes []string
	if version != "" {
		cpes = []string{buildTomcatCPE(version)}
	}

	return &FingerprintResult{
		Technology: TomcatTechnology,
		Version:    version,
		CPEs:       cpes,
		Metadata:   metadata,
	}, nil
}

func (tomcatErrorPageProbe) ProbeAccept() string { return "text/html" }

func (tomcatErrorPageProbe) Match(resp *http.Response) bool {
	if resp == nil || resp.StatusCode < http.StatusBadRequest {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "text/html")
}

func (tomcatErrorPageProbe) Fingerprint(_ *http.Response, body []byte) (*FingerprintResult, error) {
	return parseTomcatErrorPage(body), nil
}

func (f *TomcatErrorPageFingerprinter) Name() string { return "tomcat-error-page" }

func (f *TomcatErrorPageFingerprinter) ProbeEndpoint() string { return "/[?a=[" }

func (f *TomcatErrorPageFingerprinter) ProbeClosesConnection() {}

func (f *TomcatManagerFingerprinter) Name() string { return "tomcat-manager" }

func (f *TomcatManagerFingerprinter) ProbeEndpoint() string { return "/manager/html" }

func (f *TomcatManagerFingerprinter) Fingerprint(_ *http.Response, body []byte) (*FingerprintResult, error) {
	if result := parseTomcatErrorPage(body); result != nil {
		return result, nil
	}
	if bytes.Contains(body, []byte(tomcatManagerMarker)) {
		return versionlessTomcatResult(), nil
	}
	return nil, nil
}

func (f *TomcatNotFoundFingerprinter) Name() string { return "tomcat-not-found" }

func (f *TomcatNotFoundFingerprinter) ProbeEndpoint() string { return nonexistentPath }

func versionlessTomcatResult() *FingerprintResult {
	return &FingerprintResult{
		Technology: TomcatTechnology,
		CPEs:       []string{TomcatWildcardCPE},
	}
}

// parseTomcatErrorPage returns nil if the body is not a recognized Tomcat error page. A
// Tomcat-based server with its own name in the footer is reported as Tomcat without a version.
func parseTomcatErrorPage(body []byte) *FingerprintResult {
	m := tomcatErrorPageRegex.FindSubmatch(body)
	if m == nil {
		if tomcatErrorPageOpeningRegex.Match(body) {
			return versionlessTomcatResult()
		}
		return nil
	}
	version := string(m[1])
	result := &FingerprintResult{
		Technology: TomcatTechnology,
		Version:    version,
		CPEs:       []string{buildTomcatCPE(version)},
	}
	if len(m[2]) > 0 {
		result.Metadata = map[string]any{"distribution": string(m[2])}
	}
	return result
}

// buildTomcatCPE puts a pre-release suffix in the CPE update field, as NVD does:
// "9.0.0.M27" becomes 9.0.0:milestone27 and "11.0.0-M20" becomes 11.0.0:milestone20.
func buildTomcatCPE(version string) string {
	update := "*"
	if i := strings.IndexAny(version, "MR"); i > 0 {
		update = strings.NewReplacer("M", "milestone", "RC", "rc").Replace(version[i:])
		version = version[:i-1]
	}
	return fmt.Sprintf("%s%s:%s:*:*:*:*:*:*", TomcatCPEPrefix, version, update)
}

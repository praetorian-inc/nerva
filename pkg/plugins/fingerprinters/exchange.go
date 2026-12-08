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
Package fingerprinters provides HTTP fingerprinting for Microsoft Exchange Server (OWA/EWS).

# Detection Strategy

Microsoft Exchange Server is a mail server and collaboration platform. Exposed instances
represent a security concern due to:
  - Outlook Web Access (OWA) with email and calendar access
  - Exchange Web Services (EWS) API exposure
  - Authentication bypass vulnerabilities (ProxyLogon, ProxyShell)
  - Server-Side Request Forgery (SSRF) attack surface
  - Often exposed without MFA

Detection uses active probing:
  - Active: Query /owa/auth/logon.aspx. The /owa/ directory itself returns 404
    on OWA-only deployments that do not publish it, so the logon page is the
    reliable probe path.
  - Response headers may contain X-OWA-Version or X-FEServer
  - The logon page references versioned asset paths such as
    /owa/auth/15.1.1979/themes/resources/favicon.ico (Exchange 2013 and later)
    or /owa/14.3.123.4/themes/resources/favicon.ico (Exchange 2010). When
    X-OWA-Version is suppressed, that build is the version used for the CPE.

Exchange evidence is the X-OWA-Version or X-FEServer header, or a 200 logon
page body containing a versioned OWA asset path or OWA-specific logon markup.
The body is consulted only on a 200 response. A Location header is not
evidence: the probe path itself contains "/owa/" and redirects are not
followed, so a generic IIS HTTP->HTTPS or customErrors redirect would echo it.
The Server and X-AspNet-Version headers are recorded as metadata but are not
evidence: IIS and ASP.NET send them on any response, including 404s for paths
that do not exist.

# Response Headers

Exchange OWA responses include identifying headers:
  - X-OWA-Version: 15.2.1544.11 (OWA build version)
  - X-FEServer: MAIL-SRV01 (Frontend server hostname - recon value)
  - Server: Microsoft-IIS/10.0 (IIS version; metadata only, not evidence)
  - X-AspNet-Version: 4.0.30319 (ASP.NET version; metadata only, not evidence)

# Version Mapping

OWA version to Exchange version mapping:
  - 15.2.x → Exchange Server 2019
  - 15.1.x → Exchange Server 2016
  - 15.0.x → Exchange Server 2013
  - 14.x → Exchange Server 2010
  - 8.x → Exchange Server 2007

# Port Configuration

Exchange typically runs on:
  - 443:  HTTPS (default for OWA)
  - 80:   HTTP (often redirects to HTTPS)

# Example Usage

	fp := &ExchangeFingerprinter{}
	if fp.Match(resp) {
		result, err := fp.Fingerprint(resp, body)
		if err == nil && result != nil {
			fmt.Printf("Detected: %s version %s\n", result.Technology, result.Version)
		}
	}
*/
package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// ExchangeFingerprinter detects Microsoft Exchange Server via OWA/EWS
type ExchangeFingerprinter struct{}

// exchangeVersionRegex validates Exchange version format
// Accepts: 15.2.1544.11 (standard), 15.2.1544.10 (patch)
var exchangeVersionRegex = regexp.MustCompile(`^\d+\.\d+\.\d+(\.\d+)?$`)

// exchangeOwaBuildPattern extracts the OWA build from the versioned asset paths
// the logon page references. Exchange 2013 and later use an auth/ segment;
// Exchange 2010 does not:
//
//	/owa/auth/15.1.1979/themes/resources/favicon.ico
//	/owa/14.3.123.4/themes/resources/favicon.ico
//
// Deployments that suppress X-OWA-Version still emit these paths, so the logon
// page is the version oracle when the response headers are silent.
var exchangeOwaBuildPattern = regexp.MustCompile(`(?i)/owa/(?:auth/)?(\d+\.\d+\.\d+(?:\.\d+)?)/`)

// exchangeOwaLogonMarkers recognises OWA logon markup when the versioned asset
// paths are absent (a custom or theme-stripped logon page). Each alternative is
// OWA-specific: the logon form posts to /owa/auth.owa, and owalgn, "Outlook Web
// App" and "Exchange logon" are OWA strings. A generic form id such as
// logonForm is deliberately excluded because any IIS app's login page can use it.
var exchangeOwaLogonMarkers = regexp.MustCompile(`(?i)/owa/auth\.owa|owalgn|outlook web app|exchange logon`)

func init() {
	Register(&ExchangeFingerprinter{})
}

func (f *ExchangeFingerprinter) Name() string {
	return "exchange"
}

func (f *ExchangeFingerprinter) ProbeEndpoint() string {
	return "/owa/auth/logon.aspx"
}

// ProbeAccept requests HTML so the logon page is served instead of a response
// negotiated for the default Accept: application/json.
func (f *ExchangeFingerprinter) ProbeAccept() string { return "text/html" }

func (f *ExchangeFingerprinter) Match(resp *http.Response) bool {
	if resp == nil {
		return false
	}

	// Check for Exchange-specific headers (most reliable indicators)
	if resp.Header.Get("X-OWA-Version") != "" {
		return true
	}
	if resp.Header.Get("X-FEServer") != "" {
		return true
	}

	// The logon page often carries no Exchange-specific headers at all
	// (X-OWA-Version is frequently absent on /owa/auth/logon.aspx). Accept any
	// 200 HTML page here so Fingerprint can inspect the body for the versioned
	// asset paths or OWA logon markup; a non-Exchange page returns nil there.
	// The Server header is not required: a reverse proxy may strip it.
	if resp.StatusCode == http.StatusOK {
		contentType := strings.ToLower(resp.Header.Get("Content-Type"))
		return contentType == "" || strings.Contains(contentType, "text/html")
	}

	return false
}

func (f *ExchangeFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp == nil {
		return nil, nil
	}

	// Build metadata first (available regardless of version presence)
	metadata := map[string]any{}

	// Extract FE Server (internal hostname - valuable for recon)
	if feServer := resp.Header.Get("X-FEServer"); feServer != "" {
		metadata["fe_server"] = feServer
	}

	// Extract IIS version
	if serverHeader := resp.Header.Get("Server"); serverHeader != "" {
		metadata["iis_version"] = serverHeader
	}

	// Extract ASP.NET version (metadata only; not Exchange evidence)
	if aspNetVersion := resp.Header.Get("X-AspNet-Version"); aspNetVersion != "" {
		metadata["aspnet_version"] = aspNetVersion
	}

	// X-OWA-Version and X-FEServer are the only header evidence. Server and
	// X-AspNet-Version are not: IIS and ASP.NET send them on any response,
	// including a 404 for a path that does not exist. Location is not either:
	// the probe path contains /owa/ and redirects are not followed, so a
	// generic HTTP->HTTPS or customErrors redirect would echo it back.
	owaVersion := resp.Header.Get("X-OWA-Version")
	evidenced := owaVersion != "" || resp.Header.Get("X-FEServer") != ""
	versionSource := "header"

	// Validate the header version to prevent CPE injection. An invalid value
	// still leaves the header as evidence, but the version is dropped.
	if owaVersion != "" && !exchangeVersionRegex.MatchString(owaVersion) {
		owaVersion = ""
		versionSource = ""
	}

	// The body is only meaningful on a 200: error pages are not the logon
	// page and must not supply evidence or a version.
	bodyUsable := resp.StatusCode == http.StatusOK

	// Fall back to the versioned asset paths the logon page references. This is
	// the only version oracle on deployments that suppress X-OWA-Version.
	if owaVersion == "" && bodyUsable {
		if match := exchangeOwaBuildPattern.FindSubmatch(body); match != nil &&
			exchangeVersionRegex.Match(match[1]) {
			owaVersion = string(match[1])
			versionSource = "logon_page"
			evidenced = true
		}
	}

	// A theme-stripped logon page may reference no versioned paths; recognise
	// its markup so detection still succeeds, just without a version.
	// No version is available on this path, so version_source is not set;
	// detection_method records how Exchange was detected instead.
	if owaVersion == "" && !evidenced && bodyUsable && exchangeOwaLogonMarkers.Match(body) {
		evidenced = true
		metadata["detection_method"] = "logon_markers"
	}

	if !evidenced {
		// Match was a header-only pre-filter (e.g. a plain IIS page answering
		// the logon path). Not Exchange.
		return nil, nil
	}

	if owaVersion != "" {
		metadata["version_source"] = versionSource
		if exchangeEdition := mapExchangeEdition(owaVersion); exchangeEdition != "" {
			metadata["exchange_edition"] = exchangeEdition
		}
	}

	return &FingerprintResult{
		Technology: "exchange_server",
		Version:    owaVersion,
		CPEs:       []string{buildExchangeCPE(owaVersion)},
		Metadata:   metadata,
	}, nil
}

func buildExchangeCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:microsoft:exchange_server:%s:*:*:*:*:*:*:*", version)
}

func mapExchangeEdition(owaVersion string) string {
	// OWA version format: major.minor.build.revision
	// Extract major.minor (e.g., "15.2" from "15.2.1544.11")
	parts := strings.Split(owaVersion, ".")
	if len(parts) < 2 {
		return ""
	}

	majorMinor := parts[0] + "." + parts[1]

	switch majorMinor {
	case "15.2":
		return "Exchange Server 2019"
	case "15.1":
		return "Exchange Server 2016"
	case "15.0":
		return "Exchange Server 2013"
	case "14.0", "14.1", "14.2", "14.3":
		return "Exchange Server 2010"
	case "8.0", "8.1", "8.2", "8.3":
		return "Exchange Server 2007"
	default:
		return ""
	}
}

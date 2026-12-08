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

Exchange evidence is X-OWA-Version, X-FEServer, or an IIS Server header with a
Location containing "/owa/". The response body (versioned asset paths and logon
markup) is consulted only on a 200 response. X-AspNet-Version is recorded as
metadata but is not evidence: ASP.NET sends it on any IIS response, including
404s for paths that do not exist.

# Response Headers

Exchange OWA responses include identifying headers:
  - X-OWA-Version: 15.2.1544.11 (OWA build version)
  - X-FEServer: MAIL-SRV01 (Frontend server hostname - recon value)
  - Server: Microsoft-IIS/10.0 (logon page or /owa/ redirect)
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
// paths are absent (a custom or theme-stripped logon page).
var exchangeOwaLogonMarkers = regexp.MustCompile(`(?i)id=["']?logonform|owalgn|outlook web app|exchange logon`)

func init() {
	Register(&ExchangeFingerprinter{})
}

func (f *ExchangeFingerprinter) Name() string {
	return "exchange"
}

func (f *ExchangeFingerprinter) ProbeEndpoint() string {
	return "/owa/auth/logon.aspx"
}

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

	serverHeader := resp.Header.Get("Server")
	locationHeader := resp.Header.Get("Location")

	// Check for IIS Server header combined with an /owa/ redirect
	if strings.Contains(serverHeader, "Microsoft-IIS") && strings.Contains(locationHeader, "/owa/") {
		return true
	}

	// The logon page often carries no Exchange-specific headers at all
	// (X-OWA-Version is frequently absent on /owa/auth/logon.aspx). Accept an
	// IIS-served HTML page here so Fingerprint can inspect the body for the
	// versioned asset paths; a non-Exchange IIS page returns nil there.
	if resp.StatusCode == http.StatusOK && strings.Contains(serverHeader, "Microsoft-IIS") {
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

	// Exchange-specific headers and the IIS /owa/ redirect are the header
	// evidence. X-AspNet-Version is not: ASP.NET sends it on any IIS
	// response, including a 404 for a path that does not exist.
	owaVersion := resp.Header.Get("X-OWA-Version")
	serverHeader := resp.Header.Get("Server")
	locationHeader := resp.Header.Get("Location")
	evidenced := owaVersion != "" ||
		resp.Header.Get("X-FEServer") != "" ||
		(strings.Contains(serverHeader, "Microsoft-IIS") && strings.Contains(locationHeader, "/owa/"))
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
	if owaVersion == "" && !evidenced && bodyUsable && exchangeOwaLogonMarkers.Match(body) {
		evidenced = true
		versionSource = "logon_markers"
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

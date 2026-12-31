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

package ftp

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"regexp"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	utils "github.com/praetorian-inc/nerva/pkg/plugins/pluginutils"
)

// FTP protocol constants
const (
	FTP                  = "ftp"
	DefaultFTPPort       = 21
	FTPWelcomeResponseRe = `^220[- ]` // FTP 220 response code (service ready)
)

const maxFTPReply = 1 << 16 // 64 KiB bound on a multiline FTP reply

// FTP keyword whitelist pattern - matches FTP, FTPD, "FTP server", "FTP service", or "FileZilla" (case-insensitive)
// This is the core of the whitelist approach to prevent SMTP false positives (PR #44 fix)
var ftpKeywordPattern = regexp.MustCompile(`(?i)(ftpd?|ftp\s+(server|service)|filezilla)`)

// ftpWelcomePattern matches FTP 220 welcome responses
var ftpWelcomePattern = regexp.MustCompile(FTPWelcomeResponseRe)

// Version extraction patterns for known FTP servers (requires version in banner)
var versionPatterns = []struct {
	server  string
	pattern *regexp.Regexp
}{
	{"vsftpd", regexp.MustCompile(`\(vsFTPd\s+([0-9.]+)\)`)},
	{"ProFTPD", regexp.MustCompile(`ProFTPD\s+([0-9.]+[a-z]?)\s+Server`)},
	{"Pure-FTPd", regexp.MustCompile(`(?i)Pure-?FTPd\s+([0-9.]+)`)},
	{"FileZilla", regexp.MustCompile(`FileZilla Server(?:\s+version)?\s+([0-9.]+)`)},
	{"Microsoft IIS", regexp.MustCompile(`Microsoft FTP Service\s*\(Version\s+([0-9.]+)\)`)},
	{"wu-ftpd", regexp.MustCompile(`Version wu-([0-9.-]+)`)},
	{"Wing FTP Server", regexp.MustCompile(`(?i)\bWing FTP Server[ \t]+v?([0-9]+(?:\.[0-9]+){1,3})(?:\s|$)`)},
	{"Generic", regexp.MustCompile(`Version\s+([0-9.]+)`)},
}

// Server identification patterns (no version required, used as fallback)
var serverPatterns = []struct {
	server  string
	pattern *regexp.Regexp
}{
	{"vsftpd", regexp.MustCompile(`(?i)vsFTPd`)},
	{"ProFTPD", regexp.MustCompile(`(?i)ProFTPD`)},
	{"Pure-FTPd", regexp.MustCompile(`(?i)Pure-?FTPd`)},
	{"FileZilla", regexp.MustCompile(`(?i)FileZilla`)},
	{"Microsoft IIS", regexp.MustCompile(`(?i)Microsoft FTP`)},
	{"wu-ftpd", regexp.MustCompile(`(?i)wu-[0-9]`)},
	{"Wing FTP Server", regexp.MustCompile(`(?i)\bWing FTP Server\b`)},
}

// CPE vendor mappings for known FTP servers
var cpeVendors = map[string]string{
	"vsftpd":          "cpe:2.3:a:vsftpd:vsftpd:%s:*:*:*:*:*:*:*",
	"ProFTPD":         "cpe:2.3:a:proftpd:proftpd:%s:*:*:*:*:*:*:*",
	"Pure-FTPd":       "cpe:2.3:a:pureftpd:pure-ftpd:%s:*:*:*:*:*:*:*",
	"FileZilla":       "cpe:2.3:a:filezilla-project:filezilla_server:%s:*:*:*:*:*:*:*",
	"Microsoft IIS":   "cpe:2.3:a:microsoft:ftp_service:%s:*:*:*:*:*:*:*",
	"Wing FTP Server": "cpe:2.3:a:wftpserver:wing_ftp_server:%s:*:*:*:*:*:*:*",
}

type FTPPlugin struct{}

func init() {
	plugins.RegisterPlugin(&FTPPlugin{})
}

// isFTPBanner determines if a banner indicates FTP service and returns confidence level.
// Detection strategy (whitelist approach):
//   - HIGH confidence: Port 21 + FTP keyword match
//   - MEDIUM confidence: Non-standard port + FTP keyword match
//   - LOW confidence: Port 21 + No FTP keyword (heuristic fallback)
//   - REJECT: No detection if no FTP keywords on non-21 ports (prevents SMTP false positives)
//
// Parameters:
//   - banner: The server banner string
//   - port: The port number being scanned
//
// Returns:
//   - bool: true if FTP detected, false otherwise
//   - string: confidence level ("high", "medium", "low", or "" if rejected)
func isFTPBanner(banner string, port uint16) (bool, string) {
	// Phase 1: Check for explicit FTP keywords (WHITELIST)
	if ftpKeywordPattern.MatchString(banner) {
		if port == DefaultFTPPort {
			return true, "high"
		}
		return true, "medium"
	}

	// Phase 2: Port 21 heuristic (relaxed detection on default port)
	// Check for 220 response code specifically (welcome message, not errors)
	if port == DefaultFTPPort && ftpWelcomePattern.MatchString(banner) {
		return true, "low"
	}

	// Phase 3: Reject detection (no FTP keywords on non-FTP ports)
	// This prevents false positives on SMTP ports (25, 587, 465)
	return false, ""
}

// extractFTPVersion extracts FTP server type and version from banner.
// Attempts to match against known FTP server patterns in order of specificity.
// If version cannot be extracted but server is identified, returns server with empty version.
//
// Parameters:
//   - banner: The FTP banner string
//
// Returns:
//   - string: Server type (e.g., "vsftpd", "ProFTPD") or empty if not found
//   - string: Version string (e.g., "2.0.1") or empty if not found
func extractFTPVersion(banner string) (string, string) {
	// Phase 1: Try to extract server AND version
	for _, vp := range versionPatterns {
		matches := vp.pattern.FindStringSubmatch(banner)
		if len(matches) >= 2 {
			return vp.server, matches[1]
		}
	}

	// Phase 2: Fallback - identify server without version (for CPE with * version)
	for _, sp := range serverPatterns {
		if sp.pattern.MatchString(banner) {
			return sp.server, ""
		}
	}

	// No server identified
	return "", ""
}

// buildFTPCPE generates a CPE (Common Platform Enumeration) string for FTP servers.
// CPE format: cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*
//
// When version is unknown but server is identified, uses "*" for version field
// to match Wappalyzer/RMI plugin behavior and enable asset inventory use cases.
//
// Parameters:
//   - server: Server type (e.g., "vsftpd", "ProFTPD")
//   - version: Version string (e.g., "2.0.1"), or empty for unknown
//
// Returns:
//   - string: CPE string, or empty if server is unknown
func buildFTPCPE(server, version string) string {
	if server == "" {
		return ""
	}
	if version == "" {
		version = "*" // Unknown version, but known product (matches RMI/Wappalyzer pattern)
	}

	// Look up CPE template for this server
	cpeTemplate, exists := cpeVendors[server]
	if !exists {
		return ""
	}

	// Format CPE with version
	return fmt.Sprintf(cpeTemplate, version)
}

func (p *FTPPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	initial, err := utils.Recv(conn, timeout)
	if err != nil {
		return nil, err
	}
	if len(initial) == 0 {
		return nil, nil
	}

	// Frame the (possibly multiline) greeting with net/textproto so RFC 959
	// NNN-/NNN continuation lines are handled across TCP segment boundaries.
	// The SAME reader is threaded into probeAnonymousFTP so no buffered bytes
	// are lost between the greeting and the USER reply.
	reader := textproto.NewReader(bufio.NewReader(
		io.MultiReader(bytes.NewReader(initial), io.LimitReader(conn, maxFTPReply)),
	))

	// Only drain a multiline welcome when the greeting is actually an FTP 220
	// response. For any other service (POP3 "+OK", IMAP "* OK", VNC "RFB ...")
	// we must NOT read past the first banner: isFTPBanner rejects it at once.
	banner := string(initial)
	if isFTPGreeting(initial) {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		code, msg, rerr := reader.ReadResponse(220)
		_ = conn.SetReadDeadline(time.Time{})
		if rerr == nil {
			banner = fmt.Sprintf("%d %s", code, msg)
		}
	}

	// Phase 1: Detection
	port := target.Address.Port()
	detected, confidence := isFTPBanner(banner, port)
	if !detected {
		return nil, nil
	}

	// Phase 2: Enrichment
	server, version := extractFTPVersion(banner)
	cpe := buildFTPCPE(server, version)

	payload := plugins.ServiceFTP{
		Banner:     banner,
		Confidence: confidence,
	}
	if cpe != "" {
		payload.CPEs = []string{cpe}
	}

	service := plugins.CreateServiceFrom(target, payload, false, version, plugins.TCP)
	if target.Misconfigs {
		service.SecurityFindings = []plugins.SecurityFinding{ftpCleartextFinding()}
		if ok, evidence := probeAnonymousFTP(conn, reader, timeout); ok {
			service.AnonymousAccess = true
			service.SecurityFindings = append(service.SecurityFindings, ftpAnonymousLoginFinding(evidence))
		}
	}
	return service, nil
}

// isFTPGreeting reports whether b begins an FTP 220 welcome, either the
// single-line "220 " or the multiline "220-" form. Gating the multiline drain
// on this keeps the plugin from reading past the first banner of non-FTP
// services, which previously blocked for the full scan timeout.
func isFTPGreeting(b []byte) bool {
	return len(b) >= 4 && b[0] == '2' && b[1] == '2' && b[2] == '0' && (b[3] == ' ' || b[3] == '-')
}

// probeAnonymousFTP sends USER anonymous and, on a 331, a conventional
// anonymous identification password, reading each (possibly multiline) reply to
// completion through the shared textproto reader. Returns true on a 230 login.
func probeAnonymousFTP(conn net.Conn, reader *textproto.Reader, timeout time.Duration) (bool, string) {
	if err := utils.Send(conn, []byte("USER anonymous\r\n"), timeout); err != nil {
		return false, ""
	}
	code, err := readFTPCode(conn, reader, timeout)
	if err != nil {
		return false, ""
	}
	if code == 230 {
		return true, "anonymous login 230 after USER"
	}
	if code != 331 {
		return false, ""
	}
	if err := utils.Send(conn, []byte("PASS anonymous@example.com\r\n"), timeout); err != nil {
		return false, ""
	}
	code, err = readFTPCode(conn, reader, timeout)
	if err != nil {
		return false, ""
	}
	if code == 230 {
		return true, "anonymous login 230 after USER 331 and PASS"
	}
	return false, ""
}

// readFTPCode reads one complete FTP reply (single- or multi-line) under a
// single bounded deadline and returns its numeric code. ReadResponse(0) accepts
// any completion code; it tracks the opening code so a multiline NNN- reply is
// read to its matching NNN line.
func readFTPCode(conn net.Conn, reader *textproto.Reader, timeout time.Duration) (int, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer conn.SetReadDeadline(time.Time{})
	code, _, err := reader.ReadResponse(0)
	return code, err
}

func ftpCleartextFinding() plugins.SecurityFinding {
	return plugins.SecurityFinding{
		ID:          "ftp-cleartext",
		Severity:    plugins.SeverityLow,
		Description: "FTP transmits data including credentials in cleartext",
	}
}

func ftpAnonymousLoginFinding(evidence string) plugins.SecurityFinding {
	return plugins.SecurityFinding{
		ID:          "ftp-anonymous-login",
		Severity:    plugins.SeverityMedium,
		Description: "FTP permits anonymous login",
		Evidence:    evidence,
	}
}

func (p *FTPPlugin) PortPriority(i uint16) bool {
	return i == DefaultFTPPort
}

func (p *FTPPlugin) Name() string {
	return FTP
}
func (p *FTPPlugin) Type() plugins.Protocol {
	return plugins.TCP
}

func (p *FTPPlugin) Priority() int {
	return 10
}

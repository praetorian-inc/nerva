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

package fingerprinters

import (
	"net/http"
	"regexp"
	"strings"
)

var (
	wingFTPServerRegex        = regexp.MustCompile(`(?i)^Wing FTP Server(?:[/(\s]|$)`)
	wingFTPServerVersionRegex = regexp.MustCompile(`(?i)^Wing FTP Server/([0-9]+(?:\.[0-9]+){1,3})(?:[(\s]|$)`)
	wingFTPTitleRegex         = regexp.MustCompile(`(?i)<title[^>]*>\s*(?:Wing FTP Server(?: - (?:Web Client|(?:Web )?Administration))?|WingFTP Web Client)\s*</title>`)
	wingFTPFooterVersionRegex = regexp.MustCompile(`(?i)>\s*Wing FTP Server\s+v([0-9]+(?:\.[0-9]+){1,3})\s*<`)
)

type WingFTPFingerprinter struct{}

func init() {
	Register(&WingFTPFingerprinter{})
}

func (f *WingFTPFingerprinter) Name() string {
	return "wing-ftp"
}

func (f *WingFTPFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return false
	}
	if wingFTPServerRegex.MatchString(resp.Header.Get("Server")) {
		return true
	}
	// Title detection only applies to HTML (or undeclared) content.
	ct := resp.Header.Get("Content-Type")
	return ct == "" || strings.Contains(strings.ToLower(ct), "html")
}

func (f *WingFTPFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	serverHeader := resp.Header.Get("Server")

	var detectionMethod string
	switch {
	case wingFTPServerRegex.MatchString(serverHeader):
		detectionMethod = "server_header"
	case wingFTPTitleRegex.Match(body):
		detectionMethod = "title"
	default:
		return nil, nil
	}

	metadata := map[string]any{
		"vendor":           "Wing FTP Software",
		"product":          "Wing FTP Server",
		"detection_method": detectionMethod,
	}
	if serverHeader != "" {
		metadata["server_header"] = sanitizeHTTPHeaderValue(serverHeader)
	}

	version := wingFTPVersion(serverHeader, body)
	cpeVersion := version
	if cpeVersion == "" {
		cpeVersion = "*"
	}

	return &FingerprintResult{
		Technology: "wing-ftp",
		Version:    version,
		CPEs:       []string{"cpe:2.3:a:wftpserver:wing_ftp_server:" + cpeVersion + ":*:*:*:*:*:*:*"},
		Metadata:   metadata,
	}, nil
}

func wingFTPVersion(serverHeader string, body []byte) string {
	if m := wingFTPServerVersionRegex.FindStringSubmatch(serverHeader); m != nil {
		return m[1]
	}
	if m := wingFTPFooterVersionRegex.FindSubmatch(body); m != nil {
		return string(m[1])
	}
	return ""
}

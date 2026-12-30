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

package fingerprinters

import (
	"fmt"
	"net/http"
	"strings"
)

// CiscoIOSXEPassiveFingerprinter detects the root-page redirect script
// that IOS XE serves: window.location.href='/webui'. No ProbeEndpoint.
type CiscoIOSXEPassiveFingerprinter struct{}

// CiscoIOSXELoginFingerprinter actively probes /webui for the login page.
type CiscoIOSXELoginFingerprinter struct{}

func init() {
	Register(&CiscoIOSXEPassiveFingerprinter{})
	Register(&CiscoIOSXELoginFingerprinter{})
}

func buildCiscoIOSXECPE(version string) string {
	if version == "" {
		return "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:o:cisco:ios_xe:%s:*:*:*:*:*:*:*", version)
}

// ── CiscoIOSXEPassiveFingerprinter ──────────────────────────────────────────

func (f *CiscoIOSXEPassiveFingerprinter) Name() string { return "cisco_ios_xe_root" }

func (f *CiscoIOSXEPassiveFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/html")
}

func (f *CiscoIOSXEPassiveFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) == 0 || len(body) > 2*1024*1024 {
		return nil, nil
	}
	// Real IOS XE root page: <script>window.onload=function(){ url ='/webui';window.location.href=url;}</script>
	if !strings.Contains(string(body), "'/webui'") {
		return nil, nil
	}
	if !strings.Contains(string(body), "window.location.href") {
		return nil, nil
	}
	return &FingerprintResult{
		Technology: "cisco_ios_xe",
		CPEs:       []string{buildCiscoIOSXECPE("")},
		Metadata:   map[string]any{"detection_method": "root_redirect"},
	}, nil
}

// ── CiscoIOSXELoginFingerprinter ────────────────────────────────────────────

func (f *CiscoIOSXELoginFingerprinter) Name() string          { return "cisco_ios_xe_login" }
func (f *CiscoIOSXELoginFingerprinter) ProbeEndpoint() string { return "/webui" }
func (f *CiscoIOSXELoginFingerprinter) ProbeAccept() string   { return "text/html" }

func (f *CiscoIOSXELoginFingerprinter) Match(resp *http.Response) bool {
	// Accept 2xx (login page) and 3xx (/webui -> /webui/ redirect).
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		if resp.StatusCode >= 300 {
			loc := resp.Header.Get("Location")
			return strings.HasSuffix(loc, "/webui/") || strings.HasSuffix(loc, "/webui/login")
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		return strings.Contains(ct, "text/html")
	}
	return false
}

func (f *CiscoIOSXELoginFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Header.Get("Location")
		if strings.HasSuffix(loc, "/webui/") || strings.HasSuffix(loc, "/webui/login") {
			return &FingerprintResult{
				Technology: "cisco_ios_xe_login",
				CPEs:       []string{buildCiscoIOSXECPE("")},
				Metadata:   map[string]any{"detection_method": "webui_redirect"},
			}, nil
		}
		return nil, nil
	}

	if len(body) == 0 || len(body) > 2*1024*1024 {
		return nil, nil
	}

	bodyStr := string(body)

	// IOS XE login page markers (from published CVE-2023-20198 captures):
	// - id="loginTitle" (empty title element unique to IOS XE)
	// - /webui/login/login.js (IOS XE-specific script)
	// - webui-centerpanel-title (IOS XE-specific CSS class)
	hasLoginTitle := strings.Contains(bodyStr, `id="loginTitle"`)
	hasLoginJS := strings.Contains(bodyStr, "/webui/login/login.js")
	hasCenterPanel := strings.Contains(bodyStr, "webui-centerpanel-title")

	if !hasLoginTitle && !hasLoginJS && !hasCenterPanel {
		return nil, nil
	}

	return &FingerprintResult{
		Technology: "cisco_ios_xe_login",
		CPEs:       []string{buildCiscoIOSXECPE("")},
		Metadata:   map[string]any{"detection_method": "login_page"},
	}, nil
}

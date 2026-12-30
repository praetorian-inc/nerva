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

type CiscoIOSXEPassiveFingerprinter struct{}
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

func (f *CiscoIOSXEPassiveFingerprinter) Name() string { return "cisco-ios-xe-root" }

func (f *CiscoIOSXEPassiveFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
}

func (f *CiscoIOSXEPassiveFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) == 0 || len(body) > 2*1024*1024 {
		return nil, nil
	}
	bodyStr := string(body)
	// Real IOS XE root pages redirect to /webui or /webui/ (FingerprintHub lists both).
	if !strings.Contains(bodyStr, "'/webui'") && !strings.Contains(bodyStr, "'/webui/'") {
		return nil, nil
	}
	if !strings.Contains(bodyStr, "window.location.href") {
		return nil, nil
	}
	return &FingerprintResult{
		Technology: "cisco-ios-xe",
		CPEs:       []string{buildCiscoIOSXECPE("")},
		Metadata:   map[string]any{"detection_method": "root_redirect"},
	}, nil
}

func (f *CiscoIOSXELoginFingerprinter) Name() string          { return "cisco-ios-xe-login" }
func (f *CiscoIOSXELoginFingerprinter) ProbeEndpoint() string { return "/webui/" }
func (f *CiscoIOSXELoginFingerprinter) ProbeAccept() string   { return "text/html" }

func (f *CiscoIOSXELoginFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
}

func (f *CiscoIOSXELoginFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) == 0 || len(body) > 2*1024*1024 {
		return nil, nil
	}
	bodyStr := string(body)

	hasLoginJS := strings.Contains(bodyStr, "/webui/login/login.js")
	hasCenterPanel := strings.Contains(bodyStr, "webui-centerpanel-title")
	hasLoginTitle := strings.Contains(bodyStr, `id="loginTitle"`) &&
		strings.Contains(bodyStr, "Cisco Systems, Inc.")

	if !hasLoginTitle && !hasLoginJS && !hasCenterPanel {
		return nil, nil
	}

	return &FingerprintResult{
		Technology: "cisco-ios-xe",
		CPEs:       []string{buildCiscoIOSXECPE("")},
		Metadata:   map[string]any{"detection_method": "login_page"},
	}, nil
}

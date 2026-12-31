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
	"regexp"
	"strings"
)

// ApacheAxis1Fingerprinter detects Axis 1.x via /axis/services/Version?wsdl.
type ApacheAxis1Fingerprinter struct{}

// ApacheAxis2VersionFingerprinter detects Axis2 via /axis2/services/Version.
type ApacheAxis2VersionFingerprinter struct{}

// ApacheAxis2ListFingerprinter detects Axis2 via /axis2/services/listServices (fallback).
type ApacheAxis2ListFingerprinter struct{}

func init() {
	Register(&ApacheAxis1Fingerprinter{})
	Register(&ApacheAxis2VersionFingerprinter{})
	Register(&ApacheAxis2ListFingerprinter{})
}

// WSDL comment: <!--WSDL created by Apache Axis version: 1.4
var axis1WSDLVersionRegex = regexp.MustCompile(`WSDL created by Apache Axis version:\s*(\d+\.\d+(?:\.\d+)*)`)

// Version service: <ns:return>Hi - the Axis2 version is 1.8.2</ns:return>
var axis2VersionServiceRegex = regexp.MustCompile(`the Axis2 version is (\d+\.\d+(?:\.\d+)*)`)

// ── Axis 1.x ───────────────────────────────────────────────────────────────

func (f *ApacheAxis1Fingerprinter) Name() string          { return "apache-axis" }
func (f *ApacheAxis1Fingerprinter) ProbeEndpoint() string { return "/axis/services/Version?wsdl" }

func (f *ApacheAxis1Fingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (f *ApacheAxis1Fingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) == 0 || len(body) > 2*1024*1024 {
		return nil, nil
	}
	m := axis1WSDLVersionRegex.FindSubmatch(body)
	if m == nil {
		return nil, nil
	}
	version := string(m[1])
	return &FingerprintResult{
		Technology: "apache-axis",
		Version:    version,
		CPEs:       []string{buildApacheAxis1CPE(version)},
	}, nil
}

func buildApacheAxis1CPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:apache:axis:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:a:apache:axis:%s:*:*:*:*:*:*:*", version)
}

// ── Axis2 Version service ───────────────────────────────────────────────────

func (f *ApacheAxis2VersionFingerprinter) Name() string          { return "apache-axis2-version" }
func (f *ApacheAxis2VersionFingerprinter) ProbeEndpoint() string { return "/axis2/services/Version" }

func (f *ApacheAxis2VersionFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (f *ApacheAxis2VersionFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) == 0 || len(body) > 2*1024*1024 {
		return nil, nil
	}
	m := axis2VersionServiceRegex.FindSubmatch(body)
	if m == nil {
		return nil, nil
	}
	version := string(m[1])
	return &FingerprintResult{
		Technology: "apache-axis2",
		Version:    version,
		CPEs:       []string{buildApacheAxis2CPE(version)},
	}, nil
}

// ── Axis2 listServices (fallback, no version) ──────────────────────────────

func (f *ApacheAxis2ListFingerprinter) Name() string          { return "apache-axis2-list" }
func (f *ApacheAxis2ListFingerprinter) ProbeEndpoint() string { return "/axis2/services/listServices" }
func (f *ApacheAxis2ListFingerprinter) ProbeAccept() string   { return "text/html" }

func (f *ApacheAxis2ListFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (f *ApacheAxis2ListFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if len(body) == 0 || len(body) > 2*1024*1024 {
		return nil, nil
	}
	if !strings.Contains(string(body), "axis2-web") {
		return nil, nil
	}
	return &FingerprintResult{
		Technology: "apache-axis2",
		CPEs:       []string{buildApacheAxis2CPE("")},
	}, nil
}

func buildApacheAxis2CPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:apache:axis2:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:a:apache:axis2:%s:*:*:*:*:*:*:*", version)
}

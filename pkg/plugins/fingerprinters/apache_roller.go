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
Package fingerprinters provides HTTP fingerprinting for Apache Roller.

# Detection Strategy

Apache Roller is a Java-based open-source blog server. Detection uses
the /roller-ui/ path which serves Roller's web interface, and looks for
Roller-specific markers in the HTML: the meta generator tag and
distinctive Roller theme/CSS paths.

# CPE

cpe:2.3:a:apache:roller:{version}:*:*:*:*:*:*:*
*/
package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// ApacheRollerFingerprinter actively probes /roller-ui/ for the Apache
// Roller web interface.
type ApacheRollerFingerprinter struct{}

// apacheRollerGeneratorRegex matches the meta generator tag:
// <meta name="generator" content="Apache Roller 6.1.2">
var apacheRollerGeneratorRegex = regexp.MustCompile(`(?i)<meta\s+name=["']generator["']\s+content=["']Apache\s+Roller\s*(\d+\.\d+(?:\.\d+)?)?["']`)

// apacheRollerBodyRegex matches distinctive Roller markers in the HTML
// body: /roller-ui/ paths in links/scripts, or the Roller login form.
var apacheRollerBodyRegex = regexp.MustCompile(`(?i)(?:/roller-ui/(?:login|authoring|rendering|theme)|Apache\s+Roller\s+Weblogger)`)

var apacheRollerCPEVersionRegex = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?$`)

func init() {
	Register(&ApacheRollerFingerprinter{})
}

func buildApacheRollerCPE(version string) string {
	if version == "" || !apacheRollerCPEVersionRegex.MatchString(version) {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:apache:roller:%s:*:*:*:*:*:*:*", version)
}

func (f *ApacheRollerFingerprinter) Name() string {
	return "apache-roller"
}

func (f *ApacheRollerFingerprinter) ProbeEndpoint() string {
	return "/roller-ui/"
}

func (f *ApacheRollerFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode > 499 {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/html")
}

func (f *ApacheRollerFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode > 499 {
		return nil, nil
	}
	if len(body) == 0 || len(body) > 2*1024*1024 {
		return nil, nil
	}

	version := ""
	detectionMethod := ""

	// Check for meta generator tag (strongest signal, may include version).
	if m := apacheRollerGeneratorRegex.FindSubmatch(body); m != nil {
		detectionMethod = "meta_generator"
		if len(m) > 1 && len(m[1]) > 0 {
			version = string(m[1])
		}
	}

	// Fall back to body marker detection.
	if detectionMethod == "" {
		if apacheRollerBodyRegex.Match(body) {
			detectionMethod = "roller_ui_markers"
		}
	}

	if detectionMethod == "" {
		return nil, nil
	}

	return &FingerprintResult{
		Technology: "apache-roller",
		Version:    version,
		CPEs:       []string{buildApacheRollerCPE(version)},
		Metadata: map[string]any{
			"detection_method": detectionMethod,
		},
	}, nil
}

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

// Package fingerprinters provides HTTP application fingerprinting.
// These fingerprinters detect applications running over HTTP and return
// technology/CPE metadata to attach to the HTTP service payload.
package fingerprinters

import (
	"net/http"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// FingerprintResult contains the detected technology information
type FingerprintResult struct {
	Technology       string                    // e.g., "kubernetes"
	Version          string                    // e.g., "1.29.0"
	CPEs             []string                  // e.g., ["cpe:2.3:a:kubernetes:kubernetes:1.29.0:*:*:*:*:*:*:*"]
	Metadata         map[string]any            // service-specific additional data
	Severity         plugins.Severity          // severity for anonymous access finding if detected
	SecurityFindings []plugins.SecurityFinding // custom findings (used instead of generic anon-access when non-empty)
}

// HTTPFingerprinter detects applications running over HTTP
type HTTPFingerprinter interface {
	// Name returns the fingerprinter identifier
	Name() string

	// Match returns true if this fingerprinter should attempt detection
	// This is a fast pre-filter based on headers/status before reading body
	Match(resp *http.Response) bool

	// Fingerprint performs full detection and extracts technology info
	// body is the response body (already read)
	Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error)
}

// ActiveHTTPFingerprinter extends HTTPFingerprinter with the ability to make
// additional HTTP requests for enrichment. Use this when detection requires
// querying specific endpoints (e.g., Kubernetes /version).
type ActiveHTTPFingerprinter interface {
	HTTPFingerprinter

	// ProbeEndpoint returns the endpoint path to probe for this fingerprinter.
	// Return "" to use the default "/" endpoint.
	// Examples: "/version", "/api/v1/version", "/_cluster/health"
	ProbeEndpoint() string
}

// AcceptHeaderProvider is an optional interface that ActiveHTTPFingerprinters
// can implement to specify a custom Accept header for their probe requests.
// If not implemented, the default "application/json" is used.
type AcceptHeaderProvider interface {
	// ProbeAccept returns the Accept header value to use for the probe request.
	ProbeAccept() string
}

type AcceptEncodingHeaderProvider interface {
	ProbeAcceptEncoding() string
}

// MisconfigHTTPFingerprinter extends HTTPFingerprinter with security
// misconfiguration checks that require additional HTTP requests.
// CheckMisconfigs is called by the HTTP service layer when target.Misconfigs
// is true, after the fingerprinter has already matched and fingerprinted.
type MisconfigHTTPFingerprinter interface {
	HTTPFingerprinter
	CheckMisconfigs(client *http.Client, baseURL, host string) []plugins.SecurityFinding
}

// DeepHTTPFingerprinter extends HTTPFingerprinter with probes that are only
// executed when --deep is enabled. These fingerprinters make additional HTTP
// requests beyond standard detection (e.g., admin path discovery).
type DeepHTTPFingerprinter interface {
	HTTPFingerprinter
	DeepProbe(client *http.Client, baseURL, host string) []plugins.SecurityFinding
}

// FollowupHTTPFingerprinter extends ActiveHTTPFingerprinter with one more
// exchange that cannot run on the shared probe connection (e.g., a WebSocket
// upgrade). Followup is called by the HTTP service layer during standard
// detection, only after Fingerprint has returned a result. It is never called for
// fingerprinters that use the root page, so ProbeEndpoint must return a path
// other than "" or "/".
type FollowupHTTPFingerprinter interface {
	ActiveHTTPFingerprinter

	// Followup may update result in place, for example to add a version. It must
	// leave result unchanged on failure. client opens a new connection to the
	// target through the scan engine's dialer, so it honors --proxy.
	Followup(client *http.Client, baseURL, host string, result *FingerprintResult)
}

// LinkedPathHTTPFingerprinter extends HTTPFingerprinter for applications that have no
// fixed path but that the root page may point to. The HTTP service layer calls
// LinkedPaths once, after every other probe, and only when no fingerprinter has
// reported Technology yet. It requests a small, fixed number of the returned paths, in
// order, and passes each response to Match and Fingerprint. A result that repeats a
// technology and version already reported is dropped.
type LinkedPathHTTPFingerprinter interface {
	HTTPFingerprinter

	// Technology returns the FingerprintResult.Technology this fingerprinter reports.
	Technology() string

	// LinkedPaths returns paths on the scanned host, without a query, best first.
	// resp and body are the root response.
	LinkedPaths(resp *http.Response, body []byte) []string
}

// RunDeepProbes executes DeepHTTPFingerprinter.DeepProbe on all registered
// fingerprinters that implement the interface.
func RunDeepProbes(client *http.Client, baseURL, host string) []plugins.SecurityFinding {
	var findings []plugins.SecurityFinding
	for _, fp := range httpFingerprinters {
		if dfp, ok := fp.(DeepHTTPFingerprinter); ok {
			findings = append(findings, dfp.DeepProbe(client, baseURL, host)...)
		}
	}
	return findings
}

var httpFingerprinters []HTTPFingerprinter

// Register adds a fingerprinter to the registry
func Register(fp HTTPFingerprinter) {
	httpFingerprinters = append(httpFingerprinters, fp)
}

// GetFingerprinters returns all registered fingerprinters
func GetFingerprinters() []HTTPFingerprinter {
	return httpFingerprinters
}

// RunFingerprinters executes all matching passive fingerprinters and returns results.
// Active fingerprinters with a dedicated probe endpoint (not "/" or "") are skipped
// here and run separately in the active phase against their specific endpoint response.
func RunFingerprinters(resp *http.Response, body []byte) []*FingerprintResult {
	var results []*FingerprintResult
	for _, fp := range httpFingerprinters {
		if active, ok := fp.(ActiveHTTPFingerprinter); ok {
			if endpoint := active.ProbeEndpoint(); endpoint != "" && endpoint != "/" {
				continue
			}
		}
		if fp.Match(resp) {
			if result, err := fp.Fingerprint(resp, body); err == nil && result != nil {
				results = append(results, result)
			}
		}
	}
	return results
}

// GetProbeEndpoints returns a map of fingerprinter name to probe endpoint
// for all registered ActiveHTTPFingerprinters.
func GetProbeEndpoints() map[string]string {
	endpoints := make(map[string]string)
	for _, fp := range httpFingerprinters {
		if active, ok := fp.(ActiveHTTPFingerprinter); ok {
			if endpoint := active.ProbeEndpoint(); endpoint != "" {
				endpoints[fp.Name()] = endpoint
			}
		}
	}
	return endpoints
}

// GetFingerprinterByName returns the fingerprinter with the given name
func GetFingerprinterByName(name string) HTTPFingerprinter {
	for _, fp := range httpFingerprinters {
		if fp.Name() == name {
			return fp
		}
	}
	return nil
}

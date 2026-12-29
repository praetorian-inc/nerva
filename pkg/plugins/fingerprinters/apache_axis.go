package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
)

// ApacheAxisFingerprinter detects Apache Axis2 service listing pages.
//
// Detection targets the Axis2 services listing endpoint which returns a
// distinctive HTML page with "Axis 2" in the title and deployed service names.
// Axis 1 is also detected via the "Axis HTTP Servlet" heading.
//
// CVE context: CVE-2026-90436 targets Apache Axis.
type ApacheAxisFingerprinter struct{}

func init() {
	Register(&ApacheAxisFingerprinter{})
}

var axisTitle = regexp.MustCompile(`(?i)<title[^>]*>[^<]*Axis\s*2?\s*[-–]\s*(?:Home|Service)[^<]*</title>`)
var axisServletHeading = regexp.MustCompile(`(?i)(?:Axis\s+HTTP\s+Servlet|Apache-Axis)`)
var axisVersionRegex = regexp.MustCompile(`(?i)(?:Apache[- ]Axis|Axis)\s*(?:version[:\s]*)?(\d+\.\d+(?:\.\d+)*)`)

func (f *ApacheAxisFingerprinter) Name() string {
	return "apache-axis"
}

func (f *ApacheAxisFingerprinter) ProbeEndpoint() string {
	return "/axis2/services/listServices"
}

func (f *ApacheAxisFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *ApacheAxisFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	return true
}

func (f *ApacheAxisFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil
	}

	bodyStr := string(body)

	// Require an Axis-specific marker in the response body
	if !axisTitle.MatchString(bodyStr) && !axisServletHeading.MatchString(bodyStr) {
		return nil, nil
	}

	version := ""
	if m := axisVersionRegex.FindStringSubmatch(bodyStr); m != nil {
		version = m[1]
	}

	metadata := map[string]any{
		"vendor":  "Apache",
		"product": "Axis",
	}

	var cpes []string
	if version != "" {
		cpes = []string{buildApacheAxisCPE(version)}
	}

	return &FingerprintResult{
		Technology: "apache-axis",
		Version:    version,
		CPEs:       cpes,
		Metadata:   metadata,
	}, nil
}

func buildApacheAxisCPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:apache:axis2:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:a:apache:axis2:%s:*:*:*:*:*:*:*", version)
}

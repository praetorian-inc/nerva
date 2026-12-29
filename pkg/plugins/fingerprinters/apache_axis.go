package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
)

// ApacheAxisFingerprinter detects Apache Axis2 service listing pages.
//
// Detection targets the Axis2 services listing endpoint which returns a
// distinctive HTML page. Only detects Axis2 — Axis 1 uses different paths
// that this probe does not reach.
//
// CVE context: CVE-2026-90436 targets Apache Axis.
type ApacheAxisFingerprinter struct{}

func init() {
	Register(&ApacheAxisFingerprinter{})
}

var axisTitle = regexp.MustCompile(`(?i)<title[^>]*>[^<]*(?:Axis\s*2|Available\s+[Ss]ervices|List\s+[Ss]ervices)[^<]*</title>`)
var axisBodyMarker = regexp.MustCompile(`(?i)(?:axis2[/-]web|org\.apache\.axis2|axis2-admin)`)
var axisVersionRegex = regexp.MustCompile(`(?i)(?:Apache[- ])?Axis2?[/\s]+(?:version[:\s]*)?(\d+\.\d+(?:\.\d+)*)`)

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

	if !axisTitle.MatchString(bodyStr) && !axisBodyMarker.MatchString(bodyStr) {
		return nil, nil
	}

	version := ""
	if m := axisVersionRegex.FindStringSubmatch(bodyStr); m != nil {
		version = m[1]
	}

	metadata := map[string]any{
		"vendor":  "Apache",
		"product": "Axis2",
	}

	var cpes []string
	if version != "" {
		cpes = []string{buildApacheAxisCPE(version)}
	}

	return &FingerprintResult{
		Technology: "apache-axis2",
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

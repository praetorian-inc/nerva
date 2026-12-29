package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
)

type ApacheAxisFingerprinter struct{}

func init() {
	Register(&ApacheAxisFingerprinter{})
}

var axisTitle = regexp.MustCompile(`(?i)<title[^>]*>[^<]*(?:Axis\s*2|Available\s+[Ss]ervices|List\s+[Ss]ervices)[^<]*</title>`)
var axisBodyMarker = regexp.MustCompile(`(?i)(?:axis2[/-]web|org\.apache\.axis2|axis2-admin)`)
var axisVersionRegex = regexp.MustCompile(`(?i)(?:Apache[- ])?Axis2[/\s]+(?:version[:\s]*)?(\d+\.\d+(?:\.\d+)*)`)

func (f *ApacheAxisFingerprinter) Name() string         { return "apache-axis2" }
func (f *ApacheAxisFingerprinter) ProbeEndpoint() string { return "/axis2/services/listServices" }
func (f *ApacheAxisFingerprinter) ProbeAccept() string   { return "text/html" }

func (f *ApacheAxisFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (f *ApacheAxisFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil
	}
	if !axisTitle.Match(body) && !axisBodyMarker.Match(body) {
		return nil, nil
	}

	version := ""
	if m := axisVersionRegex.FindSubmatch(body); m != nil {
		version = string(m[1])
	}

	var cpes []string
	if version != "" {
		cpes = []string{buildApacheAxisCPE(version)}
	}

	return &FingerprintResult{
		Technology: "apache-axis2",
		Version:    version,
		CPEs:       cpes,
		Metadata:   map[string]any{"vendor": "Apache", "product": "Axis2"},
	}, nil
}

func buildApacheAxisCPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:apache:axis2:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:a:apache:axis2:%s:*:*:*:*:*:*:*", version)
}

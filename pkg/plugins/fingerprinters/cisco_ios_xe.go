package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// CiscoIOSXEFingerprinter detects Cisco IOS XE Web UI login pages.
//
// Detection uses corroborated signals to avoid false positives:
//   - Server header "cisco-IOS" (primary, high-confidence)
//   - HTML title containing "IOS XE" (secondary, requires body)
//   - Both are needed when neither is definitive alone
//
// CVE context: CVE-2023-20198 (CVSS 10.0, CISA KEV) allows unauthenticated
// privilege escalation via the web UI.
type CiscoIOSXEFingerprinter struct{}

func init() {
	Register(&CiscoIOSXEFingerprinter{})
}

var ciscoIOSXETitleRegex = regexp.MustCompile(`(?i)<title[^>]*>[^<]*(?:IOS[\s-]*XE|Web\s*Device\s*Manager)[^<]*</title>`)
var ciscoIOSXEVersionRegex = regexp.MustCompile(`(?i)(?:IOS[\s-]*XE|Cisco)[^<]{0,50}Version\s+(\d+\.\d+(?:\.\d+)*[a-z]?)`)

func (f *CiscoIOSXEFingerprinter) Name() string {
	return "cisco-ios-xe"
}

func (f *CiscoIOSXEFingerprinter) ProbeEndpoint() string {
	return "/webui"
}

func (f *CiscoIOSXEFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *CiscoIOSXEFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return false
	}
	return isCiscoIOSServer(resp)
}

func (f *CiscoIOSXEFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil, nil
	}

	serverMatch := isCiscoIOSServer(resp)
	bodyStr := string(body)
	titleMatch := ciscoIOSXETitleRegex.MatchString(bodyStr)

	// Require both Server header AND title to distinguish IOS XE from classic IOS
	if !serverMatch || !titleMatch {
		return nil, nil
	}

	metadata := map[string]any{
		"vendor":  "Cisco",
		"product": "IOS XE Web UI",
	}

	version := ""
	if m := ciscoIOSXEVersionRegex.FindStringSubmatch(bodyStr); m != nil {
		version = m[1]
	}

	return &FingerprintResult{
		Technology: "cisco-ios-xe",
		Version:    version,
		CPEs:       []string{buildCiscoIOSXECPE(version)},
		Metadata:   metadata,
	}, nil
}

func isCiscoIOSServer(resp *http.Response) bool {
	server := strings.ToLower(resp.Header.Get("Server"))
	return strings.Contains(server, "cisco-ios")
}

func buildCiscoIOSXECPE(version string) string {
	if version == "" {
		return "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:o:cisco:ios_xe:%s:*:*:*:*:*:*:*", version)
}

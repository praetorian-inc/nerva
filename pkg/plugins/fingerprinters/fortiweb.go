package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// FortiWebFingerprinter detects Fortinet FortiWeb WAF management interfaces.
//
// FortiWeb shares the obfuscated Server header (xxxxxxxx-xxxxx) with other
// Fortinet products. Distinction requires body-level markers:
//   - Login page title or body containing "FortiWeb"
//   - FortiWeb-specific asset paths (e.g. /fwb/ prefix)
//
// CVE context: CVE-2025-25257, CVE-2025-64446 target FortiWeb specifically.
type FortiWebFingerprinter struct{}

func init() {
	Register(&FortiWebFingerprinter{})
}

var fortiWebTitleRegex = regexp.MustCompile(`(?i)<title[^>]*>[^<]*FortiWeb[^<]*</title>`)
var fortiWebBodyRegex = regexp.MustCompile(`(?i)(?:FortiWeb|/fwb/|fortiweb-login)`)

func (f *FortiWebFingerprinter) Name() string {
	return "fortinet-fortiweb"
}

func (f *FortiWebFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return false
	}
	server := strings.ToLower(resp.Header.Get("Server"))
	return server == "xxxxxxxx-xxxxx"
}

func (f *FortiWebFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil, nil
	}

	server := strings.ToLower(resp.Header.Get("Server"))
	if server != "xxxxxxxx-xxxxx" {
		return nil, nil
	}

	bodyStr := string(body)

	// Require FortiWeb-specific body marker to distinguish from FortiGate
	if !fortiWebTitleRegex.MatchString(bodyStr) && !fortiWebBodyRegex.MatchString(bodyStr) {
		return nil, nil
	}

	metadata := map[string]any{
		"vendor":  "Fortinet",
		"product": "FortiWeb",
	}

	return &FingerprintResult{
		Technology: "fortinet-fortiweb",
		Version:    "",
		CPEs:       []string{buildFortiWebCPE("")},
		Metadata:   metadata,
	}, nil
}

func buildFortiWebCPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:fortinet:fortiweb:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:a:fortinet:fortiweb:%s:*:*:*:*:*:*:*", version)
}

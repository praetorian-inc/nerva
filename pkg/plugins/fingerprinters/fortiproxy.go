package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// FortiProxyFingerprinter detects Fortinet FortiProxy management interfaces.
//
// FortiProxy shares the obfuscated Server header (xxxxxxxx-xxxxx) with other
// Fortinet products. Distinction requires body-level markers:
//   - Login page title or body containing "FortiProxy"
//   - FortiProxy-specific proxy error pages or branding
//
// CVE context: CVE-2024-55591 targets FortiOS and FortiProxy.
type FortiProxyFingerprinter struct{}

func init() {
	Register(&FortiProxyFingerprinter{})
}

var fortiProxyTitleRegex = regexp.MustCompile(`(?i)<title[^>]*>[^<]*FortiProxy[^<]*</title>`)
var fortiProxyBodyRegex = regexp.MustCompile(`(?i)(?:FortiProxy|fortiproxy-login|/fprx/)`)

func (f *FortiProxyFingerprinter) Name() string {
	return "fortinet-fortiproxy"
}

func (f *FortiProxyFingerprinter) Match(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return false
	}
	server := strings.ToLower(resp.Header.Get("Server"))
	return server == "xxxxxxxx-xxxxx"
}

func (f *FortiProxyFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil, nil
	}

	server := strings.ToLower(resp.Header.Get("Server"))
	if server != "xxxxxxxx-xxxxx" {
		return nil, nil
	}

	bodyStr := string(body)

	// Require FortiProxy-specific body marker to distinguish from FortiGate
	if !fortiProxyTitleRegex.MatchString(bodyStr) && !fortiProxyBodyRegex.MatchString(bodyStr) {
		return nil, nil
	}

	metadata := map[string]any{
		"vendor":  "Fortinet",
		"product": "FortiProxy",
	}

	return &FingerprintResult{
		Technology: "fortinet-fortiproxy",
		Version:    "",
		CPEs:       []string{buildFortiProxyCPE("")},
		Metadata:   metadata,
	}, nil
}

func buildFortiProxyCPE(version string) string {
	if version == "" {
		return "cpe:2.3:o:fortinet:fortiproxy:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:o:fortinet:fortiproxy:%s:*:*:*:*:*:*:*", version)
}

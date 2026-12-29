package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

type FortiWebFingerprinter struct{}

func init() {
	Register(&FortiWebFingerprinter{})
}

var fortiWebTitleRegex = regexp.MustCompile(`(?i)<title[^>]*>[^<]*FortiWeb[^<]*</title>`)
var fortiWebPathRegex = regexp.MustCompile(`(?i)(?:/fwb/|fortiweb-login)`)

func (f *FortiWebFingerprinter) Name() string { return "fortinet-fortiweb" }

func (f *FortiWebFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode >= 200 && resp.StatusCode < 400 &&
		strings.ToLower(resp.Header.Get("Server")) == "xxxxxxxx-xxxxx"
}

func (f *FortiWebFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil, nil
	}
	if strings.ToLower(resp.Header.Get("Server")) != "xxxxxxxx-xxxxx" {
		return nil, nil
	}
	if !fortiWebTitleRegex.Match(body) && !fortiWebPathRegex.Match(body) {
		return nil, nil
	}
	return &FingerprintResult{
		Technology: "fortinet-fortiweb",
		CPEs:       []string{buildFortiWebCPE("")},
		Metadata:   map[string]any{"vendor": "Fortinet", "product": "FortiWeb"},
	}, nil
}

func buildFortiWebCPE(version string) string {
	if version == "" {
		return "cpe:2.3:a:fortinet:fortiweb:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:a:fortinet:fortiweb:%s:*:*:*:*:*:*:*", version)
}

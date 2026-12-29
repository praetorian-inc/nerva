package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

type FortiProxyFingerprinter struct{}

func init() {
	Register(&FortiProxyFingerprinter{})
}

var fortiProxyTitleRegex = regexp.MustCompile(`(?i)<title[^>]*>[^<]*FortiProxy[^<]*</title>`)
var fortiProxyPathRegex = regexp.MustCompile(`(?i)(?:/fprx/|fortiproxy-login)`)

func (f *FortiProxyFingerprinter) Name() string { return "fortinet-fortiproxy" }

func (f *FortiProxyFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode >= 200 && resp.StatusCode < 400 &&
		strings.ToLower(resp.Header.Get("Server")) == "xxxxxxxx-xxxxx"
}

func (f *FortiProxyFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil, nil
	}
	if strings.ToLower(resp.Header.Get("Server")) != "xxxxxxxx-xxxxx" {
		return nil, nil
	}
	if !fortiProxyTitleRegex.Match(body) && !fortiProxyPathRegex.Match(body) {
		return nil, nil
	}
	return &FingerprintResult{
		Technology: "fortinet-fortiproxy",
		CPEs:       []string{buildFortiProxyCPE("")},
		Metadata:   map[string]any{"vendor": "Fortinet", "product": "FortiProxy"},
	}, nil
}

func buildFortiProxyCPE(version string) string {
	if version == "" {
		return "cpe:2.3:o:fortinet:fortiproxy:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:o:fortinet:fortiproxy:%s:*:*:*:*:*:*:*", version)
}

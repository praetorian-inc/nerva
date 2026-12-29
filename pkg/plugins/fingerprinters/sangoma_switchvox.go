package fingerprinters

import (
	"bytes"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

const switchvoxMaxBodySize = 1 << 20

var (
	switchvoxAssetMarker    = []byte("javascript/common/switchvox/")
	switchvoxNamespaceRegex = regexp.MustCompile(`\bswitchvox\.lang\.[A-Za-z_]`)
	switchvoxPasswordRegex  = regexp.MustCompile(`(?i)<input\b[^>]*\btype\s*=\s*["']?password\b`)
	switchvoxVersionRegex   = regexp.MustCompile(`(?i)\bswitchvox\s+(?:version:?\s+|v)(\d{1,4}(?:\.\d{1,6}){1,3})(?:\s*\(\d{1,10}\))?\s*<`)
)

type SangomaSwitchvoxFingerprinter struct{}

func init() {
	Register(&SangomaSwitchvoxFingerprinter{})
}

func (f *SangomaSwitchvoxFingerprinter) Name() string {
	return "sangoma-switchvox"
}

func (f *SangomaSwitchvoxFingerprinter) ProbeEndpoint() string {
	return "/main"
}

func (f *SangomaSwitchvoxFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *SangomaSwitchvoxFingerprinter) Match(resp *http.Response) bool {
	return resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 500
}

func (f *SangomaSwitchvoxFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) {
		return nil, nil
	}
	if len(body) > switchvoxMaxBodySize {
		body = body[:switchvoxMaxBodySize]
	}
	if !isSwitchvoxPortal(body) {
		return nil, nil
	}

	version, cpeVersion := "", "*"
	if m := switchvoxVersionRegex.FindSubmatch(body); m != nil {
		version = string(m[1])
		cpeVersion = version
	}
	return &FingerprintResult{
		Technology: "sangoma-switchvox",
		Version:    version,
		CPEs:       []string{fmt.Sprintf("cpe:2.3:a:sangoma:switchvox:%s:*:*:*:*:*:*:*", cpeVersion)},
		Metadata: map[string]any{
			"vendor":  "Sangoma",
			"product": "Switchvox",
		},
	}, nil
}

func isSwitchvoxPortal(body []byte) bool {
	if bytes.Contains(body, switchvoxAssetMarker) || switchvoxNamespaceRegex.Match(body) {
		return true
	}
	title := strings.ToLower(extractHTMLTitle(body))
	return strings.Contains(title, "switchvox") && switchvoxPasswordRegex.Match(body)
}

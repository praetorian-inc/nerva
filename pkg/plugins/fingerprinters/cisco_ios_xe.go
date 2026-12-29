package fingerprinters

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

type CiscoIOSXEFingerprinter struct{}

func init() {
	Register(&CiscoIOSXEFingerprinter{})
}

var ciscoIOSXETitleRegex = regexp.MustCompile(`(?i)<title[^>]*>[^<]*(?:IOS[\s-]*XE|Web\s*Device\s*Manager)[^<]*</title>`)
var ciscoIOSXEVersionRegex = regexp.MustCompile(`(?i)(?:IOS[\s-]*XE|Cisco)[^<]{0,50}Version\s+(\d+\.\d+(?:\.\d+)*[a-z]?)`)

func (f *CiscoIOSXEFingerprinter) Name() string         { return "cisco-ios-xe" }
func (f *CiscoIOSXEFingerprinter) ProbeEndpoint() string { return "/webui" }
func (f *CiscoIOSXEFingerprinter) ProbeAccept() string   { return "text/html" }

func (f *CiscoIOSXEFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode >= 200 && resp.StatusCode < 400 &&
		strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cisco-ios")
}

func (f *CiscoIOSXEFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil, nil
	}
	if !strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cisco-ios") {
		return nil, nil
	}
	if !ciscoIOSXETitleRegex.Match(body) {
		return nil, nil
	}

	version := ""
	if m := ciscoIOSXEVersionRegex.FindSubmatch(body); m != nil {
		version = string(m[1])
	}

	return &FingerprintResult{
		Technology: "cisco-ios-xe",
		Version:    version,
		CPEs:       []string{buildCiscoIOSXECPE(version)},
		Metadata:   map[string]any{"vendor": "Cisco", "product": "IOS XE Web UI"},
	}, nil
}

func buildCiscoIOSXECPE(version string) string {
	if version == "" {
		return "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*"
	}
	return fmt.Sprintf("cpe:2.3:o:cisco:ios_xe:%s:*:*:*:*:*:*:*", version)
}

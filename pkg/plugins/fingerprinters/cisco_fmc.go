package fingerprinters

import (
	"bytes"
	"net/http"
	"regexp"
)

var (
	ciscoFMCBrand         = regexp.MustCompile(`(?i)(?:Firepower|Secure Firewall) Management Center`)
	ciscoFMCIcon          = []byte("/img/cisco-icon.svg")
	ciscoFMCDottedVersion = regexp.MustCompile(`['"]version['"]\s*:\s*['"]([0-9]{1,3}(?:\.[0-9]{1,3}){2,3})['"]`)
)

type CiscoFMCFingerprinter struct{}

func init() {
	Register(&CiscoFMCFingerprinter{})
}

func (f *CiscoFMCFingerprinter) Name() string {
	return "cisco-fmc"
}

func (f *CiscoFMCFingerprinter) ProbeEndpoint() string {
	return "/ui/login"
}

func (f *CiscoFMCFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *CiscoFMCFingerprinter) Match(resp *http.Response) bool {
	return resp != nil && resp.StatusCode == http.StatusOK
}

func (f *CiscoFMCFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || !bytes.Contains(body, ciscoFMCIcon) || !ciscoFMCBrand.Match(body) {
		return nil, nil
	}
	version, cpeVersion := "", "*"
	if m := ciscoFMCDottedVersion.FindSubmatch(body); m != nil {
		version = string(m[1])
		cpeVersion = version
	}
	return &FingerprintResult{
		Technology: "cisco-fmc",
		Version:    version,
		CPEs:       []string{"cpe:2.3:a:cisco:secure_firewall_management_center:" + cpeVersion + ":*:*:*:*:*:*:*"},
		Metadata: map[string]any{
			"vendor":  "Cisco",
			"product": "Secure Firewall Management Center",
		},
	}, nil
}

package fingerprinters

import (
	"net/http"
	"regexp"
)

var (
	ciscoISETitleRegex   = regexp.MustCompile(`(?i)<title>\s*Identity Services Engine\s*</title>|document\.title\s*=\s*(?:"Identity Services Engine"|'Identity Services Engine')`)
	ciscoISEVersionRegex = regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2})(?:\.[0-9]{1,5})?$`)
)

type CiscoISEFingerprinter struct{}

func init() {
	Register(&CiscoISEFingerprinter{})
}

func (f *CiscoISEFingerprinter) Name() string {
	return "cisco-ise"
}

func (f *CiscoISEFingerprinter) ProbeEndpoint() string {
	return "/admin/login.jsp"
}

func (f *CiscoISEFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *CiscoISEFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusForbidden
}

func (f *CiscoISEFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || !ciscoISETitleRegex.Match(body) {
		return nil, nil
	}

	version, cpeVersion := "", "*"
	if match := ciscoISEVersionRegex.FindStringSubmatch(resp.Header.Get("X-ISE-Version")); match != nil {
		version, cpeVersion = match[0], match[1]
	}

	return &FingerprintResult{
		Technology: "cisco-ise",
		Version:    version,
		CPEs:       []string{"cpe:2.3:a:cisco:identity_services_engine:" + cpeVersion + ":*:*:*:*:*:*:*"},
		Metadata:   map[string]any{"detection_method": "admin_login_page"},
	}, nil
}

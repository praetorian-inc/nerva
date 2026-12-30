package fingerprinters

import (
	"mime"
	"net/http"
	"regexp"
)

var (
	ciscoISETitleRegex   = regexp.MustCompile(`(?i)<title>\s*Identity Services Engine\s*</title>|document\.title\s*=\s*(?:"Identity Services Engine"|'Identity Services Engine')`)
	ciscoISEVersionRegex = regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2})(?:\.[0-9]{1,5})?$`)
	ciscoISEPortalRegex  = regexp.MustCompile(`["']cisco/ise/portalSession["']`)
)

type CiscoISEFingerprinter struct{}

func init() {
	Register(&CiscoISEFingerprinter{})
	Register(&CiscoISEPortalFingerprinter{})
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

	return ciscoISEResult("cisco-ise", version, cpeVersion, "admin_login_page"), nil
}

// CiscoISEPortalFingerprinter detects listeners that serve only end-user portals.
// Portal pages need a portal ID, but they all load this script and then require
// 'cisco/ise/portalSession' from it. The double slash is how ISE links to it.
type CiscoISEPortalFingerprinter struct{}

func (f *CiscoISEPortalFingerprinter) Name() string {
	return "cisco-ise-portal"
}

func (f *CiscoISEPortalFingerprinter) ProbeEndpoint() string {
	return "/portal//js/guest.app.js"
}

func (f *CiscoISEPortalFingerprinter) ProbeAccept() string {
	return "*/*"
}

func (f *CiscoISEPortalFingerprinter) Match(resp *http.Response) bool {
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return resp.StatusCode == http.StatusOK && mediaType != "text/html"
}

func (f *CiscoISEPortalFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || !ciscoISEPortalRegex.Match(body) {
		return nil, nil
	}
	// http.go keys metadata by Technology, so sharing "cisco-ise" would let one
	// result overwrite the other's metadata on hosts that serve both paths.
	return ciscoISEResult("cisco-ise-portal", "", "*", "portal_script"), nil
}

func ciscoISEResult(technology, version, cpeVersion, detectionMethod string) *FingerprintResult {
	return &FingerprintResult{
		Technology: technology,
		Version:    version,
		CPEs:       []string{"cpe:2.3:a:cisco:identity_services_engine:" + cpeVersion + ":*:*:*:*:*:*:*"},
		Metadata:   map[string]any{"detection_method": detectionMethod},
	}
}

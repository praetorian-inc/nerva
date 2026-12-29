package fingerprinters

import (
	"net/http"
	"regexp"
)

var (
	wingFTPServerRegex        = regexp.MustCompile(`(?i)^Wing FTP Server(?:[/(\s]|$)`)
	wingFTPServerVersionRegex = regexp.MustCompile(`(?i)^Wing FTP Server/([0-9]+(?:\.[0-9]+){1,3})(?:[(\s]|$)`)
	wingFTPTitleRegex         = regexp.MustCompile(`(?i)<title[^>]*>\s*(?:Wing FTP Server(?: - (?:Web Client|Administration))?|WingFTP Web Client)\s*</title>`)
	wingFTPFooterVersionRegex = regexp.MustCompile(`(?i)>\s*Wing FTP Server\s+v([0-9]+(?:\.[0-9]+){1,3})\s*<`)
)

type WingFTPFingerprinter struct{}

func init() {
	Register(&WingFTPFingerprinter{})
}

func (f *WingFTPFingerprinter) Name() string {
	return "wing-ftp"
}

func (f *WingFTPFingerprinter) Match(resp *http.Response) bool {
	return resp.StatusCode >= 200 && resp.StatusCode < 500
}

func (f *WingFTPFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	serverHeader := resp.Header.Get("Server")

	var detectionMethod string
	switch {
	case wingFTPServerRegex.MatchString(serverHeader):
		detectionMethod = "server_header"
	case wingFTPTitleRegex.Match(body):
		detectionMethod = "title"
	default:
		return nil, nil
	}

	metadata := map[string]any{
		"vendor":           "Wing FTP Software",
		"product":          "Wing FTP Server",
		"detection_method": detectionMethod,
	}
	if serverHeader != "" {
		metadata["server_header"] = sanitizeHTTPHeaderValue(serverHeader)
	}

	version := wingFTPVersion(serverHeader, body)
	cpeVersion := version
	if cpeVersion == "" {
		cpeVersion = "*"
	}

	return &FingerprintResult{
		Technology: "wing-ftp",
		Version:    version,
		CPEs:       []string{"cpe:2.3:a:wftpserver:wing_ftp_server:" + cpeVersion + ":*:*:*:*:*:*:*"},
		Metadata:   metadata,
	}, nil
}

func wingFTPVersion(serverHeader string, body []byte) string {
	if m := wingFTPServerVersionRegex.FindStringSubmatch(serverHeader); m != nil {
		return m[1]
	}
	if m := wingFTPFooterVersionRegex.FindSubmatch(body); m != nil {
		return string(m[1])
	}
	return ""
}

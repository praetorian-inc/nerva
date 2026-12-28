package fingerprinters

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const citrixNetScalerVersionName = "citrix-netscaler-version"

func init() {
	Register(&CitrixNetScalerVersionFingerprinter{})
}

type CitrixNetScalerVersionFingerprinter struct{}

func (f *CitrixNetScalerVersionFingerprinter) Name() string {
	return citrixNetScalerVersionName
}

func (f *CitrixNetScalerVersionFingerprinter) ProbeEndpoint() string {
	return "/vpn/js/rdx/core/lang/rdx_en.json.gz"
}

func (f *CitrixNetScalerVersionFingerprinter) ProbeAccept() string {
	return "*/*"
}

func (f *CitrixNetScalerVersionFingerprinter) Match(resp *http.Response) bool {
	return resp != nil && resp.StatusCode == http.StatusOK
}

func (f *CitrixNetScalerVersionFingerprinter) Fingerprint(_ *http.Response, body []byte) (*FingerprintResult, error) {
	stamp, ok := citrixNetScalerRDXStamp(body)
	if !ok {
		return nil, nil
	}
	return citrixNetScalerVersionResult(stamp), nil
}

func citrixNetScalerRDXStamp(body []byte) (uint32, bool) {
	if len(body) < 10 || !bytes.Equal(body[:4], []byte{0x1f, 0x8b, 0x08, 0x08}) {
		return 0, false
	}
	limit := 10 + 64
	if limit > len(body) {
		limit = len(body)
	}
	nul := bytes.IndexByte(body[10:limit], 0)
	if nul < 0 || string(body[10:10+nul]) != "rdx_en.json" {
		return 0, false
	}
	return binary.LittleEndian.Uint32(body[4:8]), true
}

func citrixNetScalerVersionResult(stamp uint32) *FingerprintResult {
	result := &FingerprintResult{
		Technology: citrixNetScalerVersionName,
		CPEs:       []string{buildCitrixNetScalerCPE("")},
		Metadata: map[string]any{
			"detection_method": "rdx_en_gzip_mtime",
			"version_status":   "undetermined",
			"rdx_en_stamp":     stamp,
			"rdx_en_date":      time.Unix(int64(stamp), 0).UTC().Format(time.RFC3339),
		},
	}
	if stamp == 0 {
		return result
	}
	build, ok := citrixNetScalerMTIMEBuilds[stamp]
	if !ok {
		return result
	}
	if _, parsed := parseCitrixNetScalerBuild(build); !parsed {
		return result
	}
	result.Version = build
	result.CPEs = []string{buildCitrixNetScalerCPE(build)}
	result.Metadata["version_status"] = "resolved"
	affected, eol, threshold := ctx697096Affected(build)
	if !affected {
		return result
	}
	result.Severity = plugins.SeverityHigh
	result.SecurityFindings = []plugins.SecurityFinding{
		citrixNetScalerCTX697096Finding(stamp, build, eol, threshold),
	}
	return result
}

func parseCitrixNetScalerBuild(version string) ([4]int, bool) {
	var fields [4]string
	count := 0
	start := 0
	for i := 0; i <= len(version); i++ {
		if i < len(version) && version[i] != '.' && version[i] != '-' {
			continue
		}
		if i == start || count == len(fields) {
			return [4]int{}, false
		}
		fields[count] = version[start:i]
		count++
		start = i + 1
	}
	if count != len(fields) {
		return [4]int{}, false
	}
	var build [4]int
	for i, field := range fields {
		for _, r := range field {
			if r < '0' || r > '9' {
				return [4]int{}, false
			}
		}
		n, err := strconv.Atoi(field)
		if err != nil {
			return [4]int{}, false
		}
		build[i] = n
	}
	return build, true
}

func citrixBuildBefore(left, right [4]int) bool {
	for i := range left {
		if left[i] != right[i] {
			return left[i] < right[i]
		}
	}
	return false
}

func ctx697096Affected(version string) (affected bool, eol bool, threshold string) {
	build, ok := parseCitrixNetScalerBuild(version)
	if !ok {
		return false, false, ""
	}
	major, minor, firmware, patch := build[0], build[1], build[2], build[3]
	if major == 13 && minor == 1 && firmware == 37 {
		if patch < 279 {
			return true, false, "13.1-37.279"
		}
		return false, false, ""
	}
	if major == 14 && minor == 1 {
		if citrixBuildBefore(build, [4]int{14, 1, 73, 37}) {
			return true, false, "14.1-73.37"
		}
		return false, false, ""
	}
	if major == 13 && minor == 1 {
		if citrixBuildBefore(build, [4]int{13, 1, 64, 23}) {
			return true, false, "13.1-64.23"
		}
		return false, false, ""
	}
	if (major == 11 && minor == 1) || (major == 12 && minor == 0) || (major == 12 && minor == 1) || (major == 13 && minor == 0) {
		return true, true, ""
	}
	return false, false, ""
}

func citrixNetScalerCTX697096Finding(stamp uint32, build string, eol bool, threshold string) plugins.SecurityFinding {
	description := fmt.Sprintf("Citrix NetScaler %s is below %s (CTX697096; CVE-2026-88771 and CVE-2026-88772). Exploitability was not validated; this is a version-inference finding only. CVE-2026-88772 additionally requires DTLS, which is on by default on VPN vservers and is not observable from this probe.", build, threshold)
	recommendation := "Upgrade to the branch fixed build or later: 14.1-73.37, 13.1-64.23, or 13.1-37.279 for 13.1-FIPS/NDcPP."
	if eol {
		description = fmt.Sprintf("Citrix NetScaler %s is an end-of-life build with no CTX697096 fix (CVE-2026-88771 and CVE-2026-88772). Exploitability was not validated; this is a version-inference finding only. CVE-2026-88772 additionally requires DTLS, which is on by default on VPN vservers and is not observable from this probe.", build)
		recommendation = "This branch is end of life and no vendor fix will ship. Replace it with a supported build at or above 14.1-73.37, 13.1-64.23, or 13.1-37.279 for 13.1-FIPS/NDcPP."
	}
	return plugins.SecurityFinding{
		ID:             "citrix-netscaler-ctx697096",
		Severity:       plugins.SeverityHigh,
		Title:          "Citrix NetScaler CTX697096 (version-inferred)",
		Description:    description,
		Impact:         "An unauthenticated attacker may execute arbitrary commands on a vulnerable NetScaler ADC or Gateway (CVE-2026-88771, CVSS 9.5). This finding is version-inferred from the firmware compile time, not confirmed by an exploit check.",
		Recommendation: recommendation,
		CVSS:           "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
		Evidence:       fmt.Sprintf("rdx_en.json.gz gzip MTIME %d maps to %s", stamp, build),
	}
}

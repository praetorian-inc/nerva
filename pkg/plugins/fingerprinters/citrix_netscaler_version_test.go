package fingerprinters

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func citrixRDXGzip(t *testing.T, name string, stamp uint32) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Name = name
	if stamp != 0 {
		w.ModTime = time.Unix(int64(stamp), 0)
	}
	_, err := w.Write([]byte(`{}`))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func TestCitrixNetScalerVersion_Identity(t *testing.T) {
	fp := &CitrixNetScalerVersionFingerprinter{}
	assert.Equal(t, "citrix-netscaler-version", fp.Name())
	assert.Equal(t, "/vpn/js/rdx/core/lang/rdx_en.json.gz", fp.ProbeEndpoint())
	assert.Equal(t, "*/*", fp.ProbeAccept())

	saved := httpFingerprinters
	t.Cleanup(func() { httpFingerprinters = saved })
	httpFingerprinters = nil
	Register(fp)
	assert.Equal(t, fp.ProbeEndpoint(), GetProbeEndpoints()["citrix-netscaler-version"])
}

func TestCitrixNetScalerVersion_StampMapsToOwnBuild(t *testing.T) {
	fp := &CitrixNetScalerVersionFingerprinter{}
	cases := []struct {
		stamp uint32
		build string
	}{
		{stamp: 1762663520, build: "13.1-61.23"},
		{stamp: 1762655407, build: "14.1-56.74"},
	}
	for _, tc := range cases {
		t.Run(tc.build, func(t *testing.T) {
			result, err := fp.Fingerprint(&http.Response{StatusCode: http.StatusOK}, citrixRDXGzip(t, "rdx_en.json", tc.stamp))
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, "citrix-netscaler-version", result.Technology)
			assert.Equal(t, tc.build, result.Version)
			assert.Equal(t, []string{buildCitrixNetScalerCPE(tc.build)}, result.CPEs)
			assert.Equal(t, "rdx_en_gzip_mtime", result.Metadata["detection_method"])
			assert.Equal(t, "resolved", result.Metadata["version_status"])
			assert.Equal(t, tc.stamp, result.Metadata["rdx_en_stamp"])
			assert.Equal(t, time.Unix(int64(tc.stamp), 0).UTC().Format(time.RFC3339), result.Metadata["rdx_en_date"])
		})
	}
}

func TestCitrixNetScalerVersion_AffectedBuildsEmitFinding(t *testing.T) {
	fp := &CitrixNetScalerVersionFingerprinter{}
	cases := []struct {
		stamp     uint32
		build     string
		eol       bool
		threshold string
	}{
		{stamp: 1762655407, build: "14.1-56.74", threshold: "14.1-73.37"},
		{stamp: 1762663520, build: "13.1-61.23", threshold: "13.1-64.23"},
		{stamp: 1761904279, build: "13.1-37.250", threshold: "13.1-37.279"},
		{stamp: 1695316368, build: "12.1-55.300", eol: true},
		{stamp: 1702908964, build: "12.1-65.39", eol: true},
		{stamp: 1674582275, build: "13.0-90.7", eol: true},
		{stamp: 1634064549, build: "11.1-65.23", eol: true},
		{stamp: 1591024587, build: "12.0-63.21", eol: true},
	}
	for _, tc := range cases {
		t.Run(tc.build, func(t *testing.T) {
			result, err := fp.Fingerprint(&http.Response{StatusCode: http.StatusOK}, citrixRDXGzip(t, "rdx_en.json", tc.stamp))
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, tc.build, result.Version)
			assert.Equal(t, plugins.SeverityHigh, result.Severity)
			require.Len(t, result.SecurityFindings, 1)
			finding := result.SecurityFindings[0]
			assert.Equal(t, "citrix-netscaler-ctx697096", finding.ID)
			assert.Equal(t, plugins.SeverityHigh, finding.Severity)
			assert.Equal(t, "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", finding.CVSS)
			assert.Equal(t, "Citrix NetScaler CTX697096 (version-inferred)", finding.Title)
			assert.Equal(t, "An unauthenticated attacker may execute arbitrary commands on a vulnerable NetScaler ADC or Gateway (CVE-2026-88771, CVSS 9.5). This finding is version-inferred from the firmware compile time, not confirmed by an exploit check.", finding.Impact)
			assert.Equal(t, fmt.Sprintf("rdx_en.json.gz gzip MTIME %d maps to %s", tc.stamp, tc.build), finding.Evidence)
			if tc.eol {
				assert.Equal(t, fmt.Sprintf("Citrix NetScaler %s is an end-of-life build with no CTX697096 fix (CVE-2026-88771 and CVE-2026-88772). Exploitability was not validated; this is a version-inference finding only. CVE-2026-88772 additionally requires DTLS, which is on by default on VPN vservers and is not observable from this probe.", tc.build), finding.Description)
				assert.Equal(t, "This branch is end of life and no vendor fix will ship. Replace it with a supported build at or above 14.1-73.37, 13.1-64.23, or 13.1-37.279 for 13.1-FIPS/NDcPP.", finding.Recommendation)
			} else {
				assert.Equal(t, fmt.Sprintf("Citrix NetScaler %s is below %s (CTX697096; CVE-2026-88771 and CVE-2026-88772). Exploitability was not validated; this is a version-inference finding only. CVE-2026-88772 additionally requires DTLS, which is on by default on VPN vservers and is not observable from this probe.", tc.build, tc.threshold), finding.Description)
				assert.Equal(t, "Upgrade to the branch fixed build or later: 14.1-73.37, 13.1-64.23, or 13.1-37.279 for 13.1-FIPS/NDcPP.", finding.Recommendation)
			}
		})
	}
}

func TestCitrixNetScalerVersion_PatchedBuildEmitsNoFinding(t *testing.T) {
	const unvendoredStamp uint32 = 1
	const patchedBuild = "14.1-73.37"
	_, alreadyVendored := citrixNetScalerMTIMEBuilds[unvendoredStamp]
	require.False(t, alreadyVendored)

	citrixNetScalerMTIMEBuilds[unvendoredStamp] = patchedBuild
	t.Cleanup(func() { delete(citrixNetScalerMTIMEBuilds, unvendoredStamp) })

	fp := &CitrixNetScalerVersionFingerprinter{}
	fixed, err := fp.Fingerprint(&http.Response{StatusCode: http.StatusOK}, citrixRDXGzip(t, "rdx_en.json", unvendoredStamp))
	require.NoError(t, err)
	require.NotNil(t, fixed)
	assert.Equal(t, patchedBuild, fixed.Version)
	assert.Equal(t, "resolved", fixed.Metadata["version_status"])
	assert.Empty(t, fixed.SecurityFindings)
	assert.Empty(t, fixed.Severity)
}

func TestCtx697096Affected(t *testing.T) {
	cases := []struct {
		version   string
		affected  bool
		threshold string
	}{
		{version: "14.1-73.36", affected: true, threshold: "14.1-73.37"},
		{version: "14.1-73.37", affected: false},
		{version: "14.1-73.38", affected: false},
		{version: "14.1.73.36", affected: true, threshold: "14.1-73.37"},
		{version: "13.1-64.22", affected: true, threshold: "13.1-64.23"},
		{version: "13.1-64.23", affected: false},
		{version: "13.1-64.24", affected: false},
		{version: "13.1-37.278", affected: true, threshold: "13.1-37.279"},
		{version: "13.1-37.99", affected: true, threshold: "13.1-37.279"},
		{version: "13.1-37.279", affected: false},
		{version: "13.1-37.280", affected: false},
		{version: "13.1.37.279", affected: false},
		{version: "13.1-9.112", affected: true, threshold: "13.1-64.23"},
		{version: "14.2-0.1", affected: false},
		{version: "15.0-0.1", affected: false},
		{version: "12.2-0.1", affected: false},
		{version: "10.5-0.1", affected: false},
	}
	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			affected, _, threshold := ctx697096Affected(tc.version)
			assert.Equal(t, tc.affected, affected)
			assert.Equal(t, tc.threshold, threshold)
		})
	}
}

func TestCitrixNetScalerVersion_NoFindingWhenUndetermined(t *testing.T) {
	fp := &CitrixNetScalerVersionFingerprinter{}
	assert.False(t, fp.Match(nil))
	for _, code := range []int{http.StatusNotFound, http.StatusFound, http.StatusInternalServerError} {
		assert.False(t, fp.Match(&http.Response{StatusCode: code}), code)
	}
	assert.True(t, fp.Match(&http.Response{StatusCode: http.StatusOK}))

	misses := [][]byte{
		nil,
		{},
		{0x1f, 0x8b, 0x08, 0x08, 0x11, 0x22, 0x33, 0x44},
		[]byte("<html><body>/vpn/js/rdx/core/lang/rdx_en.json.gz</body></html>"),
		{0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0},
		citrixRDXGzip(t, "other.json", 1762663520),
	}
	for _, body := range misses {
		result, err := fp.Fingerprint(&http.Response{StatusCode: http.StatusOK}, body)
		require.NoError(t, err)
		assert.Nil(t, result)
	}

	zeroBody := citrixRDXGzip(t, "rdx_en.json", 0)
	zero, err := fp.Fingerprint(&http.Response{StatusCode: http.StatusOK}, zeroBody)
	require.NoError(t, err)
	require.NotNil(t, zero)
	assert.Equal(t, "citrix-netscaler-version", zero.Technology)
	assert.Empty(t, zero.Version)
	assert.Equal(t, uint32(0), zero.Metadata["rdx_en_stamp"])
	assert.Equal(t, "undetermined", zero.Metadata["version_status"])
	assert.Empty(t, zero.SecurityFindings)
	assert.Empty(t, zero.Severity)
	assert.Equal(t, []string{buildCitrixNetScalerCPE("")}, zero.CPEs)

	const unmapped uint32 = 4000000000
	unknown, err := fp.Fingerprint(&http.Response{StatusCode: http.StatusOK}, citrixRDXGzip(t, "rdx_en.json", unmapped))
	require.NoError(t, err)
	require.NotNil(t, unknown)
	assert.Empty(t, unknown.Version)
	assert.Equal(t, "undetermined", unknown.Metadata["version_status"])
	assert.Empty(t, unknown.SecurityFindings)
	assert.Empty(t, unknown.Severity)
	assert.Equal(t, unmapped, unknown.Metadata["rdx_en_stamp"])
}

func TestCitrixNetScalerFingerprinter_NotActive(t *testing.T) {
	_, ok := any(&CitrixNetScalerFingerprinter{}).(ActiveHTTPFingerprinter)
	assert.False(t, ok)
}

func TestCitrixNetScalerVersion_MetadataHasNoHash(t *testing.T) {
	assert.Len(t, citrixNetScalerMTIMEBuilds, 219)
	fp := &CitrixNetScalerVersionFingerprinter{}
	for _, stamp := range []uint32{1762663520, 0, 4000000000} {
		result, err := fp.Fingerprint(&http.Response{StatusCode: http.StatusOK}, citrixRDXGzip(t, "rdx_en.json", stamp))
		require.NoError(t, err)
		require.NotNil(t, result)
		for key := range result.Metadata {
			assert.NotContains(t, key, "hash")
		}
	}
}

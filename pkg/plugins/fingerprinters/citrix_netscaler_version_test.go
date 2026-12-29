package fingerprinters

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func citrixGzipPayload(t *testing.T, name string, stamp uint32, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Name = name
	if stamp != 0 {
		w.ModTime = time.Unix(int64(stamp), 0)
	}
	_, err := w.Write(payload)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func citrixRDXGzip(t *testing.T, name string, stamp uint32) []byte {
	t.Helper()
	return citrixGzipPayload(t, name, stamp, []byte(`{}`))
}

func citrixLargeRDXGzip(t *testing.T, stamp uint32) []byte {
	t.Helper()
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < 64; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"k%02d_%x":"v_%x_%d"`, i, (i*37+13)%997, (i*73+29)%991, i*i+17)
	}
	b.WriteByte('}')
	inner := citrixGzipPayload(t, "rdx_en.json", stamp, []byte(b.String()))
	require.Greater(t, len(inner), 128)
	return inner
}

func TestCitrixNetScalerVersion_Identity(t *testing.T) {
	fp := &CitrixNetScalerVersionFingerprinter{}
	assert.Equal(t, "citrix-netscaler-version", fp.Name())
	assert.Equal(t, "/vpn/js/rdx/core/lang/rdx_en.json.gz", fp.ProbeEndpoint())
	assert.Equal(t, "*/*", fp.ProbeAccept())
	assert.Equal(t, "gzip", fp.ProbeAcceptEncoding())

	saved := httpFingerprinters
	t.Cleanup(func() { httpFingerprinters = saved })
	httpFingerprinters = nil
	Register(fp)
	assert.Equal(t, fp.ProbeEndpoint(), GetProbeEndpoints()["citrix-netscaler-version"])
}

func TestCitrixNetScalerVersion_BuildTableInvariants(t *testing.T) {
	assert.Len(t, citrixNetScalerMTIMEBuilds, 221)
	for stamp, build := range citrixNetScalerMTIMEBuilds {
		assert.NotZero(t, stamp, "build %q", build)
		_, ok := parseCitrixNetScalerBuild(build)
		assert.True(t, ok, "stamp %d build %q", stamp, build)
	}
}

func TestCitrixNetScalerVersion_StampMapsToOwnBuild(t *testing.T) {
	fp := &CitrixNetScalerVersionFingerprinter{}
	cases := []struct {
		stamp uint32
		build string
	}{
		{stamp: 1762663520, build: "13.1-61.23"},
		{stamp: 1762655407, build: "14.1-56.74"},
		{stamp: 1768297927, build: "13.1-61.26"},
		{stamp: 1772953492, build: "13.1-37.262"},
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
		{stamp: 1768297927, build: "13.1-61.26", threshold: "13.1-64.23"},
		{stamp: 1772953492, build: "13.1-37.262", threshold: "13.1-37.279"},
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
	assert.Equal(t, []string{buildCitrixNetScalerCPE(patchedBuild)}, fixed.CPEs)
	assert.Equal(t, "resolved", fixed.Metadata["version_status"])
	assert.Empty(t, fixed.SecurityFindings)
	assert.Empty(t, fixed.Severity)
}

func TestCtx697096Affected(t *testing.T) {
	cases := []struct {
		version   string
		affected  bool
		eol       bool
		threshold string
	}{
		{version: "14.1-72.999", affected: true, threshold: "14.1-73.37"},
		{version: "14.1-73.36", affected: true, threshold: "14.1-73.37"},
		{version: "14.1-73.37", affected: false},
		{version: "14.1-73.38", affected: false},
		{version: "14.1-74.0", affected: false},
		{version: "14.1.73.36", affected: true, threshold: "14.1-73.37"},
		{version: "13.1-36.999", affected: true, threshold: "13.1-64.23"},
		{version: "13.1-38.0", affected: true, threshold: "13.1-64.23"},
		{version: "13.1-64.22", affected: true, threshold: "13.1-64.23"},
		{version: "13.1-64.23", affected: false},
		{version: "13.1-64.24", affected: false},
		{version: "13.1-37.278", affected: true, threshold: "13.1-37.279"},
		{version: "13.1-37.99", affected: true, threshold: "13.1-37.279"},
		{version: "13.1-37.279", affected: false},
		{version: "13.1-37.280", affected: false},
		{version: "13.1.37.279", affected: false},
		{version: "13.1-9.112", affected: true, threshold: "13.1-64.23"},
		{version: "11.1-65.23", affected: true, eol: true},
		{version: "12.0-63.21", affected: true, eol: true},
		{version: "12.1-55.333", affected: true, eol: true},
		{version: "13.0-92.31", affected: true, eol: true},
		{version: "14.2-0.1", affected: false},
		{version: "15.0-0.1", affected: false},
		{version: "12.2-0.1", affected: false},
		{version: "10.5-0.1", affected: false},
		{version: "", affected: false},
		{version: "14.1-73", affected: false},
		{version: "14.1-73.37.1", affected: false},
		{version: "14.1--73.37", affected: false},
		{version: "14.1-73.abc", affected: false},
		{version: "14.1-73.999999999999999999999", affected: false},
	}
	for _, tc := range cases {
		name := tc.version
		if name == "" {
			name = "empty"
		}
		t.Run(name, func(t *testing.T) {
			affected, eol, threshold := ctx697096Affected(tc.version)
			assert.Equal(t, tc.affected, affected)
			assert.Equal(t, tc.eol, eol)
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

	gzipN := []byte{
		0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
		0xab, 0xae, 0xe5, 0x02, 0x00, 0x06, 0xb0, 0xa1, 0xdd, 0x03, 0x00, 0x00, 0x00,
	}
	require.Len(t, gzipN, 23)

	misses := [][]byte{
		nil,
		{},
		{0x1f, 0x8b, 0x08, 0x08, 0x11, 0x22, 0x33, 0x44},
		[]byte("<html><body>/vpn/js/rdx/core/lang/rdx_en.json.gz</body></html>"),
		{0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0},
		citrixRDXGzip(t, "other.json", 1762663520),
		citrixGzipPayload(t, "", 0, []byte("{}\n")),
		gzipN,
	}
	for _, body := range misses {
		result, err := fp.Fingerprint(&http.Response{StatusCode: http.StatusOK}, body)
		require.NoError(t, err)
		assert.Nil(t, result)
	}

	var extraFlagsBuf bytes.Buffer
	extraW := gzip.NewWriter(&extraFlagsBuf)
	extraW.Comment = "netscaler"
	extraW.Name = "rdx_en.json"
	extraW.ModTime = time.Unix(1768297927, 0)
	_, err := extraW.Write([]byte(`{}`))
	require.NoError(t, err)
	require.NoError(t, extraW.Close())
	extraResult, err := fp.Fingerprint(&http.Response{StatusCode: http.StatusOK}, extraFlagsBuf.Bytes())
	require.NoError(t, err)
	require.NotNil(t, extraResult)
	assert.Equal(t, "13.1-61.26", extraResult.Version)
	assert.Equal(t, "resolved", extraResult.Metadata["version_status"])

	zeroBody := citrixRDXGzip(t, "rdx_en.json", 0)
	zero, err := fp.Fingerprint(&http.Response{StatusCode: http.StatusOK}, zeroBody)
	require.NoError(t, err)
	require.NotNil(t, zero)
	assert.Equal(t, "citrix-netscaler-version", zero.Technology)
	assert.Empty(t, zero.Version)
	assert.Equal(t, uint32(0), zero.Metadata["rdx_en_stamp"])
	assert.NotContains(t, zero.Metadata, "rdx_en_date")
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

func TestCitrixNetScalerVersion_ContentEncodingGzip(t *testing.T) {
	fp := &CitrixNetScalerVersionFingerprinter{}
	const (
		stamp6126 uint32 = 1768297927
		stamp3726 uint32 = 1772953492
	)
	directBody := citrixRDXGzip(t, "rdx_en.json", stamp6126)
	doubleGzip6126 := citrixGzipPayload(t, "", 0, citrixLargeRDXGzip(t, stamp6126))
	doubleGzip3726 := citrixGzipPayload(t, "", 0, citrixLargeRDXGzip(t, stamp3726))
	smallInner := citrixRDXGzip(t, "rdx_en.json", stamp6126)
	require.LessOrEqual(t, len(smallInner), 128)
	smallDoubleWithGarbage := append(citrixGzipPayload(t, "", 0, smallInner), []byte("NOT-GZIP-TRAILING-GARBAGE")...)

	cases := []struct {
		name             string
		nilResp          bool
		contentEncodings []string
		body             []byte
		wantVersion      string
		wantStamp        uint32
		wantFinding      bool
	}{
		{
			name:             "direct raw rdx_en.json.gz with Content-Encoding gzip",
			contentEncodings: []string{"gzip"},
			body:             directBody,
			wantVersion:      "13.1-61.26",
			wantStamp:        stamp6126,
			wantFinding:      true,
		},
		{
			name:             "double-gzipped rdx_en.json.gz with Content-Encoding gzip",
			contentEncodings: []string{"gzip"},
			body:             doubleGzip6126,
			wantVersion:      "13.1-61.26",
			wantStamp:        stamp6126,
			wantFinding:      true,
		},
		{
			name:             "double-gzipped rdx_en.json.gz with Content-Encoding x-gzip",
			contentEncodings: []string{"x-gzip"},
			body:             doubleGzip3726,
			wantVersion:      "13.1-37.262",
			wantStamp:        stamp3726,
			wantFinding:      true,
		},
		{
			name:             "Content-Encoding br, gzip outermost gzip matches",
			contentEncodings: []string{"br, gzip"},
			body:             doubleGzip6126,
			wantVersion:      "13.1-61.26",
			wantStamp:        stamp6126,
			wantFinding:      true,
		},
		{
			name:             "Content-Encoding gzip, br outermost br returns nil",
			contentEncodings: []string{"gzip, br"},
			body:             doubleGzip6126,
		},
		{
			name:             "multiple Content-Encoding headers outermost gzip matches",
			contentEncodings: []string{"br", "gzip"},
			body:             doubleGzip6126,
			wantVersion:      "13.1-61.26",
			wantStamp:        stamp6126,
			wantFinding:      true,
		},
		{
			name:             "mixed case whitespace GZIP matches",
			contentEncodings: []string{" GZIP "},
			body:             doubleGzip6126,
			wantVersion:      "13.1-61.26",
			wantStamp:        stamp6126,
			wantFinding:      true,
		},
		{
			name:             "mixed case whitespace X-GZIP matches",
			contentEncodings: []string{" X-GZIP "},
			body:             doubleGzip3726,
			wantVersion:      "13.1-37.262",
			wantStamp:        stamp3726,
			wantFinding:      true,
		},
		{
			name: "double-gzipped rdx_en.json.gz without Content-Encoding",
			body: doubleGzip6126,
		},
		{
			name:             "non-gzip Content-Encoding br",
			contentEncodings: []string{"br"},
			body:             doubleGzip6126,
		},
		{
			name:             "non-gzip Content-Encoding deflate",
			contentEncodings: []string{"deflate"},
			body:             doubleGzip6126,
		},
		{
			name:             "non-gzip Content-Encoding identity",
			contentEncodings: []string{"identity"},
			body:             doubleGzip6126,
		},
		{
			name:    "nil response with double-gzipped body",
			nilResp: true,
			body:    doubleGzip6126,
		},
		{
			name:             "unrelated gzipped JSON with Content-Encoding gzip",
			contentEncodings: []string{"gzip"},
			body:             citrixGzipPayload(t, "", 0, []byte(`{"status":"ok","items":[1,2,3]}`)),
		},
		{
			name:             "unrelated gzipped HTML with Content-Encoding gzip",
			contentEncodings: []string{"gzip"},
			body:             citrixGzipPayload(t, "", 0, []byte(`<html><head><title>Home</title></head><body>ok</body></html>`)),
		},
		{
			name:             "plaintext HTML with Content-Encoding gzip",
			contentEncodings: []string{"gzip"},
			body:             []byte("<html>not gzip</html>"),
		},
		{
			name:             "empty body with Content-Encoding gzip",
			contentEncodings: []string{"gzip"},
			body:             nil,
		},
		{
			name:             "empty gzip stream with Content-Encoding gzip",
			contentEncodings: []string{"gzip"},
			body:             citrixGzipPayload(t, "", 0, nil),
		},
		{
			name:             "truncated gzip bytes with Content-Encoding gzip",
			contentEncodings: []string{"gzip"},
			body:             doubleGzip6126[:12],
		},
		{
			name:             "corrupt bytes with Content-Encoding gzip",
			contentEncodings: []string{"gzip"},
			body:             []byte{0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff, 0xde, 0xad, 0xbe, 0xef},
		},
		{
			name:             "small double-gzipped with trailing non-gzip garbage",
			contentEncodings: []string{"gzip"},
			body:             smallDoubleWithGarbage,
			wantVersion:      "13.1-61.26",
			wantStamp:        stamp6126,
			wantFinding:      true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var resp *http.Response
			if !tc.nilResp {
				resp = &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
				}
				for _, enc := range tc.contentEncodings {
					resp.Header.Add("Content-Encoding", enc)
				}
			}
			result, err := fp.Fingerprint(resp, tc.body)
			require.NoError(t, err)
			if tc.wantVersion == "" {
				assert.Nil(t, result)
				return
			}
			require.NotNil(t, result)
			assert.Equal(t, "citrix-netscaler-version", result.Technology)
			assert.Equal(t, tc.wantVersion, result.Version)
			assert.Equal(t, []string{buildCitrixNetScalerCPE(tc.wantVersion)}, result.CPEs)
			assert.Equal(t, "resolved", result.Metadata["version_status"])
			assert.Equal(t, tc.wantStamp, result.Metadata["rdx_en_stamp"])
			if tc.wantFinding {
				assert.Equal(t, plugins.SeverityHigh, result.Severity)
				require.Len(t, result.SecurityFindings, 1)
				assert.Equal(t, "citrix-netscaler-ctx697096", result.SecurityFindings[0].ID)
				assert.Equal(t, plugins.SeverityHigh, result.SecurityFindings[0].Severity)
			}
		})
	}
}

func TestCitrixNetScalerVersion_MetadataHasNoHash(t *testing.T) {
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

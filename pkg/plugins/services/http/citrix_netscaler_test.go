package http

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func gzipBytes(t *testing.T, name string, stamp uint32, payload []byte) []byte {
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

func citrixNetScalerHandler(contentEncoding string, body []byte) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Add("Set-Cookie", "NSC_AAAC=1; Path=/")
		_, _ = w.Write([]byte(`<html><head><title class="_ctxstxt_NetscalerGateway">NetScaler Gateway</title></head><body></body></html>`))
	})
	mux.HandleFunc("/vpn/js/rdx/core/lang/rdx_en.json.gz", func(w http.ResponseWriter, _ *http.Request) {
		if contentEncoding != "" {
			w.Header().Set("Content-Encoding", contentEncoding)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
	return mux
}

func assertNoCitrixFinding(t *testing.T, service *plugins.Service) {
	t.Helper()
	assert.False(t, service.AnonymousAccess)
	for _, finding := range service.SecurityFindings {
		assert.NotContains(t, finding.ID, "citrix-netscaler")
	}
}

func assertCitrixHighFinding(t *testing.T, service *plugins.Service) {
	t.Helper()
	var ctxFinding *plugins.SecurityFinding
	for i := range service.SecurityFindings {
		if service.SecurityFindings[i].ID == "citrix-netscaler-ctx697096" {
			ctxFinding = &service.SecurityFindings[i]
			break
		}
	}
	require.NotNil(t, ctxFinding)
	assert.Equal(t, plugins.SeverityHigh, ctxFinding.Severity)
}

func TestCitrixNetScaler_HTTP(t *testing.T) {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < 64; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"k%02d_%x":"v_%x_%d"`, i, (i*37+13)%997, (i*73+29)%991, i*i+17)
	}
	b.WriteByte('}')
	largeInner := gzipBytes(t, "rdx_en.json", 1768297927, []byte(b.String()))
	require.Greater(t, len(largeInner), 128)

	gzipN := []byte{
		0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
		0xab, 0xae, 0xe5, 0x02, 0x00, 0x06, 0xb0, 0xa1, 0xdd, 0x03, 0x00, 0x00, 0x00,
	}
	require.Len(t, gzipN, 23)

	cases := []struct {
		name            string
		contentEncoding string
		body            []byte
		wantTech        string
		wantCPE         string
		wantStatus      string
		wantStamp       uint32
		wantFinding     bool
	}{
		{
			name:        "raw gzip without Content-Encoding",
			body:        gzipBytes(t, "rdx_en.json", 1762655407, []byte(`{}`)),
			wantTech:    "citrix-netscaler-version:14.1-56.74",
			wantCPE:     "cpe:2.3:a:citrix:netscaler_application_delivery_controller:14.1-56.74:*:*:*:*:*:*:*",
			wantStatus:  "resolved",
			wantStamp:   1762655407,
			wantFinding: true,
		},
		{
			name:            "Content-Encoding gzip 13.1-61.26",
			contentEncoding: "gzip",
			body:            gzipBytes(t, "rdx_en.json", 1768297927, []byte(`{}`)),
			wantTech:        "citrix-netscaler-version:13.1-61.26",
			wantCPE:         "cpe:2.3:a:citrix:netscaler_application_delivery_controller:13.1-61.26:*:*:*:*:*:*:*",
			wantStatus:      "resolved",
			wantStamp:       1768297927,
			wantFinding:     true,
		},
		{
			name:            "Content-Encoding gzip 13.1-37.262",
			contentEncoding: "gzip",
			body:            gzipBytes(t, "rdx_en.json", 1772953492, []byte(`{}`)),
			wantTech:        "citrix-netscaler-version:13.1-37.262",
			wantCPE:         "cpe:2.3:a:citrix:netscaler_application_delivery_controller:13.1-37.262:*:*:*:*:*:*:*",
			wantStatus:      "resolved",
			wantStamp:       1772953492,
			wantFinding:     true,
		},
		{
			name:            "double-gzipped with Content-Encoding gzip",
			contentEncoding: "gzip",
			body:            gzipBytes(t, "", 0, largeInner),
			wantTech:        "citrix-netscaler-version:13.1-61.26",
			wantCPE:         "cpe:2.3:a:citrix:netscaler_application_delivery_controller:13.1-61.26:*:*:*:*:*:*:*",
			wantStatus:      "resolved",
			wantStamp:       1768297927,
			wantFinding:     true,
		},
		{
			name:            "unmapped build with Content-Encoding gzip",
			contentEncoding: "gzip",
			body:            gzipBytes(t, "rdx_en.json", 4000000000, []byte(`{}`)),
			wantTech:        "citrix-netscaler-version",
			wantStatus:      "undetermined",
			wantStamp:       4000000000,
			wantFinding:     false,
		},
		{
			name:            "zero-MTIME build with Content-Encoding gzip",
			contentEncoding: "gzip",
			body:            gzipBytes(t, "rdx_en.json", 0, []byte(`{}`)),
			wantTech:        "citrix-netscaler-version",
			wantStatus:      "undetermined",
			wantStamp:       0,
			wantFinding:     false,
		},
		{
			name:            "gzip -n 23-byte payload with Content-Encoding gzip",
			contentEncoding: "gzip",
			body:            gzipN,
			wantFinding:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(citrixNetScalerHandler(tc.contentEncoding, tc.body))
			defer server.Close()

			service, payload := runAgainst(t, server, plugins.Target{Misconfigs: true})

			assert.Contains(t, payload.Technologies, "citrix-netscaler")
			require.Contains(t, payload.FingerprintMetadata, "citrix-netscaler")
			assert.Equal(t, "Gateway", payload.FingerprintMetadata["citrix-netscaler"]["product"])

			if tc.wantTech == "" {
				for _, tech := range payload.Technologies {
					assert.NotContains(t, tech, "citrix-netscaler-version")
				}
				assert.NotContains(t, payload.FingerprintMetadata, "citrix-netscaler-version")
				assertNoCitrixFinding(t, service)
				return
			}

			assert.Contains(t, payload.Technologies, tc.wantTech)
			require.Contains(t, payload.FingerprintMetadata, "citrix-netscaler-version")
			assert.Equal(t, tc.wantStatus, payload.FingerprintMetadata["citrix-netscaler-version"]["version_status"])
			assert.Equal(t, float64(tc.wantStamp), payload.FingerprintMetadata["citrix-netscaler-version"]["rdx_en_stamp"])
			if tc.wantStamp == 0 {
				assert.NotContains(t, payload.FingerprintMetadata["citrix-netscaler-version"], "rdx_en_date")
			}
			if tc.wantCPE != "" {
				assert.Contains(t, payload.CPEs, tc.wantCPE)
			}

			if tc.wantFinding {
				assertCitrixHighFinding(t, service)
			} else {
				assertNoCitrixFinding(t, service)
			}
		})
	}
}

func TestCitrixNetScaler_HTTPS(t *testing.T) {
	server := httptest.NewTLSServer(citrixNetScalerHandler("gzip", gzipBytes(t, "rdx_en.json", 1768297927, []byte(`{}`))))
	defer server.Close()

	service, payload := runAgainst(t, server, plugins.Target{Misconfigs: true})

	assert.Contains(t, payload.Technologies, "citrix-netscaler")
	assert.Contains(t, payload.Technologies, "citrix-netscaler-version:13.1-61.26")
	assert.Contains(t, payload.CPEs, "cpe:2.3:a:citrix:netscaler_application_delivery_controller:13.1-61.26:*:*:*:*:*:*:*")
	require.Contains(t, payload.FingerprintMetadata, "citrix-netscaler")
	assert.Equal(t, "Gateway", payload.FingerprintMetadata["citrix-netscaler"]["product"])
	require.Contains(t, payload.FingerprintMetadata, "citrix-netscaler-version")
	assert.Equal(t, "resolved", payload.FingerprintMetadata["citrix-netscaler-version"]["version_status"])
	assertCitrixHighFinding(t, service)
}

func TestCitrixNetScaler_HTTP_MisconfigsDisabled(t *testing.T) {
	server := httptest.NewServer(citrixNetScalerHandler("gzip", gzipBytes(t, "rdx_en.json", 1768297927, []byte(`{}`))))
	defer server.Close()

	service, payload := runAgainst(t, server, plugins.Target{Misconfigs: false})

	assert.Contains(t, payload.Technologies, "citrix-netscaler")
	assert.Contains(t, payload.Technologies, "citrix-netscaler-version:13.1-61.26")
	assert.Contains(t, payload.CPEs, "cpe:2.3:a:citrix:netscaler_application_delivery_controller:13.1-61.26:*:*:*:*:*:*:*")
	require.Contains(t, payload.FingerprintMetadata, "citrix-netscaler")
	assert.Equal(t, "Gateway", payload.FingerprintMetadata["citrix-netscaler"]["product"])
	require.Contains(t, payload.FingerprintMetadata, "citrix-netscaler-version")
	assert.Equal(t, "resolved", payload.FingerprintMetadata["citrix-netscaler-version"]["version_status"])
	assertNoCitrixFinding(t, service)
}

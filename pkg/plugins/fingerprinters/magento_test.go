// Copyright 2022 Praetorian Security, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fingerprinters

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	magentoInitScript     = `<script type="text/x-magento-init">{"*": {"Magento_Ui/js/core/app": {}}}</script>`
	magentoCookiesMarker  = `<script>require(["jquery", "mage/cookies"], function () {});</script>`
	magentoDataInitMarker = `<div class="page-wrapper" data-mage-init='{"loader": {}}'></div>`
)

func magentoResponse(status int, headers map[string]string) *http.Response {
	header := make(http.Header, len(headers))
	for name, value := range headers {
		header.Set(name, value)
	}
	return &http.Response{StatusCode: status, Header: header}
}

func TestMagentoFingerprinter_Detects(t *testing.T) {
	tests := []struct {
		name           string
		body           string
		wantTechnology string
		wantVersion    string
		wantCPE        string
		wantEdition    string
	}{
		{"community", "Magento/2.4 (Community)", "magento", "2.4", "cpe:2.3:a:adobe:magento:2.4:*:*:*:*:*:*:*", "Community"},
		{"enterprise", "Magento/2.4 (Enterprise)", "adobe-commerce", "2.4", "cpe:2.3:a:adobe:commerce:2.4:*:*:*:*:*:*:*", "Enterprise"},
		{"unconfirmed edition", "Magento/2.4 (B2B)", "magento", "2.4", "cpe:2.3:a:adobe:magento:2.4:*:*:*:*:*:*:*", "B2B"},
		{"community with elasticsuite", "Magento/2.4 (Community) with Elasticsuite/2.11.22.1 (Open Source)", "magento", "2.4", "cpe:2.3:a:adobe:magento:2.4:*:*:*:*:*:*:*", "Community"},
		{"enterprise with elasticsuite", "Magento/2.4 (Enterprise) with Elasticsuite/2.10.11 (Open Source)", "adobe-commerce", "2.4", "cpe:2.3:a:adobe:commerce:2.4:*:*:*:*:*:*:*", "Enterprise"},
		{"trailing newline", "Magento/2.3 (Community)\n", "magento", "2.3", "cpe:2.3:a:adobe:magento:2.3:*:*:*:*:*:*:*", "Community"},
		{"three part version", "Magento/2.4.7 (Community)", "magento", "2.4.7", "cpe:2.3:a:adobe:magento:2.4.7:*:*:*:*:*:*:*", "Community"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &MagentoFingerprinter{}
			resp := magentoResponse(http.StatusOK, map[string]string{"Content-Type": "text/html; charset=UTF-8"})
			require.True(t, fp.Match(resp))

			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			assert.Equal(t, &FingerprintResult{
				Technology: tt.wantTechnology,
				Version:    tt.wantVersion,
				CPEs:       []string{tt.wantCPE},
				Metadata: map[string]any{
					"vendor":           "Adobe",
					"detection_method": "version_endpoint",
					"edition":          tt.wantEdition,
				},
			}, result)
		})
	}
}

func TestMagentoFingerprinter_Rejects(t *testing.T) {
	const validBody = "Magento/2.4 (Community)"
	ok := magentoResponse(http.StatusOK, nil)
	tests := []struct {
		name string
		resp *http.Response
		body string
	}{
		{"nil response", nil, validBody},
		{"redirect", magentoResponse(http.StatusFound, nil), validBody},
		{"not found", magentoResponse(http.StatusNotFound, nil), validBody},
		{"empty body", ok, ""},
		{"html quoting the version string", ok, "<p>Magento/2.4 (Community)</p>"},
		{"trailing junk", ok, validBody + " and more"},
		{"junk after elasticsuite", ok, validBody + " with Elasticsuite/2.11.22.1 (Open Source) and more"},
		{"mage-os fork", ok, "Mage-OS/1.0 (Community)"},
		{"cpe metacharacters", ok, "Magento/2.4:* (Community)"},
		{"major version only", ok, "Magento/2 (Community)"},
		{"overlong version", ok, "Magento/2.4444 (Community)"},
		{"missing edition", ok, "Magento/2.4"},
		{"overlong edition", ok, "Magento/2.4 (" + strings.Repeat("A", 33) + ")"},
		{"oversized body", ok, validBody + strings.Repeat(" ", magentoVersionMaxBodySize)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&MagentoFingerprinter{}).Fingerprint(tt.resp, []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestMagentoWebFingerprinter_Detects(t *testing.T) {
	html := map[string]string{"Content-Type": "text/html"}
	tests := []struct {
		name       string
		resp       *http.Response
		body       string
		wantMethod string
	}{
		{"tags header", magentoResponse(http.StatusOK, map[string]string{"X-Magento-Tags": "cat_c,store"}), "", "response_header"},
		{"cache debug header", magentoResponse(http.StatusOK, map[string]string{"X-Magento-Cache-Debug": "HIT"}), "", "response_header"},
		{"cache control header", magentoResponse(http.StatusOK, map[string]string{"X-Magento-Cache-Control": "max-age=86400"}), "", "response_header"},
		{"header on redirect", magentoResponse(http.StatusFound, map[string]string{"X-Magento-Cache-Debug": "MISS"}), "", "response_header"},
		{"header with oversized body", magentoResponse(http.StatusOK, map[string]string{"X-Magento-Tags": "store"}), strings.Repeat(" ", magentoWebMaxBodySize+1), "response_header"},
		{"vary cookie", magentoResponse(http.StatusOK, map[string]string{"Set-Cookie": "X-Magento-Vary=abc; path=/"}), "", "vary_cookie"},
		{"vary cookie on redirect", magentoResponse(http.StatusFound, map[string]string{"Set-Cookie": "X-Magento-Vary=abc; path=/"}), "", "vary_cookie"},
		{"init script with mage cookies", magentoResponse(http.StatusOK, html), magentoInitScript + magentoCookiesMarker, "storefront_html"},
		{"init script with data-mage-init", magentoResponse(http.StatusOK, html), magentoInitScript + magentoDataInitMarker, "storefront_html"},
		{"html pair without content type", magentoResponse(http.StatusOK, nil), magentoInitScript + magentoDataInitMarker, "storefront_html"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &MagentoWebFingerprinter{}
			require.True(t, fp.Match(tt.resp))

			result, err := fp.Fingerprint(tt.resp, []byte(tt.body))
			require.NoError(t, err)
			assert.Equal(t, &FingerprintResult{
				Technology: "magento",
				CPEs:       []string{"cpe:2.3:a:adobe:magento:*:*:*:*:*:*:*:*"},
				Metadata: map[string]any{
					"vendor":           "Adobe",
					"detection_method": tt.wantMethod,
				},
			}, result)
		})
	}
}

func TestMagentoWebFingerprinter_Rejects(t *testing.T) {
	html := map[string]string{"Content-Type": "text/html"}
	ok := magentoResponse(http.StatusOK, html)
	storefront := magentoInitScript + magentoDataInitMarker
	tests := []struct {
		name string
		resp *http.Response
		body string
	}{
		{"nil response", nil, storefront},
		{"generic redirect", magentoResponse(http.StatusFound, map[string]string{"Location": "/checkout/"}), ""},
		{"blog mentioning the products", ok, `<p>Magento is now Adobe Commerce.</p><a href="/catalog/">Catalog</a>`},
		{"shopify", magentoResponse(http.StatusOK, map[string]string{"Content-Type": "text/html", "X-ShopId": "1"}), `<script src="https://cdn.shopify.com/s/files/theme.js"></script>`},
		{"init script alone", ok, magentoInitScript},
		{"mage cookies alone", ok, magentoCookiesMarker},
		{"escaped code sample", ok, `&lt;script type="text/x-magento-init"&gt;` + magentoDataInitMarker},
		{"unlisted magento header", magentoResponse(http.StatusOK, map[string]string{"X-Magento-Foo": "1"}), ""},
		{"private content cookie", magentoResponse(http.StatusOK, map[string]string{"Set-Cookie": "private_content_version=abc"}), ""},
		{"storefront markup on not found", magentoResponse(http.StatusNotFound, html), storefront},
		{"storefront markup in oversized body", ok, storefront + strings.Repeat(" ", magentoWebMaxBodySize)},
		{"storefront markup in json", magentoResponse(http.StatusOK, map[string]string{"Content-Type": "application/json"}), storefront},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&MagentoWebFingerprinter{}).Fingerprint(tt.resp, []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func magentoSetupPage(version string) string {
	return `<img class="logo" src="/setup/pub/images/magento-logo.svg" alt="Magento"/>` +
		"\n" + `<p class="text-version">Version ` + version + `</p>`
}

func TestMagentoSetupFingerprinter_Detects(t *testing.T) {
	tests := []struct {
		name    string
		version string
		wantCPE string
	}{
		{"patch release", "2.4.8-p3", "cpe:2.3:a:adobe:magento:2.4.8:p3:*:*:*:*:*:*"},
		{"two digit patch", "2.4.6-p15", "cpe:2.3:a:adobe:magento:2.4.6:p15:*:*:*:*:*:*"},
		{"beta release", "2.4.8-beta1", "cpe:2.3:a:adobe:magento:2.4.8:beta1:*:*:*:*:*:*"},
		{"unpatched release", "2.4.7", "cpe:2.3:a:adobe:magento:2.4.7:-:*:*:*:*:*:*"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &MagentoSetupFingerprinter{}
			resp := magentoResponse(http.StatusOK, nil)
			require.True(t, fp.Match(resp))

			result, err := fp.Fingerprint(resp, []byte(magentoSetupPage(tt.version)))
			require.NoError(t, err)
			assert.Equal(t, &FingerprintResult{
				Technology: "magento",
				Version:    tt.version,
				CPEs:       []string{tt.wantCPE},
			}, result)
		})
	}
}

func TestMagentoSetupFingerprinter_Rejects(t *testing.T) {
	ok := magentoResponse(http.StatusOK, nil)
	valid := magentoSetupPage("2.4.8-p3")
	tests := []struct {
		name string
		resp *http.Response
		body string
	}{
		{"nil response", nil, valid},
		{"redirect", magentoResponse(http.StatusFound, nil), valid},
		{"not found", magentoResponse(http.StatusNotFound, nil), valid},
		{"version without magento logo", ok, `<p class="text-version">Version 2.4.8-p3</p>`},
		{"magento logo without version", ok, `<img src="/setup/pub/images/magento-logo.svg"/>`},
		{"cpe metacharacters", ok, magentoSetupPage("2.4.8:*")},
		{"development version", ok, magentoSetupPage("dev-2.4-develop")},
		{"unknown suffix", ok, magentoSetupPage("2.4.8-custom")},
		{"oversized body", ok, valid + strings.Repeat(" ", magentoWebMaxBodySize)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&MagentoSetupFingerprinter{}).Fingerprint(tt.resp, []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

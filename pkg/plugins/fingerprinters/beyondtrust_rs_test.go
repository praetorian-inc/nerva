// Copyright 2026 Praetorian Security, Inc.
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
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Remote Support portal links: the first as a live portal serves it, the second as an
// archived portal carries it.
const (
	beyondtrustPortalLink = `<a
		id="powered_by_text"
		href="https://www.beyondtrust.com/"
		class="inverse"
		target="_blank"
		rel="noopener"
	>BeyondTrust Remote Support</a>`
	bomgarPortalLink = `<a id="powered_by_text" href="http://www.bomgar.com/products/security" class="inverse" target="_blank">Secure Remote Access Software</a>`
)

func beyondtrustResp(status int, contentType string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {contentType}}}
}

// beyondtrustRDF is the head of a /get_rdf?comp=sdcust reply; the length byte
// counts the 0x81 tag and the version.
func beyondtrustRDF(version string) []byte {
	return []byte("0 Successful\nen-us\n1700000000\nBRDF\x00\x00\x01\x91" + string([]byte{byte(len(version) + 1)}) + "\x81" + version)
}

func TestClassifyBeyondtrust(t *testing.T) {
	tests := []struct {
		name string
		body string
		want beyondtrustProduct
	}{
		{"element text beats PRA elsewhere on the page", beyondtrustPortalLink + "<p>BeyondTrust Privileged Remote Access users: go elsewhere</p>", beyondtrustRS},
		{"Bomgar link, product not named", "<title>Support Portal</title>" + bomgarPortalLink, beyondtrustRS},
		{"id last", `<a class="inverse" href="http://www.bomgar.com" id="powered_by_text">`, beyondtrustRS},
		{"link in comment", "<!-- " + beyondtrustPortalLink + " -->", beyondtrustRS},
		{"link to the bare vendor domain", `<a id="powered_by_text" href="https://beyondtrust.com/">x</a>`, beyondtrustRS},
		{"vendor URL only in data-href", `<a id="powered_by_text" data-href="https://www.beyondtrust.com/" href="https://example.com/">x</a>`, ""},
		{"link with general privileged access prose", bomgarPortalLink + "<p>Privileged access management</p>", beyondtrustRS},
		{"named with entity, client script", `BeyondTrust Remote&nbsp;Support<script src="/api/client_script"></script>`, beyondtrustRS},
		{"named with decimal entity, client script", `BeyondTrust Remote&#160;Support<script src="/api/client_script"></script>`, beyondtrustRS},
		{"named with hex entity, client script", `BeyondTrust Remote&#xA0;Support<script src="/api/client_script"></script>`, beyondtrustRS},
		{"named with U+00A0, client script", "BeyondTrust Remote\u00a0Support<script src=\"/api/client_script\"></script>", beyondtrustRS},
		{"named across lines, unquoted action", "Bomgar REMOTE\n SUPPORT<form action=/appliance>", beyondtrustRS},
		{"named, path below appliance", `BeyondTrust remote support<a href='/appliance/login'>x</a>`, beyondtrustRS},
		{"named, single-quoted appliance path", `BeyondTrust Remote Support<a href='/appliance'>x</a>`, beyondtrustRS},
		{"named, appliance path with query", `BeyondTrust Remote Support<a href="/appliance?x=1">x</a>`, beyondtrustRS},
		{"named, appliance path with fragment", `BeyondTrust Remote Support<a href="/appliance#x">x</a>`, beyondtrustRS},

		{"prose quotes marker", `<p>BeyondTrust Remote Support pages carry powered_by_text, see www.beyondtrust.com.</p>`, ""},
		{"escaped link", `<p>&lt;a id="powered_by_text" href="https://www.beyondtrust.com"&gt;</p>BeyondTrust Remote Support`, ""},
		{"element text without link", `<span id="powered_by_text">Bomgar Remote Support</span>`, ""},
		{"link to another host, brand in path", `<a id="powered_by_text" href="https://example.com/bomgar-vs-remote-support">Example</a>`, ""},
		{"host with vendor suffix", `<a id="powered_by_text" href="https://notbeyondtrust.com/">x</a>`, ""},
		{"host with hyphenated vendor suffix", `<a id="powered_by_text" href="https://get-beyondtrust.com/">x</a>`, ""},
		{"vendor domain as subdomain", `<a id="powered_by_text" href="https://www.beyondtrust.com.example.net/">x</a>`, ""},
		{"vendor domain with another character for the dot", `<a id="powered_by_text" href="https://www.beyondtrustXcom/">x</a>`, ""},
		{"longer element id", `<a id="powered_by_text-2" href="https://www.beyondtrust.com/">x</a>`, ""},
		{"marker in another attribute", `<a id="x" title="powered_by_text" href="https://www.beyondtrust.com/">x</a>`, ""},
		{"Bomgar with only a path", `Bomgar<a href="/appliance">x</a>`, ""},
		{"BeyondTrust with only the marker", `BeyondTrust<span id="powered_by_text">Example</span>`, ""},
		{"prose path", `<p>BeyondTrust Remote Support exposes /appliance to administrators.</p>`, ""},
		{"longer path", `BeyondTrust Remote Support<a href="/appliance-reviews">x</a>`, ""},
		{"data attribute", `BeyondTrust Remote Support<a data-href="/appliance">x</a>`, ""},
		{"absolute client script", `BeyondTrust Remote Support<script src="https://support.example.com/api/client_script"></script>`, ""},
		{"no brand", `Remote support<a href="/appliance">x</a>`, ""},
		{"link beyond 1 MiB", strings.Repeat(" ", beyondtrustMaxBodySize) + beyondtrustPortalLink, ""},

		{"link says remote support, text names PRA", `<a id="powered_by_text" href="https://www.beyondtrust.com/remote-support">BeyondTrust Privileged Remote Access</a>`, beyondtrustPRA},
		{"pre-19.1 PRA name with Bomgar link", `<title>Bomgar Privileged Access</title><a id="powered_by_text" href="http://www.bomgar.com/">Bomgar</a>`, beyondtrustPRA},
		{"vendor domain in another host's query", `<a id="powered_by_text" href="https://example.com/?ref=//bomgar.com">x</a>`, beyondtrustPRA},
		{"PRA product link", `<a id="powered_by_text" href="https://www.beyondtrust.com/privileged-remote-access">x</a>`, beyondtrustPRA},
		{"PRA page mentions remote support", `BeyondTrust&reg; Privileged Remote Access, contact remote support<script src="/api/client_script"></script>`, beyondtrustPRA},
		{"generic appliance", `<p>BeyondTrust</p><script src="/api/client_script"></script>`, beyondtrustPRA},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, classifyBeyondtrust([]byte(tt.body)))

			resp := beyondtrustResp(http.StatusOK, "text/html")
			pra, err := (&BeyondtrustPRAFingerprinter{}).Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			rs, err := (&BeyondtrustRSFingerprinter{}).Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			assert.Equal(t, tt.want == beyondtrustPRA, pra != nil, "PRA fingerprinter fired")
			assert.Equal(t, tt.want == beyondtrustRS, rs != nil, "RS fingerprinter fired")
		})
	}
}

func TestBeyondtrustRSFingerprinter_Result(t *testing.T) {
	result, err := (&BeyondtrustRSFingerprinter{}).Fingerprint(beyondtrustResp(http.StatusOK, "text/html"), []byte(beyondtrustPortalLink))

	require.NoError(t, err)
	assert.Equal(t, &FingerprintResult{
		Technology: "beyondtrust-rs",
		CPEs:       []string{"cpe:2.3:a:beyondtrust:remote_support:*:*:*:*:*:*:*:*"},
		Metadata:   map[string]any{"vendor": "BeyondTrust", "product": "Remote Support"},
	}, result)
}

func TestIsBeyondtrustCandidate(t *testing.T) {
	tests := []struct {
		name string
		resp *http.Response
		want bool
	}{
		{"nil", nil, false},
		{"199", beyondtrustResp(199, "text/html"), false},
		{"200, any case", beyondtrustResp(200, "TEXT/HTML; charset=utf-8"), true},
		{"499", beyondtrustResp(499, "text/html"), true},
		{"500", beyondtrustResp(500, "text/html"), false},
		{"JSON", beyondtrustResp(200, "application/json"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isBeyondtrustCandidate(tt.resp))

			result, err := (&BeyondtrustRSFingerprinter{}).Fingerprint(tt.resp, []byte(beyondtrustPortalLink))
			require.NoError(t, err)
			assert.Equal(t, tt.want, result != nil, "RS fingerprinter fired")
		})
	}
}

// endlessBody serves head and then zeros. It fails after 1 MiB so that an
// uncapped read cannot hang the test.
type endlessBody struct {
	head   []byte
	read   int
	closed bool
}

func (b *endlessBody) Read(p []byte) (int, error) {
	if b.read >= 1<<20 {
		return 0, errors.New("read cap missing")
	}
	clear(p)
	copy(p, b.head[min(b.read, len(b.head)):])
	b.read += len(p)
	return len(p), nil
}

func (b *endlessBody) Close() error {
	b.closed = true
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBeyondtrustRSFingerprinter_FollowupBody(t *testing.T) {
	body := &endlessBody{head: beyondtrustRDF("24.1.2")}
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})}
	result := &FingerprintResult{}

	(&BeyondtrustRSFingerprinter{}).Followup(client, "http://192.0.2.1", "", result)

	assert.Equal(t, "24.1.2", result.Version)
	assert.LessOrEqual(t, body.read, beyondtrustRDFMaxRead)
	assert.True(t, body.closed, "response body not closed")
}

func TestParseBeyondtrustRDFVersion(t *testing.T) {
	valid := beyondtrustRDF("24.10.12")
	replace := func(from, to string) []byte { return bytes.Replace(valid, []byte(from), []byte(to), 1) }
	withLength := func(n byte) []byte {
		data := bytes.Clone(valid)
		data[bytes.IndexByte(data, 0x91)+1] = n
		return data
	}

	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"valid, string table follows", append(bytes.Clone(valid), 0x00, 0xff, 'x'), "24.10.12"},
		{"fourth component dropped", beyondtrustRDF("24.1.2.7"), "24.1.2"},
		{"failed status", replace("Successful", "Failed"), ""},
		{"4-digit first component", beyondtrustRDF("1000.1.2"), ""},
		{"4-digit third component", beyondtrustRDF("24.1.1000"), ""},
		{"4-digit fourth component", beyondtrustRDF("24.1.2.1000"), ""},
		{"wrong length tag", replace("\x91", "\x92"), ""},
		{"wrong version tag", replace("\x81", "\x82"), ""},
		{"length 0", withLength(0), ""},
		{"length 255", withLength(255), ""},
		{"CPE injection", beyondtrustRDF("1:*:x"), ""},
		{"leading junk", beyondtrustRDF("x24.1.2"), ""},
		{"trailing newline inside length", beyondtrustRDF("24.1.2\n"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, parseBeyondtrustRDFVersion(tt.data))
		})
	}

	t.Run("truncated", func(t *testing.T) {
		for n := range len(valid) {
			// Clip so that reading past n panics instead of seeing the rest.
			assert.Empty(t, parseBeyondtrustRDFVersion(valid[:n:n]), "first %d bytes", n)
		}
	})
}

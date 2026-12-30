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
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures are synthetic. Their framework markup follows the writers in
// Tapestry 3.0.4 (Form.java), 4.0.2 and 4.1.6 (FormSupportImpl.java).
const (
	tapestry3Form = `<form method="post" name="Form1" action="/shop/app">
<input type="hidden" name="service" value="direct/1/Home/loginForm"/>
<input type="hidden" name="sp" value="S1"/>
<input type="hidden" name="Form1" value="username,password"/>
<input type="text" name="username"/></form>`

	tapestry40Form = `<form method="post" action="/shop/app" name="loginForm" id="loginForm">
<div style="display:none;"><input type="hidden" name="formids" value="username,password"/>
<input type="hidden" name="component" value="loginForm"/>
<input type="hidden" name="page" value="Home"/>
<input type="hidden" name="service" value="direct"/>
<input type="hidden" name="submitmode" value=""/>
<input type="hidden" name="submitname" value=""/>
</div></form>`

	tapestryGenerator304 = `<meta name="generator" content="Tapestry Application Framework, version 3.0.4"/>`
)

var tapestry41Form = strings.Replace(tapestry40Form, `<input type="hidden" name="component"`,
	`<input type="hidden" name="seedids" value="ZH4sIAAAA"/>
<input type="hidden" name="component"`, 1)

func tapestryResp(status int, contentType string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {contentType}}}
}

func fingerprintTapestry(t *testing.T, body string) *FingerprintResult {
	t.Helper()
	result, err := (&TapestryFingerprinter{}).Fingerprint(tapestryResp(http.StatusOK, "text/html;charset=UTF-8"), []byte(body))
	require.NoError(t, err)
	return result
}

func TestTapestryFingerprinter_Markers(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		version string
		marker  string
	}{
		{"3.x generator", tapestryGenerator304, "3.0.4", "generator"},
		{"5.x generator", `<meta content="Apache Tapestry Framework (version 5.4.1)" name="generator">`, "5.4.1", "generator"},
		{"5.x generator with a four-part version", `<meta name="generator" content="Apache Tapestry Framework (version 5.1.0.5)">`, "5.1.0.5", "generator"},
		{"generator with single quotes and entities", `<META content='Tapestry Application Framework&#44; version 4.0.2' NAME='Generator'>`, "4.0.2", "generator"},
		{"4.1.6 release, which calls itself a snapshot", `<meta name="generator" content="Tapestry Application Framework, version 4.1.6-SNAPSHOT"/>`, "4.1.6", "generator"},
		{"generator beats form", tapestryGenerator304 + tapestry3Form, "3.0.4", "generator"},
		{"4.0 form without seedids", tapestry40Form, "4", "form"},
		{"4.1 form", tapestry41Form, "4", "form"},
		{"3.x form", tapestry3Form, "3", "form"},
		{"3.x form on another page's component", strings.Replace(tapestry3Form, "direct/1/Home/", "direct/0/Home/Border/", 1), "3", "form"},
		{"3.x form using the action service", strings.Replace(tapestry3Form, "direct/1/Home/", "action/1/Home/1/", 1), "3", "form"},
		{"3.x form with a hexadecimal action id", strings.ReplaceAll(tapestry3Form, "Form1", "Form1a"), "3", "form"},
		{"3.x link", `<a href="/shop/app?service=direct/0/Home/border.logout&amp;sp=S1">Log out</a>`, "3", "link"},
		{"3.x link on another page's component", `<a href='/app;jsessionid=A1?service=direct/1/Home/Border/logout'>Log out</a>`, "3", "link"},
		{"unknown generator version falls back to the form", `<meta name="generator" content="Tapestry Application Framework, version Unknown"/>` + tapestry3Form, "3", "form"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, &FingerprintResult{
				Technology: "apache-tapestry",
				Version:    tt.version,
				CPEs:       []string{"cpe:2.3:a:apache:tapestry:" + tt.version + ":*:*:*:*:*:*:*"},
				Metadata:   map[string]any{"vendor": "Apache", "product": "Tapestry", "marker": tt.marker},
			}, fingerprintTapestry(t, tt.body))
		})
	}
}

func TestTapestryFingerprinter_UnusableGeneratorVersion(t *testing.T) {
	for _, version := range []string{
		"Unknown", "", "3", "3.0.4:*:evil", "3.0.4 evil", "3.0.4-a:b", "3.0.4.5.6", "99999.0.1", "٣.0.4",
	} {
		t.Run(version, func(t *testing.T) {
			result := fingerprintTapestry(t, `<meta name="generator" content="Tapestry Application Framework, version `+version+`">`)
			require.NotNil(t, result, "an unusable version must not suppress detection")
			assert.Empty(t, result.Version)
			assert.Equal(t, []string{"cpe:2.3:a:apache:tapestry:*:*:*:*:*:*:*:*"}, result.CPEs)
		})
	}
}

func TestTapestryFingerprinter_Rejects(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"sp only", `<a href="/app?sp=S1">x</a><input type="hidden" name="sp" value="S1">`},
		{"service only", `<input type="hidden" name="service" value="direct/1/Home/loginForm">`},
		{"CAS login service", `<a href="/cas/login?service=https://example.com/app">x</a><input type="hidden" name="service" value="https://example.com/app">`},
		{"page service link", `<a href="/app?service=page/Home">Home</a>`},
		{"4.x direct link", `<a href="/app?component=logout&amp;page=Home&amp;service=direct&amp;sp=S1">Log out</a>`},
		{"direct link without a component", `<a href="/app?service=direct/1/Home">x</a>`},
		{"direct link without a state flag", `<a href="/app?service=direct/Home/Border/logout">x</a>`},
		{"Form field without a Tapestry service", `<input type="hidden" name="service" value="billing"><input type="hidden" name="Form1" value="a">`},
		{"visible fields", strings.ReplaceAll(tapestry3Form+tapestry40Form, `type="hidden"`, `type="text"`)},
		{"4.x form without submitname", strings.Replace(tapestry40Form, "submitname", "other", 1)},
		{"prose", `<title>Tapestry Application Framework, version 3.0.4</title><p>Apache Tapestry uses ?service=direct/1/Home/link</p>`},
		{"markup in a comment or script", `<!-- ` + tapestryGenerator304 + tapestry3Form + ` --><script>var s='` + tapestry40Form + `'</script>`},
		{"other generator", `<meta name="generator" content="Tapestry Theme 3.0.4">`},
		{"other meta tag", `<meta name="description" content="Tapestry Application Framework, version 3.0.4">`},
		{"PaperCut by title", `<title>PaperCut Login</title>` + tapestryGenerator304 + tapestry3Form},
		{"PaperCut by brand and page link", `<a href="/app?service=page/Home">papercut</a>` + tapestry3Form},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Nil(t, fingerprintTapestry(t, tt.body))
		})
	}
}

func TestTapestryFingerprinter_ResponseGate(t *testing.T) {
	tests := []struct {
		name string
		resp *http.Response
		want bool
	}{
		{"exception page", tapestryResp(http.StatusInternalServerError, "Text/HTML; charset=UTF-8"), true},
		{"JSON", tapestryResp(http.StatusOK, "application/json"), false},
		{"no content type", &http.Response{StatusCode: http.StatusOK}, false},
		{"nil response", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &TapestryFingerprinter{}
			assert.Equal(t, tt.want, f.Match(tt.resp))
			result, err := f.Fingerprint(tt.resp, []byte(tapestry3Form))
			require.NoError(t, err)
			assert.Equal(t, tt.want, result != nil)
		})
	}
}

// papercut.go ignores 5xx responses, so its result alone cannot exclude these.
func TestTapestryFingerprinter_RejectsPaperCutErrorPage(t *testing.T) {
	result, err := (&TapestryFingerprinter{}).Fingerprint(tapestryResp(http.StatusInternalServerError, "text/html"),
		[]byte(`<title>PaperCut Error</title>`+tapestry3Form))
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestTapestryFingerprinter_OversizedBody(t *testing.T) {
	padding := strings.Repeat(" ", tapestryMaxBodySize)
	assert.NotNil(t, fingerprintTapestry(t, tapestry3Form+padding))
	assert.Nil(t, fingerprintTapestry(t, padding+tapestry3Form))
}

func TestTapestryAppFingerprinter_LinkedPaths(t *testing.T) {
	var _ LinkedPathHTTPFingerprinter = (*TapestryAppFingerprinter)(nil)

	html := func(body string) (int, string, string) { return http.StatusOK, "", body }
	redirect := func(location string) (int, string, string) { return http.StatusFound, location, "" }
	link := func(href string) (int, string, string) { return html(`<a href="` + href + `">x</a>`) }
	portal := []string{"/portal/app"}

	type response struct {
		status         int
		location, body string
	}
	resp := func(status int, location, body string) response { return response{status, location, body} }

	tests := []struct {
		name string
		root response
		want []string
	}{
		{"redirect to a directory", resp(redirect("/portal/")), portal},
		{"redirect to a directory without a slash", resp(redirect("/portal")), portal},
		{"redirect to a directory with a session id", resp(redirect("/portal/;jsessionid=A1")), portal},
		{"session id, query and fragment dropped", resp(redirect("/portal/app;jsessionid=A1?sp=S1#top")), portal},
		{"relative redirect", resp(redirect("portal/app")), portal},
		{"absolute redirect to the scanned address", resp(redirect("http://192.0.2.10:8080/portal/")), portal},
		{"absolute redirect to the Host header", resp(redirect("http://app.example.test:8080/portal/")), portal},
		{"meta refresh", resp(html(`<meta content="0; URL='/portal/'" http-equiv="Refresh">`)), portal},
		{"anchor", resp(link("/portal/app")), portal},
		{"link element", resp(html(`<link href="/portal/app?service=asset/1">`)), portal},
		{"frame", resp(html(`<frameset><frame src="/portal/app"></frameset>`)), portal},
		{"form", resp(html(`<form action="/portal/app;jsessionid=A1">`)), portal},
		{"redirect, then refresh, then links", response{
			http.StatusFound, "/a/", `<a href="/c/app">x</a><meta http-equiv="refresh" content="5;url=/b/app">`,
		}, []string{"/a/app", "/b/app", "/c/app"}},
		{"duplicates and /app excluded", resp(html(`<a href="/app">x</a><a href="app?a=1">x</a><a href="/b/app">x</a><a href="b/app;x">x</a>`)), []string{"/b/app"}},

		{"redirect to /", resp(redirect("/")), nil},
		{"redirect to a file", resp(redirect("/portal/index.html")), nil},
		{"link to a directory", resp(link("/portal/")), nil},
		{"longer name", resp(link("/portal/apps")), nil},
		{"Location without a redirect status", resp(http.StatusOK, "/portal/", ""), nil},
		{"other host", resp(redirect("http://other.example.test:8080/portal/")), nil},
		{"protocol-relative other host", resp(link("//other.example.test:8080/portal/app")), nil},
		{"other port", resp(redirect("http://192.0.2.10:9090/portal/")), nil},
		{"default port", resp(redirect("http://192.0.2.10/portal/")), nil},
		{"other scheme", resp(redirect("https://192.0.2.10:8080/portal/")), nil},
		{"opaque URL", resp(redirect("http:portal/app")), nil},
		{"dot-dot", resp(link("/portal/../admin/app")), nil},
		{"encoded dot-dot", resp(redirect("/portal/%2e%2E/admin/app")), nil},
		{"encoded slash", resp(link("/x%2Fy/app")), nil},
		{"encoded CRLF", resp(redirect("/x%0d%0a/app")), nil},
		{"backslash", resp(redirect(`/\other.example.test/app`)), nil},
		{"path parameter before the last segment", resp(link("/portal;a=b/app")), nil},
		{"empty segment", resp(link("/portal//app")), nil},
		{"oversized segment", resp(link("/" + strings.Repeat("a", 65) + "/app")), nil},
		{"text, comment and script body only", resp(html(`<p>/portal/app</p><!--<a href="/portal/app">--><script>"/portal/app"</script>`)), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := tapestryResp(tt.root.status, "text/html")
			root.Header.Set("Location", tt.root.location)
			root.Request = &http.Request{URL: &url.URL{Scheme: "http", Host: "192.0.2.10:8080"}, Host: "app.example.test"}
			assert.Equal(t, tt.want, (&TapestryAppFingerprinter{}).LinkedPaths(root, []byte(tt.root.body)))
		})
	}
}

func TestTapestryAppFingerprinter_LinkedPathsWithoutRequest(t *testing.T) {
	f := &TapestryAppFingerprinter{}
	t.Run("nil response", func(t *testing.T) {
		assert.NotPanics(t, func() { assert.Empty(t, f.LinkedPaths(nil, nil)) })
	})

	// Without a scanned URL, an absolute link cannot be shown to stay on the host.
	body := []byte(`<a href="http://192.0.2.10:8080/a/app">x</a><a href="b/app">x</a>`)
	for name, request := range map[string]*http.Request{
		"nil Request":     nil,
		"nil Request.URL": {Host: "192.0.2.10:8080"},
	} {
		t.Run(name, func(t *testing.T) {
			resp := tapestryResp(http.StatusOK, "text/html")
			resp.Request = request
			assert.NotPanics(t, func() { assert.Equal(t, []string{"/b/app"}, f.LinkedPaths(resp, body)) })
		})
	}
}

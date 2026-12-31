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
	_ "embed"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Elements of the WUI shell as LMOS 7.2.63.3 sends them, abridged.
const (
	loadMasterLogo  = `<img id="kemplogo" src="/kemplogo.png">`
	loadMasterFrame = `<iframe id=_bmain name=bmain src="/progs/homepage" width=100% height=100%></iframe>`
)

// loadMasterHeading is the login heading in the EyeWitness signature for
// LoadMaster, which does not mention the frame. It was not seen on LMOS 7.2.63.3.
const loadMasterHeading = `<span id="topline">LoadMaster Login</span>`

// Responses of LMOS 7.2.63.3, abridged and shared with the HTTP plugin tests.
var (
	//go:embed testdata/loadmaster_shell.html
	loadMasterShell string
	//go:embed testdata/loadmaster_setup.html
	loadMasterSetup string
	//go:embed testdata/loadmaster_api_404.html
	loadMasterAPI404 string
	//go:embed testdata/loadmaster_accessv2.json
	loadMasterAPIReply string
)

// loadMasterTestMaxBody is written out, not taken from the code, so a changed limit fails.
const loadMasterTestMaxBody = 64 * 1024

const loadMasterOtherField = "FAKE-OTHER-FIELD"

func loadMasterQuery(otherField, xvers string) string {
	return otherField + "&xparam=0&xvlm=KVM&xvers=" + xvers + "&xmtype=x86_64&xuuid=&xsku=VLM_LNX_64"
}

func loadMasterLink(encodedQuery string) string {
	return `<a href="https://licensing.kemp.ax/offLine.php?` + encodedQuery + `" target=_blank>Offline licensing</a>`
}

func loadMasterVersionLink(xvers string) string {
	return loadMasterLink(base64.StdEncoding.EncodeToString([]byte(loadMasterQuery(loadMasterOtherField, xvers))))
}

// loadMasterLinkAt pads the setup page so that the quote closing the link is the
// given byte of the body.
func loadMasterLinkAt(quoteByte int) string {
	link := loadMasterVersionLink("7.2.63.3")
	end := strings.Index(link, `" target`) + 1
	return strings.Repeat(" ", quoteByte-end) + link
}

// loadMasterWildcard is the detection without a version.
func loadMasterWildcard() *FingerprintResult {
	return &FingerprintResult{
		Technology: "progress-loadmaster",
		CPEs:       []string{"cpe:2.3:o:progress:loadmaster:*:*:*:*:*:*:*:*"},
		Metadata:   map[string]any{"vendor": "Progress", "product": "LoadMaster"},
	}
}

type loadMasterReply struct {
	status      int
	contentType string
	body        string
}

func loadMasterPage(body string) loadMasterReply {
	return loadMasterReply{http.StatusOK, "text/html", body}
}

// serveLoadMaster answers every request with reply. The returned function
// gives the requests received so far.
func serveLoadMaster(t *testing.T, reply loadMasterReply) (string, func() []*http.Request) {
	t.Helper()
	received := make(chan *http.Request, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r
		w.Header().Set("Content-Type", reply.contentType)
		w.WriteHeader(reply.status)
		_, _ = io.WriteString(w, reply.body)
	}))
	t.Cleanup(server.Close)
	return server.URL, func() []*http.Request {
		var requests []*http.Request
		for len(received) > 0 {
			requests = append(requests, <-received)
		}
		return requests
	}
}

// followupLoadMaster runs Followup on result against a server giving reply, and
// checks that it sent one anonymous GET for path.
func followupLoadMaster(t *testing.T, reply loadMasterReply, path string, result *FingerprintResult) {
	t.Helper()
	baseURL, requests := serveLoadMaster(t, reply)

	(&LoadMasterFingerprinter{}).Followup(&http.Client{Timeout: 5 * time.Second}, baseURL, "lm.example.com", result)

	received := requests()
	require.Len(t, received, 1)
	assert.Equal(t, http.MethodGet, received[0].Method)
	assert.Equal(t, path, received[0].RequestURI)
	assert.Equal(t, "lm.example.com", received[0].Host)
	assert.Empty(t, received[0].Header.Values("Authorization"))
	assert.Empty(t, received[0].Header.Values("Cookie"))
}

// runLoadMaster drives the registered fingerprinter, so a missing Register fails.
func runLoadMaster(t *testing.T, status int, contentType, body string) *FingerprintResult {
	t.Helper()
	fp := GetFingerprinterByName("progress-loadmaster")
	require.NotNil(t, fp, "fingerprinter should be registered")
	resp := &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {contentType}}}
	result, err := fp.Fingerprint(resp, []byte(body))
	require.NoError(t, err)
	return result
}

func TestLoadMasterFingerprinter_Detects(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
	}{
		{"shell", "text/html", loadMasterShell},
		{"other quoting and case", "Text/HTML; charset=utf-8", `<IMG src='/kemplogo.png' ID='kemplogo'><IFRAME SRC=/progs/homepage></IFRAME>`},
		{"unquoted logo id", "text/html", `<img id=kemplogo>` + loadMasterFrame},
		{"login heading without frame", "text/html", loadMasterLogo + loadMasterHeading},
		{"login heading with other quoting, case and spacing", "text/html", loadMasterLogo + "<SPAN class=a ID=topline>\n LoadMaster Login \n</SPAN>"},
		{"login heading with an attribute after the id", "text/html", loadMasterLogo + `<span id='topline' class="a">LoadMaster Login</span>`},
		{"largest body", "text/html", loadMasterShell + strings.Repeat(" ", loadMasterTestMaxBody-len(loadMasterShell))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := runLoadMaster(t, http.StatusOK, tt.contentType, tt.body)
			assert.Equal(t, loadMasterWildcard(), result)
		})
	}
}

func TestLoadMasterFingerprinter_Rejects(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		contentType string
		body        string
	}{
		// excerpt
		{"published application behind the ESP login form", http.StatusOK, "text/html",
			`<title>Kemp Login Screen</title><script src="/lm_auth_proxy?LMimage=lm_sso.js"></script>` +
				`To use LoadMaster ESP Login, javascript must be enabled in your browser.`},
		{"logo without frame", http.StatusOK, "text/html", loadMasterLogo},
		{"frame without logo", http.StatusOK, "text/html", loadMasterFrame},
		{"logo only as escaped text", http.StatusOK, "text/html", strings.Replace(loadMasterShell, `<img`, `&lt;img`, 1)},
		{"frame only as escaped text", http.StatusOK, "text/html", strings.Replace(loadMasterShell, `<iframe`, `&lt;iframe`, 1)},
		{"logo id is only a prefix", http.StatusOK, "text/html", strings.Replace(loadMasterShell, `"kemplogo"`, `"kemplogo2"`, 1)},
		{"frame path is only a prefix", http.StatusOK, "text/html", strings.Replace(loadMasterShell, `/progs/homepage"`, `/progs/homepage2"`, 1)},
		{"logo id in a data attribute", http.StatusOK, "text/html", strings.Replace(loadMasterShell, `id="kemplogo"`, `data-id="kemplogo"`, 1)},
		{"frame path in a data attribute", http.StatusOK, "text/html", strings.Replace(loadMasterShell, `src="/progs`, `data-src="/progs`, 1)},
		{"logo id on a later element", http.StatusOK, "text/html", `<img src="/x.png"><div id="kemplogo">` + loadMasterFrame},
		{"frame path on a later element", http.StatusOK, "text/html", loadMasterLogo + `<iframe name=a></iframe><script src="/progs/homepage">`},
		{"logo tag name is only a prefix", http.StatusOK, "text/html", `<imgx id="kemplogo">` + loadMasterFrame},
		{"frame tag name is only a prefix", http.StatusOK, "text/html", loadMasterLogo + `<iframeset src="/progs/homepage">`},
		{"login heading without logo", http.StatusOK, "text/html", loadMasterHeading},
		{"login heading only as escaped text", http.StatusOK, "text/html", loadMasterLogo + strings.Replace(loadMasterHeading, `<span`, `&lt;span`, 1)},
		{"login heading id is only a prefix", http.StatusOK, "text/html", loadMasterLogo + strings.Replace(loadMasterHeading, `"topline"`, `"topline2"`, 1)},
		{"login heading id in a data attribute", http.StatusOK, "text/html", loadMasterLogo + strings.Replace(loadMasterHeading, `id=`, `data-id=`, 1)},
		{"login heading with other text", http.StatusOK, "text/html", loadMasterLogo + strings.Replace(loadMasterHeading, `LoadMaster Login`, `LoadMaster Login Help`, 1)},
		{"redirect", http.StatusFound, "text/html", loadMasterShell},
		{"not HTML", http.StatusOK, "text/plain", loadMasterShell},
		{"oversized body", http.StatusOK, "text/html", loadMasterShell + strings.Repeat(" ", loadMasterTestMaxBody+1-len(loadMasterShell))},
		{"nginx 404", http.StatusNotFound, "text/html",
			"<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>"},
		{"API 404 title alone", http.StatusNotFound, "text/html", `<HTML><HEAD><TITLE>404 Not found</TITLE></HEAD></HTML>`},
		{"API 404 sentence alone", http.StatusNotFound, "text/html", `<HTML><BODY>Document is not accessible.</BODY></HTML>`},
		{"API 404 page with status 200", http.StatusOK, "text/html", loadMasterAPI404},
		{"shell with status 404", http.StatusNotFound, "text/html", loadMasterShell},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Nil(t, runLoadMaster(t, tt.status, tt.contentType, tt.body))
		})
	}
}

func TestRunFingerprinters_LeavesOutCandidates(t *testing.T) {
	registered := httpFingerprinters
	t.Cleanup(func() { httpFingerprinters = registered })
	httpFingerprinters = []HTTPFingerprinter{&LoadMasterFingerprinter{}}
	run := func(status int, body string) []*FingerprintResult {
		resp := &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"text/html"}}}
		return RunFingerprinters(resp, []byte(body))
	}

	assert.Empty(t, run(http.StatusNotFound, loadMasterAPI404))
	assert.Equal(t, []*FingerprintResult{loadMasterWildcard()}, run(http.StatusOK, loadMasterShell))
}

func TestLoadMasterFingerprinter_Followup_Version(t *testing.T) {
	const build = ".23e1735.RELEASE"
	// The other field is chosen so the encoding holds "+", "/" and "=".
	encoded := base64.StdEncoding.EncodeToString([]byte(loadMasterQuery("FAKE~~~???xx", "7.2.63.3")))
	require.Contains(t, encoded, "+")
	require.Contains(t, encoded, "/")
	require.Contains(t, encoded, "=")

	tests := []struct {
		name    string
		reply   loadMasterReply
		version string
	}{
		{"setup page", loadMasterPage(loadMasterSetup), "7.2.63.3"},
		{"whole base64 alphabet", loadMasterPage(loadMasterLink(encoded)), "7.2.63.3"},
		{"no build suffix", loadMasterPage(loadMasterVersionLink("7.2.63.3")), "7.2.63.3"},
		{"numeric build suffix", loadMasterPage(loadMasterVersionLink("7.2.63.3.23100")), "7.2.63.3"},
		{"five digit parts", loadMasterPage(loadMasterVersionLink("12345.2.63.12345" + build)), "12345.2.63.12345"},
		{"malformed escape in another field", loadMasterPage(loadMasterLink(base64.StdEncoding.EncodeToString(
			[]byte(loadMasterQuery("%zz;FAKE", "7.2.63.3"+build))))), "7.2.63.3"},
		{"link ending at the body limit", loadMasterPage(loadMasterLinkAt(loadMasterTestMaxBody)), "7.2.63.3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := loadMasterWildcard()

			followupLoadMaster(t, tt.reply, "/progs/homepage", result)

			want := loadMasterWildcard()
			want.Version = tt.version
			want.CPEs = []string{"cpe:2.3:o:progress:loadmaster:" + tt.version + ":*:*:*:*:*:*:*"}
			// Equality with want shows that only the version is kept.
			assert.Equal(t, want, result)
		})
	}
}

func TestLoadMasterFingerprinter_Followup_VersionUnknown(t *testing.T) {
	encode := func(query string) string { return base64.StdEncoding.EncodeToString([]byte(query)) }
	// The query is a multiple of three bytes long, so it encodes without padding
	// and one more character makes it invalid only after all of it has decoded.
	unpadded := encode(loadMasterQuery(loadMasterOtherField, "7.2.63.3.23e1735.RELEASE"))
	require.NotContains(t, unpadded, "=")

	tests := map[string]loadMasterReply{
		"deployed login page":     loadMasterPage(`<form action="/progs/homepage" method="post"><input name="user"><input type="password" name="pass"></form>`),
		"no setup page":           {http.StatusNotFound, "text/html", loadMasterAPI404},
		"bad base64":              loadMasterPage(loadMasterLink(unpadded + "A")),
		"no xvers":                loadMasterPage(loadMasterLink(encode("FAKE&xparam=0&xvlm=KVM"))),
		"three part version":      loadMasterPage(loadMasterVersionLink("7.2.63.RELEASE")),
		"CPE metacharacters":      loadMasterPage(loadMasterVersionLink("7.2.63.3:*")),
		"text before the version": loadMasterPage(loadMasterVersionLink("v7.2.63.3")),
		"CPE separator in a part": loadMasterPage(loadMasterVersionLink("7.2:63.3")),
		"wrong content type":      {http.StatusOK, "text/plain", loadMasterSetup},
		"over-long first part":    loadMasterPage(loadMasterVersionLink("123456.2.63.3")),
		"over-long last part":     loadMasterPage(loadMasterVersionLink("7.2.63.123456")),
		"link beyond the limit":   loadMasterPage(loadMasterLinkAt(loadMasterTestMaxBody + 1)),
	}
	for name, reply := range tests {
		t.Run(name, func(t *testing.T) {
			result := loadMasterWildcard()

			followupLoadMaster(t, reply, "/progs/homepage", result)

			assert.Equal(t, loadMasterWildcard(), result)
		})
	}
}

func TestLoadMasterFingerprinter_Followup_API(t *testing.T) {
	reply := func(status int, contentType, old, new string) loadMasterReply {
		require.Contains(t, loadMasterAPIReply, old)
		return loadMasterReply{status, contentType, strings.Replace(loadMasterAPIReply, old, new, 1)}
	}
	tests := []struct {
		name      string
		reply     loadMasterReply
		confirmed bool
	}{
		{"API error", reply(400, "text/json", "", ""), true},
		{"other content type case", reply(400, "Text/JSON; charset=utf-8", "", ""), true},
		{"wrong status", reply(200, "text/json", "", ""), false},
		{"wrong content type", reply(400, "text/html", "", ""), false},
		{"wrong code", reply(400, "text/json", "400", "401"), false},
		{"wrong message", reply(400, "text/json", "Unknown command", "Missing command"), false},
		{"wrong status field", reply(400, "text/json", `"fail"`, `"ok"`), false},
		{"mistyped field", reply(400, "text/json", `"fail"`, `"fail", "code": "400"`), false},
		{"API turned off", loadMasterReply{404, "text/html", loadMasterAPI404}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := runLoadMaster(t, http.StatusNotFound, "text/html", loadMasterAPI404)
			require.Equal(t, &FingerprintResult{}, result, "a candidate must report nothing")

			followupLoadMaster(t, tt.reply, "/accessv2", result)

			want := &FingerprintResult{}
			if tt.confirmed {
				want = loadMasterWildcard()
			}
			assert.Equal(t, want, result)
		})
	}
}

func TestLoadMasterFingerprinter_Followup_RequestFails(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	truncated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", strconv.Itoa(len(loadMasterSetup)+1))
		_, _ = io.WriteString(w, loadMasterSetup)
	}))
	defer truncated.Close()

	tests := map[string]string{
		"connection refused": closed.URL,
		"unusable base URL":  "http://%zz",
		"truncated body":     truncated.URL,
	}
	for name, baseURL := range tests {
		t.Run(name, func(t *testing.T) {
			result := loadMasterWildcard()

			(&LoadMasterFingerprinter{}).Followup(&http.Client{Timeout: 5 * time.Second}, baseURL, "lm.example.com", result)

			assert.Equal(t, loadMasterWildcard(), result)
		})
	}
}

// loadMasterTransport records how long each request is given and whether its
// response body is closed.
type loadMasterTransport struct {
	allowed time.Duration
	closed  bool
}

func (rt *loadMasterTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if deadline, ok := req.Context().Deadline(); ok {
		rt.allowed = time.Until(deadline)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: rt}, nil
}

func (rt *loadMasterTransport) Read([]byte) (int, error) { return 0, io.EOF }

func (rt *loadMasterTransport) Close() error {
	rt.closed = true
	return nil
}

func TestLoadMasterFingerprinter_Followup_Timeout(t *testing.T) {
	tests := []struct {
		name   string
		start  *FingerprintResult
		client time.Duration
		want   time.Duration
	}{
		{"setup page raises a short timeout", loadMasterWildcard(), 2 * time.Second, 30 * time.Second},
		{"setup page keeps a longer timeout", loadMasterWildcard(), 60 * time.Second, 60 * time.Second},
		{"API keeps the caller's timeout", &FingerprintResult{}, 2 * time.Second, 2 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := &loadMasterTransport{}
			client := &http.Client{Timeout: tt.client, Transport: transport}

			(&LoadMasterFingerprinter{}).Followup(client, "http://lm.example.com", "", tt.start)

			assert.InDelta(t, tt.want, transport.allowed, float64(500*time.Millisecond))
			assert.Equal(t, tt.client, client.Timeout, "the caller's client must not change")
			assert.True(t, transport.closed, "response body must be closed")
		})
	}
}

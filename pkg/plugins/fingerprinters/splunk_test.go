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
	"bytes"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSplunkFingerprinter_Name(t *testing.T) {
	fp := &SplunkFingerprinter{}
	assert.Equal(t, "splunk", fp.Name())
}

func TestSplunkFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name     string
		headers  http.Header
		expected bool
	}{
		{
			name: "matches X-Splunk-Version header",
			headers: http.Header{
				"X-Splunk-Version": []string{"9.1.2"},
			},
			expected: true,
		},
		{
			name: "matches Server Splunkd header",
			headers: http.Header{
				"Server": []string{"Splunkd"},
			},
			expected: true,
		},
		{
			name: "matches Server Splunkd with version",
			headers: http.Header{
				"Server": []string{"Splunkd/9.1.2"},
			},
			expected: true,
		},
		{
			name: "does not match Server nginx",
			headers: http.Header{
				"Server": []string{"nginx/1.21.0"},
			},
			expected: false,
		},
		{
			name: "does not match no relevant headers",
			headers: http.Header{
				"Content-Type": []string{"text/html"},
			},
			expected: false,
		},
		{
			name: "does not match X-Powered-By Splunk (wrong header)",
			headers: http.Header{
				"X-Powered-By": []string{"Splunk"},
			},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkFingerprinter{}
			resp := &http.Response{
				Header: tt.headers,
			}
			assert.Equal(t, tt.expected, fp.Match(resp))
		})
	}
}

func TestSplunkFingerprinter_Fingerprint_XSplunkVersion(t *testing.T) {
	fp := &SplunkFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header: http.Header{
			"X-Splunk-Version": []string{"9.1.2"},
		},
		Body: io.NopCloser(bytes.NewReader([]byte(""))),
	}

	result, err := fp.Fingerprint(resp, []byte(""))

	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "splunk", result.Technology)
	assert.Equal(t, "9.1.2", result.Version)
	assert.Contains(t, result.CPEs, "cpe:2.3:a:splunk:splunk:9.1.2:*:*:*:*:*:*:*")
}

func TestSplunkFingerprinter_Fingerprint_ServerHeader(t *testing.T) {
	tests := []struct {
		name            string
		serverHeader    string
		expectedVersion string
		expectedCPE     string
	}{
		{
			name:            "Server: Splunkd/9.1.2",
			serverHeader:    "Splunkd/9.1.2",
			expectedVersion: "9.1.2",
			expectedCPE:     "cpe:2.3:a:splunk:splunk:9.1.2:*:*:*:*:*:*:*",
		},
		{
			name:            "Server: Splunkd/8.2.6",
			serverHeader:    "Splunkd/8.2.6",
			expectedVersion: "8.2.6",
			expectedCPE:     "cpe:2.3:a:splunk:splunk:8.2.6:*:*:*:*:*:*:*",
		},
		{
			name:            "Server: Splunkd (no version)",
			serverHeader:    "Splunkd",
			expectedVersion: "",
			expectedCPE:     "cpe:2.3:a:splunk:splunk:*:*:*:*:*:*:*:*",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkFingerprinter{}
			resp := &http.Response{
				StatusCode: 200,
				Header: http.Header{
					"Server": []string{tt.serverHeader},
				},
				Body: io.NopCloser(bytes.NewReader([]byte(""))),
			}

			result, err := fp.Fingerprint(resp, []byte(""))

			require.NoError(t, err)
			require.NotNil(t, result)

			assert.Equal(t, "splunk", result.Technology)
			assert.Equal(t, tt.expectedVersion, result.Version)
			assert.Contains(t, result.CPEs, tt.expectedCPE)

			if tt.serverHeader != "" {
				assert.Equal(t, tt.serverHeader, result.Metadata["server"])
			}
		})
	}
}

func TestSplunkFingerprinter_Fingerprint_NoVersion(t *testing.T) {
	fp := &SplunkFingerprinter{}
	resp := &http.Response{
		StatusCode: 200,
		Header: http.Header{
			"Server": []string{"Splunkd"},
		},
		Body: io.NopCloser(bytes.NewReader([]byte(""))),
	}

	result, err := fp.Fingerprint(resp, []byte(""))

	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "splunk", result.Technology)
	assert.Equal(t, "", result.Version)
	assert.Contains(t, result.CPEs, "cpe:2.3:a:splunk:splunk:*:*:*:*:*:*:*:*")
}

func TestSplunkFingerprinter_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name    string
		headers http.Header
	}{
		{
			name: "nginx server",
			headers: http.Header{
				"Server": []string{"nginx/1.21.0"},
			},
		},
		{
			name: "no relevant headers",
			headers: http.Header{
				"Content-Type": []string{"text/html"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkFingerprinter{}
			resp := &http.Response{
				StatusCode: 200,
				Header:     tt.headers,
				Body:       io.NopCloser(bytes.NewReader([]byte(""))),
			}

			result, err := fp.Fingerprint(resp, []byte(""))

			assert.Nil(t, result)
			assert.Nil(t, err)
		})
	}
}

func TestSplunkFingerprinter_Fingerprint_InvalidVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
	}{
		{
			name:    "version with colon (CPE injection attempt)",
			version: "9.1.2:malicious:*",
		},
		{
			name:    "version with asterisk",
			version: "9.1.*",
		},
		{
			name:    "version without dots",
			version: "912",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkFingerprinter{}
			resp := &http.Response{
				StatusCode: 200,
				Header: http.Header{
					"X-Splunk-Version": []string{tt.version},
				},
				Body: io.NopCloser(bytes.NewReader([]byte(""))),
			}

			result, err := fp.Fingerprint(resp, []byte(""))

			assert.Nil(t, result)
			assert.Nil(t, err)
		})
	}
}

func TestBuildSplunkCPE(t *testing.T) {
	tests := []struct {
		name     string
		version  string
		expected string
	}{
		{
			name:     "normal version",
			version:  "9.1.2",
			expected: "cpe:2.3:a:splunk:splunk:9.1.2:*:*:*:*:*:*:*",
		},
		{
			name:     "empty version",
			version:  "",
			expected: "cpe:2.3:a:splunk:splunk:*:*:*:*:*:*:*:*",
		},
		{
			name:     "version 8.2.6",
			version:  "8.2.6",
			expected: "cpe:2.3:a:splunk:splunk:8.2.6:*:*:*:*:*:*:*",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := buildSplunkCPE(tt.version)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestSplunkFingerprinter_Integration(t *testing.T) {
	fp := &SplunkFingerprinter{}

	body := []byte("")
	resp := &http.Response{
		StatusCode: 200,
		Header: http.Header{
			"X-Splunk-Version": []string{"9.1.2"},
			"Server":           []string{"Splunkd/9.1.2"},
		},
		Body: io.NopCloser(bytes.NewReader(body)),
	}

	require.True(t, fp.Match(resp))
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "splunk", result.Technology)
	assert.Equal(t, "9.1.2", result.Version)
}

// --- SplunkWebFingerprinter tests ---

func TestSplunkWebFingerprinter_Name(t *testing.T) {
	fp := &SplunkWebFingerprinter{}
	assert.Equal(t, "splunk_web", fp.Name())
}

func TestSplunkWebFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &SplunkWebFingerprinter{}
	assert.Equal(t, "/en-US/account/login", fp.ProbeEndpoint())
}

func TestSplunkWebFingerprinter_ProbeAccept(t *testing.T) {
	fp := &SplunkWebFingerprinter{}
	assert.Equal(t, "text/html", fp.ProbeAccept())
}

func TestSplunkWebFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name       string
		headers    map[string]string
		statusCode int
		expected   bool
	}{
		{
			name:       "matches 200 with text/html",
			headers:    map[string]string{"Content-Type": "text/html; charset=utf-8"},
			statusCode: 200,
			expected:   true,
		},
		{
			name:       "does not match 302 redirect",
			headers:    map[string]string{"Content-Type": "text/html"},
			statusCode: 302,
			expected:   false,
		},
		{
			name:       "does not match 200 with application/json",
			headers:    map[string]string{"Content-Type": "application/json"},
			statusCode: 200,
			expected:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkWebFingerprinter{}
			header := http.Header{}
			for k, v := range tt.headers {
				header.Set(k, v)
			}
			resp := &http.Response{
				StatusCode: tt.statusCode,
				Header:     header,
			}
			assert.Equal(t, tt.expected, fp.Match(resp))
		})
	}
}

func TestSplunkWebFingerprinter_Fingerprint_LoginPage(t *testing.T) {
	body := []byte(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Login - Splunk</title>
<link rel="stylesheet" href="/static/@9.1.2/css/build/pages/enterprise/login.css" />
</head>
<body>
<div class="splunk-login">
<form action="/en-US/account/login" method="post">
<input type="text" name="username" />
<input type="password" name="password" />
</form>
</div>
</body>
</html>`)

	fp := &SplunkWebFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "text/html; charset=utf-8")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)

	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "splunk_web", result.Technology)
	assert.Equal(t, "9.1.2", result.Version)
	assert.Contains(t, result.CPEs[0], "enterprise")
	assert.Equal(t, "login_page", result.Metadata["detection_method"])
}

func TestSplunkWebFingerprinter_Fingerprint_LoginPageNoVersion(t *testing.T) {
	body := []byte(`<!DOCTYPE html>
<html lang="en">
<head><title>Login - Splunk</title></head>
<body>
<div class="splunk-login">
<form action="/en-US/account/login" method="post"></form>
</div>
</body>
</html>`)

	fp := &SplunkWebFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "text/html")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)

	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "splunk_web", result.Technology)
	assert.Equal(t, "", result.Version)
	assert.Empty(t, result.CPEs, "versionless detection should not emit wildcard CPE")
}

func TestSplunkWebFingerprinter_Fingerprint_VersionFromHeader(t *testing.T) {
	body := []byte(`<html><head><title>Splunk</title></head>
<body><div class="splunk-login"><form action="/en-US/account/login"></form></div></body></html>`)

	fp := &SplunkWebFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "text/html")
	header.Set("X-Splunk-Version", "8.2.6")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)

	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "8.2.6", result.Version)
}

func TestSplunkWebFingerprinter_Fingerprint_FourPartVersion(t *testing.T) {
	body := []byte(`<html><head><title>Splunk</title></head>
<body><div class="splunk-login"><form action="/en-US/account/login"></form></div></body></html>`)

	fp := &SplunkWebFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "text/html")
	header.Set("X-Splunk-Version", "9.0.4.1")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "9.0.4.1", result.Version)
	assert.Equal(t, "cpe:2.3:a:splunk:splunk:9.0.4.1:*:*:*:enterprise:*:*:*", result.CPEs[0])
}

func TestSplunkWebFingerprinter_Fingerprint_FourPartVersionFromAssetURL(t *testing.T) {
	body := []byte(`<!DOCTYPE html>
<html><head><title>Login - Splunk</title>
<link href="/static/@9.2.0.1/build/pages/enterprise/login.css" rel="stylesheet">
</head><body>
<div class="splunk-login">
<form action="/en-US/account/login" method="post">
<input type="hidden" name="splunkd_port" value="8089">
</form></div></body></html>`)

	fp := &SplunkWebFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "text/html")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "9.2.0.1", result.Version)
	assert.Equal(t, "cpe:2.3:a:splunk:splunk:9.2.0.1:*:*:*:enterprise:*:*:*", result.CPEs[0])
}

func TestSplunkWebFingerprinter_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name string
		body []byte
	}{
		{
			name: "generic login page",
			body: []byte(`<html><body><form action="/login"><input name="user"/></form></body></html>`),
		},
		{
			name: "empty page",
			body: []byte(``),
		},
		{
			name: "has Splunk text but no specific markers",
			body: []byte(`<html><body><h1>Splunk Dashboard</h1></body></html>`),
		},
		{
			name: "reflected probe path with Splunk mention (false positive guard)",
			body: []byte(`<html><body><p>404 Not Found: /en-US/account/login</p><p>Powered by Splunk</p></body></html>`),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkWebFingerprinter{}
			header := http.Header{}
			header.Set("Content-Type", "text/html")
			resp := &http.Response{
				StatusCode: 200,
				Header:     header,
				Body:       io.NopCloser(bytes.NewReader(tt.body)),
			}

			result, err := fp.Fingerprint(resp, tt.body)
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

// --- SplunkServerInfoFingerprinter tests ---

func TestSplunkServerInfoFingerprinter_Name(t *testing.T) {
	fp := &SplunkServerInfoFingerprinter{}
	assert.Equal(t, "splunk_server_info", fp.Name())
}

func TestSplunkServerInfoFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &SplunkServerInfoFingerprinter{}
	assert.Equal(t, "/services/server/info", fp.ProbeEndpoint())
}

func TestSplunkServerInfoFingerprinter_ProbeAccept(t *testing.T) {
	fp := &SplunkServerInfoFingerprinter{}
	assert.Equal(t, "application/xml, text/xml", fp.ProbeAccept())
}

func TestSplunkServerInfoFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name       string
		headers    map[string]string
		statusCode int
		expected   bool
	}{
		{
			name:       "matches 200 text/xml",
			headers:    map[string]string{"Content-Type": "text/xml; charset=utf-8"},
			statusCode: 200,
			expected:   true,
		},
		{
			name:       "matches 200 application/xml",
			headers:    map[string]string{"Content-Type": "application/xml"},
			statusCode: 200,
			expected:   true,
		},
		{
			name:       "does not match text/html",
			headers:    map[string]string{"Content-Type": "text/html"},
			statusCode: 200,
			expected:   false,
		},
		{
			name:       "does not match application/json",
			headers:    map[string]string{"Content-Type": "application/json"},
			statusCode: 200,
			expected:   false,
		},
		{
			name:       "does not match 401 with text/xml",
			headers:    map[string]string{"Content-Type": "text/xml"},
			statusCode: 401,
			expected:   false,
		},
		{
			name:       "does not match 500 with text/xml",
			headers:    map[string]string{"Content-Type": "text/xml"},
			statusCode: 500,
			expected:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkServerInfoFingerprinter{}
			header := http.Header{}
			for k, v := range tt.headers {
				header.Set(k, v)
			}
			resp := &http.Response{
				StatusCode: tt.statusCode,
				Header:     header,
			}
			assert.Equal(t, tt.expected, fp.Match(resp))
		})
	}
}

func TestSplunkServerInfoFingerprinter_Fingerprint_FullResponse(t *testing.T) {
	// Uses real Splunk XML structure with <s:list><s:item> for server_roles.
	body := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"
      xmlns:s="http://dev.splunk.com/ns/rest">
  <entry>
    <content>
      <s:dict>
        <s:key name="version">9.1.2</s:key>
        <s:key name="build">12345abc</s:key>
        <s:key name="serverName">splunk-prod-01</s:key>
        <s:key name="os_name">Linux</s:key>
        <s:key name="server_roles">
          <s:list>
            <s:item>indexer</s:item>
            <s:item>search_head</s:item>
          </s:list>
        </s:key>
        <s:key name="product_type">enterprise</s:key>
      </s:dict>
    </content>
  </entry>
</feed>`)

	fp := &SplunkServerInfoFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "text/xml; charset=utf-8")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)

	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "splunk_server_info", result.Technology)
	assert.Equal(t, "9.1.2", result.Version)
	assert.Contains(t, result.CPEs[0], "enterprise")
	assert.Equal(t, "splunk-prod-01", result.Metadata["server_name"])
	assert.Equal(t, "12345abc", result.Metadata["build"])
	assert.Equal(t, "Linux", result.Metadata["os_name"])
	assert.Equal(t, "enterprise", result.Metadata["product_type"])
	assert.Equal(t, "server_info_api", result.Metadata["detection_method"])

	roles := result.Metadata["server_roles"].([]string)
	assert.Contains(t, roles, "indexer")
	assert.Contains(t, roles, "search_head")
}

func TestSplunkServerInfoFingerprinter_Fingerprint_MinimalResponse(t *testing.T) {
	body := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"
      xmlns:s="http://dev.splunk.com/ns/rest">
  <entry>
    <content>
      <s:dict>
        <s:key name="serverName">splunk-01</s:key>
      </s:dict>
    </content>
  </entry>
</feed>`)

	fp := &SplunkServerInfoFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "text/xml")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)

	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "splunk_server_info", result.Technology)
	assert.Equal(t, "", result.Version)
}

func TestSplunkServerInfoFingerprinter_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name string
		body []byte
	}{
		{
			name: "empty XML",
			body: []byte(`<?xml version="1.0"?><feed></feed>`),
		},
		{
			name: "non-Splunk XML",
			body: []byte(`<?xml version="1.0"?><rss><channel><title>News</title></channel></rss>`),
		},
		{
			name: "invalid XML",
			body: []byte(`not xml at all`),
		},
		{
			name: "dict with no recognized keys",
			body: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"
      xmlns:s="http://dev.splunk.com/ns/rest">
  <entry>
    <content>
      <s:dict>
        <s:key name="something_else">value</s:key>
      </s:dict>
    </content>
  </entry>
</feed>`),
		},
		{
			name: "invalid version and no serverName (false positive guard)",
			body: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"
      xmlns:s="http://dev.splunk.com/ns/rest">
  <entry>
    <content>
      <s:dict>
        <s:key name="version">invalid</s:key>
      </s:dict>
    </content>
  </entry>
</feed>`),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &SplunkServerInfoFingerprinter{}
			header := http.Header{}
			header.Set("Content-Type", "text/xml")
			resp := &http.Response{
				StatusCode: 200,
				Header:     header,
				Body:       io.NopCloser(bytes.NewReader(tt.body)),
			}

			result, err := fp.Fingerprint(resp, tt.body)
			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestSplunkServerInfoFingerprinter_Fingerprint_InvalidVersion(t *testing.T) {
	body := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"
      xmlns:s="http://dev.splunk.com/ns/rest">
  <entry>
    <content>
      <s:dict>
        <s:key name="version">malicious:*:*</s:key>
        <s:key name="serverName">splunk-01</s:key>
      </s:dict>
    </content>
  </entry>
</feed>`)

	fp := &SplunkServerInfoFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "text/xml")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)

	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "", result.Version, "invalid version should be dropped")
}

func TestSplunkServerInfoFingerprinter_Fingerprint_FourPartVersion(t *testing.T) {
	body := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"
      xmlns:s="http://dev.splunk.com/ns/rest">
  <entry>
    <content>
      <s:dict>
        <s:key name="version">9.0.4.1</s:key>
        <s:key name="serverName">splunk-01</s:key>
      </s:dict>
    </content>
  </entry>
</feed>`)

	fp := &SplunkServerInfoFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "text/xml")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "9.0.4.1", result.Version)
	assert.Contains(t, result.CPEs[0], "9.0.4.1")
}

func TestBuildSplunkEnterpriseCPE(t *testing.T) {
	tests := []struct {
		name     string
		version  string
		expected string
	}{
		{
			name:     "with version",
			version:  "9.1.2",
			expected: "cpe:2.3:a:splunk:splunk:9.1.2:*:*:*:enterprise:*:*:*",
		},
		{
			name:     "without version",
			version:  "",
			expected: "cpe:2.3:a:splunk:splunk:*:*:*:*:enterprise:*:*:*",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := buildSplunkEnterpriseCPE(tt.version)
			assert.Equal(t, tt.expected, result)
		})
	}
}

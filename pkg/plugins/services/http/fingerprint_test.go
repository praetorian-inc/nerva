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

package http

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/praetorian-inc/nerva/pkg/plugins/fingerprinters"
)

func TestFormatTechnologyWithVersion(t *testing.T) {
	tests := []struct {
		name       string
		technology string
		version    string
		expected   string
	}{
		{
			name:       "technology with version",
			technology: "kubernetes",
			version:    "1.29.0",
			expected:   "kubernetes:1.29.0",
		},
		{
			name:       "technology without version",
			technology: "nginx",
			version:    "",
			expected:   "nginx",
		},
		{
			name:       "technology with complex version",
			technology: "nats",
			version:    "2.10.4",
			expected:   "nats:2.10.4",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := formatTechnologyWithVersion(tt.technology, tt.version)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestCPEWithWappalyzerVersion(t *testing.T) {
	tests := []struct {
		name string
		tech string
		cpe  string
		want string
	}{
		{
			name: "php version replaces the wildcard",
			tech: "PHP:8.2.12",
			cpe:  "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
			want: "cpe:2.3:a:php:php:8.2.12:*:*:*:*:*:*:*",
		},
		{
			name: "nginx version replaces the wildcard",
			tech: "Nginx:1.24.0",
			cpe:  "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
			want: "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
		},
		{
			name: "no version leaves the wildcard",
			tech: "PHP",
			cpe:  "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
			want: "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
		},
		{
			name: "version that would break the CPE stays out",
			tech: "PHP:8.2.12:*",
			cpe:  "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
			want: "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
		},
		{
			name: "CPE that already has a version is not rewritten",
			tech: "Nginx:1.24.0",
			cpe:  "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
			want: "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, cpeWithWappalyzerVersion(tt.tech, tt.cpe))
		})
	}
}

func TestFingerprint_PHPTechnologyCPE(t *testing.T) {
	wappalyzerClient, err := wappalyzer.New()
	if err != nil {
		t.Fatal("unable to initialize wappalyzer:", err)
	}

	tests := []struct {
		name      string
		headers   map[string]string
		wantTech  string
		wantCPE   string
		forbidPHP bool
	}{
		{
			name:     "X-Powered-By PHP/8.2.12",
			headers:  map[string]string{"X-Powered-By": "PHP/8.2.12"},
			wantTech: "PHP:8.2.12",
			wantCPE:  "cpe:2.3:a:php:php:8.2.12:*:*:*:*:*:*:*",
		},
		{
			name:     "X-Powered-By with distro suffix keeps the numeric version",
			headers:  map[string]string{"X-Powered-By": "PHP/8.1.2-1ubuntu2.22"},
			wantTech: "PHP:8.1.2",
			wantCPE:  "cpe:2.3:a:php:php:8.1.2:*:*:*:*:*:*:*",
		},
		{
			name:     "X-Powered-By major.minor",
			headers:  map[string]string{"X-Powered-By": "PHP/8.3"},
			wantTech: "PHP:8.3",
			wantCPE:  "cpe:2.3:a:php:php:8.3:*:*:*:*:*:*:*",
		},
		{
			name:     "Server header PHP token",
			headers:  map[string]string{"Server": "Apache/2.4.52 (Ubuntu) PHP/8.1.2"},
			wantTech: "PHP:8.1.2",
			wantCPE:  "cpe:2.3:a:php:php:8.1.2:*:*:*:*:*:*:*",
		},
		{
			name:     "PHPSESSID without a version stays a wildcard CPE",
			headers:  map[string]string{"Set-Cookie": "PHPSESSID=abc; path=/"},
			wantTech: "PHP",
			wantCPE:  "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
		},
		{
			name:     "nginx version is written into its CPE",
			headers:  map[string]string{"Server": "nginx/1.24.0"},
			wantTech: "Nginx:1.24.0",
			wantCPE:  "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
		},
		{
			name:      "Express is not PHP",
			headers:   map[string]string{"X-Powered-By": "Express"},
			forbidPHP: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := make(http.Header, len(tt.headers))
			for k, v := range tt.headers {
				header.Set(k, v)
			}
			resp := &http.Response{
				Status:     "200 OK",
				StatusCode: 200,
				Header:     header,
				Body:       io.NopCloser(bytes.NewBuffer(nil)),
			}
			technologies, cpes, _, _, _, _, _, ferr := fingerprint(resp, wappalyzerClient, nil, "", "", false, nil, nil)
			assert.NoError(t, ferr)
			if tt.forbidPHP {
				for _, tech := range technologies {
					assert.NotContains(t, tech, "PHP")
				}
				for _, cpe := range cpes {
					assert.NotContains(t, cpe, ":php:php:")
				}
				return
			}
			assert.Contains(t, technologies, tt.wantTech)
			assert.Contains(t, cpes, tt.wantCPE)
		})
	}
}

func TestFingerprint_WingFTP(t *testing.T) {
	wappalyzerClient, err := wappalyzer.New()
	require.NoError(t, err)

	tests := []struct {
		name            string
		statusCode      int
		serverHeader    string
		body            string
		wantTechnology  string
		wantCPE         string
		detectionMethod string
	}{
		{
			name:            "versionless header on 404",
			statusCode:      404,
			serverHeader:    "Wing FTP Server(UNREGISTERED)",
			wantTechnology:  "wing-ftp",
			wantCPE:         "cpe:2.3:a:wftpserver:wing_ftp_server:*:*:*:*:*:*:*:*",
			detectionMethod: "server_header",
		},
		{
			name:            "Free Edition login page behind a proxy",
			statusCode:      200,
			serverHeader:    "nginx",
			body:            `<title>Wing FTP Server - Web Client</title><a href="https://www.wftpserver.com/">Wing FTP Server v7.4.3</a>`,
			wantTechnology:  "wing-ftp:7.4.3",
			wantCPE:         "cpe:2.3:a:wftpserver:wing_ftp_server:7.4.3:*:*:*:*:*:*:*",
			detectionMethod: "title",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: tt.statusCode,
				Header:     http.Header{"Server": {tt.serverHeader}},
				Body:       io.NopCloser(strings.NewReader(tt.body)),
			}
			technologies, cpes, metadata, _, _, _, _, err := fingerprint(resp, wappalyzerClient, nil, "", "", false, nil, nil)
			require.NoError(t, err)

			var wingTechnologies, wingCPEs []string
			for _, technology := range technologies {
				if strings.HasPrefix(technology, "wing-ftp") {
					wingTechnologies = append(wingTechnologies, technology)
				}
			}
			for _, cpe := range cpes {
				if strings.Contains(cpe, "wing_ftp_server") {
					wingCPEs = append(wingCPEs, cpe)
				}
			}
			assert.Equal(t, []string{tt.wantTechnology}, wingTechnologies)
			assert.Equal(t, []string{tt.wantCPE}, wingCPEs)
			require.Contains(t, metadata, "wing-ftp")
			assert.Equal(t, tt.detectionMethod, metadata["wing-ftp"]["detection_method"])
		})
	}
}

func TestFingerprint_Drupal(t *testing.T) {
	wappalyzerClient, err := wappalyzer.New()
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		if r.URL.Path != "/core/install.php" {
			w.Header().Set("Location", "/core/install.php")
			w.WriteHeader(http.StatusFound)
			_, _ = io.WriteString(w, `<title>Redirecting to /core/install.php</title>`)
			return
		}
		_, _ = io.WriteString(w, `<meta name="Generator" content="Drupal 11 (https://www.drupal.org)" />
<script src="/core/misc/drupal.js?v=11.5.1"></script>
<input type="hidden" name="form_id" value="install_select_language_form"/>`)
	}))
	defer server.Close()

	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	defer resp.Body.Close()

	technologies, cpes, metadata, fingerprintedTechs, findings, _, _, err := fingerprint(resp, wappalyzerClient, client, server.URL, "", true, nil, nil)
	require.NoError(t, err)
	assert.Contains(t, technologies, "drupal")
	assert.Contains(t, technologies, "drupal:11.5.1")
	assert.Contains(t, cpes, "cpe:2.3:a:drupal:drupal:11.5.1:*:*:*:*:*:*:*")
	assert.Equal(t, map[string]any{"installer_exposed": true}, metadata["drupal"])
	for _, tech := range fingerprintedTechs {
		assert.NotContains(t, tech.name, "drupal")
	}
	for _, finding := range findings {
		assert.NotContains(t, strings.ToLower(finding.ID+finding.Description), "drupal")
	}
}

func TestProcessFingerprintResult_IncludesVersion(t *testing.T) {
	// This test verifies that when processing a FingerprintResult,
	// the version is included in the technology string.
	result := &fingerprinters.FingerprintResult{
		Technology: "kubernetes",
		Version:    "1.29.0",
		CPEs:       []string{"cpe:2.3:a:kubernetes:kubernetes:1.29.0:*:*:*:*:*:*:*"},
		Metadata: map[string]any{
			"platform":  "linux/amd64",
			"goVersion": "go1.21.5",
		},
	}

	tech, cpes, metadata, _ := processFingerprintResult(result)

	// Version should be included in technology string
	assert.Equal(t, "kubernetes:1.29.0", tech)
	assert.Equal(t, []string{"cpe:2.3:a:kubernetes:kubernetes:1.29.0:*:*:*:*:*:*:*"}, cpes)
	assert.NotNil(t, metadata)
	assert.Equal(t, "linux/amd64", metadata["platform"])
}

func TestProcessFingerprintResult_NoVersion(t *testing.T) {
	result := &fingerprinters.FingerprintResult{
		Technology: "nginx",
		Version:    "",
		CPEs:       []string{"cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"},
	}

	tech, cpes, metadata, _ := processFingerprintResult(result)

	// No version means just the technology name
	assert.Equal(t, "nginx", tech)
	assert.Equal(t, []string{"cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"}, cpes)
	assert.Nil(t, metadata)
}

func TestProcessFingerprintResult_NilResult(t *testing.T) {
	tech, cpes, metadata, _ := processFingerprintResult(nil)

	assert.Equal(t, "", tech)
	assert.Nil(t, cpes)
	assert.Nil(t, metadata)
}

func TestFormatTechnologyWithVersion_SpecialCharacters(t *testing.T) {
	tests := []struct {
		name       string
		technology string
		version    string
		expected   string
	}{
		{
			name:       "k3s version with plus",
			technology: "kubernetes",
			version:    "1.28.3+k3s1",
			expected:   "kubernetes:1.28.3+k3s1",
		},
		{
			name:       "GKE version with dash",
			technology: "kubernetes",
			version:    "1.27.8-gke.1067004",
			expected:   "kubernetes:1.27.8-gke.1067004",
		},
		{
			name:       "version with spaces (edge case)",
			technology: "apache",
			version:    "2.4.52 (Ubuntu)",
			expected:   "apache:2.4.52 (Ubuntu)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := formatTechnologyWithVersion(tt.technology, tt.version)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestProcessFingerprintResult_EmptyTechnology(t *testing.T) {
	result := &fingerprinters.FingerprintResult{
		Technology: "",
		Version:    "1.0.0",
		CPEs:       []string{},
	}

	tech, cpes, metadata, _ := processFingerprintResult(result)

	// Empty technology with version still produces ":1.0.0"
	// but the caller should guard against appending empty technologies
	assert.Equal(t, ":1.0.0", tech)
	assert.Empty(t, cpes)
	assert.Nil(t, metadata)
}

func TestFingerprint_TitleExtraction(t *testing.T) {
	tests := []struct {
		name          string
		contentType   string
		body          string
		expectedTitle string
	}{
		{
			name:          "extracts title from html response",
			contentType:   "text/html; charset=utf-8",
			body:          "<html><head><title>My Dashboard</title></head><body></body></html>",
			expectedTitle: "My Dashboard",
		},
		{
			name:          "returns empty title for non-html response",
			contentType:   "application/json",
			body:          `{"status":"ok"}`,
			expectedTitle: "",
		},
		{
			name:          "returns empty title when no title tag present",
			contentType:   "text/html",
			body:          "<html><head></head><body>no title here</body></html>",
			expectedTitle: "",
		},
	}

	wappalyzerClient, err := wappalyzer.New()
	if err != nil {
		t.Fatal("unable to initialize wappalyzer:", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{
				Status:     "200 OK",
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{tt.contentType}},
				Body:       io.NopCloser(bytes.NewBufferString(tt.body)),
			}
			_, _, _, _, _, title, _, err := fingerprint(resp, wappalyzerClient, nil, "", "", false, nil, nil)
			assert.NoError(t, err)
			assert.Equal(t, tt.expectedTitle, title)
		})
	}
}

func TestFingerprint_TitleEdgeCases(t *testing.T) {
	tests := []struct {
		name          string
		contentType   string
		body          string
		expectedTitle string
		description   string
	}{
		{
			// The outer <title> tag is opened; its text content begins with "<title>Inner"
			// because the tokenizer treats the nested <title> open tag as literal text
			// inside an already-open title element. The trailing </title> closes the inner
			// tag, leaving the outer unclosed, so the extracted value is "<title>Inner".
			name:          "nested title tags",
			contentType:   "text/html",
			body:          "<title><title>Inner</title></title>",
			expectedTitle: "<title>Inner",
			description:   "tokenizer behavior with nested title tags — outer tag text includes the inner open tag",
		},
		{
			// wappalyzergo's tokenizer extracts titles without truncation.
			// The full 10001-character string is returned unchanged.
			name:          "very long title",
			contentType:   "text/html",
			body:          "<html><head><title>" + strings.Repeat("A", 10001) + "</title></head></html>",
			expectedTitle: strings.Repeat("A", 10001),
			description:   "wappalyzergo handles 10k+ character titles without truncation or panic",
		},
		{
			// The HTML tokenizer decodes &amp; to & before returning the title text.
			name:          "title with html entities",
			contentType:   "text/html",
			body:          "<html><head><title>Dashboard &amp; Settings</title></head></html>",
			expectedTitle: "Dashboard & Settings",
			description:   "tokenizer decodes HTML entities in title text",
		},
		{
			// Whitespace and newlines inside the title are preserved as-is; no trimming occurs.
			name:          "title with whitespace and newlines",
			contentType:   "text/html",
			body:          "<html><head><title>\n  My Dashboard  \n</title></head></html>",
			expectedTitle: "\n  My Dashboard  \n",
			description:   "tokenizer preserves leading/trailing whitespace and newlines in title",
		},
		{
			// When multiple title tags appear, the last one wins — the tokenizer overwrites
			// the title on each new <title> open/close pair it encounters.
			name:          "multiple title tags last wins",
			contentType:   "text/html",
			body:          "<html><head><title>First</title><title>Second</title></head></html>",
			expectedTitle: "Second",
			description:   "last title tag wins when multiple are present",
		},
		{
			// The tokenizer does not validate HTML structure, so a <title> inside <body>
			// is extracted the same as one inside <head>.
			name:          "title in body not head",
			contentType:   "text/html",
			body:          "<html><body><title>Body Title</title></body></html>",
			expectedTitle: "Body Title",
			description:   "HTML tokenizer extracts title regardless of its position in the document",
		},
		{
			// An empty <title></title> pair returns an empty string, not nil or a blank.
			name:          "empty title tag",
			contentType:   "text/html",
			body:          "<html><head><title></title></head></html>",
			expectedTitle: "",
			description:   "empty title tag returns empty string",
		},
		{
			// Tag matching is case-insensitive: <TITLE> is treated identically to <title>.
			name:          "uppercase TITLE tag",
			contentType:   "text/html",
			body:          "<html><head><TITLE>Caps Title</TITLE></head></html>",
			expectedTitle: "Caps Title",
			description:   "tag matching is case-insensitive",
		},
	}

	wappalyzerClient, err := wappalyzer.New()
	if err != nil {
		t.Fatal("unable to initialize wappalyzer:", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{
				Status:     "200 OK",
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{tt.contentType}},
				Body:       io.NopCloser(bytes.NewBufferString(tt.body)),
			}
			_, _, _, _, _, title, _, err := fingerprint(resp, wappalyzerClient, nil, "", "", false, nil, nil)
			assert.NoError(t, err)
			assert.Equal(t, tt.expectedTitle, title)
		})
	}
}

func TestFingerprintPipeline_Integration(t *testing.T) {
	// Test that the full pipeline correctly processes fingerprint results
	// including version in technology and metadata collection

	// Create a mock FingerprintResult
	mockResults := []*fingerprinters.FingerprintResult{
		{
			Technology: "kubernetes",
			Version:    "1.29.0",
			CPEs:       []string{"cpe:2.3:a:kubernetes:kubernetes:1.29.0:*:*:*:*:*:*:*"},
			Metadata: map[string]any{
				"platform":   "linux/amd64",
				"go_version": "go1.21.5",
			},
		},
		{
			Technology: "nginx",
			Version:    "1.24.0",
			CPEs:       []string{"cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"},
			Metadata:   nil,
		},
		{
			Technology: "",
			Version:    "1.0.0",
			CPEs:       []string{"cpe:2.3:a:unknown:unknown:1.0.0:*:*:*:*:*:*:*"},
			Metadata:   map[string]any{"should": "be-ignored"},
		},
	}

	var technologies []string
	var cpes []string
	fingerprintMetadata := make(map[string]map[string]any)

	for _, result := range mockResults {
		tech, resultCPEs, metadata, _ := processFingerprintResult(result)
		if result.Technology != "" { // Guard on raw technology, not formatted
			technologies = append(technologies, tech)
		}
		cpes = append(cpes, resultCPEs...)
		if metadata != nil && result.Technology != "" {
			fingerprintMetadata[result.Technology] = metadata
		}
	}

	// Verify technologies include versions (empty tech should be skipped)
	assert.Contains(t, technologies, "kubernetes:1.29.0")
	assert.Contains(t, technologies, "nginx:1.24.0")
	assert.Len(t, technologies, 2) // Still 2, empty tech skipped

	// Verify CPEs are collected (including from empty tech - CPEs are separate)
	assert.Len(t, cpes, 3)

	// Verify metadata is collected for kubernetes but not nginx or empty tech
	assert.Len(t, fingerprintMetadata, 1) // Still 1, empty tech metadata skipped
	assert.NotNil(t, fingerprintMetadata["kubernetes"])
	assert.Equal(t, "linux/amd64", fingerprintMetadata["kubernetes"]["platform"])
	assert.Nil(t, fingerprintMetadata["nginx"])
}

func TestProcessFingerprintResult_EmptyTechWithMetadata(t *testing.T) {
	// Verifies that metadata is accessible even when Technology is empty
	// (e.g., favicon fingerprinter returning an unknown hash).
	result := &fingerprinters.FingerprintResult{
		Technology: "",
		Version:    "",
		Metadata: map[string]any{
			"favicon_hash": "-1787112514",
		},
	}

	tech, cpes, metadata, _ := processFingerprintResult(result)

	assert.Equal(t, "", tech)
	assert.Nil(t, cpes)
	assert.NotNil(t, metadata, "metadata must be accessible even with empty Technology")
	assert.Equal(t, "-1787112514", metadata["favicon_hash"])
}

func gpustackHandler(page, schema string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, page)
		case r.URL.Path == "/openapi.json" && schema != "":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, schema)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"detail":"Not Found"}`)
		}
	})
}

func scanHTTP(t *testing.T, handler http.Handler) plugins.ServiceHTTP {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	analyzer, err := wappalyzer.New()
	require.NoError(t, err)
	return runPlugin(t, &HTTPPlugin{analyzer: analyzer}, conn)
}

func scanHTTPS(t *testing.T, handler http.Handler) plugins.ServiceHTTP {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	return runPlugin(t, newHTTPSPlugin(t), conn)
}

func runPlugin(t *testing.T, plugin plugins.Plugin, conn net.Conn) plugins.ServiceHTTP {
	t.Helper()
	target := plugins.Target{Address: netip.MustParseAddrPort(conn.RemoteAddr().String())}
	service, err := plugin.Run(conn, 10*time.Second, target)
	require.NoError(t, err)
	require.NotNil(t, service)

	var payload plugins.ServiceHTTP
	require.NoError(t, json.Unmarshal(service.Raw, &payload))
	return payload
}

func entriesNamingGPUStack(entries []string) []string {
	var matches []string
	for _, entry := range entries {
		if strings.Contains(strings.ToLower(entry), "gpustack") {
			matches = append(matches, entry)
		}
	}
	return matches
}

func TestGPUStackEndToEnd(t *testing.T) {
	const (
		page211   = `<html data-env="production" data-version="v2.1.1"></html>`
		page232   = `<html lang="en" data-env="production" data-version="v2.3.2"><head><title>GPUStack</title></head></html>`
		pageMain  = `<html lang="en" data-env="production" data-version="main"><head><title>GPUStack</title></head></html>`
		schema211 = `{"openapi":"3.1.0","info":{"title":"GPUStack","version":"v2.1.1"},"paths":{}}`
		schema232 = `{"openapi":"3.1.0","info":{"title":"GPUStack","version":"v2.3.2"},"paths":{}}`
	)
	tests := []struct {
		name             string
		scan             func(*testing.T, http.Handler) plugins.ServiceHTTP
		page             string
		schema           string
		wantTechnologies []string
		wantCPEs         []string
		wantMethod       string
		wantNoVersion    bool
	}{
		{
			name:             "2.1.1 over HTTP",
			scan:             scanHTTP,
			page:             page211,
			schema:           schema211,
			wantTechnologies: []string{"gpustack:2.1.1"},
			wantCPEs:         []string{"cpe:2.3:a:gpustack:gpustack:2.1.1:*:*:*:*:*:*:*"},
			wantMethod:       "openapi_spec",
		},
		{
			name:             "2.1.1 over HTTPS",
			scan:             scanHTTPS,
			page:             page211,
			schema:           schema211,
			wantTechnologies: []string{"gpustack:2.1.1"},
			wantCPEs:         []string{"cpe:2.3:a:gpustack:gpustack:2.1.1:*:*:*:*:*:*:*"},
			wantMethod:       "openapi_spec",
		},
		{
			name:             "2.3.2 with the schema disabled",
			scan:             scanHTTP,
			page:             page232,
			wantTechnologies: []string{"gpustack:2.3.2"},
			wantMethod:       "html_title",
		},
		{
			name:             "2.3.2 matching both detectors reports one CPE",
			scan:             scanHTTP,
			page:             page232,
			schema:           schema232,
			wantTechnologies: []string{"gpustack:2.3.2"},
			wantCPEs:         []string{"cpe:2.3:a:gpustack:gpustack:2.3.2:*:*:*:*:*:*:*"},
			wantMethod:       "openapi_spec",
		},
		{
			name:             "unparseable page version adds no wildcard CPE",
			scan:             scanHTTP,
			page:             pageMain,
			schema:           schema232,
			wantTechnologies: []string{"gpustack", "gpustack:2.3.2"},
			wantCPEs:         []string{"cpe:2.3:a:gpustack:gpustack:2.3.2:*:*:*:*:*:*:*"},
			wantMethod:       "openapi_spec",
		},
		{
			name:             "unusable schema version does not inherit the page version",
			scan:             scanHTTP,
			page:             page232,
			schema:           `{"openapi":"3.1.0","info":{"title":"GPUStack","version":"0.1.0"},"paths":{}}`,
			wantTechnologies: []string{"gpustack:2.3.2", "gpustack"},
			wantCPEs:         []string{"cpe:2.3:a:gpustack:gpustack:*:*:*:*:*:*:*:*"},
			wantMethod:       "openapi_spec",
			wantNoVersion:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := tt.scan(t, gpustackHandler(tt.page, tt.schema))

			assert.Equal(t, tt.wantTechnologies, entriesNamingGPUStack(payload.Technologies))
			assert.Equal(t, tt.wantCPEs, entriesNamingGPUStack(payload.CPEs))
			require.Contains(t, payload.FingerprintMetadata, "gpustack")
			assert.Equal(t, tt.wantMethod, payload.FingerprintMetadata["gpustack"]["detection_method"])
			if tt.wantNoVersion {
				assert.NotContains(t, payload.FingerprintMetadata["gpustack"], "version")
			}
		})
	}
}

func TestMagento_HTTPPluginRun(t *testing.T) {
	analyzer, err := wappalyzer.New()
	require.NoError(t, err)

	tests := []struct {
		name             string
		rootHeader       bool
		versionBody      string
		setupBody        string
		wantTechnologies []string
		wantCPEs         []string
		wantMetadata     map[string]map[string]any
	}{
		{
			name:             "community",
			rootHeader:       true,
			versionBody:      "Magento/2.4 (Community)",
			wantTechnologies: []string{"magento", "magento:2.4"},
			wantCPEs:         []string{"cpe:2.3:a:adobe:magento:2.4:*:*:*:*:*:*:*"},
			wantMetadata: map[string]map[string]any{
				"magento": {"vendor": "Adobe", "detection_method": "version_endpoint", "edition": "Community"},
			},
		},
		{
			name:             "enterprise",
			rootHeader:       true,
			versionBody:      "Magento/2.4 (Enterprise)",
			wantTechnologies: []string{"magento", "adobe-commerce:2.4"},
			wantCPEs:         []string{"cpe:2.3:a:adobe:commerce:2.4:*:*:*:*:*:*:*"},
			wantMetadata: map[string]map[string]any{
				"magento":        {"vendor": "Adobe", "detection_method": "response_header"},
				"adobe-commerce": {"vendor": "Adobe", "detection_method": "version_endpoint", "edition": "Enterprise"},
			},
		},
		{
			name:             "version endpoint blocked",
			rootHeader:       true,
			wantTechnologies: []string{"magento"},
			wantCPEs:         []string{"cpe:2.3:a:adobe:magento:*:*:*:*:*:*:*:*"},
			wantMetadata: map[string]map[string]any{
				"magento": {"vendor": "Adobe", "detection_method": "response_header"},
			},
		},
		{
			name:             "setup page exposed",
			rootHeader:       true,
			versionBody:      "Magento/2.4 (Community)",
			setupBody:        `<img src="/setup/pub/images/magento-logo.svg"/><p class="text-version">Version 2.4.8-p3</p>`,
			wantTechnologies: []string{"magento", "magento:2.4", "magento:2.4.8-p3"},
			wantCPEs:         []string{"cpe:2.3:a:adobe:magento:2.4.8:p3:*:*:*:*:*:*"},
			wantMetadata: map[string]map[string]any{
				"magento": {"vendor": "Adobe", "detection_method": "version_endpoint", "edition": "Community"},
			},
		},
		{
			name:             "enterprise with setup page exposed",
			rootHeader:       true,
			versionBody:      "Magento/2.4 (Enterprise)",
			setupBody:        `<img src="/setup/pub/images/magento-logo.svg"/><p class="text-version">Version 2.4.8-p3</p>`,
			wantTechnologies: []string{"magento", "adobe-commerce:2.4", "magento:2.4.8-p3"},
			wantCPEs:         []string{"cpe:2.3:a:adobe:commerce:2.4.8:p3:*:*:*:*:*:*"},
			wantMetadata: map[string]map[string]any{
				"adobe-commerce": {"vendor": "Adobe", "detection_method": "version_endpoint", "edition": "Enterprise"},
			},
		},
		{name: "unrelated site"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/":
					if tt.rootHeader {
						w.Header().Set("X-Magento-Tags", "store")
					}
					w.Header().Set("Content-Type", "text/html")
					_, _ = io.WriteString(w, "<html><title>Store</title></html>")
				case r.URL.Path == "/magento_version" && tt.versionBody != "":
					_, _ = io.WriteString(w, tt.versionBody)
				case r.URL.Path == "/setup/" && tt.setupBody != "":
					_, _ = io.WriteString(w, tt.setupBody)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			conn, err := net.Dial("tcp", server.Listener.Addr().String())
			require.NoError(t, err)
			defer conn.Close()
			address, err := netip.ParseAddrPort(conn.RemoteAddr().String())
			require.NoError(t, err)

			service, err := (&HTTPPlugin{analyzer: analyzer}).Run(conn, 5*time.Second, plugins.Target{Address: address, Misconfigs: true})
			require.NoError(t, err)
			require.NotNil(t, service)

			var output plugins.ServiceHTTP
			require.NoError(t, json.Unmarshal(service.Raw, &output))

			if len(tt.wantTechnologies) == 0 {
				for _, value := range append(output.Technologies, output.CPEs...) {
					assert.NotContains(t, strings.ToLower(value), "magento")
					assert.NotContains(t, value, "adobe")
				}
			}
			assert.Subset(t, output.Technologies, tt.wantTechnologies)
			var adobeCPEs []string
			for _, cpe := range output.CPEs {
				if strings.HasPrefix(cpe, "cpe:2.3:a:adobe:") {
					adobeCPEs = append(adobeCPEs, cpe)
				}
			}
			assert.Equal(t, tt.wantCPEs, adobeCPEs)
			for technology, metadata := range tt.wantMetadata {
				assert.Equal(t, metadata, output.FingerprintMetadata[technology])
			}
			assert.False(t, service.AnonymousAccess)
		})
	}
}

func TestMergeMagentoCPEs(t *testing.T) {
	const (
		magentoAny    = "cpe:2.3:a:adobe:magento:*:*:*:*:*:*:*:*"
		magentoMinor  = "cpe:2.3:a:adobe:magento:2.4:*:*:*:*:*:*:*"
		magentoExact  = "cpe:2.3:a:adobe:magento:2.4.8:p3:*:*:*:*:*:*"
		commerceMinor = "cpe:2.3:a:adobe:commerce:2.4:*:*:*:*:*:*:*"
		commerceExact = "cpe:2.3:a:adobe:commerce:2.4.8:p3:*:*:*:*:*:*"
		otherMinor    = "cpe:2.3:a:adobe:magento:2.40.1:-:*:*:*:*:*:*"
		coldfusion    = "cpe:2.3:a:adobe:coldfusion:*:*:*:*:*:*:*:*"
		nginxAny      = "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"
	)
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{"wildcard alone is kept", []string{magentoAny}, []string{magentoAny}},
		{"exact release wins in any order", []string{magentoExact, magentoAny, magentoMinor}, []string{magentoExact}},
		{"commerce edition applies to the exact release", []string{magentoAny, magentoExact, commerceMinor}, []string{commerceExact}},
		{"commerce without an exact release", []string{magentoAny, commerceMinor}, []string{commerceMinor}},
		{"disagreeing versions both survive", []string{magentoMinor, otherMinor}, []string{magentoMinor, otherMinor}},
		{"other products are untouched", []string{nginxAny, coldfusion, magentoAny, magentoMinor, nginxAny}, []string{nginxAny, coldfusion, magentoMinor, nginxAny}},
		{"no cpes", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, mergeMagentoCPEs(tt.in))
		})
	}
}

// Runs the real registry and probe phase, so it also covers registration and the probe request.
func TestFingerprint_IvantiSentryProbe(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mics/login.jsp" || r.Header.Get("Accept") != "text/html" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html;charset=UTF-8")
		_, _ = io.WriteString(w, `<title>Ivanti System Manager: Sign In</title><link href="css/login.css?10.5.1"><img src="sentry-ivanti-logo.png">`)
	}))
	defer server.Close()

	wappalyzerClient, err := wappalyzer.New()
	require.NoError(t, err)
	resp, err := server.Client().Get(server.URL)
	require.NoError(t, err)

	technologies, cpes, _, _, _, _, _, err := fingerprint(resp, wappalyzerClient, server.Client(), server.URL, "", false, nil, nil)
	require.NoError(t, err)
	assert.Contains(t, technologies, "ivanti-sentry:10.5.1")
	assert.Contains(t, cpes, "cpe:2.3:a:ivanti:standalone_sentry:10.5.1:*:*:*:*:*:*:*")
}

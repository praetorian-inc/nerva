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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGoPprofFingerprinter_Name(t *testing.T) {
	fp := &GoPprofFingerprinter{}
	assert.Equal(t, "go_pprof", fp.Name())
}

func TestGoPprofFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &GoPprofFingerprinter{}
	assert.Equal(t, "/debug/pprof/", fp.ProbeEndpoint())
}

func TestGoPprofFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name       string
		headers    map[string]string
		statusCode int
		expected   bool
	}{
		{
			name:       "matches 200 with text/html (probe response candidate)",
			headers:    map[string]string{"Content-Type": "text/html; charset=utf-8"},
			statusCode: 200,
			expected:   true,
		},
		{
			name:       "matches 200 with text/html without charset",
			headers:    map[string]string{"Content-Type": "text/html"},
			statusCode: 200,
			expected:   true,
		},
		{
			name:       "does not match 404",
			headers:    map[string]string{"Content-Type": "text/html"},
			statusCode: 404,
			expected:   false,
		},
		{
			name:       "does not match 200 with application/json",
			headers:    map[string]string{"Content-Type": "application/json"},
			statusCode: 200,
			expected:   false,
		},
		{
			name:       "does not match 200 with no content-type",
			headers:    map[string]string{},
			statusCode: 200,
			expected:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GoPprofFingerprinter{}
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

func TestGoPprofFingerprinter_Fingerprint_PprofPage(t *testing.T) {
	// Real Go pprof index page uses single-quoted hrefs.
	body := []byte(`<html>
<head>
<title>/debug/pprof/</title>
</head>
<body>
/debug/pprof/<br>
<br>
Types of profiles available:
<table>
<tr><td align=right>0<td><a href='goroutine?debug=2'>goroutine</a>
<tr><td align=right>0<td><a href='heap?debug=1'>heap</a>
<tr><td align=right>0<td><a href='threadcreate?debug=1'>threadcreate</a>
<tr><td align=right>0<td><a href='block?debug=1'>block</a>
<tr><td align=right>0<td><a href='allocs?debug=1'>allocs</a>
<tr><td align=right>0<td><a href='mutex?debug=1'>mutex</a>
</table>
<a href='goroutine?debug=2'>full goroutine stack dump</a>
</body>
</html>`)

	fp := &GoPprofFingerprinter{}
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

	assert.Equal(t, "go_pprof", result.Technology)
	assert.NotEmpty(t, result.CPEs)
	assert.Contains(t, result.CPEs[0], "cpe:2.3:a:golang:go:")

	// Check that exposedProfiles metadata contains expected profiles
	if profiles, ok := result.Metadata["exposed_profiles"]; ok {
		profileList := profiles.([]string)
		assert.Contains(t, profileList, "goroutine")
		assert.Contains(t, profileList, "heap")
		assert.Contains(t, profileList, "threadcreate")
		assert.Contains(t, profileList, "block")
		assert.Contains(t, profileList, "allocs")
		assert.Contains(t, profileList, "mutex")
	}
}

func TestGoPprofFingerprinter_Fingerprint_NoVersionOnRealPage(t *testing.T) {
	// Real Go pprof pages don't expose the Go version.
	// Version extraction is best-effort for custom pages that include it.
	body := []byte(`<html>
<head>
<title>/debug/pprof/</title>
</head>
<body>
/debug/pprof/<br>
<br>
Types of profiles available:
<table>
<tr><td align=right>0<td><a href='goroutine?debug=2'>goroutine</a>
<tr><td align=right>0<td><a href='heap?debug=1'>heap</a>
</table>
</body>
</html>`)

	fp := &GoPprofFingerprinter{}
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
	assert.Equal(t, "go_pprof", result.Technology)
	assert.Empty(t, result.Version, "real pprof pages don't expose Go version")
	assert.Contains(t, result.CPEs[0], "cpe:2.3:a:golang:go:*:")
}

func TestGoPprofFingerprinter_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		body    []byte
		status  int
	}{
		{
			name:    "generic HTML page",
			headers: map[string]string{"Content-Type": "text/html"},
			body:    []byte(`<html><body><h1>Welcome</h1></body></html>`),
			status:  200,
		},
		{
			name:    "JSON response",
			headers: map[string]string{"Content-Type": "application/json"},
			body:    []byte(`{"status":"ok"}`),
			status:  200,
		},
		{
			name:    "empty body",
			headers: map[string]string{"Content-Type": "text/html"},
			body:    []byte(``),
			status:  200,
		},
		{
			name:    "pprof-like but missing key indicator",
			headers: map[string]string{"Content-Type": "text/html"},
			body:    []byte(`<html><body>Some profiles: <a href="profile">profile</a></body></html>`),
			status:  200,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GoPprofFingerprinter{}
			header := http.Header{}
			for k, v := range tt.headers {
				header.Set(k, v)
			}
			resp := &http.Response{
				StatusCode: tt.status,
				Header:     header,
				Body:       io.NopCloser(bytes.NewReader(tt.body)),
			}

			result, err := fp.Fingerprint(resp, tt.body)

			require.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestBuildGoPprofCPE(t *testing.T) {
	tests := []struct {
		name     string
		version  string
		expected string
	}{
		{
			name:     "version 1.21.5",
			version:  "1.21.5",
			expected: "cpe:2.3:a:golang:go:1.21.5:*:*:*:*:*:*:*",
		},
		{
			name:     "empty version uses wildcard",
			version:  "",
			expected: "cpe:2.3:a:golang:go:*:*:*:*:*:*:*:*",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := buildGoPprofCPE(tt.version)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestGoPprofFingerprinter_Integration(t *testing.T) {
	fp := &GoPprofFingerprinter{}

	body := []byte(`<html>
<head>
<title>/debug/pprof/</title>
</head>
<body>
/debug/pprof/<br>
<br>
Types of profiles available:
<table>
<tr><td align=right>0<td><a href='goroutine?debug=2'>goroutine</a>
<tr><td align=right>0<td><a href='heap?debug=1'>heap</a>
</table>
</body>
</html>`)

	header := http.Header{}
	header.Set("Content-Type", "text/html; charset=utf-8")

	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	require.True(t, fp.Match(resp))
	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "go_pprof", result.Technology)
}

// --- GoExpvarFingerprinter tests ---

func TestGoExpvarFingerprinter_Name(t *testing.T) {
	fp := &GoExpvarFingerprinter{}
	assert.Equal(t, "go_expvar", fp.Name())
}

func TestGoExpvarFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &GoExpvarFingerprinter{}
	assert.Equal(t, "/debug/vars", fp.ProbeEndpoint())
}

func TestGoExpvarFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name       string
		headers    map[string]string
		statusCode int
		expected   bool
	}{
		{
			name:       "matches 200 with application/json",
			headers:    map[string]string{"Content-Type": "application/json"},
			statusCode: 200,
			expected:   true,
		},
		{
			name:       "matches 200 with text/plain",
			headers:    map[string]string{"Content-Type": "text/plain; charset=utf-8"},
			statusCode: 200,
			expected:   true,
		},
		{
			name:       "does not match 404",
			headers:    map[string]string{"Content-Type": "application/json"},
			statusCode: 404,
			expected:   false,
		},
		{
			name:       "does not match 200 with text/html",
			headers:    map[string]string{"Content-Type": "text/html"},
			statusCode: 200,
			expected:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GoExpvarFingerprinter{}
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

func TestGoExpvarFingerprinter_Fingerprint_WithMemstatsAndCmdline(t *testing.T) {
	body := []byte(`{
"cmdline": ["./myapp", "-port=8080"],
"memstats": {"Alloc": 1234567, "TotalAlloc": 9876543},
"custom_counter": 42
}`)

	fp := &GoExpvarFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "application/json")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)

	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "go_expvar", result.Technology)
	assert.NotEmpty(t, result.CPEs)
	assert.Contains(t, result.CPEs[0], "cpe:2.3:a:golang:go:")

	assert.Equal(t, true, result.Metadata["has_memstats"])
	assert.Equal(t, true, result.Metadata["has_cmdline"])

	exposedVars := result.Metadata["exposed_vars"].([]string)
	assert.Contains(t, exposedVars, "cmdline")
	assert.Contains(t, exposedVars, "memstats")
	assert.Contains(t, exposedVars, "custom_counter")
}

func TestGoExpvarFingerprinter_Fingerprint_MemstatsOnly_NoMatch(t *testing.T) {
	// Real Go expvar always publishes both memstats and cmdline.
	// Memstats alone should NOT match.
	body := []byte(`{"memstats": {"Alloc": 1234567}}`)

	fp := &GoExpvarFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "application/json")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "memstats alone should not match — real expvar publishes both")
}

func TestGoExpvarFingerprinter_Fingerprint_CmdlineOnly_NoMatch(t *testing.T) {
	body := []byte(`{"cmdline": ["./myapp"]}`)

	fp := &GoExpvarFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "application/json")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)
	require.NoError(t, err)
	assert.Nil(t, result, "cmdline alone should not match — real expvar publishes both")
}

func TestGoExpvarFingerprinter_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name string
		body []byte
	}{
		{
			name: "arbitrary JSON object",
			body: []byte(`{"status":"ok","version":"1.0"}`),
		},
		{
			name: "empty JSON object",
			body: []byte(`{}`),
		},
		{
			name: "invalid JSON",
			body: []byte(`not json at all`),
		},
		{
			name: "JSON array",
			body: []byte(`[1, 2, 3]`),
		},
		{
			name: "memstats and cmdline are null",
			body: []byte(`{"memstats": null, "cmdline": null}`),
		},
		{
			name: "memstats is null and no cmdline",
			body: []byte(`{"memstats": null, "other": "value"}`),
		},
		{
			name: "memstats is boolean not object",
			body: []byte(`{"memstats": false}`),
		},
		{
			name: "cmdline is string not array",
			body: []byte(`{"cmdline": "myapp"}`),
		},
		{
			name: "memstats is number",
			body: []byte(`{"memstats": 42}`),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GoExpvarFingerprinter{}
			header := http.Header{}
			header.Set("Content-Type", "application/json")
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

// --- GoNetTraceFingerprinter tests ---

func TestGoNetTraceFingerprinter_Name(t *testing.T) {
	fp := &GoNetTraceFingerprinter{}
	assert.Equal(t, "go_nettrace", fp.Name())
}

func TestGoNetTraceFingerprinter_ProbeEndpoint(t *testing.T) {
	fp := &GoNetTraceFingerprinter{}
	assert.Equal(t, "/debug/requests", fp.ProbeEndpoint())
}

func TestGoNetTraceFingerprinter_ProbeAccept(t *testing.T) {
	fp := &GoNetTraceFingerprinter{}
	assert.Equal(t, "text/html", fp.ProbeAccept())
}

func TestGoNetTraceFingerprinter_Match(t *testing.T) {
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
			name:       "does not match 404",
			headers:    map[string]string{"Content-Type": "text/html"},
			statusCode: 404,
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
			fp := &GoNetTraceFingerprinter{}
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

func TestGoNetTraceFingerprinter_Fingerprint_WithFamilies(t *testing.T) {
	// Real x/net/trace HTML structure from golang.org/x/net/trace.Render
	body := []byte(`<html>
	<head>
	<title>/debug/requests</title>
	<style type="text/css">
		table#tr-status td.family { padding-right: 2em; }
	</style>
	</head>
	<body>
<h1>/debug/requests</h1>
<table id="tr-status">
	<tr>
		<td class="family">grpc.Recv</td>
		<td class="active">
			<a href="?fam=grpc.Recv&b=-1">[3 active]</a>
		</td>
	</tr>
	<tr>
		<td class="family">grpc.Send</td>
		<td class="active empty">[0 active]</td>
	</tr>
	<tr>
		<td class="family">http.Handler</td>
		<td class="active">
			<a href="?fam=http.Handler&b=-1">[2 active]</a>
		</td>
	</tr>
</table>
</body>
</html>`)

	fp := &GoNetTraceFingerprinter{}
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

	assert.Equal(t, "go_nettrace", result.Technology)
	assert.NotEmpty(t, result.CPEs)
	assert.Contains(t, result.CPEs[0], "cpe:2.3:a:golang:go:")

	families := result.Metadata["trace_families"].([]string)
	assert.Contains(t, families, "grpc.Recv")
	assert.Contains(t, families, "grpc.Send")
	assert.Contains(t, families, "http.Handler")
}

func TestGoNetTraceFingerprinter_Fingerprint_IdleServer(t *testing.T) {
	// Real x/net/trace page with no recorded traces — should still detect.
	body := []byte(`<html>
	<head>
	<title>/debug/requests</title>
	<style type="text/css">
		table#tr-status td.family { padding-right: 2em; }
	</style>
	</head>
	<body>
<h1>/debug/requests</h1>
<table id="tr-status">
</table>
</body>
</html>`)

	fp := &GoNetTraceFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "text/html")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}

	result, err := fp.Fingerprint(resp, body)

	require.NoError(t, err)
	require.NotNil(t, result, "idle x/net/trace server should still be detected")
	assert.Equal(t, "go_nettrace", result.Technology)
	families := result.Metadata["trace_families"].([]string)
	assert.Empty(t, families)
}

func TestGoNetTraceFingerprinter_Fingerprint_NoMatch(t *testing.T) {
	tests := []struct {
		name string
		body []byte
	}{
		{
			name: "generic HTML page",
			body: []byte(`<html><body><h1>Welcome</h1></body></html>`),
		},
		{
			name: "has title but no tr-status table",
			body: []byte(`<html><head><title>/debug/requests</title></head><body></body></html>`),
		},
		{
			name: "has table but wrong title",
			body: []byte(`<html><head><title>Admin</title></head><body><table id="tr-status"></table></body></html>`),
		},
		{
			name: "empty body",
			body: []byte(``),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := &GoNetTraceFingerprinter{}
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

func TestGoExpvarFingerprinter_Fingerprint_MetadataCap(t *testing.T) {
	vars := map[string]any{
		"memstats": map[string]any{"Alloc": 1234},
		"cmdline":  []string{"./myapp"},
	}
	for i := 0; i < 150; i++ {
		vars[fmt.Sprintf("var_%03d", i)] = i
	}
	jsonBody, _ := json.Marshal(vars)

	fp := &GoExpvarFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "application/json")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(jsonBody)),
	}

	result, err := fp.Fingerprint(resp, jsonBody)
	require.NoError(t, err)
	require.NotNil(t, result)
	exposedVars := result.Metadata["exposed_vars"].([]string)
	assert.Equal(t, maxMetadataEntries, len(exposedVars), "must cap at exactly %d entries", maxMetadataEntries)
	// Sorted, so first 100 alphabetically from: cmdline, memstats, var_000..var_149
	assert.Equal(t, "cmdline", exposedVars[0])
	assert.Equal(t, "memstats", exposedVars[1])
	assert.Equal(t, "var_000", exposedVars[2])
	assert.Equal(t, "var_097", exposedVars[99])
}

func TestGoExpvarFingerprinter_Fingerprint_SanitizesControlChars(t *testing.T) {
	vars := map[string]any{
		"memstats":      map[string]any{"Alloc": 1234},
		"cmdline":       []string{"./myapp"},
		"clean_var":     1,
		"\x00evil\x01":  2,
	}
	jsonBody, _ := json.Marshal(vars)

	fp := &GoExpvarFingerprinter{}
	header := http.Header{}
	header.Set("Content-Type", "application/json")
	resp := &http.Response{
		StatusCode: 200,
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(jsonBody)),
	}

	result, err := fp.Fingerprint(resp, jsonBody)
	require.NoError(t, err)
	require.NotNil(t, result)
	exposedVars := result.Metadata["exposed_vars"].([]string)
	for _, v := range exposedVars {
		for _, c := range v {
			assert.False(t, c < 0x20 || (c >= 0x7f && c <= 0x9f),
				"control character found in sanitized var: %q", v)
		}
	}
}

func TestGoNetTraceFingerprinter_Fingerprint_MetadataCap(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(`<html><head><title>/debug/requests</title></head><body><table id="tr-status">`)
	for i := 0; i < 150; i++ {
		fmt.Fprintf(&buf, `<tr><td class="family">family_%03d</td></tr>`, i)
	}
	buf.WriteString(`</table></body></html>`)
	body := buf.Bytes()

	fp := &GoNetTraceFingerprinter{}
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
	families := result.Metadata["trace_families"].([]string)
	assert.LessOrEqual(t, len(families), maxMetadataEntries)
}

func TestGoDebugEndpoints_ProbeRegistration(t *testing.T) {
	endpoints := GetProbeEndpoints()
	assert.Equal(t, "/debug/vars", endpoints["go_expvar"], "go_expvar must be registered")
	assert.Equal(t, "/debug/requests", endpoints["go_nettrace"], "go_nettrace must be registered")
}

func TestGoNetTraceFingerprinter_Fingerprint_SanitizesFamilyNames(t *testing.T) {
	body := []byte(`<html><head><title>/debug/requests</title></head><body>
<table id="tr-status">
<tr><td class="family">` + "\x00evil\x01family" + `</td></tr>
<tr><td class="family">clean.family</td></tr>
</table>
</body></html>`)

	fp := &GoNetTraceFingerprinter{}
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
	families := result.Metadata["trace_families"].([]string)
	for _, f := range families {
		for _, c := range f {
			assert.False(t, c < 0x20 || (c >= 0x7f && c <= 0x9f),
				"control character found in sanitized family: %q", f)
		}
	}
	assert.Contains(t, families, "clean.family")
}

func TestGoNetTraceFingerprinter_Fingerprint_DedupesFamilies(t *testing.T) {
	body := []byte(`<html><head><title>/debug/requests</title></head><body>
<table id="tr-status">
<tr><td class="family">http.Handler</td></tr>
<tr><td class="family">http.Handler</td></tr>
</table>
</body></html>`)

	fp := &GoNetTraceFingerprinter{}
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
	families := result.Metadata["trace_families"].([]string)
	assert.Len(t, families, 1)
	assert.Equal(t, "http.Handler", families[0])
}

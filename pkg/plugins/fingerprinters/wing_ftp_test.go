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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const wildcardWingFTPCPE = "cpe:2.3:a:wftpserver:wing_ftp_server:*:*:*:*:*:*:*:*"

func wingFTPResponse(statusCode int, serverHeader string) *http.Response {
	header := make(http.Header)
	if serverHeader != "" {
		header.Set("Server", serverHeader)
	}
	return &http.Response{StatusCode: statusCode, Header: header}
}

func TestWingFTPFingerprinter_Match(t *testing.T) {
	for statusCode, want := range map[int]bool{199: false, 200: true, 302: true, 404: true, 499: true, 500: false, 503: false} {
		resp := wingFTPResponse(statusCode, "Wing FTP Server(UNREGISTERED)")
		assert.Equal(t, want, (&WingFTPFingerprinter{}).Match(resp), "status %d", statusCode)
	}

	tests := []struct {
		name         string
		statusCode   int
		serverHeader string
		contentType  string
		want         bool
	}{
		{"HTML", 200, "", "text/html; charset=utf-8", true},
		{"uppercase HTML", 200, "", "TEXT/HTML", true},
		{"empty Content-Type", 200, "", "", true},
		{"JSON without Wing header", 200, "", "application/json", false},
		{"image without Wing header", 200, "", "image/png", false},
		{"JSON with Wing header", 200, "Wing FTP Server(UNREGISTERED)", "application/json", true},
		{"HTML server error", 500, "", "text/html", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := wingFTPResponse(tt.statusCode, tt.serverHeader)
			if tt.contentType != "" {
				resp.Header.Set("Content-Type", tt.contentType)
			}
			assert.Equal(t, tt.want, (&WingFTPFingerprinter{}).Match(resp))
		})
	}
}

func TestWingFTPFingerprinter_Fingerprint_Valid(t *testing.T) {
	const freeEditionFooter = `<b><a href="https://www.wftpserver.com/">Wing FTP Server v7.4.3</a></b>`

	tests := []struct {
		name            string
		serverHeader    string
		body            string
		wantVersion     string
		wantCPE         string
		detectionMethod string
	}{
		{"unregistered header", "Wing FTP Server(UNREGISTERED)", "", "", wildcardWingFTPCPE, "server_header"},
		{"lowercase header", "wing ftp server", "", "", wildcardWingFTPCPE, "server_header"},
		{"versioned header", "Wing FTP Server/3.6.0(customer name here)", "", "3.6.0", "cpe:2.3:a:wftpserver:wing_ftp_server:3.6.0:*:*:*:*:*:*:*", "server_header"},
		{"version in licensee name", "Wing FTP Server(Acme 7.4.3)", "", "", wildcardWingFTPCPE, "server_header"},
		{"CPE wildcard in header version", "Wing FTP Server/3.6.0:*(x)", "", "", wildcardWingFTPCPE, "server_header"},
		{"admin login title", "", "<title>Wing FTP Server - Administration</title>", "", wildcardWingFTPCPE, "title"},
		{"6.1.6 admin login title", "", "<title>Wing FTP Server - Web Administration</title>", "", wildcardWingFTPCPE, "title"},
		{"logged-in web client title", "", "<title>WingFTP Web Client</title>", "", wildcardWingFTPCPE, "title"},
		{"title behind a proxy", "nginx", "<TITLE>\n Wing FTP Server \n</TITLE>", "", wildcardWingFTPCPE, "title"},
		{"header preferred over title", "Wing FTP Server(UNREGISTERED)", "<title>Wing FTP Server</title>", "", wildcardWingFTPCPE, "server_header"},
		{"Free Edition footer with title", "", "<title>Wing FTP Server - Web Client</title>" + freeEditionFooter, "7.4.3", "cpe:2.3:a:wftpserver:wing_ftp_server:7.4.3:*:*:*:*:*:*:*", "title"},
		{"Free Edition footer with header", "Wing FTP Server(Free Edition)", freeEditionFooter, "7.4.3", "cpe:2.3:a:wftpserver:wing_ftp_server:7.4.3:*:*:*:*:*:*:*", "server_header"},
		{"header version preferred over footer", "Wing FTP Server/3.6.0(x)", freeEditionFooter, "3.6.0", "cpe:2.3:a:wftpserver:wing_ftp_server:3.6.0:*:*:*:*:*:*:*", "server_header"},
		{"version in prose", "Wing FTP Server(UNREGISTERED)", "<p>Upgrade from Wing FTP Server v7.4.3 today</p>", "", wildcardWingFTPCPE, "server_header"},
		{"CPE wildcard in footer version", "Wing FTP Server(UNREGISTERED)", "<a>Wing FTP Server v7.4.3:*</a>", "", wildcardWingFTPCPE, "server_header"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (&WingFTPFingerprinter{}).Fingerprint(wingFTPResponse(200, tt.serverHeader), []byte(tt.body))
			require.NoError(t, err)
			require.NotNil(t, got)

			wantMetadata := map[string]any{
				"vendor":           "Wing FTP Software",
				"product":          "Wing FTP Server",
				"detection_method": tt.detectionMethod,
			}
			if tt.serverHeader != "" {
				wantMetadata["server_header"] = tt.serverHeader
			}
			assert.Equal(t, &FingerprintResult{
				Technology: "wing-ftp",
				Version:    tt.wantVersion,
				CPEs:       []string{tt.wantCPE},
				Metadata:   wantMetadata,
			}, got)
		})
	}
}

func TestWingFTPFingerprinter_Fingerprint_SanitizesServerHeader(t *testing.T) {
	got, err := (&WingFTPFingerprinter{}).Fingerprint(wingFTPResponse(200, "Wing FTP Server(\x1b[31mAcme\u202e)"), nil)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "Wing FTP Server([31mAcme)", got.Metadata["server_header"])
}

func TestWingFTPFingerprinter_Fingerprint_Invalid(t *testing.T) {
	tests := []struct {
		name         string
		serverHeader string
		body         string
	}{
		{"CrushFTP", "CrushFTP HTTP Server", "<title>CrushFTP WebInterface</title>"},
		{"GoAnywhere", "GoAnywhere", "<title>GoAnywhere Web Client</title>"},
		{"FileZilla", "", "<title>FileZilla Server</title>"},
		{"footer without identity", "nginx", `<a href="https://www.wftpserver.com/">Wing FTP Server v7.4.3</a>`},
		{"body mention", "nginx", "<title>Blog</title><p>Wing FTP Server - Web Client</p>"},
		{"advisory title", "nginx", "<title>Wing FTP Server RCE advisory</title>"},
		{"longer product name in header", "Wing FTP Serverless", ""},
		{"product name later in header", "Drawing FTP Server", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (&WingFTPFingerprinter{}).Fingerprint(wingFTPResponse(200, tt.serverHeader), []byte(tt.body))
			require.NoError(t, err)
			assert.Nil(t, got)
		})
	}
}

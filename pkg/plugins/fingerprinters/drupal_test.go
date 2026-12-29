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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	drupalInstallerRedirectBody = `<!DOCTYPE html>
<html><head><meta charset="UTF-8" />
<meta http-equiv="refresh" content="0;url='/core/install.php'" />
<title>Redirecting to /core/install.php</title></head>
<body>Redirecting to <a href="/core/install.php">/core/install.php</a>.</body></html>`

	drupal11InstallPageHead = `<!DOCTYPE html>
<html lang="en" dir="ltr"><head><meta charset="utf-8" />
<meta name="Generator" content="Drupal 11 (https://www.drupal.org)" />
<script src="/core/assets/vendor/once/once.min.js?v=1.0.1"></script>
<script src="/core/misc/drupal.js?v=11.5.1"></script>
`

	drupal11InstallerForm = drupal11InstallPageHead + `<title>Choose language | Drupal</title></head><body>
<form><input data-drupal-selector="edit-install-select-language-form" type="hidden" name="form_id" value="install_select_language_form"/></form>
</body></html>`

	drupal11AlreadyInstalledPage = drupal11InstallPageHead + `<title>Drupal already installed | Drupal</title></head><body></body></html>`

	drupal7Changelog = "Drupal 7.103, 2024-12-04\n------------------------\n- So Long, and Thanks for All the Fish\n\n" +
		"Drupal 7.102, 2024-11-20\n------------------------\n- Fixed security issues\n"

	backdropInstallerForm = `<!DOCTYPE html>
<html><head>
<meta name="Generator" content="Backdrop CMS 1 (https://backdropcms.org)" />
<script src="http://127.0.0.1/core/misc/backdrop.js?v=1.34.2"></script>
</head><body><form><input type="hidden" name="form_id" value="install_select_language_form" /></form></body></html>`

	drupal7MetaGenerator = `<meta name="Generator" content="Drupal 7 (http://drupal.org)" />`

	drupal7PageHead = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN"
  "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en" dir="ltr">
<head>
` + drupal7MetaGenerator + `
<script type="text/javascript" src="http://example.com/misc/jquery.js?v=1.4.4"></script>
<script type="text/javascript" src="http://example.com/misc/drupal.js?0"></script>
`

	drupal7InstallerForm = drupal7PageHead + `<script type="text/javascript" src="http://example.com/misc/form-single-submit.js?v=7.103"></script>
<title>Select an installation profile | Drupal</title></head><body>
<form action="/install.php" method="post" id="install-select-profile-form" accept-charset="UTF-8"><input type="hidden" name="form_id" value="install_select_profile_form" /></form>
</body></html>`

	drupal7AlreadyInstalledPage = drupal7PageHead + `<title>Drupal already installed | Drupal</title></head><body></body></html>`

	otherPHPInstallerForm = `<!DOCTYPE html>
<html><head><title>Installation</title>
<script src="http://example.com/misc/jquery.js?v=1.4.4"></script>
</head><body><form action="/install.php" method="post"><input type="hidden" name="form_id" value="install_settings_form" /></form></body></html>`
)

func drupalTestResponse(status int, headers map[string]string) *http.Response {
	resp := &http.Response{StatusCode: status, Header: http.Header{}}
	for name, value := range headers {
		resp.Header.Set(name, value)
	}
	return resp
}

func runDrupalFingerprinter(t *testing.T, fp HTTPFingerprinter, resp *http.Response, body string) *FingerprintResult {
	t.Helper()
	if !fp.Match(resp) {
		return nil
	}
	result, err := fp.Fingerprint(resp, []byte(body))
	require.NoError(t, err)
	return result
}

func TestDrupalFingerprinters_Registered(t *testing.T) {
	registered := GetFingerprinterByName("drupal")
	require.IsType(t, &DrupalFingerprinter{}, registered)
	_, isActive := registered.(ActiveHTTPFingerprinter)
	assert.False(t, isActive)

	endpoints := GetProbeEndpoints()
	assert.Equal(t, "/core/install.php", endpoints["drupal_install"])
	assert.Equal(t, "/CHANGELOG.txt", endpoints["drupal_changelog"])
	assert.Equal(t, "/install.php", endpoints["drupal_legacy_install"])
}

func TestDrupalFingerprinters_Detect(t *testing.T) {
	const wildcardCPE = "cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*"
	const major11CPE = "cpe:2.3:a:drupal:drupal:11:*:*:*:*:*:*:*"

	root := &DrupalFingerprinter{}
	install := &DrupalInstallFingerprinter{}
	changelog := &DrupalChangelogFingerprinter{}
	legacy := &DrupalLegacyInstallFingerprinter{}

	tests := []struct {
		name               string
		fp                 HTTPFingerprinter
		status             int
		headers            map[string]string
		body               string
		wantVersion        string
		wantCPE            string
		wantInstallerFlags map[string]any
	}{
		{
			name:        "X-Generator header on an error page",
			fp:          root,
			status:      403,
			headers:     map[string]string{"X-Generator": "Drupal 11 (https://www.drupal.org)"},
			wantVersion: "11",
			wantCPE:     major11CPE,
		},
		{
			name:        "meta generator tag",
			fp:          root,
			status:      200,
			body:        `<head><meta name="Generator" content="Drupal 10 (https://www.drupal.org)" /></head>`,
			wantVersion: "10",
			wantCPE:     "cpe:2.3:a:drupal:drupal:10:*:*:*:*:*:*:*",
		},
		{
			name:        "X-Generator header on a JSON response",
			fp:          root,
			status:      200,
			headers:     map[string]string{"X-Generator": "Drupal 11 (https://www.drupal.org)", "Content-Type": "application/json"},
			wantVersion: "11",
			wantCPE:     major11CPE,
		},
		{
			name:        "meta generator tag with a mixed case HTML content type",
			fp:          root,
			status:      200,
			headers:     map[string]string{"Content-Type": "text/HTML; charset=UTF-8"},
			body:        `<head><meta name="Generator" content="Drupal 10 (https://www.drupal.org)" /></head>`,
			wantVersion: "10",
			wantCPE:     "cpe:2.3:a:drupal:drupal:10:*:*:*:*:*:*:*",
		},
		{
			name:    "X-Drupal-Cache header",
			fp:      root,
			status:  200,
			headers: map[string]string{"X-Drupal-Cache": "HIT"},
			wantCPE: wildcardCPE,
		},
		{
			name:    "X-Drupal-Dynamic-Cache header",
			fp:      root,
			status:  200,
			headers: map[string]string{"X-Drupal-Dynamic-Cache": "MISS"},
			wantCPE: wildcardCPE,
		},
		{
			name:    "header still counts beside a body over the scan limit",
			fp:      root,
			status:  200,
			headers: map[string]string{"X-Drupal-Cache": "HIT"},
			body:    strings.Repeat("a", drupalMaxScannedBytes+1),
			wantCPE: wildcardCPE,
		},
		{
			name:    "settings JSON script",
			fp:      root,
			status:  200,
			body:    `<script type="application/json" data-drupal-selector="drupal-settings-json">{"path":{}}</script>`,
			wantCPE: wildcardCPE,
		},
		{
			name:               "redirect to the installer",
			fp:                 root,
			status:             302,
			headers:            map[string]string{"Location": "/core/install.php"},
			body:               drupalInstallerRedirectBody,
			wantCPE:            wildcardCPE,
			wantInstallerFlags: map[string]any{"installer_exposed": true},
		},
		{
			name:               "absolute redirect to the installer with a query",
			fp:                 root,
			status:             302,
			headers:            map[string]string{"Location": "http://example.com/core/install.php?rewrite=ok"},
			body:               strings.ReplaceAll(drupalInstallerRedirectBody, "/core/install.php", "http://example.com/core/install.php?rewrite=ok"),
			wantCPE:            wildcardCPE,
			wantInstallerFlags: map[string]any{"installer_exposed": true},
		},
		{
			name:               "installer form",
			fp:                 install,
			status:             200,
			body:               drupal11InstallerForm,
			wantVersion:        "11.5.1",
			wantCPE:            "cpe:2.3:a:drupal:drupal:11.5.1:*:*:*:*:*:*:*",
			wantInstallerFlags: map[string]any{"installer_exposed": true},
		},
		{
			name:        "already installed page",
			fp:          install,
			status:      200,
			body:        drupal11AlreadyInstalledPage,
			wantVersion: "11.5.1",
			wantCPE:     "cpe:2.3:a:drupal:drupal:11.5.1:*:*:*:*:*:*:*",
		},
		{
			name:        "prerelease goes in the CPE update field",
			fp:          install,
			status:      200,
			body:        strings.ReplaceAll(drupal11AlreadyInstalledPage, "11.5.1", "11.0.0-rc1"),
			wantVersion: "11.0.0-rc1",
			wantCPE:     "cpe:2.3:a:drupal:drupal:11.0.0:rc1:*:*:*:*:*:*",
		},
		{
			name:        "version with CPE metacharacters falls back to the major",
			fp:          install,
			status:      200,
			body:        strings.ReplaceAll(drupal11AlreadyInstalledPage, "11.5.1", "11.5.1:*"),
			wantVersion: "11",
			wantCPE:     major11CPE,
		},
		{
			name:        "development version falls back to the major",
			fp:          install,
			status:      200,
			body:        strings.ReplaceAll(drupal11AlreadyInstalledPage, "11.5.1", "11.5-dev"),
			wantVersion: "11",
			wantCPE:     major11CPE,
		},
		{
			name:        "Drupal 7 changelog",
			fp:          changelog,
			status:      200,
			headers:     map[string]string{"Content-Type": "text/plain"},
			body:        drupal7Changelog,
			wantVersion: "7.103",
			wantCPE:     "cpe:2.3:a:drupal:drupal:7.103:*:*:*:*:*:*:*",
		},
		{
			name:        "Drupal 7 changelog with CRLF line endings",
			fp:          changelog,
			status:      200,
			body:        strings.ReplaceAll(drupal7Changelog, "\n", "\r\n"),
			wantVersion: "7.103",
			wantCPE:     "cpe:2.3:a:drupal:drupal:7.103:*:*:*:*:*:*:*",
		},
		{
			name:               "Drupal 7 installer form",
			fp:                 legacy,
			status:             200,
			headers:            map[string]string{"X-Generator": "Drupal 7 (http://drupal.org)"},
			body:               drupal7InstallerForm,
			wantVersion:        "7.103",
			wantCPE:            "cpe:2.3:a:drupal:drupal:7.103:*:*:*:*:*:*:*",
			wantInstallerFlags: map[string]any{"installer_exposed": true},
		},
		{
			name:               "Drupal 7 locale selection form",
			fp:                 legacy,
			status:             200,
			body:               strings.ReplaceAll(drupal7InstallerForm, "install_select_profile_form", "install_select_locale_form"),
			wantVersion:        "7.103",
			wantCPE:            "cpe:2.3:a:drupal:drupal:7.103:*:*:*:*:*:*:*",
			wantInstallerFlags: map[string]any{"installer_exposed": true},
		},
		{
			name:        "Drupal 7 already installed page",
			fp:          legacy,
			status:      200,
			body:        drupal7AlreadyInstalledPage,
			wantVersion: "7",
			wantCPE:     "cpe:2.3:a:drupal:drupal:7:*:*:*:*:*:*:*",
		},
		{
			name:               "Drupal 7 installer identified by X-Generator header alone",
			fp:                 legacy,
			status:             200,
			headers:            map[string]string{"X-Generator": "Drupal 7 (http://drupal.org)"},
			body:               strings.ReplaceAll(drupal7InstallerForm, drupal7MetaGenerator, ""),
			wantVersion:        "7.103",
			wantCPE:            "cpe:2.3:a:drupal:drupal:7.103:*:*:*:*:*:*:*",
			wantInstallerFlags: map[string]any{"installer_exposed": true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := runDrupalFingerprinter(t, tt.fp, drupalTestResponse(tt.status, tt.headers), tt.body)
			require.NotNil(t, result)
			assert.Equal(t, "drupal", result.Technology)
			assert.Equal(t, tt.wantVersion, result.Version)
			assert.Equal(t, []string{tt.wantCPE}, result.CPEs)
			assert.Equal(t, tt.wantInstallerFlags, result.Metadata)
			assert.Empty(t, result.Severity)
			assert.Empty(t, result.SecurityFindings)
		})
	}
}

func TestDrupalFingerprinters_Reject(t *testing.T) {
	root := &DrupalFingerprinter{}
	install := &DrupalInstallFingerprinter{}
	changelog := &DrupalChangelogFingerprinter{}
	legacy := &DrupalLegacyInstallFingerprinter{}

	tests := []struct {
		name    string
		fp      HTTPFingerprinter
		status  int
		headers map[string]string
		body    string
	}{
		{
			name:   "prose mentioning Drupal",
			fp:     root,
			status: 200,
			body:   `<p>We migrated from Drupal 10 to another CMS. See /core/install.php and drupal-settings-json.</p>`,
		},
		{
			name:   "escaped generator tag in an article",
			fp:     root,
			status: 200,
			body:   `<pre>&lt;meta name="Generator" content="Drupal 11 (https://www.drupal.org)" /&gt;</pre>`,
		},
		{
			name:   "description meta tag",
			fp:     root,
			status: 200,
			body:   `<meta name="description" content="Drupal 11 hosting and support">`,
		},
		{
			name:    "generator tag inside a JSON response",
			fp:      root,
			status:  200,
			headers: map[string]string{"Content-Type": "application/json"},
			body:    `{"html":'<meta name="Generator" content="Drupal 10 (https://www.drupal.org)" />'}`,
		},
		{
			name:    "Backdrop redirect to its installer",
			fp:      root,
			status:  302,
			headers: map[string]string{"Location": "/core/install.php", "X-Generator": "Backdrop CMS 1 (https://backdropcms.org)"},
		},
		{
			name:    "redirect title naming another file",
			fp:      root,
			status:  302,
			headers: map[string]string{"Location": "/core/install.php"},
			body:    `<title>Redirecting to /core/install.php.bak</title>`,
		},
		{
			name:    "legacy Expires date shared by Drupal forks",
			fp:      root,
			status:  200,
			headers: map[string]string{"Expires": "Sun, 19 Nov 1978 05:00:00 GMT"},
		},
		{
			name:   "Backdrop installer form",
			fp:     install,
			status: 200,
			body:   backdropInstallerForm,
		},
		{
			name:   "installer page that is not 200",
			fp:     install,
			status: 403,
			body:   drupal11InstallerForm,
		},
		{
			name:   "changelog of another product",
			fp:     changelog,
			status: 200,
			body:   "Changelog\n=========\n\nBundled Drupal 7.103, 2024-12-04\n--------------------------------\n\nDrupal 7.103 is now supported\n",
		},
		{
			name:    "HTML served at the changelog path",
			fp:      changelog,
			status:  200,
			headers: map[string]string{"Content-Type": "text/html; charset=UTF-8"},
			body:    drupal7Changelog,
		},
		{
			name:   "changelog that is not 200",
			fp:     changelog,
			status: 404,
			body:   drupal7Changelog,
		},
		{
			name:   "release heading beyond the start of the changelog",
			fp:     changelog,
			status: 200,
			body:   strings.Repeat("a\n", drupalChangelogHeadingBytes) + drupal7Changelog,
		},
		{
			name:   "install.php of another PHP application",
			fp:     legacy,
			status: 200,
			body:   otherPHPInstallerForm,
		},
		{
			name:   "Drupal 7 installer form with a Backdrop generator",
			fp:     legacy,
			status: 200,
			body:   strings.ReplaceAll(backdropInstallerForm, "install_select_language_form", "install_select_profile_form"),
		},
		{
			name:   "Drupal 10 generator at /install.php",
			fp:     legacy,
			status: 200,
			body:   strings.ReplaceAll(drupal7InstallerForm, "Drupal 7 (", "Drupal 10 ("),
		},
		{
			name:    "Drupal 7 installer page that is not 200",
			fp:      legacy,
			status:  403,
			headers: map[string]string{"X-Generator": "Drupal 7 (http://drupal.org)"},
			body:    drupal7InstallerForm,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Nil(t, runDrupalFingerprinter(t, tt.fp, drupalTestResponse(tt.status, tt.headers), tt.body))
		})
	}
}

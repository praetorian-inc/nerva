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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ── Axis 1.x (/axis/services/Version?wsdl) ────────────────────────────────

// Real Axis 1.4 WSDL response (from /axis/services/Version?wsdl on Tomcat).
const axis1WSDL = `<?xml version="1.0" encoding="UTF-8"?>
<!--WSDL created by Apache Axis version: 1.4
Built on Apr 22, 2006 (06:55:48 PDT)-->
<wsdl:definitions targetNamespace="http://axis.apache.org">
</wsdl:definitions>`

func TestAxis1_Fingerprint(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    bool
		version string
	}{
		{"real 1.4 WSDL", axis1WSDL, true, "1.4"},
		{"non-WSDL XML", `<?xml version="1.0"?><root/>`, false, ""},
		{"empty", ``, false, ""},
	}
	fp := &ApacheAxis1Fingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: http.Header{}}
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if !tt.want {
				assert.Nil(t, result)
				return
			}
			require.NotNil(t, result)
			assert.Equal(t, "apache-axis", result.Technology)
			assert.Equal(t, tt.version, result.Version)
			assert.Contains(t, result.CPEs[0], "apache:axis:"+tt.version)
		})
	}
}

// ── Axis2 Version service (/axis2/services/Version) ────────────────────────

// Real Axis2 Version service responses.
const axis2Version182 = `<ns:getVersionResponse xmlns:ns="http://axisversion.sample">
<ns:return>Hi - the Axis2 version is 1.8.2</ns:return>
</ns:getVersionResponse>`

const axis2Version202 = `<ns:getVersionResponse xmlns:ns="http://axisversion.sample">
<ns:return>Hi - the Axis2 version is 2.0.2</ns:return>
</ns:getVersionResponse>`

func TestAxis2Version_Fingerprint(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    bool
		version string
	}{
		{"1.8.2", axis2Version182, true, "1.8.2"},
		{"2.0.2", axis2Version202, true, "2.0.2"},
		{"generic XML", `<root><return>Hello</return></root>`, false, ""},
		{"empty", ``, false, ""},
	}
	fp := &ApacheAxis2VersionFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: http.Header{}}
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if !tt.want {
				assert.Nil(t, result)
				return
			}
			require.NotNil(t, result)
			assert.Equal(t, "apache-axis2", result.Technology)
			assert.Equal(t, tt.version, result.Version)
			assert.Contains(t, result.CPEs[0], "apache:axis2:"+tt.version)
		})
	}
}

// ── Axis2 listServices (fallback) ──────────────────────────────────────────

// Real Axis2 listServices page snippet (axis2-web is the only reliable marker).
const axis2ListServices = `<html>
<head><title>List Services</title>
<link rel="stylesheet" href="/axis2/axis2-web/css/axis-style.css" type="text/css"/>
</head>
<body><h1>Available services</h1></body>
</html>`

func TestAxis2List_Fingerprint(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{"real listServices", axis2ListServices, true},
		{"soft-404", `<html><head><title>Not Found</title></head></html>`, false},
		{"generic page", `<html><body>Welcome</body></html>`, false},
		{"empty", ``, false},
	}
	fp := &ApacheAxis2ListFingerprinter{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: 200, Header: http.Header{}}
			result, err := fp.Fingerprint(resp, []byte(tt.body))
			require.NoError(t, err)
			if tt.want {
				require.NotNil(t, result)
				assert.Equal(t, "apache-axis2", result.Technology)
				assert.Contains(t, result.CPEs[0], "apache:axis2:*")
			} else {
				assert.Nil(t, result)
			}
		})
	}
}

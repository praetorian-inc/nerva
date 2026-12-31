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

package profinet

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// TestPROFINETName tests plugin name
func TestPROFINETName(t *testing.T) {
	t.Parallel()

	p := &PROFINETPlugin{}
	assert.Equal(t, "profinet", p.Name())
}

// TestPROFINETType tests plugin type
func TestPROFINETType(t *testing.T) {
	t.Parallel()

	p := &PROFINETPlugin{}
	assert.Equal(t, plugins.UDP, p.Type())
}

// TestPROFINETPriority tests plugin priority
func TestPROFINETPriority(t *testing.T) {
	t.Parallel()

	p := &PROFINETPlugin{}
	assert.Equal(t, 400, p.Priority(), "ICS protocol priority should be 400")
}

// TestPROFINETPortPriority tests port priority logic
func TestPROFINETPortPriority(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		port     uint16
		expected bool
	}{
		{
			name:     "port 34962 (RT_UNICAST) returns false",
			port:     34962,
			expected: false,
		},
		{
			name:     "port 34963 (RT_MULTICAST) returns false",
			port:     34963,
			expected: false,
		},
		{
			name:     "port 34964 (CONTEXT_MGR) returns true",
			port:     34964,
			expected: true,
		},
		{
			name:     "port 80 returns false",
			port:     80,
			expected: false,
		},
		{
			name:     "port 443 returns false",
			port:     443,
			expected: false,
		},
		{
			name:     "port 34961 returns false",
			port:     34961,
			expected: false,
		},
		{
			name:     "port 34965 returns false",
			port:     34965,
			expected: false,
		},
	}

	p := &PROFINETPlugin{}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := p.PortPriority(tc.port)
			assert.Equal(t, tc.expected, got)
		})
	}
}

// Replies captured from the rt-labs p-net v0.2.0 sample device (docker, UDP 34964).
// pnetEPMResponseHex answers the probe (sequence number 0) with one entry and its annotation.
const pnetEPMResponseHex = "0402280010000000000000000000000000000000000000000883afe11f5dc91191a408002b14a0fabce3e666f0d2e7cfe366bddc99ed6db00000000003000000000000000200ffffffffd80000000000000000004ac5000000000010800cce6462cd80b80100000001000000000000000100000000000000000000000000000000000000030000000000000040000000502d4e65742053616d706c65204170706c69636174696f6e20203132333435204162636465666768696a6b2020202020202020332056202030202032202030004b0000004b000000050013000d0883afe11f5dc91191a408002b14a0fa03000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000a02000000010008020088940100090400000000000000000000"

// pnetNotRegisteredHex answers a lookup with a non-zero sequence number: a valid EPM reply with no entries.
const pnetNotRegisteredHex = "0402280010000000000000000000000000000000000000000883afe11f5dc91191a408002b14a0faff2cebf1dd5ca101356dc46a37da492c00000000030000000c0000000200ffffffff280000000000000000000000000000000000000000000000000000000000010000000000000000000000d6a0c916"

// nginxBadRequest is what nginx 1.27 sends back when the probe hits it over TCP.
const nginxBadRequest = "HTTP/1.1 400 Bad Request\r\nServer: nginx/1.27.5\r\nDate: Mon, 30 Nov 2026 19:41:28 GMT\r\nContent-Type: text/html\r\nContent-Length: 157\r\nConnection: close\r\n\r\n<html>\r\n<head><title>400 Bad Request</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<hr><center>nginx/1.27.5</center>\r\n</body>\r\n</html>\r\n"

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// pnAnnotation builds a standard 63-char PROFINET IO annotation:
// DeviceType[25] OrderID[20] HWRevision[5] SWRevision[V + 3x3].
func pnAnnotation(deviceType, orderID string) string {
	return fmt.Sprintf("%-25s %-20s %5d V%3d%3d%3d", deviceType, orderID, 1, 2, 6, 0)
}

// epmResponse builds a little-endian EPM lookup reply whose single entry carries annotation.
func epmResponse(annotation string) []byte {
	resp := make([]byte, annotationStartOffset+len(annotation)+16)
	copy(resp, dceRpcEpmLookupRequest[:dceRpcHeaderLen])
	resp[1] = 0x02
	binary.LittleEndian.PutUint32(resp[epmNumEntsOffset:], 1)
	binary.LittleEndian.PutUint32(resp[annotationLenOffset:], uint32(len(annotation)))
	copy(resp[annotationStartOffset:], annotation)
	return resp
}

// bigEndianEPMResponse is epmResponse as a big-endian device would encode it.
func bigEndianEPMResponse(annotation string) []byte {
	resp := epmResponse(annotation)
	resp[4] = 0x00
	copy(resp[24:40], uuidInOrder(resp[24:40], binary.BigEndian))
	copy(resp[40:56], uuidInOrder(resp[40:56], binary.BigEndian))
	binary.BigEndian.PutUint32(resp[epmNumEntsOffset:], 1)
	binary.BigEndian.PutUint32(resp[annotationLenOffset:], uint32(len(annotation)))
	return resp
}

// TestExtractAnnotation tests annotation extraction
func TestExtractAnnotation(t *testing.T) {
	t.Parallel()

	withLen := func(size int, annotationLen uint32, text string) []byte {
		resp := epmResponse("")[:annotationStartOffset]
		resp = append(resp, make([]byte, size-annotationStartOffset)...)
		binary.LittleEndian.PutUint32(resp[annotationLenOffset:], annotationLen)
		copy(resp[annotationStartOffset:], text)
		return resp
	}

	tests := []struct {
		name     string
		response []byte
		expected string
	}{
		{
			name:     "p-net device",
			response: mustHex(pnetEPMResponseHex),
			expected: "P-Net Sample Application  12345 Abcdefghijk        3 V  0  2  0",
		},
		{
			name:     "valid annotation with Siemens device",
			response: epmResponse(pnAnnotation("Siemens SCALANCE X308-2", "6GK5 308-2FL00-2AA3")),
			expected: pnAnnotation("Siemens SCALANCE X308-2", "6GK5 308-2FL00-2AA3"),
		},
		{
			name:     "big-endian reply",
			response: bigEndianEPMResponse(pnAnnotation("Siemens SCALANCE X308-2", "6GK5 308-2FL00-2AA3")),
			expected: pnAnnotation("Siemens SCALANCE X308-2", "6GK5 308-2FL00-2AA3"),
		},
		{
			name:     "no entries",
			response: mustHex(pnetNotRegisteredHex),
			expected: "",
		},
		{
			name:     "response too short",
			response: make([]byte, 120),
			expected: "",
		},
		{
			name:     "annotation length is zero",
			response: withLen(200, 0, ""),
			expected: "",
		},
		{
			name:     "annotation length is neither 63 nor 64",
			response: epmResponse(pnAnnotation("Siemens SCALANCE X308-2", "6GK5 308-2FL00-2AA3") + "\x00\x00"),
			expected: "",
		},
		{
			name:     "annotation length exceeds response size",
			response: withLen(annotationStartOffset+40, 63, "Short text"),
			expected: "",
		},
		{
			name:     "annotation followed by NUL",
			response: epmResponse(pnAnnotation("Siemens SCALANCE X308-2", "6GK5 308-2FL00-2AA3") + "\x00"),
			expected: pnAnnotation("Siemens SCALANCE X308-2", "6GK5 308-2FL00-2AA3"),
		},
		{
			name:     "annotation with embedded null terminator",
			response: epmResponse("Siemens\x00Extra"),
			expected: "",
		},
		{
			name:     "annotation with non-printable characters",
			response: epmResponse("Siemens\x01\x02\x03Device\x7F\x80"),
			expected: "",
		},
		{
			name:     "free-form annotation is not PROFINET",
			response: epmResponse("Microsoft Event Log"),
			expected: "",
		},
		{
			name:     "annotation with bad SW revision prefix",
			response: epmResponse(strings.Replace(pnAnnotation("Siemens SCALANCE X308-2", "6GK5 308-2FL00-2AA3"), " V", " X", 1)),
			expected: "",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := extractAnnotation(tc.response)
			assert.Equal(t, tc.expected, got)
		})
	}
}

// TestParseAnnotation tests vendor and device extraction
func TestParseAnnotation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		annotation   string
		expectName   string
		expectType   string
		expectVendor string
	}{
		{
			name:         "Siemens SCALANCE detection",
			annotation:   "Siemens SCALANCE X308-2",
			expectName:   "Siemens",
			expectType:   "SCALANCE X308", // Regex \w+ stops at hyphen
			expectVendor: "siemens",
		},
		{
			name:         "Siemens ET200 detection",
			annotation:   "ET 200SP IM155-6PN",
			expectName:   "ET",
			expectType:   "ET 200SP",
			expectVendor: "", // No "siemens" in annotation text
		},
		{
			name:         "Siemens S7 detection",
			annotation:   "Siemens S7-1500",
			expectName:   "Siemens",
			expectType:   "S7-1500",
			expectVendor: "siemens",
		},
		{
			name:         "Siemens SIMATIC detection",
			annotation:   "SIMATIC HMI Panel",
			expectName:   "SIMATIC",
			expectType:   "SIMATIC HMI",
			expectVendor: "", // No "siemens" in annotation text
		},
		{
			name:         "Bosch detection",
			annotation:   "Bosch Rexroth IndraControl L40",
			expectName:   "Bosch",
			expectType:   "IndraControl L40",
			expectVendor: "bosch",
		},
		{
			name:         "Bosch Rexroth detection",
			annotation:   "Rexroth IndraMotion MLC",
			expectName:   "Rexroth",
			expectType:   "IndraMotion MLC",
			expectVendor: "bosch",
		},
		{
			name:         "Phoenix Contact detection",
			annotation:   "Phoenix Contact AXC F 2152",
			expectName:   "Phoenix",
			expectType:   "AXC F 2152",
			expectVendor: "phoenix_contact",
		},
		{
			name:         "Beckhoff detection",
			annotation:   "Beckhoff CX5020",
			expectName:   "Beckhoff",
			expectType:   "",
			expectVendor: "beckhoff",
		},
		{
			name:         "Hilscher detection",
			annotation:   "Hilscher netX Gateway",
			expectName:   "Hilscher",
			expectType:   "",
			expectVendor: "hilscher",
		},
		{
			name:         "unknown vendor",
			annotation:   "Generic PROFINET Device",
			expectName:   "Generic",
			expectType:   "",
			expectVendor: "",
		},
		{
			name:         "empty annotation",
			annotation:   "",
			expectName:   "",
			expectType:   "",
			expectVendor: "",
		},
		{
			name:         "case insensitive vendor detection",
			annotation:   "siemens scalance X308",
			expectName:   "siemens",
			expectType:   "scalance X308",
			expectVendor: "siemens",
		},
		{
			name:         "long annotation truncates device name",
			annotation:   "Very Long Device Name That Exceeds The Typical Length For Device Names And Should Be Handled Properly Without The First Word Being Used As The Device Name",
			expectName:   "Very", // Takes first word (up to first space within 50 chars)
			expectType:   "",
			expectVendor: "",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			deviceName, deviceType, vendor := parseAnnotation(tc.annotation)
			assert.Equal(t, tc.expectName, deviceName, "device name mismatch")
			assert.Equal(t, tc.expectType, deviceType, "device type mismatch")
			assert.Equal(t, tc.expectVendor, vendor, "vendor mismatch")
		})
	}
}

// runPlugin answers the plugin's probe with respond(probe) over a pipe.
func runPlugin(t *testing.T, respond func(probe []byte) []byte) (*plugins.Service, error) {
	t.Helper()
	server, client := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		buf := make([]byte, 512)
		n, err := server.Read(buf)
		if err != nil {
			return
		}
		if resp := respond(buf[:n]); len(resp) > 0 {
			_, _ = server.Write(resp)
		}
	}()
	target := plugins.Target{Host: "127.0.0.1", Address: netip.MustParseAddrPort("127.0.0.1:34964")}
	return (&PROFINETPlugin{}).Run(client, 2*time.Second, target)
}

// echoActivity answers with resp, carrying the probe's activity UUID in resp's byte order as a device does.
func echoActivity(resp []byte) func([]byte) []byte {
	return func(probe []byte) []byte {
		out := slices.Clone(resp)
		copy(out[40:56], uuidInOrder(probe[40:56], byteOrder(out)))
		return out
	}
}

// TestPROFINETDetects tests detection of valid DCE/RPC EPM responses
func TestPROFINETDetects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		response []byte
		expected plugins.ServicePROFINET
	}{
		{
			name:     "p-net device",
			response: mustHex(pnetEPMResponseHex),
			expected: plugins.ServicePROFINET{DeviceName: "P-Net"},
		},
		{
			name:     "Siemens device",
			response: epmResponse(pnAnnotation("Siemens SCALANCE X308-2", "6GK5 308-2FL00-2AA3")),
			expected: plugins.ServicePROFINET{
				DeviceName: "Siemens",
				DeviceType: "SCALANCE X308", // Regex \w+ stops at hyphen
				Vendor:     "siemens",
				CPEs:       []string{"cpe:2.3:h:siemens:scalance_x308:*:*:*:*:*:*:*:*"},
			},
		},
		{
			name:     "big-endian device",
			response: bigEndianEPMResponse(pnAnnotation("Siemens SCALANCE X308-2", "6GK5 308-2FL00-2AA3")),
			expected: plugins.ServicePROFINET{
				DeviceName: "Siemens",
				DeviceType: "SCALANCE X308",
				Vendor:     "siemens",
				CPEs:       []string{"cpe:2.3:h:siemens:scalance_x308:*:*:*:*:*:*:*:*"},
			},
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result, err := runPlugin(t, echoActivity(tc.response))
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, "udp", result.Transport)
			assert.Equal(t, tc.expected, result.Metadata())
		})
	}
}

// TestPROFINETRejects tests that non-PROFINET replies are not detected
func TestPROFINETRejects(t *testing.T) {
	t.Parallel()

	fixed := func(resp []byte) func([]byte) []byte { return func([]byte) []byte { return resp } }
	modified := func(edit func(resp []byte)) func([]byte) []byte {
		return func(probe []byte) []byte {
			resp := echoActivity(epmResponse(pnAnnotation("Siemens SCALANCE X308-2", "6GK5 308-2FL00-2AA3")))(probe)
			edit(resp)
			return resp
		}
	}

	tests := []struct {
		name    string
		respond func(probe []byte) []byte
	}{
		{name: "empty response", respond: fixed(nil)},
		{name: "very short response", respond: fixed([]byte{0x01, 0x02, 0x03})},
		{name: "300 zero bytes", respond: fixed(make([]byte, 300))},
		{name: "nginx 400 Bad Request", respond: fixed([]byte(nginxBadRequest))},
		{name: "DCE/RPC reject packet", respond: modified(func(r []byte) { r[1] = 0x06 })},
		{name: "DCE/RPC version 5", respond: modified(func(r []byte) { r[0] = 0x05 })},
		{name: "other interface UUID", respond: modified(func(r []byte) { r[24] ^= 0xff })},
		{name: "activity UUID not echoed", respond: modified(func(r []byte) { r[40] ^= 0xff })},
		{name: "EPM reply with no entries", respond: echoActivity(mustHex(pnetNotRegisteredHex))},
		{name: "EPM entry with non-PROFINET annotation", respond: echoActivity(epmResponse("Microsoft Event Log"))},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result, err := runPlugin(t, tc.respond)
			if err != nil {
				return // error is acceptable
			}
			require.Nil(t, result, "non-PROFINET response should not detect PROFINET")
		})
	}
}

// TestPROFINETRandomActivity tests that each probe carries a fresh activity UUID
func TestPROFINETRandomActivity(t *testing.T) {
	t.Parallel()

	var probes [2][]byte
	for i := range probes {
		_, err := runPlugin(t, func(probe []byte) []byte {
			probes[i] = slices.Clone(probe)
			return echoActivity(mustHex(pnetEPMResponseHex))(probe)
		})
		require.NoError(t, err)
		require.Len(t, probes[i], len(dceRpcEpmLookupRequest))
	}

	assert.NotEqual(t, probes[0][40:56], probes[1][40:56], "activity UUID should differ per call")
	for _, probe := range probes {
		assert.Equal(t, dceRpcEpmLookupRequest[:40], probe[:40])
		assert.Equal(t, dceRpcEpmLookupRequest[56:], probe[56:])
	}
}

// TestGenerateCPEs tests CPE generation
func TestGenerateCPEs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		vendor     string
		deviceType string
		expected   string
	}{
		{
			name:       "Siemens SCALANCE",
			vendor:     "siemens",
			deviceType: "SCALANCE X308-2",
			expected:   "cpe:2.3:h:siemens:scalance_x308_2:*:*:*:*:*:*:*:*",
		},
		{
			name:       "Bosch with device type",
			vendor:     "bosch",
			deviceType: "IndraControl L40",
			expected:   "cpe:2.3:h:bosch:indracontrol_l40:*:*:*:*:*:*:*:*",
		},
		{
			name:       "vendor only (no device type)",
			vendor:     "siemens",
			deviceType: "",
			expected:   "cpe:2.3:h:siemens:profinet:*:*:*:*:*:*:*:*",
		},
		{
			name:       "Phoenix Contact with spaces and underscores",
			vendor:     "phoenix_contact",
			deviceType: "AXC F 2152",
			expected:   "cpe:2.3:h:phoenix_contact:axc_f_2152:*:*:*:*:*:*:*:*",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cpes := generateCPEs(tc.vendor, tc.deviceType)
			require.Len(t, cpes, 1, "should generate exactly one CPE")
			assert.Equal(t, tc.expected, cpes[0])
		})
	}
}

// TestCleanString tests string cleaning
func TestCleanString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "normal string",
			input:    "Siemens SCALANCE",
			expected: "Siemens SCALANCE",
		},
		{
			name:     "string with null terminator",
			input:    "Siemens\x00Extra",
			expected: "Siemens",
		},
		{
			name:     "string with non-printable chars",
			input:    "Device\x01\x02\x03Name",
			expected: "DeviceName",
		},
		{
			name:     "string with leading/trailing spaces",
			input:    "  Siemens  ",
			expected: "Siemens",
		},
		{
			name:     "empty string",
			input:    "",
			expected: "",
		},
		{
			name:     "string with high ASCII",
			input:    "Device\x7F\x80\x90",
			expected: "Device",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := cleanString(tc.input)
			assert.Equal(t, tc.expected, got)
		})
	}
}

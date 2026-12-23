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
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	utils "github.com/praetorian-inc/nerva/pkg/plugins/pluginutils"
)

const (
	PROFINET = "profinet"

	// PROFINET IO context manager: connectionless DCE/RPC over UDP
	PROFINET_PORT_CONTEXT_MGR = 34964

	// Offsets in the EPM lookup response. After the 80-byte header come the
	// context handle (20), num_ents (4), the entries array header (12), then
	// the first entry: object UUID (16), tower pointer (4), annotation
	// offset (4), annotation length (4) and the annotation text.
	dceRpcHeaderLen       = 80
	epmNumEntsOffset      = 100
	annotationLenOffset   = 140
	annotationStartOffset = 144
)

// DCE/RPC EPM Lookup Request (156 bytes total)
// Combines DCE_RPC_REQUEST header with EPM_Lookup for PROFINET UUID.
// Bytes 40:56 (the activity UUID) are a template: Run replaces them with
// random bytes on every call so devices never see a repeated activity.
var dceRpcEpmLookupRequest = []byte{
	// DCE_RPC_REQUEST (80 bytes)
	0x04, 0x00, 0x20, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11,
	0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
	0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
	// Sequence number 0: devices list their entries only on the first call of a lookup
	0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0xff, 0xff, 0xff, 0xff, 0x4c, 0x00, 0x00, 0x00, 0x00, 0x00,
	// EPM_Lookup with PROFINET UUID dea00001-6c97-11d1-8271-00a02442df7d (64 bytes)
	0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0xa0, 0xde,
	0x97, 0x6c, 0xd1, 0x11, 0x82, 0x71, 0x00, 0xa0, 0x24, 0x42, 0xdf, 0x7d, 0x01, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
}

// pnAnnotationRe matches the fixed PROFINET IO annotation layout (IEC 61158-6-10):
// DeviceType[25] ' ' OrderID[20] ' ' HWRevision[5] ' ' SWRevisionPrefix then
// three 3-char right-aligned numbers.
var pnAnnotationRe = regexp.MustCompile(`^[\x20-\x7e]{25} [\x20-\x7e]{20} [ 0-9]{5} [VRPUT][ 0-9]{3}[ 0-9]{3}[ 0-9]{3}$`)

type PROFINETPlugin struct{}

func init() {
	plugins.RegisterPlugin(&PROFINETPlugin{})
}

func (p *PROFINETPlugin) PortPriority(port uint16) bool {
	return port == PROFINET_PORT_CONTEXT_MGR
}

func (p *PROFINETPlugin) Name() string {
	return PROFINET
}

func (p *PROFINETPlugin) Type() plugins.Protocol {
	return plugins.UDP
}

func (p *PROFINETPlugin) Priority() int {
	return 400 // ICS protocol priority
}

func (p *PROFINETPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	// Send DCE/RPC EPM Lookup request with a fresh activity UUID
	probe := slices.Clone(dceRpcEpmLookupRequest)
	if _, err := rand.Read(probe[40:56]); err != nil {
		return nil, err
	}
	response, err := utils.SendRecv(conn, probe, timeout)
	if err != nil {
		return nil, err
	}

	if !isEPMResponse(response, probe[40:56]) {
		return nil, nil
	}

	// Extract annotation from response (contains device info)
	annotation := extractAnnotation(response)
	if annotation == "" {
		return nil, nil
	}

	// Parse device info from annotation
	deviceName, deviceType, vendor := parseAnnotation(annotation)

	// Build service metadata
	payload := plugins.ServicePROFINET{
		DeviceName: deviceName,
		DeviceType: deviceType,
		Vendor:     vendor,
	}

	// Generate CPE if vendor identified
	if vendor != "" {
		payload.CPEs = generateCPEs(vendor, deviceType)
	}

	return plugins.CreateServiceFrom(target, payload, false, "", plugins.UDP), nil
}

// isEPMResponse reports whether response is a connectionless DCE/RPC response
// to our EPM lookup: version 4, packet type response, the EPM interface UUID and
// the activity UUID we sent echoed back.
func isEPMResponse(response, activity []byte) bool {
	if len(response) < dceRpcHeaderLen || response[0] != 0x04 || response[1] != 0x02 {
		return false
	}
	order := byteOrder(response)
	return bytes.Equal(response[24:40], uuidInOrder(dceRpcEpmLookupRequest[24:40], order)) &&
		bytes.Equal(response[40:56], uuidInOrder(activity, order))
}

// byteOrder reads the integer representation from the header's data representation label.
func byteOrder(response []byte) binary.ByteOrder {
	if response[4]>>4 == 1 {
		return binary.LittleEndian
	}
	return binary.BigEndian
}

// uuidInOrder converts a little-endian wire UUID into the given byte order.
func uuidInOrder(uuid []byte, order binary.ByteOrder) []byte {
	if order == binary.LittleEndian {
		return uuid
	}
	b := slices.Clone(uuid)
	slices.Reverse(b[0:4])
	slices.Reverse(b[4:6])
	slices.Reverse(b[6:8])
	return b
}

// extractAnnotation extracts the first entry's annotation from a DCE/RPC EPM
// response, returning "" unless it is a PROFINET IO annotation.
//
// PROFINET IO devices register an annotation with a fixed layout
// (IEC 61158-6-10): DeviceType[25] ' ' OrderID[20] ' ' HWRevision[5] ' '
// SWRevisionPrefix[V|R|P|U|T] followed by three 3-char right-aligned numbers,
// 63 chars in total and usually NUL-terminated (length 64). The probe's
// interface filter is ignored (inquiry_type 0) and real devices report a NIL
// object UUID, so this layout is what separates a PROFINET device from a
// generic endpoint mapper (e.g. Windows RPC on udp/135), which must not be
// reported as PROFINET.
func extractAnnotation(response []byte) string {
	if len(response) < annotationStartOffset {
		return ""
	}
	order := byteOrder(response)
	if order.Uint32(response[epmNumEntsOffset:]) == 0 {
		return ""
	}

	annotationLen := order.Uint32(response[annotationLenOffset:])
	if (annotationLen != 63 && annotationLen != 64) || annotationLen > uint32(len(response)-annotationStartOffset) {
		return ""
	}

	raw := response[annotationStartOffset : annotationStartOffset+int(annotationLen)]
	raw = bytes.TrimSuffix(raw, []byte{0x00})
	if !pnAnnotationRe.Match(raw) {
		return ""
	}
	return cleanString(string(raw))
}

// parseAnnotation extracts device info from annotation string
func parseAnnotation(annotation string) (deviceName, deviceType, vendor string) {
	annotationLower := strings.ToLower(annotation)

	// Detect vendor
	switch {
	case strings.Contains(annotationLower, "siemens"):
		vendor = "siemens"
	case strings.Contains(annotationLower, "bosch") || strings.Contains(annotationLower, "rexroth"):
		vendor = "bosch"
	case strings.Contains(annotationLower, "phoenix"):
		vendor = "phoenix_contact"
	case strings.Contains(annotationLower, "beckhoff"):
		vendor = "beckhoff"
	case strings.Contains(annotationLower, "hilscher"):
		vendor = "hilscher"
	}

	// Extract device type patterns
	deviceTypePatterns := []string{
		`ET\s?200\w*`,        // Siemens ET200
		`S7-\d+`,             // Siemens S7
		`SCALANCE\s?\w+`,     // Siemens SCALANCE
		`SIMATIC\s?\w+`,      // Siemens SIMATIC
		`IndraControl\s?\w+`, // Bosch Rexroth
		`IndraMotion\s?\w+`,  // Bosch Rexroth
		`AXC\s?F\s?\d+`,      // Phoenix Contact
	}

	for _, pattern := range deviceTypePatterns {
		re := regexp.MustCompile(`(?i)` + pattern)
		if match := re.FindString(annotation); match != "" {
			deviceType = strings.TrimSpace(match)
			break
		}
	}

	// Device name is often the full annotation or first part
	if idx := strings.Index(annotation, " "); idx > 0 && idx < 50 {
		deviceName = strings.TrimSpace(annotation[:idx])
	} else if len(annotation) < 100 {
		deviceName = annotation
	}

	return deviceName, deviceType, vendor
}

// generateCPEs creates CPE identifiers for detected PROFINET device
func generateCPEs(vendor, deviceType string) []string {
	cpes := []string{}

	// Normalize for CPE format
	vendorCPE := strings.ToLower(strings.ReplaceAll(vendor, " ", "_"))

	product := "profinet"
	if deviceType != "" {
		product = strings.ToLower(strings.ReplaceAll(deviceType, " ", "_"))
		product = strings.ReplaceAll(product, "-", "_")
	}

	// CPE 2.3 format
	cpe := "cpe:2.3:h:" + vendorCPE + ":" + product + ":*:*:*:*:*:*:*:*"
	cpes = append(cpes, cpe)

	return cpes
}

// cleanString removes non-printable characters
func cleanString(s string) string {
	var result strings.Builder
	for _, r := range s {
		if r >= 32 && r < 127 {
			result.WriteRune(r)
		} else if r == 0 {
			break
		}
	}
	return strings.TrimSpace(result.String())
}

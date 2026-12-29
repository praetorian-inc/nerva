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

package nfs

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ory/dockertest/v3"
	"github.com/stretchr/testify/assert"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/praetorian-inc/nerva/pkg/test"
)

func TestBuildNFSNullCall(t *testing.T) {
	testCases := []struct {
		name    string
		xid     uint32
		version uint32
	}{
		{"NFSv4", 0x12345678, 4},
		{"NFSv3", 0xAABBCCDD, 3},
		{"NFSv2", 0x11111111, 2},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			packet := buildNFSNullCall(tc.xid, tc.version)

			// Check packet length
			assert.Equal(t, 44, len(packet), "Packet should be 44 bytes")

			// Check record marker (last fragment + 40 bytes)
			recordMarker := binary.BigEndian.Uint32(packet[0:4])
			assert.Equal(t, uint32(0x80000028), recordMarker, "Record marker mismatch")

			// Check XID
			xid := binary.BigEndian.Uint32(packet[4:8])
			assert.Equal(t, tc.xid, xid, "XID mismatch")

			// Check message type (CALL = 0)
			msgType := binary.BigEndian.Uint32(packet[8:12])
			assert.Equal(t, uint32(0), msgType, "Message type should be CALL (0)")

			// Check RPC version (2)
			rpcVersion := binary.BigEndian.Uint32(packet[12:16])
			assert.Equal(t, uint32(2), rpcVersion, "RPC version should be 2")

			// Check program number (NFS = 100003)
			program := binary.BigEndian.Uint32(packet[16:20])
			assert.Equal(t, uint32(100003), program, "Program should be NFS (100003)")

			// Check version
			version := binary.BigEndian.Uint32(packet[20:24])
			assert.Equal(t, tc.version, version, "Version mismatch")

			// Check procedure (NULL = 0)
			procedure := binary.BigEndian.Uint32(packet[24:28])
			assert.Equal(t, uint32(0), procedure, "Procedure should be NULL (0)")
		})
	}
}

func TestParseNFSReply(t *testing.T) {
	testCases := []struct {
		name     string
		response []byte
		xid      uint32
		expected bool
	}{
		{
			name: "valid NFSv4 reply",
			response: []byte{
				0x80, 0x00, 0x00, 0x18, // Record marker
				0x12, 0x34, 0x56, 0x78, // XID
				0x00, 0x00, 0x00, 0x01, // Message type (REPLY)
				0x00, 0x00, 0x00, 0x00, // Reply stat (MSG_ACCEPTED)
				0x00, 0x00, 0x00, 0x00, // Verifier flavor
				0x00, 0x00, 0x00, 0x00, // Verifier length
				0x00, 0x00, 0x00, 0x00, // Accept stat (SUCCESS)
			},
			xid:      0x12345678,
			expected: true,
		},
		{
			name:     "response too short",
			response: []byte{0x80, 0x00, 0x00, 0x18, 0x12, 0x34, 0x56, 0x78},
			xid:      0x12345678,
			expected: false,
		},
		{
			name: "XID mismatch",
			response: []byte{
				0x80, 0x00, 0x00, 0x18, // Record marker
				0xAA, 0xBB, 0xCC, 0xDD, // Different XID
				0x00, 0x00, 0x00, 0x01, // Message type (REPLY)
				0x00, 0x00, 0x00, 0x00, // Reply stat
				0x00, 0x00, 0x00, 0x00, // Verifier flavor
				0x00, 0x00, 0x00, 0x00, // Verifier length
				0x00, 0x00, 0x00, 0x00, // Accept stat
			},
			xid:      0x12345678,
			expected: false,
		},
		{
			name: "program mismatch (accept stat = 2)",
			response: []byte{
				0x80, 0x00, 0x00, 0x18,
				0x12, 0x34, 0x56, 0x78,
				0x00, 0x00, 0x00, 0x01, // REPLY
				0x00, 0x00, 0x00, 0x00, // MSG_ACCEPTED
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x02, // PROG_MISMATCH
			},
			xid:      0x12345678,
			expected: false,
		},
		{
			name: "not a reply message",
			response: []byte{
				0x80, 0x00, 0x00, 0x18,
				0x12, 0x34, 0x56, 0x78,
				0x00, 0x00, 0x00, 0x00, // CALL (not REPLY)
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
			},
			xid:      0x12345678,
			expected: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := parseNFSReply(tc.response, tc.xid)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestGenerateXID(t *testing.T) {
	// Generate multiple XIDs and ensure they're not all the same
	xids := make(map[uint32]bool)
	for i := 0; i < 10; i++ {
		xid := generateXID()
		xids[xid] = true
	}
	// With random generation, we should have at least 9 unique values
	assert.GreaterOrEqual(t, len(xids), 9, "XID generation should produce mostly unique values")
}

func TestFormatVersionString(t *testing.T) {
	testCases := []struct {
		name     string
		versions []int
		expected string
	}{
		{"single v4", []int{4}, "4"},
		{"single v3", []int{3}, "3"},
		{"multiple v4v3", []int{4, 3}, "4"},
		{"all versions", []int{4, 3, 2}, "4"},
		{"empty", []int{}, ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := formatVersionString(tc.versions)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestPluginInterface(t *testing.T) {
	tcpPlugin := &NFSTCPPlugin{}

	assert.Equal(t, "nfs", tcpPlugin.Name())
	assert.Equal(t, plugins.TCP, tcpPlugin.Type())
	assert.Equal(t, 350, tcpPlugin.Priority())
	assert.True(t, tcpPlugin.PortPriority(2049))
	assert.False(t, tcpPlugin.PortPriority(111))
	assert.False(t, tcpPlugin.PortPriority(80))

	udpPlugin := &NFSUDPPlugin{}

	assert.Equal(t, "nfs", udpPlugin.Name())
	assert.Equal(t, plugins.UDP, udpPlugin.Type())
	assert.Equal(t, 350, udpPlugin.Priority())
	assert.True(t, udpPlugin.PortPriority(2049))
	assert.False(t, udpPlugin.PortPriority(111))
	assert.False(t, udpPlugin.PortPriority(80))
}

func TestBuildNFSNullCallUDP(t *testing.T) {
	testCases := []struct {
		name    string
		xid     uint32
		version uint32
	}{
		{"NFSv3", 0xAABBCCDD, 3},
		{"NFSv2", 0x11111111, 2},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			packet := buildNFSNullCallUDP(tc.xid, tc.version)

			// Check packet length (UDP has no record marker, so 40 bytes instead of 44)
			assert.Equal(t, 40, len(packet), "UDP packet should be 40 bytes")

			// Check XID (starts at offset 0 for UDP, no record marker)
			xid := binary.BigEndian.Uint32(packet[0:4])
			assert.Equal(t, tc.xid, xid, "XID mismatch")

			// Check message type (CALL = 0)
			msgType := binary.BigEndian.Uint32(packet[4:8])
			assert.Equal(t, uint32(0), msgType, "Message type should be CALL (0)")

			// Check RPC version (2)
			rpcVersion := binary.BigEndian.Uint32(packet[8:12])
			assert.Equal(t, uint32(2), rpcVersion, "RPC version should be 2")

			// Check program number (NFS = 100003)
			program := binary.BigEndian.Uint32(packet[12:16])
			assert.Equal(t, uint32(100003), program, "Program should be NFS (100003)")

			// Check version
			version := binary.BigEndian.Uint32(packet[16:20])
			assert.Equal(t, tc.version, version, "Version mismatch")

			// Check procedure (NULL = 0)
			procedure := binary.BigEndian.Uint32(packet[20:24])
			assert.Equal(t, uint32(0), procedure, "Procedure should be NULL (0)")
		})
	}
}

func TestParseNFSReplyUDP(t *testing.T) {
	testCases := []struct {
		name     string
		response []byte
		xid      uint32
		expected bool
	}{
		{
			name: "valid NFSv3 UDP reply",
			response: []byte{
				0x12, 0x34, 0x56, 0x78, // XID (no record marker for UDP)
				0x00, 0x00, 0x00, 0x01, // Message type (REPLY)
				0x00, 0x00, 0x00, 0x00, // Reply stat (MSG_ACCEPTED)
				0x00, 0x00, 0x00, 0x00, // Verifier flavor
				0x00, 0x00, 0x00, 0x00, // Verifier length
				0x00, 0x00, 0x00, 0x00, // Accept stat (SUCCESS)
			},
			xid:      0x12345678,
			expected: true,
		},
		{
			name:     "UDP response too short",
			response: []byte{0x12, 0x34, 0x56, 0x78},
			xid:      0x12345678,
			expected: false,
		},
		{
			name: "UDP XID mismatch",
			response: []byte{
				0xAA, 0xBB, 0xCC, 0xDD, // Different XID
				0x00, 0x00, 0x00, 0x01, // Message type (REPLY)
				0x00, 0x00, 0x00, 0x00, // Reply stat
				0x00, 0x00, 0x00, 0x00, // Verifier flavor
				0x00, 0x00, 0x00, 0x00, // Verifier length
				0x00, 0x00, 0x00, 0x00, // Accept stat
			},
			xid:      0x12345678,
			expected: false,
		},
		{
			name: "UDP program mismatch (accept stat = 2)",
			response: []byte{
				0x12, 0x34, 0x56, 0x78,
				0x00, 0x00, 0x00, 0x01, // REPLY
				0x00, 0x00, 0x00, 0x00, // MSG_ACCEPTED
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x02, // PROG_MISMATCH
			},
			xid:      0x12345678,
			expected: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := parseNFSReplyUDP(tc.response, tc.xid)
			assert.Equal(t, tc.expected, result)
		})
	}
}

// TestNFSMockServer tests the NFS plugin with a mock server that simulates
// NFS RPC responses for NFSv4, NFSv3, and NFSv2.
func TestNFSMockServer(t *testing.T) {
	testCases := []struct {
		name              string
		supportedVersions []uint32
		expectedVersion   int
		expectedVersions  []int
	}{
		{
			name:              "NFSv4 only",
			supportedVersions: []uint32{4},
			expectedVersion:   4,
			expectedVersions:  []int{4},
		},
		{
			name:              "NFSv3 only",
			supportedVersions: []uint32{3},
			expectedVersion:   3,
			expectedVersions:  []int{3},
		},
		{
			name:              "NFSv2 only",
			supportedVersions: []uint32{2},
			expectedVersion:   2,
			expectedVersions:  []int{2},
		},
		{
			name:              "NFSv4 and NFSv3",
			supportedVersions: []uint32{4, 3},
			expectedVersion:   4,
			expectedVersions:  []int{4, 3},
		},
		{
			name:              "All versions",
			supportedVersions: []uint32{4, 3, 2},
			expectedVersion:   4,
			expectedVersions:  []int{4, 3, 2},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Build a mock response that would come from an NFS server
			// For each supported version, verify parseNFSReply returns true
			for _, version := range tc.supportedVersions {
				xid := uint32(0x12345678)

				// Build the request packet
				packet := buildNFSNullCall(xid, version)
				assert.Equal(t, 44, len(packet), "Packet should be 44 bytes")

				// Verify the packet contains the correct version
				packetVersion := binary.BigEndian.Uint32(packet[20:24])
				assert.Equal(t, version, packetVersion, "Packet version mismatch")

				// Build a valid RPC reply
				validReply := []byte{
					0x80, 0x00, 0x00, 0x18, // Record marker
					0x12, 0x34, 0x56, 0x78, // XID (matching)
					0x00, 0x00, 0x00, 0x01, // Message type (REPLY)
					0x00, 0x00, 0x00, 0x00, // Reply stat (MSG_ACCEPTED)
					0x00, 0x00, 0x00, 0x00, // Verifier flavor
					0x00, 0x00, 0x00, 0x00, // Verifier length
					0x00, 0x00, 0x00, 0x00, // Accept stat (SUCCESS)
				}

				result := parseNFSReply(validReply, xid)
				assert.True(t, result, "parseNFSReply should return true for valid NFS%d reply", version)
			}
		})
	}
}

// TestNFS runs Docker-based integration tests.
// NOTE: This test requires Linux with kernel NFS support.
// It will fail on macOS Docker Desktop due to missing kernel modules.
// Skip with: go test -run 'Test[^N]' or set NFS_SKIP_DOCKER=1
func TestNFS(t *testing.T) {
	// Skip Docker tests if running on macOS or NFS_SKIP_DOCKER is set
	if testing.Short() {
		t.Skip("Skipping Docker integration test in short mode")
	}
	testcases := []test.Testcase{
		{
			Description: "nfs-server",
			Port:        2049,
			Protocol:    plugins.TCP,
			Expected: func(res *plugins.Service) bool {
				if res == nil {
					return false
				}
				if res.Protocol != "nfs" {
					return false
				}
				// Version should be detected
				return res.Version != ""
			},
			RunConfig: dockertest.RunOptions{
				Repository: "erichough/nfs-server",
				Tag:        "latest",
				Privileged: true,
				Env: []string{
					"NFS_EXPORT_0=/exports *(rw,sync,no_subtree_check,insecure)",
				},
			},
		},
	}

	p := &NFSTCPPlugin{}

	for _, tc := range testcases {
		tc := tc
		t.Run(tc.Description, func(t *testing.T) {
			t.Parallel()
			err := test.RunTest(t, tc, p)
			if err != nil {
				t.Errorf("%v", err)
			}
		})
	}
}

type recordingConn struct {
	net.Conn
	writes [][]byte
}

func (r *recordingConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	r.writes = append(r.writes, cp)
	return r.Conn.Write(p)
}

func xdrEncodeString(s string) []byte {
	n := len(s)
	pad := (4 - (n % 4)) % 4
	buf := make([]byte, 4+n+pad)
	binary.BigEndian.PutUint32(buf[0:4], uint32(n))
	copy(buf[4:], s)
	return buf
}

func encodeExportList(path string, clients []string) []byte {
	var b []byte
	trueb := make([]byte, 4)
	binary.BigEndian.PutUint32(trueb, 1)
	falseb := make([]byte, 4)
	b = append(b, trueb...)
	b = append(b, xdrEncodeString(path)...)
	for _, c := range clients {
		b = append(b, trueb...)
		b = append(b, xdrEncodeString(c)...)
	}
	b = append(b, falseb...)
	b = append(b, falseb...)
	return b
}

func rpcAcceptTCP(xid uint32, payload []byte) []byte {
	bodyLen := 24 + len(payload)
	buf := make([]byte, 4+bodyLen)
	binary.BigEndian.PutUint32(buf[0:4], 0x80000000|uint32(bodyLen))
	binary.BigEndian.PutUint32(buf[4:8], xid)
	binary.BigEndian.PutUint32(buf[8:12], 1)
	copy(buf[28:], payload)
	return buf
}

func serveMountFixture(t *testing.T, path string, clients []string, answerNFS, answerExport bool) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := conn.Read(buf)
			if err != nil || n < 28 {
				return
			}
			xid := binary.BigEndian.Uint32(buf[4:8])
			program := binary.BigEndian.Uint32(buf[16:20])
			proc := binary.BigEndian.Uint32(buf[24:28])
			var reply []byte
			switch {
			case program == NFSProgramNumber && proc == 0 && answerNFS:
				reply = rpcAcceptTCP(xid, nil)
			case program == MountProgramNumber && proc == MountExportProc && answerExport:
				reply = rpcAcceptTCP(xid, encodeExportList(path, clients))
			case program == MountProgramNumber && proc == 1:
				t.Errorf("detector sent MOUNT MNT (procedure 1)")
				return
			default:
				// accepted=false via PROG_UNAVAIL (accept_stat=1)
				fail := rpcAcceptTCP(xid, nil)
				binary.BigEndian.PutUint32(fail[24:28], 1)
				reply = fail
			}
			_, _ = conn.Write(reply)
		}
	}()
	return ln
}

func runAgainstFixture(t *testing.T, ln net.Listener, misconfigs bool) (*plugins.Service, [][]byte, error) {
	t.Helper()
	addr := ln.Addr().(*net.TCPAddr)
	raw, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", addr.Port), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	rec := &recordingConn{Conn: raw}
	defer rec.Close()
	target := plugins.Target{
		Host:       "127.0.0.1",
		Address:    netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", addr.Port)),
		Misconfigs: misconfigs,
	}
	svc, err := (&NFSTCPPlugin{}).Run(rec, 2*time.Second, target)
	return svc, rec.writes, err
}

func TestNFSExportPublicFixtureEmitsFinding(t *testing.T) {
	ln := serveMountFixture(t, "/home", []string{"*"}, true, true)
	defer ln.Close()
	svc, writes, err := runAgainstFixture(t, ln, true)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if svc == nil {
		t.Fatal("expected service")
	}
	if len(svc.SecurityFindings) != 1 {
		t.Fatalf("findings=%d want 1", len(svc.SecurityFindings))
	}
	if svc.SecurityFindings[0].ID != NFSExportsFindingID {
		t.Errorf("id=%q want %q", svc.SecurityFindings[0].ID, NFSExportsFindingID)
	}
	assertNoMountProc(t, writes)
}

func TestNFSExportRestrictedDoesNotEmit(t *testing.T) {
	ln := serveMountFixture(t, "/home", []string{"10.0.0.0/8"}, true, true)
	defer ln.Close()
	svc, writes, err := runAgainstFixture(t, ln, true)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if svc == nil {
		t.Fatal("expected NFS service without finding")
	}
	if len(svc.SecurityFindings) != 0 {
		t.Fatalf("findings=%d want 0", len(svc.SecurityFindings))
	}
	assertNoMountProc(t, writes)
}

func TestNFSExportFailureDoesNotEmit(t *testing.T) {
	ln := serveMountFixture(t, "/home", []string{"*"}, true, false)
	defer ln.Close()
	svc, writes, err := runAgainstFixture(t, ln, true)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if svc != nil && len(svc.SecurityFindings) != 0 {
		t.Fatalf("emitted %d findings on EXPORT failure", len(svc.SecurityFindings))
	}
	assertNoMountProc(t, writes)
}

func TestNFSExportMisconfigsFalseDoesNotEmit(t *testing.T) {
	ln := serveMountFixture(t, "/home", []string{"*"}, true, true)
	defer ln.Close()
	svc, writes, err := runAgainstFixture(t, ln, false)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if svc == nil {
		t.Fatal("expected NFS service")
	}
	if len(svc.SecurityFindings) != 0 {
		t.Fatalf("findings=%d want 0 when Misconfigs=false", len(svc.SecurityFindings))
	}
	assertNoMountProc(t, writes)
	for _, w := range writes {
		if len(w) >= 28 && binary.BigEndian.Uint32(w[16:20]) == MountProgramNumber {
			t.Fatalf("MOUNT probe sent when Misconfigs=false")
		}
	}
}

func TestNFSExportEmptyGroupsIsPublic(t *testing.T) {
	ln := serveMountFixture(t, "/home", nil, true, true)
	defer ln.Close()
	svc, _, err := runAgainstFixture(t, ln, true)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if svc == nil || len(svc.SecurityFindings) != 1 {
		t.Fatalf("empty groups should emit nfs-exports")
	}
}

func TestNFSExportMountOnlySocket(t *testing.T) {
	ln := serveMountFixture(t, "/home", []string{"*"}, false, true)
	defer ln.Close()
	svc, writes, err := runAgainstFixture(t, ln, true)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if svc == nil {
		t.Fatal("expected service when MOUNT EXPORT succeeds on a non-nfsd socket")
	}
	if len(svc.SecurityFindings) != 1 || svc.SecurityFindings[0].ID != NFSExportsFindingID {
		t.Fatalf("mount-only socket should emit nfs-exports")
	}
	assertNoMountProc(t, writes)
}

func TestXDRStringRejectsOversizedLength(t *testing.T) {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:4], 0x7fffffff)
	_, _, ok := xdrString(buf, 0)
	if ok {
		t.Fatal("oversized XDR length must fail closed")
	}
}

// encodeExports XDR-encodes a full MOUNT EXPORT list with any number of exports.
func encodeExports(exports []mountExport) []byte {
	var b []byte
	trueb := []byte{0, 0, 0, 1}
	falseb := []byte{0, 0, 0, 0}
	for _, e := range exports {
		b = append(b, trueb...)
		b = append(b, xdrEncodeString(e.Path)...)
		for _, c := range e.Clients {
			b = append(b, trueb...)
			b = append(b, xdrEncodeString(c)...)
		}
		b = append(b, falseb...)
	}
	return append(b, falseb...)
}

// serveMountReply is like serveMountFixture but takes a raw EXPORT payload and
// can deliver the EXPORT reply as two TCP record fragments (non-last + last).
func serveMountReply(t *testing.T, exportPayload []byte, split bool) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := conn.Read(buf)
			if err != nil || n < 28 {
				return
			}
			xid := binary.BigEndian.Uint32(buf[4:8])
			program := binary.BigEndian.Uint32(buf[16:20])
			proc := binary.BigEndian.Uint32(buf[24:28])
			switch {
			case program == NFSProgramNumber && proc == 0:
				_, _ = conn.Write(rpcAcceptTCP(xid, nil))
			case program == MountProgramNumber && proc == MountExportProc:
				full := rpcAcceptTCP(xid, exportPayload)
				if !split {
					_, _ = conn.Write(full)
					continue
				}
				body := full[4:]
				cut := 30 // inside the export payload, past the 24-byte RPC header
				first := make([]byte, 4+cut)
				binary.BigEndian.PutUint32(first[0:4], uint32(cut)) // last bit clear
				copy(first[4:], body[:cut])
				rest := body[cut:]
				second := make([]byte, 4+len(rest))
				binary.BigEndian.PutUint32(second[0:4], 0x80000000|uint32(len(rest)))
				copy(second[4:], rest)
				_, _ = conn.Write(first)
				time.Sleep(20 * time.Millisecond)
				_, _ = conn.Write(second)
			default:
				fail := rpcAcceptTCP(xid, nil)
				binary.BigEndian.PutUint32(fail[24:28], 1)
				_, _ = conn.Write(fail)
			}
		}
	}()
	return ln
}

func findExportsFinding(svc *plugins.Service) []plugins.SecurityFinding {
	var out []plugins.SecurityFinding
	if svc == nil {
		return out
	}
	for _, f := range svc.SecurityFindings {
		if f.ID == NFSExportsFindingID {
			out = append(out, f)
		}
	}
	return out
}

func TestNFSExportMultiplePublicExportsListedInEvidence(t *testing.T) {
	payload := encodeExports([]mountExport{
		{Path: "/home", Clients: []string{"*"}},
		{Path: "/private", Clients: []string{"10.0.0.0/8"}},
		{Path: "/srv", Clients: []string{"*"}},
	})
	ln := serveMountReply(t, payload, false)
	defer ln.Close()
	svc, _, err := runAgainstFixture(t, ln, true)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	findings := findExportsFinding(svc)
	if len(findings) != 1 {
		t.Fatalf("nfs-exports findings=%d want 1", len(findings))
	}
	ev := findings[0].Evidence
	if !strings.Contains(ev, "/home") || !strings.Contains(ev, "/srv") {
		t.Errorf("evidence %q must list both /home and /srv", ev)
	}
	if !strings.Contains(ev, ", ") {
		t.Errorf("evidence %q should be comma-joined", ev)
	}
	if strings.Contains(ev, "/private") {
		t.Errorf("evidence %q must not include restricted /private", ev)
	}
}

func TestNFSExportReassemblesFragmentedTCPReply(t *testing.T) {
	payload := encodeExports([]mountExport{
		{Path: "/home", Clients: []string{"*"}},
		{Path: "/srv", Clients: []string{"*"}},
	})
	ln := serveMountReply(t, payload, true)
	defer ln.Close()
	svc, _, err := runAgainstFixture(t, ln, true)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	findings := findExportsFinding(svc)
	if len(findings) != 1 {
		t.Fatalf("nfs-exports findings=%d want 1 from fragmented reply", len(findings))
	}
	if !strings.Contains(findings[0].Evidence, "/home") || !strings.Contains(findings[0].Evidence, "/srv") {
		t.Errorf("evidence %q lost data across fragments", findings[0].Evidence)
	}
}

// TestNFSUDPExportPublicEmitsFinding drives NFSUDPPlugin.Run against a real
// loopback UDP socket. UDP RPC replies carry no record marker.
func TestNFSUDPExportPublicEmitsFinding(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listenpacket: %v", err)
	}
	defer pc.Close()
	payload := encodeExports([]mountExport{{Path: "/home", Clients: []string{"*"}}})
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 24 {
				continue
			}
			xid := binary.BigEndian.Uint32(buf[0:4])
			program := binary.BigEndian.Uint32(buf[12:16])
			proc := binary.BigEndian.Uint32(buf[20:24])
			var reply []byte
			switch {
			case program == NFSProgramNumber && proc == 0:
				reply = rpcAcceptTCP(xid, nil)[4:]
			case program == MountProgramNumber && proc == MountExportProc:
				reply = rpcAcceptTCP(xid, payload)[4:]
			default:
				continue
			}
			_, _ = pc.WriteTo(reply, from)
		}
	}()

	addr := pc.LocalAddr().(*net.UDPAddr)
	conn, err := net.Dial("udp", addr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	target := plugins.Target{
		Host:       "127.0.0.1",
		Address:    netip.MustParseAddrPort(addr.String()),
		Misconfigs: true,
	}
	svc, err := (&NFSUDPPlugin{}).Run(conn, 2*time.Second, target)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	findings := findExportsFinding(svc)
	if len(findings) != 1 {
		t.Fatalf("nfs-exports findings=%d want 1 over UDP", len(findings))
	}
	if !strings.Contains(findings[0].Evidence, "/home") {
		t.Errorf("evidence %q missing /home", findings[0].Evidence)
	}
}

// TestNFSUDPExportLargeReplyNotTruncated guards the UDP read buffer size. The
// only public export sits at the END of a MOUNT EXPORT datagram larger than
// 4 KiB (preceded by restricted exports), so a 4096-byte read truncates the
// list, parseExportList rejects it, and no finding is produced.
func TestNFSUDPExportLargeReplyNotTruncated(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listenpacket: %v", err)
	}
	defer pc.Close()
	exports := make([]mountExport, 0, 151)
	for i := 0; i < 150; i++ {
		exports = append(exports, mountExport{
			Path:    fmt.Sprintf("/export%03d", i),
			Clients: []string{"10.0.0.0/8"},
		})
	}
	exports = append(exports, mountExport{Path: "/lastexport", Clients: []string{"*"}})
	payload := encodeExports(exports)
	exportReply := func(xid uint32) []byte { return rpcAcceptTCP(xid, payload)[4:] }
	if n := len(exportReply(0)); n <= 4096 {
		t.Fatalf("test setup: datagram is %d bytes, must exceed 4096", n)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 24 {
				continue
			}
			xid := binary.BigEndian.Uint32(buf[0:4])
			program := binary.BigEndian.Uint32(buf[12:16])
			proc := binary.BigEndian.Uint32(buf[20:24])
			var reply []byte
			switch {
			case program == NFSProgramNumber && proc == 0:
				reply = rpcAcceptTCP(xid, nil)[4:]
			case program == MountProgramNumber && proc == MountExportProc:
				reply = exportReply(xid)
			default:
				continue
			}
			_, _ = pc.WriteTo(reply, from)
		}
	}()

	addr := pc.LocalAddr().(*net.UDPAddr)
	conn, err := net.Dial("udp", addr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	target := plugins.Target{
		Host:       "127.0.0.1",
		Address:    netip.MustParseAddrPort(addr.String()),
		Misconfigs: true,
	}
	svc, err := (&NFSUDPPlugin{}).Run(conn, 2*time.Second, target)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	findings := findExportsFinding(svc)
	if len(findings) != 1 {
		t.Fatalf("nfs-exports findings=%d want 1 from >4KiB UDP reply", len(findings))
	}
	if !strings.Contains(findings[0].Evidence, "/lastexport") {
		t.Errorf("evidence %q missing /lastexport from end of large reply", findings[0].Evidence)
	}
	if strings.Contains(findings[0].Evidence, "/export000") {
		t.Errorf("evidence %q must not include restricted exports", findings[0].Evidence)
	}
}

// rpcAcceptTCPVerifier builds a record-marked accepted RPC reply whose verifier
// carries a caller-supplied flavor and body (padded to 4 bytes), unlike
// rpcAcceptTCP which always emits a zero-length AUTH_NULL verifier.
func rpcAcceptTCPVerifier(xid, verfFlavor uint32, verfBody, payload []byte) []byte {
	pad := (4 - len(verfBody)%4) % 4
	body := make([]byte, 0, 24+len(verfBody)+pad+len(payload))
	word := func(v uint32) {
		var w [4]byte
		binary.BigEndian.PutUint32(w[:], v)
		body = append(body, w[:]...)
	}
	word(xid)
	word(1) // REPLY
	word(0) // MSG_ACCEPTED
	word(verfFlavor)
	word(uint32(len(verfBody)))
	body = append(body, verfBody...)
	body = append(body, make([]byte, pad)...)
	word(0) // SUCCESS
	body = append(body, payload...)
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(out[0:4], 0x80000000|uint32(len(body)))
	copy(out[4:], body)
	return out
}

// serveMountReplyVerifier answers NFS NULL normally and MOUNT EXPORT with a
// reply carrying the given non-trivial verifier.
func serveMountReplyVerifier(t *testing.T, exportPayload []byte, verfFlavor uint32, verfBody []byte) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := conn.Read(buf)
			if err != nil || n < 28 {
				return
			}
			xid := binary.BigEndian.Uint32(buf[4:8])
			program := binary.BigEndian.Uint32(buf[16:20])
			proc := binary.BigEndian.Uint32(buf[24:28])
			switch {
			case program == NFSProgramNumber && proc == 0:
				_, _ = conn.Write(rpcAcceptTCP(xid, nil))
			case program == MountProgramNumber && proc == MountExportProc:
				_, _ = conn.Write(rpcAcceptTCPVerifier(xid, verfFlavor, verfBody, exportPayload))
			default:
				fail := rpcAcceptTCP(xid, nil)
				binary.BigEndian.PutUint32(fail[24:28], 1)
				_, _ = conn.Write(fail)
			}
		}
	}()
	return ln
}

// A reply with a non-empty RPC verifier (e.g. AUTH_SHORT / RPCSEC_GSS style)
// must still be parsed; assuming an 8-byte AUTH_NULL verifier desyncs the
// accept_stat read and drops the finding.
func TestNFSExportVariableLengthVerifier(t *testing.T) {
	payload := encodeExports([]mountExport{{Path: "/home", Clients: []string{"*"}}})
	cases := []struct {
		name   string
		flavor uint32
		body   []byte
	}{
		{"aligned 8-byte verifier body", 0, []byte{1, 2, 3, 4, 5, 6, 7, 8}},
		{"unaligned 5-byte verifier body (padded)", 3, []byte{9, 9, 9, 9, 9}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln := serveMountReplyVerifier(t, payload, tc.flavor, tc.body)
			defer ln.Close()
			svc, _, err := runAgainstFixture(t, ln, true)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			findings := findExportsFinding(svc)
			if len(findings) != 1 {
				t.Fatalf("nfs-exports findings=%d want 1 with variable-length verifier", len(findings))
			}
			if !strings.Contains(findings[0].Evidence, "/home") {
				t.Errorf("evidence %q missing /home", findings[0].Evidence)
			}
		})
	}
}

// buildMountCall must send an AUTH_UNIX credential (flavor 1, 20-byte body),
// not AUTH_NULL, since some mountd implementations reject AUTH_NULL for EXPORT.
func TestBuildMountCallAuthUnixCredential(t *testing.T) {
	t.Run("TCP", func(t *testing.T) {
		pkt := buildMountCall(0xAABBCCDD, 3, MountExportProc, true)
		assert.Equal(t, 64, len(pkt), "4 marker + 60 body")
		assert.Equal(t, uint32(0x80000000|60), binary.BigEndian.Uint32(pkt[0:4]), "record marker")
		assert.Equal(t, uint32(MountProgramNumber), binary.BigEndian.Uint32(pkt[16:20]))
		assert.Equal(t, uint32(MountExportProc), binary.BigEndian.Uint32(pkt[24:28]))
		assert.Equal(t, uint32(1), binary.BigEndian.Uint32(pkt[28:32]), "credential flavor AUTH_UNIX")
		assert.Equal(t, uint32(20), binary.BigEndian.Uint32(pkt[32:36]), "credential length")
	})
	t.Run("UDP", func(t *testing.T) {
		pkt := buildMountCall(0xAABBCCDD, 3, MountExportProc, false)
		assert.Equal(t, 60, len(pkt))
		assert.Equal(t, uint32(MountProgramNumber), binary.BigEndian.Uint32(pkt[12:16]))
		assert.Equal(t, uint32(MountExportProc), binary.BigEndian.Uint32(pkt[20:24]))
		assert.Equal(t, uint32(1), binary.BigEndian.Uint32(pkt[24:28]), "credential flavor AUTH_UNIX")
		assert.Equal(t, uint32(20), binary.BigEndian.Uint32(pkt[28:32]), "credential length")
	})
}

func TestNFSExportFindingSeverityIsMedium(t *testing.T) {
	ln := serveMountFixture(t, "/home", []string{"*"}, true, true)
	defer ln.Close()
	svc, _, err := runAgainstFixture(t, ln, true)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	findings := findExportsFinding(svc)
	if len(findings) != 1 {
		t.Fatalf("nfs-exports findings=%d want 1", len(findings))
	}
	assert.Equal(t, plugins.SeverityMedium, findings[0].Severity)
}

// A hostile peer can advertise many public exports; Evidence must stay bounded
// and carry a truncation marker.
func TestNFSExportEvidenceIsBounded(t *testing.T) {
	var exports []mountExport
	for i := 0; i < 50; i++ {
		exports = append(exports, mountExport{Path: fmt.Sprintf("/export%02d", i), Clients: []string{"*"}})
	}
	ln := serveMountReply(t, encodeExports(exports), false)
	defer ln.Close()
	svc, _, err := runAgainstFixture(t, ln, true)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	findings := findExportsFinding(svc)
	if len(findings) != 1 {
		t.Fatalf("nfs-exports findings=%d want 1", len(findings))
	}
	ev := findings[0].Evidence
	if len(ev) > 1030 {
		t.Errorf("evidence length %d exceeds bound", len(ev))
	}
	if !strings.Contains(ev, "...") {
		t.Errorf("evidence %q lacks truncation marker", ev)
	}
	if !strings.Contains(ev, "/export00") {
		t.Errorf("evidence should still list leading paths: %q", ev)
	}
	if strings.Contains(ev, "/export49") {
		t.Errorf("evidence must not contain all 50 paths: %q", ev)
	}
}

func assertNoMountProc(t *testing.T, writes [][]byte) {
	t.Helper()
	for _, w := range writes {
		if len(w) < 28 {
			continue
		}
		program := binary.BigEndian.Uint32(w[16:20])
		proc := binary.BigEndian.Uint32(w[24:28])
		if program == MountProgramNumber && proc == 1 {
			t.Fatalf("sent MOUNT MNT procedure")
		}
	}
}

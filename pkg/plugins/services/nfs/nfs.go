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
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	utils "github.com/praetorian-inc/nerva/pkg/plugins/pluginutils"
)

// NFSTCPPlugin implements the plugins.Plugin interface for NFS detection over TCP
type NFSTCPPlugin struct{}

// NFSUDPPlugin implements the plugins.Plugin interface for NFS detection over UDP
type NFSUDPPlugin struct{}

// NFS is the protocol name constant
const NFS = "nfs"

// NFSProgramNumber is the Sun RPC program number for NFS
const NFSProgramNumber = 100003

// MountProgramNumber is the Sun RPC program number for MOUNT (showmount)
const MountProgramNumber = 100005

// MountExportProc is MOUNT EXPORT (RFC 1094 / RFC 1813). Never MNT (1).
const MountExportProc = 5

// NFSExportsFindingID is the SecurityFinding ID emitted for a public NFS export list.
const NFSExportsFindingID = "nfs-exports"

func init() {
	plugins.RegisterPlugin(&NFSTCPPlugin{})
	plugins.RegisterPlugin(&NFSUDPPlugin{})
}

// generateXID creates a random 32-bit transaction ID for RPC calls
func generateXID() uint32 {
	b := make([]byte, 4)
	_, err := rand.Read(b)
	if err != nil {
		// Fallback to predictable XID if random fails
		return 0x12345678
	}
	return binary.BigEndian.Uint32(b)
}

// buildNFSNullCall creates an RPC NULL procedure call packet for the specified NFS version.
// The packet follows Sun RPC (RFC 5531) format with XDR encoding (big-endian, 4-byte aligned).
//
// Packet structure (44 bytes total):
//   - Record marker: 4 bytes (0x80000028 = last fragment + 40 bytes)
//   - XID: 4 bytes (transaction ID)
//   - Message type: 4 bytes (0 = CALL)
//   - RPC version: 4 bytes (2)
//   - Program number: 4 bytes (100003 = NFS)
//   - Program version: 4 bytes (4, 3, or 2)
//   - Procedure: 4 bytes (0 = NULL)
//   - Credentials: 8 bytes (AUTH_NULL: flavor=0, len=0)
//   - Verifier: 8 bytes (AUTH_NULL: flavor=0, len=0)
func buildNFSNullCall(xid uint32, version uint32) []byte {
	buf := make([]byte, 44)

	// Record marker: last fragment (0x80000000) + length (40 bytes = 0x28)
	binary.BigEndian.PutUint32(buf[0:4], 0x80000028)

	// XID (transaction ID)
	binary.BigEndian.PutUint32(buf[4:8], xid)

	// Message type (CALL = 0)
	binary.BigEndian.PutUint32(buf[8:12], 0)

	// RPC version (2)
	binary.BigEndian.PutUint32(buf[12:16], 2)

	// Program number (NFS = 100003)
	binary.BigEndian.PutUint32(buf[16:20], NFSProgramNumber)

	// Program version
	binary.BigEndian.PutUint32(buf[20:24], version)

	// Procedure (NULL = 0)
	binary.BigEndian.PutUint32(buf[24:28], 0)

	// Credentials: AUTH_NULL (flavor=0, length=0)
	binary.BigEndian.PutUint32(buf[28:32], 0)
	binary.BigEndian.PutUint32(buf[32:36], 0)

	// Verifier: AUTH_NULL (flavor=0, length=0)
	binary.BigEndian.PutUint32(buf[36:40], 0)
	binary.BigEndian.PutUint32(buf[40:44], 0)

	return buf
}

// buildNFSNullCallUDP creates an RPC NULL procedure call packet for the specified NFS version over UDP.
// UDP RPC (RFC 5531) does NOT use the TCP record marker, so the packet is 40 bytes instead of 44.
//
// Packet structure (40 bytes total):
//   - XID: 4 bytes (transaction ID)
//   - Message type: 4 bytes (0 = CALL)
//   - RPC version: 4 bytes (2)
//   - Program number: 4 bytes (100003 = NFS)
//   - Program version: 4 bytes (3 or 2, not 4 - NFSv4 is TCP-only per RFC 7530)
//   - Procedure: 4 bytes (0 = NULL)
//   - Credentials: 8 bytes (AUTH_NULL: flavor=0, len=0)
//   - Verifier: 8 bytes (AUTH_NULL: flavor=0, len=0)
func buildNFSNullCallUDP(xid uint32, version uint32) []byte {
	buf := make([]byte, 40)

	// XID (transaction ID) - starts at offset 0 (no record marker)
	binary.BigEndian.PutUint32(buf[0:4], xid)

	// Message type (CALL = 0)
	binary.BigEndian.PutUint32(buf[4:8], 0)

	// RPC version (2)
	binary.BigEndian.PutUint32(buf[8:12], 2)

	// Program number (NFS = 100003)
	binary.BigEndian.PutUint32(buf[12:16], NFSProgramNumber)

	// Program version
	binary.BigEndian.PutUint32(buf[16:20], version)

	// Procedure (NULL = 0)
	binary.BigEndian.PutUint32(buf[20:24], 0)

	// Credentials: AUTH_NULL (flavor=0, length=0)
	binary.BigEndian.PutUint32(buf[24:28], 0)
	binary.BigEndian.PutUint32(buf[28:32], 0)

	// Verifier: AUTH_NULL (flavor=0, length=0)
	binary.BigEndian.PutUint32(buf[32:36], 0)
	binary.BigEndian.PutUint32(buf[36:40], 0)

	return buf
}

// parseNFSReply validates an RPC reply message and checks if the NFS NULL procedure succeeded.
// Returns true if the response indicates the NFS version is supported.
//
// RPC Reply structure (minimum 28 bytes):
//   - Record marker: 4 bytes
//   - XID: 4 bytes (must match request)
//   - Message type: 4 bytes (1 = REPLY)
//   - Reply stat: 4 bytes (0 = MSG_ACCEPTED)
//   - Verifier: 8 bytes
//   - Accept stat: 4 bytes (0 = SUCCESS)
func parseNFSReply(response []byte, expectedXID uint32) bool {
	// Minimum response size: record marker (4) + XID (4) + msg_type (4) +
	// reply_stat (4) + verifier (8) + accept_stat (4) = 28 bytes
	if len(response) < 28 {
		return false
	}

	// Skip record marker (first 4 bytes)
	offset := 4

	// Check XID matches
	xid := binary.BigEndian.Uint32(response[offset : offset+4])
	if xid != expectedXID {
		return false
	}
	offset += 4

	// Check message type is REPLY (1)
	msgType := binary.BigEndian.Uint32(response[offset : offset+4])
	if msgType != 1 {
		return false
	}
	offset += 4

	// Check reply stat is MSG_ACCEPTED (0)
	replyStat := binary.BigEndian.Uint32(response[offset : offset+4])
	if replyStat != 0 {
		return false
	}
	offset += 4

	// Skip verifier (8 bytes: flavor + length)
	offset += 8

	// Check accept stat is SUCCESS (0)
	// Non-zero means: PROG_UNAVAIL(1), PROG_MISMATCH(2), PROC_UNAVAIL(3), etc.
	acceptStat := binary.BigEndian.Uint32(response[offset : offset+4])
	return acceptStat == 0
}

// parseNFSReplyUDP validates an RPC reply message for UDP and checks if the NFS NULL procedure succeeded.
// UDP replies do NOT include the record marker, so parsing starts at byte 0 instead of byte 4.
//
// RPC Reply structure (minimum 24 bytes):
//   - XID: 4 bytes (must match request)
//   - Message type: 4 bytes (1 = REPLY)
//   - Reply stat: 4 bytes (0 = MSG_ACCEPTED)
//   - Verifier: 8 bytes
//   - Accept stat: 4 bytes (0 = SUCCESS)
func parseNFSReplyUDP(response []byte, expectedXID uint32) bool {
	// Minimum response size: XID (4) + msg_type (4) +
	// reply_stat (4) + verifier (8) + accept_stat (4) = 24 bytes
	if len(response) < 24 {
		return false
	}

	// Start at offset 0 (no record marker for UDP)
	offset := 0

	// Check XID matches
	xid := binary.BigEndian.Uint32(response[offset : offset+4])
	if xid != expectedXID {
		return false
	}
	offset += 4

	// Check message type is REPLY (1)
	msgType := binary.BigEndian.Uint32(response[offset : offset+4])
	if msgType != 1 {
		return false
	}
	offset += 4

	// Check reply stat is MSG_ACCEPTED (0)
	replyStat := binary.BigEndian.Uint32(response[offset : offset+4])
	if replyStat != 0 {
		return false
	}
	offset += 4

	// Skip verifier (8 bytes: flavor + length)
	offset += 8

	// Check accept stat is SUCCESS (0)
	// Non-zero means: PROG_UNAVAIL(1), PROG_MISMATCH(2), PROC_UNAVAIL(3), etc.
	acceptStat := binary.BigEndian.Uint32(response[offset : offset+4])
	return acceptStat == 0
}

// formatVersionString creates a version string from detected versions.
// Returns highest version as primary, e.g., "4" or "3".
func formatVersionString(versions []int) string {
	if len(versions) == 0 {
		return ""
	}
	// versions are added highest-first due to probe order
	return fmt.Sprintf("%d", versions[0])
}

type mountExport struct {
	Path    string
	Clients []string
}

// buildMountCall creates a TCP or UDP RPC call for the MOUNT program.
// procedure 5 is EXPORT; callers must never pass 1 (MNT).
func buildMountCall(xid uint32, version uint32, procedure uint32, tcp bool) []byte {
	// RPC CALL header (24) + AUTH_UNIX credential (28) + AUTH_NULL verifier (8)
	// = 60 bytes. showmount uses AUTH_UNIX, and some mountd implementations
	// reject AUTH_NULL credentials on non-NULL procedures such as EXPORT
	// (RFC 1813), so send a minimal AUTH_UNIX credential (stamp 0, empty
	// machine name, uid/gid 0, no auxiliary gids) rather than AUTH_NULL.
	body := make([]byte, 60)
	binary.BigEndian.PutUint32(body[0:4], xid)
	binary.BigEndian.PutUint32(body[4:8], 0)  // CALL
	binary.BigEndian.PutUint32(body[8:12], 2) // RPC version 2
	binary.BigEndian.PutUint32(body[12:16], MountProgramNumber)
	binary.BigEndian.PutUint32(body[16:20], version)
	binary.BigEndian.PutUint32(body[20:24], procedure)
	// Credential: AUTH_UNIX (flavor 1), 20-byte body.
	binary.BigEndian.PutUint32(body[24:28], 1)
	binary.BigEndian.PutUint32(body[28:32], 20)
	// cred body [32:52]: stamp=0, machinename len=0, uid=0, gid=0, aux gid
	// count=0 — all already zero. Verifier [52:60]: AUTH_NULL flavor 0,
	// length 0 — already zero.
	if !tcp {
		return body
	}
	buf := make([]byte, 4+len(body))
	// TCP record marker: last-fragment bit (0x80000000) | length.
	binary.BigEndian.PutUint32(buf[0:4], 0x80000000|uint32(len(body)))
	copy(buf[4:], body)
	return buf
}

// maxRPCReply bounds the reassembled RPC reply to avoid unbounded memory from
// a hostile peer.
const maxRPCReply = 1 << 20 // 1 MiB

// readRPCRecord reads a complete record-marked RPC message from a TCP stream
// (RFC 1831 §10): a sequence of fragments, each a 4-byte big-endian header
// whose top bit is the last-fragment flag and whose low 31 bits are the
// fragment length, followed by that many bytes. Record markers are stripped.
func readRPCRecord(conn net.Conn, timeout time.Duration) ([]byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var msg []byte
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, err
		}
		marker := binary.BigEndian.Uint32(hdr[:])
		last := marker&0x80000000 != 0
		n := int(marker & 0x7fffffff)
		if len(msg)+n > maxRPCReply {
			return nil, fmt.Errorf("nfs: RPC reply exceeds %d bytes", maxRPCReply)
		}
		if n > 0 {
			frag := make([]byte, n)
			if _, err := io.ReadFull(conn, frag); err != nil {
				return nil, err
			}
			msg = append(msg, frag...)
		}
		if last {
			return msg, nil
		}
	}
}

// maxUDPReply bounds a single UDP RPC datagram read. The maximum UDP payload
// is ~64 KiB, so this buffer never truncates a valid datagram while still
// bounding memory; a datagram larger than the buffer cannot be a valid RPC
// reply.
const maxUDPReply = 65536

// readUDPReply reads one UDP datagram (a complete RPC reply; UDP RPC is not
// record-marked) using a buffer large enough that a valid reply is never
// truncated the way utils.Recv's 4 KiB buffer would truncate it.
func readUDPReply(conn net.Conn, timeout time.Duration) ([]byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, maxUDPReply)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func parseRPCAccepted(response []byte, expectedXID uint32) (payload []byte, ok bool) {
	if len(response) < 24 {
		return nil, false
	}
	offset := 0
	if binary.BigEndian.Uint32(response[offset:offset+4]) != expectedXID {
		return nil, false
	}
	offset += 4
	if binary.BigEndian.Uint32(response[offset:offset+4]) != 1 { // REPLY
		return nil, false
	}
	offset += 4
	if binary.BigEndian.Uint32(response[offset:offset+4]) != 0 { // MSG_ACCEPTED
		return nil, false
	}
	offset += 4
	// Verifier is a variable-length opaque_auth: flavor (4) + length (4) +
	// body (length bytes, padded to a 4-byte boundary). Do not assume an
	// 8-byte AUTH_NULL verifier.
	if offset+8 > len(response) {
		return nil, false
	}
	offset += 4 // verifier flavor
	vlen := int(binary.BigEndian.Uint32(response[offset : offset+4]))
	offset += 4 // verifier length
	if vlen < 0 || vlen > len(response)-offset {
		return nil, false
	}
	offset += vlen
	if pad := (4 - (vlen % 4)) % 4; pad > 0 {
		if offset+pad > len(response) {
			return nil, false
		}
		offset += pad
	}
	if offset+4 > len(response) {
		return nil, false
	}
	if binary.BigEndian.Uint32(response[offset:offset+4]) != 0 { // SUCCESS
		return nil, false
	}
	offset += 4
	return response[offset:], true
}

func xdrString(buf []byte, offset int) (string, int, bool) {
	if offset+4 > len(buf) {
		return "", offset, false
	}
	n := int(binary.BigEndian.Uint32(buf[offset : offset+4]))
	offset += 4
	if n < 0 || offset > len(buf) || n > len(buf)-offset {
		return "", offset, false
	}
	s := string(buf[offset : offset+n])
	offset += n
	if pad := (4 - (n % 4)) % 4; pad > 0 {
		if offset+pad > len(buf) {
			return "", offset, false
		}
		offset += pad
	}
	return s, offset, true
}

func parseExportList(payload []byte) []mountExport {
	var out []mountExport
	offset := 0
	for {
		if offset+4 > len(payload) {
			return nil
		}
		present := binary.BigEndian.Uint32(payload[offset : offset+4])
		offset += 4
		if present == 0 {
			return out
		}
		if present != 1 {
			return nil
		}
		path, next, ok := xdrString(payload, offset)
		if !ok {
			return nil
		}
		offset = next
		var clients []string
		for {
			if offset+4 > len(payload) {
				return nil
			}
			gPresent := binary.BigEndian.Uint32(payload[offset : offset+4])
			offset += 4
			if gPresent == 0 {
				break
			}
			if gPresent != 1 {
				return nil
			}
			name, n2, ok := xdrString(payload, offset)
			if !ok {
				return nil
			}
			offset = n2
			clients = append(clients, name)
		}
		out = append(out, mountExport{Path: path, Clients: clients})
	}
}

// probeMountExport sends MOUNT EXPORT (100005/proc 5) on the scanned socket.
// Typical mountd is a separate rpcbind-registered port (often 20048), not nfsd
// 2049; this probe only succeeds when that socket answers MOUNT. It never sends MNT.
func probeMountExport(conn net.Conn, timeout time.Duration, tcp bool) []mountExport {
	for _, version := range []uint32{3, 1} {
		xid := generateXID()
		packet := buildMountCall(xid, version, MountExportProc, tcp)
		var response []byte
		var err error
		if tcp {
			if err = utils.Send(conn, packet, timeout); err != nil {
				continue
			}
			response, err = readRPCRecord(conn, timeout)
		} else {
			if err = utils.Send(conn, packet, timeout); err != nil {
				continue
			}
			response, err = readUDPReply(conn, timeout)
		}
		if err != nil || len(response) == 0 {
			continue
		}
		payload, ok := parseRPCAccepted(response, xid)
		if !ok {
			continue
		}
		exports := parseExportList(payload)
		if exports != nil {
			return exports
		}
	}
	return nil
}

func nfsExportFinding(exports []mountExport) *plugins.SecurityFinding {
	var evidence []string
	for _, e := range exports {
		if len(e.Clients) == 0 {
			evidence = append(evidence, fmt.Sprintf("%s (everyone)", e.Path))
			continue
		}
		for _, c := range e.Clients {
			if c == "*" {
				evidence = append(evidence, fmt.Sprintf("%s *", e.Path))
				break
			}
		}
	}
	if len(evidence) == 0 {
		return nil
	}
	// Bound server-controlled evidence: a hostile peer can return a large export
	// reply, and every public path is copied verbatim. Cap the path count and the
	// total evidence length.
	const maxEvidencePaths = 32
	const maxEvidenceLen = 1024
	truncated := len(evidence) > maxEvidencePaths
	if truncated {
		evidence = evidence[:maxEvidencePaths]
	}
	ev := strings.Join(evidence, ", ")
	if truncated {
		ev += ", ..."
	}
	if len(ev) > maxEvidenceLen {
		ev = strings.ToValidUTF8(ev[:maxEvidenceLen], "") + "..."
	}
	return &plugins.SecurityFinding{
		ID:          NFSExportsFindingID,
		Severity:    plugins.SeverityMedium,
		Description: "NFS export list is retrievable and includes a public (*) client",
		Evidence:    ev,
	}
}

// Run detects NFS service over TCP by sending RPC NULL procedure calls.
// It probes versions in descending order (v4 -> v3 -> v2) and reports
// the highest version that responds successfully.
func (p *NFSTCPPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	nfsService := plugins.ServiceNFS{}

	// Generate a random XID for this detection session
	xid := generateXID()

	// Probe versions in descending order: 4, 3, 2
	// This allows us to report the highest supported version
	versions := []uint32{4, 3, 2}

	for _, version := range versions {
		packet := buildNFSNullCall(xid, version)

		response, err := utils.SendRecv(conn, packet, timeout)
		if err != nil {
			// Write error - propagate
			return nil, err
		}

		// Empty response - server didn't respond to this version
		if len(response) == 0 {
			continue
		}

		// Check if response indicates successful NULL procedure
		if parseNFSReply(response, xid) {
			nfsService.DetectedVersions = append(nfsService.DetectedVersions, int(version))

			// Set highest version (first successful probe)
			if nfsService.Version == 0 {
				nfsService.Version = int(version)
			}
		}
	}

	var exports []mountExport
	if target.Misconfigs {
		exports = probeMountExport(conn, timeout, true)
	}
	if len(nfsService.DetectedVersions) == 0 && len(exports) == 0 {
		return nil, nil
	}

	versionStr := formatVersionString(nfsService.DetectedVersions)
	service := plugins.CreateServiceFrom(target, nfsService, false, versionStr, plugins.TCP)
	if finding := nfsExportFinding(exports); finding != nil {
		service.SecurityFindings = []plugins.SecurityFinding{*finding}
	}
	return service, nil
}

// PortPriority returns true if this is the default NFS port
func (p *NFSTCPPlugin) PortPriority(i uint16) bool {
	return i == 2049
}

// Name returns the protocol name
func (p *NFSTCPPlugin) Name() string {
	return NFS
}

// Type returns the transport protocol
func (p *NFSTCPPlugin) Type() plugins.Protocol {
	return plugins.TCP
}

// Priority returns the scan priority (higher = later)
// NFS runs after RPC (300) since it uses RPC protocol
func (p *NFSTCPPlugin) Priority() int {
	return 350
}

// Run detects NFS service over UDP by sending RPC NULL procedure calls.
// UDP only probes v3 and v2 (NFSv4 is TCP-only per RFC 7530).
// It probes versions in descending order (v3 -> v2) and reports
// the highest version that responds successfully.
func (p *NFSUDPPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	nfsService := plugins.ServiceNFS{}

	// Generate a random XID for this detection session
	xid := generateXID()

	// Probe versions in descending order: 3, 2 (NFSv4 is TCP-only)
	versions := []uint32{3, 2}

	for _, version := range versions {
		packet := buildNFSNullCallUDP(xid, version)

		response, err := utils.SendRecv(conn, packet, timeout)
		if err != nil {
			// Write error - propagate
			return nil, err
		}

		// Empty response - server didn't respond to this version
		if len(response) == 0 {
			continue
		}

		// Check if response indicates successful NULL procedure
		if parseNFSReplyUDP(response, xid) {
			nfsService.DetectedVersions = append(nfsService.DetectedVersions, int(version))

			// Set highest version (first successful probe)
			if nfsService.Version == 0 {
				nfsService.Version = int(version)
			}
		}
	}

	var exports []mountExport
	if target.Misconfigs {
		exports = probeMountExport(conn, timeout, false)
	}
	if len(nfsService.DetectedVersions) == 0 && len(exports) == 0 {
		return nil, nil
	}

	versionStr := formatVersionString(nfsService.DetectedVersions)
	service := plugins.CreateServiceFrom(target, nfsService, false, versionStr, plugins.UDP)
	if finding := nfsExportFinding(exports); finding != nil {
		service.SecurityFindings = []plugins.SecurityFinding{*finding}
	}
	return service, nil
}

// PortPriority returns true if this is the default NFS port
func (p *NFSUDPPlugin) PortPriority(i uint16) bool {
	return i == 2049
}

// Name returns the protocol name
func (p *NFSUDPPlugin) Name() string {
	return NFS
}

// Type returns the transport protocol
func (p *NFSUDPPlugin) Type() plugins.Protocol {
	return plugins.UDP
}

// Priority returns the scan priority (higher = later)
// NFS runs after RPC (300) since it uses RPC protocol
func (p *NFSUDPPlugin) Priority() int {
	return 350
}

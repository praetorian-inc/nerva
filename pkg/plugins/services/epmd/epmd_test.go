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

package epmd

import (
	"encoding/binary"
	"testing"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func TestEPMDPluginName(t *testing.T) {
	p := &EPMDPlugin{}
	if p.Name() != "epmd" {
		t.Errorf("expected name 'epmd', got %q", p.Name())
	}
}

func TestEPMDPluginType(t *testing.T) {
	p := &EPMDPlugin{}
	if p.Type() != plugins.TCP {
		t.Errorf("expected TCP protocol, got %v", p.Type())
	}
}

func TestEPMDPluginPortPriority(t *testing.T) {
	p := &EPMDPlugin{}
	if !p.PortPriority(4369) {
		t.Error("expected PortPriority(4369) = true")
	}
	if p.PortPriority(80) {
		t.Error("expected PortPriority(80) = false")
	}
}

func buildEPMDResponse(epmdPort uint32, body string) []byte {
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf[:4], epmdPort)
	copy(buf[4:], body)
	return buf
}

func TestCheckEPMDResponse_ValidWithNodes(t *testing.T) {
	data := buildEPMDResponse(4369, "name rabbit at port 25672\nname couch at port 25673\n")
	nodes, err := checkEPMDResponse(data, 4369)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
	if nodes[0].Name != "rabbit" || nodes[0].Port != 25672 {
		t.Errorf("unexpected first node: %+v", nodes[0])
	}
	if nodes[1].Name != "couch" || nodes[1].Port != 25673 {
		t.Errorf("unexpected second node: %+v", nodes[1])
	}
}

func TestCheckEPMDResponse_ValidNoNodes(t *testing.T) {
	data := buildEPMDResponse(4369, "")
	nodes, err := checkEPMDResponse(data, 4369)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(nodes) != 0 {
		t.Errorf("expected 0 nodes, got %d", len(nodes))
	}
}

func TestCheckEPMDResponse_EmptyBodyPortMismatch(t *testing.T) {
	// Empty body but reported port doesn't match dialed port or 4369 — reject.
	data := buildEPMDResponse(8080, "")
	_, err := checkEPMDResponse(data, 50051)
	if err == nil {
		t.Error("expected error when empty body port doesn't match dialed port")
	}
}

func TestCheckEPMDResponse_TooShort(t *testing.T) {
	_, err := checkEPMDResponse([]byte{0x00, 0x01}, 4369)
	if err == nil {
		t.Error("expected error for short response")
	}
}

func TestCheckEPMDResponse_InvalidPort(t *testing.T) {
	data := buildEPMDResponse(0, "name rabbit at port 25672\n")
	_, err := checkEPMDResponse(data, 4369)
	if err == nil {
		t.Error("expected error for zero EPMD port")
	}
}

func TestCheckEPMDResponse_PortTooLarge(t *testing.T) {
	data := buildEPMDResponse(70000, "name rabbit at port 25672\n")
	_, err := checkEPMDResponse(data, 4369)
	if err == nil {
		t.Error("expected error for EPMD port > 65535")
	}
}

func TestCheckEPMDResponse_MalformedLinesRejected(t *testing.T) {
	// Garbage lines must now be rejected to prevent false positives on other protocols.
	data := buildEPMDResponse(4369, "garbage line\nname rabbit at port 25672\n")
	_, err := checkEPMDResponse(data, 4369)
	if err == nil {
		t.Error("expected error for malformed lines in response")
	}
}

func TestCheckEPMDResponse_HTTP2SettingsFrame(t *testing.T) {
	// HTTP/2 SETTINGS frame starts with 00 00 00 04, which decodes to port 4.
	// With a binary payload body, it should be rejected.
	frame := []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
	_, err := checkEPMDResponse(frame, 50051)
	if err == nil {
		t.Error("expected error for HTTP/2 SETTINGS frame (non-EPMD binary protocol)")
	}
}

func TestCheckEPMDResponse_NoTrailingNewline(t *testing.T) {
	data := buildEPMDResponse(4369, "name rabbit at port 25672")
	nodes, err := checkEPMDResponse(data, 4369)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
}

func TestBuildErlangOTPCPE(t *testing.T) {
	cpe := buildErlangOTPCPE()
	expected := "cpe:2.3:a:erlang:otp:*:*:*:*:*:*:*:*"
	if cpe != expected {
		t.Errorf("expected %q, got %q", expected, cpe)
	}
}

func TestParseNodeLines_ValidMultipleNodes(t *testing.T) {
	body := "name rabbit at port 25672\nname ejabberd at port 43722\nname couchdb at port 35281\n"
	nodes, err := parseNodeLines(body)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(nodes))
	}
	expected := []struct {
		name string
		port int
	}{
		{"rabbit", 25672},
		{"ejabberd", 43722},
		{"couchdb", 35281},
	}
	for i, e := range expected {
		if nodes[i].Name != e.name || nodes[i].Port != e.port {
			t.Errorf("node %d: expected %s:%d, got %s:%d", i, e.name, e.port, nodes[i].Name, nodes[i].Port)
		}
	}
}

func TestParseNodeLines_NodeNameWithSpaces(t *testing.T) {
	body := "name my node at port 25672\n"
	nodes, err := parseNodeLines(body)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	if nodes[0].Name != "my node" {
		t.Errorf("expected name %q, got %q", "my node", nodes[0].Name)
	}
	if nodes[0].Port != 25672 {
		t.Errorf("expected port 25672, got %d", nodes[0].Port)
	}
}

func TestParseNodeLines_GarbageRejected(t *testing.T) {
	_, err := parseNodeLines("not a valid epmd line")
	if err == nil {
		t.Error("expected error for garbage input")
	}
}

func TestParseNodeLines_InvalidNodePort(t *testing.T) {
	_, err := parseNodeLines("name rabbit at port 99999999")
	if err == nil {
		t.Error("expected error for node port > 65535")
	}
}

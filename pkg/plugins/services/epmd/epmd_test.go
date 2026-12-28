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
	nodes, err := checkEPMDResponse(data)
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
	nodes, err := checkEPMDResponse(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(nodes) != 0 {
		t.Errorf("expected 0 nodes, got %d", len(nodes))
	}
}

func TestCheckEPMDResponse_TooShort(t *testing.T) {
	_, err := checkEPMDResponse([]byte{0x00, 0x01})
	if err == nil {
		t.Error("expected error for short response")
	}
}

func TestCheckEPMDResponse_InvalidPort(t *testing.T) {
	data := buildEPMDResponse(0, "name rabbit at port 25672\n")
	_, err := checkEPMDResponse(data)
	if err == nil {
		t.Error("expected error for zero EPMD port")
	}
}

func TestCheckEPMDResponse_PortTooLarge(t *testing.T) {
	data := buildEPMDResponse(70000, "name rabbit at port 25672\n")
	_, err := checkEPMDResponse(data)
	if err == nil {
		t.Error("expected error for EPMD port > 65535")
	}
}

func TestCheckEPMDResponse_MalformedLines(t *testing.T) {
	data := buildEPMDResponse(4369, "garbage line\nname rabbit at port 25672\nalso garbage\n")
	nodes, err := checkEPMDResponse(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	if nodes[0].Name != "rabbit" {
		t.Errorf("expected node name 'rabbit', got %q", nodes[0].Name)
	}
}

func TestCheckEPMDResponse_NoTrailingNewline(t *testing.T) {
	data := buildEPMDResponse(4369, "name rabbit at port 25672")
	nodes, err := checkEPMDResponse(data)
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

func TestParseNodeLines_Empty(t *testing.T) {
	nodes := parseNodeLines("")
	if len(nodes) != 0 {
		t.Errorf("expected 0 nodes, got %d", len(nodes))
	}
}

func TestParseNodeLines_MultipleNodes(t *testing.T) {
	body := "name rabbit at port 25672\nname ejabberd at port 43722\nname couchdb at port 35281\n"
	nodes := parseNodeLines(body)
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

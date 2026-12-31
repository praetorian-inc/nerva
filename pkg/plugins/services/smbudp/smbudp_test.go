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

package smbudp

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/praetorian-inc/nerva/pkg/plugins/quichandshake/quictest"
)

func TestPlugin_Metadata(t *testing.T) {
	p := &Plugin{}

	if p.Name() != "smbudp" {
		t.Errorf("expected name smbudp, got %s", p.Name())
	}
	if p.Type() != plugins.UDP {
		t.Errorf("expected protocol type UDP, got %v", p.Type())
	}
	if p.Priority() != smbudpPriority {
		t.Errorf("expected priority %d, got %d", smbudpPriority, p.Priority())
	}
	if !p.PortPriority(443) {
		t.Error("expected PortPriority(443) to return true")
	}
	if p.PortPriority(80) {
		t.Error("expected PortPriority(80) to return false")
	}
}

func TestPlugin_RunEmptyTarget(t *testing.T) {
	p := &Plugin{}
	// Empty target should return nil (no address to dial)
	target := plugins.Target{}
	conn, _ := net.Dial("udp", "127.0.0.1:1")
	if conn != nil {
		defer conn.Close()
	}
	service, err := p.Run(conn, 1*time.Second, target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if service != nil {
		t.Error("expected nil service for empty target")
	}
}

func TestPlugin_RunNoServer(t *testing.T) {
	// Target a port with no QUIC server -- should return nil (timeout/no response)
	p := &Plugin{}
	addr := netip.MustParseAddrPort("127.0.0.1:19999")
	target := plugins.Target{Address: addr}

	conn, err := net.Dial("udp", "127.0.0.1:19999")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	service, err := p.Run(conn, 2*time.Second, target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if service != nil {
		t.Error("expected nil service when no QUIC server is running")
	}
}

func TestPlugin_RunWithQUICServer(t *testing.T) {
	cases := []struct {
		name       string
		host       string
		misconfigs bool
		wantSNI    string
		wantDials  int32
		wantIDs    []string
	}{
		{"classical only", "smb.example.test", true, "smb.example.test", 2, []string{plugins.FindingTLSNoPQC}},
		{"without misconfigs", "smb.example.test", false, "smb.example.test", 1, nil},
		{"ip host sends no sni", "192.0.2.10", false, "", 1, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := quictest.Start(t, alpnSMB, quictest.FixedGroups(tls.X25519))
			service, err := (&Plugin{}).Run(nil, 3*time.Second, srv.Target(tc.host, tc.misconfigs))
			if err != nil || service == nil {
				t.Fatalf("Run() = %v, %v, want an smbudp service", service, err)
			}
			var meta plugins.ServiceSMBUDP
			if err := json.Unmarshal(service.Raw, &meta); err != nil {
				t.Fatalf("metadata: %v", err)
			}
			if service.Protocol != "smbudp" || meta.CertSubject != "CN=quictest" || meta.CertIssuer != "CN=quictest" || len(meta.QUICVersions) != 1 {
				t.Errorf("protocol %q, metadata %+v, want smbudp with the test certificate and one QUIC version", service.Protocol, meta)
			}
			var ids []string
			for _, f := range service.SecurityFindings {
				ids = append(ids, f.ID)
			}
			if !slices.Equal(ids, tc.wantIDs) {
				t.Errorf("finding ids = %v, want %v", ids, tc.wantIDs)
			}
			srv.Check(t, tc.wantDials, tc.wantSNI)
		})
	}
}

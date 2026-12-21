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

package quic

import (
	"crypto/tls"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/praetorian-inc/nerva/pkg/plugins/quichandshake/quictest"
)

func TestPlugin_Run_TLSHandshake(t *testing.T) {
	const host = "quic.example.test"
	cases := []struct {
		name       string
		alpn       string
		misconfigs bool
		wantDials  int32
		wantIDs    []string
	}{
		{"classical only", "h3", true, 2, []string{plugins.FindingTLSNoPQC}},
		{"draft 29 only", "h3-29", true, 2, []string{plugins.FindingTLSNoPQC}},
		{"smb only", "smb", true, 1, nil},
		{"without misconfigs", "h3", false, 0, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := quictest.Start(t, tc.alpn, quictest.FixedGroups(tls.X25519))
			conn, err := net.Dial("udp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			service, err := (&Plugin{}).Run(conn, 2*time.Second, srv.Target(host, tc.misconfigs))
			if err != nil || service == nil {
				t.Fatalf("Run() = %v, %v, want a quic service", service, err)
			}
			if !service.TLS {
				t.Error("TLS = false, want true")
			}
			var ids []string
			for _, f := range service.SecurityFindings {
				ids = append(ids, f.ID)
			}
			if !slices.Equal(ids, tc.wantIDs) {
				t.Errorf("finding ids = %v, want %v", ids, tc.wantIDs)
			}
			srv.Check(t, tc.wantDials, host)
		})
	}
}

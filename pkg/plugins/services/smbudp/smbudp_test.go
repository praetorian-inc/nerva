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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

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

// generateTestCert creates a self-signed TLS certificate for testing.
func generateTestCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"smb.test.local"},
	}
	template.Subject.CommonName = "smb.test.local"
	template.Subject.Organization = []string{"Test Org"}
	template.Issuer.CommonName = "Test CA"
	template.Issuer.Organization = []string{"Test CA Org"}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}, nil
}

func TestPlugin_RunWithMockServer(t *testing.T) {
	cert, err := generateTestCert()
	if err != nil {
		t.Fatalf("failed to generate test cert: %v", err)
	}

	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{alpnSMB},
	}

	listener, err := quic.ListenAddr("127.0.0.1:0", tlsConf, nil)
	if err != nil {
		t.Fatalf("failed to start QUIC listener: %v", err)
	}
	defer listener.Close()

	addr := listener.Addr().(*net.UDPAddr)

	serverDone := make(chan struct{})
	acceptCtx, acceptCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer acceptCancel()
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept(acceptCtx)
		if err != nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
		conn.CloseWithError(0, "")
	}()

	p := &Plugin{}
	target := plugins.Target{
		Address: netip.MustParseAddrPort(addr.String()),
	}

	dummyConn, err := net.Dial("udp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer dummyConn.Close()

	service, err := p.Run(dummyConn, 5*time.Second, target)
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if service == nil {
		t.Fatal("Run returned nil service; expected smbudp detection")
	}
	if service.Protocol != "smbudp" {
		t.Errorf("expected protocol smbudp, got %s", service.Protocol)
	}

	var meta plugins.ServiceSMBUDP
	if err := json.Unmarshal(service.Raw, &meta); err != nil {
		t.Fatalf("failed to unmarshal metadata: %v", err)
	}
	if meta.CertSubject == "" {
		t.Error("expected non-empty CertSubject in metadata")
	}
	if meta.CertIssuer == "" {
		t.Error("expected non-empty CertIssuer in metadata")
	}
	if len(meta.QUICVersions) == 0 {
		t.Error("expected at least one QUIC version in metadata")
	}

	acceptCancel()
	<-serverDone
}

func TestPlugin_Run_KeyExchange(t *testing.T) {
	cases := []struct {
		name       string
		host       string
		misconfigs bool
		wantSNI    string
		wantDials  int32
		wantIDs    []string
	}{
		{name: "classical only", host: "smb.example.test", misconfigs: true, wantSNI: "smb.example.test", wantDials: 2, wantIDs: []string{plugins.FindingTLSNoPQC}},
		{name: "without misconfigs", host: "smb.example.test", wantSNI: "smb.example.test", wantDials: 1},
		{name: "ip host sends no sni", host: "192.0.2.10", wantDials: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := quictest.Start(t, alpnSMB, quictest.FixedGroups(tls.X25519, tls.CurveP256))
			service, err := (&Plugin{}).Run(nil, 3*time.Second, srv.PlaceholderTarget(tc.host, tc.misconfigs))
			if err != nil || service == nil {
				t.Fatalf("Run() = %v, %v, want an smbudp service", service, err)
			}
			var ids []string
			for _, f := range service.SecurityFindings {
				ids = append(ids, f.ID)
			}
			if !slices.Equal(ids, tc.wantIDs) {
				t.Errorf("finding ids = %v, want %v", ids, tc.wantIDs)
			}
			if dials, hellos := srv.Dials(), srv.Hellos(); dials != tc.wantDials || hellos != dials {
				t.Errorf("dials = %d, server hellos = %d, want %d of each", dials, hellos, tc.wantDials)
			}
			if names := srv.ServerNames(); slices.ContainsFunc(names, func(n string) bool { return n != tc.wantSNI }) {
				t.Errorf("server names = %q, want only %q", names, tc.wantSNI)
			}
		})
	}
}

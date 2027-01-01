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

package scan

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func targetFromAddr(t *testing.T, addr string) plugins.Target {
	t.Helper()
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatalf("parse addr %q: %v", addr, err)
	}
	return plugins.Target{Address: ap}
}

func TestProtocolOnly_SSH(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			_ = c.Close()
		}
	}()

	cfg := Config{DefaultTimeout: 2 * time.Second, ProtocolOnly: true}
	services, err := cfg.SimpleScanTarget(targetFromAddr(t, ln.Addr().String()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(services))
	}
	if services[0].Protocol != plugins.ProtoSSH || services[0].BaseProtocol != plugins.ProtoSSH || services[0].TLS {
		t.Fatalf("unexpected service: %+v", services[0])
	}
}

func TestProtocolOnly_HTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := Config{DefaultTimeout: 2 * time.Second, ProtocolOnly: true}
	services, err := cfg.SimpleScanTarget(targetFromAddr(t, srv.Listener.Addr().String()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(services))
	}
	if services[0].Protocol != plugins.ProtoHTTP || services[0].BaseProtocol != plugins.ProtoHTTP || services[0].TLS {
		t.Fatalf("unexpected service: %+v", services[0])
	}
}

func TestProtocolOnly_HTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := Config{DefaultTimeout: 2 * time.Second, ProtocolOnly: true}
	services, err := cfg.SimpleScanTarget(targetFromAddr(t, srv.Listener.Addr().String()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(services))
	}
	if services[0].Protocol != plugins.ProtoHTTPS || services[0].BaseProtocol != plugins.ProtoHTTPS || !services[0].TLS {
		t.Fatalf("unexpected service: %+v", services[0])
	}
}

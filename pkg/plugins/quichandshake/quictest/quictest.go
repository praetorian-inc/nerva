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

package quictest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

type Server struct {
	Addr        string
	hellos      atomic.Int32
	dials       atomic.Int32
	mu          sync.Mutex
	serverNames []string
}

func (s *Server) Hellos() int32 {
	return s.hellos.Load()
}

func (s *Server) Dial() (net.Conn, error) {
	s.dials.Add(1)
	return net.Dial("udp", s.Addr)
}

func (s *Server) Dials() int32 {
	return s.dials.Load()
}

func (s *Server) PlaceholderTarget(host string, misconfigs bool) plugins.Target {
	return plugins.Target{
		Address:    netip.AddrPortFrom(netip.IPv4Unspecified(), netip.MustParseAddrPort(s.Addr).Port()),
		Host:       host,
		Misconfigs: misconfigs,
		DialUDP:    func(string, time.Duration) (net.Conn, error) { return s.Dial() },
	}
}

func (s *Server) ServerNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.serverNames)
}

func FixedGroups(groups ...tls.CurveID) func(*tls.ClientHelloInfo) []tls.CurveID {
	return func(*tls.ClientHelloInfo) []tls.CurveID { return groups }
}

func Start(tb testing.TB, alpn string, groupsFor func(*tls.ClientHelloInfo) []tls.CurveID) *Server {
	tb.Helper()
	cert := selfSignedCert(tb)
	srv := &Server{}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{alpn},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			srv.hellos.Add(1)
			srv.mu.Lock()
			srv.serverNames = append(srv.serverNames, hello.ServerName)
			srv.mu.Unlock()
			return &tls.Config{
				Certificates:     []tls.Certificate{cert},
				NextProtos:       []string{alpn},
				CurvePreferences: groupsFor(hello),
			}, nil
		},
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", cfg, nil)
	if err != nil {
		tb.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	tb.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})
	go func() {
		for {
			if _, err := ln.Accept(ctx); err != nil {
				return
			}
		}
	}()
	srv.Addr = ln.Addr().String()
	return srv
}

func selfSignedCert(tb testing.TB) tls.Certificate {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

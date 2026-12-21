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
	"crypto/x509/pkix"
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
	dials       atomic.Int32
	closedDials atomic.Int32
	hellos      atomic.Int32
	accepted    atomic.Int32
	ended       atomic.Int32
	mu          sync.Mutex
	serverNames []string
}

type countedConn struct {
	net.Conn
	closed *atomic.Int32
}

func (c countedConn) Close() error {
	c.closed.Add(1)
	return c.Conn.Close()
}

func (s *Server) Target(host string, misconfigs bool) plugins.Target {
	return plugins.Target{
		Address:    netip.AddrPortFrom(netip.IPv4Unspecified(), netip.MustParseAddrPort(s.Addr).Port()),
		Host:       host,
		Misconfigs: misconfigs,
		DialUDP: func(string, time.Duration) (net.Conn, error) {
			conn, err := net.Dial("udp", s.Addr)
			if err != nil {
				return nil, err
			}
			s.dials.Add(1)
			return countedConn{conn, &s.closedDials}, nil
		},
	}
}

func (s *Server) Check(tb testing.TB, dials int32, sni string) {
	tb.Helper()
	if d, h, c := s.dials.Load(), s.hellos.Load(), s.closedDials.Load(); d != dials || h != dials || c != dials {
		tb.Errorf("engine dials = %d, server hellos = %d, closed sockets = %d, want %d of each", d, h, c, dials)
	}
	s.mu.Lock()
	names := slices.Clone(s.serverNames)
	s.mu.Unlock()
	if slices.ContainsFunc(names, func(n string) bool { return n != sni }) {
		tb.Errorf("server names = %q, want only %q", names, sni)
	}
	time.Sleep(100 * time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for s.accepted.Load() != s.ended.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if a, e := s.accepted.Load(), s.ended.Load(); a != e {
		tb.Errorf("server accepted %d connections and the client closed %d of them", a, e)
	}
}

func StartSilent(tb testing.TB) *Server {
	tb.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = pc.Close() })
	srv := &Server{Addr: pc.LocalAddr().String()}
	go func() {
		seen := map[string]bool{}
		buf := make([]byte, 2048)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if !seen[from.String()] {
				seen[from.String()] = true
				srv.hellos.Add(1)
			}
		}
	}()
	return srv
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
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			srv.accepted.Add(1)
			go func() {
				<-conn.Context().Done()
				srv.ended.Add(1)
			}()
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
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "quictest"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

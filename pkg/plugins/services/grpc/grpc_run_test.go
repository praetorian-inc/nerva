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

package grpc

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"
)

const runTimeout = 500 * time.Millisecond

// h2Preface is the HTTP/2 client connection preface.
var h2Preface = []byte(http2.ClientPreface)

// emptySettingsFrame is an HTTP/2 SETTINGS frame with no parameters.
var emptySettingsFrame = []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}

// runPlugin runs the gRPC plugin against addr.
func runPlugin(t *testing.T, addr string, misconfigs bool) *plugins.Service {
	t.Helper()
	target := plugins.Target{Address: netip.MustParseAddrPort(addr), Misconfigs: misconfigs}
	svc, _ := (&GRPCPlugin{}).Run(nil, runTimeout, target)
	return svc
}

// listen starts a TCP listener on loopback and serves each connection with handle.
func listen(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				handle(c)
			}()
		}
	}()
	return ln.Addr().String()
}

// grpcServer starts a real grpc-go server with the given options and registrations.
func grpcServer(t *testing.T, register func(*grpc.Server), opts ...grpc.ServerOption) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s := grpc.NewServer(opts...)
	if register != nil {
		register(s)
	}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(s.Stop)
	return ln.Addr().String()
}

// h2cServer serves handler over cleartext HTTP/2 (prior knowledge) and HTTP/1.1.
func h2cServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	srv := httptest.NewServer(h2c.NewHandler(handler, &http2.Server{}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// readPreface reads until it has seen the HTTP/2 client preface.
func readPreface(c net.Conn) bool {
	buf := make([]byte, len(h2Preface))
	if _, err := io.ReadFull(c, buf); err != nil {
		return false
	}
	return bytes.Equal(buf, h2Preface)
}

func TestRunDetectsGRPC(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		addr       func(t *testing.T) string
		reflection bool
		services   []string
		health     string
	}{
		{
			name: "grpc-go server with no services",
			addr: func(t *testing.T) string { return grpcServer(t, nil) },
		},
		{
			name: "grpc-go server with reflection and health",
			addr: func(t *testing.T) string {
				return grpcServer(t, func(s *grpc.Server) {
					healthpb.RegisterHealthServer(s, health.NewServer())
					reflection.Register(s)
				})
			},
			reflection: true,
			services: []string{
				"grpc.health.v1.Health",
				"grpc.reflection.v1.ServerReflection",
				"grpc.reflection.v1alpha.ServerReflection",
			},
			health: "SERVING",
		},
		{
			// An auth interceptor rejects every call before method lookup.
			name: "grpc-go server that rejects unauthenticated calls",
			addr: func(t *testing.T) string {
				return grpcServer(t, nil, grpc.UnknownServiceHandler(func(any, grpc.ServerStream) error {
					return status.Error(codes.Unauthenticated, "missing token")
				}))
			},
		},
		{
			// What a gRPC proxy such as Envoy sends when it has no healthy backend.
			name: "gRPC proxy with no backend",
			addr: func(t *testing.T) string {
				return grpcServer(t, nil, grpc.UnknownServiceHandler(func(any, grpc.ServerStream) error {
					return status.Error(codes.Unavailable, "no healthy upstream")
				}))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			svc := runPlugin(t, tt.addr(t), false)
			require.NotNil(t, svc)
			assert.Equal(t, GRPC, svc.Protocol)

			meta, ok := svc.Metadata().(plugins.ServiceGRPC)
			require.True(t, ok)
			assert.Equal(t, tt.reflection, meta.ReflectionEnabled)
			assert.ElementsMatch(t, tt.services, meta.Services)
			assert.Equal(t, tt.health, meta.HealthStatus)
		})
	}
}

func TestRunRejectsNonGRPC(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		addr func(t *testing.T) string
	}{
		{
			// Sends one SETTINGS frame after the preface, then never answers:
			// the dial succeeds and the probe times out.
			name: "HTTP/2 tarpit",
			addr: func(t *testing.T) string {
				return listen(t, func(c net.Conn) {
					if !readPreface(c) {
						return
					}
					_, _ = c.Write(emptySettingsFrame)
					_, _ = io.Copy(io.Discard, c)
				})
			},
		},
		{
			name: "HTTP/2 server that closes the connection after SETTINGS",
			addr: func(t *testing.T) string {
				return listen(t, func(c net.Conn) {
					if !readPreface(c) {
						return
					}
					_, _ = c.Write(emptySettingsFrame)
					time.Sleep(50 * time.Millisecond)
				})
			},
		},
		{
			// grpc-go maps HTTP 404 to Unimplemented.
			name: "cleartext HTTP/2 server returning 404",
			addr: func(t *testing.T) string { return h2cServer(t, http.NotFoundHandler()) },
		},
		{
			// grpc-go maps HTTP 401 to Unauthenticated.
			name: "cleartext HTTP/2 server returning 401",
			addr: func(t *testing.T) string {
				return h2cServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusUnauthorized)
				}))
			},
		},
		{
			name: "cleartext HTTP/2 server returning 200 text/html",
			addr: func(t *testing.T) string {
				return h2cServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte("<html></html>"))
				}))
			},
		},
		{
			name: "HTTP/1.1 server",
			addr: func(t *testing.T) string {
				srv := httptest.NewServer(http.NotFoundHandler())
				t.Cleanup(srv.Close)
				return strings.TrimPrefix(srv.URL, "http://")
			},
		},
		{
			name: "silent TCP service",
			addr: func(t *testing.T) string {
				return listen(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Nil(t, runPlugin(t, tt.addr(t), true))
		})
	}
}

// A gRPC server whose reflection call never answers must not be reported as
// exposing reflection.
func TestRunReflectionTimeoutIsNotExposure(t *testing.T) {
	t.Parallel()

	addr := grpcServer(t, nil, grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		method, _ := grpc.MethodFromServerStream(stream)
		if strings.Contains(method, "ServerReflection") {
			<-stream.Context().Done()
			return stream.Context().Err()
		}
		return status.Error(codes.Unimplemented, "unknown method")
	}))

	svc := runPlugin(t, addr, true)
	require.NotNil(t, svc)
	meta, ok := svc.Metadata().(plugins.ServiceGRPC)
	require.True(t, ok)
	assert.False(t, meta.ReflectionEnabled)
	assert.Empty(t, svc.SecurityFindings)
}

func TestRunReportsReflectionExposure(t *testing.T) {
	t.Parallel()

	addr := grpcServer(t, func(s *grpc.Server) { reflection.Register(s) })

	svc := runPlugin(t, addr, true)
	require.NotNil(t, svc)
	require.Len(t, svc.SecurityFindings, 1)
	assert.Equal(t, "grpc-reflection-exposed", svc.SecurityFindings[0].ID)
}

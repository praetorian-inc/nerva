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

package scan

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

type trackedHTTPConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackedHTTPConn) Close() error {
	err := c.Conn.Close()
	c.closed.Store(true)
	return err
}

type httpPluginWithDialCheck struct {
	plugins.Plugin
	t *testing.T
}

func (p httpPluginWithDialCheck) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	root := &trackedHTTPConn{Conn: conn}
	if dial := target.DialFollowup; dial != nil {
		target.DialFollowup = func(ctx context.Context) (net.Conn, error) {
			assert.True(p.t, root.closed.Load(), "the root socket must be closed before dialing a replacement")
			return dial(ctx)
		}
	}
	return p.Plugin.Run(root, timeout, target)
}

func TestHTTPFingerprintFollowups(t *testing.T) {
	tests := []struct {
		name            string
		protocol        string
		useTLS          bool
		useProxy        bool
		closeAfterRoot  bool
		rateLimitRedial bool
		wantConnections int64
	}{
		{name: "HTTP keep-alive", protocol: plugins.ProtoHTTP, wantConnections: 1},
		{name: "HTTP reconnect", protocol: plugins.ProtoHTTP, closeAfterRoot: true, wantConnections: 2},
		{name: "HTTPS keep-alive", protocol: plugins.ProtoHTTPS, useTLS: true, wantConnections: 1},
		{name: "HTTPS reconnect", protocol: plugins.ProtoHTTPS, useTLS: true, closeAfterRoot: true, wantConnections: 2},
		{name: "HTTP keep-alive via proxy", protocol: plugins.ProtoHTTP, useProxy: true, wantConnections: 1},
		{name: "HTTP reconnect via proxy", protocol: plugins.ProtoHTTP, useProxy: true, closeAfterRoot: true, wantConnections: 2},
		{name: "HTTPS keep-alive via proxy", protocol: plugins.ProtoHTTPS, useTLS: true, useProxy: true, wantConnections: 1},
		{name: "HTTPS reconnect via proxy", protocol: plugins.ProtoHTTPS, useTLS: true, useProxy: true, closeAfterRoot: true, wantConnections: 2},
		{name: "HTTP reconnect cannot wait past the dial deadline", protocol: plugins.ProtoHTTP, useProxy: true, closeAfterRoot: true, rateLimitRedial: true, wantConnections: 1},
	}

	const hostname = "fixture.invalid"
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var accepts, roots atomic.Int64
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, hostname, r.Host)
				if test.useTLS {
					assert.Equal(t, hostname, r.TLS.ServerName)
				}
				switch r.RequestURI {
				case "/":
					roots.Add(1)
					if test.closeAfterRoot {
						w.Header().Set("Connection", "close")
					}
					_, _ = io.WriteString(w, "fixture")
				case "/rancherversion":
					_, _ = io.WriteString(w, `{"Version":"v9.8.7","RancherPrime":"false"}`)
				default:
					http.NotFound(w, r)
				}
			}))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					accepts.Add(1)
				}
			}
			if test.useTLS {
				server.StartTLS()
			} else {
				server.Start()
			}
			t.Cleanup(server.Close)

			target := plugins.Target{Address: netip.MustParseAddrPort(server.Listener.Addr().String()), Host: hostname}
			cfg := Config{DefaultTimeout: time.Second, MaxHostConn: 1}
			if test.rateLimitRedial {
				cfg.probeRateLimiter = rate.NewLimiter(rate.Every(time.Hour), 1)
				require.True(t, cfg.probeRateLimiter.Allow())
			}
			var connects *atomic.Int64
			if test.useProxy {
				target.Address = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), target.Address.Port())
				cfg.Proxy, connects = startFixtureConnectProxy(t, target.Address.String(), server.Listener.Addr().String())
			}
			transport, dial := plugins.TCP, cfg.DialTCP
			if test.useTLS {
				transport, dial = plugins.TCPTLS, cfg.DialTLS
			}
			candidates := plugins.Plugins[transport]
			index := slices.IndexFunc(candidates, func(p plugins.Plugin) bool { return p.Name() == test.protocol })
			require.NotEqual(t, -1, index)
			plugin := httpPluginWithDialCheck{Plugin: candidates[index], t: t}

			results, err := NewScanPool(cfg).Run(t.Context(), []plugins.Target{target}, func(target plugins.Target) ([]plugins.Service, error) {
				conn, err := dial(target)
				if err != nil {
					return nil, err
				}
				service, err := simplePluginRunner(conn, target, &cfg, plugin)
				if err != nil || service == nil {
					return nil, err
				}
				return []plugins.Service{*service}, nil
			})
			require.NoError(t, err)
			require.Len(t, results, 1)
			assert.Equal(t, test.protocol, results[0].Protocol)
			assert.EqualValues(t, 1, roots.Load())
			var metadata struct {
				Technologies []string `json:"technologies"`
			}
			require.NoError(t, json.Unmarshal(results[0].Raw, &metadata))
			if test.rateLimitRedial {
				assert.NotContains(t, metadata.Technologies, "rancher:9.8.7", "the exhausted rate limiter must block a replacement connection")
			} else {
				assert.Contains(t, metadata.Technologies, "rancher:9.8.7", "fingerprint must come from the follow-up response")
			}
			assert.Equal(t, test.wantConnections, accepts.Load())
			if connects != nil {
				assert.Equal(t, test.wantConnections, connects.Load(), "initial and replacement connections must use the configured proxy")
			}
		})
	}
}

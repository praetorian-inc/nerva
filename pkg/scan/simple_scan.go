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
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/praetorian-inc/nerva/pkg/plugins/oseol"
)

var dialer = &net.Dialer{
	Timeout: 2 * time.Second,
}

// proxyDialerKey holds every Config field that NewProxyDialer reads.
type proxyDialerKey struct {
	proxy, proxyAuth, dnsOrder string
	timeout                    time.Duration
	verbose                    bool
}

// Package-level proxy dialer cache for performance
var (
	proxyDialerCache    *ProxyDialer
	proxyDialerCacheKey proxyDialerKey
	proxyDialerMutex    sync.RWMutex
)

var sortedTCPPlugins = make([]plugins.Plugin, 0)
var sortedTCPTLSPlugins = make([]plugins.Plugin, 0)
var sortedUDPPlugins = make([]plugins.Plugin, 0)
var sortedSCTPPlugins = make([]plugins.Plugin, 0)

// prefixConn wraps a net.Conn to replay previously-read bytes (a banner)
// before subsequent reads, enabling connection reuse after ReadBanner.
type prefixConn struct {
	net.Conn
	reader io.Reader
}

func (c *prefixConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func (c *prefixConn) Unwrap() net.Conn {
	return c.Conn
}

func newPrefixConn(conn net.Conn, prefix []byte) net.Conn {
	return &prefixConn{
		Conn:   conn,
		reader: io.MultiReader(bytes.NewReader(prefix), conn),
	}
}

// tlsProbeConn carries a proxy-aware raw TCP dial so CheckTLS extra ClientHellos
// reuse the scan's routing instead of net.Dial to RemoteAddr (which is the proxy).
type tlsProbeConn struct {
	net.Conn
	dialRaw func() (net.Conn, error)
	sni     string
}

func (c *tlsProbeConn) Unwrap() net.Conn { return c.Conn }

func (c *tlsProbeConn) DialRawTCP() (net.Conn, error) { return c.dialRaw() }

func (c *tlsProbeConn) ProbeSNI() string { return c.sni }

func (c *Config) wrapTLSProbe(conn net.Conn, target plugins.Target) net.Conn {
	sni := target.Host
	return &tlsProbeConn{
		Conn: conn,
		sni:  sni,
		dialRaw: func() (net.Conn, error) {
			return c.DialTCP(target)
		},
	}
}

func init() {
	setupPlugins()
}

func setupPlugins() {
	if len(sortedTCPPlugins) > 0 {
		// already sorted
		return
	}

	sortedTCPPlugins = append(sortedTCPPlugins, plugins.Plugins[plugins.TCP]...)
	sortedTCPTLSPlugins = append(sortedTCPTLSPlugins, plugins.Plugins[plugins.TCPTLS]...)
	sortedUDPPlugins = append(sortedUDPPlugins, plugins.Plugins[plugins.UDP]...)
	sortedSCTPPlugins = append(sortedSCTPPlugins, plugins.Plugins[plugins.SCTP]...)

	sort.Slice(sortedTCPPlugins, func(i, j int) bool {
		return sortedTCPPlugins[i].Priority() < sortedTCPPlugins[j].Priority()
	})
	sort.Slice(sortedUDPPlugins, func(i, j int) bool {
		return sortedUDPPlugins[i].Priority() < sortedUDPPlugins[j].Priority()
	})
	sort.Slice(sortedTCPTLSPlugins, func(i, j int) bool {
		return sortedTCPTLSPlugins[i].Priority() < sortedTCPTLSPlugins[j].Priority()
	})
	sort.Slice(sortedSCTPPlugins, func(i, j int) bool {
		return sortedSCTPPlugins[i].Priority() < sortedSCTPPlugins[j].Priority()
	})
}

// UDP Scan of the target
func (c *Config) UDPScanTarget(target plugins.Target) (*plugins.Service, error) {
	if err := c.normalizeDepth(); err != nil {
		return nil, err
	}

	// first check the default port mappings for TCP / TLS
	for _, plugin := range sortedUDPPlugins {
		port := target.Address.Port()
		if plugin.PortPriority(port) {
			conn, err := c.DialUDP(target)
			if err != nil {
				return nil, fmt.Errorf("unable to connect, err = %w", err)
			}
			result, err := simplePluginRunner(conn, target, c, plugin)
			if err != nil && c.Verbose {
				log.Printf("error: %v scanning %v\n", err, target.Address.String())
			}
			if result != nil && err == nil {
				return result, nil
			}
		}
	}

	// if we're fast mode, return (because fast mode only checks the default port service mapping)
	if c.FastMode {
		return nil, nil
	}

	// Banner pre-filtering is not applicable: UDP is connectionless; servers
	// require a client probe before responding, so no server banner exists to pre-read.
	for _, plugin := range sortedUDPPlugins {
		conn, err := c.DialUDP(target)
		if err != nil {
			return nil, fmt.Errorf("unable to connect, err = %w", err)
		}
		result, err := simplePluginRunner(conn, target, c, plugin)
		if result != nil && err == nil {
			return result, nil
		}
	}
	return nil, nil
}

// SCTPScanTarget performs SCTP scanning of the target.
// On Linux: Full SCTP features via kernel module.
// On other platforms: Returns error (SCTP not supported).
// With a proxy configured: Returns ErrSCTPProxy.
func (c *Config) SCTPScanTarget(target plugins.Target) (*plugins.Service, error) {
	if c.Proxy != "" {
		return nil, ErrSCTPProxy
	}

	if err := c.normalizeDepth(); err != nil {
		return nil, err
	}

	ip := target.Address.Addr().String()
	port := target.Address.Port()

	// First check default port mappings
	for _, plugin := range sortedSCTPPlugins {
		if plugin.PortPriority(port) {
			conn, err := DialSCTP(ip, port)
			if err != nil {
				return nil, fmt.Errorf("SCTP connection failed: %w", err)
			}
			result, err := simplePluginRunner(conn, target, c, plugin)
			if err != nil && c.Verbose {
				log.Printf("error: %v scanning %v\n", err, target.Address.String())
			}
			if result != nil && err == nil {
				return result, nil
			}
		}
	}

	// Fast mode: only check default port mappings
	if c.FastMode {
		return nil, nil
	}

	// Slow scan: try all SCTP plugins.
	// Banner pre-filtering is not applicable: SCTP is connection-oriented but
	// SetReadDeadline is unsupported on Linux SCTP sockets, which ReadBanner depends on.
	for _, plugin := range sortedSCTPPlugins {
		conn, err := DialSCTP(ip, port)
		if err != nil {
			return nil, fmt.Errorf("SCTP connection failed: %w", err)
		}
		result, err := simplePluginRunner(conn, target, c, plugin)
		if result != nil && err == nil {
			return result, nil
		}
	}

	return nil, nil
}

func (c *Config) SimpleScanTarget(target plugins.Target) ([]*plugins.Service, error) {
	if err := c.normalizeDepth(); err != nil {
		return nil, err
	}

	port := target.Address.Port()

	for _, plugin := range sortedTCPPlugins {
		if !plugin.PortPriority(port) {
			continue
		}

		conn, err := c.DialTCP(target)
		if err != nil {
			return nil, fmt.Errorf("unable to connect, err = %w", err)
		}
		result, err := simplePluginRunner(conn, target, c, plugin)
		if err != nil && c.Verbose {
			log.Printf("error: %v scanning %v\n", err, target.Address.String())
		}
		if result != nil && err == nil {
			return []*plugins.Service{result}, nil
		}
	}

	tlsConn, tlsErr := c.DialTLS(target)
	defer func() {
		if tlsConn != nil {
			_ = tlsConn.Close()
		}
	}()
	isTLS := tlsErr == nil
	if isTLSHandshakeFailure(tlsErr) {
		if c.Verbose {
			log.Printf("%v %v-> peer rejected TLS handshake; skipping plaintext probes\n",
				target.Address.String(), target.Host)
		}
		if c.Misconfigs {
			if svc := c.tlsAlertMisconfigService(target); svc != nil {
				return []*plugins.Service{svc}, nil
			}
		}
		return nil, nil
	}
	if isTLS {
		for _, plugin := range sortedTCPTLSPlugins {
			if !plugin.PortPriority(port) {
				continue
			}

			conn := tlsConn
			tlsConn = nil
			result, err := simplePluginRunner(conn, target, c, plugin)
			if err != nil && c.Verbose {
				log.Printf("error: %v scanning %v\n", err, target.Address.String())
			}
			if result != nil && err == nil {
				return []*plugins.Service{result}, nil
			}

			tlsConn, err = c.DialTLS(target)
			if err != nil {
				return nil, fmt.Errorf("error connecting via TLS, err = %w", err)
			}
		}
	}

	if c.FastMode {
		return nil, nil
	}

	if isTLS {
		tlsCandidates := sortedTCPTLSPlugins
		var firstTLSConn net.Conn

		if bannerConn, dialErr := c.DialTLS(target); dialErr == nil {
			banner, bannerErr := ReadBanner(bannerConn, 0)
			family := ClassifyBanner(banner)
			if c.Verbose {
				log.Printf("%v %v-> TLS banner pre-read: family=%s (%d bytes)\n",
					target.Address.String(), target.Host, family, len(banner))
			}
			if family != ProtocolFamilyUnknown {
				tlsCandidates = FilterPluginsByFamily(sortedTCPTLSPlugins, family)
			}
			if family != ProtocolFamilyUnknown && len(banner) > 0 && bannerErr == nil {
				_ = bannerConn.SetReadDeadline(time.Time{})
				firstTLSConn = newPrefixConn(bannerConn, banner)
			} else {
				bannerConn.Close()
			}
		}

		for i, plugin := range tlsCandidates {
			var conn net.Conn
			var err error
			if i == 0 && firstTLSConn != nil {
				conn = firstTLSConn
				firstTLSConn = nil
			} else {
				conn, err = c.DialTLS(target)
				if err != nil {
					return nil, fmt.Errorf("error connecting via TLS, err = %w", err)
				}
			}
			result, err := simplePluginRunner(conn, target, c, plugin)
			if err != nil && c.Verbose {
				log.Printf("error: %v scanning %v\n", err, target.Address.String())
			}
			if result != nil && err == nil {
				return []*plugins.Service{result}, nil
			}
		}
		if c.Misconfigs {
			conn := tlsConn
			tlsConn = nil
			if svc := unrecognizedTLSService(target, conn); svc != nil {
				return []*plugins.Service{svc}, nil
			}
		}
	} else {
		tcpCandidates := sortedTCPPlugins
		var firstConn net.Conn

		if bannerConn, dialErr := c.DialTCP(target); dialErr == nil {
			banner, bannerErr := ReadBanner(bannerConn, 0)
			family := ClassifyBanner(banner)
			if c.Verbose {
				log.Printf("%v %v-> banner pre-read: family=%s (%d bytes)\n",
					target.Address.String(), target.Host, family, len(banner))
			}
			if family != ProtocolFamilyUnknown {
				tcpCandidates = FilterPluginsByFamily(sortedTCPPlugins, family)
			}
			if family != ProtocolFamilyUnknown && len(banner) > 0 && bannerErr == nil {
				_ = bannerConn.SetReadDeadline(time.Time{})
				firstConn = newPrefixConn(bannerConn, banner)
			} else {
				bannerConn.Close()
			}
		}

		for i, plugin := range tcpCandidates {
			var conn net.Conn
			var err error
			if i == 0 && firstConn != nil {
				conn = firstConn
				firstConn = nil
			} else {
				conn, err = c.DialTCP(target)
				if err != nil {
					return nil, fmt.Errorf("unable to connect, err = %w", err)
				}
			}
			result, err := simplePluginRunner(conn, target, c, plugin)
			if err != nil && c.Verbose {
				log.Printf("error: %v scanning %v\n", err, target.Address.String())
			}
			if result != nil && err == nil {
				return []*plugins.Service{result}, nil
			}
		}
	}

	return nil, nil
}

func isTLSHandshakeFailure(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := plugins.RemoteTLSAlert(err); ok {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "protocol version") ||
		strings.Contains(msg, "no_protocols_available") ||
		strings.Contains(msg, "no protocols available")
}

func (c *Config) tlsAlertMisconfigService(target plugins.Target) *plugins.Service {
	dial := func() (net.Conn, error) {
		return c.DialTCP(target)
	}
	return unknownTLSService(target, plugins.ProbeTLSMisconfigs(dial, target.Host))
}

func unknownTLSService(target plugins.Target, findings []plugins.SecurityFinding) *plugins.Service {
	if len(findings) == 0 {
		return nil
	}
	svc := plugins.CreateServiceFrom(target, nil, true, "", plugins.TCP)
	svc.SecurityFindings = findings
	return svc
}

func simplePluginRunner(
	conn net.Conn,
	target plugins.Target,
	config *Config,
	plugin plugins.Plugin,
) (*plugins.Service, error) {
	defer conn.Close()

	if config.Verbose {
		log.Printf("%v %v-> scanning %v\n",
			target.Address.String(),
			target.Host,
			plugins.CreatePluginID(plugin),
		)
	}

	target.Misconfigs = config.Misconfigs
	target.Deep = config.Deep
	scanTarget := target
	target.DialTCP = func(_ string, timeout time.Duration) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return config.dialTCP(ctx, scanTarget)
	}
	target.DialUDP = func(_ string, _ time.Duration) (net.Conn, error) {
		return config.DialUDP(scanTarget)
	}
	var dial func(context.Context, plugins.Target) (net.Conn, error)
	switch plugin.Type() {
	case plugins.TCP:
		dial = config.dialTCP
	case plugins.TCPTLS:
		dial = config.dialTLS
	}
	if dial != nil {
		target.DialFollowup = func(ctx context.Context) (net.Conn, error) {
			return config.dialFollowup(ctx, scanTarget, dial)
		}
	}
	result, err := plugin.Run(conn, config.DefaultTimeout, target)
	if err == nil {
		oseol.Enrich(result, config.Misconfigs)
	}

	if config.Verbose {
		log.Printf(
			"%v %v-> completed %v\n",
			target.Address.String(),
			target.Host,
			plugins.CreatePluginID(plugin),
		)
	}
	return result, err
}

func (c *Config) dialFollowup(
	ctx context.Context, target plugins.Target, dial func(context.Context, plugins.Target) (net.Conn, error),
) (net.Conn, error) {
	timeout := c.DefaultTimeout
	if timeout <= 0 {
		timeout = dialer.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if c.probeRateLimiter != nil {
		if err := c.probeRateLimiter.Wait(ctx); err != nil {
			return nil, err
		}
	}
	return dial(ctx, target)
}

// getProxyDialer returns a cached ProxyDialer or creates a new one.
// This improves performance by avoiding repeated ProxyDialer creation.
func (c *Config) getProxyDialer() (*ProxyDialer, error) {
	if c.Proxy == "" {
		return nil, nil
	}

	cacheKey := proxyDialerKey{
		proxy:     c.Proxy,
		proxyAuth: c.ProxyAuth,
		dnsOrder:  c.DNSOrder,
		timeout:   c.DefaultTimeout,
		verbose:   c.Verbose,
	}

	// Fast path: check if cached dialer matches current config
	proxyDialerMutex.RLock()
	if proxyDialerCache != nil && proxyDialerCacheKey == cacheKey {
		cached := proxyDialerCache
		proxyDialerMutex.RUnlock()
		return cached, nil
	}
	proxyDialerMutex.RUnlock()

	// Slow path: create new dialer and cache it
	proxyDialerMutex.Lock()
	defer proxyDialerMutex.Unlock()

	// Double-check after acquiring write lock
	if proxyDialerCache != nil && proxyDialerCacheKey == cacheKey {
		return proxyDialerCache, nil
	}

	pd, err := NewProxyDialer(*c)
	if err != nil {
		return nil, err
	}

	proxyDialerCache = pd
	proxyDialerCacheKey = cacheKey
	return pd, nil
}

func (c *Config) DialTLS(target plugins.Target) (net.Conn, error) {
	return c.dialTLS(context.Background(), target)
}

func (c *Config) dialTLS(ctx context.Context, target plugins.Target) (net.Conn, error) {
	config := plugins.ScanTLSConfig(target.Host)

	raw, err := c.dialTCP(ctx, target)
	if err != nil {
		return nil, err
	}
	conn, err := c.handshakeTLS(ctx, raw, target, config)
	if outcome := plugins.ClassifyHandshakeError(err); outcome != plugins.HandshakeRejected && outcome != plugins.HandshakeAbrupt {
		return conn, err
	}
	// Go never offers ML-KEM-1024 by default. It is tried last and alone, so every
	// server that accepts an earlier hello is scanned exactly as before. It also
	// needs a refusal alert from either hello: ports that only hang up are mostly
	// not TLS and get no third connection.
	for _, groups := range [][]tls.CurveID{plugins.ClassicalTLSGroups(), {tls.MLKEM1024}} {
		raw, dialErr := c.dialTCP(ctx, target)
		if dialErr != nil {
			break
		}
		retry := config.Clone()
		retry.CurvePreferences = groups
		conn, retryErr := c.handshakeTLS(ctx, raw, target, retry)
		if retryErr == nil {
			return conn, nil
		}
		if !isTLSHandshakeFailure(err) && isTLSHandshakeFailure(retryErr) {
			err = retryErr
		}
		if plugins.ClassifyHandshakeError(err) != plugins.HandshakeRejected {
			break
		}
	}
	return nil, err
}

func unrecognizedTLSService(target plugins.Target, conn net.Conn) *plugins.Service {
	if conn == nil {
		return nil
	}
	defer conn.Close()
	return unknownTLSService(target, plugins.CheckTLS(conn))
}

func (c *Config) handshakeTLS(ctx context.Context, raw net.Conn, target plugins.Target, config *tls.Config) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.DefaultTimeout)
	defer cancel()
	tlsConn := tls.Client(raw, config)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return c.wrapTLSProbe(tlsConn, target), nil
}

func resolveLocalFallback(ctx context.Context, host string, port uint16, network string, d *net.Dialer) (net.Conn, error) {
	lookupCtx, cancel := ctx, func() {}
	if d.Timeout > 0 { // zero means no limit, as in net.Dialer
		lookupCtx, cancel = context.WithTimeout(ctx, d.Timeout)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("fallback dns resolution failed for %s: %w", host, err)
	}
	var lastErr error
	for _, ip := range addrs {
		addr := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
		conn, err := d.DialContext(ctx, network, addr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (c *Config) DialTCP(target plugins.Target) (net.Conn, error) {
	return c.dialTCP(context.Background(), target)
}

func (c *Config) dialTCP(ctx context.Context, target plugins.Target) (net.Conn, error) {
	ip := target.Address.Addr().String()
	port := target.Address.Port()

	dialHost := ip
	if ip == "0.0.0.0" && target.Host != "" {
		dialHost = target.Host
	}

	if c.Proxy != "" {
		pd, err := c.getProxyDialer()
		if err != nil {
			return nil, err
		}
		return pd.dialTCP(ctx, dialHost, port)
	}

	addr := net.JoinHostPort(dialHost, fmt.Sprintf("%d", port))
	return dialer.DialContext(ctx, "tcp", addr)
}

func (c *Config) DialUDP(target plugins.Target) (net.Conn, error) {
	ip := target.Address.Addr().String()
	port := target.Address.Port()

	dialHost := ip
	if ip == "0.0.0.0" && target.Host != "" {
		dialHost = target.Host
	}

	if c.Proxy != "" {
		// Use cached proxy dialer for performance
		pd, err := c.getProxyDialer()
		if err != nil {
			return nil, err
		}
		return pd.DialUDP(dialHost, port)
	}

	addr := net.JoinHostPort(dialHost, fmt.Sprintf("%d", port))
	return dialer.Dial("udp", addr)
}

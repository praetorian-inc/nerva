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
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"runtime/debug"
	"strings"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// ErrSCTPProxy is returned when an SCTP scan is configured with a proxy, since
// no supported proxy can carry SCTP.
var ErrSCTPProxy = errors.New("SCTP cannot be proxied: remove --proxy or --sctp")

// ResolveTargets expands targets based on the DNSOrder strategy.
// For socks5h:// proxy scheme, always uses proxy-side DNS resolution.
func ResolveTargets(targets []plugins.Target, config Config) []plugins.Target {
	var resolved []plugins.Target

	// Check if proxy uses socks5h:// scheme (proxy-side DNS)
	usesProxySideDNS := false
	if config.Proxy != "" {
		// socks5h:// scheme forces proxy-side DNS resolution
		// strings.HasPrefix is safer than manual slicing
		if strings.HasPrefix(strings.ToLower(config.Proxy), "socks5h://") {
			usesProxySideDNS = true
			if config.Verbose {
				log.Printf("socks5h:// proxy scheme detected: forcing proxy-side DNS resolution\n")
			}
		}
	}

	for _, t := range targets {
		if t.Host == "" || t.Address.Addr() != netip.IPv4Unspecified() {
			resolved = append(resolved, t)
			continue
		}

		// socks5h:// scheme always uses proxy-side DNS
		if usesProxySideDNS {
			if config.Verbose {
				log.Printf("socks5h:// scheme detected: using proxy-side DNS for %s\n", t.Host)
			}
			resolved = append(resolved, t)
			continue
		}

		if config.DNSOrder == "p" || config.DNSOrder == "pl" {
			// Do not resolve yet; pass the 0.0.0.0 target through.
			// The dialer will try the proxy using t.Host.
			resolved = append(resolved, t)
			continue
		}

		// Local resolution ("l" or "lp" or default)
		addrs, err := net.LookupIP(t.Host)
		if err != nil {
			if config.Verbose {
				log.Printf("local dns lookup failed for %s: %v (DNSOrder=%s)\n", t.Host, err, config.DNSOrder)
			}
			if config.DNSOrder == "lp" {
				// Fall back to Proxy resolution by passing the 0.0.0.0 target
				if config.Verbose {
					log.Printf("falling back to proxy-side DNS for %s\n", t.Host)
				}
				resolved = append(resolved, t)
			}
			continue
		}

		// Expand target to one per IP
		for _, ip := range addrs {
			// prefer IPv4
			if ipv4 := ip.To4(); ipv4 != nil {
				ip = ipv4
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				newTarget := plugins.Target{
					Host:    t.Host,
					Address: netip.AddrPortFrom(addr, t.Address.Port()),
				}
				resolved = append(resolved, newTarget)
			}
		}
	}
	return resolved
}

// TODO: integrate SCTP/UDP scan paths with worker pool. Currently sequential because:
// 1. Different return types (*Service vs []*Service) need separate scanFunc adapters
// 2. Different transport semantics (kernel SCTP, connectionless UDP)
// 3. Rarely used at scale — primary parallelism benefit is TCP fingerprinting
// SCTPScan performs SCTP scanning on all targets.
func SCTPScan(ctx context.Context, targets []plugins.Target, config Config) ([]plugins.Service, error) {
	if config.Proxy != "" {
		return nil, ErrSCTPProxy
	}

	var results []plugins.Service
	for _, target := range targets {
		select {
		case <-ctx.Done():
			return results, nil
		default:
		}
		target.Misconfigs = config.Misconfigs
		target.Deep = config.Deep
		result, err := safeScanTarget(target, func() (*plugins.Service, error) {
			return config.SCTPScanTarget(target)
		})
		if err == nil && result != nil {
			results = append(results, *result)
		}
		if config.Verbose && err != nil {
			log.Printf("%s\n", err)
		}
	}
	return results, nil
}

// UDPScan performs UDP scanning on all targets.
func UDPScan(ctx context.Context, targets []plugins.Target, config Config) ([]plugins.Service, error) {
	var results []plugins.Service
	for _, target := range targets {
		select {
		case <-ctx.Done():
			return results, nil
		default:
		}
		target.Misconfigs = config.Misconfigs
		target.Deep = config.Deep
		result, err := safeScanTarget(target, func() (*plugins.Service, error) {
			return config.UDPScanTarget(target)
		})
		if err == nil && result != nil {
			results = append(results, *result)
		}
		if config.Verbose && err != nil {
			log.Printf("%s\n", err)
		}
	}

	return results, nil
}

// safeScanTarget wraps a scan call with panic recovery so that a panicking
// plugin does not crash the entire process during sequential (non-pool) scans.
func safeScanTarget(target plugins.Target, fn func() (*plugins.Service, error)) (result *plugins.Service, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("recovered panic while scanning %s: %v\n%s", target.Address, r, debug.Stack())
			result = nil
			err = fmt.Errorf("panic scanning %s: %v", target.Address, r)
		}
	}()
	return fn()
}

// ScanTargets fingerprints service(s) running given a list of targets.
func ScanTargets(ctx context.Context, targets []plugins.Target, config Config) ([]plugins.Service, error) {
	if err := config.normalizeDepth(); err != nil {
		return nil, err
	}

	if config.SCTP && config.Proxy != "" {
		return nil, ErrSCTPProxy
	}

	targets = ResolveTargets(targets, config)

	if config.SCTP {
		return SCTPScan(ctx, targets, config)
	}
	if config.UDP {
		return UDPScan(ctx, targets, config)
	}

	pool := NewScanPool(config)
	config.probeRateLimiter = pool.rateLimiter
	if config.OnProgress != nil {
		pool.WithProgress(config.OnProgress)
	}
	fn := func(target plugins.Target) ([]plugins.Service, error) {
		results, err := config.SimpleScanTarget(target)
		if err != nil {
			return nil, err
		}
		services := make([]plugins.Service, 0, len(results))
		for _, r := range results {
			if r != nil {
				services = append(services, *r)
			}
		}
		return services, nil
	}
	return pool.Run(ctx, targets, fn)
}

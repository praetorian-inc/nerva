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
	"fmt"
	"net"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// protocolOnlyScanTarget identifies the transport/base protocol (TLS, HTTP,
// HTTPS, SSH, FTP, SMTP, SMTPS, MySQL, Telnet) without running product plugins.
func (c *Config) protocolOnlyScanTarget(target plugins.Target) ([]*plugins.Service, error) {
	tlsConn, tlsErr := c.DialTLS(target)
	if tlsErr == nil {
		defer tlsConn.Close()
		svc := c.identifyProtocolOnConn(target, tlsConn, true)
		return []*plugins.Service{svc}, nil
	}
	if isTLSHandshakeFailure(tlsErr) {
		return nil, nil
	}

	conn, err := c.DialTCP(target)
	if err != nil {
		return nil, fmt.Errorf("unable to connect, err = %w", err)
	}
	defer conn.Close()

	svc := c.identifyProtocolOnConn(target, conn, false)
	if svc == nil {
		return nil, nil
	}
	return []*plugins.Service{svc}, nil
}

func (c *Config) identifyProtocolOnConn(target plugins.Target, conn net.Conn, isTLS bool) *plugins.Service {
	banner, _ := ReadBanner(conn, 0)
	family := ClassifyBanner(banner)
	if proto := protocolFromFamily(family, isTLS); proto != "" {
		return newProtocolOnlyService(target, proto, isTLS)
	}

	// Only probe HTTP directly when ReadBanner consumed no bytes; otherwise the
	// stream is mid-banner so we avoid misinterpreting partial data.
	if len(banner) == 0 && c.probeHTTP(conn, target) {
		proto := plugins.ProtoHTTP
		if isTLS {
			proto = plugins.ProtoHTTPS
		}
		return newProtocolOnlyService(target, proto, isTLS)
	}

	if isTLS {
		return plugins.CreateServiceFrom(target, nil, true, "", plugins.TCP)
	}
	return nil
}

func protocolFromFamily(family ProtocolFamily, isTLS bool) string {
	switch family {
	case ProtocolFamilyHTTP:
		if isTLS {
			return plugins.ProtoHTTPS
		}
		return plugins.ProtoHTTP
	case ProtocolFamilySSH:
		return plugins.ProtoSSH
	case ProtocolFamilyFTP:
		return plugins.ProtoFTP
	case ProtocolFamilySMTP:
		if isTLS {
			return plugins.ProtoSMTPS
		}
		return plugins.ProtoSMTP
	case ProtocolFamilyMySQL:
		return plugins.ProtoMySQL
	case ProtocolFamilyTelnet:
		return plugins.ProtoTelnet
	default:
		return ""
	}
}

func newProtocolOnlyService(target plugins.Target, proto string, isTLS bool) *plugins.Service {
	svc := plugins.CreateServiceFrom(target, nil, isTLS, "", plugins.TCP)
	svc.Protocol = proto
	svc.BaseProtocol = proto
	return svc
}

func (c *Config) probeHTTP(conn net.Conn, target plugins.Target) bool {
	timeout := c.DefaultTimeout
	if timeout <= 0 {
		timeout = dialer.Timeout
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return false
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	host := target.Host
	if host == "" {
		addr := target.Address.Addr()
		if addr.Is6() {
			host = "[" + addr.String() + "]"
		} else {
			host = addr.String()
		}
	}
	req := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	if _, err := conn.Write([]byte(req)); err != nil {
		return false
	}

	buf := make([]byte, 16)
	n, _ := conn.Read(buf)
	return n >= 5 && bytes.HasPrefix(buf[:n], []byte("HTTP/"))
}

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

package fgfm

import (
	"crypto/tls"
	"net"
	"slices"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const (
	fgfmPort        = 541
	fortiManagerCPE = "cpe:2.3:a:fortinet:fortimanager:*:*:*:*:*:*:*:*"
)

type FGFMPlugin struct{}

func init() {
	plugins.RegisterPlugin(&FGFMPlugin{})
}

func (p *FGFMPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	if !p.PortPriority(target.Address.Port()) {
		return nil, nil
	}

	unwrapped := conn
	if wrapper, ok := conn.(interface{ Unwrap() net.Conn }); ok {
		unwrapped = wrapper.Unwrap()
	}
	tlsConn, ok := unwrapped.(*tls.Conn)
	if !ok {
		return nil, nil
	}

	peerCertificates := tlsConn.ConnectionState().PeerCertificates
	if len(peerCertificates) == 0 {
		return nil, nil
	}

	subject := peerCertificates[0].Subject
	if !slices.Contains(subject.Organization, "Fortinet") || !slices.Contains(subject.OrganizationalUnit, "FortiManager") {
		return nil, nil
	}

	service := plugins.CreateServiceFrom(target, plugins.ServiceFGFM{
		Product:     "FortiManager",
		CertSubject: subject.CommonName,
		CPEs:        []string{fortiManagerCPE},
	}, true, "", plugins.TCPTLS)
	if target.Misconfigs {
		service.SecurityFindings = plugins.CheckTLS(conn)
	}
	return service, nil
}

func (p *FGFMPlugin) PortPriority(port uint16) bool {
	return port == fgfmPort
}

func (p *FGFMPlugin) Name() string {
	return plugins.ProtoFGFM
}

func (p *FGFMPlugin) Type() plugins.Protocol {
	return plugins.TCPTLS
}

func (p *FGFMPlugin) Priority() int {
	return 175
}

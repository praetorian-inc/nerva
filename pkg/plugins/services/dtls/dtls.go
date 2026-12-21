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

package dtls

import (
	"crypto/tls"
	"net"
	"slices"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const dtlsPriority = 2101

var dtlsPorts = []uint16{443, 4433, 5684, 5349, 5061, 6514, 3391}

type Plugin struct{}

func init() {
	plugins.RegisterPlugin(&Plugin{})
}

func (p *Plugin) Type() plugins.Protocol {
	return plugins.UDP
}

func (p *Plugin) Priority() int {
	return dtlsPriority
}

func (p *Plugin) PortPriority(port uint16) bool {
	return slices.Contains(dtlsPorts, port)
}

func (p *Plugin) Name() string {
	return "dtls"
}

func (p *Plugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	if !target.Misconfigs {
		reply := exchange(conn, timeout, newClientHello(anyVersionOffer(), target.Host, 0))
		if !reply.hello {
			return nil, nil
		}
		return dtlsService(target, reply, nil), nil
	}

	pqcHello := newClientHello(pqcOnlyOffer(), target.Host, 0)
	pqc := exchange(conn, timeout, pqcHello)
	if pqc.hello {
		if pqc.version != versionDTLS13 {
			return dtlsService(target, pqc, noPQCFindings(pqc)), nil
		}
		return dtlsService(target, pqc, nil), nil
	}

	reply := exchange(conn, timeout, newClientHello(anyVersionOffer(), target.Host, pqcHello.recordSeq+1))
	if !reply.hello {
		return nil, nil
	}
	return dtlsService(target, reply, keyExchangeFindings(pqc, reply)), nil
}

func keyExchangeFindings(pqc, reply serverReply) []plugins.SecurityFinding {
	if reply.version != versionDTLS13 {
		return noPQCFindings(reply)
	}
	classicalGroup := reply.group != 0 && !plugins.IsPQCHybridGroup(reply.group)
	hybridsRejected := pqc.alerted && plugins.IsPQCRejectionAlert(pqc.alert)
	if classicalGroup && hybridsRejected {
		return noPQCFindings(reply)
	}
	return nil
}

func noPQCFindings(reply serverReply) []plugins.SecurityFinding {
	return plugins.NoPQCFindings(dtlsVersionName(reply.version), reply.version == versionDTLS13, reply.group)
}

func dtlsService(target plugins.Target, reply serverReply, findings []plugins.SecurityFinding) *plugins.Service {
	version := dtlsVersionName(reply.version)
	metadata := plugins.ServiceDTLS{Version: version, CipherSuite: tls.CipherSuiteName(reply.cipherSuite)}
	service := plugins.CreateServiceFrom(target, metadata, true, version, plugins.UDP)
	service.SecurityFindings = findings
	return service
}

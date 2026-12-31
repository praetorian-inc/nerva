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

// Package dtls detects DTLS 1.0, 1.2 and 1.3 services from the server's answer
// to a ClientHello. No handshake is completed and no key is generated.
package dtls

import (
	"errors"
	"net"
	"slices"
	"time"

	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/dtls/v4/pkg/protocol/alert"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const (
	dtlsPriority = 2101                   // Runs after the generic QUIC plugin, which shares port 443.
	reopenTime   = 100 * time.Millisecond // For servers that reopen their socket after each client.
)

// HTTPS VPNs, the s_server default, CoAPS, TURNS, SIPS, syslog and RD Gateway.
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
	return plugins.ProtoDTLS
}

func (p *Plugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	answer, err := ask(conn, timeout, target, anyVersionOffer())
	if err != nil {
		if !answer.speaksDTLS() {
			return nil, nil
		}
		// A server with only a PSK may refuse the first offer or go silent on it.
		if answer, err = askAgain(timeout, target, pskOffer()); err != nil {
			return plugins.CreateServiceFrom(target, plugins.ServiceDTLS{}, true, "", plugins.UDP), nil
		}
	}

	selected := answer.selected
	metadata := plugins.ServiceDTLS{
		Version:     versionNames[selected.version],
		CipherSuite: cipherSuiteName(selected.cipherSuite),
	}
	service := plugins.CreateServiceFrom(target, metadata, true, "", plugins.UDP)
	if target.Misconfigs {
		service.SecurityFindings = keyExchangeFindings(timeout, target, selected)
	}
	return service, nil
}

// ask makes one offer on conn. The returned exchange holds what the server selects.
func ask(conn net.Conn, timeout time.Duration, target plugins.Target, o offer) (*exchange, error) {
	e := newExchange(conn, timeout, o, target.Host)
	defer e.close()
	err := e.negotiate()
	if err == nil && target.Misconfigs && e.selected.version != protocol.Version1_3 && !e.selected.downgraded {
		e.selected.group = e.keyExchangeGroup()
	}
	return e, err
}

// askAgain makes another offer on a new connection. On the first one, a late or
// repeated answer to the first offer could be taken for the answer to this one.
func askAgain(timeout time.Duration, target plugins.Target, o offer) (*exchange, error) {
	time.Sleep(reopenTime)
	conn, err := target.FollowupUDP(target.Address.String(), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return ask(conn, timeout, target, o)
}

func keyExchangeFindings(timeout time.Duration, target plugins.Target, selected selection) []plugins.SecurityFinding {
	if selected.downgraded {
		return nil
	}
	dtls13 := selected.version == protocol.Version1_3
	if dtls13 && (selected.group == 0 || plugins.IsPQCGroup(selected.group) || !refusesPQC(timeout, target)) {
		return nil
	}
	return plugins.NoPQCFindings(versionNames[selected.version], dtls13, selected.group)
}

// refusesPQC reports whether the server refuses an offer of only the probed
// ML-KEM groups. An alert after a repeated hello may only refuse the repetition,
// so the offer is then made once more.
func refusesPQC(timeout time.Duration, target plugins.Target) bool {
	for range 2 {
		answer, err := askAgain(timeout, target, pqcOnlyOffer())
		var fatal *alert.Alert
		if !errors.As(err, &fatal) || !isRefusal(fatal.Description) {
			return false
		}
		if !answer.repeated {
			return true
		}
	}
	return false
}

func isRefusal(desc alert.Description) bool {
	return desc == alert.ProtocolVersion || plugins.IsPQCRejectionAlert(uint8(desc))
}

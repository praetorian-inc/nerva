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

// Package epmd implements detection of the Erlang Port Mapper Daemon (EPMD),
// which listens on TCP port 4369 and maps Erlang node names to their
// distribution ports. The plugin sends a NAMES_REQ and parses the response
// to extract registered node names and ports.
package epmd

import (
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	utils "github.com/praetorian-inc/nerva/pkg/plugins/pluginutils"
)

type EPMDPlugin struct{}

const EPMD = "epmd"

// EPMD wire protocol constants.
// NAMES_REQ is a 3-byte message: 2-byte big-endian length (1) + command byte 0x6e ('n').
// The response starts with a 4-byte big-endian EPMD port, followed by ASCII
// lines of "name <name> at port <port>\n".
var namesReq = []byte{0x00, 0x01, 0x6e}

var nodeLineRegex = regexp.MustCompile(`^name\s+(\S+)\s+at\s+port\s+(\d+)$`)

func checkEPMDResponse(data []byte) ([]plugins.EPMDNodeRecord, error) {
	if len(data) < 4 {
		return nil, &utils.InvalidResponseErrorInfo{
			Service: EPMD,
			Info:    "response too short",
		}
	}

	// First 4 bytes are the EPMD listening port (big-endian uint32).
	epmdPort := binary.BigEndian.Uint32(data[:4])
	if epmdPort == 0 || epmdPort > 65535 {
		return nil, &utils.InvalidResponseErrorInfo{
			Service: EPMD,
			Info:    fmt.Sprintf("invalid EPMD port: %d", epmdPort),
		}
	}

	body := string(data[4:])
	if body == "" {
		return []plugins.EPMDNodeRecord{}, nil
	}

	return parseNodeLines(body), nil
}

func parseNodeLines(body string) []plugins.EPMDNodeRecord {
	var nodes []plugins.EPMDNodeRecord
	start := 0
	for i := 0; i < len(body); i++ {
		if body[i] == '\n' {
			line := body[start:i]
			start = i + 1
			matches := nodeLineRegex.FindStringSubmatch(line)
			if matches == nil {
				continue
			}
			port, err := strconv.Atoi(matches[2])
			if err != nil {
				continue
			}
			nodes = append(nodes, plugins.EPMDNodeRecord{
				Name: matches[1],
				Port: port,
			})
		}
	}
	// Handle last line without trailing newline.
	if start < len(body) {
		line := body[start:]
		matches := nodeLineRegex.FindStringSubmatch(line)
		if matches != nil {
			if port, err := strconv.Atoi(matches[2]); err == nil {
				nodes = append(nodes, plugins.EPMDNodeRecord{
					Name: matches[1],
					Port: port,
				})
			}
		}
	}
	return nodes
}

func buildErlangOTPCPE() string {
	return "cpe:2.3:a:erlang:otp:*:*:*:*:*:*:*:*"
}

func init() {
	plugins.RegisterPlugin(&EPMDPlugin{})
}

func (p *EPMDPlugin) PortPriority(port uint16) bool {
	return port == 4369
}

func (p *EPMDPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	return DetectEPMD(conn, target, timeout)
}

func DetectEPMD(conn net.Conn, target plugins.Target, timeout time.Duration) (*plugins.Service, error) {
	response, err := utils.SendRecv(conn, namesReq, timeout)
	if err != nil {
		return nil, err
	}
	if len(response) == 0 {
		return nil, nil
	}

	nodes, err := checkEPMDResponse(response)
	if err != nil {
		return nil, nil
	}

	cpe := buildErlangOTPCPE()
	payload := plugins.ServiceEPMD{
		CPEs:  []string{cpe},
		Nodes: nodes,
	}

	service := plugins.CreateServiceFrom(target, payload, false, "", plugins.TCP)

	if target.Misconfigs && len(nodes) > 0 {
		service.SecurityFindings = append(service.SecurityFindings, plugins.SecurityFinding{
			ID:          "epmd-nodes-exposed",
			Severity:    plugins.SeverityLow,
			Description: "EPMD exposes registered Erlang node names and distribution ports",
			Evidence:    fmt.Sprintf("%d registered node(s)", len(nodes)),
		})
	}

	return service, nil
}

func (p *EPMDPlugin) Name() string {
	return EPMD
}

func (p *EPMDPlugin) Type() plugins.Protocol {
	return plugins.TCP
}

func (p *EPMDPlugin) Priority() int {
	return 100
}

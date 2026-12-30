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
	"strconv"
	"strings"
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

const nodeLinePrefix = "name "
const nodeLinePortSep = " at port "

func checkEPMDResponse(data []byte, dialedPort uint16) ([]plugins.EPMDNodeRecord, error) {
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

	body := strings.TrimSpace(string(data[4:]))
	if body == "" {
		// Empty body (no registered nodes) — require the reported port
		// to match the dialed port or the default 4369 to avoid false positives
		// on other binary protocols whose first 4 bytes happen to be valid.
		if epmdPort != uint32(dialedPort) && epmdPort != 4369 {
			return nil, &utils.InvalidResponseErrorInfo{
				Service: EPMD,
				Info:    fmt.Sprintf("empty body: reported port %d does not match dialed port %d", epmdPort, dialedPort),
			}
		}
		return []plugins.EPMDNodeRecord{}, nil
	}

	nodes, err := parseNodeLines(body)
	if err != nil {
		return nil, err
	}
	return nodes, nil
}

func parseNodeLines(body string) ([]plugins.EPMDNodeRecord, error) {
	lines := strings.Split(body, "\n")
	var nodes []plugins.EPMDNodeRecord
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, nodeLinePrefix) {
			return nil, &utils.InvalidResponseErrorInfo{
				Service: EPMD,
				Info:    fmt.Sprintf("unexpected line in EPMD response: %q", truncate(line, 80)),
			}
		}
		rest := line[len(nodeLinePrefix):]
		sepIdx := strings.LastIndex(rest, nodeLinePortSep)
		if sepIdx < 0 {
			return nil, &utils.InvalidResponseErrorInfo{
				Service: EPMD,
				Info:    fmt.Sprintf("unexpected line in EPMD response: %q", truncate(line, 80)),
			}
		}
		name := rest[:sepIdx]
		portStr := rest[sepIdx+len(nodeLinePortSep):]
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, &utils.InvalidResponseErrorInfo{
				Service: EPMD,
				Info:    fmt.Sprintf("invalid node port: %s", portStr),
			}
		}
		runes := []rune(name)
		if len(runes) > 256 {
			name = string(runes[:256])
		}
		nodes = append(nodes, plugins.EPMDNodeRecord{
			Name: name,
			Port: port,
		})
	}
	if len(nodes) == 0 {
		return nil, &utils.InvalidResponseErrorInfo{
			Service: EPMD,
			Info:    "body present but no valid node lines",
		}
	}
	return nodes, nil
}

func truncate(s string, maxLen int) string {
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

func buildErlangOTPCPE() string {
	return `cpe:2.3:a:erlang:erlang\/otp:*:*:*:*:*:*:*:*`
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

const maxEPMDResponseSize = 32768

func DetectEPMD(conn net.Conn, target plugins.Target, timeout time.Duration) (*plugins.Service, error) {
	if err := utils.Send(conn, namesReq, timeout); err != nil {
		return nil, err
	}

	// Read under one overall deadline (the scan timeout). EPMD closes the
	// connection after sending all node lines, so reads finish at EOF.
	// A per-read deadline (500ms) catches non-EPMD services that keep the
	// connection open but stop sending after the first chunk.
	overallDeadline := time.Now().Add(timeout)
	perRead := 500 * time.Millisecond

	var response []byte
	buf := make([]byte, 4096)
	for len(response) < maxEPMDResponseSize {
		readDeadline := time.Now().Add(perRead)
		if readDeadline.After(overallDeadline) {
			readDeadline = overallDeadline
		}
		_ = conn.SetReadDeadline(readDeadline)
		n, err := conn.Read(buf)
		if n > 0 {
			response = append(response, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	if len(response) == 0 {
		return nil, nil
	}

	nodes, err := checkEPMDResponse(response, target.Address.Port())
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

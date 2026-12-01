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

package snmp

import (
	"bytes"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/praetorian-inc/nerva/pkg/plugins"
	utils "github.com/praetorian-inc/nerva/pkg/plugins/pluginutils"
)

const SNMP = "SNMP"

type SNMPPlugin struct{}

func init() {
	plugins.RegisterPlugin(&SNMPPlugin{})
}

func (f *SNMPPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	InitialConnectionPackage := []byte{
		0x30, 0x29, // package length
		0x02, 0x01, 0x00, // Version: 1
		0x04, 0x06, // Community
		0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, // method: "public"
		0xa0, // PDU type: GET
		0x1c,
		0x02, 0x04, 0xff, 0xff, 0xff, 0xff, // Request ID: -1
		0x02, 0x01, 0x00, // Error status: no error
		0x02, 0x01, 0x00, // Error index
		0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, // Object ID
		0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
	}
	response, err := utils.SendRecv(conn, InitialConnectionPackage, timeout)
	if err != nil {
		return nil, err
	}
	if len(response) == 0 {
		return nil, nil
	}

	description, ok := parseDescription(response)
	if ok {
		service := plugins.CreateServiceFrom(target, plugins.ServiceSNMP{Description: description}, false, description, plugins.UDP)
		if target.Misconfigs {
			service.SecurityFindings = []plugins.SecurityFinding{{
				ID:          "snmp-default-community",
				Severity:    plugins.SeverityHigh,
				Description: "SNMP service responds to default 'public' community string",
				Evidence:    "community_string=public",
			}}
			if finding := checkSNMPEOL(service.Version); finding != nil {
				service.SecurityFindings = append(service.SecurityFindings, *finding)
			}
		}
		return service, nil
	}
	return nil, nil
}

type eolEntry struct {
	name     string
	severity plugins.Severity
}

var snmpESXIEOLMap = map[string]eolEntry{
	"5.5": {"VMware ESXi 5.5", plugins.SeverityLow},
}

var esxiSysDescrRe = regexp.MustCompile(`VMware ESXi ([0-9.]+)`)

// checkSNMPEOL maps an SNMP sysDescr string to a SecurityFinding if it discloses
// an end-of-life VMware ESXi version. ID is snmp-eol, not esxi-eol.
func checkSNMPEOL(sysDescr string) *plugins.SecurityFinding {
	m := esxiSysDescrRe.FindStringSubmatch(sysDescr)
	if len(m) < 2 {
		return nil
	}
	parts := strings.SplitN(m[1], ".", 3)
	if len(parts) < 2 {
		return nil
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return nil
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil
	}
	entry, ok := snmpESXIEOLMap[fmt.Sprintf("%d.%d", major, minor)]
	if !ok {
		return nil
	}
	return &plugins.SecurityFinding{
		ID:          "snmp-eol",
		Severity:    entry.severity,
		Description: fmt.Sprintf("SNMP sysDescr discloses end-of-life product: %s", entry.name),
		Evidence:    sysDescr,
	}
}

// SNMP uses BER, not the stricter DER accepted by encoding/asn1. Decode with
// the BER library, then validate the response to our public-community sysDescr GET.
func parseDescription(response []byte) (string, bool) {
	if len(response) > 65535 {
		return "", false
	}
	reader := bytes.NewReader(response)
	message, err := ber.ReadPacket(reader)
	if err != nil || reader.Len() != 0 || !isSequence(message) || len(message.Children) != 3 {
		return "", false
	}
	version, community, pdu := message.Children[0], message.Children[1], message.Children[2]
	if !integerEquals(version, 0) || !isPrimitive(community, ber.TagOctetString) || string(community.ByteValue) != "public" {
		return "", false
	}
	if pdu.ClassType != ber.ClassContext || pdu.TagType != ber.TypeConstructed || pdu.Tag != 2 || len(pdu.Children) != 4 {
		return "", false
	}
	if !integerEquals(pdu.Children[0], -1) || !integerEquals(pdu.Children[1], 0) || !integerEquals(pdu.Children[2], 0) || !isSequence(pdu.Children[3]) {
		return "", false
	}
	for _, binding := range pdu.Children[3].Children {
		if !isSequence(binding) || len(binding.Children) != 2 {
			return "", false
		}
		oid, value := binding.Children[0], binding.Children[1]
		if isPrimitive(oid, ber.TagObjectIdentifier) && oid.Value == "1.3.6.1.2.1.1.1.0" && isPrimitive(value, ber.TagOctetString) {
			return string(value.ByteValue), true
		}
	}
	return "", false
}

func isSequence(packet *ber.Packet) bool {
	return packet.ClassType == ber.ClassUniversal && packet.TagType == ber.TypeConstructed && packet.Tag == ber.TagSequence
}

func isPrimitive(packet *ber.Packet, tag ber.Tag) bool {
	return packet.ClassType == ber.ClassUniversal && packet.TagType == ber.TypePrimitive && packet.Tag == tag
}

func integerEquals(packet *ber.Packet, expected int64) bool {
	if !isPrimitive(packet, ber.TagInteger) || len(packet.ByteValue) == 0 {
		return false
	}
	value, err := ber.ParseInt64(packet.ByteValue)
	return err == nil && value == expected
}

func (f *SNMPPlugin) Name() string {
	return SNMP
}
func (f *SNMPPlugin) PortPriority(i uint16) bool {
	return i == 161
}

func (f *SNMPPlugin) Type() plugins.Protocol {
	return plugins.UDP
}

func (f *SNMPPlugin) Priority() int {
	return 81
}

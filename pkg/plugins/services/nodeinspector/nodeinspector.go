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

/*
Package nodeinspector detects the Node.js inspector (debugger) endpoint and
reports the Node.js runtime version behind it.

Node.js exposes the V8 Inspector Protocol under --inspect; --inspect=0.0.0.0
is what makes it visible to a scan. This plugin issues exactly one request,
GET /json/version, which answers:

	{"Browser": "node.js/v24.24.0", "Protocol-Version": "1.1"}

Detection requires all three of HTTP 200, a case-insensitive "node.js/"
Browser prefix, and a Protocol-Version matching inspectorProtocolVersionRegex.
Anything weaker mis-attributes an unrelated JSON service bound to 9229 (AC4).

# Where This Plugin Actually Runs (9229 Only)

This plugin is the sole claimant of PortPriority(9229), so it runs first
there - and off 9229 it is effectively unreachable. That is counter-intuitive,
because every TCP plugin is offered every open port in the fallback pass
(pkg/scan/simple_scan.go). But that pass is ordered by Priority() ASCENDING
and returns on the first non-nil service: HTTPPlugin.Priority() is 0 against
this plugin's 100, and HTTPPlugin.Run returns a service for ANY HTTP response,
so HTTPPlugin claims the target first. Offered is not reached. An inspector on
a non-default port is therefore not detected at all; widening that would mean
a negative Priority here, a tree-wide lever outside LAB-9094's scope.

No second request is issued (the inspector speaks HTTP/1.0 and closes), and no
websocket is followed - "webSocketDebuggerUrl" and "devtoolsFrontendUrl" are
attacker-controlled URLs, so following either would be an SSRF primitive. No
SecurityFinding or AnonymousAccess is emitted: an exposed inspector is remote
code execution, but ENG-10746 owns that risk and AC1 forbids a second one.

The CPE carries "*" when the inspector is confirmed but the version string
fails validation: product known, version not.
*/
package nodeinspector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const NODEINSPECTOR = plugins.ProtoNodeInspector

// maxResponseSize is the nerva house bound, shared by 16 other body-reading
// plugins. It bounds the READ, not peak memory: io.ReadAll over a LimitReader
// materialises up to 10 MiB (slice growth transiently more) and
// json.Unmarshal then allocates a comparable Browser string, for a response
// whose useful size is ~60 bytes. That ceiling is attacker-influenced.
//
// This is an open trade-off, not a settled question. A tighter cap WOULD bound
// memory; it would also deviate from the house convention and silently drop
// oversized responses. What is settled is only that the exposure is memory and
// not payload contents: both values that reach the payload are separately
// bounded, by plugins.NormalizeNodeJSVersion and inspectorProtocolVersionRegex.
const maxResponseSize = int64(10 * 1024 * 1024)

// browserPrefix separates a Node.js inspector from Chrome DevTools, which
// reports "Chrome/127.0.0.0" (LAB-9094 AC4).
const browserPrefix = "node.js/"

// inspectorProtocolVersionRegex validates the wire protocol revision ("1.1").
// Each component is bounded because a passing value is stored verbatim in
// ServiceNodeInspector.ProtocolVersion and so reaches the scan payload.
var inspectorProtocolVersionRegex = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}$`)

// inspectorVersionResponse is the subset of GET /json/version we read.
type inspectorVersionResponse struct {
	Browser         string `json:"Browser"`
	ProtocolVersion string `json:"Protocol-Version"`
}

type NodeInspectorPlugin struct{}

func init() {
	plugins.RegisterPlugin(&NodeInspectorPlugin{})
}

// parseInspectorVersion extracts the version and protocol revision from a
// /json/version body; it is pure. The two fields are parsed independently, so
// a detected inspector with an unparseable version yields ("",
// protocolVersion, true): product known, version unknown. ("", "", true)
// needs BOTH to fail. The first form is the one that matters downstream:
// ("", "1.1", true) passes Run's protocolVersion != "" gate and reaches
// plugins.NodeJSCPE(""), which is the unversioned wildcard CPE.
func parseInspectorVersion(body []byte) (version string, protocolVersion string, detected bool) {
	var parsed inspectorVersionResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", "", false
	}

	// Prefix test without lower-casing a field that may be arbitrarily large.
	if len(parsed.Browser) < len(browserPrefix) ||
		!strings.EqualFold(parsed.Browser[:len(browserPrefix)], browserPrefix) {
		return "", "", false
	}

	version = plugins.NormalizeNodeJSVersion(parsed.Browser[len(browserPrefix):])
	if inspectorProtocolVersionRegex.MatchString(parsed.ProtocolVersion) {
		protocolVersion = parsed.ProtocolVersion
	}
	return version, protocolVersion, true
}

func (p *NodeInspectorPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	// The URL host is conn.RemoteAddr(), an "IP:port" literal, so Go derives an
	// IP-literal Host and req.Host is never assigned. That is load-bearing:
	// Node's DNS-rebinding guard (CVE-2018-7160) answers 400 and closes the
	// socket for any Host that is a DNS name other than "localhost", so
	// copying the target's hostname the way milvus_metrics.go does would make
	// detection silently disappear for every named target (LAB-9094 D3).
	// Leaving it unassigned is the deviation, not the default: 31 other files
	// under pkg/plugins assign req.Host, services/http/http.go included - and
	// docker.go formats the Host into a hand-written request string instead,
	// so do not go looking for a req.Host there.
	versionURL := fmt.Sprintf("http://%s/json/version", conn.RemoteAddr().String())
	req, err := http.NewRequest(http.MethodGet, versionURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	// Pin the client to the connection the scan engine already opened.
	client := http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return conn, nil
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return nil, err
	}

	// Conjunctive marker: 200 above AND a node.js/ prefix AND a
	// Protocol-Version that passed inspectorProtocolVersionRegex.
	version, protocolVersion, detected := parseInspectorVersion(body)
	if !detected || protocolVersion == "" {
		return nil, nil
	}

	// No SecurityFindings, no AnonymousAccess (AC1); Browser is never stored.
	payload := plugins.ServiceNodeInspector{
		ProtocolVersion: protocolVersion,
		CPEs:            []string{plugins.NodeJSCPE(version)},
	}

	return plugins.CreateHTTPServiceFrom(target, payload, false, version, plugins.TCP), nil
}

func (p *NodeInspectorPlugin) PortPriority(port uint16) bool {
	return port == 9229
}

func (p *NodeInspectorPlugin) Name() string {
	return NODEINSPECTOR
}

func (p *NodeInspectorPlugin) Type() plugins.Protocol {
	return plugins.TCP
}

func (p *NodeInspectorPlugin) Priority() int {
	return 100
}

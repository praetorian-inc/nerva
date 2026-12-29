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
reports the exact Node.js runtime version behind it.

# What We Detect

Node.js exposes the V8 Inspector Protocol when started with --inspect or
--inspect-brk. The default bind is 127.0.0.1:9229; --inspect=0.0.0.0:9229
exposes it on every interface, which is how it ends up visible to a scan.

The inspector serves a small unauthenticated HTTP/1.0 metadata API. This
plugin issues exactly one request, GET /json/version, and reads the
"Browser" field. Measured against node v24.24.0:

	HTTP/1.0 200 OK
	Content-Type: application/json; charset=UTF-8

	{
	  "Browser": "node.js/v24.24.0",
	  "Protocol-Version": "1.1"
	}

Detection requires all three of: HTTP 200, a "Browser" value with a
case-insensitive "node.js/" prefix, and a "Protocol-Version" matching
inspectorProtocolVersionRe - a dotted pair of 1-4 digit numbers, not merely
any non-empty string (see that regex below).

# Where This Plugin Actually Runs (9229 Only)

The strict conjunctive marker matters because of where the plugin runs, which
is not what a reading of the plugin interface alone suggests.

Port 9229 is NOT in commonHTTPPorts (services/http/http.go), so HTTPPlugin
does not claim 9229 in the port-priority phase. Measured by asking every
registered plugin directly - all 238 of them across TCP, TCPTLS, UDP and
SCTP - this plugin is the SOLE claimant of PortPriority(9229), so it runs
first there. That is exactly where the marker earns its keep: it is what
separates a real Node inspector from Chrome DevTools or any other JSON
service bound to 9229, whether by accident or deliberately (LAB-9094 AC4).

Off 9229 the plugin is effectively unreachable. Every TCP plugin is literally
offered every open port in the fallback pass - that loop applies no port test
(pkg/scan/simple_scan.go) - but it is ordered by Priority() ASCENDING and
returns on the first non-nil service. HTTPPlugin.Priority() is 0 against this
plugin's 100, and HTTPPlugin.Run returns a service for ANY HTTP response (its
only nil result is a request-construction failure). So on any non-9229
HTTP-speaking port, HTTPPlugin claims the target before nodeinspector is
reached. Offered is not the same as reached.

LIMITATION, stated plainly: an inspector on a non-default port is not
detected at all. The common case is still covered, because
"node --inspect=0.0.0.0" defaults to port 9229. Fixing this for real would
mean giving this plugin a negative Priority so it runs ahead of HTTPPlugin on
every port - a tree-wide lever well outside LAB-9094's scope. Do not change
PortPriority or Priority here expecting to widen coverage.

# Host Header / DNS Rebinding Guard

Node's inspector refuses any request whose Host header is a DNS name: it
answers 400 Bad Request and closes the socket. Only an IP literal or the
exact name "localhost" is accepted. The probe URL is therefore built from
conn.RemoteAddr() (an "IP:port" string) and the request's Host field is
never assigned, so Go derives an IP-literal Host from the URL. Do not
"fix" this by copying the scan target's hostname onto the request - that
reintroduces the 400 and the detection silently disappears for any named
target. Two plugins in the tree do send the target hostname: milvus_metrics.go
assigns "req.Host = target.Host" on an http.Request, while docker.go builds
no http.Request at all and formats the Host header into a hand-written
request string. Same practice, two different mechanisms - do not go looking
for "req.Host" in docker.go.

# What We Do NOT Do

  - No second request. Only GET /json/version is issued, on the connection
    handed to Run. Any further probe would need target.FollowupTCP, because
    the inspector speaks HTTP/1.0 and closes the connection per response.
  - No websocket. "webSocketDebuggerUrl" and "devtoolsFrontendUrl" in the
    /json and /json/list responses are attacker-controlled URLs; following
    either would be an SSRF primitive. They are never requested or stored.
  - No SecurityFinding and no AnonymousAccess. An exposed inspector is
    remote code execution, but ENG-10746 owns that risk and emits the
    finding; a second nerva-emitted finding here would duplicate it.
    LAB-9094 AC1 forbids it.

# CPE

cpe:2.3:a:nodejs:node.js:{version}:*:*:*:*:*:*:*

"*" is substituted for the version when the inspector is confirmed but the
version string fails validation - the product is known, the version is not.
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

// maxResponseSize caps the /json/version body read. The value matches the
// nerva house bound: 16 other service plugins that read an HTTP body
// (oracleebs, peoplesoft, oracleouaf, oraclejdesiebel and others) declare
// the same constant under the same name, so a reader who knows one knows
// this one.
//
// It is deliberately far larger than any real response: /json/version is a
// fixed two-field JSON document under 200 bytes. A tighter bound was
// considered and rejected. It would buy no safety, because both values that
// can reach the scan payload are already bounded independently
// (plugins.NodeJSVersionMaxLen for the version, inspectorProtocolVersionRe
// for the protocol revision), and a tighter cap would silently convert an
// oversized response from "detected" to "not detected". This cap bounds the
// transient read allocation, nothing more.
const maxResponseSize = int64(10 * 1024 * 1024)

// browserPrefix is the case-insensitive marker that identifies the Browser
// field of a Node.js inspector as opposed to a Chrome DevTools endpoint,
// which reports "Chrome/127.0.0.0" (LAB-9094 AC4).
const browserPrefix = "node.js/"

// inspectorProtocolVersionRe validates the inspector wire protocol revision
// ("1.1" as measured). Anything else is dropped from the payload.
//
// Each component is bounded to four digits. The value that passes here is
// stored verbatim in ServiceNodeInspector.ProtocolVersion and so reaches the
// scan payload; an unbounded digit run would let a hostile server push a
// response-sized run of digits into it.
var inspectorProtocolVersionRe = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}$`)

// inspectorVersionResponse is the subset of GET /json/version we read.
type inspectorVersionResponse struct {
	Browser         string `json:"Browser"`
	ProtocolVersion string `json:"Protocol-Version"`
}

type NodeInspectorPlugin struct{}

func init() {
	plugins.RegisterPlugin(&NodeInspectorPlugin{})
}

// parseInspectorVersion extracts the Node.js runtime version and the
// inspector protocol revision from a GET /json/version body. It is pure: no
// I/O, no network, no global state.
//
// detected reports whether the body belongs to a Node.js inspector at all.
// A detected inspector with an unparseable version yields ("", "", true) -
// product known, version unknown.
func parseInspectorVersion(body []byte) (version string, protocolVersion string, detected bool) {
	var parsed inspectorVersionResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", "", false
	}

	// Case-insensitive prefix test without lower-casing the whole field,
	// which may be arbitrarily large.
	if len(parsed.Browser) < len(browserPrefix) ||
		!strings.EqualFold(parsed.Browser[:len(browserPrefix)], browserPrefix) {
		return "", "", false
	}

	version = plugins.NormalizeNodeJSVersion(parsed.Browser[len(browserPrefix):])
	if inspectorProtocolVersionRe.MatchString(parsed.ProtocolVersion) {
		protocolVersion = parsed.ProtocolVersion
	}
	return version, protocolVersion, true
}

// buildNodeJSCPE renders the Node.js CPE, substituting "*" when the version
// is unknown but the product is confirmed.
func buildNodeJSCPE(version string) string {
	if version == "" {
		version = "*"
	}
	return fmt.Sprintf("cpe:2.3:a:nodejs:node.js:%s:*:*:*:*:*:*:*", version)
}

func (p *NodeInspectorPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	// The URL host is conn.RemoteAddr() - an "IP:port" literal - so Go
	// derives an IP-literal Host header from it.
	//
	// Host must be an IP literal: Node's inspector rejects any DNS name with
	// 400 and closes the socket. Deriving Host from the URL satisfies that
	// guard. Do not "fix" this by assigning the request's Host field from
	// the scan target's hostname, the way milvus_metrics.go does with
	// "req.Host = target.Host" (docker.go sends the target hostname too, but
	// via a hand-built request string rather than an http.Request)
	// (LAB-9094 D3).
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

	// Exactly one request on this connection. The inspector answers HTTP/1.0
	// and closes, so a second probe would have to open a fresh connection via
	// target.FollowupTCP - which LAB-9094 does not need.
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

	version, protocolVersion, detected := parseInspectorVersion(body)
	// Conjunctive detection marker: 200 (checked above) AND a node.js/
	// Browser prefix AND a Protocol-Version that passed
	// inspectorProtocolVersionRe (parseInspectorVersion leaves it empty
	// otherwise). Anything weaker mis-attributes an unrelated JSON service
	// bound to 9229 - which is the port this plugin actually runs on, as the
	// package doc explains; it is not reached on other ports at all.
	if !detected || protocolVersion == "" {
		return nil, nil
	}

	// No SecurityFindings and no AnonymousAccess: ENG-10746 owns the exposed
	// inspector risk (LAB-9094 AC1). The raw Browser string is never stored.
	payload := plugins.ServiceNodeInspector{
		ProtocolVersion: protocolVersion,
		CPEs:            []string{buildNodeJSCPE(version)},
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

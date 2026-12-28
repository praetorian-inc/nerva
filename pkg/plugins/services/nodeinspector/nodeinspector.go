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
case-insensitive "node.js/" prefix, and a non-empty "Protocol-Version".
Every TCP plugin is offered every open port once the port-priority phase is
past, so a looser marker would mis-attribute unrelated JSON services.

# Host Header / DNS Rebinding Guard

Node's inspector refuses any request whose Host header is a DNS name: it
answers 400 Bad Request and closes the socket. Only an IP literal or the
exact name "localhost" is accepted. The probe URL is therefore built from
conn.RemoteAddr() (an "IP:port" string) and the request's Host field is
never assigned, so Go derives an IP-literal Host from the URL. Do not
"fix" this by copying the scan target's hostname onto the request the way
docker.go and milvus_metrics.go do - that reintroduces the 400 and the
detection silently disappears for any named target.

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
// (nodeVersionMaxLen for the version, inspectorProtocolVersionRe for the
// protocol revision), and a tighter cap would silently convert an oversized
// response from "detected" to "not detected". This cap bounds the transient
// read allocation, nothing more.
const maxResponseSize = int64(10 * 1024 * 1024)

// nodeVersionMaxLen bounds the version candidate before any regex runs. The
// longest real Node.js version string is a nightly tag at ~34 bytes.
const nodeVersionMaxLen = 48

// browserPrefix is the case-insensitive marker that identifies the Browser
// field of a Node.js inspector as opposed to a Chrome DevTools endpoint,
// which reports "Chrome/127.0.0.0" (LAB-9094 AC4).
const browserPrefix = "node.js/"

// nodeVersionRe validates a Node.js runtime version for CPE safety.
//
// Each component is a bounded run of digits with no leading zero, so
// "024.24.0" and an unbounded digit run are both rejected; the optional
// pre-release suffix allows only [0-9A-Za-z.-], so "_" cannot appear. The
// "-" sits last in the class so it is a literal, not a range.
//
// The suffix class must include "-": nodejs.org's v8-canary dist index
// currently lists builds such as 28.0.0-v8-canary20261222824905bca7, whose
// suffix contains interior hyphens. Without "-" every canary build is
// rejected.
//
// Versions known to pass: 0.10.48, 23.0.0-pre, 22.0.0-rc.1,
// 23.0.0-nightly20240501abcdef1234 and 28.0.0-v8-canary20261222824905bca7.
// Versions deliberately rejected: anything with a leading zero component, a
// component over three digits, a suffix over 32 bytes, or any character
// outside the classes above.
//
// The whole grammar stays a strict subset of cpeVersionToken
// (^[A-Za-z0-9._-]+$) in pkg/plugins/services/http/http.go, so CPE safety is
// unaffected by the "-".
//
// Go's regexp is RE2: "$" means end of text, not end of line, so a trailing
// newline is rejected. Do not add (?m).
//
// There are three copies of this grammar and they MUST change together, or
// detection silently regresses for whichever build shapes only some of them
// accept: nodejsVersionRegex in pkg/plugins/fingerprinters/nodejs_metrics.go
// and the embedded CPE grammar in nodejsVersionedCPERe in
// pkg/plugins/services/http/http.go (LAB-9094).
var nodeVersionRe = regexp.MustCompile(
	`^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})(-[0-9A-Za-z.-]{1,32})?$`)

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

// normalizeNodeVersion strips one optional leading "v" from a raw version
// candidate and returns it only if it is a safe, well-formed Node.js
// version. It returns "" for anything else, which callers render as a
// wildcard CPE version.
//
// The length check runs first and deliberately so: the candidate is
// attacker-controlled and may be megabytes long, and neither ContainsAny
// nor the regex should ever see it.
func normalizeNodeVersion(raw string) string {
	version := strings.TrimPrefix(raw, "v")
	if len(version) > nodeVersionMaxLen {
		return ""
	}
	// Redundant with the anchored regex below, but kept as the explicit CPE
	// metacharacter guard used elsewhere in the tree (fingerprinters/tgi.go).
	if strings.ContainsAny(version, `:*?\`) {
		return ""
	}
	if !nodeVersionRe.MatchString(version) {
		return ""
	}
	return version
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

	version = normalizeNodeVersion(parsed.Browser[len(browserPrefix):])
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
	// the scan target's hostname the way docker.go and milvus_metrics.go do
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
	// Browser prefix AND a non-empty Protocol-Version. Anything weaker
	// mis-attributes unrelated JSON services on non-9229 ports.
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

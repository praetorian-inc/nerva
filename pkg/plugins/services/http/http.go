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

package http

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/praetorian-inc/nerva/pkg/plugins/fingerprinters"
	"github.com/praetorian-inc/nerva/pkg/plugins/oseol"
	utils "github.com/praetorian-inc/nerva/pkg/plugins/pluginutils"
)

type HTTPPlugin struct {
	analyzer *wappalyzer.Wappalyze
}
type HTTPSPlugin struct {
	analyzer *wappalyzer.Wappalyze
}

const HTTP = "http"
const HTTPS = "https"
const USERAGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36"
const maxTitleLength = 512

func init() {
	wappalyzerClient, err := wappalyzer.New()
	if err != nil {
		panic("unable to initialize wappalyzer library")
	}
	plugins.RegisterPlugin(&HTTPPlugin{analyzer: wappalyzerClient})
	plugins.RegisterPlugin(&HTTPSPlugin{analyzer: wappalyzerClient})
}

var (
	commonHTTPPorts = map[int]struct{}{
		80:   {},
		3000: {},
		4567: {},
		5000: {},
		5985: {}, // WinRM HTTP
		7001: {}, // Samsung MagicINFO 9 Server (also Oracle WebLogic — disambiguated in fingerprinter)
		8000: {},
		8001: {},
		8080: {},
		8081: {},
		8082: {}, // JFrog Platform Router
		8123: {}, // ClickHouse HTTP interface
		8200: {}, // HashiCorp Vault
		8888: {},
		9001: {},
		9080: {},
		9090: {},
		9100: {},
		9191: {}, // PaperCut MF/NG admin web interface
	}

	commonHTTPSPorts = map[int]struct{}{
		443:  {},
		4443: {}, // NAKIVO Backup & Replication web UI
		5986: {}, // WinRM HTTPS
		6443: {}, // Kubernetes API server default port
		8443: {},
		9192: {}, // PaperCut MF/NG secure admin web interface
		9398: {}, // Veeam Backup Enterprise Manager legacy REST API
		9443: {}, // Veeam Backup Enterprise Manager web UI (among others)
	}

	// serverVersionRe matches a Server header value that contains a product/version token
	// following the RFC 7231 format (e.g. "nginx/1.14.0", "Apache/2.4.29 (Ubuntu)").
	// The leading name component avoids false positives from bare version-like numbers
	// such as HTTP version fragments ("1.1 proxy").
	serverVersionRe = regexp.MustCompile(`[A-Za-z][\w.-]*/\d+\.\d+`)

	// cpeVersionToken is what CPE 2.3 accepts in the version field without quoting.
	cpeVersionToken = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

func (p *HTTPPlugin) PortPriority(port uint16) bool {
	_, ok := commonHTTPPorts[int(port)]
	return ok
}

func probeBaseURL(scheme string, conn net.Conn, target plugins.Target) string {
	address := conn.RemoteAddr().String()
	if target.Address.IsValid() && target.Address.Port() != 0 {
		address = target.Address.String()
		if target.Address.Addr().IsUnspecified() && target.Host != "" {
			address = net.JoinHostPort(target.Host, fmt.Sprint(target.Address.Port()))
		}
	}
	return (&url.URL{Scheme: scheme, Host: address}).String()
}

type managedProbeConn struct {
	net.Conn
	closeOnce sync.Once
	closeErr  error
}

func (c *managedProbeConn) Close() error {
	c.closeOnce.Do(func() { c.closeErr = c.Conn.Close() })
	return c.closeErr
}

func newProbeClient(conn net.Conn, followup func(context.Context) (net.Conn, error), timeout time.Duration, scheme string) *http.Client {
	var mu sync.Mutex
	initial := true
	current := conn
	if followup != nil {
		current = &managedProbeConn{Conn: conn}
	}
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		if initial {
			initial = false
			return current, nil
		}
		if current != nil {
			_ = current.Close()
			current = nil
		}
		if followup == nil {
			return nil, net.ErrClosed
		}
		next, err := followup(ctx)
		if err != nil {
			return nil, err
		}
		current = &managedProbeConn{Conn: next}
		return current, nil
	}
	rejectDial := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("HTTP probe changed schemes")
	}
	transport := &http.Transport{
		DialContext:     rejectDial,
		DialTLSContext:  rejectDial,
		MaxConnsPerHost: 1,
	}
	if scheme == HTTPS {
		transport.DialTLSContext = dial
	} else {
		transport.DialContext = dial
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (p *HTTPPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	baseURL := probeBaseURL(HTTP, conn, target)
	req, err := http.NewRequest("GET", baseURL, nil)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return nil, nil
		}
		return nil, &utils.RequestError{Message: err.Error()}
	}

	if target.Host != "" {
		req.Host = target.Host
	}

	client := newProbeClient(conn, target.DialFollowup, timeout, HTTP)
	defer client.CloseIdleConnections()
	req.Header.Set("User-Agent", USERAGENT)

	resp, err := client.Do(req)
	if err != nil {
		return nil, &utils.RequestError{Message: err.Error()}
	}
	var deepFindings []plugins.SecurityFinding
	technologies, cpes, fingerprintMetadata, fingerprintedTechs, fpFindings, title, body, _ := fingerprint(resp, p.analyzer, client, baseURL, target.Host, target.Misconfigs, followupClient(target, conn, timeout), func() {
		deepFindings = deepProbeFindings(client, baseURL, target, timeout)
	})

	payload := plugins.ServiceHTTP{
		Status:          resp.Status,
		StatusCode:      resp.StatusCode,
		ResponseHeaders: resp.Header,
	}
	if title != "" {
		if len(title) > maxTitleLength {
			title = title[:maxTitleLength]
		}
		payload.Title = title
	}
	if len(technologies) > 0 {
		payload.Technologies = technologies
	}
	if len(cpes) > 0 {
		payload.CPEs = cpes
	}
	if len(fingerprintMetadata) > 0 {
		payload.FingerprintMetadata = fingerprintMetadata
	}

	service := plugins.CreateServiceFrom(target, payload, false, resp.Header.Get("Server"), plugins.TCP)
	if target.Misconfigs && len(fingerprintedTechs) > 0 {
		service.AnonymousAccess = true
		for _, ft := range fingerprintedTechs {
			if len(ft.customFindings) > 0 {
				service.SecurityFindings = append(service.SecurityFindings, ft.customFindings...)
			} else {
				service.SecurityFindings = append(service.SecurityFindings, plugins.SecurityFinding{
					ID:          ft.name + "-anon-access",
					Severity:    ft.severity,
					Description: ft.name + " accessible without authentication",
					Evidence:    "Successfully queried endpoint without credentials",
				})
			}
		}
	}
	if target.Misconfigs && len(fpFindings) > 0 {
		service.AnonymousAccess = true
		service.SecurityFindings = append(service.SecurityFindings, fpFindings...)
	}
	oseol.Enrich(service, target.Misconfigs)
	if target.Misconfigs && resp.StatusCode/100 != 3 {
		service.SecurityFindings = append(service.SecurityFindings, checkMissingSecurityHeaders(resp.Header, false)...)
		if finding := checkCORSWildcard(resp.Header); finding != nil {
			service.SecurityFindings = append(service.SecurityFindings, *finding)
		}
		if finding := checkServerVersion(resp.Header); finding != nil {
			service.SecurityFindings = append(service.SecurityFindings, *finding)
		}
		if finding := checkDirectoryListing(body); finding != nil {
			service.SecurityFindings = append(service.SecurityFindings, *finding)
		}
	}
	service.SecurityFindings = append(service.SecurityFindings, deepFindings...)
	return service, nil
}

func (p *HTTPSPlugin) PortPriority(port uint16) bool {
	_, ok := commonHTTPSPorts[int(port)]
	return ok
}

func (p *HTTPSPlugin) Run(
	conn net.Conn,
	timeout time.Duration,
	target plugins.Target,
) (*plugins.Service, error) {
	baseURL := probeBaseURL(HTTPS, conn, target)
	req, err := http.NewRequest("GET", baseURL, nil)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return nil, nil
		}
		return nil, &utils.RequestError{Message: err.Error()}
	}

	if target.Host != "" {
		req.Host = target.Host
	}

	client := newProbeClient(conn, target.DialFollowup, timeout, HTTPS)
	defer client.CloseIdleConnections()
	req.Header.Set("User-Agent", USERAGENT)

	resp, err := client.Do(req)
	if err != nil {
		return nil, &utils.RequestError{Message: err.Error()}
	}
	var deepFindings []plugins.SecurityFinding
	technologies, cpes, fingerprintMetadata, fingerprintedTechs, fpFindings, title, body, _ := fingerprint(resp, p.analyzer, client, baseURL, target.Host, target.Misconfigs, followupClient(target, conn, timeout), func() {
		deepFindings = deepProbeFindings(client, baseURL, target, timeout)
	})

	payload := plugins.ServiceHTTPS{
		Status:          resp.Status,
		StatusCode:      resp.StatusCode,
		ResponseHeaders: resp.Header,
	}
	if title != "" {
		if len(title) > maxTitleLength {
			title = title[:maxTitleLength]
		}
		payload.Title = title
	}
	if len(technologies) > 0 {
		payload.Technologies = technologies
	}
	if len(cpes) > 0 {
		payload.CPEs = cpes
	}
	if len(fingerprintMetadata) > 0 {
		payload.FingerprintMetadata = fingerprintMetadata
	}

	service := plugins.CreateServiceFrom(target, payload, true, resp.Header.Get("Server"), plugins.TCP)
	if target.Misconfigs && len(fingerprintedTechs) > 0 {
		service.AnonymousAccess = true
		for _, ft := range fingerprintedTechs {
			if len(ft.customFindings) > 0 {
				service.SecurityFindings = append(service.SecurityFindings, ft.customFindings...)
			} else {
				service.SecurityFindings = append(service.SecurityFindings, plugins.SecurityFinding{
					ID:          ft.name + "-anon-access",
					Severity:    ft.severity,
					Description: ft.name + " accessible without authentication",
					Evidence:    "Successfully queried endpoint without credentials",
				})
			}
		}
	}
	if target.Misconfigs && len(fpFindings) > 0 {
		service.AnonymousAccess = true
		service.SecurityFindings = append(service.SecurityFindings, fpFindings...)
	}
	oseol.Enrich(service, target.Misconfigs)
	if target.Misconfigs {
		client.CloseIdleConnections()
		service.SecurityFindings = append(service.SecurityFindings, plugins.CheckTLS(conn)...)
		if resp.StatusCode/100 != 3 {
			service.SecurityFindings = append(service.SecurityFindings, checkMissingSecurityHeaders(resp.Header, true)...)
			if finding := checkCORSWildcard(resp.Header); finding != nil {
				service.SecurityFindings = append(service.SecurityFindings, *finding)
			}
			if finding := checkServerVersion(resp.Header); finding != nil {
				service.SecurityFindings = append(service.SecurityFindings, *finding)
			}
			if finding := checkDirectoryListing(body); finding != nil {
				service.SecurityFindings = append(service.SecurityFindings, *finding)
			}
		}
	}
	service.SecurityFindings = append(service.SecurityFindings, deepFindings...)
	return service, nil
}

func deepProbeFindings(client *http.Client, baseURL string, target plugins.Target, timeout time.Duration) []plugins.SecurityFinding {
	if !target.Deep {
		return nil
	}
	deepClient := client
	if target.DialFollowup == nil {
		deepClient = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: target.Host}, //#nosec G402 -- scanner must probe targets regardless of cert validity
			},
			CheckRedirect: client.CheckRedirect,
		}
	}
	return fingerprinters.RunDeepProbes(deepClient, baseURL, target.Host)
}

func (p *HTTPPlugin) Type() plugins.Protocol {
	return plugins.TCP
}

func (p *HTTPSPlugin) Type() plugins.Protocol {
	return plugins.TCPTLS
}

func (p *HTTPPlugin) Priority() int {
	return 0
}

func (p *HTTPSPlugin) Priority() int {
	return 1
}

func (p *HTTPPlugin) Name() string {
	return HTTP
}
func (p *HTTPSPlugin) Name() string {
	return HTTPS
}

func followupClient(target plugins.Target, conn net.Conn, timeout time.Duration) *http.Client {
	transport := &http.Transport{DisableKeepAlives: true}
	if target.DialFollowup != nil {
		// DialFollowup already returns a TLS connection for HTTPS targets.
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			return target.DialFollowup(ctx)
		}
		transport.DialContext = dial
		transport.DialTLSContext = dial
	} else {
		transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
			return target.FollowupTCP(conn.RemoteAddr().String(), timeout)
		}
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, ServerName: target.Host} //#nosec G402 -- scanner must probe targets regardless of cert validity
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (p *HTTPPlugin) FingerprintResponse(resp *http.Response, client *http.Client, baseURL string, host string, misconfigs bool, followup *http.Client) ([]string, []string, map[string]map[string]any, []fingerprintedTech, []plugins.SecurityFinding, string, []byte, error) {
	return fingerprint(resp, p.analyzer, client, baseURL, host, misconfigs, followup, nil)
}

func (p *HTTPSPlugin) FingerprintResponse(resp *http.Response, client *http.Client, baseURL string, host string, misconfigs bool, followup *http.Client) ([]string, []string, map[string]map[string]any, []fingerprintedTech, []plugins.SecurityFinding, string, []byte, error) {
	return fingerprint(resp, p.analyzer, client, baseURL, host, misconfigs, followup, nil)
}

// cpeWithWappalyzerVersion writes the version Wappalyzer already parsed onto
// the technology name ("PHP:8.2.12") into a wildcard CPE. Guard reads CPEs only.
func cpeWithWappalyzerVersion(tech, cpe string) string {
	_, version, ok := strings.Cut(tech, ":")
	if !ok || !cpeVersionToken.MatchString(version) {
		return cpe
	}
	parts := strings.Split(cpe, ":")
	if len(parts) < 6 || parts[5] != "*" {
		return cpe
	}
	parts[5] = version
	return strings.Join(parts, ":")
}

// dropNodeJSWildcardCPE removes the unversioned Node.js CPE when a versioned
// one is present on the same service, so a scan reports one Node.js CPE
// carrying the measured runtime version instead of two contradictory ones
// (LAB-9094 AC3). wappalyzergo's Node.js entry carries no detection patterns
// of its own and is reachable only through "implies" from 44 other apps
// (Express, Next.js, Socket.io, ...), none of which ever carry a version, so
// whenever wappalyzer names Node.js it names it with a "*" version. With no
// versioned Node.js CPE present the input slice is returned untouched.
//
// This is not only presentation. The wildcard CPE is the CONSERVATIVE one for
// CVE correlation - a "*" version typically matches the whole product - so
// dropping it lets an attacker-controlled, self-reported version SUPPRESS CVE
// matches that previously fired. That is intended: it is an explicit LAB-9094
// acceptance criterion, and a host wanting to under-report could already just
// expose nothing. It is written down here, not only in a PR description,
// because it is a real narrowing of CVE matching driven by untrusted input.
// The metrics fingerprinter emits version_verified: false alongside the
// version, for downstream consumers that choose to honour it. That is
// advisory and out-of-band, not a compensating control this function applies:
// the flag lands in fingerprintMetadata["Node.js"], a different return value
// from the cpes slice edited here, nothing joins the two, and
// dropNodeJSWildcardCPE never consults it.
//
// Both halves of the test come from pkg/plugins, where the emitters build
// their CPEs: NodeJSVersionedCPERegex is composed from the same affixes and
// grammar as NodeJSCPE, so the matcher cannot drift away from what NodeJSCPE
// builds FROM A NON-EMPTY VERSION. It says nothing about NodeJSCPE(""), which
// is byte-identical to NodeJSWildcardCPE - the string this filter deletes,
// not one the matcher matches. nodeinspector.go:180 calls NodeJSCPE(version)
// and emits exactly that wildcard on its detected-but-unparseable-version
// path; no live impact today, because inspector CPEs go into
// ServiceNodeInspector.CPEs and never reach this function's cpes slice. The
// matcher is whole-string and anchored - no Contains, no HasPrefix, no
// splitting on ":" - so neither a malformed version nor a sibling product
// such as "cpe:2.3:a:nodejs:undici:*:*:*:*:*:*:*:*" can push the wildcard
// out.
//
// Two version grammars meet in this file: cpeWithWappalyzerVersion just above
// writes a version into a CPE under the looser cpeVersionToken, so a version
// it accepts but the Node grammar rejects ("20.1", say) cannot arm this
// filter by itself and both CPEs survive. When something else arms it - the
// metrics fingerprinter writing 24.24.0 next to wappalyzer's 20.1 - the
// "20.1" CPE still survives, but not because the filter is disarmed: the
// delete step is exact equality against NodeJSWildcardCPE, and a CPE carrying
// any version is not that string. Conservative outcome either way, and
// deliberate.
//
// The filter is deliberately product-specific rather than a generic
// "wildcard loses to version" rule: a generic rule would change the output of
// every fingerprinter in the tree at once and was not asked for. Generalise
// it when a third product needs the same treatment.
func dropNodeJSWildcardCPE(cpes []string) []string {
	hasVersioned := false
	for _, cpe := range cpes {
		if plugins.NodeJSVersionedCPERegex.MatchString(cpe) {
			hasVersioned = true
			break
		}
	}
	if !hasVersioned {
		return cpes
	}

	filtered := make([]string, 0, len(cpes))
	for _, cpe := range cpes {
		if cpe == plugins.NodeJSWildcardCPE {
			continue
		}
		filtered = append(filtered, cpe)
	}
	return filtered
}

// mergeVersionlessEntries keeps a product's versioned entries when there are any, and
// a single unversioned entry otherwise. Several probes can report the same product
// (MONAI Label, Tomcat) without seeing each other's result, and not all of them can
// know the version.
func mergeVersionlessEntries(entries []string, versionedPrefix, unversioned string) []string {
	dropUnversioned := slices.ContainsFunc(entries, func(entry string) bool {
		return strings.HasPrefix(entry, versionedPrefix) && entry != unversioned
	})

	return slices.DeleteFunc(entries, func(entry string) bool {
		if entry != unversioned {
			return false
		}
		drop := dropUnversioned
		dropUnversioned = true
		return drop
	})
}

// removeDuplicates keeps the first occurrence of each entry.
func removeDuplicates(entries []string) []string {
	seen := make(map[string]bool, len(entries))
	return slices.DeleteFunc(entries, func(entry string) bool {
		duplicate := seen[entry]
		seen[entry] = true
		return duplicate
	})
}

// mergeMagentoCPEs keeps only the most specific Magento CPE on a service. The root
// page, /magento_version and /setup/ each report one without seeing the others: only
// /magento_version knows the edition and only /setup/ knows the exact release. Left
// unmerged, the wildcard matches every Magento CVE on a patched store, and an Adobe
// Commerce store is also reported as Magento Open Source.
func mergeMagentoCPEs(cpes []string) []string {
	const magento, commerce = fingerprinters.MagentoCPEPrefix, fingerprinters.AdobeCommerceCPEPrefix

	product := magento
	if slices.ContainsFunc(cpes, func(cpe string) bool { return strings.HasPrefix(cpe, commerce) }) {
		product = commerce
	}
	var versions []string
	for i, cpe := range cpes {
		if rest, ok := strings.CutPrefix(cpe, magento); ok {
			cpes[i] = product + rest
		}
		if rest, ok := strings.CutPrefix(cpes[i], product); ok {
			version, _, _ := strings.Cut(rest, ":")
			versions = append(versions, version)
		}
	}

	return slices.DeleteFunc(cpes, func(cpe string) bool {
		rest, ok := strings.CutPrefix(cpe, product)
		if !ok {
			return false
		}
		version, _, _ := strings.Cut(rest, ":")
		return slices.ContainsFunc(versions, func(other string) bool {
			return version == "*" && other != "*" || strings.HasPrefix(other, version+".")
		})
	})
}

// formatTechnologyWithVersion returns a technology string with version appended if present.
// This matches wappalyzer's format: "tech:version" (e.g., "kubernetes:1.29.0").
func formatTechnologyWithVersion(technology, version string) string {
	if version == "" {
		return technology
	}
	return technology + ":" + version
}

// fingerprintedTech pairs a formatted technology name with its severity and optional custom findings.
type fingerprintedTech struct {
	name           string
	severity       plugins.Severity
	customFindings []plugins.SecurityFinding
}

func checkMissingSecurityHeaders(headers http.Header, checkHSTS bool) []plugins.SecurityFinding {
	findings := make([]plugins.SecurityFinding, 0, 3)

	if checkHSTS && headers.Get("Strict-Transport-Security") == "" {
		findings = append(findings, plugins.SecurityFinding{
			ID:          "http-missing-hsts",
			Severity:    plugins.SeverityLow,
			Description: "HTTP response missing Strict-Transport-Security header",
			Evidence:    "header not present: Strict-Transport-Security",
		})
	}
	if headers.Get("Content-Security-Policy") == "" {
		findings = append(findings, plugins.SecurityFinding{
			ID:          "http-missing-csp",
			Severity:    plugins.SeverityLow,
			Description: "HTTP response missing Content-Security-Policy header",
			Evidence:    "header not present: Content-Security-Policy",
		})
	}
	if headers.Get("X-Frame-Options") == "" {
		findings = append(findings, plugins.SecurityFinding{
			ID:          "http-missing-x-frame-options",
			Severity:    plugins.SeverityLow,
			Description: "HTTP response missing X-Frame-Options header",
			Evidence:    "header not present: X-Frame-Options",
		})
	}

	return findings
}

// checkCORSWildcard returns a SecurityFinding when Access-Control-Allow-Origin is set to "*".
// The credentials variant is Low since browsers reject the wildcard+credentials combination
// per the Fetch spec; it signals a misconfiguration rather than an exploitable flaw.
func checkCORSWildcard(headers http.Header) *plugins.SecurityFinding {
	origin := headers.Get("Access-Control-Allow-Origin")
	if origin != "*" {
		return nil
	}
	if strings.EqualFold(headers.Get("Access-Control-Allow-Credentials"), "true") {
		return &plugins.SecurityFinding{
			ID:          "http-cors-wildcard-credentials",
			Severity:    plugins.SeverityLow,
			Description: "Server sends CORS wildcard with Access-Control-Allow-Credentials: true; browsers reject this combination per the Fetch spec, but it signals a server misconfiguration",
			Evidence:    "Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: true",
		}
	}
	return &plugins.SecurityFinding{
		ID:          "http-cors-wildcard",
		Severity:    plugins.SeverityMedium,
		Description: "CORS wildcard origin allows any site to read cross-origin responses",
		Evidence:    "Access-Control-Allow-Origin: *",
	}
}

// checkServerVersion returns a SecurityFinding when the Server header contains a version number
// matching MAJOR.MINOR format (e.g. "nginx/1.14.0", "Apache/2.4.29").
// Generic server names without version numbers (e.g. "nginx", "cloudflare") are not flagged.
func checkServerVersion(headers http.Header) *plugins.SecurityFinding {
	server := headers.Get("Server")
	if server == "" {
		return nil
	}
	if len(server) > 256 {
		server = server[:256]
		for i := len(server) - 1; i >= 253 && server[i]&0xC0 == 0x80; i-- {
			server = server[:i]
		}
	}
	if !serverVersionRe.MatchString(server) {
		return nil
	}
	return &plugins.SecurityFinding{
		ID:          "http-server-version",
		Severity:    plugins.SeverityInfo,
		Description: "Server header discloses software version information",
		Evidence:    "Server: " + server,
	}
}

// checkDirectoryListing returns a SecurityFinding when the response body contains patterns
// associated with automatically generated directory listings.
func checkDirectoryListing(body []byte) *plugins.SecurityFinding {
	if len(body) == 0 {
		return nil
	}
	// Directory listing signatures appear near the document start; limit scope to avoid
	// allocating a full copy of potentially large response bodies.
	limit := len(body)
	if limit > 8192 {
		limit = 8192
	}
	lower := bytes.ToLower(body[:limit])
	patterns := [][]byte{
		[]byte("<title>index of /"),
		[]byte("<h1>directory listing for /"),
		[]byte("[to parent directory]"),
	}
	for _, p := range patterns {
		if bytes.Contains(lower, p) {
			return &plugins.SecurityFinding{
				ID:          "http-directory-listing",
				Severity:    plugins.SeverityLow,
				Description: "Server returns an auto-generated directory listing",
				Evidence:    string(p),
			}
		}
	}
	if bytes.Contains(lower, []byte(`<pre><a href="../">`)) {
		return &plugins.SecurityFinding{
			ID:          "http-directory-listing",
			Severity:    plugins.SeverityLow,
			Description: "Server returns an auto-generated directory listing",
			Evidence:    `<pre><a href="../">`,
		}
	}
	if bytes.Contains(lower, []byte(`<pre><a href='../'>`)) {
		return &plugins.SecurityFinding{
			ID:          "http-directory-listing",
			Severity:    plugins.SeverityLow,
			Description: "Server returns an auto-generated directory listing",
			Evidence:    `<pre><a href='../'>`,
		}
	}
	return nil
}

// processFingerprintResult extracts technology (with version), CPEs, metadata, and severity from a FingerprintResult.
func processFingerprintResult(result *fingerprinters.FingerprintResult) (string, []string, map[string]any, plugins.Severity) {
	if result == nil {
		return "", nil, nil, ""
	}
	tech := formatTechnologyWithVersion(result.Technology, result.Version)
	return tech, result.CPEs, result.Metadata, result.Severity
}

// fingerprint calls runDeepProbes, unless it is nil, before the probes that close the
// shared connection.
func fingerprint(resp *http.Response, analyzer *wappalyzer.Wappalyze, client *http.Client, baseURL string, host string, misconfigs bool, followup *http.Client, runDeepProbes func()) ([]string, []string, map[string]map[string]any, []fingerprintedTech, []plugins.SecurityFinding, string, []byte, error) {
	var technologies, cpes []string
	var fingerprintedTechs []fingerprintedTech
	var fpFindings []plugins.SecurityFinding
	// matchedFingerprinters tracks which fingerprinters produced results for MisconfigHTTPFingerprinter calls.
	var matchedFingerprinters []fingerprinters.HTTPFingerprinter
	fingerprintMetadata := make(map[string]map[string]any)
	maxResponseSize := int64(10 * 1024 * 1024) // 10MB limit
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	_ = resp.Body.Close()
	if err != nil {
		if runDeepProbes != nil {
			runDeepProbes()
		}
		return nil, nil, nil, nil, nil, "", nil, err
	}

	// Wappalyzer fingerprinting (existing)
	// FingerprintWithInfo returns map[string]AppInfo with CPE data needed for vulnerability correlation;
	// FingerprintWithTitle returns map[string]struct{} + title string — no single method provides both.
	fingerprintResult := analyzer.FingerprintWithInfo(resp.Header, data)
	_, title := analyzer.FingerprintWithTitle(resp.Header, data)
	for tech, appInfo := range fingerprintResult {
		technologies = append(technologies, tech)
		if cpe := appInfo.CPE; cpe != "" {
			cpes = append(cpes, cpeWithWappalyzerVersion(tech, cpe))
		}
	}

	// Passive fingerprinters (work on root response)
	for _, fp := range fingerprinters.GetFingerprinters() {
		// Skip active fingerprinters with dedicated endpoints (run in the active phase)
		if active, ok := fp.(fingerprinters.ActiveHTTPFingerprinter); ok {
			if endpoint := active.ProbeEndpoint(); endpoint != "" && endpoint != "/" {
				continue
			}
		}
		if !fp.Match(resp) {
			continue
		}
		result, err := fp.Fingerprint(resp, data)
		if err != nil || result == nil {
			continue
		}
		tech, resultCPEs, metadata, severity := processFingerprintResult(result)
		if result.Technology != "" { // Guard against empty technology
			technologies = append(technologies, tech)
			if result.Severity != "" || len(result.SecurityFindings) > 0 {
				fingerprintedTechs = append(fingerprintedTechs, fingerprintedTech{
					name:           tech,
					severity:       severity,
					customFindings: result.SecurityFindings,
				})
			}
		}
		cpes = append(cpes, resultCPEs...)
		if metadata != nil {
			key := result.Technology
			if key == "" {
				key = fp.Name()
			}
			fingerprintMetadata[key] = metadata
		}
		matchedFingerprinters = append(matchedFingerprinters, fp)
	}

	// Active fingerprinters (probe specific endpoints)
	if client != nil && baseURL != "" {
		runProbe := func(fpName, endpoint string) {
			// Don't re-probe "/"
			if endpoint == "" || endpoint == "/" {
				return
			}

			probeURL := baseURL + endpoint
			probeReq, err := http.NewRequest("GET", probeURL, nil)
			if err != nil {
				return
			}
			// Set Accept header - use fingerprinter's preference if available
			acceptHeader := "application/json"
			fp := fingerprinters.GetFingerprinterByName(fpName)
			if provider, ok := fp.(fingerprinters.AcceptHeaderProvider); ok {
				if probeAccept := provider.ProbeAccept(); probeAccept != "" {
					acceptHeader = probeAccept
				}
			}
			probeReq.Header.Set("Accept", acceptHeader)
			if provider, ok := fp.(fingerprinters.AcceptEncodingHeaderProvider); ok {
				if probeAcceptEncoding := provider.ProbeAcceptEncoding(); probeAcceptEncoding != "" {
					probeReq.Header.Set("Accept-Encoding", probeAcceptEncoding)
				}
			}
			probeReq.Header.Set("User-Agent", USERAGENT)
			if host != "" {
				probeReq.Host = host
			}

			probeResp, err := client.Do(probeReq)
			if err != nil {
				return
			}

			probeBody, err := io.ReadAll(io.LimitReader(probeResp.Body, maxResponseSize))
			_ = probeResp.Body.Close()
			if err != nil {
				return
			}

			// Run the specific fingerprinter (looked up above for Accept header)
			if fp != nil && fp.Match(probeResp) {
				if result, err := fp.Fingerprint(probeResp, probeBody); err == nil && result != nil {
					if ff, ok := fp.(fingerprinters.FollowupHTTPFingerprinter); ok && followup != nil {
						ff.Followup(followup, baseURL, host, result)
					}
					tech, resultCPEs, metadata, severity := processFingerprintResult(result)
					if result.Technology != "" { // Guard against empty technology
						technologies = append(technologies, tech)
						if result.Severity != "" || len(result.SecurityFindings) > 0 {
							fingerprintedTechs = append(fingerprintedTechs, fingerprintedTech{
								name:           tech,
								severity:       severity,
								customFindings: result.SecurityFindings,
							})
						}
					}
					cpes = append(cpes, resultCPEs...)
					if metadata != nil {
						key := result.Technology
						if key == "" {
							key = fpName
						}
						// Merge only Tomcat's probes: merging others can mislabel a value, e.g. GPUStack's
						// web UI version under the detection_method of its /openapi.json result.
						if existing := fingerprintMetadata[key]; existing != nil && key == fingerprinters.TomcatTechnology {
							maps.Copy(existing, metadata)
						} else {
							fingerprintMetadata[key] = metadata
						}
					}
					matchedFingerprinters = append(matchedFingerprinters, fp)
				}
			}
		}

		var closingProbes []string
		endpoints := fingerprinters.GetProbeEndpoints()
		for fpName, endpoint := range endpoints {
			if _, ok := fingerprinters.GetFingerprinterByName(fpName).(fingerprinters.ConnectionCloseProvider); ok {
				closingProbes = append(closingProbes, fpName)
				continue
			}
			runProbe(fpName, endpoint)
		}

		// MisconfigHTTPFingerprinter phase: call CheckMisconfigs on matched fingerprinters
		if misconfigs {
			for _, fp := range matchedFingerprinters {
				if mfp, ok := fp.(fingerprinters.MisconfigHTTPFingerprinter); ok {
					fpFindings = append(fpFindings, mfp.CheckMisconfigs(client, baseURL, host)...)
				}
			}
		}

		if runDeepProbes != nil {
			runDeepProbes()
		}

		for _, fpName := range closingProbes {
			runProbe(fpName, endpoints[fpName])
		}
	}

	cpes = dropNodeJSWildcardCPE(cpes)
	cpes = mergeVersionlessEntries(cpes, fingerprinters.MONAILabelCPEPrefix, fingerprinters.MONAILabelWildcardCPE)
	technologies = mergeVersionlessEntries(technologies, fingerprinters.MONAILabelTechnology+":", fingerprinters.MONAILabelTechnology)
	cpes = mergeVersionlessEntries(cpes, fingerprinters.TomcatCPEPrefix, fingerprinters.TomcatWildcardCPE)
	technologies = mergeVersionlessEntries(technologies, fingerprinters.TomcatTechnology+":", fingerprinters.TomcatTechnology)
	cpes = mergeMagentoCPEs(cpes)
	cpes = removeDuplicates(cpes)
	technologies = removeDuplicates(technologies)

	return technologies, cpes, fingerprintMetadata, fingerprintedTechs, fpFindings, title, data, nil
}

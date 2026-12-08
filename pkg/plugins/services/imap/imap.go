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

package imap

import (
	"crypto/tls"
	"net"
	"strings"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	utils "github.com/praetorian-inc/nerva/pkg/plugins/pluginutils"
)

type IMAPPlugin struct{}
type TLSPlugin struct{}

const IMAP = "imap"
const IMAPS = "imaps"

func init() {
	plugins.RegisterPlugin(&IMAPPlugin{})
	plugins.RegisterPlugin(&TLSPlugin{})
}

/*
	checkGreeting - verifies server greeting.

/* When a client initiates a TCP handshake with an IMAP server, the server will
/* send one of three greetings immediately following the last ACK of the
/* handshake:
/*		S: * OK <status information>
/*		S: * PREAUTH <status information>
/*		S: * BYE <status information>
*/
func checkGreeting(response []byte) bool {
	srvGreet := string(response)
	srvGreetUpper := strings.ToUpper(srvGreet)

	// As per page 85 of RFC 3501, there are 3 possible greetings
	greetings := []string{"* OK", "* PREAUTH", "* BYE"}
	for _, greeting := range greetings {
		if strings.HasPrefix(srvGreetUpper, greeting) {
			return true
		}
	}

	return false
}

/*
	checkCapability - sends CAPABILITY command and verifies response data.

/* CAPABILITY is an unauthenticated IMAP command that allows the client to view
/* what other commands are supported by the server. If an IP:port is running
/* IMAP, it will return data like so:
/* 		C: 1234 CAPABILITY\r\n
/* 		S: * CAPABILITY <list of supported features>\r\n
/* 		S: 1234 OK <status information>\r\n
*/
func checkCapability(conn net.Conn, timeout time.Duration) ([]string, bool, error) {
	/* The tag will always be reflected in the server output. Using a random-
	/* looking/nonsensical tag decreases the possibility of false positive */
	tag := "7FYWU8I4"
	msg := []byte(tag + " CAPABILITY\r\n")

	response, err := utils.SendRecv(conn, msg, timeout)
	if err != nil {
		return nil, false, err
	}
	if len(response) == 0 {
		return nil, true, &utils.ServerNotEnable{}
	}

	/* Sometimes servers send all the data in one packet
	/* If so, parse into two strings */
	srvResponses := strings.Split(string(response), "\r\n")

	if len(srvResponses) < 2 {
		return nil, true, &utils.InvalidResponseError{Service: IMAP}
	}

	capData := strings.ToUpper(srvResponses[0])
	status := strings.ToUpper(srvResponses[1])

	// If we only got 1 IMAP response, there is probably another on the way
	if status == "" {
		response, err := utils.Recv(conn, timeout)
		if err != nil {
			return nil, false, err
		}
		if len(response) == 0 {
			return nil, true, &utils.ServerNotEnable{}
		}
		status = string(response)
	}

	/* Make sure server response matches RFC 3501, pages 68 (capability) and 88
	/* (response-tagged) */
	if !strings.HasPrefix(capData, "* CAPABILITY") || !strings.HasPrefix(status, tag) {
		return nil, true, &utils.InvalidResponseErrorInfo{Service: IMAP, Info: "missing capability info"}
	}

	return parseCapabilityTokens(capData), false, nil
}

func parseCapabilityTokens(capData string) []string {
	rest := strings.TrimSpace(strings.TrimPrefix(capData, "* CAPABILITY"))
	if rest == "" {
		return nil
	}
	return strings.Fields(rest)
}

// offersCleartextAUTH reports whether pre-STARTTLS CAPABILITY allows sending
// credentials in the clear: SASL AUTH=PLAIN / AUTH=LOGIN, or the IMAP LOGIN
// command (available unless LOGINDISABLED). STARTTLS in the same list does
// not suppress AUTH=PLAIN — PLAIN offered before TLS still counts.
func offersCleartextAUTH(caps []string) bool {
	loginDisabled := false
	for _, tok := range caps {
		switch strings.ToUpper(tok) {
		case "AUTH=PLAIN", "AUTH=LOGIN":
			return true
		case "LOGINDISABLED":
			loginDisabled = true
		}
	}
	return !loginDisabled
}

func DetectIMAP(conn net.Conn, timeout time.Duration) (string, bool, error) {
	banner, _, notIMAP, err := detectIMAP(conn, timeout)
	return banner, notIMAP, err
}

func detectIMAP(conn net.Conn, timeout time.Duration) (string, []string, bool, error) {
	/* Server has to specify a greeting upon completing the TCP handshake as
	/* per RFC 3501 (page 14). If we don't get a greeting, this ain't IMAP. */
	response, err := utils.Recv(conn, timeout)
	if err != nil {
		return "", nil, false, err
	}
	if len(response) == 0 {
		return "", nil, true, &utils.ServerNotEnable{}
	}

	if !checkGreeting(response) {
		return "", nil, true, &utils.InvalidResponseErrorInfo{
			Service: IMAP,
			Info:    "did not receive expected imap greeting banner",
		}
	}
	caps, notIMAP, err := checkCapability(conn, timeout)

	/* Strip the "* OK " greeting prefix to recover the banner. checkGreeting
	/* accepts the 4-byte greeting "* OK", so guard the slice: a short greeting
	/* (e.g. a hostile server sending exactly "* OK") would otherwise panic with
	/* "slice bounds out of range". */
	banner := ""
	if len(response) > 5 {
		banner = string(response[5:])
	}
	return banner, caps, notIMAP, err
}

func (p *IMAPPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	result, caps, check, err := detectIMAP(conn, timeout)
	if err != nil && check { // service is not running IMAP
		return nil, nil
	} else if err != nil && !check { // plugin error
		return nil, err
	}

	// service is running IMAP
	payload := plugins.ServiceIMAPS{
		Banner: result,
	}
	service := plugins.CreateServiceFrom(target, payload, false, "", plugins.TCP)
	if target.Misconfigs {
		var findings []plugins.SecurityFinding

		// Cleartext-auth finding: only when the pre-STARTTLS CAPABILITY actually
		// offers plaintext AUTH (main's false-positive reduction). caps and the
		// greeting banner are parsed earlier in Run, before STARTTLS consumes the
		// plaintext connection below.
		if offersCleartextAUTH(caps) {
			evidence := strings.Join(caps, " ")
			if evidence == "" {
				evidence = result // bare CAPABILITY line: fall back to the greeting banner
			}
			findings = append(findings, plugins.SecurityFinding{
				ID:          "imap-cleartext",
				Severity:    plugins.SeverityMedium,
				Description: "IMAP transmits data including credentials in cleartext",
				Evidence:    evidence,
			})
		}

		// Weak-TLS findings: run STARTTLS -> TLS handshake -> CheckTLS, regardless
		// of whether cleartext AUTH was offered. STARTTLS consumes the plaintext
		// connection, so nothing below re-reads caps or the greeting.
		if starttlsOK := imapSTARTTLSCommand(conn, timeout); starttlsOK {
			var dial func() (net.Conn, error)
			if addr := conn.RemoteAddr(); addr != nil {
				a := addr.String()
				dial = func() (net.Conn, error) { return dialIMAPReadyForTLS(target, a, timeout) }
			}
			cfg := &tls.Config{InsecureSkipVerify: true, ServerName: target.Host} // #nosec G402 -- scanner
			tconn := tls.Client(conn, cfg)
			if err := tconn.Handshake(); err == nil {
				findings = append(findings, plugins.CheckTLS(&plugins.RawDialConn{Conn: tconn, Dial: dial})...)
			} else if dial != nil {
				findings = append(findings, plugins.ProbeTLSMisconfigs(dial, target.Host)...)
			}
		}

		service.SecurityFindings = findings
	}
	return service, nil
}

func (p *IMAPPlugin) PortPriority(i uint16) bool {
	return i == 143
}

func (p *IMAPPlugin) Name() string {
	return IMAP
}
func (p *IMAPPlugin) Type() plugins.Protocol {
	return plugins.TCP
}

func (p *TLSPlugin) Run(conn net.Conn, timeout time.Duration, target plugins.Target) (*plugins.Service, error) {
	result, check, err := DetectIMAP(conn, timeout)
	if err != nil && check { // service is not running IMAP
		return nil, nil
	} else if err != nil && !check { // plugin error
		return nil, err
	}

	// service is running IMAPS
	payload := plugins.ServiceIMAPS{
		Banner: result,
	}
	service := plugins.CreateServiceFrom(target, payload, true, "", plugins.TCP)
	if target.Misconfigs {
		service.SecurityFindings = append(service.SecurityFindings, plugins.CheckTLS(conn)...)
	}
	return service, nil
}

func (p *TLSPlugin) PortPriority(i uint16) bool {
	return i == 993
}

func (p *TLSPlugin) Name() string {
	return IMAPS
}
func (p *IMAPPlugin) Priority() int {
	return 191
}

func (p *TLSPlugin) Priority() int {
	return 190
}

func (p *TLSPlugin) Type() plugins.Protocol {
	return plugins.TCPTLS
}

func imapSTARTTLSCommand(conn net.Conn, timeout time.Duration) bool {
	tag := "S8TLS"
	resp, err := utils.SendRecv(conn, []byte(tag+" STARTTLS\r\n"), timeout)
	if err != nil {
		return false
	}
	return imapTaggedOK(resp, tag)
}

func imapTaggedOK(resp []byte, tag string) bool {
	prefix := strings.ToUpper(tag) + " OK"
	for _, line := range strings.Split(string(resp), "\r\n") {
		if strings.HasPrefix(strings.ToUpper(line), prefix) {
			return true
		}
	}
	return false
}

func dialIMAPReadyForTLS(target plugins.Target, addr string, timeout time.Duration) (net.Conn, error) {
	c, err := target.FollowupTCP(addr, timeout)
	if err != nil {
		return nil, err
	}
	if _, err := utils.Recv(c, timeout); err != nil {
		c.Close()
		return nil, err
	}
	capTag := "7FYWU8I4"
	if _, err := imapSendRecvUntilTag(c, []byte(capTag+" CAPABILITY\r\n"), capTag, timeout); err != nil {
		c.Close()
		return nil, err
	}
	tag := "S8TLS"
	resp, err := imapSendRecvUntilTag(c, []byte(tag+" STARTTLS\r\n"), tag, timeout)
	if err != nil {
		c.Close()
		return nil, err
	}
	if !imapTaggedOK(resp, tag) {
		c.Close()
		return nil, &utils.InvalidResponseErrorInfo{Service: IMAP, Info: "STARTTLS rejected"}
	}
	return c, nil
}

func imapSendRecvUntilTag(conn net.Conn, data []byte, tag string, timeout time.Duration) ([]byte, error) {
	if err := utils.Send(conn, data, timeout); err != nil {
		return nil, err
	}
	prefix := strings.ToUpper(tag) + " "
	deadline := time.Now().Add(timeout)
	var all []byte
	for time.Now().Before(deadline) {
		chunk, err := utils.Recv(conn, time.Until(deadline))
		if err != nil {
			if len(all) > 0 {
				return all, nil
			}
			return nil, err
		}
		if len(chunk) == 0 {
			break
		}
		all = append(all, chunk...)
		for _, line := range strings.Split(string(all), "\r\n") {
			if strings.HasPrefix(strings.ToUpper(line), prefix) {
				return all, nil
			}
		}
	}
	return all, nil
}

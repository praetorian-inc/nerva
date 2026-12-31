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

package fingerprinters

import (
	"fmt"
	"regexp"
	"strings"
)

const sshIdentificationLineMaxBytes = 255 - len("\r\n")

var (
	dropbearSSHBannerRegex = regexp.MustCompile(
		`^SSH-(2\.0|1\.99)-(?i:dropbear)_([0-9]+(?:\.[0-9]+)+)(?:[ -]|$)`,
	)
	opensshSSHBannerRegex = regexp.MustCompile(
		`^SSH-(2\.0|1\.99)-(?i:openssh)_([0-9]+(?:\.[0-9]+)+)(?:(?i:p)([0-9]+))?(?:[ -]|$)`,
	)
	erlangSSHBannerRegex = regexp.MustCompile(
		sshBannerPrefix + `(?i:erlang)(?:/(` + sshDottedVersion + `)(?: [ -~]+)?)?$`,
	)
)

type sshBannerProduct struct {
	re         *regexp.Regexp
	technology string
	vendor     string
	product    string
	cpePrefix  string
}

const (
	sshBannerPrefix  = `^SSH-(2\.0|1\.99)-`
	sshDottedVersion = `[0-9]+(?:\.[0-9]+)+`
)

func newSSHBannerProduct(body, technology, vendor, product, cpePrefix string) sshBannerProduct {
	return sshBannerProduct{
		re:         regexp.MustCompile(sshBannerPrefix + body + `$`),
		technology: technology,
		vendor:     vendor,
		product:    product,
		cpePrefix:  cpePrefix,
	}
}

var sshBannerProducts = []sshBannerProduct{
	newSSHBannerProduct(`(?i:libssh)[_-](?P<cpe>`+sshDottedVersion+`)`, "libssh", "libssh", "libssh", "cpe:2.3:a:libssh:libssh"),
	newSSHBannerProduct(`(?i:apache-sshd)-(?P<cpe>`+sshDottedVersion+`)`, "apache-mina-sshd", "Apache", "MINA SSHD", "cpe:2.3:a:apache:mina_sshd"),
	newSSHBannerProduct(`(?i:mod_sftp)(?:/`+sshDottedVersion+`)?`, "proftpd", "ProFTPD Project", "ProFTPD mod_sftp", "cpe:2.3:a:proftpd:proftpd"),
	newSSHBannerProduct(`(?P<cpe>[0-9]+\.[0-9]+\.[0-9]+)(?P<rest>\.[0-9]+) (?i:ssh tectia server)`, "tectia-server", "SSH Communications Security", "SSH Tectia Server", "cpe:2.3:a:ssh:tectia_server"),
	newSSHBannerProduct(`(?i:rosssh)`, "mikrotik-routeros", "MikroTik", "RouterOS", "cpe:2.3:o:mikrotik:routeros"),
	newSSHBannerProduct(`(?i:crushftpsshd)`, "crushftp", "CrushFTP", "CrushFTP", "cpe:2.3:a:crushftp:crushftp"),
	newSSHBannerProduct(`(?i:goanywhere)(?P<cpe>`+sshDottedVersion+`)`, "goanywhere", "Fortra", "GoAnywhere MFT", "cpe:2.3:a:fortra:goanywhere_managed_file_transfer"),
	newSSHBannerProduct(`(?i:serv-u)_(?P<cpe>[0-9]+\.[0-9]+\.[0-9]+)(?P<rest>\.[0-9]+)`, "serv-u", "SolarWinds", "Serv-U", "cpe:2.3:a:solarwinds:serv-u"),
	newSSHBannerProduct(`(?i:ws_ftp-ssh)_(?P<cpe>`+sshDottedVersion+`)`, "ws-ftp-server", "Progress", "WS_FTP Server", "cpe:2.3:a:progress:ws_ftp_server"),
	newSSHBannerProduct(`(?i:cerberusftpserver)_[0-9]+\.[0-9]+(?: (?i:fips))?`, "cerberus-ftp-server", "Cerberus", "Cerberus FTP Server", "cpe:2.3:a:cerberusftp:ftp_server"),
	newSSHBannerProduct(sshDottedVersion+`_(?i:openssh|sshlib) (?i:globalscape)`, "globalscape-eft", "Globalscape", "EFT", "cpe:2.3:a:globalscape:eft_server"),
	newSSHBannerProduct(`(?i:vshell)_(?P<cpe>[0-9]+_[0-9]+_[0-9]+)(?P<rest>_[0-9]+) (?i:vshell)`, "vshell", "VanDyke Software", "VShell", "cpe:2.3:a:vandyke:vshell"),
	newSSHBannerProduct(`(?i:netscreen)`, "juniper-screenos", "Juniper", "ScreenOS", "cpe:2.3:o:juniper:screenos"),
	newSSHBannerProduct(`(?i:wingftpserver|weonlydo-wingftp)`, "wing-ftp", "Wing FTP Software", "Wing FTP Server", "cpe:2.3:a:wftpserver:wing_ftp_server"),
}

func FingerprintSSHProductBanner(banner string) *FingerprintResult {
	line := sshFirstLine(banner)
	if len(line) > sshIdentificationLineMaxBytes {
		return nil
	}
	if m := dropbearSSHBannerRegex.FindStringSubmatch(line); m != nil {
		return dropbearBannerResult(m, line)
	}
	if m := opensshSSHBannerRegex.FindStringSubmatch(line); m != nil {
		return opensshBannerResult(m, line)
	}
	if m := erlangSSHBannerRegex.FindStringSubmatch(line); m != nil {
		return erlangBannerResult(m, line)
	}
	for _, p := range sshBannerProducts {
		if m := p.re.FindStringSubmatch(line); m != nil {
			return p.result(m, line)
		}
	}
	return nil
}

func sshFirstLine(banner string) string {
	if i := strings.IndexAny(banner, "\r\n"); i >= 0 {
		return banner[:i]
	}
	return banner
}

func dropbearBannerResult(m []string, line string) *FingerprintResult {
	return &FingerprintResult{
		Technology: "dropbear",
		Version:    m[2],
		CPEs:       []string{fmt.Sprintf("cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:%s:*:*:*:*:*:*:*", m[2])},
		Metadata:   sshBannerMetadata("Matt Johnston", "Dropbear SSH", m[1], line),
	}
}

func opensshBannerResult(m []string, line string) *FingerprintResult {
	version, update := m[2], "*"
	if m[3] != "" {
		version += "p" + m[3]
		update = "p" + m[3]
	}
	return &FingerprintResult{
		Technology: "openssh",
		Version:    version,
		CPEs:       []string{fmt.Sprintf("cpe:2.3:a:openbsd:openssh:%s:%s:*:*:*:*:*:*", m[2], update)},
		Metadata:   sshBannerMetadata("OpenBSD", "OpenSSH", m[1], line),
	}
}

func erlangBannerResult(m []string, line string) *FingerprintResult {
	const unknownOTPReleaseCPE = `cpe:2.3:a:erlang:erlang\/otp:*:*:*:*:*:*:*:*`
	sshApplicationVersion := m[2]
	cpes := []string{unknownOTPReleaseCPE}
	if sshApplicationVersion != "" {
		cpes = append(cpes, fmt.Sprintf(`cpe:2.3:a:erlang:erlang\/ssh:%s:*:*:*:*:*:*:*`, sshApplicationVersion))
	}
	return &FingerprintResult{
		Technology: "erlang-otp",
		Version:    sshApplicationVersion,
		CPEs:       cpes,
		Metadata:   sshBannerMetadata("Erlang", "Erlang/OTP SSH", m[1], line),
	}
}

func (p sshBannerProduct) result(m []string, line string) *FingerprintResult {
	cpeVersion, version := "*", ""
	if i := p.re.SubexpIndex("cpe"); i >= 0 {
		cpeVersion = dottedSSHVersion(m[i])
		version = cpeVersion
		if j := p.re.SubexpIndex("rest"); j >= 0 {
			version += dottedSSHVersion(m[j])
		}
	}
	return &FingerprintResult{
		Technology: p.technology,
		Version:    version,
		CPEs:       []string{p.cpePrefix + ":" + cpeVersion + ":*:*:*:*:*:*:*"},
		Metadata:   sshBannerMetadata(p.vendor, p.product, m[1], line),
	}
}

func dottedSSHVersion(v string) string {
	return strings.ReplaceAll(v, "_", ".")
}

func sshBannerMetadata(vendor, product, protocolVersion, line string) map[string]any {
	return map[string]any{
		"vendor":               vendor,
		"product":              product,
		"detection_method":     "ssh_banner",
		"ssh_protocol_version": protocolVersion,
		"banner":               sanitizeHTTPHeaderValue(line),
	}
}

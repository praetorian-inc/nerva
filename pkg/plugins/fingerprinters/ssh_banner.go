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
)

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

func sshBannerMetadata(vendor, product, protocolVersion, line string) map[string]any {
	return map[string]any{
		"vendor":               vendor,
		"product":              product,
		"detection_method":     "ssh_banner",
		"ssh_protocol_version": protocolVersion,
		"banner":               sanitizeHTTPHeaderValue(line),
	}
}

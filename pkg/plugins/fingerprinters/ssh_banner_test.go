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
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestFingerprintSSHProductBanner(t *testing.T) {
	matches := []struct {
		name            string
		banner          string
		technology      string
		version         string
		cpe             string
		vendor          string
		product         string
		protocolVersion string
		bannerMetadata  string
	}{
		{"dropbear_2026.95", "SSH-2.0-dropbear_2026.95", "dropbear", "2026.95", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2026.95:*:*:*:*:*:*:*", "Matt Johnston", "Dropbear SSH", "2.0", "SSH-2.0-dropbear_2026.95"},
		{"dropbear_2022.83", "SSH-2.0-dropbear_2022.83", "dropbear", "2022.83", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2022.83:*:*:*:*:*:*:*", "Matt Johnston", "Dropbear SSH", "2.0", "SSH-2.0-dropbear_2022.83"},
		{"dropbear_0.52", "SSH-2.0-dropbear_0.52", "dropbear", "0.52", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:0.52:*:*:*:*:*:*:*", "Matt Johnston", "Dropbear SSH", "2.0", "SSH-2.0-dropbear_0.52"},
		{"Dropbear_2019.78", "SSH-2.0-Dropbear_2019.78", "dropbear", "2019.78", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2019.78:*:*:*:*:*:*:*", "Matt Johnston", "Dropbear SSH", "2.0", "SSH-2.0-Dropbear_2019.78"},
		{"dropbear_with_package_revision", "SSH-2.0-dropbear_2022.83-1", "dropbear", "2022.83", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2022.83:*:*:*:*:*:*:*", "Matt Johnston", "Dropbear SSH", "2.0", "SSH-2.0-dropbear_2022.83-1"},
		{"dropbear_compat_protocol", "SSH-1.99-dropbear_2022.83", "dropbear", "2022.83", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2022.83:*:*:*:*:*:*:*", "Matt Johnston", "Dropbear SSH", "1.99", "SSH-1.99-dropbear_2022.83"},
		{"openssh_10.6", "SSH-2.0-OpenSSH_10.6", "openssh", "10.6", "cpe:2.3:a:openbsd:openssh:10.6:*:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "2.0", "SSH-2.0-OpenSSH_10.6"},
		{"openssh_freebsd", "SSH-2.0-OpenSSH_9.5 FreeBSD-20240318", "openssh", "9.5", "cpe:2.3:a:openbsd:openssh:9.5:*:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "2.0", "SSH-2.0-OpenSSH_9.5 FreeBSD-20240318"},
		{"openssh_debian", "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4", "openssh", "10.0p2", "cpe:2.3:a:openbsd:openssh:10.0:p2:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "2.0", "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4"},
		{"openssh_ubuntu", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20", "openssh", "9.6p1", "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "2.0", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"},
		{"openssh_compat_protocol", "SSH-1.99-OpenSSH_6.6.1p1", "openssh", "6.6.1p1", "cpe:2.3:a:openbsd:openssh:6.6.1:p1:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "1.99", "SSH-1.99-OpenSSH_6.6.1p1"},
		{"openssh_uppercase_suffix", "SSH-2.0-OPENSSH_8.9P1", "openssh", "8.9p1", "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "2.0", "SSH-2.0-OPENSSH_8.9P1"},
		{"openssh_trailing_crlf", "SSH-2.0-OpenSSH_8.9p1\r\n", "openssh", "8.9p1", "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "2.0", "SSH-2.0-OpenSSH_8.9p1"},
		{"libssh_0.11.1", "SSH-2.0-libssh_0.11.1", "libssh", "0.11.1", "cpe:2.3:a:libssh:libssh:0.11.1:*:*:*:*:*:*:*", "libssh", "libssh", "2.0", "SSH-2.0-libssh_0.11.1"},
		{"libssh_hyphen_0.5.5", "SSH-2.0-libssh-0.5.5", "libssh", "0.5.5", "cpe:2.3:a:libssh:libssh:0.5.5:*:*:*:*:*:*:*", "libssh", "libssh", "2.0", "SSH-2.0-libssh-0.5.5"},
		{"mina_sshd_2.12.0", "SSH-2.0-APACHE-SSHD-2.12.0", "apache-mina-sshd", "2.12.0", "cpe:2.3:a:apache:mina_sshd:2.12.0:*:*:*:*:*:*:*", "Apache", "MINA SSHD", "2.0", "SSH-2.0-APACHE-SSHD-2.12.0"},
		{"mod_sftp", "SSH-2.0-mod_sftp", "proftpd", "", "cpe:2.3:a:proftpd:proftpd:*:*:*:*:*:*:*:*", "ProFTPD Project", "ProFTPD mod_sftp", "2.0", "SSH-2.0-mod_sftp"},
		{"mod_sftp_versioned", "SSH-2.0-mod_sftp/0.9.9", "proftpd", "", "cpe:2.3:a:proftpd:proftpd:*:*:*:*:*:*:*:*", "ProFTPD Project", "ProFTPD mod_sftp", "2.0", "SSH-2.0-mod_sftp/0.9.9"},
		{"tectia", "SSH-2.0-6.4.4.60 SSH Tectia Server", "tectia-server", "6.4.4.60", "cpe:2.3:a:ssh:tectia_server:6.4.4:*:*:*:*:*:*:*", "SSH Communications Security", "SSH Tectia Server", "2.0", "SSH-2.0-6.4.4.60 SSH Tectia Server"},
		{"routeros", "SSH-2.0-ROSSSH", "mikrotik-routeros", "", "cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*", "MikroTik", "RouterOS", "2.0", "SSH-2.0-ROSSSH"},
		{"crushftp", "SSH-2.0-CrushFTPSSHD", "crushftp", "", "cpe:2.3:a:crushftp:crushftp:*:*:*:*:*:*:*:*", "CrushFTP", "CrushFTP", "2.0", "SSH-2.0-CrushFTPSSHD"},
		{"goanywhere", "SSH-2.0-GoAnywhere5.3.3", "goanywhere", "5.3.3", "cpe:2.3:a:fortra:goanywhere_managed_file_transfer:5.3.3:*:*:*:*:*:*:*", "Fortra", "GoAnywhere MFT", "2.0", "SSH-2.0-GoAnywhere5.3.3"},
		{"serv-u", "SSH-2.0-Serv-U_15.2.1.446", "serv-u", "15.2.1.446", "cpe:2.3:a:solarwinds:serv-u:15.2.1:*:*:*:*:*:*:*", "SolarWinds", "Serv-U", "2.0", "SSH-2.0-Serv-U_15.2.1.446"},
		{"ws_ftp", "SSH-2.0-WS_FTP-SSH_7.1", "ws-ftp-server", "7.1", "cpe:2.3:a:progress:ws_ftp_server:7.1:*:*:*:*:*:*:*", "Progress", "WS_FTP Server", "2.0", "SSH-2.0-WS_FTP-SSH_7.1"},
		{"cerberus", "SSH-2.0-CerberusFTPServer_11.0", "cerberus-ftp-server", "", "cpe:2.3:a:cerberusftp:ftp_server:*:*:*:*:*:*:*:*", "Cerberus", "Cerberus FTP Server", "2.0", "SSH-2.0-CerberusFTPServer_11.0"},
		{"cerberus_fips", "SSH-2.0-CerberusFTPServer_11.0 FIPS", "cerberus-ftp-server", "", "cpe:2.3:a:cerberusftp:ftp_server:*:*:*:*:*:*:*:*", "Cerberus", "Cerberus FTP Server", "2.0", "SSH-2.0-CerberusFTPServer_11.0 FIPS"},
		{"globalscape_openssh", "SSH-2.0-7.9.0.0_openssh GlobalSCAPE", "globalscape-eft", "", "cpe:2.3:a:globalscape:eft_server:*:*:*:*:*:*:*:*", "Globalscape", "EFT", "2.0", "SSH-2.0-7.9.0.0_openssh GlobalSCAPE"},
		{"globalscape_sshlib", "SSH-2.0-1.82_sshlib GlobalSCAPE", "globalscape-eft", "", "cpe:2.3:a:globalscape:eft_server:*:*:*:*:*:*:*:*", "Globalscape", "EFT", "2.0", "SSH-2.0-1.82_sshlib GlobalSCAPE"},
		{"vshell", "SSH-2.0-VShell_3_6_2_446 VShell", "vshell", "3.6.2.446", "cpe:2.3:a:vandyke:vshell:3.6.2:*:*:*:*:*:*:*", "VanDyke Software", "VShell", "2.0", "SSH-2.0-VShell_3_6_2_446 VShell"},
		{"netscreen", "SSH-2.0-NetScreen", "juniper-screenos", "", "cpe:2.3:o:juniper:screenos:*:*:*:*:*:*:*:*", "Juniper", "ScreenOS", "2.0", "SSH-2.0-NetScreen"},
		{"routeros_lowercase", "SSH-2.0-rosssh", "mikrotik-routeros", "", "cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*", "MikroTik", "RouterOS", "2.0", "SSH-2.0-rosssh"},
		{"netscreen_uppercase_compat_protocol", "SSH-1.99-NETSCREEN", "juniper-screenos", "", "cpe:2.3:o:juniper:screenos:*:*:*:*:*:*:*:*", "Juniper", "ScreenOS", "1.99", "SSH-1.99-NETSCREEN"},
		{"wing_ftp", "SSH-2.0-WingFTPServer", "wing-ftp", "", "cpe:2.3:a:wftpserver:wing_ftp_server:*:*:*:*:*:*:*:*", "Wing FTP Software", "Wing FTP Server", "2.0", "SSH-2.0-WingFTPServer"},
		{"wing_ftp_lowercase_server", "SSH-2.0-WingFTPserver", "wing-ftp", "", "cpe:2.3:a:wftpserver:wing_ftp_server:*:*:*:*:*:*:*:*", "Wing FTP Software", "Wing FTP Server", "2.0", "SSH-2.0-WingFTPserver"},
		{"wing_ftp_weonlydo", "SSH-2.0-WeOnlyDo-WingFTP", "wing-ftp", "", "cpe:2.3:a:wftpserver:wing_ftp_server:*:*:*:*:*:*:*:*", "Wing FTP Software", "Wing FTP Server", "2.0", "SSH-2.0-WeOnlyDo-WingFTP"},
	}

	for _, tt := range matches {
		t.Run("match/"+tt.name, func(t *testing.T) {
			got := FingerprintSSHProductBanner(tt.banner)
			if got == nil {
				t.Fatalf("FingerprintSSHProductBanner(%q) = nil, want match", tt.banner)
			}
			if got.Technology != tt.technology {
				t.Errorf("Technology = %q, want %q", got.Technology, tt.technology)
			}
			if got.Version != tt.version {
				t.Errorf("Version = %q, want %q", got.Version, tt.version)
			}
			if len(got.CPEs) != 1 || got.CPEs[0] != tt.cpe {
				t.Errorf("CPEs = %v, want [%q]", got.CPEs, tt.cpe)
			}
			want := map[string]any{
				"vendor":               tt.vendor,
				"product":              tt.product,
				"detection_method":     "ssh_banner",
				"ssh_protocol_version": tt.protocolVersion,
				"banner":               tt.bannerMetadata,
			}
			if len(got.Metadata) != len(want) {
				t.Errorf("Metadata = %v, want %v", got.Metadata, want)
			}
			for k, v := range want {
				if got.Metadata[k] != v {
					t.Errorf("Metadata[%q] = %v, want %v", k, got.Metadata[k], v)
				}
			}
		})
	}

	noMatches := []struct {
		name   string
		banner string
	}{
		{"empty", ""},
		{"dropbear_without_version", "SSH-2.0-dropbear"},
		{"dropbear_without_prefix", "dropbear_2022.83"},
		{"dropbear_with_suffix", "SSH-2.0-dropbear_2022.83p1"},
		{"dropbear_single_number", "SSH-2.0-dropbear_2022"},
		{"openssh_single_number", "SSH-2.0-OpenSSH_9"},
		{"openssh_pre_release", "SSH-2.0-OpenSSH_8.0pre1"},
		{"openssh_sp_suffix", "SSH-2.0-OpenSSH_3.6.1sp1"},
		{"openssh_for_windows", "SSH-2.0-OpenSSH_for_Windows_9.5"},
		{"openssh_ssh1_prefix", "SSH-1.5-OpenSSH_7.4"},
		{"openssh_name_later_in_line", "SSH-2.0-Foo OpenSSH_9.5"},
		{"openssh_trailing_dot", "SSH-2.0-OpenSSH_9.5."},
		{"openssh_bare_suffix", "SSH-2.0-OpenSSH_9.5p"},
		{"libssh2", "SSH-2.0-libssh2_1.11.0"},
		{"moveit", "SSH-2.0-MOVEit Transfer SFTP"},
		{"go", "SSH-2.0-Go"},
		{"gerrit_apache_sshd_comment", "SSH-2.0-GerritCodeReview_3.9.1 (APACHE-SSHD-2.12.0)"},
		{"cisco", "SSH-2.0-Cisco-1.25"},
		{"fortissh", "SSH-2.0-FortiSSH_2.5"},
		{"routeros_name_later_in_line", "SSH-2.0-Foo ROSSSH"},
		{"routeros_with_suffix", "SSH-2.0-ROSSSH2"},
		{"libssh_without_version", "SSH-2.0-libssh"},
		{"libssh_empty_version", "SSH-2.0-libssh_"},
		{"libssh_with_comment", "SSH-2.0-libssh_0.9.6 x"},
		{"mina_sshd_without_version", "SSH-2.0-APACHE-SSHD-"},
		{"mod_sftp_empty_version", "SSH-2.0-mod_sftp/"},
		{"mod_sftp_underscore_suffix", "SSH-2.0-mod_sftp_x"},
		{"goanywhere_without_version", "SSH-2.0-GoAnywhere"},
		{"goanywhere_space_before_version", "SSH-2.0-GoAnywhere 5.3.3"},
		{"tectia_three_part_version", "SSH-2.0-6.4.4 SSH Tectia Server"},
		{"tectia_partial_comment", "SSH-2.0-6.4.4.60 SSH Tectia"},
		{"serv_u_three_part_version", "SSH-2.0-Serv-U_15.2.1"},
		{"vshell_without_comment", "SSH-2.0-VShell_3_6_2_446"},
		{"vshell_three_part_version", "SSH-2.0-VShell_3_6_2 VShell"},
		{"cerberus_partial_comment", "SSH-2.0-CerberusFTPServer_11.0 FIP"},
		{"globalscape_without_comment", "SSH-2.0-7.9.0.0_openssh"},
		{"netscreen_ssh1_prefix", "SSH-1.5-NetScreen"},
		{"netscreen_without_prefix", "NetScreen"},
		{"netscreen_with_suffix", "SSH-2.0-NetScreen-5"},
		{"weonlydo_without_wing_ftp", "SSH-2.0-WeOnlyDo 2.1.3"},
		{"erlang_trailing_slash", "SSH-2.0-Erlang/"},
		{"erlang_single_number", "SSH-2.0-Erlang/5"},
		{"erlang_trailing_dot", "SSH-2.0-Erlang/5.2."},
		{"erlang_cpe_injection", "SSH-2.0-Erlang/5.2.9:*"},
		{"erlang_cpe_injection_before_comment", "SSH-2.0-Erlang/5.2.9:* x"},
		{"erlang_control_character_in_comment", "SSH-2.0-Erlang/5.2.9 a\x1bb"},
		{"erlang_unversioned_with_trailing_text", "SSH-2.0-Erlang x"},
		{"erlang_with_suffix", "SSH-2.0-ErlangX"},
		{"erlang_name_later_in_line", "SSH-2.0-Foo Erlang/5.2.9"},
	}

	for _, tt := range noMatches {
		t.Run("no_match/"+tt.name, func(t *testing.T) {
			if got := FingerprintSSHProductBanner(tt.banner); got != nil {
				t.Errorf("FingerprintSSHProductBanner(%q) = %+v, want nil", tt.banner, got)
			}
		})
	}
}

func TestFingerprintSSHProductBannerErlang(t *testing.T) {
	const anyOTPRelease = `cpe:2.3:a:erlang:erlang\/otp:*:*:*:*:*:*:*:*`
	tests := []struct {
		name            string
		banner          string
		version         string
		cpes            []string
		protocolVersion string
	}{
		{"three_part_version", "SSH-2.0-Erlang/5.2.9", "5.2.9", []string{anyOTPRelease, `cpe:2.3:a:erlang:erlang\/ssh:5.2.9:*:*:*:*:*:*:*`}, "2.0"},
		{"four_part_version", "SSH-2.0-Erlang/4.11.1.7", "4.11.1.7", []string{anyOTPRelease, `cpe:2.3:a:erlang:erlang\/ssh:4.11.1.7:*:*:*:*:*:*:*`}, "2.0"},
		{"two_part_version", "SSH-2.0-Erlang/6.0", "6.0", []string{anyOTPRelease, `cpe:2.3:a:erlang:erlang\/ssh:6.0:*:*:*:*:*:*:*`}, "2.0"},
		{"lowercase", "SSH-2.0-erlang/5.2.9", "5.2.9", []string{anyOTPRelease, `cpe:2.3:a:erlang:erlang\/ssh:5.2.9:*:*:*:*:*:*:*`}, "2.0"},
		{"with_comment", "SSH-2.0-Erlang/5.2.9 site-a:*", "5.2.9", []string{anyOTPRelease, `cpe:2.3:a:erlang:erlang\/ssh:5.2.9:*:*:*:*:*:*:*`}, "2.0"},
		{"unversioned", "SSH-2.0-Erlang", "", []string{anyOTPRelease}, "2.0"},
		{"unversioned_compat_protocol", "SSH-1.99-Erlang", "", []string{anyOTPRelease}, "1.99"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FingerprintSSHProductBanner(tt.banner)
			if got == nil {
				t.Fatalf("FingerprintSSHProductBanner(%q) = nil, want match", tt.banner)
			}
			if got.Technology != "erlang-otp" {
				t.Errorf("Technology = %q, want erlang-otp", got.Technology)
			}
			if got.Version != tt.version {
				t.Errorf("Version = %q, want %q", got.Version, tt.version)
			}
			if !slices.Equal(got.CPEs, tt.cpes) {
				t.Errorf("CPEs = %v, want %v", got.CPEs, tt.cpes)
			}
			want := map[string]any{
				"vendor":               "Erlang",
				"product":              "Erlang/OTP SSH",
				"detection_method":     "ssh_banner",
				"ssh_protocol_version": tt.protocolVersion,
				"banner":               tt.banner,
			}
			if !maps.Equal(got.Metadata, want) {
				t.Errorf("Metadata = %v, want %v", got.Metadata, want)
			}
		})
	}
}

func TestFingerprintSSHProductBannerFirstLine(t *testing.T) {
	tests := []struct {
		name           string
		banner         string
		technology     string
		bannerMetadata string
	}{
		{"binary_after_crlf", "SSH-2.0-OpenSSH_10.6\r\n\x00\x00\x01", "openssh", "SSH-2.0-OpenSSH_10.6"},
		{"bare_lf", "SSH-1.99-OpenSSH_6.6.1p1\n\x00", "openssh", "SSH-1.99-OpenSSH_6.6.1p1"},
		{"control_and_bidi_in_first_line", "SSH-2.0-OpenSSH_9.6p1 \x1b[31mred\u202e\r\n", "openssh", "SSH-2.0-OpenSSH_9.6p1 [31mred"},
		{"dropbear_kexinit_follows", "SSH-2.0-dropbear_2026.95\r\n\x00\x00\x02\x04\x14sntrup761x25519-sha512@openssh.com", "dropbear", "SSH-2.0-dropbear_2026.95"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FingerprintSSHProductBanner(tt.banner)
			if got == nil {
				t.Fatalf("FingerprintSSHProductBanner(%q) = nil, want match", tt.banner)
			}
			if got.Technology != tt.technology {
				t.Errorf("Technology = %q, want %q", got.Technology, tt.technology)
			}
			if got.Metadata["banner"] != tt.bannerMetadata {
				t.Errorf("Metadata[banner] = %v, want %q", got.Metadata["banner"], tt.bannerMetadata)
			}
		})
	}

	if got := FingerprintSSHProductBanner("SSH-2.0-Go\r\nSSH-2.0-OpenSSH_9.5"); got != nil {
		t.Errorf("product on second line matched: %+v", got)
	}
}

func TestFingerprintSSHProductBannerLength(t *testing.T) {
	const prefix = "SSH-2.0-OpenSSH_9.5 "
	at := prefix + strings.Repeat("a", 253-len(prefix))
	over := prefix + strings.Repeat("a", 254-len(prefix))

	if len(at+"\r\n") != 255 || len(over+"\r\n") != 256 {
		t.Fatalf("fixture lengths with CRLF = %d, %d, want 255, 256", len(at+"\r\n"), len(over+"\r\n"))
	}
	for _, banner := range []string{at, at + "\r\n", at + "\n"} {
		if got := FingerprintSSHProductBanner(banner); got == nil {
			t.Errorf("253-byte first line (%d bytes read) did not match", len(banner))
		}
	}
	for _, banner := range []string{over, over + "\r\n", over + "\n"} {
		if got := FingerprintSSHProductBanner(banner); got != nil {
			t.Errorf("254-byte first line (%d bytes read) matched: %+v", len(banner), got)
		}
	}
}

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

package ssh

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ory/dockertest/v3"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/praetorian-inc/nerva/pkg/test"
)

func TestBuildSSHFindings(t *testing.T) {
	t.Run("no weak algorithms", func(t *testing.T) {
		algo := map[string]string{
			"KexAlgos":            "curve25519-sha256,ecdh-sha2-nistp256",
			"CiphersClientServer": "aes128-ctr,aes256-ctr",
			"CiphersServerClient": "aes128-ctr,aes256-ctr",
			"MACsClientServer":    "hmac-sha2-256,hmac-sha2-512",
			"MACsServerClient":    "hmac-sha2-256,hmac-sha2-512",
		}
		findings := buildSSHFindings(algo, false)
		if len(findings) != 0 {
			t.Errorf("expected 0 findings, got %d: %v", len(findings), findings)
		}
	})

	t.Run("weak cipher detected", func(t *testing.T) {
		algo := map[string]string{
			"KexAlgos":            "curve25519-sha256",
			"CiphersClientServer": "aes128-ctr,arcfour",
			"CiphersServerClient": "aes128-ctr",
			"MACsClientServer":    "hmac-sha2-256",
			"MACsServerClient":    "hmac-sha2-256",
		}
		findings := buildSSHFindings(algo, false)
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %v", len(findings), findings)
		}
		if findings[0].ID != "ssh-weak-cipher" {
			t.Errorf("expected ID ssh-weak-cipher, got %s", findings[0].ID)
		}
		if findings[0].Severity != plugins.SeverityLow {
			t.Errorf("expected severity low, got %s", findings[0].Severity)
		}
		if !strings.Contains(findings[0].Evidence, "arcfour") {
			t.Errorf("expected evidence to contain arcfour, got %s", findings[0].Evidence)
		}
	})

	t.Run("weak KEX detected", func(t *testing.T) {
		algo := map[string]string{
			"KexAlgos":            "curve25519-sha256,diffie-hellman-group1-sha1",
			"CiphersClientServer": "aes128-ctr",
			"CiphersServerClient": "aes128-ctr",
			"MACsClientServer":    "hmac-sha2-256",
			"MACsServerClient":    "hmac-sha2-256",
		}
		findings := buildSSHFindings(algo, false)
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %v", len(findings), findings)
		}
		if findings[0].ID != "ssh-weak-kex" {
			t.Errorf("expected ID ssh-weak-kex, got %s", findings[0].ID)
		}
		if !strings.Contains(findings[0].Evidence, "diffie-hellman-group1-sha1") {
			t.Errorf("expected evidence to contain diffie-hellman-group1-sha1, got %s", findings[0].Evidence)
		}
	})

	t.Run("weak MAC detected", func(t *testing.T) {
		algo := map[string]string{
			"KexAlgos":            "curve25519-sha256",
			"CiphersClientServer": "aes128-ctr",
			"CiphersServerClient": "aes128-ctr",
			"MACsClientServer":    "hmac-sha2-256,hmac-md5",
			"MACsServerClient":    "hmac-sha2-256",
		}
		findings := buildSSHFindings(algo, false)
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %v", len(findings), findings)
		}
		if findings[0].ID != "ssh-weak-mac" {
			t.Errorf("expected ID ssh-weak-mac, got %s", findings[0].ID)
		}
		if !strings.Contains(findings[0].Evidence, "hmac-md5") {
			t.Errorf("expected evidence to contain hmac-md5, got %s", findings[0].Evidence)
		}
	})

	t.Run("multiple weak algorithm categories", func(t *testing.T) {
		algo := map[string]string{
			"KexAlgos":            "diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1",
			"CiphersClientServer": "3des-cbc,blowfish-cbc",
			"CiphersServerClient": "arcfour256",
			"MACsClientServer":    "hmac-md5-96,hmac-sha1-96",
			"MACsServerClient":    "hmac-md5-etm@openssh.com",
		}
		findings := buildSSHFindings(algo, false)
		if len(findings) != 3 {
			t.Fatalf("expected 3 findings, got %d: %v", len(findings), findings)
		}
		ids := make(map[string]bool)
		for _, f := range findings {
			ids[f.ID] = true
		}
		for _, expected := range []string{"ssh-weak-cipher", "ssh-weak-kex", "ssh-weak-mac"} {
			if !ids[expected] {
				t.Errorf("expected finding with ID %s", expected)
			}
		}
	})

	t.Run("deduplicates ciphers across directions", func(t *testing.T) {
		algo := map[string]string{
			"KexAlgos":            "curve25519-sha256",
			"CiphersClientServer": "arcfour",
			"CiphersServerClient": "arcfour",
			"MACsClientServer":    "hmac-sha2-256",
			"MACsServerClient":    "hmac-sha2-256",
		}
		findings := buildSSHFindings(algo, false)
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d", len(findings))
		}
		// arcfour should appear only once in evidence
		count := strings.Count(findings[0].Evidence, "arcfour")
		if count != 1 {
			t.Errorf("expected arcfour once in evidence, got %d occurrences: %s", count, findings[0].Evidence)
		}
	})

	t.Run("password auth enabled", func(t *testing.T) {
		algo := map[string]string{
			"KexAlgos":            "curve25519-sha256",
			"CiphersClientServer": "aes256-gcm@openssh.com",
			"CiphersServerClient": "aes256-gcm@openssh.com",
			"MACsClientServer":    "hmac-sha2-256",
			"MACsServerClient":    "hmac-sha2-256",
		}
		findings := buildSSHFindings(algo, true)
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %v", len(findings), findings)
		}
		if findings[0].ID != "ssh-password-auth" {
			t.Errorf("expected ID ssh-password-auth, got %s", findings[0].ID)
		}
		if findings[0].Severity != plugins.SeverityLow {
			t.Errorf("expected severity low, got %s", findings[0].Severity)
		}
	})

	t.Run("password auth with weak cipher", func(t *testing.T) {
		algo := map[string]string{
			"KexAlgos":            "curve25519-sha256",
			"CiphersClientServer": "arcfour",
			"CiphersServerClient": "aes256-gcm@openssh.com",
			"MACsClientServer":    "hmac-sha2-256",
			"MACsServerClient":    "hmac-sha2-256",
		}
		findings := buildSSHFindings(algo, true)
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings, got %d: %v", len(findings), findings)
		}
		ids := make(map[string]bool)
		for _, f := range findings {
			ids[f.ID] = true
		}
		for _, expected := range []string{"ssh-weak-cipher", "ssh-password-auth"} {
			if !ids[expected] {
				t.Errorf("expected finding with ID %s", expected)
			}
		}
	})
}

func TestCheckOpenSSHEOL(t *testing.T) {
	tests := []struct {
		banner string
		wantID string // empty => nil finding
	}{
		{"SSH-2.0-OpenSSH_5.6", "openssh-eol"},
		{"SSH-2.0-OpenSSH_5.6p1 Debian-1", "openssh-eol"},
		{"SSH-2.0-OpenSSH_10.6", ""},
		{"SSH-2.0-OpenSSH_10.6p2", ""},
		{"SSH-2.0-Dropbear_2019.78", ""},
		{"", ""},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.banner, func(t *testing.T) {
			finding := checkOpenSSHEOL(tt.banner)
			if tt.wantID == "" {
				if finding != nil {
					t.Errorf("checkOpenSSHEOL(%q) = %+v, want nil", tt.banner, finding)
				}
				return
			}
			if finding == nil {
				t.Fatalf("checkOpenSSHEOL(%q) = nil, want ID %q", tt.banner, tt.wantID)
			}
			if finding.ID != tt.wantID {
				t.Errorf("finding.ID = %q, want %q", finding.ID, tt.wantID)
			}
		})
	}
}

func TestMakeSSHService_OpenSSHEOL(t *testing.T) {
	target := plugins.Target{Host: "ssh.example", Misconfigs: true}
	eol := makeSSHService(target, plugins.ServiceSSH{Banner: "SSH-2.0-OpenSSH_5.6"}, nil, false)
	if eol == nil {
		t.Fatal("makeSSHService returned nil")
	}
	found := false
	for _, f := range eol.SecurityFindings {
		if f.ID == "openssh-eol" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("OpenSSH_5.6 findings = %v, want openssh-eol", eol.SecurityFindings)
	}

	supported := makeSSHService(target, plugins.ServiceSSH{Banner: "SSH-2.0-OpenSSH_10.6"}, nil, false)
	for _, f := range supported.SecurityFindings {
		if f.ID == "openssh-eol" {
			t.Fatalf("OpenSSH_10.6 emitted openssh-eol: %+v", f)
		}
	}
}

func TestMakeSSHService_OpenSSHEOL_MisconfigsFalse(t *testing.T) {
	target := plugins.Target{Host: "ssh.example", Misconfigs: false}
	svc := makeSSHService(target, plugins.ServiceSSH{Banner: "SSH-2.0-OpenSSH_5.6"}, nil, false)
	if svc == nil {
		t.Fatal("makeSSHService returned nil")
	}
	for _, f := range svc.SecurityFindings {
		if f.ID == "openssh-eol" {
			t.Fatalf("OpenSSH_5.6 with Misconfigs=false emitted openssh-eol: %+v", f)
		}
	}
}

func TestSSHPlugin_BannerFingerprintingMOVEit(t *testing.T) {
	const moveitBanner = "SSH-2.0-MOVEit Transfer SFTP\r\n"
	const wildCardCPE = "cpe:2.3:a:progress:moveit_transfer:*:*:*:*:*:*:*:*"

	payload := plugins.ServiceSSH{
		Banner: moveitBanner,
	}
	applySSHBannerFingerprinting(&payload, moveitBanner)

	if len(payload.Technologies) == 0 {
		t.Fatal("Technologies is empty, want at least one")
	}
	if payload.Technologies[0] != "moveit" {
		t.Errorf("Technologies[0] = %q, want moveit", payload.Technologies[0])
	}

	if len(payload.CPEs) == 0 {
		t.Fatal("CPEs is empty, want at least one")
	}
	if payload.CPEs[0] != wildCardCPE {
		t.Errorf("CPEs[0] = %q, want %q", payload.CPEs[0], wildCardCPE)
	}

	if payload.FingerprintMetadata == nil {
		t.Fatal("FingerprintMetadata is nil")
	}
	meta, ok := payload.FingerprintMetadata["moveit"]
	if !ok {
		t.Fatal("FingerprintMetadata[moveit] is missing")
	}
	if v, ok := meta["product"].(string); !ok || v != "MOVEit Transfer SFTP" {
		t.Errorf("FingerprintMetadata[moveit][product] = %v, want MOVEit Transfer SFTP", meta["product"])
	}
	if v, ok := meta["detection_method"].(string); !ok || v != "ssh_banner" {
		t.Errorf("FingerprintMetadata[moveit][detection_method] = %v, want ssh_banner", meta["detection_method"])
	}
	if v, ok := meta["ssh_protocol_version"].(string); !ok || v != "2.0" {
		t.Errorf("FingerprintMetadata[moveit][ssh_protocol_version] = %v, want 2.0", meta["ssh_protocol_version"])
	}

	openssh := plugins.ServiceSSH{Banner: "SSH-2.0-OpenSSH_8.9p1\r\n"}
	applySSHBannerFingerprinting(&openssh, openssh.Banner)
	if len(openssh.Technologies) != 1 || openssh.Technologies[0] != "openssh" {
		t.Errorf("Technologies = %v, want [openssh]", openssh.Technologies)
	}
	if !slices.Contains(openssh.CPEs, "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*") {
		t.Errorf("CPEs = %v, want to include the openssh 8.9 p1 CPE", openssh.CPEs)
	}
	opensshMeta := openssh.FingerprintMetadata["openssh"]
	if opensshMeta["product"] != "OpenSSH" || opensshMeta["detection_method"] != "ssh_banner" {
		t.Errorf("FingerprintMetadata[openssh] = %v, want product OpenSSH and detection_method ssh_banner", opensshMeta)
	}

	plain := plugins.ServiceSSH{Banner: "SSH-2.0-Go\r\n"}
	applySSHBannerFingerprinting(&plain, plain.Banner)
	if len(plain.Technologies) != 0 || len(plain.CPEs) != 0 || plain.FingerprintMetadata != nil {
		t.Errorf("unrecognised banner should not populate Technologies/CPEs/FingerprintMetadata, got technologies=%v cpes=%v meta=%v",
			plain.Technologies, plain.CPEs, plain.FingerprintMetadata)
	}
}

func TestMakeSSHService_AppliesBannerFingerprinting(t *testing.T) {
	const moveitBanner = "SSH-2.0-MOVEit Transfer SFTP"
	const wildCardCPE = "cpe:2.3:a:progress:moveit_transfer:*:*:*:*:*:*:*:*"

	target := plugins.Target{Host: "test.moveit.local"}
	payload := plugins.ServiceSSH{Banner: moveitBanner}

	service := makeSSHService(target, payload, nil, false)
	if service == nil {
		t.Fatal("makeSSHService returned nil, want *plugins.Service")
	}

	if service.Version != "" {
		t.Errorf("Version = %q, want none for MOVEit", service.Version)
	}

	var got plugins.ServiceSSH
	if err := json.Unmarshal(service.Raw, &got); err != nil {
		t.Fatalf("json.Unmarshal(service.Raw) error = %v", err)
	}

	if len(got.Technologies) != 1 || got.Technologies[0] != "moveit" {
		t.Errorf("Technologies = %v, want [\"moveit\"]", got.Technologies)
	}

	foundWildcardCPE := false
	for _, cpe := range got.CPEs {
		if cpe == wildCardCPE {
			foundWildcardCPE = true
			break
		}
	}
	if !foundWildcardCPE {
		t.Errorf("CPEs = %v, want to include %q", got.CPEs, wildCardCPE)
	}

	if got.FingerprintMetadata == nil {
		t.Fatal("FingerprintMetadata is nil")
	}
	moveitMeta, ok := got.FingerprintMetadata["moveit"]
	if !ok {
		t.Fatal("FingerprintMetadata[\"moveit\"] is missing")
	}
	if v, ok := moveitMeta["detection_method"].(string); !ok || v != "ssh_banner" {
		t.Errorf("FingerprintMetadata[moveit][detection_method] = %v, want ssh_banner", moveitMeta["detection_method"])
	}

	openssh := decodeSSHService(t, makeSSHService(target, plugins.ServiceSSH{Banner: "SSH-2.0-OpenSSH_8.9p1"}, nil, false))
	if len(openssh.Technologies) != 1 || openssh.Technologies[0] != "openssh" {
		t.Errorf("Technologies = %v, want [openssh]", openssh.Technologies)
	}
	if !slices.Contains(openssh.CPEs, "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*") {
		t.Errorf("CPEs = %v, want to include the openssh 8.9 p1 CPE", openssh.CPEs)
	}
	opensshMeta := openssh.FingerprintMetadata["openssh"]
	if opensshMeta["product"] != "OpenSSH" || opensshMeta["detection_method"] != "ssh_banner" {
		t.Errorf("FingerprintMetadata[openssh] = %v, want product OpenSSH and detection_method ssh_banner", opensshMeta)
	}

	plain := decodeSSHService(t, makeSSHService(target, plugins.ServiceSSH{Banner: "SSH-2.0-Go"}, nil, false))
	if len(plain.Technologies) != 0 || len(plain.CPEs) != 0 || plain.FingerprintMetadata != nil {
		t.Errorf("unrecognised banner populated fingerprint fields: tech=%v cpes=%v meta=%v",
			plain.Technologies, plain.CPEs, plain.FingerprintMetadata)
	}
}

func TestMakeSSHService_OSEol(t *testing.T) {
	eolBanner := "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.10"
	supportedBanner := "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"

	eol := makeSSHService(plugins.Target{Host: "eol.example", Misconfigs: true}, plugins.ServiceSSH{Banner: eolBanner}, nil, false)
	if findSSHFinding(eol.SecurityFindings, "os-eol") == nil {
		t.Fatalf("expected os-eol for %q, got %v", eolBanner, eol.SecurityFindings)
	}

	supported := makeSSHService(plugins.Target{Host: "ok.example", Misconfigs: true}, plugins.ServiceSSH{Banner: supportedBanner}, nil, false)
	if findSSHFinding(supported.SecurityFindings, "os-eol") != nil {
		t.Fatalf("did not expect os-eol for supported Ubuntu banner, got %v", supported.SecurityFindings)
	}

	noFlag := makeSSHService(plugins.Target{Host: "eol.example"}, plugins.ServiceSSH{Banner: eolBanner}, nil, false)
	if findSSHFinding(noFlag.SecurityFindings, "os-eol") != nil {
		t.Fatalf("did not expect os-eol when Misconfigs is false, got %v", noFlag.SecurityFindings)
	}
}

func findSSHFinding(findings []plugins.SecurityFinding, id string) *plugins.SecurityFinding {
	for i := range findings {
		if findings[i].ID == id {
			return &findings[i]
		}
	}
	return nil
}

func TestSSH(t *testing.T) {
	testcases := []test.Testcase{
		{
			Description: "ssh",
			Port:        22,
			Protocol:    plugins.TCP,
			Expected: func(res *plugins.Service) bool {
				return res != nil
			},
			RunConfig: dockertest.RunOptions{
				Repository: "sickp/alpine-sshd",
			},
		},
	}

	p := &SSHPlugin{}

	for _, tc := range testcases {
		tc := tc
		t.Run(tc.Description, func(t *testing.T) {
			t.Parallel()
			err := test.RunTest(t, tc, p)
			if err != nil {
				t.Errorf("%s", err.Error())
			}
		})
	}
}

// TestCheckAlgoTruncatedAtServerToClientCipherLengthNoPanic is a regression test.
// With the kex, host-key and C2S-cipher lengths all zero, the S2C cipher length
// field begins at offset 34 (22 header+cookie, then three 4-byte length fields).
// Truncating at or inside that field previously passed a wrong guard and overran.
func TestCheckAlgoTruncatedAtServerToClientCipherLengthNoPanic(t *testing.T) {
	const s2cBegin = 34
	for i := s2cBegin; i <= 256; i++ {
		func(n int) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("checkAlgo panicked on %d-byte input: %v", n, r)
				}
			}()
			// Fresh exact-size buffer so cap == len; slicing a longer buffer would
			// read into spare capacity and mask the overrun.
			buf := make([]byte, n) // all-zero length fields
			_, err := checkAlgo(buf)
			if n < s2cBegin+4 && err == nil {
				t.Errorf("expected error for %d-byte truncated input", n)
			}
		}(i)
	}
}

func decodeSSHService(t *testing.T, service *plugins.Service) plugins.ServiceSSH {
	t.Helper()
	if service == nil {
		t.Fatal("makeSSHService returned nil")
	}
	var got plugins.ServiceSSH
	if err := json.Unmarshal(service.Raw, &got); err != nil {
		t.Fatalf("json.Unmarshal(service.Raw) error = %v", err)
	}
	return got
}

func hasProductCPE(cpes []string) bool {
	for _, cpe := range cpes {
		if strings.HasPrefix(cpe, "cpe:2.3:a:openbsd:openssh:") || strings.HasPrefix(cpe, "cpe:2.3:a:dropbear_ssh_project:") {
			return true
		}
	}
	return false
}

func recordedSSHService(t *testing.T, fixture string) (*plugins.Service, plugins.ServiceSSH) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", fixture))
	if err != nil {
		t.Fatalf("os.ReadFile(%s) error = %v", fixture, err)
	}
	banner, err := checkSSH(data)
	if err != nil {
		t.Fatalf("checkSSH(%s) error = %v", fixture, err)
	}
	if banner != string(data) {
		t.Fatalf("checkSSH(%s) banner = %q, want the whole first read", fixture, banner)
	}
	service := makeSSHService(plugins.Target{Host: "recorded.local"}, plugins.ServiceSSH{Banner: banner}, nil, false)
	return service, decodeSSHService(t, service)
}

func assertProductMetadata(t *testing.T, got plugins.ServiceSSH, technology string, want map[string]any) {
	t.Helper()
	meta := got.FingerprintMetadata[technology]
	if len(meta) != len(want) {
		t.Errorf("FingerprintMetadata[%s] = %v, want %v", technology, meta, want)
	}
	for k, v := range want {
		if meta[k] != v {
			t.Errorf("FingerprintMetadata[%s][%s] = %v, want %v", technology, k, meta[k], v)
		}
	}
}

func TestSSHRecordedOpenSSHMatches(t *testing.T) {
	service, got := recordedSSHService(t, "openssh_10.3_first_read.bin")

	if service.Protocol != plugins.ProtoSSH {
		t.Errorf("Protocol = %q, want %q", service.Protocol, plugins.ProtoSSH)
	}
	if service.Version != "10.3" {
		t.Errorf("Version = %q, want 10.3", service.Version)
	}
	if len(got.Technologies) != 1 || got.Technologies[0] != "openssh" {
		t.Errorf("Technologies = %v, want [openssh]", got.Technologies)
	}
	const wantCPE = "cpe:2.3:a:openbsd:openssh:10.3:*:*:*:*:*:*:*"
	if !slices.Contains(got.CPEs, wantCPE) {
		t.Errorf("CPEs = %v, want to include %q", got.CPEs, wantCPE)
	}
	assertProductMetadata(t, got, "openssh", map[string]any{
		"vendor":               "OpenBSD",
		"product":              "OpenSSH",
		"detection_method":     "ssh_banner",
		"ssh_protocol_version": "2.0",
		"banner":               "SSH-2.0-OpenSSH_10.3",
	})
}

func TestSSHRecordedGoSSHRejected(t *testing.T) {
	service, got := recordedSSHService(t, "go_x_crypto_ssh_first_read.bin")

	if service.Protocol != plugins.ProtoSSH {
		t.Errorf("Protocol = %q, want %q", service.Protocol, plugins.ProtoSSH)
	}
	if service.Version != "" {
		t.Errorf("Version = %q, want none", service.Version)
	}
	if len(got.Technologies) != 0 || len(got.CPEs) != 0 || got.FingerprintMetadata != nil {
		t.Errorf("unrecognised recorded banner populated fingerprint fields: tech=%v cpes=%v meta=%v",
			got.Technologies, got.CPEs, got.FingerprintMetadata)
	}
}

func TestSSHRecordedDropbearMatches(t *testing.T) {
	service, got := recordedSSHService(t, "dropbear_2026.95_first_read.bin")

	if service.Version != "2026.95" {
		t.Errorf("Version = %q, want 2026.95", service.Version)
	}

	if !strings.HasPrefix(got.Banner, "SSH-2.0-dropbear_2026.95\r\n") || !strings.Contains(got.Banner, "kex-strict-s-v00@openssh.com") {
		t.Errorf("Banner = %q, want the whole recorded read", got.Banner)
	}
	if len(got.Technologies) != 1 || got.Technologies[0] != "dropbear" {
		t.Errorf("Technologies = %v, want [dropbear]", got.Technologies)
	}
	const wantCPE = "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2026.95:*:*:*:*:*:*:*"
	if !slices.Contains(got.CPEs, wantCPE) {
		t.Errorf("CPEs = %v, want to include %q", got.CPEs, wantCPE)
	}
	assertProductMetadata(t, got, "dropbear", map[string]any{
		"vendor":               "Matt Johnston",
		"product":              "Dropbear SSH",
		"detection_method":     "ssh_banner",
		"ssh_protocol_version": "2.0",
		"banner":               "SSH-2.0-dropbear_2026.95",
	})
}

func TestMakeSSHService_ProductBannerFingerprinting(t *testing.T) {
	tests := []struct {
		banner          string
		technology      string
		version         string
		cpe             string
		vendor          string
		product         string
		protocolVersion string
		bannerMetadata  string
	}{
		{"SSH-2.0-dropbear_2026.95", "dropbear", "2026.95", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2026.95:*:*:*:*:*:*:*", "Matt Johnston", "Dropbear SSH", "2.0", "SSH-2.0-dropbear_2026.95"},
		{"SSH-2.0-dropbear_2022.83", "dropbear", "2022.83", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2022.83:*:*:*:*:*:*:*", "Matt Johnston", "Dropbear SSH", "2.0", "SSH-2.0-dropbear_2022.83"},
		{"SSH-2.0-dropbear_0.52", "dropbear", "0.52", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:0.52:*:*:*:*:*:*:*", "Matt Johnston", "Dropbear SSH", "2.0", "SSH-2.0-dropbear_0.52"},
		{"SSH-2.0-Dropbear_2019.78", "dropbear", "2019.78", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2019.78:*:*:*:*:*:*:*", "Matt Johnston", "Dropbear SSH", "2.0", "SSH-2.0-Dropbear_2019.78"},
		{"SSH-2.0-dropbear_2022.83-1", "dropbear", "2022.83", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2022.83:*:*:*:*:*:*:*", "Matt Johnston", "Dropbear SSH", "2.0", "SSH-2.0-dropbear_2022.83-1"},
		{"SSH-2.0-OpenSSH_10.6", "openssh", "10.6", "cpe:2.3:a:openbsd:openssh:10.6:*:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "2.0", "SSH-2.0-OpenSSH_10.6"},
		{"SSH-2.0-OpenSSH_9.5 FreeBSD-20240318", "openssh", "9.5", "cpe:2.3:a:openbsd:openssh:9.5:*:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "2.0", "SSH-2.0-OpenSSH_9.5 FreeBSD-20240318"},
		{"SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4", "openssh", "10.0p2", "cpe:2.3:a:openbsd:openssh:10.0:p2:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "2.0", "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4"},
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20", "openssh", "9.6p1", "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "2.0", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"},
		{"SSH-1.99-OpenSSH_6.6.1p1", "openssh", "6.6.1p1", "cpe:2.3:a:openbsd:openssh:6.6.1:p1:*:*:*:*:*:*", "OpenBSD", "OpenSSH", "1.99", "SSH-1.99-OpenSSH_6.6.1p1"},
	}

	for _, tt := range tests {
		for _, misconfigs := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/misconfigs=%t", tt.banner, misconfigs), func(t *testing.T) {
				target := plugins.Target{Host: "product.local", Misconfigs: misconfigs}
				service := makeSSHService(target, plugins.ServiceSSH{Banner: tt.banner}, nil, false)
				got := decodeSSHService(t, service)

				if service.Version != tt.version {
					t.Errorf("Version = %q, want %q", service.Version, tt.version)
				}
				if len(got.Technologies) != 1 || got.Technologies[0] != tt.technology {
					t.Errorf("Technologies = %v, want [%s]", got.Technologies, tt.technology)
				}
				if !slices.Contains(got.CPEs, tt.cpe) {
					t.Errorf("CPEs = %v, want to include %q", got.CPEs, tt.cpe)
				}
				assertProductMetadata(t, got, tt.technology, map[string]any{
					"vendor":               tt.vendor,
					"product":              tt.product,
					"detection_method":     "ssh_banner",
					"ssh_protocol_version": tt.protocolVersion,
					"banner":               tt.bannerMetadata,
				})
			})
		}
	}
}

func TestMakeSSHService_ProductBannerNoMatch(t *testing.T) {
	banners := []string{
		"SSH-2.0-dropbear",
		"SSH-2.0-OpenSSH_9",
		"SSH-2.0-OpenSSH_8.0pre1",
		"SSH-2.0-OpenSSH_3.6.1sp1",
		"SSH-2.0-OpenSSH_for_Windows_9.5",
		"SSH-1.5-OpenSSH_7.4",
		"SSH-2.0-Foo OpenSSH_9.5",
		"SSH-2.0-libssh2_1.11.0",
		"SSH-2.0-dropbear_2022.83p1",
		"SSH-2.0-OpenSSH_9.5.",
		"SSH-2.0-OpenSSH_9.5p",
	}

	for _, banner := range banners {
		for _, misconfigs := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/misconfigs=%t", banner, misconfigs), func(t *testing.T) {
				target := plugins.Target{Host: "product.local", Misconfigs: misconfigs}
				service := makeSSHService(target, plugins.ServiceSSH{Banner: banner}, nil, false)
				got := decodeSSHService(t, service)

				if service.Version != "" {
					t.Errorf("Version = %q, want none", service.Version)
				}
				if len(got.Technologies) != 0 {
					t.Errorf("Technologies = %v, want none", got.Technologies)
				}
				if got.FingerprintMetadata != nil {
					t.Errorf("FingerprintMetadata = %v, want nil", got.FingerprintMetadata)
				}
				if hasProductCPE(got.CPEs) {
					t.Errorf("CPEs = %v, want no OpenSSH or Dropbear CPE", got.CPEs)
				}
				if got.Banner != banner {
					t.Errorf("Banner = %q, want %q", got.Banner, banner)
				}
			})
		}
	}
}

func TestMakeSSHService_ProductBannerNoFindings(t *testing.T) {
	for _, banner := range []string{"SSH-2.0-dropbear_2026.95", "SSH-2.0-OpenSSH_10.6"} {
		t.Run(banner, func(t *testing.T) {
			service := makeSSHService(plugins.Target{Host: "product.local", Misconfigs: true}, plugins.ServiceSSH{Banner: banner}, nil, false)
			if service == nil {
				t.Fatal("makeSSHService returned nil")
			}
			if len(service.SecurityFindings) != 0 {
				t.Errorf("SecurityFindings = %+v, want none", service.SecurityFindings)
			}
		})
	}
}

func TestSSHRecordedMinaSSHDMatches(t *testing.T) {
	service, got := recordedSSHService(t, "apache_mina_sshd_2.19.0_first_read.bin")

	if service.Protocol != plugins.ProtoSSH {
		t.Errorf("Protocol = %q, want %q", service.Protocol, plugins.ProtoSSH)
	}
	if service.Version != "2.19.0" {
		t.Errorf("Version = %q, want 2.19.0", service.Version)
	}
	if len(got.Technologies) != 1 || got.Technologies[0] != "apache-mina-sshd" {
		t.Errorf("Technologies = %v, want [apache-mina-sshd]", got.Technologies)
	}
	wantCPEs := []string{"cpe:2.3:a:apache:mina_sshd:2.19.0:*:*:*:*:*:*:*"}
	if !slices.Equal(got.CPEs, wantCPEs) {
		t.Errorf("CPEs = %v, want %v", got.CPEs, wantCPEs)
	}
	assertProductMetadata(t, got, "apache-mina-sshd", map[string]any{
		"vendor":               "Apache",
		"product":              "MINA SSHD",
		"detection_method":     "ssh_banner",
		"ssh_protocol_version": "2.0",
		"banner":               "SSH-2.0-APACHE-SSHD-2.19.0",
	})
}

func TestSSHRecordedErlangMatches(t *testing.T) {
	service, got := recordedSSHService(t, "erlang_ssh_5.2.9_first_read.bin")

	if service.Protocol != plugins.ProtoSSH {
		t.Errorf("Protocol = %q, want %q", service.Protocol, plugins.ProtoSSH)
	}
	if service.Version != "5.2.9" {
		t.Errorf("Version = %q, want 5.2.9", service.Version)
	}
	if !slices.Equal(got.Technologies, []string{"erlang-otp"}) {
		t.Errorf("Technologies = %v, want [erlang-otp]", got.Technologies)
	}
	wantCPEs := []string{
		`cpe:2.3:a:erlang:erlang\/otp:*:*:*:*:*:*:*:*`,
		`cpe:2.3:a:erlang:erlang\/ssh:5.2.9:*:*:*:*:*:*:*`,
	}
	if !slices.Equal(got.CPEs, wantCPEs) {
		t.Errorf("CPEs = %v, want %v", got.CPEs, wantCPEs)
	}
	assertProductMetadata(t, got, "erlang-otp", map[string]any{
		"vendor":               "Erlang",
		"product":              "Erlang/OTP SSH",
		"detection_method":     "ssh_banner",
		"ssh_protocol_version": "2.0",
		"banner":               "SSH-2.0-Erlang/5.2.9",
	})
}

func TestSSHRecordedGerritRejected(t *testing.T) {
	service, got := recordedSSHService(t, "gerrit_3.9.1_first_read.bin")

	if service.Protocol != plugins.ProtoSSH {
		t.Errorf("Protocol = %q, want %q", service.Protocol, plugins.ProtoSSH)
	}
	if service.Version != "" {
		t.Errorf("Version = %q, want none", service.Version)
	}
	if len(got.Technologies) != 0 || len(got.CPEs) != 0 || got.FingerprintMetadata != nil {
		t.Errorf("unrecognised recorded banner populated fingerprint fields: tech=%v cpes=%v meta=%v",
			got.Technologies, got.CPEs, got.FingerprintMetadata)
	}
}

func TestMakeSSHService_MoreProductBanners(t *testing.T) {
	tests := []struct {
		banner     string
		technology string
		version    string
		cpe        string
		vendor     string
		product    string
	}{
		{"SSH-2.0-mod_sftp/0.9.9", "proftpd", "", "cpe:2.3:a:proftpd:proftpd:*:*:*:*:*:*:*:*", "ProFTPD Project", "ProFTPD mod_sftp"},
		{"SSH-2.0-ROSSSH", "mikrotik-routeros", "", "cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*", "MikroTik", "RouterOS"},
		{"SSH-2.0-Serv-U_15.2.1.446", "serv-u", "15.2.1.446", "cpe:2.3:a:solarwinds:serv-u:15.2.1:*:*:*:*:*:*:*", "SolarWinds", "Serv-U"},
		{"SSH-2.0-NetScreen", "juniper-screenos", "", "cpe:2.3:o:juniper:screenos:*:*:*:*:*:*:*:*", "Juniper", "ScreenOS"},
	}

	for _, tt := range tests {
		for _, misconfigs := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/misconfigs=%t", tt.banner, misconfigs), func(t *testing.T) {
				target := plugins.Target{Host: "product.local", Misconfigs: misconfigs}
				service := makeSSHService(target, plugins.ServiceSSH{Banner: tt.banner}, nil, false)
				got := decodeSSHService(t, service)

				if service.Version != tt.version {
					t.Errorf("Version = %q, want %q", service.Version, tt.version)
				}
				if len(got.Technologies) != 1 || got.Technologies[0] != tt.technology {
					t.Errorf("Technologies = %v, want [%s]", got.Technologies, tt.technology)
				}
				if !slices.Equal(got.CPEs, []string{tt.cpe}) {
					t.Errorf("CPEs = %v, want [%q]", got.CPEs, tt.cpe)
				}
				assertProductMetadata(t, got, tt.technology, map[string]any{
					"vendor":               tt.vendor,
					"product":              tt.product,
					"detection_method":     "ssh_banner",
					"ssh_protocol_version": "2.0",
					"banner":               tt.banner,
				})
				if len(service.SecurityFindings) != 0 {
					t.Errorf("SecurityFindings = %+v, want none", service.SecurityFindings)
				}
			})
		}
	}
}

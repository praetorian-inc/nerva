package oseol

import (
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func TestEnrich_OSInventoryAndEOL(t *testing.T) {
	oldNow := now
	now = func() time.Time { return date(2026, time.July, 1) }
	t.Cleanup(func() { now = oldNow })
	tests := []struct {
		name, protocol, metadata, cpe, finding, evidence string
	}{
		{"ubuntu ssh", "ssh", `{"banner":"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.10"}`, "canonical:ubuntu_linux:16.04:", "os-eol", "OpenSSH_7.2"},
		{"centos http", "http", `{"response_headers":{"Server":["Apache/2.4.6 (CentOS)"]}}`, "centos:centos:7:", "os-eol", "CentOS"},
		{"fedora package", "ssh", `{"banner":"SSH-2.0-OpenSSH_9.0p1-1.fc38"}`, "fedoraproject:fedora:38:", "os-eol", ".fc38"},
		{"freebsd ftp", "ftp", `{"banner":"220 FreeBSD 12.4-RELEASE FTP server"}`, "freebsd:freebsd:12.4:", "os-eol", "FreeBSD 12.4"},
		{"cisco snmp", "snmp", `{"description":"Cisco IOS XE Software, Version 17.3.5, C9300 switch"}`, "cisco:ios_xe:17.3.5:", "os-eol", "17.3.5"},
		{"old fedora", "ftp", `{"banner":"220 FTP Fedora release 20"}`, "fedoraproject:fedora:20:", "os-eol", "Fedora"},
		{"old freebsd", "ftp", `{"banner":"220 FTP FreeBSD 8.4-RELEASE"}`, "freebsd:freebsd:8.4:", "os-eol", "FreeBSD"},
		{"iosxe extended banner", "snmp", `{"description":"Cisco IOS Software [IOS XE], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.6.5, RELEASE SOFTWARE"}`, "cisco:ios_xe:17.6.5:", "os-eol", "17.6.5"},
		{"windows iis6", "http", `{"response_headers":{"Server":["Microsoft-IIS/6.0"]}}`, "", "os-eol", "Server 2003"},
		{"windows smb", "smb", `{"os_version":"5.2.3790"}`, "", "os-eol", "NTLM version 5.2.3790"},
		{"windows rdp", "rdp", `{"fingerprint":"Windows Server 2003"}`, "microsoft:windows_server_2003:*:", "rdp-eol-os", "signature inference"},
		{"supported ubuntu", "https", `{"response_headers":{"Server":["Apache/2.4.58 (Ubuntu)"]}}`, "canonical:ubuntu_linux:24.04:", "", ""},
		{"unlisted ubuntu", "ssh", `{"banner":"Ubuntu 99.99"}`, "canonical:ubuntu_linux:99.99:", "", ""},
		{"stream not linux", "snmp", `{"description":"CentOS Stream 9"}`, "centos:centos_stream:9:", "", ""},
		{"freebsd release not openssh", "ssh", `{"banner":"SSH-2.0-OpenSSH_9.5 FreeBSD-20231004"}`, "", "", ""},
		{"iis inference cannot override explicit OS", "http", `{"response_headers":{"Server":["Microsoft-IIS/6.0 Ubuntu 24.04"]}}`, "canonical:ubuntu_linux:24.04:", "", ""},
		{"iis10 ambiguous", "http", `{"response_headers":{"Server":["Microsoft-IIS/10.0"]}}`, "", "", ""},
		{"nt10 ambiguous", "smb", `{"os_version":"10.0.17763"}`, "", "", ""},
		{"windows signature ambiguous", "rdp", `{"fingerprint":"Windows Server 2016 or 2019"}`, "", "", ""},
		{"cisco AP exception", "snmp", `{"description":"Cisco IOS XE Software, Version 17.3.5 Aironet access point"}`, "cisco:ios_xe:17.3.5:", "", ""},
		{"cisco unknown device", "http", `{"cpes":["cpe:2.3:o:cisco:ios_xe:17.3.5:*:*:*:*:*:*:*"]}`, "cisco:ios_xe:17.3.5:", "", ""},
		{"conflicting families", "ftp", `{"banner":"FreeBSD 12.4-RELEASE Ubuntu 24.04"}`, "", "", ""},
		{"generic linux", "http", `{"cpes":["cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"]}`, "", "", ""},
		{"unversioned OS blocks IIS guess", "http", `{"cpes":["cpe:/o:microsoft:windows_11"],"response_headers":{"Server":["Microsoft-IIS/6.0"]}}`, "", "", ""},
		{"generic kernel allows distro banner", "http", `{"cpes":["cpe:/o:linux:linux_kernel"],"response_headers":{"Server":["Ubuntu 24.04"]}}`, "canonical:ubuntu_linux:24.04:", "", ""},
		{"fedora cpe", "http", `{"cpes":["cpe:2.3:o:fedoraproject:fedora:38:*:*:*:*:*:*:*"]}`, "fedoraproject:fedora:38:", "os-eol", "cpe:2.3"},
		{"freebsd phpinfo", "http", `{"fingerprint_metadata":{"php":{"system":"FreeBSD host 12.4-RELEASE FreeBSD 12.4-RELEASE"}}}`, "freebsd:freebsd:12.4:", "os-eol", "12.4"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			service := &plugins.Service{Protocol: tc.protocol, Raw: json.RawMessage(tc.metadata)}
			Enrich(service, true)
			if tc.cpe != "" && !strings.Contains(string(service.Raw), tc.cpe) {
				t.Fatalf("missing CPE %s in %s", tc.cpe, service.Raw)
			}
			if tc.finding == "" {
				if len(service.SecurityFindings) != 0 {
					t.Fatalf("unexpected findings: %+v", service.SecurityFindings)
				}
			} else {
				if len(service.SecurityFindings) != 1 || service.SecurityFindings[0].ID != tc.finding {
					t.Fatalf("findings: %+v", service.SecurityFindings)
				}
				if !strings.Contains(service.SecurityFindings[0].Description, tc.evidence) {
					t.Fatalf("lost evidence: %+v", service.SecurityFindings)
				}
				if !strings.Contains(service.SecurityFindings[0].Description, "https://") {
					t.Fatal("missing lifecycle source")
				}
			}
			before, _ := json.Marshal(service)
			Enrich(service, true)
			after, _ := json.Marshal(service)
			if string(before) != string(after) {
				t.Fatalf("not idempotent:\n%s\n%s", before, after)
			}
		})
	}
}

func TestEnrich_NoMisconfigsStillRecordsOS(t *testing.T) {
	service := &plugins.Service{Protocol: "ftp", Raw: json.RawMessage(`{"banner":"FreeBSD 12.4-RELEASE FTP server","cpes":["cpe:2.3:a:proftpd:proftpd:1.3:*:*:*:*:*:*:*"],"extra":"keep"}`)}
	Enrich(service, false)
	if len(service.SecurityFindings) != 0 {
		t.Fatal("findings without --misconfigs")
	}
	for _, expected := range []string{"freebsd:freebsd:12.4:", "proftpd:proftpd:1.3:", `"extra":"keep"`} {
		if !strings.Contains(string(service.Raw), expected) {
			t.Fatalf("missing %s in %s", expected, service.Raw)
		}
	}
}

func TestEnrich_ConflictingReleasesDoNotEmitEOL(t *testing.T) {
	service := &plugins.Service{Protocol: "ssh", Raw: json.RawMessage(`{"banner":"Ubuntu 24.04","cpes":["cpe:2.3:o:canonical:ubuntu_linux:16.04:*:*:*:*:*:*:*"]}`)}
	Enrich(service, true)
	if len(service.SecurityFindings) != 0 {
		t.Fatalf("conflict emitted %+v", service.SecurityFindings)
	}
}

func TestEnrich_FedoraHostnameNotMisidentified(t *testing.T) {
	oldNow := now
	now = func() time.Time { return date(2026, time.July, 1) }
	t.Cleanup(func() { now = oldNow })

	// A hostname with an ".fcN" label is not an RPM dist tag and must not be read as Fedora N.
	hostname := &plugins.Service{Protocol: "ftp", Raw: json.RawMessage(`{"banner":"220 ftp.fc1.example.com FTP"}`)}
	Enrich(hostname, true)
	for _, finding := range hostname.SecurityFindings {
		if finding.ID == "os-eol" {
			t.Fatalf("hostname produced os-eol finding: %+v", hostname.SecurityFindings)
		}
	}
	if len(hostname.SecurityFindings) != 0 {
		t.Fatalf("unexpected findings: %+v", hostname.SecurityFindings)
	}
	if strings.Contains(string(hostname.Raw), "fedoraproject") {
		t.Fatalf("hostname identified as Fedora: %s", hostname.Raw)
	}

	// A real RPM dist tag (digit before .fcN) is still identified.
	dist := &plugins.Service{Protocol: "ssh", Raw: json.RawMessage(`{"banner":"SSH-2.0-OpenSSH_9.0p1-1.fc38"}`)}
	Enrich(dist, true)
	if len(dist.SecurityFindings) != 1 || dist.SecurityFindings[0].ID != "os-eol" {
		t.Fatalf("real dist tag lost Fedora finding: %+v", dist.SecurityFindings)
	}
	if !strings.Contains(string(dist.Raw), "fedoraproject:fedora:38:") {
		t.Fatalf("missing Fedora 38 CPE in %s", dist.Raw)
	}
}

func TestEnrich_Telnet(t *testing.T) {
	raw, _ := json.Marshal(map[string]string{"server_data": hex.EncodeToString([]byte("FreeBSD 12.4-RELEASE login:"))})
	service := &plugins.Service{Protocol: "telnet", Raw: raw}
	Enrich(service, true)
	if len(service.SecurityFindings) != 1 {
		t.Fatalf("findings: %+v", service.SecurityFindings)
	}
}

func TestEnrich_PreservesExistingFindingMetadata(t *testing.T) {
	service := &plugins.Service{Protocol: "rdp", Raw: json.RawMessage(`{"fingerprint":"Windows Server 2003"}`),
		SecurityFindings: []plugins.SecurityFinding{{ID: "rdp-eol-os", Severity: plugins.SeverityCritical,
			Title: "existing title", Description: "legacy finding", Impact: "existing impact", Recommendation: "existing remediation", CVSS: "existing vector"}}}
	Enrich(service, true)
	if len(service.SecurityFindings) != 1 {
		t.Fatalf("duplicate EOL findings: %+v", service.SecurityFindings)
	}
	finding := service.SecurityFindings[0]
	if finding.Severity != plugins.SeverityCritical || finding.Title != "existing title" || finding.Impact != "existing impact" || finding.Recommendation != "existing remediation" || finding.CVSS != "existing vector" {
		t.Fatalf("richer evidence discarded existing metadata: %+v", finding)
	}
	if !strings.Contains(finding.Description, "Lifecycle:") {
		t.Fatal("missing shared lifecycle explanation")
	}
}

func TestEnrich_LifecycleBoundary(t *testing.T) {
	oldNow := now
	t.Cleanup(func() { now = oldNow })
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{date(2024, time.May, 21), false},
		{date(2024, time.May, 22), true},
	} {
		now = func() time.Time { return tc.at }
		service := &plugins.Service{Protocol: "snmp", Raw: json.RawMessage(`{"description":"Fedora 38"}`)}
		Enrich(service, true)
		if (len(service.SecurityFindings) > 0) != tc.want {
			t.Fatalf("at %s: %+v", tc.at, service.SecurityFindings)
		}
	}
}

func TestEnrich_UbuntuRevisionCounterIsNotARelease(t *testing.T) {
	const prefix = "cpe:2.3:o:"
	const suffix = ":*:*:*:*:*:*:*"
	ubuntu := func(release string) string { return prefix + "canonical:ubuntu_linux:" + release + suffix }
	ubuntuRelease := regexp.MustCompile(`^cpe:2\.3:o:canonical:ubuntu_linux:[0-9]`)
	tests := []struct {
		name, protocol, raw string
		include, exclude    []string
		noUbuntuRelease     bool
	}{
		{name: "C1-ubuntu-9.6p1-counter-13.20", protocol: "ssh", raw: `{"banner":"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"}`,
			include: []string{ubuntu("24.04")}, exclude: []string{ubuntu("13.20")}},
		{name: "C2d-real-counter-13.14-noble", protocol: "ssh", raw: `{"banner":"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.14"}`,
			include: []string{ubuntu("24.04")}, exclude: []string{ubuntu("13.14")}},
		{name: "C3-counter-unknown-openssh-9.9-no-release", protocol: "ssh", raw: `{"banner":"SSH-2.0-OpenSSH_9.9p1 Ubuntu-3ubuntu13.20"}`,
			noUbuntuRelease: true},
		{name: "C4a-security-update-1ubuntu0.16.04.1", protocol: "ssh", raw: `{"banner":"SSH-2.0-OpenSSH_8.9p1 Ubuntu-1ubuntu0.16.04.1"}`,
			include: []string{ubuntu("16.04")}},
		{name: "C4b-nginx-0ubuntu0.16.04.2", protocol: "http", raw: `{"response_headers":{"Server":["nginx/1.10.3-0ubuntu0.16.04.2"]}}`,
			include: []string{ubuntu("16.04")}},
		{name: "C4c-ppa-plus-ubuntu22.04.1", protocol: "http", raw: `{"response_headers":{"Server":["Apache/2.4.62 (Ubuntu) PHP/8.1.34-9+ubuntu22.04.1+deb.sury.org+1"]}}`,
			include: []string{ubuntu("22.04")}},
		{name: "C4d-backport-tilde-ubuntu22.04.1-vs-table-24.04", protocol: "ssh", raw: `{"banner":"SSH-2.0-OpenSSH_9.6p1 1~ubuntu22.04.1"}`,
			include: []string{ubuntu("22.04")}},
		{name: "C4e-uppercase-Ubuntu0.16.04", protocol: "ssh", raw: `{"banner":"SSH-2.0-OpenSSH_8.9p1 Ubuntu-1Ubuntu0.16.04.1"}`,
			include: []string{ubuntu("16.04")}},
		{name: "C5-debian-13-openssh-10.0p2", protocol: "ssh", raw: `{"banner":"SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4"}`,
			include: []string{prefix + "debian:debian_linux:13" + suffix}, noUbuntuRelease: true},
		{name: "C6a-ppa-criterion-text", protocol: "ssh", raw: `{"banner":"1:8.1.2-1+ubuntu22.04.1+deb.sury.org+1"}`,
			include: []string{ubuntu("22.04")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			service := &plugins.Service{Protocol: tc.protocol, Raw: json.RawMessage(tc.raw)}
			Enrich(service, true)
			var metadata struct {
				CPEs []string `json:"cpes"`
			}
			if err := json.Unmarshal(service.Raw, &metadata); err != nil {
				t.Fatalf("invalid raw %s: %v", service.Raw, err)
			}
			for _, want := range tc.include {
				if !slices.Contains(metadata.CPEs, want) {
					t.Errorf("missing %s in cpes %q", want, metadata.CPEs)
				}
			}
			for _, banned := range tc.exclude {
				if slices.Contains(metadata.CPEs, banned) {
					t.Errorf("unexpected %s in cpes %q", banned, metadata.CPEs)
				}
			}
			if tc.noUbuntuRelease {
				for _, cpe := range metadata.CPEs {
					if ubuntuRelease.MatchString(cpe) {
						t.Errorf("unexpected Ubuntu release %s in cpes %q", cpe, metadata.CPEs)
					}
				}
			}
		})
	}
}

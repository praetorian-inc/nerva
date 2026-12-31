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

//go:build integration

package dtls

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
)

const startTimeout = 10 * time.Second

type interopCase struct {
	name    string
	args    []string
	version string
	suite   string
	want    []string
}

func requireEnv(t *testing.T, name, meaning string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Skipf("set %s to %s", name, meaning)
	}
	return value
}

// runInterop scans a fresh server from command for every scan of every case.
func runInterop(t *testing.T, cases []interopCase, command func(port int, args []string) *exec.Cmd) {
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := func(t *testing.T) string {
				port := freeUDPPort(t)
				startProcess(t, command(port, tc.args), port)
				return fmt.Sprintf("127.0.0.1:%d", port)
			}
			checkScan(t, start, testTimeout, tc.version, tc.suite, tc.want)
		})
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// udpBound reads the kernel's socket table, because probing the port by binding
// or sending to it would disturb the server.
func udpBound(t *testing.T, port int) bool {
	t.Helper()
	for _, path := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		table, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("socket table: %v", err)
		}
		if bytes.Contains(table, fmt.Appendf(nil, ":%04X ", port)) {
			return true
		}
	}
	return false
}

func startProcess(t *testing.T, cmd *exec.Cmd, port int) {
	t.Helper()
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	// s_server exits when its stdin closes.
	if _, err := cmd.StdinPipe(); err != nil {
		t.Fatalf("stdin: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", cmd.Path, err)
	}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		_ = cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
		if t.Failed() {
			t.Logf("%s:\n%s", strings.Join(cmd.Args, " "), output.String())
		}
	})

	deadline := time.After(startTimeout)
	for !udpBound(t, port) {
		select {
		case <-exited:
			t.Fatalf("server exited before binding port %d", port)
		case <-deadline:
			t.Fatalf("server did not bind port %d within %v", port, startTimeout)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// writeCertificate returns a file with a self-signed certificate and its key.
func writeCertificate(t *testing.T) string {
	t.Helper()
	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	content := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})...)
	path := filepath.Join(t.TempDir(), "server.pem")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	return path
}

func TestInterop_OpenSSL(t *testing.T) {
	openssl := requireEnv(t, "NERVA_TEST_OPENSSL", "an openssl 4.1 or later binary")
	certificate := writeCertificate(t)
	cases := []interopCase{
		{"DTLS 1.3 with MLKEM1024", []string{"-dtls1_3", "-groups", "MLKEM1024"}, "DTLS 1.3", suite13, nil},
		{"DTLS 1.3 with X25519", []string{"-dtls1_3", "-groups", "X25519"}, "DTLS 1.3", suite13, pqcNotSupported("X25519")},
		{"DTLS 1.2", []string{"-dtls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"}, "DTLS 1.2", suite12, tls13NotSupported("DTLS 1.2", "X25519")},
		{
			"DTLS 1.0", []string{"-dtls1", "-cipher", "DEFAULT:@SECLEVEL=0"},
			"DTLS 1.0", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", tls13NotSupported("DTLS 1.0", "X25519"),
		},
		{
			"DTLS 1.2 with ECDHE_PSK and an identity hint",
			[]string{"-dtls1_2", "-nocert", "-psk", "001122", "-psk_hint", "gateway", "-cipher", "ECDHE-PSK-CHACHA20-POLY1305"},
			"DTLS 1.2", "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", tls13NotSupported("DTLS 1.2", "X25519"),
		},
		{
			"PSK only, up to DTLS 1.3", []string{"-dtls", "-nocert", "-psk", "001122"},
			"DTLS 1.2", "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", nil,
		},
		{"PSK only, DTLS 1.3 only", []string{"-dtls1_3", "-nocert", "-psk", "001122"}, "", "", nil},
		{
			"DTLS 1.3 with a CCM suite",
			[]string{"-dtls1_3", "-ciphersuites", "TLS_AES_128_CCM_SHA256", "-groups", "X25519"},
			"DTLS 1.3", "TLS_AES_128_CCM_SHA256", pqcNotSupported("X25519"),
		},
	}
	runInterop(t, cases, func(port int, args []string) *exec.Cmd {
		base := []string{"s_server", "-accept", fmt.Sprintf("127.0.0.1:%d", port), "-cert", certificate}
		return exec.Command(openssl, slices.Concat(base, args)...)
	})
}

// TestCipherSuiteNames checks the names this package adds against OpenSSL's table.
func TestCipherSuiteNames(t *testing.T) {
	openssl := requireEnv(t, "NERVA_TEST_OPENSSL", "an openssl 4.1 or later binary")
	table, err := exec.Command(openssl, "ciphers", "-V", "-stdname",
		"-ciphersuites", "TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256", "ALL:@SECLEVEL=0").Output()
	if err != nil {
		t.Fatalf("openssl ciphers: %v", err)
	}
	names := map[string]string{}
	for line := range strings.Lines(string(table)) {
		if fields := strings.Fields(line); len(fields) > 2 {
			names[fields[0]] = fields[2]
		}
	}
	for id := range unnamedCipherSuites {
		key := fmt.Sprintf("0x%02X,0x%02X", uint16(id)>>8, uint16(id)&0xFF)
		if names[key] != cipherSuiteName(id) {
			t.Errorf("suite %s is named %s, want %q", key, cipherSuiteName(id), names[key])
		}
	}
}

func TestInterop_WolfSSL(t *testing.T) {
	root := requireEnv(t, "NERVA_TEST_WOLFSSL", "a wolfSSL source tree with a built examples/server/server")
	const version13Suite = "TLS_AES_256_GCM_SHA384"
	cases := []interopCase{
		{"DTLS 1.3 with SecP256r1MLKEM768", []string{"-v", "4", "--pqc", "SecP256r1MLKEM768"}, "DTLS 1.3", version13Suite, nil},
		{"DTLS 1.3 classical bound to one peer", []string{"-v", "4", "-Y"}, "DTLS 1.3", version13Suite, nil},
		{"DTLS 1.3 classical", []string{"-v", "4", "-Y", "-J", "n", "-i", "-x"}, "DTLS 1.3", version13Suite, pqcNotSupported("CurveP256")},
		{"DTLS 1.2", []string{"-v", "3"}, "DTLS 1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", tls13NotSupported("DTLS 1.2", "CurveP256")},
	}
	runInterop(t, cases, func(port int, args []string) *exec.Cmd {
		base := []string{"-u", "-d", "-p", fmt.Sprint(port)}
		cmd := exec.Command(filepath.Join(root, "examples", "server", "server"), slices.Concat(base, args)...)
		cmd.Dir = root
		return cmd
	})
}

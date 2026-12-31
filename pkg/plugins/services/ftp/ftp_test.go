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

package ftp

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ory/dockertest/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/praetorian-inc/nerva/pkg/test"
)

func TestFTP(t *testing.T) {
	testcases := []test.Testcase{
		{
			Description: "ftp",
			Port:        21,
			Protocol:    plugins.TCP,
			Expected: func(res *plugins.Service) bool {
				return res != nil
			},
			RunConfig: dockertest.RunOptions{
				Repository: "garethflowers/ftp-server",
				Env: []string{
					"FTP_USER=test",
					"FTP_PASS=test",
				},
			},
		},
	}

	p := &FTPPlugin{}

	for _, tc := range testcases {
		tc := tc
		t.Run(tc.Description, func(t *testing.T) {
			t.Parallel()
			err := test.RunTest(t, tc, p)
			if err != nil {
				t.Error(err)
			}
		})
	}
}

// TestFTPSecurityFindings verifies that security findings are set when FTP is detected via mock server.
func TestFTPSecurityFindings(t *testing.T) {
	banner := "220 (vsFTPd 3.0.5)\r\n"

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start mock server: %v", err)
	}
	defer listener.Close()

	tcpAddr := listener.Addr().(*net.TCPAddr)
	serverPort := tcpAddr.Port

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte(banner))
	}()

	time.Sleep(10 * time.Millisecond)

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", serverPort), 5*time.Second)
	if err != nil {
		t.Fatalf("Failed to connect to mock server: %v", err)
	}
	defer conn.Close()

	// Use port 21 so detection succeeds
	addrStr := "127.0.0.1:21"
	addrPort := netip.MustParseAddrPort(addrStr)
	target := plugins.Target{
		Host:       "127.0.0.1",
		Address:    addrPort,
		Misconfigs: true,
	}

	plugin := &FTPPlugin{}
	service, err := plugin.Run(conn, 5*time.Second, target)
	if err != nil {
		t.Fatalf("Run() returned unexpected error: %v", err)
	}
	if service == nil {
		t.Fatal("Run() returned nil, want non-nil service")
	}

	if len(service.SecurityFindings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(service.SecurityFindings))
	}
	if service.SecurityFindings[0].ID != "ftp-cleartext" {
		t.Errorf("expected finding ID 'ftp-cleartext', got %q", service.SecurityFindings[0].ID)
	}
	if service.SecurityFindings[0].Severity != plugins.SeverityLow {
		t.Errorf("expected severity low, got %s", service.SecurityFindings[0].Severity)
	}
	if service.AnonymousAccess {
		t.Error("expected AnonymousAccess to be false")
	}
}

func TestFTPAnonymousLoginIndependentOfBannerFamily(t *testing.T) {
	// I3: anonymous success must emit ftp-anonymous-login for more than one
	// banner family once isFTPBanner has already accepted the service.
	banners := []struct {
		name   string
		banner string
	}{
		{"generic-low-confidence", "220 Welcome\r\n"},
		{"vsftpd", "220 (vsFTPd 3.0.5)\r\n"},
		{"proftpd", "220 ProFTPD 1.3.5 Server (Debian)\r\n"},
		{"filezilla", "220 FileZilla Server version 0.9.60\r\n"},
		{"microsoft-iis", "220 Microsoft FTP Service\r\n"},
	}

	for _, tc := range banners {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()

			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = conn.Write([]byte(tc.banner))
				buf := make([]byte, 256)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				if strings.HasPrefix(string(buf[:n]), "USER anonymous") {
					_, _ = conn.Write([]byte("230 Login successful.\r\n"))
				}
			}()

			conn, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
			require.NoError(t, err)
			defer conn.Close()

			plugin := &FTPPlugin{}
			service, err := plugin.Run(conn, 5*time.Second, plugins.Target{
				Host:       "127.0.0.1",
				Address:    netip.MustParseAddrPort("127.0.0.1:21"),
				Misconfigs: true,
			})
			require.NoError(t, err)
			require.NotNil(t, service)
			assert.True(t, service.AnonymousAccess, "230 must set AnonymousAccess for family %s", tc.name)
			assert.Contains(t, securityFindingIDs(service), "ftp-anonymous-login")
		})
	}
}

// TestFTPAnonymousLoginSingleShot proves I5: one documented-default attempt
// (USER anonymous, conventional anonymous@example.com PASS only if 331). A
// password list would fail this. Rejected rows must still detect the service
// and keep the ftp-cleartext finding.
func TestFTPAnonymousLoginSingleShot(t *testing.T) {
	cases := []struct {
		name          string
		userReply     string
		passReply     string
		wantUSER      int
		wantPASS      int
		wantAnonymous bool
	}{
		{
			name:          "230-on-user",
			userReply:     "230 Login successful.\r\n",
			wantUSER:      1,
			wantPASS:      0,
			wantAnonymous: true,
		},
		{
			name:          "331-then-230",
			userReply:     "331 Please specify the password.\r\n",
			passReply:     "230 Login successful.\r\n",
			wantUSER:      1,
			wantPASS:      1,
			wantAnonymous: true,
		},
		{
			name:          "530-reject",
			userReply:     "530 Login incorrect.\r\n",
			wantUSER:      1,
			wantPASS:      0,
			wantAnonymous: false,
		},
		{
			name:          "331-then-530",
			userReply:     "331 Please specify the password.\r\n",
			passReply:     "530 Login incorrect.\r\n",
			wantUSER:      1,
			wantPASS:      1,
			wantAnonymous: false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var cmds []string

			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()

			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = conn.Write([]byte("220 (vsFTPd 3.0.5)\r\n"))
				buf := make([]byte, 256)
				for {
					n, err := conn.Read(buf)
					if err != nil || n == 0 {
						return
					}
					line := string(buf[:n])
					mu.Lock()
					cmds = append(cmds, line)
					mu.Unlock()
					switch {
					case strings.HasPrefix(line, "USER "):
						_, _ = conn.Write([]byte(tc.userReply))
					case strings.HasPrefix(line, "PASS"):
						if tc.passReply != "" {
							_, _ = conn.Write([]byte(tc.passReply))
						}
					}
				}
			}()

			conn, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
			require.NoError(t, err)
			defer conn.Close()

			plugin := &FTPPlugin{}
			service, err := plugin.Run(conn, 5*time.Second, plugins.Target{
				Host:       "127.0.0.1",
				Address:    netip.MustParseAddrPort("127.0.0.1:21"),
				Misconfigs: true,
			})
			require.NoError(t, err)
			require.NotNil(t, service)
			assert.Equal(t, tc.wantAnonymous, service.AnonymousAccess)

			mu.Lock()
			got := append([]string(nil), cmds...)
			mu.Unlock()

			userN, passN := 0, 0
			for _, c := range got {
				switch {
				case strings.HasPrefix(c, "USER "):
					userN++
					assert.Truef(t, strings.HasPrefix(c, "USER anonymous"), "documented default only, got %q", c)
				case strings.HasPrefix(c, "PASS"):
					passN++
					assert.Truef(t, strings.HasPrefix(c, "PASS anonymous@example.com"), "anonymous identification password, got %q", c)
				}
			}
			assert.Equal(t, tc.wantUSER, userN)
			assert.Equal(t, tc.wantPASS, passN)
			assert.Contains(t, securityFindingIDs(service), "ftp-cleartext")
			if tc.wantAnonymous {
				assert.Contains(t, securityFindingIDs(service), "ftp-anonymous-login")
			} else {
				assert.NotContains(t, securityFindingIDs(service), "ftp-anonymous-login")
			}
		})
	}
}

// runFTPMock starts a one-connection mock server running handler, dials it, and
// runs the plugin against it. The handler goroutine is released at test end.
func runFTPMock(t *testing.T, addr string, misconfigs bool, timeout time.Duration, handler func(net.Conn)) (*plugins.Service, error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		handler(conn)
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	return (&FTPPlugin{}).Run(conn, timeout, plugins.Target{
		Host:       "127.0.0.1",
		Address:    netip.MustParseAddrPort(addr),
		Misconfigs: misconfigs,
	})
}

// TestFTPMultilineWelcomeWithDigitContinuationThenAnonymous guards the
// textproto multiline framing: a continuation line starting with digits and a
// space ("100 users max") must not be mistaken for the final greeting line.
func TestFTPMultilineWelcomeWithDigitContinuationThenAnonymous(t *testing.T) {
	service, err := runFTPMock(t, "127.0.0.1:21", true, 5*time.Second, func(conn net.Conn) {
		for _, part := range []string{"220-Welcome\r\n", "100 users max\r\n", "220 Ready.\r\n"} {
			_, _ = conn.Write([]byte(part))
			time.Sleep(10 * time.Millisecond)
		}
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil || n == 0 {
			return
		}
		if strings.HasPrefix(string(buf[:n]), "USER anonymous") {
			_, _ = conn.Write([]byte("230 Login successful.\r\n"))
		}
	})
	require.NoError(t, err)
	require.NotNil(t, service)
	assert.True(t, service.AnonymousAccess)
	assert.Contains(t, securityFindingIDs(service), "ftp-anonymous-login")
}

// TestFTPNonFTPBannerReturnsImmediately proves a non-FTP banner is rejected
// without draining until the timeout.
func TestFTPNonFTPBannerReturnsImmediately(t *testing.T) {
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })

	start := time.Now()
	service, err := runFTPMock(t, "127.0.0.1:1234", true, 2*time.Second, func(conn net.Conn) {
		_, _ = conn.Write([]byte("+OK dovecot ready\r\n"))
		<-done // stay idle, connection open
	})
	elapsed := time.Since(start)

	require.NoError(t, err)
	assert.Nil(t, service)
	assert.Less(t, elapsed, 500*time.Millisecond)
}

// TestFTPMisconfigsFalseSendsNoUserCommand verifies the anonymous probe is
// skipped entirely when Misconfigs is disabled.
func TestFTPMisconfigsFalseSendsNoUserCommand(t *testing.T) {
	var mu sync.Mutex
	var received []string

	service, err := runFTPMock(t, "127.0.0.1:21", false, 5*time.Second, func(conn net.Conn) {
		_, _ = conn.Write([]byte("220 (vsFTPd 3.0.5)\r\n"))
		buf := make([]byte, 256)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				mu.Lock()
				received = append(received, string(buf[:n]))
				mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	})
	require.NoError(t, err)
	require.NotNil(t, service)
	assert.False(t, service.AnonymousAccess)
	assert.NotContains(t, securityFindingIDs(service), "ftp-anonymous-login")

	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	assert.Empty(t, received, "no commands may be sent when Misconfigs is false")
}

// TestFTPMultiline331ReplyDetectsAnonymous guards multiline 331- handling: the
// whole reply must be consumed before PASS is read.
func TestFTPMultiline331ReplyDetectsAnonymous(t *testing.T) {
	service, err := runFTPMock(t, "127.0.0.1:21", true, 5*time.Second, func(conn net.Conn) {
		_, _ = conn.Write([]byte("220 (vsFTPd 3.0.5)\r\n"))
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil || n == 0 || !strings.HasPrefix(string(buf[:n]), "USER anonymous") {
			return
		}
		_, _ = conn.Write([]byte("331-Guest login ok,\r\n"))
		time.Sleep(10 * time.Millisecond)
		_, _ = conn.Write([]byte("331 send your email as password.\r\n"))
		n, err = conn.Read(buf)
		if err != nil || n == 0 {
			return
		}
		if strings.HasPrefix(string(buf[:n]), "PASS") {
			_, _ = conn.Write([]byte("230 Logged in.\r\n"))
		}
	})
	require.NoError(t, err)
	require.NotNil(t, service)
	assert.True(t, service.AnonymousAccess)
	assert.Contains(t, securityFindingIDs(service), "ftp-anonymous-login")
}

// TestIsFTPBanner tests the core FTP detection logic with confidence scoring
func TestIsFTPBanner(t *testing.T) {
	tests := []struct {
		name       string
		banner     string
		port       uint16
		wantDetect bool
		wantConf   string
	}{
		// HIGH confidence - Port 21 + FTP keyword
		{"vsftpd on port 21", "220 (vsFTPd 2.0.1)\r\n", 21, true, "high"},
		{"ProFTPD on port 21", "220 ProFTPD 1.3.3a Server (Debian)\r\n", 21, true, "high"},
		{"Microsoft FTP on port 21", "220 Microsoft FTP Service\r\n", 21, true, "high"},
		{"Pure-FTPd on port 21", "220 Welcome to Pure-FTPd 1.0.36\r\n", 21, true, "high"},
		{"FileZilla on port 21", "220 FileZilla Server version 0.9.60\r\n", 21, true, "high"},
		{"wu-ftpd on port 21", "220 FTP server (Version wu-2.6.2-5) ready.\r\n", 21, true, "high"},
		{"Generic FTP on port 21", "220 FTP Server ready\r\n", 21, true, "high"},
		{"FTP lowercase on port 21", "220 ftp server ready\r\n", 21, true, "high"},
		{"FTPD uppercase on port 21", "220 FTPD ready\r\n", 21, true, "high"},
		{"FTP service on port 21", "220 FTP service ready\r\n", 21, true, "high"},

		// MEDIUM confidence - Non-standard port + FTP keyword
		{"FTP on port 2121", "220 (vsFTPd 3.0.3)\r\n", 2121, true, "medium"},
		{"FileZilla on port 2121", "220-FileZilla Server 1.9.4\r\n", 2121, true, "medium"},
		{"FTP on port 8021", "220 ProFTPD Server ready\r\n", 8021, true, "medium"},
		{"FTP on port 2221", "220 FTP Server ready\r\n", 2221, true, "medium"},
		{"FileZilla on port 9999", "220 FileZilla Server version 1.0.0\r\n", 9999, true, "medium"},

		// LOW confidence - Port 21 + No keyword (heuristic fallback)
		{"Generic 220 on port 21", "220 Server ready\r\n", 21, true, "low"},
		{"Numeric 220 on port 21", "220 Welcome\r\n", 21, true, "low"},
		{"Plain 220 on port 21", "220 \r\n", 21, true, "low"},

		// REJECT - PR #44 fix: SMTP on port 25
		{"Postfix SMTP on port 25", "220 smtp.example.com ESMTP Postfix\r\n", 25, false, ""},
		{"Exchange SMTP on port 25", "220 EX1.example.com Microsoft ESMTP MAIL Service\r\n", 25, false, ""},
		{"Sendmail on port 25", "220 hostname ESMTP Sendmail 8.15.2\r\n", 25, false, ""},
		{"Exim on port 25", "220 hostname ESMTP Exim 4.94.2\r\n", 25, false, ""},
		{"Generic SMTP on port 587", "220 mail.example.com ESMTP\r\n", 587, false, ""},
		{"SMTP on port 465", "220 mail.example.com ESMTP ready\r\n", 465, false, ""},

		// Edge case - FTP keyword on port 25 (legitimate if present)
		{"FTP keyword on port 25", "220 FTP server ready\r\n", 25, true, "medium"},

		// Edge cases - Empty and malformed
		{"Empty banner", "", 21, false, ""},
		{"No response code", "Hello World\r\n", 21, false, ""},
		{"Wrong response code", "500 Server error\r\n", 21, false, ""},
		{"Non-standard response", "Welcome to server\r\n", 21, false, ""},

		// Edge case - Mixed case FTP keywords
		{"FtP mixed case on port 21", "220 FtP server ready\r\n", 21, true, "high"},
		{"FTPD all caps on port 2121", "220 FTPD\r\n", 2121, true, "medium"},

		// Edge case - FTP in different positions
		{"FTP at end of banner", "220 Welcome to the FTP\r\n", 21, true, "high"},
		{"FTP Service phrase", "220 Microsoft FTP Service (Version 5.0)\r\n", 21, true, "high"},
		{"FTP server phrase", "220 Generic FTP server ready\r\n", 21, true, "high"},

		// Edge case - Similar but not FTP
		{"HTTP on port 80", "220 HTTP Server ready\r\n", 80, false, ""},
		{"SFTP (SSH FTP) on port 22", "220 SFTP ready\r\n", 22, true, "medium"}, // Contains FTP keyword
		{"TFTP on port 69", "220 TFTP ready\r\n", 69, true, "medium"},           // Contains FTP keyword
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detected, confidence := isFTPBanner(tt.banner, tt.port)
			assert.Equal(t, tt.wantDetect, detected, "Detection mismatch for: %s", tt.name)
			assert.Equal(t, tt.wantConf, confidence, "Confidence mismatch for: %s", tt.name)
		})
	}
}

func TestExtractFTPVersion(t *testing.T) {
	tests := []struct {
		name        string
		banner      string
		wantServer  string
		wantVersion string
	}{
		{"vsftpd 2.0.1", "220 (vsFTPd 2.0.1)\r\n", "vsftpd", "2.0.1"},
		{"vsftpd 3.0.3", "220 (vsFTPd 3.0.3)\r\n", "vsftpd", "3.0.3"},
		{"vsftpd 2.2.2", "220 Welcome (vsFTPd 2.2.2)\r\n", "vsftpd", "2.2.2"},

		{"ProFTPD 1.3.3a", "220 ProFTPD 1.3.3a Server (Debian)\r\n", "ProFTPD", "1.3.3a"},
		{"ProFTPD 1.3.5", "220 ProFTPD 1.3.5 Server\r\n", "ProFTPD", "1.3.5"},
		{"ProFTPD 1.3.7b", "220 ProFTPD 1.3.7b Server (Ubuntu)\r\n", "ProFTPD", "1.3.7b"},

		{"Pure-FTPd 1.0.36", "220 Welcome to Pure-FTPd 1.0.36\r\n", "Pure-FTPd", "1.0.36"},
		{"Pure-FTPd 1.0.49", "220 Pure-FTPd 1.0.49\r\n", "Pure-FTPd", "1.0.49"},
		{"PureFTPd 1.0.42", "220 PureFTPd 1.0.42\r\n", "Pure-FTPd", "1.0.42"},

		{"FileZilla 0.9.60", "220 FileZilla Server version 0.9.60\r\n", "FileZilla", "0.9.60"},
		{"FileZilla 1.5.0", "220 Welcome, FileZilla Server version 1.5.0\r\n", "FileZilla", "1.5.0"},
		{"FileZilla 1.9.4 modern", "220-FileZilla Server 1.9.4\r\n", "FileZilla", "1.9.4"},
		{"FileZilla 1.6.1 modern", "220 FileZilla Server 1.6.1\r\n", "FileZilla", "1.6.1"},

		{"IIS FTP 5.0", "220 Microsoft FTP Service (Version 5.0)\r\n", "Microsoft IIS", "5.0"},
		{"IIS FTP 7.5", "220 Microsoft FTP Service (Version 7.5)\r\n", "Microsoft IIS", "7.5"},
		{"IIS FTP 10.0", "220 host Microsoft FTP Service (Version 10.0)\r\n", "Microsoft IIS", "10.0"},

		{"wu-ftpd 2.6.2-5", "220 FTP server (Version wu-2.6.2-5) ready.\r\n", "wu-ftpd", "2.6.2-5"},
		{"wu-ftpd 2.6.1", "220 mailman FTP server (Version wu-2.6.1) ready.\r\n", "wu-ftpd", "2.6.1"},

		{"Generic with version", "220 FTP server (Version 1.2.3.4) ready\r\n", "Generic", "1.2.3.4"},
		{"Generic version alt", "220 FTP server (Version 4.5.6) ready\r\n", "Generic", "4.5.6"},

		{"Pure-FTPd no version", "220 Welcome to Pure-FTPd [privsep] [TLS]\r\n", "Pure-FTPd", ""},
		{"vsftpd no version", "220 vsFTPd ready\r\n", "vsftpd", ""},
		{"ProFTPD no version", "220 ProFTPD Server ready\r\n", "ProFTPD", ""},
		{"FileZilla no version", "220 FileZilla Server ready\r\n", "FileZilla", ""},
		{"Microsoft FTP no version", "220 Microsoft FTP Service\r\n", "Microsoft IIS", ""},

		{"Wing 3.2.4", "220 Wing FTP Server 3.2.4 ready...\r\n", "Wing FTP Server", "3.2.4"},
		{"Wing lowercase with v prefix", "220 wing ftp server v3.2.4 ready...\r\n", "Wing FTP Server", "3.2.4"},
		{"Wing version at end of banner", "220 Wing FTP Server 3.2.4", "Wing FTP Server", "3.2.4"},
		{"Wing malformed version", "220 Wing FTP Server 3.2.4beta ready...\r\n", "Wing FTP Server", ""},

		{"CrushFTP is not Wing", "220 Welcome to CrushFTP!\r\n", "", ""},
		{"GoAnywhere is not Wing", "220 GoAnywhere FTP Server ready\r\n", "", ""},
		{"Drawing FTP Server is not Wing", "220 Drawing FTP Server 3.2.4 ready\r\n", "", ""},

		{"No server - generic", "220 FTP Server ready\r\n", "", ""},
		{"No server - simple", "220 FTP\r\n", "", ""},
		{"Empty banner", "", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, version := extractFTPVersion(tt.banner)
			assert.Equal(t, tt.wantServer, server, "Server mismatch for: %s", tt.name)
			assert.Equal(t, tt.wantVersion, version, "Version mismatch for: %s", tt.name)
		})
	}
}

// TestBuildFTPCPE tests CPE generation from server type and version
func TestBuildFTPCPE(t *testing.T) {
	tests := []struct {
		name    string
		server  string
		version string
		wantCPE string
	}{
		// Valid CPE generation
		{"vsftpd", "vsftpd", "2.0.1", "cpe:2.3:a:vsftpd:vsftpd:2.0.1:*:*:*:*:*:*:*"},
		{"ProFTPD", "ProFTPD", "1.3.3a", "cpe:2.3:a:proftpd:proftpd:1.3.3a:*:*:*:*:*:*:*"},
		{"Pure-FTPd", "Pure-FTPd", "1.0.36", "cpe:2.3:a:pureftpd:pure-ftpd:1.0.36:*:*:*:*:*:*:*"},
		{"FileZilla", "FileZilla", "0.9.60", "cpe:2.3:a:filezilla-project:filezilla_server:0.9.60:*:*:*:*:*:*:*"},
		{"Microsoft IIS", "Microsoft IIS", "5.0", "cpe:2.3:a:microsoft:ftp_service:5.0:*:*:*:*:*:*:*"},

		// CPE with wildcard version - known server, unknown version (matches RMI/Wappalyzer pattern)
		{"vsftpd no version", "vsftpd", "", "cpe:2.3:a:vsftpd:vsftpd:*:*:*:*:*:*:*:*"},
		{"ProFTPD no version", "ProFTPD", "", "cpe:2.3:a:proftpd:proftpd:*:*:*:*:*:*:*:*"},
		{"Pure-FTPd no version", "Pure-FTPd", "", "cpe:2.3:a:pureftpd:pure-ftpd:*:*:*:*:*:*:*:*"},
		{"FileZilla no version", "FileZilla", "", "cpe:2.3:a:filezilla-project:filezilla_server:*:*:*:*:*:*:*:*"},
		{"Microsoft IIS no version", "Microsoft IIS", "", "cpe:2.3:a:microsoft:ftp_service:*:*:*:*:*:*:*:*"},

		// No CPE generation - empty server
		{"Empty server", "", "1.0.0", ""},

		// No CPE generation - unknown server (not in cpeVendors map)
		{"Unknown server", "UnknownFTP", "1.0.0", ""},
		{"Unknown server no version", "UnknownFTP", "", ""},

		// No CPE generation - both empty
		{"Both empty", "", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cpe := buildFTPCPE(tt.server, tt.version)
			assert.Equal(t, tt.wantCPE, cpe, "CPE mismatch for: %s", tt.name)
		})
	}
}

func TestFTPWingBanner(t *testing.T) {
	tests := []struct {
		name        string
		greeting    string
		wantVersion string
		wantCPE     string
	}{
		{"versionless", "220 Wing FTP Server ready... (UNREGISTERED WING FTP SERVER)\r\n", "", "cpe:2.3:a:wftpserver:wing_ftp_server:*:*:*:*:*:*:*:*"},
		{"multiline", "220-Authorized users only\r\n220-Wing FTP Server 3.2.4 ready...\r\n220 Welcome\r\n", "3.2.4", "cpe:2.3:a:wftpserver:wing_ftp_server:3.2.4:*:*:*:*:*:*:*"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service, err := runFTPMock(t, "127.0.0.1:21", false, 5*time.Second, func(conn net.Conn) {
				_, _ = conn.Write([]byte(tt.greeting))
			})
			require.NoError(t, err)
			require.NotNil(t, service)
			payload, ok := service.Metadata().(plugins.ServiceFTP)
			require.True(t, ok)

			assert.Equal(t, tt.wantVersion, service.Version)
			assert.Equal(t, []string{tt.wantCPE}, payload.CPEs)
			assert.Equal(t, "high", payload.Confidence)
		})
	}
}

func securityFindingIDs(s *plugins.Service) []string {
	ids := make([]string, 0, len(s.SecurityFindings))
	for _, f := range s.SecurityFindings {
		ids = append(ids, f.ID)
	}
	return ids
}

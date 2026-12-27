package smtp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func TestSMTPSTARTTLSThenTLS10EmitsWeakVersionNotCleartext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSMTPSTARTTLSThen10(c)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	conn, err := net.DialTimeout("tcp", tcpAddr.String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	service, err := (&SMTPPlugin{}).Run(conn, 2*time.Second, plugins.Target{
		Host:       "127.0.0.1",
		Address:    netip.MustParseAddrPort(tcpAddr.String()),
		Misconfigs: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if service == nil {
		t.Fatal("nil service")
	}
	ids := map[string]bool{}
	for _, f := range service.SecurityFindings {
		ids[f.ID] = true
	}
	if !ids["smtp-cleartext"] {
		t.Fatalf("STARTTLS-then-1.0 missing smtp-cleartext (plaintext listener still open): %+v", service.SecurityFindings)
	}
	if !ids["tls-weak-version-10"] {
		t.Fatalf("missing tls-weak-version-10: %+v", service.SecurityFindings)
	}
	if service.TLS {
		t.Fatal("opportunistic STARTTLS must not set Service.TLS (implicit TLS only)")
	}
}

func serveSMTPSTARTTLSThen10(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte("220 mail.example.com ESMTP\r\n"))
	buf := make([]byte, 512)
	if _, err := c.Read(buf); err != nil {
		return
	}
	_, _ = c.Write([]byte("250-mail.example.com\r\n250-STARTTLS\r\n250 AUTH LOGIN\r\n"))
	n, err := c.Read(buf)
	if err != nil {
		return
	}
	if n >= 4 && string(buf[:4]) == "MAIL" {
		_, _ = c.Write([]byte("550 no relay\r\n"))
		if _, err := c.Read(buf); err != nil {
			return
		}
	}
	_, _ = c.Write([]byte("220 ready\r\n"))
	writeTLS10ServerHello(c)
}

func writeTLS10ServerHello(c net.Conn) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return
	}
	shBody := []byte{0x03, 0x01}
	shBody = append(shBody, make([]byte, 32)...)
	shBody = append(shBody, 0x00, 0x00, 0x2f, 0x00)
	hs := []byte{0x02, 0x00, 0x00, byte(len(shBody))}
	hs = append(hs, shBody...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	_, _ = c.Write(append(rec, hs...))
}

type smtpSTARTTLSServerOpts struct {
	mailFromReply           string
	closeAfterMailFrom      bool
	starttlsAfterMailFrom   string
	starttlsClean           string
	tlsCfg                  *tls.Config
	tls10Raw                bool
	closeListenerAfterFirst bool
	accepted                *atomic.Int32
}

func startMockSTARTTLSSMTPServer(t *testing.T, opts smtpSTARTTLSServerOpts) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var (
		mu    sync.Mutex
		conns []net.Conn
		wg    sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if opts.accepted != nil {
				opts.accepted.Add(1)
			}
			if opts.closeListenerAfterFirst {
				_ = ln.Close()
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				serveMockSTARTTLSSMTP(conn, opts)
			}(c)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})

	return ln.Addr().String()
}

func serveMockSTARTTLSSMTP(c net.Conn, opts smtpSTARTTLSServerOpts) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("220 mail.example.com ESMTP\r\n")); err != nil {
		return
	}
	sawMailFrom := false
	for {
		line, err := readSMTPLine(c)
		if err != nil {
			return
		}
		upper := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			if _, err := c.Write([]byte("250-mail.example.com\r\n250-STARTTLS\r\n250 AUTH LOGIN\r\n")); err != nil {
				return
			}
		case strings.HasPrefix(upper, "MAIL"):
			sawMailFrom = true
			reply := opts.mailFromReply
			if reply == "" {
				reply = "550 no relay\r\n"
			}
			if _, err := c.Write([]byte(reply)); err != nil {
				return
			}
			if opts.closeAfterMailFrom {
				return
			}
		case strings.HasPrefix(upper, "STARTTLS"):
			reply := opts.starttlsClean
			if sawMailFrom {
				reply = opts.starttlsAfterMailFrom
			}
			if _, err := c.Write([]byte(reply)); err != nil {
				return
			}
			if !strings.HasPrefix(reply, "220") {
				continue
			}
			if opts.tls10Raw {
				writeTLS10ServerHello(c)
				return
			}
			if opts.tlsCfg != nil {
				srv := tls.Server(c, opts.tlsCfg)
				if srv.Handshake() == nil {
					_, _ = io.Copy(io.Discard, srv)
				}
			}
			return
		case strings.HasPrefix(upper, "QUIT"):
			_, _ = c.Write([]byte("221 Bye\r\n"))
			return
		default:
			if _, err := c.Write([]byte("502 Command not implemented\r\n")); err != nil {
				return
			}
		}
	}
}

func readSMTPLine(c net.Conn) (string, error) {
	var line []byte
	var b [1]byte
	for len(line) < 1024 {
		n, err := c.Read(b[:])
		if n > 0 {
			line = append(line, b[0])
			if b[0] == '\n' {
				return string(line), nil
			}
		}
		if err != nil {
			return string(line), err
		}
	}
	return string(line), nil
}

func newTLS12ClassicalConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mail.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
}

func findingIDMap(findings []plugins.SecurityFinding) map[string]bool {
	ids := make(map[string]bool, len(findings))
	for _, f := range findings {
		ids[f.ID] = true
	}
	return ids
}

func TestSMTPSTARTTLSFallback(t *testing.T) {
	tls12Cfg := newTLS12ClassicalConfig(t)

	tests := []struct {
		name           string
		opts           smtpSTARTTLSServerOpts
		wantFindings   []string
		forbidFindings []string
		forbidTLSPref  bool
	}{
		{
			name: "mail_from_rejected_451_socket_closed_tls12_fallback",
			opts: smtpSTARTTLSServerOpts{
				mailFromReply:      "451 5.7.3 STARTTLS is required to send mail\r\n",
				closeAfterMailFrom: true,
				starttlsClean:      "220 Ready to start TLS\r\n",
				tlsCfg:             tls12Cfg,
			},
			wantFindings:   []string{"smtp-cleartext", plugins.FindingTLSNoTLS13, plugins.FindingTLSNoPQC},
			forbidFindings: []string{"smtp-open-relay"},
		},
		{
			name: "mail_from_rejected_451_socket_closed_tls10_fallback",
			opts: smtpSTARTTLSServerOpts{
				mailFromReply:      "451 5.7.3 STARTTLS is required to send mail\r\n",
				closeAfterMailFrom: true,
				starttlsClean:      "220 Ready to start TLS\r\n",
				tls10Raw:           true,
			},
			wantFindings:   []string{"smtp-cleartext", "tls-weak-version-10", plugins.FindingTLSNoTLS13, plugins.FindingTLSNoPQC},
			forbidFindings: []string{"smtp-open-relay"},
		},
		{
			name: "post_mail_from_starttls_503_kept_open_tls12_fallback",
			opts: smtpSTARTTLSServerOpts{
				mailFromReply:         "550 no relay\r\n",
				starttlsAfterMailFrom: "503 Bad sequence of commands\r\n",
				starttlsClean:         "220 Ready to start TLS\r\n",
				tlsCfg:                tls12Cfg,
			},
			wantFindings:   []string{"smtp-cleartext", plugins.FindingTLSNoTLS13, plugins.FindingTLSNoPQC},
			forbidFindings: []string{"smtp-open-relay"},
		},
		{
			name: "starttls_refused_454_initial_and_retry",
			opts: smtpSTARTTLSServerOpts{
				mailFromReply:         "550 no relay\r\n",
				starttlsAfterMailFrom: "454 TLS not available\r\n",
				starttlsClean:         "454 TLS not available\r\n",
			},
			wantFindings:   []string{"smtp-cleartext"},
			forbidFindings: []string{"smtp-open-relay"},
			forbidTLSPref:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := startMockSTARTTLSSMTPServer(t, tc.opts)
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			require.NoError(t, err)
			defer conn.Close()

			service, err := (&SMTPPlugin{}).Run(conn, 2*time.Second, plugins.Target{
				Host:       "127.0.0.1",
				Address:    netip.MustParseAddrPort(addr),
				Misconfigs: true,
			})
			require.NoError(t, err)
			require.NotNil(t, service)
			assert.False(t, service.TLS)

			ids := findingIDMap(service.SecurityFindings)
			for _, want := range tc.wantFindings {
				assert.True(t, ids[want], "expected finding %q in %+v", want, service.SecurityFindings)
			}
			for _, forbid := range tc.forbidFindings {
				assert.False(t, ids[forbid], "unexpected finding %q in %+v", forbid, service.SecurityFindings)
			}
			if tc.forbidTLSPref {
				for _, f := range service.SecurityFindings {
					assert.False(t, strings.HasPrefix(f.ID, "tls-"), "unexpected TLS finding %q in %+v", f.ID, service.SecurityFindings)
				}
			}
		})
	}
}

func TestSMTPSTARTTLSFallbackUsesTargetDialTCP(t *testing.T) {
	initialAddr := startMockSTARTTLSSMTPServer(t, smtpSTARTTLSServerOpts{
		mailFromReply:           "451 5.7.3 STARTTLS is required to send mail\r\n",
		closeAfterMailFrom:      true,
		closeListenerAfterFirst: true,
	})
	fallbackAddr := startMockSTARTTLSSMTPServer(t, smtpSTARTTLSServerOpts{
		mailFromReply:         "550 unexpected MAIL FROM on fallback\r\n",
		starttlsAfterMailFrom: "503 unexpected MAIL FROM on fallback\r\n",
		starttlsClean:         "220 Ready to start TLS\r\n",
		tlsCfg:                newTLS12ClassicalConfig(t),
	})

	conn, err := net.DialTimeout("tcp", initialAddr, 2*time.Second)
	require.NoError(t, err)
	defer conn.Close()

	var (
		mu          sync.Mutex
		dialedAddrs []string
	)
	service, err := (&SMTPPlugin{}).Run(conn, 2*time.Second, plugins.Target{
		Host:       "127.0.0.1",
		Address:    netip.MustParseAddrPort(initialAddr),
		Misconfigs: true,
		DialTCP: func(address string, timeout time.Duration) (net.Conn, error) {
			mu.Lock()
			dialedAddrs = append(dialedAddrs, address)
			mu.Unlock()
			return net.DialTimeout("tcp", fallbackAddr, timeout)
		},
	})
	require.NoError(t, err)
	require.NotNil(t, service)
	assert.False(t, service.TLS)

	mu.Lock()
	gotAddrs := append([]string(nil), dialedAddrs...)
	mu.Unlock()
	require.NotEmpty(t, gotAddrs)
	assert.Equal(t, initialAddr, gotAddrs[0])

	ids := findingIDMap(service.SecurityFindings)
	assert.True(t, ids["smtp-cleartext"], "expected smtp-cleartext in %+v", service.SecurityFindings)
	assert.True(t, ids[plugins.FindingTLSNoTLS13], "expected %s in %+v", plugins.FindingTLSNoTLS13, service.SecurityFindings)
	assert.True(t, ids[plugins.FindingTLSNoPQC], "expected %s in %+v", plugins.FindingTLSNoPQC, service.SecurityFindings)
	assert.False(t, ids["smtp-open-relay"], "unexpected smtp-open-relay in %+v", service.SecurityFindings)
}

func TestSMTPSTARTTLSSucceedsInPlaceNoExtraInitialConnection(t *testing.T) {
	var accepted atomic.Int32
	addr := startMockSTARTTLSSMTPServer(t, smtpSTARTTLSServerOpts{
		mailFromReply:         "550 no relay\r\n",
		starttlsAfterMailFrom: "220 Ready to start TLS\r\n",
		starttlsClean:         "220 Ready to start TLS\r\n",
		tlsCfg:                newTLS12ClassicalConfig(t),
		accepted:              &accepted,
	})

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	defer conn.Close()

	service, err := (&SMTPPlugin{}).Run(conn, 2*time.Second, plugins.Target{
		Host:       "127.0.0.1",
		Address:    netip.MustParseAddrPort(addr),
		Misconfigs: true,
		DialTCP: func(address string, timeout time.Duration) (net.Conn, error) {
			return nil, errors.New("followup dial disabled")
		},
	})
	require.NoError(t, err)
	require.NotNil(t, service)
	assert.False(t, service.TLS)
	assert.Equal(t, int32(1), accepted.Load())

	ids := findingIDMap(service.SecurityFindings)
	assert.True(t, ids["smtp-cleartext"], "expected smtp-cleartext in %+v", service.SecurityFindings)
	assert.True(t, ids["tls-self-signed"], "expected tls-self-signed from in-place TLS upgrade in %+v", service.SecurityFindings)
	assert.False(t, ids["smtp-open-relay"], "unexpected smtp-open-relay in %+v", service.SecurityFindings)
}

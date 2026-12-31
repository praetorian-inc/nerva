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

package fgfm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testTimeout = 5 * time.Second

type countingProbeConn struct {
	net.Conn
	dials int
}

func (c *countingProbeConn) Unwrap() net.Conn { return c.Conn }

func (c *countingProbeConn) DialRawTCP() (net.Conn, error) {
	c.dials++
	return net.Dial("tcp", c.RemoteAddr().String())
}

func fortinetSubject(organizationalUnit string) pkix.Name {
	return pkix.Name{
		CommonName:         "FMG-VM0000000000",
		Organization:       []string{"Fortinet"},
		OrganizationalUnit: []string{organizationalUnit},
	}
}

func fgfmTarget(port uint16) plugins.Target {
	return plugins.Target{Address: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
}

func selfSignedCertificate(t *testing.T, subject pkix.Name) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      subject,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func dialFixture(t *testing.T, subject pkix.Name) (*tls.Conn, <-chan int64) {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{selfSignedCertificate(t, subject)},
		MinVersion:   tls.VersionTLS13,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	applicationBytes := make(chan int64, 1)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(testTimeout))
				received, _ := io.Copy(io.Discard, conn)
				select {
				case applicationBytes <- received:
				default:
				}
			}()
		}
	}()

	conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn, applicationBytes
}

func TestFGFMPlugin_Run(t *testing.T) {
	missingOrganization := fortinetSubject("FortiManager")
	missingOrganization.Organization = nil
	wrongOrganization := fortinetSubject("FortiManager")
	wrongOrganization.Organization = []string{"Fortinet Reseller"}

	tests := []struct {
		name         string
		subject      pkix.Name
		port         uint16
		misconfigs   bool
		wantDetected bool
	}{
		{name: "FortiManager certificate", subject: fortinetSubject("FortiManager"), port: 541, wantDetected: true},
		{name: "misconfiguration checks", subject: fortinetSubject("FortiManager"), port: 541, misconfigs: true, wantDetected: true},
		{name: "FortiManager certificate on another port", subject: fortinetSubject("FortiManager"), port: 8443},
		{name: "FortiGate certificate", subject: fortinetSubject("FortiGate"), port: 541},
		{name: "FortiAnalyzer certificate", subject: fortinetSubject("FortiAnalyzer"), port: 541},
		{name: "missing organization", subject: missingOrganization, port: 541},
		{name: "wrong organization", subject: wrongOrganization, port: 541},
		{name: "generic certificate", subject: pkix.Name{CommonName: "FortiManager"}, port: 541},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tlsConn, applicationBytes := dialFixture(t, tt.subject)
			probeConn := &countingProbeConn{Conn: tlsConn}
			var conn net.Conn = tlsConn
			if tt.misconfigs {
				conn = probeConn
			}
			target := fgfmTarget(tt.port)
			target.Misconfigs = tt.misconfigs

			service, err := (&FGFMPlugin{}).Run(conn, testTimeout, target)
			require.NoError(t, err)
			if tt.misconfigs {
				assert.Positive(t, probeConn.dials)
			} else {
				require.NoError(t, tlsConn.Close())
				assert.Zero(t, <-applicationBytes)
			}
			if !tt.wantDetected {
				assert.Nil(t, service)
				return
			}

			require.NotNil(t, service)
			assert.Equal(t, "fgfm", service.Protocol)
			assert.True(t, service.TLS)
			assert.Equal(t, "tcptls", service.Transport)
			assert.Empty(t, service.Version)
			assert.Equal(t, tt.misconfigs, len(service.SecurityFindings) > 0)
			assert.Equal(t, plugins.ServiceFGFM{
				Product:     "FortiManager",
				CertSubject: "FMG-VM0000000000",
				CPEs:        []string{"cpe:2.3:a:fortinet:fortimanager:*:*:*:*:*:*:*:*"},
			}, service.Metadata())
		})
	}
}

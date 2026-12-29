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

package scan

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
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const wantFortiManagerCPE = "cpe:2.3:a:fortinet:fortimanager:*:*:*:*:*:*:*:*"

func TestFortiManagerWebUI_EndToEnd(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/p/login/", http.StatusFound)
		case "/p/login/":
			_, _ = io.WriteString(w, `<title>FortiManager-VM64</title><span class="platform">FMG-VM64</span>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	config := &Config{DefaultTimeout: 2 * time.Second}
	services, err := config.SimpleScanTarget(plugins.Target{Address: netip.MustParseAddrPort(server.Listener.Addr().String())})
	require.NoError(t, err)
	require.Len(t, services, 1)
	assert.Equal(t, plugins.ProtoHTTPS, services[0].Protocol)

	metadata, ok := services[0].Metadata().(plugins.ServiceHTTPS)
	require.True(t, ok)
	assert.Equal(t, []string{"fortinet-fortimanager"}, metadata.Technologies)
	assert.Equal(t, []string{wantFortiManagerCPE}, metadata.CPEs)
	assert.Equal(t, "FMG-VM64", metadata.FingerprintMetadata["fortinet-fortimanager"]["platform"])
}

func TestFortiManagerFGFM_EndToEnd(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:         "FMG-VM0000000000",
			Organization:       []string{"Fortinet"},
			OrganizationalUnit: []string{"FortiManager"},
		},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	backend := startUnclaimedTCPServer(t, serveTLSHandshake(&tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		ClientAuth:   tls.RequireAnyClientCert,
		MinVersion:   tls.VersionTLS13,
	}))
	target := plugins.Target{Address: netip.MustParseAddrPort("127.0.0.2:541")}
	proxy, connects := startFixtureConnectProxy(t, target.Address.String(), net.JoinHostPort("127.0.0.1", strconv.Itoa(int(backend))))

	config := &Config{DefaultTimeout: 2 * time.Second, FastMode: true, Proxy: proxy}
	services, err := config.SimpleScanTarget(target)
	require.NoError(t, err)
	assert.Positive(t, connects.Load())
	require.Len(t, services, 1)
	assert.Equal(t, "fgfm", services[0].Protocol)
	assert.True(t, services[0].TLS)
	assert.Equal(t, plugins.ServiceFGFM{
		Product:     "FortiManager",
		CertSubject: "FMG-VM0000000000",
		CPEs:        []string{wantFortiManagerCPE},
	}, services[0].Metadata())
}

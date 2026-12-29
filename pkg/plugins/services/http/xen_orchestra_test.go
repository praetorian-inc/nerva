package http

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const xenOrchestraServerCPE = "cpe:2.3:a:xen-orchestra:xen_orchestra_server:5.217.0:*:*:*:*:*:*:*"

type httpPayload struct {
	Technologies        []string                  `json:"technologies"`
	CPEs                []string                  `json:"cpes"`
	FingerprintMetadata map[string]map[string]any `json:"fingerprint_metadata"`
}

func xenOrchestraHandler(t *testing.T, serveAPI http.HandlerFunc) http.Handler {
	t.Helper()
	signIn, err := os.ReadFile("../../fingerprinters/testdata/xen_orchestra_signin_local.html")
	require.NoError(t, err)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/signin", http.StatusFound) })
	mux.HandleFunc("/signin", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(signIn)
	})
	mux.HandleFunc("/api/", serveAPI)
	return mux
}

func serveXenOrchestraVersion(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	if _, _, err := conn.Read(r.Context()); err != nil {
		return
	}
	_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"jsonrpc":"2.0","id":1,"result":"5.217.0"}`))
	_, _, _ = conn.Read(r.Context())
}

func runAgainst(t *testing.T, server *httptest.Server, target plugins.Target) (*plugins.Service, httpPayload) {
	t.Helper()
	httpsPlugin := newHTTPSPlugin(t)
	address := server.Listener.Addr().String()
	target.Address = netip.MustParseAddrPort(address)

	var plugin plugins.Plugin = &HTTPPlugin{analyzer: httpsPlugin.analyzer}
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	require.NoError(t, err)
	if server.TLS != nil {
		plugin = httpsPlugin
		trustedCerts := x509.NewCertPool()
		trustedCerts.AddCert(server.Certificate())
		conn = tls.Client(conn, &tls.Config{RootCAs: trustedCerts, ServerName: "example.com", MinVersion: tls.VersionTLS12})
	}
	defer func() { _ = conn.Close() }()

	service, err := plugin.Run(conn, 5*time.Second, target)
	require.NoError(t, err)
	require.NotNil(t, service)
	var payload httpPayload
	require.NoError(t, json.Unmarshal(service.Raw, &payload))
	return service, payload
}

func xenOrchestraCPEs(cpes []string) []string {
	var matches []string
	for _, cpe := range cpes {
		if strings.Contains(cpe, "xen-orchestra") {
			matches = append(matches, cpe)
		}
	}
	return matches
}

func assertVersionedXenOrchestra(t *testing.T, payload httpPayload) {
	t.Helper()
	assert.Contains(t, payload.Technologies, "xen-orchestra:5.217.0")
	assert.Equal(t, []string{xenOrchestraServerCPE}, xenOrchestraCPEs(payload.CPEs))
	assert.Equal(t, "signin_page", payload.FingerprintMetadata["xen-orchestra"]["detection_method"])
}

func TestXenOrchestra_HTTP(t *testing.T) {
	server := httptest.NewServer(xenOrchestraHandler(t, serveXenOrchestraVersion))
	defer server.Close()

	service, payload := runAgainst(t, server, plugins.Target{Misconfigs: true})

	assertVersionedXenOrchestra(t, payload)
	assert.False(t, service.AnonymousAccess)
	for _, finding := range service.SecurityFindings {
		assert.NotContains(t, finding.ID, "xen-orchestra")
	}
}

func TestXenOrchestra_HTTPS(t *testing.T) {
	var followupServerName atomic.Value
	server := httptest.NewUnstartedServer(xenOrchestraHandler(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			followupServerName.Store(r.TLS.ServerName)
		}
		serveXenOrchestraVersion(w, r)
	}))
	server.StartTLS()
	defer server.Close()

	_, payload := runAgainst(t, server, plugins.Target{Host: "xo.example.com"})

	assertVersionedXenOrchestra(t, payload)
	assert.Equal(t, "xo.example.com", followupServerName.Load())
}

func TestXenOrchestra_FollowupUsesTargetDialTCP(t *testing.T) {
	tests := []struct {
		name      string
		handler   http.Handler
		wantDials int32
	}{
		{"xen orchestra", xenOrchestraHandler(t, serveXenOrchestraVersion), 1},
		{"other server", http.NotFoundHandler(), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(tt.handler)
			defer server.Close()
			var dials atomic.Int32

			runAgainst(t, server, plugins.Target{
				DialTCP: func(address string, timeout time.Duration) (net.Conn, error) {
					dials.Add(1)
					return net.DialTimeout("tcp", address, timeout)
				},
			})

			assert.Equal(t, tt.wantDials, dials.Load())
		})
	}
}

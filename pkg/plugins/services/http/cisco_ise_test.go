package http

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

func syntheticCiscoISEHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/admin/", http.StatusFound) })
	mux.HandleFunc("/admin/login.jsp", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "text/html" {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		w.Header().Set("X-ISE-Version", "3.2.0.542")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><script>document.title ='Identity Services Engine';</script></head></html>`))
	})
	return mux
}

func TestCiscoISE_EndToEnd(t *testing.T) {
	servers := map[string]func(http.Handler) *httptest.Server{
		"http":  httptest.NewServer,
		"https": httptest.NewTLSServer,
	}
	for scheme, newServer := range servers {
		t.Run(scheme, func(t *testing.T) {
			server := newServer(syntheticCiscoISEHandler())
			defer server.Close()

			_, payload := runAgainst(t, server, plugins.Target{})

			var ciscoISECPEs []string
			for _, cpe := range payload.CPEs {
				if strings.Contains(cpe, "identity_services_engine") {
					ciscoISECPEs = append(ciscoISECPEs, cpe)
				}
			}
			assert.Contains(t, payload.Technologies, "cisco-ise:3.2.0.542")
			assert.Equal(t, []string{"cpe:2.3:a:cisco:identity_services_engine:3.2.0:*:*:*:*:*:*:*"}, ciscoISECPEs)
			assert.Equal(t, "admin_login_page", payload.FingerprintMetadata["cisco-ise"]["detection_method"])
		})
	}
}

func TestCiscoISEPortal_EndToEnd(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/portal//js/guest.app.js" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`require=(function(){})({"cisco/ise/portalSession":[function(){}]});`))
	}))
	defer server.Close()

	_, payload := runAgainst(t, server, plugins.Target{})

	assert.Contains(t, payload.Technologies, "cisco-ise")
	assert.Contains(t, payload.CPEs, "cpe:2.3:a:cisco:identity_services_engine:*:*:*:*:*:*:*:*")
	assert.Equal(t, "portal_script", payload.FingerprintMetadata["cisco-ise"]["detection_method"])
}

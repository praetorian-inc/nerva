package fingerprinters

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func xenOrchestraResponse(status int, contentType string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {contentType}}}
}

func xenOrchestraDetection() *FingerprintResult {
	return &FingerprintResult{
		Technology: "xen-orchestra",
		CPEs:       []string{"cpe:2.3:a:xen-orchestra:xen_orchestra:*:*:*:*:*:*:*:*"},
		Metadata:   map[string]any{"detection_method": "signin_page"},
	}
}

func replyToXenOrchestraCall(messages ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		if _, _, err := conn.Read(r.Context()); err != nil {
			return
		}
		for _, message := range messages {
			if err := conn.Write(r.Context(), websocket.MessageText, []byte(message)); err != nil {
				return
			}
		}
		_, _, _ = conn.Read(r.Context())
	}
}

func TestXenOrchestraFingerprinter_Match(t *testing.T) {
	tests := []struct {
		name string
		resp *http.Response
	}{
		{"redirect", xenOrchestraResponse(302, "text/html")},
		{"not found", xenOrchestraResponse(404, "text/html")},
		{"json", xenOrchestraResponse(200, "application/json")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.False(t, (&XenOrchestraFingerprinter{}).Match(tt.resp))
		})
	}
}

func TestXenOrchestraFingerprinter_Fingerprint_SignIn(t *testing.T) {
	for _, page := range []string{"local", "saml", "v5_9_4"} {
		t.Run(page, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join("testdata", "xen_orchestra_signin_"+page+".html"))
			require.NoError(t, err)

			result, err := (&XenOrchestraFingerprinter{}).Fingerprint(xenOrchestraResponse(200, "text/html; charset=utf-8"), body)

			require.NoError(t, err)
			assert.Equal(t, xenOrchestraDetection(), result)
		})
	}
}

func TestXenOrchestraFingerprinter_Negative(t *testing.T) {
	tests := map[string]string{
		"XO Lite host page":      `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>XO Lite</title></head><body><div id="app"></div><script type="module" src="/assets/index.js"></script></body></html>`,
		"generic React SPA":      `<!DOCTYPE html><html><head><title>React App</title></head><body><div id="root"></div><script src="/static/js/main.js"></script></body></html>`,
		"article about product":  `<html><head><title>Installing Xen Orchestra on XCP-ng</title></head><body><p>Open Xen Orchestra and post to signin/local.</p></body></html>`,
		"title without form":     `<html><head><title>Xen Orchestra</title></head><body><a href="signin/local">Sign in</a></body></html>`,
		"title with other form":  `<html><head><title>Xen Orchestra</title></head><body><form action="signin/localized" method="post"></form></body></html>`,
		"form without the title": `<html><head><title>Xen Orchestra Portal</title></head><body><form action="signin/local" method="post"></form></body></html>`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			result, err := (&XenOrchestraFingerprinter{}).Fingerprint(xenOrchestraResponse(200, "text/html"), []byte(body))
			assert.NoError(t, err)
			assert.Nil(t, result)
		})
	}
}

func TestXenOrchestraFingerprinter_Followup_Version(t *testing.T) {
	type rpcCall struct {
		request *http.Request
		payload []byte
	}
	calls := make(chan rpcCall, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		for {
			_, payload, err := conn.Read(r.Context())
			if err != nil {
				close(calls)
				return
			}
			calls <- rpcCall{r, payload}
			_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"jsonrpc":"2.0","method":"all","params":{"type":"enter"}}`))
			_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"jsonrpc":"2.0","id":1,"result":"5.217.0"}`))
		}
	}))
	defer server.Close()
	result := xenOrchestraDetection()

	(&XenOrchestraFingerprinter{}).Followup(&http.Client{Timeout: 5 * time.Second}, server.URL, "xo.example.com", result)

	require.Equal(t, "5.217.0", result.Version)
	assert.Equal(t, []string{"cpe:2.3:a:xen-orchestra:xen_orchestra_server:5.217.0:*:*:*:*:*:*:*"}, result.CPEs)

	var received []rpcCall
	for call := range calls {
		received = append(received, call)
	}
	require.Len(t, received, 1)
	assert.Equal(t, "/api/", received[0].request.RequestURI)
	assert.Equal(t, "xo.example.com", received[0].request.Host)
	assert.Empty(t, received[0].request.Header.Values("Cookie"))
	assert.Empty(t, received[0].request.Header.Values("Authorization"))
	var sent struct{ Method string }
	require.NoError(t, json.Unmarshal(received[0].payload, &sent))
	assert.Equal(t, "system.getServerVersion", sent.Method)
}

func TestXenOrchestraFingerprinter_Followup_Fallback(t *testing.T) {
	notification := `{"jsonrpc":"2.0","method":"all","params":{}}`
	tests := map[string]http.HandlerFunc{
		"refused upgrade":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
		"unanswered upgrade":   func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
		"silent after upgrade": replyToXenOrchestraCall(),
		"rpc error":            replyToXenOrchestraCall(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`),
		"malformed json":       replyToXenOrchestraCall(`{"id":1,"result":`),
		"unsafe version":       replyToXenOrchestraCall(`{"id":1,"result":"5.1.0:*"}`),
		"oversized message":    replyToXenOrchestraCall(`{"id":1,"result":"5.217.0","pad":"` + strings.Repeat("a", 64<<10) + `"}`),
		"notification flood":   replyToXenOrchestraCall(notification, notification, notification, notification, `{"id":1,"result":"5.217.0"}`),
	}
	for name, handler := range tests {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(handler)
			defer server.Close()
			result := xenOrchestraDetection()
			start := time.Now()

			(&XenOrchestraFingerprinter{}).Followup(&http.Client{Timeout: 200 * time.Millisecond}, server.URL, "", result)

			assert.Less(t, time.Since(start), 2*time.Second)
			assert.Equal(t, xenOrchestraDetection(), result)
		})
	}
}

package http

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/praetorian-inc/nerva/pkg/plugins/fingerprinters"
)

type loadMasterRoute struct {
	status      int
	contentType string
	fixture     string
}

func (route loadMasterRoute) write(t *testing.T, w http.ResponseWriter) {
	body, err := os.ReadFile("../../fingerprinters/testdata/loadmaster_" + route.fixture)
	assert.NoError(t, err)
	w.Header().Set("Content-Type", route.contentType)
	w.WriteHeader(route.status)
	_, _ = w.Write(body)
}

func TestLoadMaster_HTTP(t *testing.T) {
	notFound := loadMasterRoute{http.StatusNotFound, "text/html", "api_404.html"}
	tests := []struct {
		name         string
		routes       map[string]loadMasterRoute
		followupPath string
		technology   string
		version      string
	}{
		{
			name: "web interface with a version",
			routes: map[string]loadMasterRoute{
				"/":               {http.StatusOK, "text/html", "shell.html"},
				"/progs/homepage": {http.StatusOK, "text/html", "setup.html"},
			},
			followupPath: "/progs/homepage",
			technology:   "progress-loadmaster:7.2.63.3",
			version:      "7.2.63.3",
		},
		{
			name:         "API port",
			routes:       map[string]loadMasterRoute{"/accessv2": {http.StatusBadRequest, "text/json", "accessv2.json"}},
			followupPath: "/accessv2",
			technology:   "progress-loadmaster",
			version:      "*",
		},
		{
			name:         "404 page without the API",
			followupPath: "/accessv2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var paths []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()
				route, ok := tt.routes[r.URL.Path]
				if !ok {
					route = notFound
				}
				route.write(t, w)
			}))
			defer server.Close()

			service, payload := runAgainst(t, server, plugins.Target{Misconfigs: true})

			if tt.technology == "" {
				for _, technology := range payload.Technologies {
					assert.NotContains(t, technology, "loadmaster")
				}
				for _, cpe := range payload.CPEs {
					assert.NotContains(t, cpe, "loadmaster")
				}
				assert.NotContains(t, payload.FingerprintMetadata, "progress-loadmaster")
			} else {
				assert.Contains(t, payload.Technologies, tt.technology)
				assert.Contains(t, payload.CPEs, "cpe:2.3:o:progress:loadmaster:"+tt.version+":*:*:*:*:*:*:*")
				assert.Equal(t, map[string]any{"vendor": "Progress", "product": "LoadMaster"},
					payload.FingerprintMetadata["progress-loadmaster"])
			}
			assert.False(t, service.AnonymousAccess)
			raw, err := json.Marshal(service)
			require.NoError(t, err)
			assert.NotContains(t, string(raw), "FAKE-OTHER-FIELD")

			// A LoadMaster soon refuses connections, so the follow-up comes before
			// the active probes.
			mu.Lock()
			defer mu.Unlock()
			require.Greater(t, len(paths), 2, "active probes should have run")
			assert.Equal(t, []string{"/", tt.followupPath}, paths[:2])
			assert.NotContains(t, paths[2:], tt.followupPath)
		})
	}
}

// The stubs are registered for the whole test binary, so each matches only a
// header that TestRunFollowup_Unconfirmed sends.
const stubHeader = "X-Stub-Candidate"

var stubFollowups atomic.Int32

// stubCandidate never confirms its candidate, which carries data that must not be
// reported.
type stubCandidate string

func (s stubCandidate) Name() string { return string(s) }

func (s stubCandidate) Match(resp *http.Response) bool {
	return resp.Header.Get(stubHeader) == string(s)
}

func (s stubCandidate) Fingerprint(resp *http.Response, _ []byte) (*fingerprinters.FingerprintResult, error) {
	if !s.Match(resp) {
		return nil, nil
	}
	return &fingerprinters.FingerprintResult{
		CPEs:     []string{"cpe:2.3:a:stub:" + string(s) + ":*:*:*:*:*:*:*:*"},
		Metadata: map[string]any{"vendor": "stub"},
	}, nil
}

func (s stubCandidate) Followup(*http.Client, string, string, *fingerprinters.FingerprintResult) {
	stubFollowups.Add(1)
}

type probedStubCandidate struct{ stubCandidate }

func (probedStubCandidate) ProbeEndpoint() string { return "/stub-probe" }

func init() {
	fingerprinters.Register(stubCandidate("stub-root"))
	fingerprinters.Register(probedStubCandidate{"stub-probe"})
}

func TestRunFollowup_Unconfirmed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set(stubHeader, "stub-root")
		case "/stub-probe":
			w.Header().Set(stubHeader, "stub-probe")
		}
	}))
	defer server.Close()
	stubFollowups.Store(0)

	_, payload := runAgainst(t, server, plugins.Target{Misconfigs: true})

	assert.EqualValues(t, 2, stubFollowups.Load(), "both candidates should reach their follow-up")
	for _, cpe := range payload.CPEs {
		assert.NotContains(t, cpe, "stub")
	}
	assert.NotContains(t, payload.FingerprintMetadata, "stub-root")
	assert.NotContains(t, payload.FingerprintMetadata, "stub-probe")

	// Embedding the interface alone does not promote Followup.
	plain := struct {
		fingerprinters.HTTPFingerprinter
	}{}
	assert.True(t, runFollowup(plain, nil, "", "", &fingerprinters.FingerprintResult{}), "no follow-up")
	// LoadMaster's follow-up would panic on the nil client if it were run.
	loadMaster := fingerprinters.GetFingerprinterByName("progress-loadmaster")
	assert.False(t, runFollowup(loadMaster, nil, "", "", &fingerprinters.FingerprintResult{}), "no client")
}

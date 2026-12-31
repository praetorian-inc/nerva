package fingerprinters

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const (
	xenOrchestraWildcardCPE           = "cpe:2.3:a:xen-orchestra:xen_orchestra:*:*:*:*:*:*:*:*"
	xenOrchestraVersionRequest        = `{"jsonrpc":"2.0","id":1,"method":"system.getServerVersion","params":{}}`
	xenOrchestraVersionRequestID      = float64(1)
	xenOrchestraMaxVersionWait        = 3 * time.Second
	xenOrchestraMaxMessageBytes       = 64 << 10
	xenOrchestraMaxMessagesUntilReply = 4
)

var (
	xenOrchestraTitle         = regexp.MustCompile(`(?i)<title>\s*Xen Orchestra\s*</title>`)
	xenOrchestraLocalSignIn   = regexp.MustCompile(`(?i)<form[^>]*\saction\s*=\s*["']?/?signin/local["'\s>]`)
	xenOrchestraServerVersion = regexp.MustCompile(`^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$`)
)

type XenOrchestraFingerprinter struct{}

func init() {
	Register(&XenOrchestraFingerprinter{})
}

func (f *XenOrchestraFingerprinter) Name() string {
	return "xen-orchestra"
}

func (f *XenOrchestraFingerprinter) ProbeEndpoint() string {
	return "/signin"
}

func (f *XenOrchestraFingerprinter) ProbeAccept() string {
	return "text/html"
}

func (f *XenOrchestraFingerprinter) Match(resp *http.Response) bool {
	return resp != nil &&
		resp.StatusCode == http.StatusOK &&
		strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
}

func (f *XenOrchestraFingerprinter) Fingerprint(resp *http.Response, body []byte) (*FingerprintResult, error) {
	if !f.Match(resp) || !xenOrchestraTitle.Match(body) || !xenOrchestraLocalSignIn.Match(body) {
		return nil, nil
	}
	return &FingerprintResult{
		Technology: "xen-orchestra",
		CPEs:       []string{xenOrchestraWildcardCPE},
		Metadata:   map[string]any{"detection_method": "signin_page"},
	}, nil
}

func (f *XenOrchestraFingerprinter) Followup(client *http.Client, baseURL, host string, result *FingerprintResult) {
	version := queryXenOrchestraServerVersion(client, baseURL, host)
	if !xenOrchestraServerVersion.MatchString(version) {
		return
	}
	result.Version = version
	result.CPEs = []string{"cpe:2.3:a:xen-orchestra:xen_orchestra_server:" + version + ":*:*:*:*:*:*:*"}
}

func queryXenOrchestraServerVersion(client *http.Client, baseURL, host string) string {
	timeout := xenOrchestraMaxVersionWait
	if client.Timeout > 0 {
		timeout = min(timeout, client.Timeout)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	conn, _, err := websocket.Dial(ctx, baseURL+"/api/", &websocket.DialOptions{HTTPClient: client, Host: host})
	if err != nil {
		return ""
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(xenOrchestraMaxMessageBytes)

	if err := conn.Write(ctx, websocket.MessageText, []byte(xenOrchestraVersionRequest)); err != nil {
		return ""
	}
	for range xenOrchestraMaxMessagesUntilReply {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return ""
		}
		var message struct {
			ID     any `json:"id"`
			Result any `json:"result"`
		}
		if err := json.Unmarshal(data, &message); err != nil {
			return ""
		}
		if message.ID == xenOrchestraVersionRequestID {
			version, _ := message.Result.(string)
			return version
		}
	}
	return ""
}

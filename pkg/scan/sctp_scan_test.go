package scan

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/stretchr/testify/assert"
)

func TestSCTPScanTarget(t *testing.T) {
	tests := []struct {
		name    string
		config  Config
		target  plugins.Target
		wantErr error
	}{
		{
			name: "fast mode returns nil for non-priority port",
			config: Config{
				SCTP:           true,
				FastMode:       true,
				DefaultTimeout: 5 * time.Second,
			},
			target: plugins.Target{
				Address: netip.MustParseAddrPort("127.0.0.1:12345"),
			},
		},
		{
			name:    "proxy is rejected",
			config:  Config{SCTP: true, FastMode: true, Proxy: "socks5://127.0.0.1:1080"},
			target:  plugins.Target{Address: netip.MustParseAddrPort("127.0.0.1:12345")},
			wantErr: ErrSCTPProxy,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.config.SCTPScanTarget(tt.target)
			assert.ErrorIs(t, err, tt.wantErr, "SCTPScanTarget")

			_, err = ScanTargets(context.Background(), []plugins.Target{tt.target}, tt.config)
			assert.ErrorIs(t, err, tt.wantErr, "ScanTargets")

			_, err = SCTPScan(context.Background(), []plugins.Target{tt.target}, tt.config)
			assert.ErrorIs(t, err, tt.wantErr, "SCTPScan")
		})
	}
}

func TestSCTPScanTargetFastModeSkipsFullScan(t *testing.T) {
	config := Config{
		SCTP:           true,
		FastMode:       true,
		DefaultTimeout: 5 * time.Second,
	}

	target := plugins.Target{
		Address: netip.MustParseAddrPort("127.0.0.1:54321"),
	}

	result, err := config.SCTPScanTarget(target)

	if err != nil {
		t.Errorf("FastMode SCTPScanTarget returned error: %v", err)
	}
	if result != nil {
		t.Errorf("FastMode SCTPScanTarget returned non-nil result for non-priority port")
	}
}

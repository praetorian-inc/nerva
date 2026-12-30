package scan

import (
	"bytes"
	"context"
	"log"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// stubPlugin replaces protocol I/O with a function of the target.
type stubPlugin struct {
	osEvidencePlugin
	run func(plugins.Target) (*plugins.Service, error)
}

func (p stubPlugin) Run(_ net.Conn, _ time.Duration, target plugins.Target) (*plugins.Service, error) {
	return p.run(target)
}

// stubPlugins makes run the only plugin in registry. It swaps package state, so
// callers must not be parallel.
func stubPlugins(t *testing.T, registry *[]plugins.Plugin, protocol plugins.Protocol, run func(plugins.Target) (*plugins.Service, error)) {
	t.Helper()
	original := *registry
	*registry = []plugins.Plugin{stubPlugin{osEvidencePlugin{protocol}, run}}
	t.Cleanup(func() { *registry = original })
}

func serviceAt(target plugins.Target) *plugins.Service {
	return &plugins.Service{Port: int(target.Address.Port())}
}

// slowScan takes one second. Under synctest that is virtual time, so elapsed time
// is exact and shows how many scans overlapped.
func slowScan(target plugins.Target) (*plugins.Service, error) {
	time.Sleep(time.Second)
	return serviceAt(target), nil
}

func ports(services []plugins.Service) []int {
	found := make([]int, 0, len(services))
	for _, service := range services {
		found = append(found, service.Port)
	}
	return found
}

func TestScanTargets_UDPHonorsPoolLimits(t *testing.T) {
	stubPlugins(t, &sortedUDPPlugins, plugins.UDP, slowScan)

	for name, tt := range map[string]struct {
		config Config
		want   time.Duration
	}{
		"one worker by default": {Config{}, 4 * time.Second},
		"workers overlap":       {Config{Workers: 4}, time.Second},
		"per-host limit":        {Config{Workers: 4, MaxHostConn: 2}, 2 * time.Second},
		"rate limit":            {Config{Workers: 4, RateLimit: 0.5}, 7 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tt.config.UDP = true
				start := time.Now()
				services, err := ScanTargets(t.Context(), makeTargets(4), tt.config)
				require.NoError(t, err)
				require.Equal(t, tt.want, time.Since(start))
				require.ElementsMatch(t, []int{1, 2, 3, 4}, ports(services))
			})
		})
	}
}

func TestUDPScan_ReportsProgress(t *testing.T) {
	stubPlugins(t, &sortedUDPPlugins, plugins.UDP, func(target plugins.Target) (*plugins.Service, error) {
		switch target.Address.Port() {
		case 1:
			panic("plugin bug")
		case 2:
			return nil, nil
		}
		return serviceAt(target), nil
	})
	var logged bytes.Buffer
	original := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(original)

	// Virtual time keeps a slow machine from firing the unsynchronized progress ticker.
	synctest.Test(t, func(t *testing.T) {
		found := map[uint16][]int{}
		var counts []int64
		config := Config{
			Verbose: true,
			OnProgress: func(target plugins.Target, services []plugins.Service, completed int64) {
				found[target.Address.Port()] = ports(services)
				counts = append(counts, completed)
			},
		}
		services, err := UDPScan(t.Context(), makeTargets(3), config)
		require.NoError(t, err)
		require.Equal(t, []int{3}, ports(services))
		require.Equal(t, map[uint16][]int{2: {}, 3: {3}}, found)
		require.Equal(t, []int64{1, 2}, counts)
		require.Contains(t, logged.String(), "[progress] 2/3 completed, 1 failed")

		// Resumed scans skip completed targets, so one that could not be dialed must not count.
		config.Proxy = "http://127.0.0.1:1" // HTTP proxies cannot relay UDP
		_, err = UDPScan(t.Context(), makeTargets(3), config)
		require.NoError(t, err)
		require.Len(t, counts, 2)
	})
}

func TestUDPScan_CancelStartsNoQueuedTargets(t *testing.T) {
	stubPlugins(t, &sortedUDPPlugins, plugins.UDP, slowScan)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
		defer cancel()
		services, err := UDPScan(ctx, makeTargets(20), Config{Workers: 2})
		require.NoError(t, err)
		require.ElementsMatch(t, []int{1, 2, 3, 4}, ports(services), "scans in flight finish, queued ones never start")
	})
}

// Run with -race: workers share one Config, so normalizing it inside them is a data race.
func TestUDPScan_NormalizesDepthBeforeWorkersStart(t *testing.T) {
	var runs atomic.Int64
	stubPlugins(t, &sortedUDPPlugins, plugins.UDP, func(target plugins.Target) (*plugins.Service, error) {
		runs.Add(1)
		if !target.Misconfigs || !target.Deep {
			t.Errorf("target %s lost Misconfigs or Deep", target.Address)
		}
		return nil, nil
	})
	config := Config{Workers: 8, ScanDepth: "FAST", Misconfigs: true, Deep: true}

	_, err := UDPScan(t.Context(), makeTargets(8), config)
	require.NoError(t, err)
	require.EqualValues(t, 8, runs.Load(), "fast depth tries each target's priority plugin once")

	config.ScanDepth = "bogus"
	_, err = UDPScan(t.Context(), makeTargets(8), config)
	require.ErrorContains(t, err, "invalid ScanDepth")
	require.EqualValues(t, 8, runs.Load(), "invalid depth must not scan")
}

func TestScanTargets_FollowupDialsShareRateLimit(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	var followupErr error
	stubPlugins(t, &sortedTCPPlugins, plugins.TCP, func(target plugins.Target) (*plugins.Service, error) {
		conn, err := target.DialFollowup(t.Context())
		if err == nil {
			conn.Close()
		}
		followupErr = err
		return serviceAt(target), nil
	})
	target := plugins.Target{Address: netip.MustParseAddrPort(listener.Addr().String())}

	_, err = ScanTargets(t.Context(), []plugins.Target{target}, Config{RateLimit: 0.001, DefaultTimeout: time.Second})
	require.NoError(t, err)
	require.ErrorContains(t, followupErr, "would exceed context deadline")
}

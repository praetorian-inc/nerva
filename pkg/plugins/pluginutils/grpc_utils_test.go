// Copyright 2022 Praetorian Security, Inc.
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

package pluginutils

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// gRPC's own dialer would bypass the scan's proxy, on a redial too. Nothing but
// DialTCP can reach the target's address.
func TestGRPCDialWithTimeout_DialsThroughTarget(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
	})
	go func() {
		// Dropping the first connection before the HTTP/2 preface forces a redial.
		first, err := listener.Accept()
		if err != nil {
			return
		}
		_ = first.Close()
		_ = server.Serve(listener)
	}()

	var dials atomic.Int64
	target := plugins.Target{
		Address: netip.MustParseAddrPort("192.0.2.1:1"),
		DialTCP: func(_ string, timeout time.Duration) (net.Conn, error) {
			dials.Add(1)
			return net.DialTimeout("tcp", listener.Addr().String(), timeout)
		},
	}

	// gRPC's first backoff is about a second.
	conn, err := GRPCDialWithTimeout(target, 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	assert.Equal(t, int64(2), dials.Load())

	refused := errors.New("refused")
	target.DialTCP = func(string, time.Duration) (net.Conn, error) { return nil, refused }
	_, err = GRPCDialWithTimeout(target, time.Second)
	assert.ErrorIs(t, err, refused)
}

func TestRawBytesCodec_Marshal(t *testing.T) {
	codec := RawBytesCodec{}

	tests := []struct {
		name      string
		input     interface{}
		wantBytes []byte
		wantErr   bool
		errContains string
	}{
		{
			name:      "valid []byte input returns same bytes",
			input:     []byte{0x01, 0x02, 0x03},
			wantBytes: []byte{0x01, 0x02, 0x03},
			wantErr:   false,
		},
		{
			name:      "empty []byte returns empty bytes",
			input:     []byte{},
			wantBytes: []byte{},
			wantErr:   false,
		},
		{
			name:        "non-[]byte input returns error containing expected []byte",
			input:       "hello",
			wantBytes:   nil,
			wantErr:     true,
			errContains: "expected []byte",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := codec.Marshal(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Errorf("Marshal() expected error, got nil")
					return
				}
				if tt.errContains != "" && !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("Marshal() error = %q, want error containing %q", err.Error(), tt.errContains)
				}
				return
			}
			if err != nil {
				t.Errorf("Marshal() unexpected error: %v", err)
				return
			}
			if len(got) != len(tt.wantBytes) {
				t.Errorf("Marshal() len = %d, want %d", len(got), len(tt.wantBytes))
				return
			}
			for i := range got {
				if got[i] != tt.wantBytes[i] {
					t.Errorf("Marshal() byte[%d] = %#x, want %#x", i, got[i], tt.wantBytes[i])
				}
			}
		})
	}
}

func TestRawBytesCodec_Unmarshal(t *testing.T) {
	codec := RawBytesCodec{}

	tests := []struct {
		name        string
		data        []byte
		target      interface{}
		wantErr     bool
		errContains string
		wantData    []byte
	}{
		{
			name:     "valid *[]byte target copies data correctly",
			data:     []byte{0x0a, 0x0b, 0x0c},
			target:   func() *[]byte { b := []byte{}; return &b }(),
			wantErr:  false,
			wantData: []byte{0x0a, 0x0b, 0x0c},
		},
		{
			name:        "non-*[]byte target returns error containing expected *[]byte",
			data:        []byte{0x01},
			target:      func() *string { s := ""; return &s }(),
			wantErr:     true,
			errContains: "expected *[]byte",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := codec.Unmarshal(tt.data, tt.target)
			if tt.wantErr {
				if err == nil {
					t.Errorf("Unmarshal() expected error, got nil")
					return
				}
				if tt.errContains != "" && !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("Unmarshal() error = %q, want error containing %q", err.Error(), tt.errContains)
				}
				return
			}
			if err != nil {
				t.Errorf("Unmarshal() unexpected error: %v", err)
				return
			}
			// Verify the data was copied into the target
			bp, ok := tt.target.(*[]byte)
			if !ok {
				t.Fatalf("test setup error: target is not *[]byte")
			}
			if len(*bp) != len(tt.wantData) {
				t.Errorf("Unmarshal() data len = %d, want %d", len(*bp), len(tt.wantData))
				return
			}
			for i := range *bp {
				if (*bp)[i] != tt.wantData[i] {
					t.Errorf("Unmarshal() byte[%d] = %#x, want %#x", i, (*bp)[i], tt.wantData[i])
				}
			}
		})
	}
}

func TestRawBytesCodec_Unmarshal_CopyIsIndependent(t *testing.T) {
	codec := RawBytesCodec{}
	original := []byte{0x0a, 0x0b, 0x0c}
	var dest []byte
	if err := codec.Unmarshal(original, &dest); err != nil {
		t.Fatalf("Unmarshal() unexpected error: %v", err)
	}
	original[0] = 0xff
	if dest[0] != 0x0a {
		t.Errorf("Unmarshal() copy not independent: dest[0] = %#x, want %#x after modifying original", dest[0], 0x0a)
	}
}

func TestRawBytesCodec_Name(t *testing.T) {
	codec := RawBytesCodec{}
	if got := codec.Name(); got != "raw-bytes" {
		t.Errorf("RawBytesCodec.Name() = %q, want %q", got, "raw-bytes")
	}
}

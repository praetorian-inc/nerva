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
	"context"
	"fmt"
	"net"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// GRPCDialWithTimeout establishes a plaintext gRPC connection to the scanned address
// with a timeout. This is the foundational function for gRPC-based fingerprinting.
// It dials target.Address, not target.Host: the name may be empty or resolve elsewhere.
//
// Parameters:
//   - target: Scan target to connect to
//   - timeout: Timeout for the TCP dial, and then for the gRPC handshake
//
// Returns:
//   - *grpc.ClientConn: Established connection
//   - error: Connection error if failed
func GRPCDialWithTimeout(target plugins.Target, timeout time.Duration) (*grpc.ClientConn, error) {
	// Dial before starting the gRPC timeout, which a stalled proxy would use up
	// before the engine's direct fallback connects.
	first, err := target.FollowupTCP(target.Address.String(), timeout)
	if err != nil {
		return nil, fmt.Errorf("grpc dial failed: %w", err)
	}
	handover := make(chan net.Conn, 1)
	handover <- first
	defer func() {
		select {
		case unused := <-handover:
			_ = unused.Close()
		default:
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Use insecure credentials for fingerprinting (we're not authenticating)
	//nolint:staticcheck // grpc.DialContext deprecated but NewClient not yet stable
	conn, err := grpc.DialContext(ctx, target.Address.String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		// gRPC's own dialer would bypass the scan's proxy.
		grpc.WithContextDialer(func(_ context.Context, addr string) (net.Conn, error) {
			select {
			case conn := <-handover:
				return conn, nil
			default:
				return target.FollowupTCP(addr, timeout)
			}
		}),
		grpc.WithBlock(), // Block until connection established or timeout
	)
	if err != nil {
		return nil, fmt.Errorf("grpc dial failed: %w", err)
	}

	return conn, nil
}

// GRPCInvokeUnary invokes a unary gRPC method with raw byte marshaling.
// This is useful when you don't want to import full proto definitions.
//
// Parameters:
//   - conn: Established gRPC connection
//   - method: Full method name (e.g., "/milvus.proto.milvus.MilvusService/GetVersion")
//   - request: Marshaled request bytes (can be empty for methods with no input)
//   - timeout: RPC timeout duration
//
// Returns:
//   - []byte: Marshaled response bytes
//   - error: RPC error if failed
func GRPCInvokeUnary(conn *grpc.ClientConn, method string, request []byte, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var response []byte
	err := conn.Invoke(ctx, method, request, &response, grpc.ForceCodec(RawBytesCodec{}))
	if err != nil {
		return nil, fmt.Errorf("grpc invoke failed: %w", err)
	}

	return response, nil
}

// RawBytesCodec is a gRPC codec that passes raw bytes through without
// protobuf marshaling. Used for fingerprinting where we craft raw protobuf
// bytes manually to avoid importing full proto definitions.
type RawBytesCodec struct{}

func (RawBytesCodec) Marshal(v interface{}) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("RawBytesCodec: expected []byte, got %T", v)
	}
	return b, nil
}

func (RawBytesCodec) Unmarshal(data []byte, v interface{}) error {
	bp, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("RawBytesCodec: expected *[]byte, got %T", v)
	}
	*bp = append([]byte(nil), data...)
	return nil
}

func (RawBytesCodec) Name() string {
	return "raw-bytes"
}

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

package quichandshake

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	"github.com/quic-go/quic-go"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

type packetConn struct{ net.Conn }

func (c packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.RemoteAddr(), err
}

func (c packetConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

func (c packetConn) SetReadBuffer(int) error { return nil }

func (c packetConn) SetWriteBuffer(int) error { return nil }

func clientConfig(sni string, alpns []string, groups []tls.CurveID) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- scanner
		ServerName:         sni,
		NextProtos:         alpns,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   groups,
	}
}

func isKeyExchangeRejection(err error) bool {
	var te *quic.TransportError
	if !errors.As(err, &te) || !te.Remote || !te.ErrorCode.IsCryptoError() {
		return false
	}
	return plugins.IsPQCRejectionAlert(uint8(te.ErrorCode & 0xff))
}

func handshake(ctx context.Context, dial func() (net.Conn, error), cfg *tls.Config) (quic.ConnectionState, error) {
	raw, err := dial()
	if err != nil {
		return quic.ConnectionState{}, err
	}
	defer raw.Close()
	conn, err := quic.Dial(ctx, packetConn{raw}, raw.RemoteAddr(), cfg, nil)
	if err != nil {
		return quic.ConnectionState{}, err
	}
	state := conn.ConnectionState()
	_ = conn.CloseWithError(0, "")
	return state, nil
}

func Handshake(ctx context.Context, dial func() (net.Conn, error), sni string, alpns []string) (quic.ConnectionState, error) {
	state, err := handshake(ctx, dial, clientConfig(sni, alpns, nil))
	if !isKeyExchangeRejection(err) {
		return state, err
	}
	retry, retryErr := handshake(ctx, dial, clientConfig(sni, alpns, plugins.ClassicalTLSGroups()))
	if retryErr != nil {
		return quic.ConnectionState{}, err
	}
	return retry, nil
}

func PQCFindings(ctx context.Context, dial func() (net.Conn, error), sni string, initial tls.ConnectionState) []plugins.SecurityFinding {
	if plugins.IsPQCGroup(initial.CurveID) {
		return nil
	}
	_, err := handshake(ctx, dial, clientConfig(sni, []string{initial.NegotiatedProtocol}, plugins.PQCGroups()))
	if !isKeyExchangeRejection(err) {
		return nil
	}
	return plugins.NoPQCFindings(plugins.TLSVersionName(tls.VersionTLS13), true, initial.CurveID)
}

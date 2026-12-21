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
	"time"

	"github.com/quic-go/quic-go"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

type packetConn struct{ net.Conn }

var _ interface {
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
} = packetConn{}

func (c packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.RemoteAddr(), err
}

func (c packetConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

func (c packetConn) SetReadBuffer(int) error { return nil }

func (c packetConn) SetWriteBuffer(int) error { return nil }

func clientConfig(target plugins.Target, alpns []string, groups []tls.CurveID) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- scanner
		ServerName:         target.Host,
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

func handshake(target plugins.Target, timeout time.Duration, cfg *tls.Config) (quic.ConnectionState, error) {
	raw, err := target.FollowupUDP(target.Address.String(), timeout)
	if err != nil {
		return quic.ConnectionState{}, err
	}
	defer raw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := quic.Dial(ctx, packetConn{raw}, raw.RemoteAddr(), cfg, nil)
	if err != nil {
		return quic.ConnectionState{}, err
	}
	state := conn.ConnectionState()
	_ = conn.CloseWithError(0, "")
	return state, nil
}

func Handshake(target plugins.Target, timeout time.Duration, alpns []string) (quic.ConnectionState, error) {
	state, err := handshake(target, timeout, clientConfig(target, alpns, nil))
	if !isKeyExchangeRejection(err) {
		return state, err
	}
	retry, retryErr := handshake(target, timeout, clientConfig(target, alpns, plugins.ClassicalTLSGroups()))
	if retryErr != nil {
		return quic.ConnectionState{}, err
	}
	return retry, nil
}

func PQCFindings(target plugins.Target, timeout time.Duration, initial tls.ConnectionState) []plugins.SecurityFinding {
	if plugins.IsPQCGroup(initial.CurveID) {
		return nil
	}
	_, err := handshake(target, timeout, clientConfig(target, []string{initial.NegotiatedProtocol}, plugins.PQCGroups()))
	if !isKeyExchangeRejection(err) {
		return nil
	}
	return plugins.NoPQCFindings(plugins.TLSVersionName(tls.VersionTLS13), true, initial.CurveID)
}

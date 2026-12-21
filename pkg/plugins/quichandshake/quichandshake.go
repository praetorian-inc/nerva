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

	"github.com/quic-go/quic-go"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

const cryptoErrorBase quic.TransportErrorCode = 0x100

func clientConfig(sni string, alpns []string, groups []tls.CurveID) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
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
	return plugins.IsPQCRejectionAlert(uint8(te.ErrorCode - cryptoErrorBase))
}

func Dial(ctx context.Context, addr, sni string, alpns []string) (*quic.Conn, error) {
	conn, err := quic.DialAddr(ctx, addr, clientConfig(sni, alpns, nil), nil)
	if err == nil || !isKeyExchangeRejection(err) {
		return conn, err
	}
	retry, retryErr := quic.DialAddr(ctx, addr, clientConfig(sni, alpns, plugins.ClassicalTLSGroups()), nil)
	if retryErr != nil {
		return nil, err
	}
	return retry, nil
}

func PQCFindings(ctx context.Context, addr, sni string, initial tls.ConnectionState) []plugins.SecurityFinding {
	if plugins.IsPQCHybridGroup(initial.CurveID) {
		return nil
	}
	alpns := []string{initial.NegotiatedProtocol}
	conn, err := quic.DialAddr(ctx, addr, clientConfig(sni, alpns, plugins.PQCHybridGroups()), nil)
	if err == nil {
		_ = conn.CloseWithError(0, "")
		return nil
	}
	if !isKeyExchangeRejection(err) {
		return nil
	}
	return plugins.NoPQCFindings(plugins.TLSVersionName(tls.VersionTLS13), true, initial.CurveID)
}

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

package plugins

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"
)

// CheckTLS inspects the TLS connection state and returns security findings for
// weak versions, expired certificates, self-signed certificates, and weak keys.
// When conn is a TCP *tls.Conn it also probes whether the peer accepts
// anonymous, NULL, EXPORT, RC4, or 3DES cipher suites via a raw ClientHello
// (Go's stdlib client will not offer those suites).
// Returns nil if conn is not a *tls.Conn or no issues are found.
// Peers that reject the stdlib handshake (weak-only ADH/NULL/EXPORT listeners)
// never produce a *tls.Conn; the scan path calls ProbeWeakCiphers instead.
func CheckTLS(conn net.Conn) []SecurityFinding {
	tlsConn, ok := unwrapConn(conn).(*tls.Conn)
	if !ok {
		return nil
	}
	state := tlsConn.ConnectionState()

	var findings []SecurityFinding

	if f := checkWeakTLSVersion(state.Version); f != nil {
		findings = append(findings, *f)
	}

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		if f := checkExpiredCert(leaf); f != nil {
			findings = append(findings, *f)
		}
		if f := checkSelfSignedCert(leaf, state.PeerCertificates); f != nil {
			findings = append(findings, *f)
		}
		if f := checkWeakKey(leaf); f != nil {
			findings = append(findings, *f)
		}
		if f := checkWeakSignature(leaf); f != nil {
			findings = append(findings, *f)
		}
		sni := resolveProbeSNI(conn)
		if f := checkHostnameMismatch(leaf, sni); f != nil {
			findings = append(findings, *f)
		}
		if f := checkUntrustedCA(leaf, state.PeerCertificates); f != nil {
			findings = append(findings, *f)
		}
	}

	findings = append(findings, probeWeakCiphers(conn)...)
	findings = mergeFindingsByID(findings, probeOfferedVersions(conn))
	findings = mergeFindingsByID(findings, keyExchangeFindings(&state, 0, resolveRawDial(conn), resolveProbeSNI(conn)))

	if len(findings) == 0 {
		return nil
	}
	return findings
}

// TLSVersionName returns a human-readable label for a TLS version constant.
// Exported because HTTP's http.go uses it too.
func TLSVersionName(version uint16) string {
	switch version {
	case versionSSL30:
		return "SSL 3.0"
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("unknown (0x%04x)", version)
	}
}

func checkWeakTLSVersion(version uint16) *SecurityFinding {
	switch version {
	case versionSSL30:
		return &SecurityFinding{
			ID:          findingTLSWeakVersionSSL3,
			Severity:    SeverityLow,
			Description: "Server offered SSL 3.0, which is broken (POODLE) and forbidden by PCI DSS",
			Evidence:    "offered_version=" + TLSVersionName(version),
		}
	case tls.VersionTLS10:
		return &SecurityFinding{
			ID:          "tls-weak-version-10",
			Severity:    SeverityLow,
			Description: "Server negotiated TLS 1.0, which has known vulnerabilities (BEAST, POODLE)",
			Evidence:    "negotiated_version=" + TLSVersionName(version),
		}
	case tls.VersionTLS11:
		return &SecurityFinding{
			ID:          "tls-weak-version-11",
			Severity:    SeverityLow,
			Description: "Server negotiated TLS 1.1, which is deprecated (RFC 8996)",
			Evidence:    "negotiated_version=" + TLSVersionName(version),
		}
	default:
		return nil
	}
}

func checkExpiredCert(cert *x509.Certificate) *SecurityFinding {
	now := time.Now()
	if cert.NotAfter.After(now) {
		return nil
	}
	daysSince := int(now.Sub(cert.NotAfter).Hours() / 24)
	return &SecurityFinding{
		ID:          "tls-certificate-expired",
		Severity:    SeverityLow,
		Description: "TLS certificate has expired, indicating an abandoned or unmaintained service",
		Evidence:    fmt.Sprintf("subject=%q, expired=%s, days_since_expiry=%d", cert.Subject.CommonName, cert.NotAfter.UTC().Format("2006-01-02"), daysSince),
	}
}

func checkSelfSignedCert(leaf *x509.Certificate, chain []*x509.Certificate) *SecurityFinding {
	if len(chain) != 1 {
		return nil
	}
	if !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		return nil
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		return nil
	}
	return &SecurityFinding{
		ID:          "tls-self-signed",
		Severity:    SeverityInfo,
		Description: "TLS certificate is self-signed, which may indicate trust chain issues or potential for MITM attacks",
		Evidence:    fmt.Sprintf("subject=%q, issuer=%q", leaf.Subject.CommonName, leaf.Issuer.CommonName),
	}
}

func checkWeakKey(cert *x509.Certificate) *SecurityFinding {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < 2048 {
			return &SecurityFinding{
				ID:          "tls-weak-key",
				Severity:    SeverityMedium,
				Description: "TLS certificate uses an RSA key smaller than the NIST recommended minimum of 2048 bits",
				Evidence:    fmt.Sprintf("key_type=RSA, key_size=%d", key.N.BitLen()),
			}
		}
	case *ecdsa.PublicKey:
		if key.Curve.Params().BitSize < 256 {
			return &SecurityFinding{
				ID:          "tls-weak-key",
				Severity:    SeverityMedium,
				Description: "TLS certificate uses an EC key smaller than the NIST recommended minimum of 256 bits",
				Evidence:    fmt.Sprintf("key_type=EC, key_size=%d", key.Curve.Params().BitSize),
			}
		}
	case *dsa.PublicKey:
		return &SecurityFinding{
			ID:          "tls-weak-key",
			Severity:    SeverityMedium,
			Description: "TLS certificate uses a DSA key, which is deprecated (NIST FIPS 186-5)",
			Evidence:    fmt.Sprintf("key_type=DSA, key_size=%d", key.P.BitLen()),
		}
	}
	return nil
}

func checkWeakSignature(cert *x509.Certificate) *SecurityFinding {
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA:
		return &SecurityFinding{
			ID:          findingTLSWeakSignature,
			Severity:    SeverityLow,
			Description: "TLS certificate is signed with MD5, which is broken for certificate signatures",
			Evidence:    fmt.Sprintf("signature_algorithm=%s", cert.SignatureAlgorithm),
		}
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		return &SecurityFinding{
			ID:          findingTLSWeakSignature,
			Severity:    SeverityLow,
			Description: "TLS certificate is signed with SHA-1, which is deprecated for certificate signatures",
			Evidence:    fmt.Sprintf("signature_algorithm=%s", cert.SignatureAlgorithm),
		}
	default:
		return nil
	}
}

func checkHostnameMismatch(cert *x509.Certificate, sni string) *SecurityFinding {
	if sni == "" || net.ParseIP(sni) != nil {
		return nil
	}
	if err := cert.VerifyHostname(sni); err == nil {
		return nil
	}
	return &SecurityFinding{
		ID:          findingTLSCNMismatch,
		Severity:    SeverityLow,
		Description: "TLS certificate common name / SAN does not match the probed hostname",
		Evidence:    fmt.Sprintf("sni=%q, subject=%q", sni, cert.Subject.CommonName),
	}
}

func checkUntrustedCA(leaf *x509.Certificate, chain []*x509.Certificate) *SecurityFinding {
	if checkSelfSignedCert(leaf, chain) != nil {
		return nil
	}
	opts := x509.VerifyOptions{CurrentTime: leaf.NotBefore.Add(time.Second)}
	if len(chain) > 1 {
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		opts.Intermediates = inter
	}
	_, err := leaf.Verify(opts)
	if err == nil {
		return nil
	}
	var sysRoots x509.SystemRootsError
	if errors.As(err, &sysRoots) {
		return nil
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		return nil
	}
	return &SecurityFinding{
		ID:          findingTLSUntrustedCA,
		Severity:    SeverityLow,
		Description: "TLS certificate is not chained to a public certificate authority",
		Evidence:    fmt.Sprintf("subject=%q, issuer=%q, verify=%v", leaf.Subject.CommonName, leaf.Issuer.CommonName, err),
	}
}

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

// FindingMeta holds the canonical metadata for a known finding type.
// The finding catalog is the authoritative source for severity calibration.
type FindingMeta struct {
	Title          string
	Severity       Severity
	Impact         string
	Recommendation string
	CVSS           string
}

// findingCatalog maps finding IDs to their canonical metadata.
// Enrich() uses this to populate Title, Impact, Recommendation, and to
// override severity to the catalog-authoritative value.
//
//nolint:gochecknoglobals // package-level registry by design
var findingCatalog = map[string]FindingMeta{
	// ── HTTP findings ────────────────────────────────────────────────────
	"http-missing-hsts": {
		Title:          "Missing HTTP Strict Transport Security",
		Severity:       SeverityLow,
		Impact:         "Without HSTS, browsers may connect over plaintext HTTP, exposing session tokens and credentials to network attackers via protocol downgrade or man-in-the-middle attacks.",
		Recommendation: "Configure the Strict-Transport-Security response header with a minimum max-age of 31536000 (one year) and include the includeSubDomains directive.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
	},
	"http-missing-csp": {
		Title:          "Missing Content-Security-Policy",
		Severity:       SeverityLow,
		Impact:         "Without CSP, the application relies solely on output encoding to prevent cross-site scripting. A single encoding miss allows full XSS exploitation with no browser-level mitigation.",
		Recommendation: "Deploy a Content-Security-Policy header that restricts script sources. Start with a report-only policy to identify violations before enforcing.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
	},
	"http-missing-x-frame-options": {
		Title:          "Missing X-Frame-Options",
		Severity:       SeverityLow,
		Impact:         "Without framing protections, an attacker can embed the application in a malicious page and trick users into performing unintended actions via clickjacking.",
		Recommendation: "Set the X-Frame-Options header to DENY or SAMEORIGIN. For modern browsers, also use the frame-ancestors directive in Content-Security-Policy.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
	},
	"http-cors-wildcard": {
		Title:          "Permissive CORS Policy",
		Severity:       SeverityLow,
		Impact:         "A wildcard Access-Control-Allow-Origin header allows any website to read cross-origin responses, potentially exposing sensitive data to unauthorized origins.",
		Recommendation: "Replace the wildcard origin with an explicit allowlist of trusted origins. Validate the Origin header server-side before reflecting it.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
	},
	"http-cors-wildcard-credentials": {
		Title:          "CORS Wildcard with Credentials Flag",
		Severity:       SeverityLow,
		Impact:         "The server returns Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true. Browsers reject this combination per the Fetch specification, but it signals a server-side misconfiguration that may mask deeper CORS logic errors.",
		Recommendation: "Remove the wildcard origin or the credentials flag. If credentialed cross-origin requests are needed, reflect a validated origin from an allowlist.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N",
	},
	"http-server-version": {
		Title:          "Server Version Disclosure",
		Severity:       SeverityInfo,
		Impact:         "Exposing the server software and version in HTTP headers helps attackers fingerprint the technology stack and identify known vulnerabilities.",
		Recommendation: "Configure the web server to suppress or genericize the Server header. For example, set server_tokens off in Nginx or ServerTokens Prod in Apache.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
	},
	"http-directory-listing": {
		Title:          "Directory Listing Enabled",
		Severity:       SeverityLow,
		Impact:         "Auto-generated directory listings expose file names, directory structure, and potentially sensitive files such as configuration backups or source code.",
		Recommendation: "Disable automatic directory listing in the web server configuration. Ensure sensitive files are not stored in web-accessible directories.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"http-cleartext": {
		Title:          "Cleartext HTTP Service",
		Severity:       SeverityLow,
		Impact:         "Cleartext HTTP exposes all transmitted data, including credentials and session tokens, to passive network eavesdropping.",
		Recommendation: "Enable TLS on all HTTP endpoints and redirect plaintext requests to HTTPS.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	// ── PHP findings ─────────────────────────────────────────────────────
	"exposed-phpinfo": {
		Title:          "Exposed phpinfo() page",
		Severity:       SeverityInfo,
		Impact:         "A reachable phpinfo() page discloses the exact PHP version and SAPI, the build date, the host operating system and distribution, the full list of loaded extensions, absolute filesystem paths, and the server environment (which frequently carries configuration values and secrets passed via environment variables). This gives an attacker a precise map of the technology stack for targeting known vulnerabilities.",
		Recommendation: "Remove the phpinfo() page from the web root or restrict access to it, and set expose_php=Off. Treat any phpinfo() output reachable without authentication as sensitive information disclosure.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"php-vulnerable-php2shell": {
		Title:          "PHP affected by php2shell (CVE-2026-109618/109619)",
		Severity:       SeverityHigh,
		Impact:         "The detected PHP version is below the php2shell fix line (patched in 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12; every branch at or below 8.1 is end-of-life with no upstream fix). php2shell is a memory-corruption flaw affecting all common SAPIs — mod_php, php-fpm, php-cgi, FrankenPHP, and LiteSpeed — so it is not scoped out by server integration. Exploitability was not validated remotely, and distributions backport fixes onto frozen version strings, so this is a version-inference finding that must be adjudicated against the build date and distribution.",
		Recommendation: "Update PHP to the fixed release for the branch (8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 or later), or to the distribution-backported package that carries the fix. For end-of-life branches (<= 8.1) migrate to a supported, patched branch.",
		CVSS:           "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
	},
	"http-cleartext-form": {
		Title:          "Login Form Served Over Cleartext HTTP",
		Severity:       SeverityLow,
		Impact:         "Credentials submitted through forms served over unencrypted HTTP are transmitted in plaintext, enabling network-level credential interception.",
		Recommendation: "Serve all pages containing login or sensitive forms exclusively over HTTPS with HSTS.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
	},
	"pos-poi-management-exposed": {
		Title:          "POS/POI Management Interface Exposed",
		Severity:       SeverityMedium,
		Impact:         "An internet-exposed Verifone or Ingenico payment-terminal management interface lets attackers fingerprint POS/POI devices, attempt default credentials, and target the payment environment from outside the CDE.",
		Recommendation: "Remove POS/POI management interfaces from the public internet. Restrict administration to a management network and require strong authentication.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},

	// ── TLS findings ─────────────────────────────────────────────────────
	"tls-weak-version-ssl3": {
		Title:          "SSL 3.0 Supported",
		Severity:       SeverityLow,
		Impact:         "SSL 3.0 is broken (POODLE) and is an automatic fail under PCI DSS when offered, including on mixed stacks that also speak TLS 1.2.",
		Recommendation: "Disable SSL 3.0. Configure a minimum protocol version of TLS 1.2.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},
	"tls-weak-version-10": {
		Title:          "TLS 1.0 Supported",
		Severity:       SeverityLow,
		Impact:         "TLS 1.0 has known cryptographic weaknesses (BEAST, POODLE) that can allow an attacker to decrypt traffic under specific conditions.",
		Recommendation: "Disable TLS 1.0 and 1.1 on the server. Configure a minimum protocol version of TLS 1.2 with strong cipher suites.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},
	"tls-weak-version-11": {
		Title:          "TLS 1.1 Supported",
		Severity:       SeverityLow,
		Impact:         "TLS 1.1 is deprecated per RFC 8996. While no practical attacks are widely exploited, continued support signals outdated configuration and may violate compliance requirements.",
		Recommendation: "Disable TLS 1.1 and configure a minimum protocol version of TLS 1.2.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"tls-certificate-expired": {
		Title:          "Expired TLS Certificate",
		Severity:       SeverityLow,
		Impact:         "An expired TLS certificate causes browser trust warnings and may indicate an abandoned or unmaintained service. It does not directly enable decryption but degrades user trust and signals poor security hygiene.",
		Recommendation: "Renew the TLS certificate and implement automated certificate management (e.g., ACME/Let's Encrypt) to prevent future expiration.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
	},
	"tls-self-signed": {
		Title:          "Self-Signed TLS Certificate",
		Severity:       SeverityInfo,
		Impact:         "A self-signed certificate cannot be validated against a trusted CA, making it impossible for clients to verify the server's identity without manual trust configuration.",
		Recommendation: "Replace self-signed certificates with certificates issued by a trusted Certificate Authority for production services.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N",
	},
	"tls-weak-signature": {
		Title:          "Weak TLS Certificate Signature",
		Severity:       SeverityLow,
		Impact:         "MD5 and SHA-1 certificate signatures can be collided, allowing an attacker to forge a trusted certificate for the service.",
		Recommendation: "Reissue the certificate with SHA-256 or stronger. Disable MD5 and SHA-1 in the CA and server configuration.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N",
	},
	"tls-cn-mismatch": {
		Title:          "TLS Certificate Hostname Mismatch",
		Severity:       SeverityLow,
		Impact:         "A certificate whose CN/SAN does not match the probed name cannot authenticate the service, enabling man-in-the-middle substitution.",
		Recommendation: "Issue a certificate whose subject alternative names include every hostname the service is reached by.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
	},
	"tls-untrusted-ca": {
		Title:          "TLS Certificate Not Chained to a Public CA",
		Severity:       SeverityLow,
		Impact:         "A certificate that does not chain to a public CA cannot be validated by standard clients, matching the PCI ASV cert-quality check for non-public issuers.",
		Recommendation: "Replace the certificate with one issued by a publicly trusted certificate authority.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
	},
	"tls-weak-key": {
		Title:          "Weak TLS Certificate Key",
		Severity:       SeverityLow,
		Impact:         "Cryptographic keys below recommended minimum sizes (RSA 2048, EC 256) may be factored or broken with current or near-future computing resources, compromising all traffic encrypted with the certificate.",
		Recommendation: "Generate a new key pair meeting current NIST minimums: RSA 2048+ bits or ECDSA P-256+. Reissue the certificate with the new key.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},
	"tls-anon-cipher": {
		Title:          "Anonymous TLS Cipher Suite Accepted",
		Severity:       SeverityHigh,
		Impact:         "Anonymous (ADH/AECDH) cipher suites provide no server authentication. A network attacker can complete the handshake and decrypt or modify traffic.",
		Recommendation: "Disable anonymous cipher suites (ADH, AECDH). Restrict the server to authenticated suites such as ECDHE with AES-GCM or ChaCha20-Poly1305.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
	},
	"tls-null-cipher": {
		Title:          "NULL TLS Cipher Suite Accepted",
		Severity:       SeverityHigh,
		Impact:         "NULL cipher suites provide no encryption. Application data, including credentials and session tokens, is transmitted in the clear inside TLS framing.",
		Recommendation: "Disable NULL cipher suites. Require confidentiality-providing suites such as AES-GCM or ChaCha20-Poly1305.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},
	"tls-export-cipher": {
		Title:          "EXPORT TLS Cipher Suite Accepted",
		Severity:       SeverityHigh,
		Impact:         "EXPORT-grade cipher suites use deliberately weakened keys. Historical attacks (FREAK, Logjam) recover those keys and decrypt the session.",
		Recommendation: "Disable all EXPORT cipher suites. Use modern key sizes and authenticated encryption.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},
	"tls-rc4-cipher": {
		Title:          "RC4 TLS Cipher Suite Accepted",
		Severity:       SeverityMedium,
		Impact:         "RC4 is cryptographically broken. Biases in the keystream allow recovery of plaintext, including HTTP cookies, given enough sessions.",
		Recommendation: "Disable RC4 cipher suites. Prefer AES-GCM or ChaCha20-Poly1305.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},
	"tls-3des-cipher": {
		Title:          "3DES TLS Cipher Suite Accepted",
		Severity:       SeverityMedium,
		Impact:         "3DES is limited to a 64-bit block size. The Sweet32 attack recovers plaintext from long-lived connections.",
		Recommendation: "Disable 3DES (DES-CBC3) cipher suites. Prefer AES-GCM or ChaCha20-Poly1305.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},
	"tls-no-tls13": {
		Title:          "TLS 1.3 Not Supported",
		Severity:       SeverityInfo,
		Impact:         "The endpoint does not negotiate TLS 1.3. Post-quantum key exchange is defined only for TLS 1.3, so the endpoint cannot adopt it until TLS 1.3 is enabled.",
		Recommendation: "Enable TLS 1.3, then enable an ML-KEM key exchange group.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N",
	},
	"tls-no-pqc": {
		Title:          "No Post-Quantum Key Exchange",
		Severity:       SeverityInfo,
		Impact:         "The endpoint cannot negotiate any of the ML-KEM key exchange groups listed in the evidence. Unless it supports a post-quantum group outside that list, traffic recorded today can be decrypted once a cryptographically relevant quantum computer exists.",
		Recommendation: "Enable TLS 1.3 with an ML-KEM group such as X25519MLKEM768 or MLKEM1024 on the server or its TLS terminator.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N",
	},

	// ── SSH findings ─────────────────────────────────────────────────────
	"ssh-weak-cipher": {
		Title:          "SSH Weak Encryption Algorithms",
		Severity:       SeverityLow,
		Impact:         "Weak ciphers such as arcfour and 3des-cbc have known cryptographic weaknesses that could allow traffic decryption under certain conditions.",
		Recommendation: "Remove weak ciphers from the SSH server configuration. Restrict to modern algorithms such as chacha20-poly1305 and aes256-gcm.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"ssh-weak-kex": {
		Title:          "SSH Weak Key Exchange Algorithms",
		Severity:       SeverityLow,
		Impact:         "Weak key exchange algorithms like diffie-hellman-group1-sha1 use small group sizes vulnerable to precomputation attacks.",
		Recommendation: "Configure the SSH server to use curve25519-sha256 or diffie-hellman-group16-sha512 as the preferred key exchange algorithms.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"ssh-weak-mac": {
		Title:          "SSH Weak MAC Algorithms",
		Severity:       SeverityLow,
		Impact:         "Weak MAC algorithms such as hmac-md5 and hmac-sha1-96 have reduced collision resistance, potentially allowing message integrity bypass.",
		Recommendation: "Restrict MAC algorithms to hmac-sha2-256-etm or hmac-sha2-512-etm.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
	},
	"ssh-password-auth": {
		Title:          "SSH Password Authentication Enabled",
		Severity:       SeverityLow,
		Impact:         "Password authentication allows brute-force attacks against user accounts. Combined with weak or reused passwords, this can lead to unauthorized access.",
		Recommendation: "Disable password authentication and enforce public key or certificate-based authentication in the SSH server configuration.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── SNMP ─────────────────────────────────────────────────────────────
	"snmp-default-community": {
		Title:          "SNMP Default Community String",
		Severity:       SeverityMedium,
		Impact:         "The default 'public' community string provides unauthenticated read access to system information including hostnames, interfaces, routing tables, and installed software. Write-community access may also be available.",
		Recommendation: "Change the SNMP community string to a non-default value. Migrate to SNMPv3 with authentication and encryption. Restrict SNMP access to management networks via firewall rules.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── FTP ──────────────────────────────────────────────────────────────
	"ftp-cleartext": {
		Title:          "Cleartext FTP Service",
		Severity:       SeverityLow,
		Impact:         "FTP transmits all data including credentials in cleartext, enabling passive network eavesdropping of authentication material and file contents.",
		Recommendation: "Replace FTP with SFTP or FTPS. If FTP must remain, restrict access to trusted networks and enforce strong credentials.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"ftp-anonymous-login": {
		Title:          "Anonymous FTP Login",
		Severity:       SeverityMedium,
		Impact:         "Anonymous FTP allows unauthenticated users to retrieve (and sometimes upload) files, exposing sensitive data and providing a staging area for further compromise.",
		Recommendation: "Disable anonymous FTP. Require authenticated access and prefer SFTP or FTPS.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},

	// ── Vault ────────────────────────────────────────────────────────────
	"vault-uninitialized": {
		Title:          "Uninitialized HashiCorp Vault",
		Severity:       SeverityMedium,
		Impact:         "An uninitialized Vault instance can be claimed by the first entity that sends an init request, granting full administrative control over the secrets engine.",
		Recommendation: "Initialize the Vault instance immediately through a trusted administrative channel. Restrict network access to the Vault API during initialization.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"vault-unsealed-anonymous": {
		Title:          "HashiCorp Vault Unsealed Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "The Vault instance is unsealed and its health endpoint is accessible without authentication, indicating the secrets engine may be reachable by unauthenticated users.",
		Recommendation: "Restrict network access to the Vault instance immediately. Review Vault ACL policies and audit logs for unauthorized access. Consider re-sealing and rotating all stored secrets.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},

	// ── Database findings ────────────────────────────────────────────────
	"redis-no-auth": {
		Title:          "Redis Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated access to Redis allows attackers to read, modify, or delete cached data and potentially achieve remote code execution via Lua scripting or module loading.",
		Recommendation: "Enable Redis authentication with a strong password using the requirepass directive. Bind Redis to localhost or trusted network interfaces only.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"mongodb-no-auth": {
		Title:          "MongoDB Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated access to MongoDB allows attackers to read, modify, or delete all databases and collections, potentially exfiltrating sensitive data.",
		Recommendation: "Enable MongoDB authentication and authorization. Bind to localhost or trusted interfaces and enforce access controls via SCRAM or x.509 authentication.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"postgresql-no-auth": {
		Title:          "PostgreSQL Trust Authentication",
		Severity:       SeverityMedium,
		Impact:         "Trust authentication accepts all connections without credentials, granting full database access to any network-reachable client.",
		Recommendation: "Replace trust authentication with scram-sha-256 in pg_hba.conf. Restrict listen addresses to trusted network interfaces.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"mysql-no-auth": {
		Title:          "MySQL Empty Root Password",
		Severity:       SeverityMedium,
		Impact:         "An empty root password allows any network-reachable client to gain full administrative access to all databases and stored data.",
		Recommendation: "Set a strong root password immediately. Restrict root login to localhost and create least-privilege accounts for application access.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"oracle-no-auth": {
		Title:          "Oracle Database Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated access to Oracle Database allows attackers to read, modify, or delete stored data, including potentially sensitive schemas.",
		Recommendation: "Require database authentication and disable empty-credential logins. Restrict the TNS listener to trusted network interfaces.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"mssql-default-creds": {
		Title:          "MSSQL sa Default Blank Password",
		Severity:       SeverityMedium,
		Impact:         "The sa account accepts a blank password, the documented mixed-mode default on SQL Server 2000/MSDE. Successful login grants administrative access to databases and stored data.",
		Recommendation: "Set a strong sa password and enable CHECK_POLICY. Prefer Windows Authentication. Restrict network access to trusted clients.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"cassandra-no-auth": {
		Title:          "Cassandra Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated access to Cassandra allows attackers to read, modify, or drop keyspaces and tables containing potentially sensitive data.",
		Recommendation: "Enable authentication and authorization in cassandra.yaml. Use PasswordAuthenticator and CassandraAuthorizer with strong credentials.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"memcached-no-auth": {
		Title:          "Memcached Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated access to Memcached allows attackers to read cached data, poison cache entries, or abuse the instance for amplification attacks.",
		Recommendation: "Enable SASL authentication on Memcached. Bind to localhost or trusted interfaces and restrict access via firewall rules.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"influxdb-no-auth": {
		Title:          "InfluxDB Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated access to InfluxDB allows attackers to read or modify time-series data, potentially exposing metrics, monitoring data, or operational telemetry.",
		Recommendation: "Enable InfluxDB authentication and create users with appropriate privileges. Restrict network access to trusted clients.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"elasticsearch-no-auth": {
		Title:          "Elasticsearch Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated access to the Elasticsearch HTTP API allows attackers to read cluster identity and, depending on anonymous privileges, search or modify indices that may store sensitive data.",
		Recommendation: "Enable Elasticsearch security (xpack.security.enabled) and require authentication for HTTP clients. Restrict network access to trusted clients.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},

	// ── LDAP ─────────────────────────────────────────────────────────────
	"ldap-anonymous-bind": {
		Title:          "LDAP Anonymous Bind Permitted",
		Severity:       SeverityLow,
		Impact:         "Anonymous LDAP binding allows unauthenticated enumeration of directory entries, potentially exposing user accounts, group memberships, and organizational structure.",
		Recommendation: "Disable anonymous bind on the LDAP server. Require authentication for all bind operations and restrict read access to authorized principals.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"ldap-cleartext": {
		Title:          "Cleartext LDAP Service",
		Severity:       SeverityLow,
		Impact:         "Cleartext LDAP transmits credentials and directory data without encryption, enabling passive network interception of bind credentials and query results.",
		Recommendation: "Enable LDAPS (LDAP over TLS) or STARTTLS on the LDAP server. Disable plaintext LDAP listeners on production systems.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── Container and orchestration ──────────────────────────────────────
	"malware-backdoor": {
		Title:          "Unauthenticated Bind-Shell or Backdoor Service",
		Severity:       SeverityCritical,
		Impact:         "An unauthenticated bind-shell or BACKDOOR-labeled listener grants remote command execution without credentials. Anyone who can reach the port can operate as the process user.",
		Recommendation: "Terminate the listener, investigate the host for persistence, and block the port at the perimeter. Do not interact with the shell beyond identification.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	},

	"docker-unauth-api": {
		Title:          "Docker API Accessible Without Authentication",
		Severity:       SeverityCritical,
		Impact:         "An unauthenticated Docker API allows attackers to create privileged containers, mount the host filesystem, and achieve full host compromise.",
		Recommendation: "Restrict Docker API access to Unix sockets or TLS-authenticated endpoints. Never expose the Docker API to untrusted networks without mTLS.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	},
	"docker-registry-unauthenticated-catalog": {
		Title:          "Docker Registry Unauthenticated Catalog Access",
		Severity:       SeverityMedium,
		Impact:         "An unauthenticated Docker registry allows attackers to pull proprietary images, push malicious images, or overwrite existing tags with backdoored versions.",
		Recommendation: "Enable authentication on the Docker registry. Use token-based authentication or integrate with an identity provider.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"portainer-setup-exposed": {
		Title:          "Portainer Setup Wizard Exposed",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated Portainer access grants full container management capabilities, allowing attackers to deploy, modify, or destroy containers and access sensitive environment variables.",
		Recommendation: "Configure Portainer with strong authentication immediately. Restrict network access to the management interface to trusted administrators.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"kudu-unauthenticated-console": {
		Title:          "Azure App Service Kudu Debug Console Exposed",
		Severity:       SeverityCritical,
		Impact:         "An unauthenticated Kudu debug console allows arbitrary command execution on the App Service worker, including dumping environment variables, publishing credentials, and application files. This is the control plane used for Visual Studio remote debugging.",
		Recommendation: "Require authentication on the SCM site (disable unauthenticated access), restrict SCM to private endpoints or access restrictions, and disable remote debugging when not actively troubleshooting (`az webapp config set --remote-debugging-enabled false`).",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	},
	"kudu-unauthenticated-api": {
		Title:          "Azure App Service Kudu Process API Exposed",
		Severity:       SeverityHigh,
		Impact:         "Unauthenticated GET /api/processes discloses worker process IDs and names and is the attach point for Visual Studio remote debugging against App Service.",
		Recommendation: "Require publishing credentials or Microsoft Entra ID on the SCM site. Do not expose *.scm.azurewebsites.net to untrusted networks. Disable remote debugging when unused.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
	},
	"jenkins-script-console": {
		Title:          "Jenkins Script Console Exposed",
		Severity:       SeverityCritical,
		Impact:         "The unauthenticated Groovy script console allows remote code execution on the Jenkins controller by evaluating arbitrary Groovy.",
		Recommendation: "Enable Jenkins security and configure authentication. Disable anonymous read access and restrict script console access to administrators.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	},
	"minio-exposed": {
		Title:          "MinIO Default Credentials",
		Severity:       SeverityMedium,
		Impact:         "Default MinIO credentials (minioadmin:minioadmin) grant full administrative access to all buckets and stored objects, allowing data exfiltration or destruction.",
		Recommendation: "Change the default access key and secret key immediately. Use IAM policies to enforce least-privilege access to buckets.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},

	// ── Message queues and streaming ─────────────────────────────────────
	"kafka-no-sasl": {
		Title:          "Kafka Without SASL Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated Kafka access allows attackers to consume messages, produce to topics, and enumerate cluster metadata, potentially exposing sensitive event data.",
		Recommendation: "Enable SASL authentication and TLS encryption on Kafka brokers. Configure ACLs to restrict topic access to authorized clients.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"nats-no-auth": {
		Title:          "NATS Accessible Without Authentication",
		Severity:       SeverityLow,
		Impact:         "Unauthenticated NATS access allows attackers to subscribe to subjects, publish messages, and potentially disrupt message routing across the system.",
		Recommendation: "Enable NATS authentication using tokens, NKeys, or credentials. Configure authorization rules to restrict subject access.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"nats-no-tls": {
		Title:          "NATS Without TLS",
		Severity:       SeverityLow,
		Impact:         "NATS without TLS transmits messages and credentials in cleartext.",
		Recommendation: "Enable TLS on the NATS server.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"amqp-default-creds": {
		Title:          "AMQP Default Credentials",
		Severity:       SeverityMedium,
		Impact:         "Default AMQP credentials (guest:guest) grant access to message queues, allowing attackers to consume, publish, or purge messages and access management APIs.",
		Recommendation: "Change the default guest credentials. Create application-specific accounts with least-privilege permissions and disable the guest user.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"mqtt-no-auth": {
		Title:          "MQTT Accessible Without Authentication",
		Severity:       SeverityLow,
		Impact:         "Unauthenticated MQTT access allows attackers to subscribe to all topics and publish messages, potentially controlling IoT devices or intercepting telemetry data.",
		Recommendation: "Enable MQTT authentication with username/password or client certificates. Configure topic-level ACLs to restrict access.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── gRPC ─────────────────────────────────────────────────────────────
	"grpc-reflection-exposed": {
		Title:          "gRPC Reflection Exposed",
		Severity:       SeverityInfo,
		Impact:         "gRPC server reflection exposes the full service definition, including method signatures and message types, aiding reconnaissance of the API surface.",
		Recommendation: "Disable gRPC reflection in production deployments. If reflection is needed for internal tooling, restrict access via network controls.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
	},

	// ── Remote access ────────────────────────────────────────────────────
	"rdp-nla-disabled": {
		Title:          "RDP Network Level Authentication Disabled",
		Severity:       SeverityLow,
		Impact:         "Without NLA, an attacker can reach the RDP login screen without pre-authentication, enabling brute-force attacks and exposing the server to pre-authentication vulnerabilities.",
		Recommendation: "Enable Network Level Authentication (NLA) on the RDP server to require authentication before establishing the full RDP session.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"rdp-deprecated-encryption": {
		Title:          "RDP Deprecated Encryption",
		Severity:       SeverityLow,
		Impact:         "RDP Standard Security encryption uses RC4 with weak key derivation, which may allow traffic decryption under certain conditions.",
		Recommendation: "Configure the RDP server to require Enhanced RDP Security (TLS/NLA) and disable Standard RDP Security encryption.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"rdp-eol-os": {
		Title:          "RDP End-of-Life Operating System",
		Severity:       SeverityLow,
		Impact:         "The host is running an operating system that no longer receives security patches, leaving all known and future vulnerabilities permanently unpatched.",
		Recommendation: "Migrate the workload to a supported operating system version. If immediate migration is not possible, isolate the host on a restricted network segment and apply compensating controls.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"os-eol": {
		Title:          "Vendor-Unsupported Operating System",
		Severity:       SeverityLow,
		Impact:         "The host is running an operating system that no longer receives vendor security patches, leaving all known and future vulnerabilities permanently unpatched.",
		Recommendation: "Migrate the workload to a vendor-supported operating system version. If immediate migration is not possible, isolate the host on a restricted network segment and apply compensating controls.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"rdp-cleartext-credentials": {
		Title:          "RDP Standard Security Allows Credential Interception",
		Severity:       SeverityLow,
		Impact:         "RDP Standard Security transmits credentials with weak encryption that can be intercepted and decrypted by a man-in-the-middle attacker.",
		Recommendation: "Enforce Enhanced RDP Security (TLS/NLA) to protect credential transmission. Disable Standard RDP Security on all servers.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"telnet-cleartext": {
		Title:          "Cleartext Telnet Service",
		Severity:       SeverityLow,
		Impact:         "Telnet transmits all data including credentials in cleartext, enabling passive network eavesdropping.",
		Recommendation: "Replace Telnet with SSH for remote administration. Disable the Telnet service on all production systems.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"x11-unauth-access": {
		Title:          "X11 Unauthenticated Access",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated X11 access allows attackers to capture keystrokes, take screenshots, and inject input events on the target display.",
		Recommendation: "Disable X11 TCP listening or restrict access via xhost and MIT-MAGIC-COOKIE authentication. Use SSH X11 forwarding instead.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"teamviewer-exposed": {
		Title:          "TeamViewer Service Exposed",
		Severity:       SeverityLow,
		Impact:         "An exposed TeamViewer service increases the attack surface for unauthorized remote access, especially if weak or reused passwords are in use.",
		Recommendation: "Restrict TeamViewer access to trusted networks. Enable two-factor authentication and review access permissions regularly.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"anydesk-exposed": {
		Title:          "AnyDesk Service Exposed",
		Severity:       SeverityLow,
		Impact:         "An exposed AnyDesk service increases the attack surface for unauthorized remote access, especially if default or weak credentials are configured.",
		Recommendation: "Restrict AnyDesk access to trusted networks. Configure strong passwords and enable two-factor authentication.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"pcanywhere-exposed": {
		Title:          "pcAnywhere Service Exposed",
		Severity:       SeverityLow,
		Impact:         "An exposed pcAnywhere listener increases the attack surface for unauthorized remote access. The product is end-of-life and has known authentication weaknesses.",
		Recommendation: "Disable pcAnywhere. Replace it with a supported remote-access solution restricted to trusted networks.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"vnc-exposed": {
		Title:          "VNC Service Exposed",
		Severity:       SeverityLow,
		Impact:         "An exposed VNC (RFB) listener increases the attack surface for unauthorized remote desktop access, including when authentication is required.",
		Recommendation: "Restrict VNC to trusted networks. Require strong authentication and prefer a tunneled or vendor-supported remote-access solution.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"openvpn-exposed": {
		Title:          "OpenVPN Tunnel Service Exposed",
		Severity:       SeverityLow,
		Impact:         "An exposed OpenVPN tunnel listener (UDP or TCP) increases the attack surface for VPN endpoint targeting. This is distinct from an exposed management interface.",
		Recommendation: "Restrict OpenVPN to trusted networks and disable the management interface on public addresses. Prefer certificate authentication and tls-crypt/tls-auth where appropriate.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"x11-exposed": {
		Title:          "X11 Service Exposed",
		Severity:       SeverityLow,
		Impact:         "An X11 listener that requires authentication is still a remote-access surface. Unauthenticated access is reported separately as x11-unauth-access.",
		Recommendation: "Disable X11 TCP listening or restrict it to trusted networks. Use SSH X11 forwarding instead of exposing the display protocol.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"vmware-exposed": {
		Title:          "VMware Management Interface Exposed",
		Severity:       SeverityLow,
		Impact:         "An exposed VMware management interface increases the attack surface for virtual-infrastructure compromise. The unauthenticated SOAP /sdk endpoint discloses product identity, version, and build, enabling targeting of known vulnerabilities.",
		Recommendation: "Restrict VMware management access to trusted administration networks. Do not expose the vSphere SOAP API (/sdk) to the internet.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	"pptp-insecure": {
		Title:          "PPTP VPN Service",
		Severity:       SeverityLow,
		Impact:         "PPTP uses MS-CHAPv2 authentication, which has known weaknesses allowing offline credential recovery. The protocol's encryption can be broken in practice.",
		Recommendation: "Replace PPTP with a modern VPN protocol such as IKEv2/IPsec, WireGuard, or OpenVPN. Disable PPTP on the server.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"openvpn-management-exposed": {
		Title:          "OpenVPN Management Interface Exposed",
		Severity:       SeverityMedium,
		Impact:         "An unauthenticated OpenVPN management interface allows attackers to disconnect clients, modify configurations, and potentially extract certificates or keys.",
		Recommendation: "Restrict the OpenVPN management interface to localhost. If remote management is required, enable password authentication and use SSH tunneling.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"citrix-adc-admin-panel-exposed": {
		Title:          "Citrix ADC Management Interface Exposed",
		Severity:       SeverityMedium,
		Impact:         "The Citrix ADC / NetScaler management plane (NITRO API and/or configuration GUI) is reachable on this service, distinct from the Gateway or AAA user portal. This expands the attack surface for credential attacks and management-plane CVEs; it is not by itself unauthenticated compromise.",
		Recommendation: "Bind the management GUI and NITRO API to the NSIP or a dedicated management SNIP. Do not expose /nitro, /menu/neo, or /ns_gui on internet-facing virtual servers. Restrict management access to trusted administration networks.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── Windows protocols ────────────────────────────────────────────────
	"winrm-cleartext": {
		Title:          "WinRM Cleartext Communication",
		Severity:       SeverityLow,
		Impact:         "WinRM without TLS transmits authentication tokens and command output in cleartext, enabling credential interception by network attackers.",
		Recommendation: "Configure WinRM to use HTTPS (port 5986) with a valid TLS certificate. Disable the HTTP listener (port 5985) in production.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"winrm-no-auth": {
		Title:          "WinRM Accessible Without Authentication",
		Severity:       SeverityCritical,
		Impact:         "An unauthenticated WinRM (WS-Management) endpoint accepts WS-Man requests without credentials, allowing an attacker to execute arbitrary commands on the Windows host and achieve full remote code execution.",
		Recommendation: "Require authentication on the WinRM listener (Negotiate/Kerberos or CredSSP over HTTPS) and restrict it to trusted management networks. Never expose an unauthenticated WinRM listener.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	},
	"smb-signing-not-required": {
		Title:          "SMB Signing Not Required",
		Severity:       SeverityLow,
		Impact:         "Without mandatory SMB signing, an attacker can perform relay attacks to impersonate clients and gain unauthorized access to file shares.",
		Recommendation: "Enable mandatory SMB signing on both the server and client via Group Policy to prevent relay attacks.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
	},
	"smb-null-session": {
		Title:          "SMB Null Session Permitted",
		Severity:       SeverityLow,
		Impact:         "SMB null sessions allow unauthenticated enumeration of shares, users, and groups, providing reconnaissance data for further attacks.",
		Recommendation: "Disable null sessions by configuring RestrictAnonymous and RestrictAnonymousSAM registry values. Restrict anonymous access to named pipes and shares.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"smb-guest-access": {
		Title:          "SMB Guest Access Enabled",
		Severity:       SeverityLow,
		Impact:         "Guest access to SMB shares allows unauthenticated users to read shared files, potentially exposing sensitive documents or configuration data.",
		Recommendation: "Disable guest access on all SMB shares. Require authenticated access with appropriate permissions for each share.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"smb-v1-enabled": {
		Title:          "SMBv1 Protocol Enabled",
		Severity:       SeverityLow,
		Impact:         "SMBv1 has known critical vulnerabilities (EternalBlue/MS17-010) that enable remote code execution without authentication.",
		Recommendation: "Disable SMBv1 on the server and enforce a minimum SMB protocol version of SMBv2 or higher.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── IIS ──────────────────────────────────────────────────────────────
	"iis-cve-2026-145705": {
		Title:          "IIS Vulnerable to iis2bleed (CVE-2026-145705)",
		Severity:       SeverityHigh,
		Impact:         "An unauthenticated attacker can send crafted HTTP/2 Range requests that make HTTP.sys return memory from beyond the requested file. Microsoft reports that this is being exploited. Leaked memory can include web.config contents; if that file holds an explicit machineKey, the attacker can use it to run code on the server through ViewState deserialization. Public research also shows that these requests can crash Windows.",
		Recommendation: "Install the December 2026 Windows security update: KB5134640 (Server 2019, build 17763.9623), KB5133464 (Server 2022, build 20348.6016), or KB5134635 (Server 2025, build 26100.34029; hotpatch KB5134633, build 26100.33917). Then rotate any explicit machineKey and other secrets stored in web.config, because they may already have leaked. If the update cannot be installed yet, disable HTTP/2 and HTTP/3 in HTTP.sys and reboot.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	},

	// ── .NET ─────────────────────────────────────────────────────────────
	"dotnet-remoting-http-exposed": {
		Title:          ".NET Remoting HTTP Channel Exposed",
		Severity:       SeverityHigh,
		Impact:         "The .NET Remoting HTTP channel performs no authentication or type filtering at the channel layer: In the default configuration an attacker who discovers a valid remoting object URI can submit a crafted serialized payload and achieve unauthenticated remote code execution via deserialization. Exploitation first requires identifying a valid object URI.",
		Recommendation: "Remove .NET Remoting endpoints from untrusted networks. Migrate affected services to WCF or .NET Core. If the channel must remain, restrict network access to trusted segments and require custom authorization sinks.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
	},

	// ── Kerberos ────────────────────────────────────────────────────────
	"kerberos-weak-etypes": {
		Title:          "Kerberos Weak Encryption Types Supported",
		Severity:       SeverityLow,
		Impact:         "Weak encryption types (RC4, DES) in Kerberos enable Kerberoasting attacks with faster offline cracking and potential ticket forgery.",
		Recommendation: "Disable RC4 and DES encryption for Kerberos. Configure AES128 and AES256 as the minimum supported encryption types in Active Directory.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"kerberos-preauth-not-required": {
		Title:          "Kerberos Pre-Authentication Not Required",
		Severity:       SeverityMedium,
		Impact:         "Accounts without pre-authentication required are vulnerable to AS-REP roasting, allowing offline brute-force of the account's password.",
		Recommendation: "Enable Kerberos pre-authentication on all user accounts. Audit accounts with the DONT_REQUIRE_PREAUTH flag set.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"kerberos-internet-exposed": {
		Title:          "Kerberos Service Internet Exposed",
		Severity:       SeverityLow,
		Impact:         "Kerberos exposed to the internet enables remote ticket attacks and domain enumeration.",
		Recommendation: "Restrict Kerberos to internal networks. Block ports 88/464 at the perimeter.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── Email protocols ──────────────────────────────────────────────────
	"imap-cleartext": {
		Title:          "Cleartext IMAP Service",
		Severity:       SeverityLow,
		Impact:         "Cleartext IMAP transmits email credentials and message content without encryption, enabling passive interception of sensitive communications.",
		Recommendation: "Enable IMAPS (IMAP over TLS) or STARTTLS. Disable the plaintext IMAP listener on production mail servers.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"smtp-cleartext": {
		Title:          "Cleartext SMTP Service",
		Severity:       SeverityLow,
		Impact:         "Cleartext SMTP transmits email content and authentication credentials without encryption, enabling passive interception.",
		Recommendation: "Enable SMTPS or STARTTLS on the SMTP server. Disable plaintext submission ports in production.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"smtp-open-relay": {
		Title:          "SMTP Open Relay",
		Severity:       SeverityMedium,
		Impact:         "An open mail relay allows attackers to send spam or phishing emails through the server, leading to IP blacklisting and reputational damage.",
		Recommendation: "Configure the SMTP server to reject relay attempts from unauthenticated or external senders. Restrict relay to authorized users and networks.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
	},
	"smtp-vrfy-enabled": {
		Title:          "SMTP VRFY Command Enabled",
		Severity:       SeverityLow,
		Impact:         "The SMTP VRFY command allows attackers to enumerate valid email addresses on the server, aiding targeted phishing or brute-force attacks.",
		Recommendation: "Disable the VRFY command in the SMTP server configuration to prevent user enumeration.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"smtp-no-auth": {
		Title:          "SMTP Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated SMTP access may allow mail relay or user enumeration.",
		Recommendation: "Require SMTP authentication for all operations.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
	},
	"pop3-cleartext": {
		Title:          "Cleartext POP3 Service",
		Severity:       SeverityLow,
		Impact:         "Cleartext POP3 transmits email credentials and message content without encryption, enabling passive interception.",
		Recommendation: "Enable POP3S (POP3 over TLS) or STARTTLS. Disable the plaintext POP3 listener on production mail servers.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"xmpp-cleartext": {
		Title:          "Cleartext XMPP Service",
		Severity:       SeverityLow,
		Impact:         "Cleartext XMPP transmits messaging credentials and conversation content without encryption, enabling passive interception.",
		Recommendation: "Enable TLS on the XMPP server. Configure STARTTLS as mandatory for all client and server-to-server connections.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── Debug and management ─────────────────────────────────────────────
	"jdwp-exposed": {
		Title:          "JDWP Debug Port Exposed",
		Severity:       SeverityCritical,
		Impact:         "The Java Debug Wire Protocol allows unauthenticated remote code execution by attaching a debugger and invoking arbitrary methods.",
		Recommendation: "Remove JDWP from production JVM arguments. If debugging is required, bind to localhost only and use SSH tunneling for remote access.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	},
	"dify-setup-not-started": {
		Title:          "Dify Setup Not Started",
		Severity:       SeverityMedium,
		Impact:         "Debug mode may expose detailed error messages, stack traces, and internal application state to unauthenticated users.",
		Recommendation: "Disable debug mode in production by setting the appropriate environment variable. Ensure error details are not exposed to end users.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"gradio-unauthenticated-interface": {
		Title:          "Gradio Unauthenticated Interface",
		Severity:       SeverityLow,
		Impact:         "An unauthenticated Gradio interface allows anyone to interact with the underlying ML model, potentially submitting malicious inputs or accessing sensitive outputs.",
		Recommendation: "Enable Gradio authentication using the auth parameter. Restrict network access to the Gradio interface.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── IPMI ─────────────────────────────────────────────────────────────
	"ipmi-exposed": {
		Title:          "IPMI Interface Exposed",
		Severity:       SeverityMedium,
		Impact:         "An exposed IPMI interface allows attackers to manage hardware remotely, including power cycling, accessing the console, and potentially extracting credentials.",
		Recommendation: "Restrict IPMI access to a dedicated management VLAN. Disable IPMI on public-facing interfaces and enforce strong credentials.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"ipmi-cipher-zero": {
		Title:          "IPMI Cipher Zero Enabled",
		Severity:       SeverityMedium,
		Impact:         "IPMI cipher zero bypasses authentication entirely, allowing any network-reachable attacker to gain full administrative control of the BMC.",
		Recommendation: "Disable cipher zero on the BMC. Update BMC firmware and restrict IPMI access to a dedicated management network.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"ipmi-anonymous-login": {
		Title:          "IPMI Anonymous Login",
		Severity:       SeverityMedium,
		Impact:         "Anonymous IPMI authentication allows unauthenticated access to hardware management functions, including power control and console access.",
		Recommendation: "Disable anonymous authentication on the BMC. Require strong credentials for all IPMI access.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},

	// ── ICS/SCADA protocols ──────────────────────────────────────────────
	"s7comm-no-protection": {
		Title:          "S7comm PLC No Access Protection",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated S7comm access allows attackers to read and write PLC memory, start/stop the CPU, and alter industrial control processes.",
		Recommendation: "Enable S7comm access protection at the highest practical level. Isolate PLCs on dedicated OT networks with firewall rules restricting access.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"s7comm-read-only": {
		Title:          "S7comm PLC Read-Only Access",
		Severity:       SeverityLow,
		Impact:         "Read-only S7comm access allows attackers to enumerate PLC configuration, firmware version, and process data without modifying control logic.",
		Recommendation: "Enable S7comm access protection to restrict read access. Isolate PLCs on dedicated OT networks and monitor for unauthorized queries.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"modbus-no-auth": {
		Title:          "Modbus Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Modbus has no built-in authentication, allowing any network-reachable client to read sensor data and write to coils/registers controlling physical processes.",
		Recommendation: "Isolate Modbus devices on a dedicated OT network. Deploy a Modbus-aware firewall or gateway that enforces access controls.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"dnp3-no-auth": {
		Title:          "DNP3 Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated DNP3 access allows attackers to read and control SCADA outstations, potentially disrupting utility or infrastructure operations.",
		Recommendation: "Enable DNP3 Secure Authentication (SA) on outstations. Isolate DNP3 communications on dedicated OT networks.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"bacnet-no-auth": {
		Title:          "BACnet Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated BACnet access allows attackers to read and modify building automation parameters such as HVAC setpoints, alarms, and access controls.",
		Recommendation: "Isolate BACnet devices on a dedicated network segment. Deploy BACnet-aware firewalls and restrict access to authorized management stations.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"opcua-no-security": {
		Title:          "OPC UA No Security Configured",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated OPC UA access allows attackers to browse the address space, read process data, and potentially write to control variables.",
		Recommendation: "Configure OPC UA servers to require authentication with Security Mode Sign or SignAndEncrypt. Disable the Anonymous user token policy.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"opcua-weak-security": {
		Title:          "OPC UA Weak Security Mode",
		Severity:       SeverityLow,
		Impact:         "OPC UA Security Mode None transmits all data without signing or encryption, enabling eavesdropping and message tampering.",
		Recommendation: "Remove SecurityMode None from the OPC UA server endpoint configuration. Require Sign or SignAndEncrypt for all connections.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── Version control ──────────────────────────────────────────────────
	"svn-source-code-exposed": {
		Title:          "SVN Source Code Exposed",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated SVN access allows attackers to checkout the full repository history, potentially exposing source code, credentials, and internal documentation.",
		Recommendation: "Enable SVN authentication and restrict anonymous read access. Use svnserve with SASL or Apache mod_authz_svn for access control.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"git-source-code-exposed": {
		Title:          "Git Source Code Exposed",
		Severity:       SeverityMedium,
		Impact:         "An exposed Git repository allows attackers to clone the full commit history, potentially revealing source code, credentials, and sensitive configuration data.",
		Recommendation: "Restrict access to the Git daemon or HTTP endpoint. Require authentication for repository access and audit for exposed .git directories.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},

	// ── Streaming ────────────────────────────────────────────────────────
	"rtsp-unauthenticated-stream": {
		Title:          "RTSP Unauthenticated Stream",
		Severity:       SeverityLow,
		Impact:         "Unauthenticated RTSP access allows attackers to view live camera feeds, potentially compromising physical security and privacy.",
		Recommendation: "Enable authentication on the RTSP server. Restrict access to authorized clients and isolate cameras on a dedicated network segment.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"rtmp-unauthenticated-stream": {
		Title:          "RTMP Unauthenticated Stream",
		Severity:       SeverityLow,
		Impact:         "Unauthenticated RTMP access allows attackers to view or inject content into live media streams.",
		Recommendation: "Enable authentication on the RTMP server. Restrict publishing and playback to authorized clients.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── Miscellaneous services ───────────────────────────────────────────
	"cups-remote-access": {
		Title:          "CUPS Remote Access Enabled",
		Severity:       SeverityLow,
		Impact:         "An exposed CUPS service may allow remote print job submission or information disclosure about the print infrastructure.",
		Recommendation: "Restrict CUPS web interface and IPP access to localhost or trusted networks. Configure access controls in cupsd.conf.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"irc-cleartext": {
		Title:          "Cleartext IRC Service",
		Severity:       SeverityLow,
		Impact:         "Cleartext IRC transmits messages and authentication credentials without encryption, enabling passive interception.",
		Recommendation: "Enable TLS on the IRC server and redirect plaintext connections. Require SASL authentication over TLS.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"irc-unauthenticated": {
		Title:          "IRC Server Unauthenticated Access",
		Severity:       SeverityLow,
		Impact:         "An IRC server without authentication allows anonymous participation, which may be exploited for command-and-control communication or spam.",
		Recommendation: "Require SASL or NickServ authentication on the IRC server. Restrict connections to authorized users.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"ntp-monlist": {
		Title:          "NTP Monlist Enabled",
		Severity:       SeverityLow,
		Impact:         "The NTP monlist command can be abused for amplification DDoS attacks, as responses are significantly larger than requests.",
		Recommendation: "Disable the monlist command by adding 'disable monitor' to ntp.conf or upgrading to NTP 4.2.7p26+ which disables it by default.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"dns-zone-transfer": {
		Title:          "DNS Zone Transfer Permitted",
		Severity:       SeverityLow,
		Impact:         "Unrestricted zone transfers expose the complete DNS zone, revealing all hostnames, IP addresses, and internal network topology.",
		Recommendation: "Restrict zone transfers (AXFR) to authorized secondary DNS servers only using the allow-transfer directive.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"epmd-nodes-exposed": {
		Title:          "Erlang EPMD Nodes Exposed",
		Severity:       SeverityLow,
		Impact:         "An exposed EPMD instance reveals registered Erlang node names and their distribution ports, enabling targeted attacks against Erlang services such as cookie brute-forcing or distribution protocol exploitation (CVE-2025-32433).",
		Recommendation: "Restrict EPMD access to localhost or trusted networks via firewall rules. Use Erlang distribution over TLS and rotate the Erlang cookie regularly.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── LLM and AI services ─────────────────────────────────────────────
	"ollama-unauthenticated-api": {
		Title:          "Ollama LLM API Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated access to the Ollama API allows attackers to run LLM inference, consume GPU resources, and potentially extract model data or training artifacts.",
		Recommendation: "Deploy Ollama behind an authenticating reverse proxy. Restrict API access to trusted networks and authorized clients.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"open-webui-unauthenticated-api": {
		Title:          "Open WebUI Unauthenticated API",
		Severity:       SeverityLow,
		Impact:         "An exposed Open WebUI instance may allow unauthenticated interaction with connected LLM backends, potentially consuming resources or accessing sensitive prompts.",
		Recommendation: "Restrict Open WebUI access to trusted networks. Enable authentication and disable public access.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"open-webui-onboarding-exposed": {
		Title:          "Open WebUI Onboarding Exposed",
		Severity:       SeverityMedium,
		Impact:         "Open self-registration allows anyone to create accounts and access connected LLM services, potentially consuming resources or accessing sensitive data.",
		Recommendation: "Disable self-registration in Open WebUI settings. Use invite-only or LDAP/OIDC-based enrollment.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"localai-unauthenticated-api": {
		Title:          "LocalAI API Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated LocalAI access allows attackers to run inference, consume GPU resources, and potentially access loaded models.",
		Recommendation: "Deploy LocalAI behind an authenticating reverse proxy. Restrict API access to trusted clients only.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	"librechat-signup-enabled": {
		Title:          "LibreChat Self-Registration Enabled",
		Severity:       SeverityLow,
		Impact:         "Open self-registration allows anyone to create accounts and interact with configured LLM providers, potentially consuming API credits or accessing sensitive data.",
		Recommendation: "Disable self-registration in LibreChat configuration. Restrict access to invited users or integrate with an identity provider.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"librechat-unauthenticated": {
		Title:          "LibreChat Accessible Without Authentication",
		Severity:       SeverityMedium,
		Impact:         "Unauthenticated LibreChat access allows anyone to interact with connected LLM providers, consuming API credits and potentially accessing conversation history.",
		Recommendation: "Enable authentication in LibreChat. Restrict network access and configure user management.",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	},
	// ── Product EOL ────────────────────────────────────────────────────
	"openssh-eol": {
		Title:          "OpenSSH End-of-Life Version",
		Severity:       SeverityLow,
		Impact:         "The host is running an OpenSSH version that no longer receives security patches, leaving all known and future vulnerabilities permanently unpatched.",
		Recommendation: "Migrate to a supported OpenSSH version. If immediate migration is not possible, isolate the host on a restricted network segment and apply compensating controls.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"esxi-eol": {
		Title:          "VMware ESXi End-of-Life Version",
		Severity:       SeverityLow,
		Impact:         "The host is running a VMware ESXi version that no longer receives security patches, leaving all known and future vulnerabilities permanently unpatched.",
		Recommendation: "Migrate the workload to a supported ESXi version. If immediate migration is not possible, isolate the host on a restricted network segment and apply compensating controls.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"snmp-eol": {
		Title:          "SNMP-Disclosed End-of-Life Product",
		Severity:       SeverityLow,
		Impact:         "The SNMP sysDescr discloses a product version that no longer receives security patches, leaving all known and future vulnerabilities permanently unpatched.",
		Recommendation: "Migrate the workload to a supported product version. If immediate migration is not possible, isolate the host on a restricted network segment and apply compensating controls.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"bind-eol": {
		Title:          "ISC BIND End-of-Life Version",
		Severity:       SeverityLow,
		Impact:         "The host is running an ISC BIND version that no longer receives security patches, leaving all known and future vulnerabilities permanently unpatched.",
		Recommendation: "Migrate to a supported BIND version. If immediate migration is not possible, isolate the host on a restricted network segment and apply compensating controls.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"postgres-eol": {
		Title:          "PostgreSQL End-of-Life Version",
		Severity:       SeverityLow,
		Impact:         "The host is running a PostgreSQL version that no longer receives security patches, leaving all known and future vulnerabilities permanently unpatched.",
		Recommendation: "Migrate to a supported PostgreSQL version. If immediate migration is not possible, isolate the host on a restricted network segment and apply compensating controls.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
	"mssql-eol": {
		Title:          "Microsoft SQL Server End-of-Life Version",
		Severity:       SeverityLow,
		Impact:         "The host is running a Microsoft SQL Server version that no longer receives security patches, leaving all known and future vulnerabilities permanently unpatched.",
		Recommendation: "Migrate to a supported SQL Server version. If immediate migration is not possible, isolate the host on a restricted network segment and apply compensating controls.",
		CVSS:           "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},

	// ── NFS ──────────────────────────────────────────────────────────────
	"nfs-exports": {
		Title:          "NFS Exports Publicly Listable",
		Severity:       SeverityMedium,
		Impact:         "An unauthenticated MOUNT EXPORT listing on the scanned socket reveals exported paths and client wildcards (showmount -e equivalent only when that socket answers mountd). A public (*) or empty client list is world-advertised at the MOUNT protocol layer; it does not prove a successful filesystem mount or bypass of Kerberos (sec=krb5p).",
		Recommendation: "Restrict NFS exports to specific client addresses or networks. Do not export filesystems to *. Disable the MOUNT service on internet-facing hosts or require Kerberos (sec=krb5p).",
		CVSS:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	},
}

// Enrich fills in Title, Impact, and Recommendation from the finding catalog
// if those fields are not already set. It also corrects severity to match the
// catalog-authoritative value.
func (f *SecurityFinding) Enrich() {
	meta, ok := findingCatalog[f.ID]
	if !ok {
		return
	}
	if f.Title == "" {
		f.Title = meta.Title
	}
	if f.Impact == "" {
		f.Impact = meta.Impact
	}
	if f.Recommendation == "" {
		f.Recommendation = meta.Recommendation
	}
	if f.CVSS == "" && meta.CVSS != "" {
		f.CVSS = meta.CVSS
	}
	// Apply catalog severity - the catalog is the authoritative source.
	f.Severity = meta.Severity
}

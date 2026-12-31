# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Cisco Secure Firewall Management Center (formerly Firepower Management Center) HTTP fingerprinter `cisco-fmc` via the unauthenticated `GET /ui/login` page (LAB-9119). Emits `cpe:2.3:a:cisco:secure_firewall_management_center:<version>` when the page discloses a dotted version, otherwise the same CPE with a wildcard version. Older releases are also detected from `GET /login.cgi`, which supplies the version when `/ui/login` shows none. ASA, FTD and Firepower Device Manager are not matched.
- Detect Fortinet FortiManager on its web UI (technology `fortinet-fortimanager`, active `GET /p/login/`) and on FGFM TCP/541 (protocol `fgfm`), both reporting `cpe:2.3:a:fortinet:fortimanager:*` (LAB-9134). FGFM is identified from the factory TLS certificate subject alone, without sending any FGFM message. No version is reported, a replaced `fgfm-local-cert` is not recognised, and a FortiManager that negotiates TLS 1.2 on 541 while requiring a client certificate is missed because the handshake fails first.
- SonicWall SMA 1000 series HTTP fingerprinter (`sonicwall-sma1000`), separate from SonicOS: checks the root response and `/workplace/home.action` for the `SMA/<version>` `Server` header, the `EXTRAWEB_REFERER` cookie, `/__extraweb__/` portal assets and the Appliance Management Console title. The version comes from the `Server` header only. Emits `sma1000_firmware` plus the `sma6210_firmware`, `sma7210_firmware` and `sma8200v` CPEs under which NVD lists CVE-2026-15409 and CVE-2026-83548; the model is not observed, so `model_candidates` metadata lists the candidates (LAB-9137).
- MONAI Label HTTP fingerprinter via unauthenticated `GET /info/` and `GET /openapi.json` (LAB-9125). Reports technology `monai-label` and `cpe:2.3:a:monai:monai_label:<version>`; the version comes only from `/info/`, and only when a bundled app's name repeats it. Servers whose `/info/` gives no version, or is unavailable, are reported with a wildcard CPE.
- GPUStack HTTP fingerprinter (LAB-9121): detects the server from the exact `GPUStack` title in its unauthenticated `/openapi.json`, or from its web UI page on 2.2.0 and later. Reports technology `gpustack`, the version when exposed, and `cpe:2.3:a:gpustack:gpustack:<version>`, with release candidates in the CPE update field. Web UI page detections report no CPE, so they never add a wildcard or mismatched CPE beside the one from `/openapi.json`. Servers older than 2.2.0 that run with `--disable-openapi-docs` are not detected. A reported `0.1.0` is treated as unknown, because servers up to 0.3.0 report that default whatever their release.
- Adobe Commerce / Magento Open Source HTTP fingerprinter (LAB-9113): reads the version and edition from `/magento_version`, and recognizes Magento response headers, the `X-Magento-Vary` cookie and storefront markup. Emits `adobe-commerce` with `cpe:2.3:a:adobe:commerce:<version>` for the Enterprise edition and `magento` with `cpe:2.3:a:adobe:magento:<version>` otherwise, using `*` when no version is exposed. That endpoint reveals only major.minor; when the `/setup/` page is reachable on 2.4.3 and later, the exact release is also reported, with the patch level in the CPE update field (`cpe:2.3:a:adobe:magento:2.4.8:p3`). Only the most specific Magento or Commerce CPE is kept per service.
- Detect Wing FTP Server on HTTP/HTTPS (web client and admin interface), FTP and SSH (LAB-9129). HTTP and SSH add technology `wing-ftp`; every surface adds the CPE `cpe:2.3:a:wftpserver:wing_ftp_server:<version>`. The version comes from the FTP greeting or HTTP `Server` header of old releases, or from the Free Edition web login page; other servers do not show one and get a wildcard CPE.
- Detect Ivanti Sentry (formerly MobileIron Sentry) from its management login page at `/mics/login.jsp`, adding technology `ivanti-sentry` with the CPEs `cpe:2.3:a:ivanti:standalone_sentry:<version>` and `cpe:2.3:a:ivanti:mobileiron_sentry:<version>`, the names NVD uses for CVE-2026-10520 and CVE-2023-38035, plus `cpe:2.3:a:mobileiron:sentry:<version>` on the releases NVD lists for CVE-2020-15505. Ivanti EPMM serves the same path and console name and is told apart by the page's product markers. The version comes from the login page and is a wildcard when it shows none (LAB-9136).
- F5 BIG-IP Access Policy Manager (APM) HTTP fingerprinter: detects APM portals passively from the root response by APM session cookies or a redirect to `/my.policy` on the same host, without needing TMUI or iControl REST. Emits technology `f5-bigip-apm` and `cpe:2.3:a:f5:big-ip_access_policy_manager:*:*:*:*:*:*:*:*`. A `BIGipServer*` persistence cookie alone is not reported as APM (LAB-9132).
- Xen Orchestra (Vates) HTTP fingerprinter `xen-orchestra` via the unauthenticated `GET /signin` page (LAB-9130). On a match, one extra connection through the scan engine's dialer asks the WebSocket API at `/api/` for `system.getServerVersion`, sending no credentials. CPEs use NVD's vendor `xen-orchestra`: `cpe:2.3:a:xen-orchestra:xen_orchestra_server:<version>` when the xo-server version (5.x) is read, otherwise a wildcard `cpe:2.3:a:xen-orchestra:xen_orchestra`. The two products follow different version lines, so an xo-server version is never placed in `xen_orchestra`.
- Detect Drupal over HTTP and emit technology `drupal` with a `cpe:2.3:a:drupal:drupal:<version>` CPE (LAB-9117). Headers and markup on the root page give the major version or none; `/core/install.php` gives the exact version on Drupal 8 and later, `/CHANGELOG.txt` on Drupal 7, and `/install.php` on an uninstalled Drupal 7 site. An exposed installer at either `/core/install.php` or `/install.php` is recorded as `installer_exposed: true` in the fingerprint metadata, without a security finding.
- Post-quantum key-exchange posture for QUIC and SMB over QUIC under `--misconfigs` (ENG-12431). Emits `tls-no-pqc` (Info) when a QUIC endpoint rejects a handshake that offers only the probed ML-KEM groups; timeouts and ALPN mismatches emit nothing. QUIC handshakes now use the scan engine's UDP dial instead of dialling the target address themselves, so they follow `--proxy` (SOCKS5) and reach hostname targets whose resolution is left to the proxy. The handshake sends the target hostname as SNI and retries once with classical groups when the peer rejects the default hello, and generic QUIC services report `tls: true`.
- TLS 1.3 and post-quantum key-exchange posture for TCP TLS services under `--misconfigs` (ENG-12431). Emits `tls-no-pqc` (Info) when a TLS endpoint cannot negotiate any of the probed ML-KEM groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`), plus `tls-no-tls13` (Info) when it does not negotiate TLS 1.3. Covers the direct-TLS plugins that run the TLS checks, STARTTLS and preamble upgrades (SMTP, IMAP, POP3, PostgreSQL, MSSQL, RDP), and weak-only listeners. Findings are emitted only on verified evidence; timeouts, non-TLS replies, SNI and client-certificate rejections emit nothing. MSSQL keeps the two findings only when the port refuses direct TLS, because TLS 1.3 is offered only over TDS 8.0.
- Detect Dropbear and OpenSSH from the SSH banner, adding technologies `dropbear` and `openssh` with versioned CPEs (`cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:<version>` and `cpe:2.3:a:openbsd:openssh:<version>`, with the portable suffix in the CPE update field) and fingerprint metadata, and reporting the banner version as the service `version` (ENG-12537).
- TLS dials retry once with classical key-exchange groups when a peer resets, closes, or rejects Go's default ClientHello (which carries a post-quantum key share), so appliances that cannot parse it are still fingerprinted (ENG-12431).
- Unrecognized direct-TLS TCP ports now report an `unknown` TLS service carrying the TLS findings under `--misconfigs` in the default (non-`--fast`) mode, instead of nothing. ClickHouse and MongoDB over TLS now run the TLS checks under `--misconfigs` (ENG-12431).
- Detect 13 more SSH server products from the SSH banner (libssh, Apache MINA SSHD, ProFTPD mod_sftp, SSH Tectia Server, MikroTik RouterOS, CrushFTP, GoAnywhere MFT, Serv-U, WS_FTP Server, Cerberus FTP Server, Globalscape EFT, VanDyke VShell, Juniper ScreenOS), adding a technology, one NVD-named CPE and fingerprint metadata for each; the CPE and service version carry a number only where the banner states the product's own version (ENG-12551).
- Detect Erlang/OTP SSH from the SSH banner, adding technology `erlang-otp`, fingerprint metadata, `cpe:2.3:a:erlang:erlang\/otp:*` and, when the banner states a version, `cpe:2.3:a:erlang:erlang\/ssh:<version>`. The reported version is the `ssh` application version, not the OTP release (LAB-9118).
- Accept `ip:port|hostname` in `-t`/`--targets` and target files to scan one pinned address while sending the hostname for SNI and `Host`, instead of resolving the name and scanning every address.
- Persist versioned OS CPEs from recognized service evidence and emit sourced EOL findings for Fedora, FreeBSD, legacy Windows (IIS/SMB/RDP), and Cisco IOS XE 17.3/17.6/17.9 on identified routers/switches. Reuse existing Ubuntu/CentOS detection; distinguish CentOS Stream. Unknown/conflicting releases remain unclassified for EOL. Cisco APs and unverified product lifecycles are excluded.
- Decode SNMP sysDescr using ASN.1 instead of fixed offsets; retain it as metadata for OS identification.

- Elasticsearch unauthenticated HTTP access finding `elasticsearch-no-auth` on GET / 200 identity JSON (ENG-9055).
- OS end-of-life detection beyond RDP: emit `os-eol` when banner/CPE metadata identifies vendor-unsupported Ubuntu, Debian, RHEL, or CentOS (ENG-9062). Windows via RDP remains `rdp-eol-os`. Ubuntu HTTP `Server: Apache/x.y.z (Ubuntu)` maps to the shipping LTS the same way OpenSSH banners already do.
- Fingerprint internet-exposed Verifone VHQ and Ingenico Estate Manager / TMS management UIs; emit `pos-poi-management-exposed` (ENG-9060). Identity is live-captured HTML titles only (`VHQ`, `Ingenico Estate Management`, `TMS Web Access- Login`).
- CLI-surface drift gate: `make cli-docs` regenerates `docs/CLI.md` and `docs/cli-surface.json` from the live cobra tree; CI fails when documentation drifts (ENG-8010).
- Citrix ADC management-plane HTTP fingerprinters: `/menu/neo` GUI and `/nitro/v1/config` NITRO API, distinct from Gateway/AAA (`citrix-netscaler`). Emits `citrix-adc-admin-panel-exposed` (Medium) when the admin plane is reachable.
- L-Soft LISTSERV HTTP fingerprinter: detects the web interface CGI at `/scripts/wa.exe` and `/cgi-bin/wa.exe` (Windows) and `/cgi-bin/wa` (Unix) via its unauthenticated version page, and the web interface itself from its page markers (`Powered by LISTSERV` but not LISTSERV Maestro, the menu logo); page-marker detections report no CPE, so they never add a wildcard beside a probe's versioned CPE. The WA version is the CPE version only when its major is 14 or higher (LISTSERV renumbered from 1.8e to 14.0); lower WA versions come from older releases that numbered WA separately, so they get a wildcard CPE. The raw WA version, build date, architecture, and hostname are metadata.
- Sangoma (formerly Digium) Switchvox HTTP fingerprinter: detects the web portal at `/main` from its Switchvox asset path, JavaScript namespace, or branded sign-in page, and emits technology `sangoma-switchvox` with a `sangoma:switchvox` CPE; the CPE version comes from the portal build number when it matches a published release, and the build is metadata (LAB-9128).
- Nextcloud / ownCloud HTTP fingerprinter via unauthenticated `GET /status.php`. Uses `productname` plus `version`/`versionstring` for CPE (not favicon-only).

- Azure App Service Kudu (SCM) HTTP fingerprinter: detects `/DebugConsole` via Basic `realm="site"`, App Service AAD SSO, or unauthenticated Kudu console markup. Emits `kudu-unauthenticated-console` (Critical) and `kudu-unauthenticated-api` for unauthenticated `/api/processes` (the attach path for Visual Studio remote debugging).

### Changed

- Elasticsearch unauthenticated HTTP exposure now reports as `elasticsearch-no-auth` (Medium) instead of the generic `elasticsearch-anon-access` (High). Downstream consumers matching the old finding ID or severity should update.
- Exchange fingerprinter now probes `/owa/auth/logon.aspx` instead of `/owa/` (OWA-only deployments return 404 for the bare directory) and derives the CPE version from the logon page's versioned asset paths (`/owa/auth/15.1.1979/themes/...` on 2013+, `/owa/14.3.123.4/themes/...` on 2010 and 2007) when `X-OWA-Version` is suppressed; 2010 and 2007 builds now map to an Exchange edition. An IIS `X-AspNet-Version` header and an IIS redirect whose `Location` contains `/owa/` are no longer treated as Exchange evidence (ASP.NET sends the header even on 404s, and the probe path itself contains `/owa/`, so HTTP-to-HTTPS and `customErrors` redirects on any IIS server were reported as Exchange). Evidence is now `X-OWA-Version`, `X-FEServer`, or a 200 logon page carrying a versioned asset path or an OWA-specific marker such as the `/owa/auth.owa` form action; the logon page is accepted without an IIS `Server` header, so reverse proxies that strip it no longer hide Exchange. Header-only pre-filter matches with no Exchange evidence now return no finding instead of an unversioned CPE.
- README flag table removed; [docs/CLI.md](docs/CLI.md) is the single flag reference (ENG-8010).
- cobra 1.5.0 → 1.10.2 and pflag 1.0.5 → 1.0.10, riding in with the capability-sdk pin (ENG-8010).
- Raise `docker-unauth-api` to Critical (CVSS 9.8). An unauthenticated Docker API is host compromise via privileged containers; catalog previously overwrote plugin High to Medium.
- Raise `jenkins-script-console` to Critical (CVSS 9.8). Unauthenticated Groovy script console is remote code execution on the controller; catalog previously overwrote the plugin Critical to Medium.
- Raise `jdwp-exposed` to Critical (CVSS 9.8). Handshake-confirmed JDWP is unauthenticated remote code execution; catalog previously overwrote the plugin High to Medium.
- JetDirect raw-print ports (9100-9102) are now inferred without writing probe bytes by default; PJL identification and model/firmware enrichment require `--deep`. Prevents physical pages being printed when non-PJL devices treat scan probes as document data. Trade-off: port 9100 is treated as JetDirect, so Oracle GoldenGate Microservices on 9100 is no longer separately identified.

### Fixed

- With `--proxy`, follow-up connections from the WebLogic, Coherence, SSH, AMQP, NRPE, SMB, Kerberos, gRPC and Milvus plugins now go through the proxy instead of exposing the scanner's IP; `--dns-order pl` still falls back to a direct connection when the proxy fails. Hostnames resolved by the proxy get the same follow-up checks; SSH, AMQP, SMB, Kerberos, gRPC and Milvus previously connected to the scanner's own host for them. Data sent together with an HTTP proxy's `CONNECT` reply, such as an SSH banner, is no longer lost (LAB-10697).
- Milvus servers with their REST API turned off are now detected over gRPC, with their version. The version request was never sent, so Milvus 2.4.15 was reported as ClickHouse 6.4 (LAB-10697).
- With `--proxy`, UDP scans no longer send the TFTP probe straight to the target, and no longer look up `socks5h://` hostnames locally. `--sctp` with `--proxy` is now an error, because no supported proxy carries SCTP; before, it ignored the proxy and connected directly (LAB-10697).
- The Milvus and Oracle NoSQL HTTP probes no longer send the proxy's address to the target as the `Host` header. AMQP, NRPE, WebLogic and Coherence follow-up checks now also work on servers limited to TLS 1.0 or 1.1. For library users, `pluginutils.GRPCDialWithTimeout`, `GRPCInvokeUnary` and `SendRecvFrom` have new signatures (LAB-10697).
- MySQL and MSSQL detection no longer panics or reads past the reply on short or malformed responses. `CheckInitialHandshakePacket` checked the version string terminator instead of the filler byte position, and `DetectMSSQL` read pre-login option tokens before checking the reply length and left the eight-byte header out of the option data bounds check, so a short VERSION option could take stale buffer bytes (#496).
- Report TLS 1.3 servers that accept only pure ML-KEM-1024 key exchange, which were reported as no service. When neither the default nor the classical-only ClientHello is accepted and the server refused one of them with an alert such as `handshake_failure`, the scan makes one more attempt that offers only `MLKEM1024` (LAB-9073). Servers that hang up without an alert are still not detected.
- Stop reading the Debian revision counter in an Ubuntu package version (the `3ubuntu13.20` of `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20`) as an Ubuntu release, which reported `ubuntu_linux:13.20` instead of `24.04` (ENG-12536).
- MongoDB servers that require TLS (`net.tls.mode: requireTLS`) are now detected. A TLS variant of the MongoDB plugin runs on 27017 over a TLS connection and reports `transport: tcptls` with `tls: true`; before, only the plaintext probe existed, so a TLS-only MongoDB was reported as no service (#458). The TLS probe runs after HTTPS on other TLS ports, so it does not slow down HTTPS detection. Servers that also require a client certificate (`net.tls.CAFile` without `allowConnectionsWithoutCertificates`) are still not detected, because the scanner presents no client certificate.
- Stop the Oracle MFT, OUAF/UTA, EBS and Spatial Studio plugins treating a redirect that repeats the requested path as product evidence, and require an OUAF-specific marker on `/ouaf/rest` (LAB-8526).
- Stop the Oracle Spatial Studio plugin reporting any server that echoes the requested path in its `/spatialstudio/api/v1/` response, such as a redirect body or a JSON error, which also hid the HTTP fingerprints on that port. That endpoint is now matched by its redirect to `/spatialstudio/login.jsp`, as captured from Spatial Studio 25.2.2 (LAB-7049).
- WinRM fingerprinter no longer treats HTTP.sys `Microsoft-HTTPAPI` plus HTTP 2xx as unauthenticated WinRM. Generic WCF "Endpoint not found" pages (common on Azure gateways and unused HTTP.sys listeners) were emitted as `winrm-no-auth`. A 2xx is now `winrm-no-auth` only with actual WS-Man SOAP body evidence (IdentifyResponse / WS-Man namespace / WSManFault); a SOAP `Content-Type` or a `Negotiate`/`Kerberos`/`CredSSP` header alone is no longer sufficient. A 401 is auth-required WinRM only with a WS-Man `WWW-Authenticate` challenge. Also corrected the `winrm-no-auth` catalog entry, which was mislabeled "WinRM Basic Authentication Enabled" at Low severity, to Critical unauthenticated remote command execution (CVSS 9.8) so downstream enrichment no longer downgrades it.
- Removed the misleading `--udp` "may require root" note. Nerva UDP scans use connected datagram sockets and do not need root.
- Register the DNP3, CODESYS, and SSTP service plugins. Each had a complete implementation and an `init()` that calls `RegisterPlugin`, but none were blank-imported in `pkg/scan/plugin_list.go`, so their `init()` never ran and the plugins never loaded. Added `TestAllServicePluginsRegistered`, which walks `pkg/plugins/services` and fails if a package contains a `RegisterPlugin` call without a blank import (name `_`) in `pkg/scan/plugin_list.go`. A commented import path is not an import, and a commented `RegisterPlugin(` is not a call.

## [1.4.0] - 2026-05-08

### Added

#### New Fingerprinters
- MOVEit Transfer SFTP detection via SSH banner (`SSH-2.0-MOVEit Transfer SFTP`) on port 22; emits `moveit` technology and `cpe:2.3:a:progress:moveit_transfer:*` for SSH services (LAB-1839).
- Cleo Harmony/VLTrader/LexiCom, CrushFTP, and MOVEit Transfer HTTP fingerprinters for Managed File Transfer (MFT) product detection (LAB-1839).
  - Cleo: CVE-2024-50623, CVE-2024-55956
  - CrushFTP: CVE-2025-2825, CVE-2024-4040
  - MOVEit Transfer: CVE-2024-5806
- OPC UA security mode misconfiguration detection (LAB-2681)
- S7comm protection level misconfiguration detection (LAB-2682)
- Zyxel firewall HTTP fingerprinter (LAB-1840)
- GitLab DevOps Platform fingerprinter (LAB-1837)
- Doccano NLP annotation platform fingerprinter (LAB-1208)
- ConnectWise ScreenConnect HTTP fingerprinter (LAB-1838, CVE-2024-1709, CVE-2024-1708)
- WatchGuard Firebox fingerprinter + Sophos re-audit (LAB-1853)
- Roundcube Webmail HTTP fingerprinter
- HP iLO, HP Embedded Web Server (LaserJet/PageWide/OfficeJet/DesignJet), and HP ChaiSOE fingerprinters (LAB-1834)
- AJP (Apache JServ Protocol) fingerprinter on port 8009 using CPing/CPong handshake (LAB-1842)
- Boa (abandoned embedded web server) fingerprinter (LAB-1830)
- mini_httpd and micro_httpd HTTP fingerprinters (LAB-1829)

#### Security Enrichment
- Flag weak TLS versions in HTTPS fingerprinting (LAB-2262)
- Flag missing security headers: HSTS, CSP, X-Frame-Options (LAB-2261)
- Flag RDP end-of-life OS versions (LAB-2093)
- Flag memcached detection as no-auth high severity (LAB-2094)
- Flag SNMP default public community string (LAB-2092)
- Detect MongoDB unauthenticated access as critical finding (LAB-2263)
- MySQL anonymous access detection (LAB-2264)
- MQTT anonymous access detection (LAB-2266)
- Kafka SASL requirement check (LAB-2265)

#### Documentation
- Complete README rewrite with accurate protocol documentation
- Architecture diagram (Mermaid)
- Use Cases section for security professionals
- Troubleshooting guide
- Terminology glossary
- CITATION.cff for research citations

### Fixed
- Avoid indefinite stall in ssh.Dial()

### Changed
- Cleo fingerprinter: probe endpoint changed to `/Synchronization`; added WWW-Authenticate realm detection (`www_authenticate` method); added body+server_header corroboration via VersaLex-specific markers; added Linux/Windows OS suffix tolerance in Server header.
- CrushFTP fingerprinter: probe endpoint changed to `/WebInterface/`; removed version extraction from Server header (fixed string `"CrushFTP HTTP Server"`); added P3P header detection (`p3p_header` method) and cookie pair detection (`CrushAuth` + `currentAuth`); wildcard CPE emitted when no version found.
- MOVEit fingerprinter: corrected doc-year-to-major-version mapping (2021→13, 2024→16); added DMZCookieTest cookie as primary Tier-1 detection signal (`dmz_cookie` method); added siLock cookie heritage identifier tracking in metadata.
- Renamed examples/scan.go to examples/service-fingerprinting-example.go

## [1.3.0] - 2026-04-10

### Added

#### New Fingerprinters
- Sophos XG/XGS Firewall fingerprinter (LAB-1189)
- lighttpd HTTP fingerprinter (LAB-1828)
- LwM2M IoT device management plugin (LAB-1187)
- pgAdmin PostgreSQL management fingerprinter (LAB-1183)
- Backstage developer portal fingerprinter (LAB-1173)
- Kubeflow Central Dashboard fingerprinter (LAB-1177)
- MLflow ML platform fingerprinting plugin (LAB-1176)
- Gradio ML web UI fingerprinter (LAB-1174)
- MikroTik RouterOS fingerprinter (LAB-1196)
- RTMP streaming protocol plugin (LAB-1861)
- MS-RPC (DCE/RPC) plugin for Windows RPC detection (LAB-1860)
- Cisco Smart Install plugin (LAB-1859)
- MySQL X Protocol (mysqlx) plugin (LAB-1858)
- Mongoose embedded web server fingerprinter (LAB-1826)
- Streamlit fingerprinting plugin

#### Security Enrichment
- Security misconfiguration detection framework (LAB-1160)
- SSH weak crypto and password auth detection (LAB-1716, LAB-1717)

### Fixed
- Handle SSH keyboard-interactive auth failure without info request
- Report JDWP protocol identity when version detection fails
- Add stack trace to pool panic recovery logging
- Address additional panics in scan pool
- Top-level recover handler for JDWP
- CrimsonV3 false positive on MySQL X Protocol
- Firebird false positive fix

### Changed
- GitHub Actions release workflow for cross-platform builds

## [1.2.0] - 2026-03-27

### Added

#### New Fingerprinters
- Redis Commander fingerprinting plugin
- Microsoft Dynamics 365 / Power Apps Portals fingerprinter
- OPNsense firewall fingerprinter
- Ubiquiti UniFi/EdgeOS HTTP fingerprinters
- Cisco ASA/FTD appliance fingerprinter
- Open WebUI fingerprinting plugin
- Home Assistant HTTP fingerprinter
- YugabyteDB HTTP fingerprinter (LAB-1172)
- Swagger/OpenAPI HTTP fingerprinter
- CoAP service detection plugin
- Oracle Service Cloud (RightNow) fingerprinter
- AnyDesk remote desktop detector (LAB-1181)
- Apache Guacamole HTTP fingerprinter
- pfSense fingerprinter (reimplemented as HTTP fingerprinter)
- M2PA (MTP2 Peer Adaptation) fingerprinter
- M2UA fingerprinting plugin for port 2904/SCTP
- Ollama LLM inference server fingerprinter
- WordPress HTTP fingerprinter
- Citrix ICA virtual desktop plugin
- Adobe Experience Manager (AEM) HTTP fingerprinter

#### Security Enrichment
- Security misconfiguration detection foundation (LAB-1642)

#### Infrastructure
- Proxy and DNS resolution support with ProxyDialer and caching

### Fixed
- Convert remaining camelCase metadata keys to snake_case
- Preserve external API parsing struct tags as camelCase
- Reimplement pfSense as HTTP fingerprinter instead of standalone plugin

### Changed
- Standardize JSON output to snake_case convention (LAB-1427)

## [1.1.0] - 2026-03-13

### Added

#### New Fingerprinters
- PPTP service fingerprinting plugin
- IRC/IRCS service fingerprinting plugin
- Git daemon service fingerprinting plugin
- XMPP/Jabber service fingerprinting plugin
- MinIO object storage detection
- VMware vSphere fingerprinting (ESXi, vCenter, vSphere)
- Express.js HTTP fingerprinter
- Weaviate vector database HTTP fingerprinter
- LibreChat service detection and version fingerprinting
- H.323 protocol with structured H.225.0 parsing
- Microsoft Exchange Server fingerprinter
- Apache HTTP Server fingerprinter
- Apache Tomcat HTTP fingerprinter
- Tengine HTTP fingerprinter
- SonicWall firewall/VPN fingerprinter
- Check Point security gateway fingerprinter
- Juniper SRX/Junos firewall fingerprinter
- Portainer Docker management fingerprinter
- Qdrant vector database fingerprinter (LAB-1163)
- CockroachDB HTTP fingerprinter
- Gitea HTTP fingerprinter
- TiDB HTTP fingerprinter
- Keycloak HTTP fingerprinter (including WildFly variant)
- Splunk fingerprinter
- Go pprof HTTP fingerprinter
- SAP NetWeaver/ICM HTTP fingerprinter
- Harbor container registry fingerprinter
- Gotenberg fingerprinting plugin
- NVIDIA Triton Inference Server fingerprinter
- TeamViewer fingerprinting plugin (LAB-1180)
- LocalAI HTTP fingerprinter
- vLLM HTTP fingerprinter
- 4 HTTP fingerprinters from PALIG hunt

#### Protocols
- SUA (SCTP User Adaptation) fingerprinting plugin
- M2UA fingerprinting plugin

#### Infrastructure
- Channel-based worker pool for concurrent scanning
- Scan resume capability with worker pool integration
- Worker utilization metrics in progress output
- IPv6 literal address support in target parsing
- Fingerprint metadata propagation through HTTP pipeline

### Fixed
- XMPP split TCP segment handling
- RTSP bounds check to prevent panic on truncated responses
- Hostname URL-prefix check to prevent false positives
- Checkpoint false positive reduction (require 2+ body matches)
- SonicWall version extraction for real-world responses
- Juniper J-Web detection improvements
- Weaviate anonymous access flagging in metadata
- Apache httpd OS and module extraction

### Changed
- External contribution notification workflow

## [1.0.0] - 2024

### Added
- **SCTP Transport Support** (Linux only)
  - New `--sctp` / `-S` flag
  - Diameter-SCTP plugin for telecom network fingerprinting (3GPP/LTE/5G)

- **54 Protocol Detection Plugins**

  **Databases (18):**
  - Relational: PostgreSQL, MySQL, MSSQL, OracleDB, DB2, Sybase, Firebird
  - NoSQL: MongoDB, Redis, Cassandra, CouchDB, Elasticsearch, InfluxDB, Neo4j, Memcached
  - Vector: ChromaDB, Milvus, Pinecone

  **Remote Access (4):** SSH, RDP, Telnet, VNC

  **Web & API (2):** HTTP/HTTPS (with Wappalyzer tech detection), Kubernetes

  **Messaging (5):** Kafka (old/new), MQTT (3/5), SMTP/SMTPS, POP3/POP3S, IMAP/IMAPS

  **File Transfer (3):** FTP, SMB, Rsync

  **Directory (2):** LDAP, LDAPS

  **Network Services (10):** DNS (TCP/UDP), DHCP, NTP, SNMP, NetBIOS-NS, STUN, OpenVPN, IPsec, IPMI, Echo

  **Industrial & Telecom (5):** Modbus, IPMI, Diameter (TCP), Diameter-SCTP, SMPP

  **Developer Tools (4):** JDWP, Java RMI, RTSP, Linux RPC

- **Output Formats:** JSON, CSV, human-readable text
- **Fast Mode:** Default-port-only scanning for rapid reconnaissance
- **Library API:** Import as Go package for custom applications
- **Docker Support:** Containerized deployment

### Technical Details
- Default timeout: 2000ms (configurable via `-w`)
- UDP scanning requires `-U` flag (may need root on Linux/Darwin)
- SCTP requires Linux kernel support

## Attribution

Nerva is a maintained fork of [fingerprintx](https://github.com/praetorian-inc/fingerprintx), originally developed by Praetorian's intern class of 2022.

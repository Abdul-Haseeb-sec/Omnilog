# Changelog

All notable changes to OmniLog are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-24

### Added
- **Redesigned dashboard foundation (`dashboard/`):**
  - Calm Start screen with drag-and-drop, explicit accepted formats (`pcap`, `pcapng`, `cap`, `gz`, `evtx exported as XML`, `log`, `json`, `csv`, `txt`), and client-side `500 MB` limit check before upload.
  - Real `XMLHttpRequest` upload progress transitioning to an indeterminate analysing state with plain-word error messages.
  - Answer-first Overview screen with status banner (`Critical`, `High`, `Medium`, `Low`, neutral `Incomplete check`, or `No threats found by these checks`), Victim card (IP, MAC, Host name, User account, Full name), Attacker card (Malware name, C2 IP, C2 port), per-value copy buttons, `"Copy incident summary"`, alert timeline, and capture coverage summary.
  - Bundled `Geist Variable` and `Geist Mono Variable` fonts (no CDN), matte light/dark themes, graphite/ink controls, sliding segmented tab indicator, and WCAG AA contrast across status labels.
- **Extended CSV export (`dashboard/src/lib.ts`):** added `Malware`, `Host name`, `MAC address`, `User account`, `Full name`, `C2 IP`, and `C2 port` columns from `alert.dynamic_context` while preserving existing formula-injection escaping.
- **AlarmCheck regression case:** added `Zip download errors are not malware` verifying `Weak Heuristic` malware matches do not raise alerts (20/20 passing).
- **Repository documentation & standards:** added `LICENSE` (MIT), `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `.editorconfig`, `.gitattributes`, PR template, and issue templates.

### Fixed
- **False-positive malware alerts:** `Weak Heuristic` signature matches (such as benign `.zip` downloads matching weak patterns) are ignored in `evaluate_rules`, and strong signatures are evaluated before weak ones in `api_server.py`.
- **`port_scan` target accuracy:** `dest_ip` is now populated with the scanned host IP (when one target was scanned) or `"N hosts"` (when multiple targets were scanned).
- **Gateway MAC attribution:** MAC addresses are kept only for hosts on the local network inferred from the capture itself (dropping shared gateway MACs, ambiguous IP-to-MAC mappings, and lone IPv4 hosts outside inferred multi-host `/24` subnets) without relying on Python's `is_private`.

## [1.0.0] - 2026-08-24

### Added
- Native PCAP/PCAPNG/CAP parsing (`dpkt`) supporting Ethernet, Linux SLL, and Raw IP linktypes (IPv4 and IPv6).
- Multi-format auto-detection for Zeek TSV, JSON/JSONL, Suricata `eve.json`, syslog, web access logs, CSV, Windows Event XML, plain text, and `.gz` archives.
- Streaming cumulative detection engine with Sigma/YAML SSH brute-force rules and second-pass signature/behavioral checks (`validation/extra_detectors.py`).
- Malware signature matching (`detections/malware_signatures.json`) and host/user/C2 context extraction (DHCP, NTLM, Kerberos, LDAP, STRRAT beacon metadata).
- Real threat-intel enrichment (Manual tags, local cache, AbuseIPDB, AlienVault OTX) with persistent `threat_intel.json`.
- API-key authentication (`X-API-Key`), CORS lockdown, upload rate limiting, Docker Compose deployment, Gunicorn production script, and GitHub Actions CI.
- `alarmcheck/run.py` labelled detection scorecard and `tests/` unit test suite.

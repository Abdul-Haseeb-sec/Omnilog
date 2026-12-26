# Changelog

All notable changes to OmniLog are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.1.0] - 2026-12-26

### Added
- A [live demo](https://omnilog-omega.vercel.app) on Vercel, updated on every push to `main`.
- `PUBLIC_DEMO` setting: analyses files for anyone and saves no reports or tags. The first screen says so.

## [3.0.0] - 2026-12-26

A major version because the Docker setup changed. Read the upgrade steps first if you run 2.0.0 in Docker.

### Upgrading from 2.0.0
- Docker Compose now keeps IP tags and reports in the `omnilog-data` volume. Existing `threat_intel.json` and `reports/` are not moved automatically; see [Upgrading from 2.0.0](docs/DEPLOYMENT.md#docker-compose-recommended).
- Docker Compose no longer passes `VITE_API_KEY` to the dashboard. Enter the key under **Settings** instead. If you deployed 2.0.0 with it set, change that key: it was readable by anyone who could open the dashboard.
- Docker Compose now accepts connections from the same machine only. Set `API_KEY` and `OMNILOG_BIND=0.0.0.0`, or put an HTTPS proxy in front, to let others in. Remove `VITE_API_URL` from `.env`.
- Images built from 2.0.0 contain your `.env` file. Delete them, and change the key if you shared one.

### Added
- New public benchmark on labelled traffic, with every result published. On its 33 final sessions, infected computers flagged rose from 6 to 16 of 24, and normal computers wrongly flagged fell from 4 to 2 of 9.
- New checks: calling an outside address that does not answer, and rotating between a few outside servers.
- New check: PowerShell downloading over an unencrypted connection, which shows how an infection arrived.
- Related alerts are joined into incidents.
- A detection can be added as one YAML file that carries its own tests, severity and wording. Fields can use `|contains`.
- New check: one port tried on many computers.
- Slow password guessing on one account from 5 or more outside addresses (Medium).
- Commands hidden with shell variables, empty quotes, `${IFS}` or carets.
- Signatures for Cobalt Strike, RedLine, Lumma, LokiBot, IcedID and Agent Tesla traffic, Cobalt Strike default pipes, and Qakbot and Raspberry Robin commands.
- Regular check-ins to one outside address (Low).
- One address for the dashboard and API in Docker, health checks, security headers and `.dockerignore` files.
- `OMNILOG_BIND` setting. The server refuses to open to the network without an `API_KEY`.
- Checks for encoded commands piped into a shell, repeated failed logins outside SSH, and Suricata's own high and medium priority alerts.
- Detection of SQL injection split by comments, base64-hidden commands, and fast password sprays from 5 or more sources.
- ISO-dated syslog, wrapped JSON (`{"events": [...]}`), more CSV column names, and more Windows events (4728, 4756, 4698 task content, 7045 path, Sysmon 1).
- Port scan and large-transfer detection from Zeek connection logs.
- Attacker IP on the Overview, and a notice when a capture was cut short.
- `/health` endpoint, `OMNILOG_DATA_DIR` and `GUNICORN_TIMEOUT` settings.
- Windows event logs in JSON (NXLog, Winlogbeat, `evtx_dump`), Sysmon events 10 and 11, and Apache error logs.
- Checks for programs reading Windows login memory, logging or protection being turned off, and commands run on another computer.
- FTP password guessing in packet captures.
- Dashboard: recent analyses on the first screen, a Cancel button, alert counts on the severity filters, and one timeline row per detection.
- `API_HOST` and `REPUTATION_LOOKUPS` settings.
- Guides for testing, deployment, detections, the API and the design. 331 tests, and 39 scorecard cases that now also run in CI.

### Changed
- Redesigned dashboard: one centred layout, less text, and a header colour that shows how serious the result is.
- The 17 malware patterns that were too broad to ever raise an alert are gone, replaced where a specific trace is documented.
- Docker builds the dashboard with Node.js 24, because Node.js 20 no longer gets security updates. Werkzeug, Vite and other packages updated to fix known vulnerabilities.
- `python api_server.py` listens only on this computer unless `API_KEY` is set. Set `API_HOST=0.0.0.0` for the old behaviour.
- Analysis is about twice as fast on large logs, and the time limit grows with the file size.
- On phones, tables become readable blocks and Alerts shows the list or one alert at a time. Long lists load 100 at a time.
- SSH alerts from captures need 10 connections in 5 minutes, or 40 in total.
- Reputation lookups stop after 20 seconds per file.
- A host with two separate problems now gets an alert for each one.
- Routine `sudo` is Low, and Windows event 4672 no longer alerts because every administrator login creates one.
- Large transfers alert only when the data goes to an outside address.

### Fixed
- The summary gives the time of the first malware traffic, not of an earlier unrelated alert.
- Failed lookups that Windows makes by itself (`wpad`, `_ldap`) no longer raise a DNS alert.
- SSH guessing in captures is found on any port, not only 22.
- Cloud server names no longer count as DNS tunnelling. A few failed lookups are Low. Click trackers no longer count as script injection.
- A server killed while saving a tag no longer blocks later tags.
- The dashboard uses the server's own upload limit. Reports can be deleted in History, or automatically with `REPORT_RETENTION_DAYS`.
- Login failures from several sources keep their own label instead of being called SSH.
- A crafted SSH user name can no longer fake the source address.
- "Mark safe" now tags the address an alert accuses, not your own machine. That address is also looked up.
- Failed logins with no date or an ambiguous date are counted, and the report warns.
- Repeated failures need to fall within 24 hours, or number 40 or more.
- Suricata flow records and UDP traffic count towards large uploads.
- Signatures split across in-order packets are found. Family names in mail and web pages are ignored.
- Hex-coded commands are decoded. Non-SSH logins are no longer labelled as SSH attacks.
- The Detections tab showed "None" for nine checks even when they had raised alerts.
- Files blocked by Windows antivirus caused a 500 error; they now get a clear message.
- The test suite saved its reports into the real history.
- Arrow keys no longer change the open alert while you scroll the page.
- Unsupported or damaged captures returned a 500 error that revealed a server path; they now return a clear 400.
- Skipped packets were counted but not shown as an incomplete check.
- Every host was described as a Windows host in the summary.
- `run_prod.sh` used Gunicorn's 30-second default, shorter than a long analysis.
- Saving IP tags under Docker Compose, where the file was mounted on its own.
- Render's health check requested a page that does not exist.

### Removed
- An unused Azure workflow, two outdated change lists, and a lab guide for scripts that were never included.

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

[Unreleased]: https://github.com/Abdul-Haseeb-sec/Omnilog/compare/v3.1.0...HEAD
[3.1.0]: https://github.com/Abdul-Haseeb-sec/Omnilog/compare/v3.0.0...v3.1.0
[3.0.0]: https://github.com/Abdul-Haseeb-sec/Omnilog/compare/v2.0.0...v3.0.0
[2.0.0]: https://github.com/Abdul-Haseeb-sec/Omnilog/releases/tag/v2.0.0

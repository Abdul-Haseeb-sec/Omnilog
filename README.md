# OmniLog

[![CI](https://github.com/Abdul-Haseeb-sec/Omnilog/actions/workflows/ci.yml/badge.svg)](https://github.com/Abdul-Haseeb-sec/Omnilog/actions/workflows/ci.yml)
[![Docker Smoke Test](https://github.com/Abdul-Haseeb-sec/Omnilog/actions/workflows/docker-smoke-test.yml/badge.svg)](https://github.com/Abdul-Haseeb-sec/Omnilog/actions/workflows/docker-smoke-test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-1D1D1F.svg)](LICENSE)

Drop in a packet capture or log file and see what happened. OmniLog parses raw captures and logs natively, runs rule-based and heuristic detections, enriches alerts with host/user/C2 context and threat intelligence, and presents the result in a quiet, analyst-first web dashboard.

> No mock events. No fake percentages. Every alert links back to the exact evidence lines it was built from, and missing values are explicitly shown as **Not found in this file**.

---

## Table of Contents

- [How It Works](#how-it-works)
- [Supported Inputs](#supported-inputs)
- [Quick Start](#quick-start)
- [Production Deployment](#production-deployment)
- [Configuration](#configuration)
- [Detection Coverage](#detection-coverage)
- [API Reference](#api-reference)
- [CSV Export Schema](#csv-export-schema)
- [Testing and Scorecard](#testing-and-scorecard)
- [Repository Structure](#repository-structure)
- [Version Control and Release Workflow](#version-control-and-release-workflow)
- [Security](#security)
- [Known Limitations](#known-limitations)
- [License](#license)

---

## How It Works

```text
  Raw Capture / Log                Backend (Flask + dpkt)                 Frontend (React + Vite)
  ─────────────────                ──────────────────────                 ───────────────────────
  .pcap / .pcapng / .cap  ─┐
  .gz (compressed)         ┤       ┌────────────────────────┐
  Windows Event XML        ┼──────►│ Format Auto-Detection  │
  Zeek TSV / Suricata JSON ┤       │ & Native PCAP Parser   │
  syslog / access logs     ┤       └───────────┬────────────┘
  CSV / JSON / JSONL / txt ─┘                  ▼
                                   ┌────────────────────────┐
                                   │ Detection Engine       │             ┌───────────────────────┐
                                   │ - YAML / Sigma rules   │   JSON API  │ Answer-first UI       │
                                   │ - Malware signatures   ├────────────►│ Victim / Attacker     │
                                   │ - Second-pass checks   │             │ Timeline & Coverage   │
                                   │ - Context extraction   │             │ Alerts, Sources,      │
                                   │ - Threat intel lookup  │             │ Detections, Addresses,│
                                   └───────────┬────────────┘             │ History, CSV/JSON     │
                                               │                          └───────────────────────┘
                                   threat_intel.json  reports/
                                   (persistent tags)  (run history)
```

### Pipeline Stages

1. **Upload and safety checks** (`POST /upload`): rejects files exceeding `MAX_UPLOAD_MB` (default `500 MB`) on the client and server, sanitizes filenames, rejects unsupported binaries (including raw `.evtx` — export as XML from Event Viewer), and guards `.gz` decompression against zip-bomb expansion (`2x MAX_UPLOAD_MB`).
2. **Native parsing**:
   - **Packet captures** (`dpkt`): Ethernet (`DLT_EN10MB`), Linux cooked capture (`DLT_LINUX_SLL`), and Raw IP (`DLT_RAW`), IPv4 and IPv6. Extracts TCP SYN, HTTP requests/responses, DNS responses, TCP payload volumes, DHCP hostnames, NTLM/Kerberos/LDAP identity metadata, and malware beacons.
   - **Text and structured logs**: Zeek TSV, JSON/JSONL, Suricata `eve.json`, syslog, Apache/Nginx access logs, Apache error logs, CSV, Windows Event XML and JSON, and plain text.
3. **Two-pass detection** (`validation/test_harness.py` + `validation/extra_detectors.py`):
   - First pass: streaming cumulative detection using YAML rules in `detections/` plus malware signatures (`detections/malware_signatures.json`). 19 signatures cover 18 malware families.
   - Second pass: narrow behavioral and signature checks (compromised logins, password sprays, web attacks, reverse shells, credential dumping, Windows audit events, DNS tunnelling, regular check-ins, Suricata alerts) that retain the exact evidence lines behind each alert. Text hidden with SQL comments, Log4j lookups, base64, shell variables, empty quotes or carets is put back together before it is checked.
   - Post-pass correlation: port scans (with target IP or `"N hosts"`), distributed SSH attacks, and large outbound transfers.
4. **Accuracy safeguards**:
   - **Local-only MAC attribution**: keeps a MAC address only when it maps to a single IP, the IP maps to a single MAC, and (when a capture contains multi-host IPv4 `/24` subnets) the IP belongs to an inferred local subnet. Shared gateway MACs are dropped without relying on Python's `is_private`.
   - **Incomplete-check honesty**: the dashboard never renders a green "clean" state if upload/analysis failed, if records or packets were skipped (`used < read`), if a capture was cut short, or if a file was read only as `Plain text`.
5. **Threat intelligence enrichment**: manual tags (`threat_intel.json`) → local cache → AbuseIPDB (if `ABUSEIPDB_API_KEY` is set) → AlienVault OTX (free, no key). Every verdict displays its source.
6. **Human-in-the-loop persistence**: mark any IP address malicious or safe from the dashboard; tags persist atomically and apply to all future analyses.

---

## Supported Inputs

| Format | Extensions / Notes |
| --- | --- |
| Packet captures | `.pcap`, `.pcapng`, `.cap` (Ethernet, Linux SLL, Raw IP; IPv4 & IPv6) |
| Compressed files | `.gz` (including `.pcap.gz`, `.pcapng.gz`, `.cap.gz`, `.log.gz`) |
| Windows Event Logs | `.xml` exported from Event Viewer, or JSON from NXLog, Winlogbeat or `evtx_dump`, Sysmon included (binary `.evtx` is rejected with instructions) |
| Structured logs | Zeek TSV (`.log`), JSON/JSONL (`.json`, `.jsonl`), Suricata `eve.json`, `.csv`, `.tsv` |
| Text logs | syslog, Apache/Nginx access logs, Apache error logs, shell history, `.txt` (signature checks only) |

Default maximum upload size: **500 MB** (`MAX_UPLOAD_MB`).

---

## Quick Start

### Prerequisites

- Python 3.11+ (tested on 3.11 and 3.12)
- Node.js 22.12+ and npm (24 LTS recommended)

### 1. Install dependencies

```bash
# Backend
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Frontend
cd dashboard
npm install
```

### 2. Configure (optional for local use)

```bash
cp .env.example .env
```

Leave `API_KEY` blank for localhost development, or set it to require `X-API-Key` authentication.

### 3. Run backend and frontend

**Terminal 1 — Backend API (`http://localhost:5000`):**

```bash
python api_server.py
```

**Terminal 2 — Dashboard (`http://localhost:5173`):**

```bash
cd dashboard
npm run dev
```

### 4. Analyse a file

1. Open `http://localhost:5173`.
2. Drop a capture/log file onto the upload area, click **Choose file**, or click **Try sample auth log**.
3. Review the answer-first **Overview** (alert totals, a timeline with one lane per detection, victim and attacker details with copy buttons, **Copy incident summary**, and how much of the file was read).
4. Use **Alerts**, **Sources**, **Detections**, **History**, and **Addresses** to inspect evidence, tag IPs, and reload prior reports.
5. Export results anytime via **Export → CSV** or **Export → JSON**.

---

## Production Deployment

### Docker Compose (recommended)

```bash
cp .env.example .env
docker compose up -d --build
```

Open `http://localhost:5173`. nginx serves the dashboard and passes `/api/` to the server, so there is one address and no CORS setup. The API is also on `http://localhost:5000` for scripts on the same machine.

By default only the machine running Docker can connect. **To let other people in:**

1. Set a strong key in `.env`, for example `API_KEY=` followed by the output of `openssl rand -hex 32`.
2. Put HTTPS in front. With [Caddy](https://caddyserver.com/docs/quick-starts/reverse-proxy) on the same machine, this `Caddyfile` is enough, and Caddy gets the certificate itself:

   ```text
   omnilog.example.com {
       reverse_proxy 127.0.0.1:5173
   }
   ```

   On a trusted private network you can skip this and set `OMNILOG_BIND=0.0.0.0` in `.env` instead. The key and your logs then travel unencrypted. OmniLog refuses to start this way without an `API_KEY`.
3. Run `docker compose up -d --build` again.

Everyone shares one key, so everyone who has it sees the same reports. Behind a second proxy such as Caddy, the limit of 10 uploads a minute is shared by all visitors.

Saved IP tags and report history live in the `omnilog-data` volume. If you set `API_KEY`, enter the same key once under **Settings** in the dashboard.

**Upgrading from 2.0.0:** tags and reports used to live next to `docker-compose.yml`. Copy them into the volume once, after starting the new version:

```bash
docker compose cp threat_intel.json backend:/app/data/
docker compose cp reports backend:/app/data/
docker compose exec -u root backend chown -R user:user /app/data
docker compose restart backend
```

Also remove `VITE_API_URL` from `.env` if you set it. The dashboard no longer needs it.

### Gunicorn (standalone API)

```bash
export API_KEY="your-strong-random-key"
export OMNILOG_PROD=1
./run_prod.sh
```

---

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `API_KEY` | *(empty)* | Enables `X-API-Key` authentication on `/upload`, `/mark_intel`, `/threat_intel`, and `/reports`. Required for production. |
| `VITE_API_KEY` | *(empty)* | Local development only. It is built into public JavaScript, so anyone who opens the dashboard can read it. Use **Settings** instead. |
| `VITE_API_URL` | `http://localhost:5000` (dev), `/api` (Docker) | Where the browser finds the API. If the Docker dashboard should use another address, also set `DASHBOARD_CONNECT_SRC` to it. |
| `OMNILOG_BIND` | `127.0.0.1` | Docker Compose only: address the dashboard listens on. `0.0.0.0` opens it to the network and requires `API_KEY`. |
| `ABUSEIPDB_API_KEY` | *(empty)* | Enables AbuseIPDB lookups; when unset, AlienVault OTX is used. |
| `API_PORT` | `5000` | Port bound by Flask/Gunicorn. |
| `API_HOST` | `127.0.0.1` without `API_KEY`, otherwise `0.0.0.0` | Address `python api_server.py` listens on. Without a key it stays on this computer. `run_prod.sh` always listens on every address, so set `API_KEY` there. |
| `REPUTATION_LOOKUPS` | `1` | Set to `0` to never send IP addresses to AbuseIPDB or AlienVault OTX. |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated allowed CORS origins. |
| `MAX_UPLOAD_MB` | `500` | Maximum upload file size in MB (decompressed `.gz` guard is `2x`). |
| `SUBPROCESS_TIMEOUT` | `120` | Shortest analysis time limit in seconds. Bigger files get 1.5 seconds per MB, up to 900. |
| `GUNICORN_TIMEOUT` | `1080` (or `SUBPROCESS_TIMEOUT + 180` if higher) | Seconds before `run_prod.sh` lets Gunicorn stop a slow request. |
| `OMNILOG_DATA_DIR` | *(project folder)* | Where IP tags, the reputation cache and reports are saved. |
| `TRUST_PROXY_HEADERS` | *(unset)* | Set to `1` only behind a trusted reverse proxy that overwrites `X-Forwarded-For`. |
| `OMNILOG_PROD` | *(unset)* | Logs a critical warning if started without `API_KEY`. |

---

## Detection Coverage

### Rules, Signatures, and Behavioral Checks

Labels come from `validation/extra_detectors.py`, which the dashboard's **Detections** tab also uses.

| Detection | Severity | MITRE | Notes |
| --- | --- | --- | --- |
| Successful login after repeated failures | Critical | T1110 | 5+ failures, then accepted |
| Log4Shell (JNDI) attempt | Critical | T1190 | |
| Reverse shell command | Critical | T1059 | |
| Credential dumping tool | Critical | T1003 | |
| Security log cleared | Critical | T1070.001 | Event 1102 |
| Confirmed Malware Signature | Critical | T1071 | 18 families in packet captures, see [Known Limitations](#known-limitations) |
| Cobalt Strike default pipe | Critical | T1055 | Sysmon events 17 and 18, default names only |
| Known malware command | Critical | T1218 | Qakbot and Raspberry Robin commands, LokiBot's fixed browser name |
| Login failures spread across many sources | High | T1110.003 | 10+ sources, or 5 on one account within 10 minutes. Medium for 5 or more outside addresses on one account over any time |
| SQL injection attempt | High | T1190 | |
| Path traversal attempt | High | T1190 | |
| Download piped into a shell | High | T1105 | |
| Encoded command piped into a shell | High | T1027 | The decoded command is checked too |
| Encoded PowerShell | High | T1059.001 | |
| Program read Windows login memory | High | T1003.001 | Sysmon event 10; common Windows and antivirus programs are ignored |
| Logging or protection turned off | High | T1562 | |
| Possible DNS tunnelling | High | T1071.004 | |
| SSH Brute Force (Failed Authentication) | High | T1110.001 | |
| Repeated failed logins | High | T1110.001 | Includes FTP in captures. 5+ on one account in a day, or 10+ on any account in an hour |
| Distributed SSH Attack (Multi-Source) | High | T1110.003 | 5+ sources, or 3 persistent ones |
| One port tried on many computers | High | T1046 | 20+ computers on one remote-access or file-sharing port |
| Data Exfiltration (Large Outbound Volume) | High | T1048 | To outside addresses only |
| Cross-site scripting attempt | Medium | T1190 | |
| Suricata alert | Medium | — | Priority 1 and 2 alerts in `eve.json` |
| Audit policy changed | Medium | T1562.002 | |
| Command run on another computer | Medium | T1047 | |
| New user account | Medium | T1136 | |
| New service installed | Medium | T1543.003 | |
| New scheduled task | Medium | T1053.005 | |
| Privilege Escalation (sudo/group change) | Medium | T1548 | Low for routine sudo |
| Port Scan (Multi-Port Probe) | Medium | T1046 | Names the target IP or `"N hosts"` |
| DNS Anomaly (NXDOMAIN / SERVFAIL) | Medium | T1071.004 | |
| HTTP Error (4xx/5xx Response) | Low | T1595 | |
| Regular check-ins to one address | Low | T1071 | 20+ evenly spaced connections to one outside address. Ordinary software does this too |
| Generic Error / Failure | Low | — | |

> Signature matches indicate an attempt was observed in the log or capture — not that the attempt succeeded.

### Context Extraction (PCAP & Windows)

- **Victim details**: `source_ip`, `MAC Address` (local-only, never gateway MACs), `Host Name` (DHCP / NetBIOS / NTLM), `Windows User Account` / `Machine Account`, and `Full Name` (LDAP / UTF-16 account correlation).
- **Attacker / C2 details**: `Malware`, `C2 IP`, and `C2 Port` (including structured STRRAT beacon fields).

---

## API Reference

All routes except `/health` require the `X-API-Key` header when `API_KEY` is configured on the server.

| Method | Endpoint | Body / Params | Response |
| --- | --- | --- | --- |
| `GET` | `/health` | — | Confirms the server is running; for health checks |
| `POST` | `/upload` | `multipart/form-data`, field `file` | Full analysis report JSON (`alerts`, `checks`, `coverage`, `request_id`, `pcap_stats` for PCAP) |
| `POST` | `/mark_intel` | `{ "ip": "...", "classification": "TRUE POSITIVE" \| "FALSE POSITIVE" }` | Confirmation JSON; persists to `threat_intel.json` |
| `GET` | `/threat_intel` | — | Map of saved IPs to `{ classification, source }` |
| `DELETE` | `/threat_intel/<ip>` | Path param: valid IPv4/IPv6 address | Removes the IP from `threat_intel.json` |
| `GET` | `/reports` | — | List of saved runs (`id`, `timestamp`, `mode`, `alert_count`, `rule_name`, `file`) |
| `GET` | `/reports/<id>` | Path param: report ID | Full saved report JSON |

Common error status codes: `400` (unsupported format or capture type, damaged `.gz`, binary `.evtx`, 0 usable events), `401` (missing/invalid `X-API-Key`), `413` (over `MAX_UPLOAD_MB`), `422` (Windows antivirus blocked the file), `429` (rate limit: 10 uploads/min per IP per worker), `504` (analysis timeout).

---

## CSV Export Schema

Exporting from **Export → CSV** produces a UTF-8 BOM CSV with formula-injection escaping (`=`, `+`, `-`, `@`, tab, CR prefixed with `'`) and the following 16 columns:

```text
Severity, Detection, MITRE, Source, Target, Verdict, Events, First seen, Last seen,
Malware, Host name, MAC address, User account, Full name, C2 IP, C2 port
```

Context columns are read from `alert.dynamic_context` and left empty when not present in the capture.

---

## Testing and Scorecard

```bash
# Python unit & API tests
pip install pytest
python -m pytest tests/ -v

# Labelled detection scorecard (39 cases: 27 attacks, 12 benign)
python alarmcheck/run.py

# Frontend lint, type check, and production build
cd dashboard
npm run lint
npx tsc --noEmit
npm run build
```

Latest `alarmcheck/run.py` result: **39/39 labelled cases behaved as expected** (27 attacks caught, 12 benign quiet). Known gaps are reported explicitly by the script:

- Slow password guessing that uses a new user name and a new address each time

The full list is in [KNOWN_GAPS.md](KNOWN_GAPS.md).

### Checked against real recordings

OmniLog was also run on 21 public files from [Security-Datasets](https://github.com/OTRF/Security-Datasets), [Zeek's test traces](https://github.com/zeek/zeek) and [Loghub](https://github.com/logpai/loghub). They are not included here.

| Files | Result |
| --- | --- |
| 10 Windows attack logs | The attack was flagged in all 8 that could be read. Windows antivirus blocked the other 2, so they were not analysed. |
| 2 password-guessing captures (FTP, SSH) | Both flagged |
| 2 Linux login logs from internet-facing servers | Password guessing flagged from 12 and 40 sources |
| 7 ordinary captures and logs | 6 quiet; 1 raised a single Low alert for repeated HTTP errors |

**These files were used to improve the detections, so this is not an independent accuracy score.** Expect misses and false alarms on other data.

---

## Repository Structure

```text
OmniLog/
├── api_server.py                    # Flask API, PCAP parser (dpkt), malware sigs, rate limit
├── requirements.txt                 # Pinned Python dependencies
├── .env.example                     # Configuration template
├── Dockerfile                       # Backend container image
├── Dockerfile.hf                    # Hugging Face Spaces container image
├── docker-compose.yml               # API + nginx dashboard on one address
├── render.yaml                      # Render deployment manifest
├── run_prod.sh                      # Gunicorn production launcher
├── alarmcheck/
│   └── run.py                       # Labelled detection scorecard (39 cases + known gaps)
├── detections/
│   ├── *.yml                        # YAML/Sigma detection rules
│   └── malware_signatures.json      # Compiled malware family signatures
├── validation/
│   ├── test_harness.py              # Multi-format parser, engine, MAC filter, intel enrichment
│   └── extra_detectors.py           # Second-pass signature & behavioral detections
├── tests/
│   ├── test_accuracy.py             # Detection accuracy, capture handling & deployment tests
│   ├── test_api_server.py           # API endpoint, auth, upload & rate-limit tests
│   └── test_harness_unit.py         # Parser, rule & enrichment unit tests
├── dashboard/
│   ├── package.json                 # React 19, Vite 8, Geist Variable fonts, oxlint
│   └── src/
│       ├── App.tsx                  # App shell, navigation, API & export wiring
│       ├── views.tsx                # Alerts, Sources, Detections views
│       ├── lib.ts                   # API client, XHR upload progress, incident & CSV helpers
│       ├── index.css                # Light and dark design tokens and layout
│       └── components/              # StartScreen, AnalysingScreen, OverviewView, CopyValue, etc.
├── lab-setup/                       # Lab topology documentation
├── .github/
│   ├── workflows/
│   │   ├── ci.yml                   # pytest, oxlint & TypeScript checks on main/PRs
│   │   └── docker-smoke-test.yml    # Build, no-auth & auth container smoke tests
│   ├── ISSUE_TEMPLATE/              # Bug report & feature request templates
│   └── PULL_REQUEST_TEMPLATE.md     # PR verification checklist
├── CHANGELOG.md                     # Version history (Keep a Changelog)
├── CONTRIBUTING.md                  # Setup, branching, commits & PR guide
├── SECURITY.md                      # Security controls, hardening & disclosure policy
├── LICENSE                          # MIT License
├── .editorconfig                    # Formatting consistency across editors
└── .gitattributes                   # Consistent LF line endings & binary markers
```

---

## Version Control and Release Workflow

- **Default branch:** `main` — always kept green against CI (`pytest`, `oxlint`, `tsc --noEmit`, Docker smoke test).
- **Feature / fix branches:** branch off `main` using `feat/<name>`, `fix/<name>`, `docs/<name>`, or `chore/<name>`.
- **Commit style:** [Conventional Commits](https://www.conventionalcommits.org/) (`feat(scope): ...`, `fix(scope): ...`, `docs(scope): ...`, `chore(scope): ...`).
- **Pull requests:** every change uses `.github/PULL_REQUEST_TEMPLATE.md` and must pass both workflows in `.github/workflows/`.
- **Releases and tags:** [Semantic Versioning](https://semver.org/) tags (`vMAJOR.MINOR.PATCH`) paired with matching entries in [CHANGELOG.md](CHANGELOG.md).
- **Ignored runtime artifacts:** `.env`, `reports/`, `threat_intel.json`, `intel_cache.json`, `otx_cache.json`, `*.pcap`, `*.pcapng`, `*.cap`, `*.gz`, `.venv/`, `node_modules/`, and `dashboard/dist/` are excluded via `.gitignore`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full contributor guide.

---

## Security

OmniLog defaults to unauthenticated `localhost` mode for local triage. Before exposing it on any shared network, review [SECURITY.md](SECURITY.md) — set `API_KEY`, lock down `CORS_ORIGINS`, terminate TLS at a reverse proxy, and keep `TRUST_PROXY_HEADERS` unset unless a trusted proxy strips spoofed headers.

---

## Known Limitations

- **Heuristics vs. ground truth:** PCAP SSH brute-force detection counts SYN packets to port 22 because SSH payloads are encrypted; it cannot confirm whether login succeeded.
- **Malware families it can name in captures:** STRRAT, AsyncRAT, njRAT, NanoCore, Remcos, DarkComet, WarzoneRAT, XWorm, NetSupport RAT, RMS, Emotet, QuasarRAT, Cobalt Strike, RedLine, Lumma, LokiBot, IcedID and Agent Tesla. Qakbot and Raspberry Robin are recognised from Windows command logs.
- **What it cannot name:** Meterpreter, FormBook, GootLoader, GuLoader, Sliver, Havoc, Snake Keylogger, Astaroth and SmartLoader leave no reliable fixed trace in a log or capture, so they have no signature.
- **Defaults only:** the Cobalt Strike, Lumma, IcedID and Qakbot checks match default settings or known versions. An attacker who changes them, or encrypts the traffic, is not named. Regular check-ins may still show up as a Low alert.
- **Tested on built examples:** the malware checks follow published research, but were tested on made-up samples, not on live malware.
- **Rate limiter scope:** the upload rate limiter (10 requests/min per IP) is stored in memory per Gunicorn worker. Use a reverse proxy for global rate limiting.
- **Binary `.evtx`:** not supported directly; export logs as XML from Windows Event Viewer first.
- **AlarmCheck corpus:** `alarmcheck/run.py` tests small synthetic cases, not full real-world enterprise traffic.
- **Antivirus on Windows:** logs containing real attack commands may be blocked by antivirus before OmniLog can read them. Analyse those on a separate machine.
- **Investigation aid, not a guarantee:** "No threats found" means these checks found nothing. It does not prove a file is safe.

---

## License

Released under the [MIT License](LICENSE) © 2026 Abdul Haseeb.

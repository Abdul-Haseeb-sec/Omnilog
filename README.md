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
                                   │ - Threat intel lookup  │             │ Detections, Intel,    │
                                   └───────────┬────────────┘             │ History, CSV/JSON     │
                                               │                          └───────────────────────┘
                                   threat_intel.json  reports/
                                   (persistent tags)  (run history)
```

### Pipeline Stages

1. **Upload and safety checks** (`POST /upload`): rejects files exceeding `MAX_UPLOAD_MB` (default `500 MB`) on the client and server, sanitizes filenames, rejects unsupported binaries (including raw `.evtx` — export as XML from Event Viewer), and guards `.gz` decompression against zip-bomb expansion (`2x MAX_UPLOAD_MB`).
2. **Native parsing**:
   - **Packet captures** (`dpkt`): Ethernet (`DLT_EN10MB`), Linux cooked capture (`DLT_LINUX_SLL`), and Raw IP (`DLT_RAW`), IPv4 and IPv6. Extracts TCP SYN, HTTP requests/responses, DNS responses, TCP payload volumes, DHCP hostnames, NTLM/Kerberos/LDAP identity metadata, and malware beacons.
   - **Text and structured logs**: Zeek TSV, JSON/JSONL, Suricata `eve.json`, syslog, Apache/Nginx access logs, CSV, Windows Event XML, and plain text.
3. **Two-pass detection** (`validation/test_harness.py` + `validation/extra_detectors.py`):
   - First pass: streaming cumulative detection using YAML rules in `detections/` plus malware signatures (`detections/malware_signatures.json`). Strong signatures are evaluated before weak ones, and `Weak Heuristic` matches are excluded from raising malware alerts.
   - Second pass: narrow behavioral and signature checks (compromised logins, password sprays, web attacks, reverse shells, credential dumping, Windows audit events, DNS tunnelling) that retain the exact evidence lines behind each alert.
   - Post-pass correlation: port scans (with target IP or `"N hosts"`), distributed SSH attacks, and large outbound transfers.
4. **Accuracy safeguards**:
   - **Local-only MAC attribution**: keeps a MAC address only when it maps to a single IP, the IP maps to a single MAC, and (when a capture contains multi-host IPv4 `/24` subnets) the IP belongs to an inferred local subnet. Shared gateway MACs are dropped without relying on Python's `is_private`.
   - **Incomplete-check honesty**: the dashboard never renders a green "clean" state if upload/analysis failed, if records were skipped (`used < read`), or if a file was read only as `Plain text`.
5. **Threat intelligence enrichment**: manual tags (`threat_intel.json`) → local cache → AbuseIPDB (if `ABUSEIPDB_API_KEY` is set) → AlienVault OTX (free, no key). Every verdict displays its source.
6. **Human-in-the-loop persistence**: mark any IP address malicious or safe from the dashboard; tags persist atomically and apply to all future analyses.

---

## Supported Inputs

| Format | Extensions / Notes |
| --- | --- |
| Packet captures | `.pcap`, `.pcapng`, `.cap` (Ethernet, Linux SLL, Raw IP; IPv4 & IPv6) |
| Compressed files | `.gz` (including `.pcap.gz`, `.pcapng.gz`, `.cap.gz`, `.log.gz`) |
| Windows Event Logs | `.xml` exported from Event Viewer (binary `.evtx` is rejected with instructions) |
| Structured logs | Zeek TSV (`.log`), JSON/JSONL (`.json`, `.jsonl`), Suricata `eve.json`, `.csv`, `.tsv` |
| Text logs | syslog, Apache/Nginx access logs, shell history, `.txt` (signature checks only) |

Default maximum upload size: **500 MB** (`MAX_UPLOAD_MB`).

---

## Quick Start

### Prerequisites

- Python 3.11+ (tested on 3.11 and 3.12)
- Node.js 20+ and npm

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
3. Review the answer-first **Overview** (status banner, Victim and Attacker cards with per-value copy buttons, **Copy incident summary**, alert timeline, and capture coverage).
4. Use **Alerts**, **Sources**, **Detections**, **Intel**, and **History** to inspect evidence, tag IPs, and reload prior reports.
5. Export results anytime via **Export → CSV** or **Export → JSON**.

---

## Production Deployment

### Docker Compose (recommended)

Pre-create persistent host files on Linux to avoid Docker creating directories for bind mounts:

```bash
cp .env.example .env
# Set a strong API_KEY in .env before exposing externally
touch threat_intel.json
mkdir -p reports
docker compose up -d --build
```

- Dashboard: `http://localhost:5173`
- API: `http://localhost:5000`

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
| `VITE_API_KEY` | *(empty)* | Optional frontend default for `X-API-Key` (users can also set it in **Settings**). |
| `VITE_API_URL` | `http://localhost:5000` (dev) | Backend API base URL for the dashboard. |
| `ABUSEIPDB_API_KEY` | *(empty)* | Enables AbuseIPDB lookups; when unset, AlienVault OTX is used. |
| `API_PORT` | `5000` | Port bound by Flask/Gunicorn. |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated allowed CORS origins. |
| `MAX_UPLOAD_MB` | `500` | Maximum upload file size in MB (decompressed `.gz` guard is `2x`). |
| `SUBPROCESS_TIMEOUT` | `120` | Detection harness execution timeout in seconds. |
| `TRUST_PROXY_HEADERS` | *(unset)* | Set to `1` only behind a trusted reverse proxy that overwrites `X-Forwarded-For`. |
| `OMNILOG_PROD` | *(unset)* | Logs a critical warning if started without `API_KEY`. |

---

## Detection Coverage

### Rules, Signatures, and Behavioral Checks

| Detection | Severity | MITRE | Source |
| --- | --- | --- | --- |
| Confirmed Malware Signature | Critical | T1071 | `detections/malware_signatures.json` (strong matches prioritized; `Weak Heuristic` suppressed) |
| Successful login after repeated failures | Critical | T1110 | `validation/extra_detectors.py` (5+ failures then accepted) |
| Log4Shell (JNDI) attempt | Critical | T1190 | `validation/extra_detectors.py` |
| Reverse shell command | Critical | T1059 | `validation/extra_detectors.py` |
| Credential dumping tool | Critical | T1003 | `validation/extra_detectors.py` |
| Security log cleared (Event 1102) | Critical | T1070.001 | `validation/extra_detectors.py` |
| Login failures spread across many sources | High | T1110.003 | `validation/extra_detectors.py` (10+ sources) |
| SQL injection attempt | High | T1190 | `validation/extra_detectors.py` |
| Path traversal attempt | High | T1190 | `validation/extra_detectors.py` |
| Download piped into a shell | High | T1105 | `validation/extra_detectors.py` |
| Encoded PowerShell | High | T1059.001 | `validation/extra_detectors.py` |
| Possible DNS tunnelling | High | T1071.004 | `validation/extra_detectors.py` |
| SSH Brute Force | High | T1110.001 | `detections/brute_force.yml` |
| Distributed SSH Attack | High | T1110.003 | `validation/test_harness.py` |
| Data Exfiltration (large outbound volume) | High | T1041 | `validation/test_harness.py` |
| Privilege Escalation | High | T1068 / T1078 | `detections/privilege_escalation.yml` |
| Cross-site scripting attempt | Medium | T1190 | `validation/extra_detectors.py` |
| Audit policy changed | Medium | T1562.002 | `validation/extra_detectors.py` |
| New user account | Medium | T1136 | `validation/extra_detectors.py` |
| New service installed | Medium | T1543.003 | `validation/extra_detectors.py` |
| New scheduled task | Medium | T1053.005 | `validation/extra_detectors.py` |
| Port Scan (multi-port probe) | Medium | T1046 | `validation/test_harness.py` (tracks target IP or `"N hosts"`) |
| DNS Anomaly (NXDOMAIN / SERVFAIL) | Medium | T1071.004 | `detections/dns_anomaly.yml` |
| HTTP Error (4xx / 5xx response) | Low | T1595 | `detections/http_error.yml` |

> Signature matches indicate an attempt was observed in the log or capture — not that the attempt succeeded.

### Context Extraction (PCAP & Windows)

- **Victim details**: `source_ip`, `MAC Address` (local-only, never gateway MACs), `Host Name` (DHCP / NetBIOS / NTLM), `Windows User Account` / `Machine Account`, and `Full Name` (LDAP / UTF-16 account correlation).
- **Attacker / C2 details**: `Malware`, `C2 IP`, and `C2 Port` (including structured STRRAT beacon fields).

---

## API Reference

All routes require the `X-API-Key` header when `API_KEY` is configured on the server.

| Method | Endpoint | Body / Params | Response |
| --- | --- | --- | --- |
| `POST` | `/upload` | `multipart/form-data`, field `file` | Full analysis report JSON (`alerts`, `checks`, `coverage`, `request_id`, `pcap_stats` for PCAP) |
| `POST` | `/mark_intel` | `{ "ip": "...", "classification": "TRUE POSITIVE" \| "FALSE POSITIVE" }` | Confirmation JSON; persists to `threat_intel.json` |
| `GET` | `/threat_intel` | — | Map of saved IPs to `{ classification, source }` |
| `DELETE` | `/threat_intel/<ip>` | Path param: valid IPv4/IPv6 address | Removes the IP from `threat_intel.json` |
| `GET` | `/reports` | — | List of saved runs (`id`, `timestamp`, `mode`, `alert_count`, `rule_name`, `file`) |
| `GET` | `/reports/<id>` | Path param: report ID | Full saved report JSON |

Common error status codes: `400` (unsupported format, binary `.evtx`, 0 usable events), `401` (missing/invalid `X-API-Key`), `413` (over `MAX_UPLOAD_MB`), `429` (rate limit: 10 uploads/min per IP per worker), `504` (analysis timeout).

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

# Labelled detection scorecard (20 cases: 15 attacks, 5 benign)
python alarmcheck/run.py

# Frontend lint, type check, and production build
cd dashboard
npm run lint
npx tsc --noEmit
npm run build
```

Latest `alarmcheck/run.py` result: **20/20 labelled cases behaved as expected** (15 attacks caught, 5 benign quiet — including `Zip download errors are not malware`). Known gaps are reported explicitly by the script:

- Password spray from fewer than 10 sources (e.g., 6 addresses)
- SQL injection split by inline comments (`UN/**/ION SEL/**/ECT`)
- Base64-hidden reverse shell commands (`echo ... | base64 -d | bash`)

---

## Repository Structure

```text
OmniLog/
├── api_server.py                    # Flask API, PCAP parser (dpkt), malware sigs, rate limit
├── requirements.txt                 # Pinned Python dependencies
├── .env.example                     # Configuration template
├── Dockerfile                       # Backend container image
├── Dockerfile.hf                    # Hugging Face Spaces container image
├── docker-compose.yml               # Multi-container API + Nginx dashboard stack
├── render.yaml                      # Render deployment manifest
├── run_prod.sh                      # Gunicorn production launcher
├── alarmcheck/
│   └── run.py                       # Labelled detection scorecard (20 cases + known gaps)
├── detections/
│   ├── *.yml                        # YAML/Sigma detection rules
│   └── malware_signatures.json      # Compiled malware family signatures
├── validation/
│   ├── test_harness.py              # Multi-format parser, engine, MAC filter, intel enrichment
│   └── extra_detectors.py           # Second-pass signature & behavioral detections
├── tests/
│   ├── test_api_server.py           # API endpoint, auth, upload & rate-limit tests
│   └── test_harness_unit.py         # Parser, rule & enrichment unit tests
├── dashboard/
│   ├── package.json                 # React 19, Vite 8, Geist Variable fonts, oxlint
│   └── src/
│       ├── App.tsx                  # App shell, segmented tabs, API & export wiring
│       ├── views.tsx                # Alerts, Sources, Detections views
│       ├── lib.ts                   # API client, XHR upload progress, incident & CSV helpers
│       ├── index.css                # Matte light/dark design system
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
- **Malware signatures:** signature matching covers ~29 documented families/patterns in `detections/malware_signatures.json` — it is not a universal malware detector. Encrypted C2 without static patterns may go unnoticed.
- **Rate limiter scope:** the upload rate limiter (10 requests/min per IP) is stored in memory per Gunicorn worker. Use a reverse proxy for global rate limiting.
- **Binary `.evtx`:** not supported directly; export logs as XML from Windows Event Viewer first.
- **AlarmCheck corpus:** `alarmcheck/run.py` tests small synthetic cases, not full real-world enterprise traffic.
- **Dashboard Step 3:** the Start, Analysing, and Overview screens are redesigned; virtualisation/polish for large Alerts lists and Evidence tables is tracked as the next UI milestone.

---

## License

Released under the [MIT License](LICENSE) © 2026 Abdul Haseeb.

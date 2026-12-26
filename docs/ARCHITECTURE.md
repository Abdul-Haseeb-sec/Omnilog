# How OmniLog works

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

## From file to report

1. **Upload and safety checks** (`POST /upload`): rejects files exceeding `MAX_UPLOAD_MB` (default `500 MB`) on the client and server, sanitizes filenames, rejects unsupported binaries (including raw `.evtx` — export as XML from Event Viewer), and guards `.gz` decompression against zip-bomb expansion (`2x MAX_UPLOAD_MB`).
2. **Native parsing**:
   - **Packet captures** (`dpkt`): Ethernet (`DLT_EN10MB`), Linux cooked capture (`DLT_LINUX_SLL`), and Raw IP (`DLT_RAW`), IPv4 and IPv6. Extracts TCP SYN, HTTP requests/responses, DNS responses, TCP payload volumes, DHCP hostnames, NTLM/Kerberos/LDAP identity metadata, and malware beacons.
   - **Text and structured logs**: Zeek TSV, JSON/JSONL, Suricata `eve.json`, syslog, Apache/Nginx access logs, Apache error logs, CSV, Windows Event XML and JSON, and plain text.
3. **Two-pass detection** (`validation/test_harness.py` + `validation/extra_detectors.py`):
   - First pass: streaming cumulative detection using YAML rules in `detections/` plus malware signatures (`detections/malware_signatures.json`). 19 signatures cover 18 malware families.
   - Second pass: narrow behavioral and signature checks (compromised logins, password sprays, web attacks, reverse shells, credential dumping, Windows audit events, DNS tunnelling, regular check-ins, Suricata alerts) that retain the exact evidence lines behind each alert. Text hidden with SQL comments, Log4j lookups, base64, shell variables, empty quotes or carets is put back together before it is checked.
   - Post-pass correlation: port scans (with target IP or `"N hosts"`), distributed SSH attacks, and large outbound transfers.
   - Incidents: alerts from the same source are joined, along with anything the victim went on to do itself.
4. **Accuracy safeguards**:
   - **Local-only MAC attribution**: keeps a MAC address only when it maps to a single IP, the IP maps to a single MAC, and (when a capture contains multi-host IPv4 `/24` subnets) the IP belongs to an inferred local subnet. Shared gateway MACs are dropped without relying on Python's `is_private`.
   - **Incomplete-check honesty**: the dashboard never renders a green "clean" state if upload/analysis failed, if records or packets were skipped (`used < read`), if a capture was cut short, or if a file was read only as `Plain text`.
5. **Threat intelligence enrichment**: manual tags (`threat_intel.json`) → local cache → AbuseIPDB (if `ABUSEIPDB_API_KEY` is set) → AlienVault OTX (free, no key). Every verdict displays its source.
6. **Human-in-the-loop persistence**: mark any IP address malicious or safe from the dashboard; tags persist atomically and apply to all future analyses.

## Where things are

| Path | What it does |
| --- | --- |
| `api_server.py` | API, upload checks, packet capture reader, saved reports |
| `validation/test_harness.py` | Log readers, rule engine, reputation lookups. Despite its name, this is the engine, not a test |
| `validation/extra_detectors.py` | Behaviour checks, wording of every alert, incidents |
| `detections/` | YAML rules and malware signatures |
| `api/index.py` | Runs the same server on Vercel for the public demo |
| `dashboard/src/` | React dashboard: `App.tsx` (shell), `views.tsx` (tabs), `lib.ts` (API client, exports), `components/` |
| `tests/`, `alarmcheck/`, `benchmark/` | See [TESTING.md](TESTING.md) |

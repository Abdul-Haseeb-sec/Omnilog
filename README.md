# OmniLog

[![CI](https://github.com/Abdul-Haseeb-sec/Omnilog/actions/workflows/ci.yml/badge.svg)](https://github.com/Abdul-Haseeb-sec/Omnilog/actions/workflows/ci.yml)
[![Docker Smoke Test](https://github.com/Abdul-Haseeb-sec/Omnilog/actions/workflows/docker-smoke-test.yml/badge.svg)](https://github.com/Abdul-Haseeb-sec/Omnilog/actions/workflows/docker-smoke-test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-1D1D1F.svg)](LICENSE)

Drop in a packet capture, or Zeek, Suricata, Windows or Linux logs, and see what happened. OmniLog joins related alerts into incidents and shows who was hit, by whom, and the lines that prove it. It runs on your own computer.

**[Try the live demo](https://omnilog-omega.vercel.app)** with a sample or a file up to 4 MB. The demo saves nothing, but files are sent to a Vercel server, so don't upload private data.

![OmniLog joining five alerts into one incident: a guessed login, then the victim scanning the network and calling an address that does not answer](docs/overview.png)

**How good is it?** On 33 public sessions it had never seen, OmniLog flagged 16 of 24 infected computers and wrongly flagged 2 of 9 normal ones. It misses things, so use it to investigate, not as your only protection. [See every result and run the test yourself](benchmark/README.md).

## What you get

- **One story instead of many alerts.** A guessed login and what the victim did next become one incident.
- **Evidence for every alert.** Each one keeps the lines it was built from, says what it means, and suggests a next step.
- **Honest gaps.** If part of a file could not be read, the report says so instead of showing a green tick.
- **Easy to extend.** A new detection is one YAML file that carries its own tests.

## Quick start

With Docker:

```bash
git clone https://github.com/Abdul-Haseeb-sec/Omnilog.git
cd Omnilog
cp .env.example .env
docker compose up -d --build
```

Without Docker you need Python 3.11+ and Node.js 22.12+ (24 recommended):

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python api_server.py
```

Then, in a second terminal:

```bash
cd dashboard
npm ci
npm run dev
```

Either way, open `http://localhost:5173` and drop in a file, or click **Try a sample**.

1. **Overview** gives the main finding, the victim, the attacker and the timeline.
2. **Alerts** shows the evidence and next step for each alert. You can mark an address malicious or safe, and OmniLog remembers it.
3. **Sources** and **Detections** show the same results by address and by check.
4. **Copy summary** and the export button (CSV or JSON) take the result elsewhere. Earlier reports are under **History**.

## What it reads

| Format | Extensions / Notes |
| --- | --- |
| Packet captures | `.pcap`, `.pcapng`, `.cap` (Ethernet, Linux SLL, Raw IP; IPv4 & IPv6) |
| Compressed files | `.gz` (including `.pcap.gz`, `.pcapng.gz`, `.cap.gz`, `.log.gz`) |
| Windows Event Logs | `.xml` exported from Event Viewer, or JSON from NXLog, Winlogbeat or `evtx_dump`, Sysmon included (binary `.evtx` is rejected with instructions) |
| Structured logs | Zeek TSV (`.log`), JSON/JSONL (`.json`, `.jsonl`), Suricata `eve.json`, `.csv`, `.tsv` |
| Text logs | syslog, Apache/Nginx access logs, Apache error logs, shell history, `.txt` (signature checks only) |

Files can be up to 500 MB unless you change the limit.

## What it finds

- **Logins:** password guessing, sprays, and a login that worked after many failures
- **Malware traffic:** 18 families by signature, regular check-ins, dead and rotating control servers
- **Web attacks:** SQL injection, path traversal, script injection, Log4Shell, web shells
- **On the computer:** reverse shells, encoded commands, credential dumping, cleared logs, new services, tasks and accounts
- **Network:** port scans, one port tried on many computers, DNS tunnelling, large uploads

The [full list](docs/DETECTIONS.md) has severities and MITRE ATT&CK IDs.

## Documentation

| Guide | What is in it |
| --- | --- |
| [How it works](docs/ARCHITECTURE.md) | From file to report, and where the code is |
| [Detections](docs/DETECTIONS.md) | Every check, with severity and MITRE ID |
| [Testing](docs/TESTING.md) | What each test covers, the scorecard and automatic checks |
| [Benchmark](benchmark/README.md) | Method, results and limits |
| [Deployment](docs/DEPLOYMENT.md) | Docker, HTTPS, the Vercel demo and every setting |
| [API](docs/API.md) | Endpoints, errors and the CSV format |
| [Known gaps](KNOWN_GAPS.md) | What it misses and what raises false alarms |
| [Security](SECURITY.md) | Built-in protections and how to report a problem |
| [Changelog](CHANGELOG.md) | What changed in each version |

## Good to know

- **It is not live monitoring.** It analyses one finished file at a time.
- **It cannot look inside encrypted traffic.**
- **Suspicious public addresses are looked up online** at AlienVault OTX, or AbuseIPDB if you add a key. Your files are never sent to them. Set `REPUTATION_LOOKUPS=0` to turn lookups off.
- **"No threats found" is not proof that a file is safe.** It means these checks found nothing.

## Contributing

The easiest first contribution is a new detection: one YAML file, no Python. [CONTRIBUTING.md](CONTRIBUTING.md) shows how.

## License

[MIT](LICENSE) © 2026 Abdul Haseeb

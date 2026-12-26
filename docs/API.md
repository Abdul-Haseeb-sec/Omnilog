# API reference

The server listens on `http://localhost:5000`. In Docker the dashboard also passes it on at `http://localhost:5173/api`.

If `API_KEY` is set, every route except `/health` needs it in the `X-API-Key` header.

```bash
curl -H "X-API-Key: $API_KEY" -F "file=@capture.pcap" http://localhost:5000/upload
```

| Method | Endpoint | Body / Params | Response |
| --- | --- | --- | --- |
| `GET` | `/health` | — | Confirms the server is running, gives its upload limit, and says whether it is a public demo |
| `POST` | `/upload` | `multipart/form-data`, field `file` | Full analysis report JSON (`alerts`, `incidents`, `checks`, `coverage`, `request_id`, `pcap_stats` for PCAP) |
| `POST` | `/mark_intel` | `{ "ip": "...", "classification": "TRUE POSITIVE" \| "FALSE POSITIVE" }` | Confirmation JSON; persists to `threat_intel.json` |
| `GET` | `/threat_intel` | — | Map of saved IPs to `{ classification, source }` |
| `DELETE` | `/threat_intel/<ip>` | Path param: valid IPv4/IPv6 address | Removes the IP from `threat_intel.json` |
| `GET` | `/reports` | — | List of saved runs (`id`, `timestamp`, `mode`, `alert_count`, `rule_name`, `file`) |
| `GET` | `/reports/<id>` | Path param: report ID | Full saved report JSON |
| `DELETE` | `/reports/<id>` | Path param: report ID | Deletes the saved report |

Common error status codes: `400` (unsupported format or capture type, damaged `.gz`, binary `.evtx`, 0 usable events), `401` (missing/invalid `X-API-Key`), `403` (not available in the public demo), `413` (over `MAX_UPLOAD_MB`), `422` (Windows antivirus blocked the file), `429` (rate limit: 10 uploads/min per IP per worker), `504` (analysis timeout).

## CSV export

Exporting from **Export → CSV** produces a UTF-8 BOM CSV with formula-injection escaping (`=`, `+`, `-`, `@`, tab, CR prefixed with `'`) and the following 16 columns:

```text
Severity, Detection, MITRE, Source, Target, Verdict, Events, First seen, Last seen,
Malware, Host name, MAC address, User account, Full name, C2 IP, C2 port
```

Context columns are read from `alert.dynamic_context` and left empty when not present in the capture.

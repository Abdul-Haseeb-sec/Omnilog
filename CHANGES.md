# What changed

## Run it
    pip install -r requirements.txt
    python api_server.py                      # terminal 1
    cd dashboard && npm install && npm run dev   # terminal 2, then open http://localhost:5173
    python alarmcheck/run.py                  # detection scorecard

## Fixed
- ISO-8601 timestamps (Suricata, many JSON/CSV exports) never produced alerts.
- A single malware signature hit in a capture was hidden by the 5-event threshold.
- Windows XML with a 4720/4732 event could crash (undefined `hostname`).
- Every host was described as a "Windows host".

## Added
- Checks: success after failures, spray across 10+ sources, SQL injection, path traversal, XSS, Log4Shell,
  reverse shells, download-and-execute, encoded PowerShell, credential dumping, DNS tunnelling,
  Windows log cleared / policy / account / service / task events.
- Web access logs and plain text input; HTTP requests inside packet captures.
- Severity, MITRE ID, explanation and next step on every alert.
- New dashboard. AlarmCheck scorecard.

## Limits
- Not 100% accurate. AlarmCheck uses small synthetic cases, not real-world traffic.
- Known misses: spray from fewer than 10 sources, comment-split SQL, base64-hidden commands.
- Binary .evtx is not supported (save as XML). Plain text gets signature checks only.
- Signature alerts mean an attempt was seen, not that it succeeded.
- Public IPs in alerts are looked up at AlienVault OTX (or AbuseIPDB with a key).

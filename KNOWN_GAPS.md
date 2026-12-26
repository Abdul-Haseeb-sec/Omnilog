# Known gaps (26 December 2026)

OmniLog can miss attacks and raise false alarms. "No threats found" means these checks found nothing, not that a file is safe.

On 33 public sessions it had never seen, it missed 8 of 24 infected computers and wrongly flagged 2 of 9 normal ones at Medium or higher. See [benchmark/README.md](benchmark/README.md).

## Can miss
- Malware that makes only a few connections. Most of the misses in the benchmark were like this.
- Anything inside encrypted traffic, including a PowerShell download over HTTPS.
- A first-try login with a stolen password, or 4 failures followed by success.
- Guessing slower than 5 failures in 24 hours, unless there are 40 or more in total (failed-login rule).
- Customised Cobalt Strike, and malware with no signature.
- A signature split across packets that arrive out of order.
- Slow guessing from a few addresses using a new user name each time.
- Uneven or fewer than 20 check-ins; scans of fewer than 25 ports.
- One port tried on fewer than 20 computers (10 if none answered), or on a port outside 21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5900, 5985, 5986.
- Less than 50 MB sent out in one file.
- Rarer command disguises than the ones undone (Base64, variables, quotes, carets, hex).

## False alarms
- A malware name in chat on an unusual port, or in unencrypted traffic that is not mail or a web page.
- A scanner or management server can raise "One port tried on many computers".
- Software that checks in regularly, or keeps calling a server that was shut down.
- Peer-to-peer programs can look like a port scan. This may explain both false alarms in the benchmark.
- Repeated SSH connections in a packet capture.
- An administrator's own PowerShell script that downloads over unencrypted HTTP.

## Limits
- No live monitoring. No binary `.evtx` or Wi-Fi monitor captures. 500 MB upload limit unless you change it.
- Antivirus may block a file that contains real attack commands.
- A date such as 01/02/2026 is not read, because the order is unknown. Failures are still counted and the report warns.
- UDP upload size is counted by sender, so a UDP server with a public address can look like an upload.

## Before putting it online
- HTTPS is not included.
- Everyone shares one API key and there is no audit trail.
- The upload limit is counted per worker.
- Public addresses in alerts are sent to AlienVault OTX or AbuseIPDB unless `REPUTATION_LOOKUPS=0`.
- Saved reports keep evidence lines, which may contain sensitive data.

## Not tested
- Office networks with many people, packet captures of live malware, HTTPS setups, Render and Hugging Face.

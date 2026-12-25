# Known gaps (25 December 2026)

OmniLog can miss attacks and raise false alarms. "No threats found" means these checks found nothing, not that a file is safe.

## Can miss
- Anything inside encrypted traffic.
- A first-try login with a stolen password, or 4 failures followed by success.
- Guessing slower than 5 failures in 24 hours, unless there are 40 or more in total (failed-login rule).
- Customised Cobalt Strike, and malware with no signature.
- A signature split across packets that arrive out of order.
- Slow guessing from a few addresses using a new user name each time.
- Uneven or fewer than 20 check-ins; scans of fewer than 25 ports.
- One port tried on fewer than 20 computers, or on a port outside 21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5900, 5985, 5986.
- Less than 50 MB sent out in one file.
- Rarer command disguises than the ones undone (Base64, variables, quotes, carets, hex).

## False alarms
- A malware name in chat on an unusual port, or in unencrypted traffic that is not mail or a web page.
- A scanner or management server can raise "One port tried on many computers".
- Software that checks in regularly.
- Repeated SSH connections in a packet capture.

## Limits
- No live monitoring. No binary .evtx or Wi-Fi monitor captures. 500 MB upload limit.
- Antivirus may block a file that contains real attack commands.
- A date such as 01/02/2026 is not read, because the order is unknown. Failures are still counted and the report warns.
- UDP upload size is counted by sender, so a UDP server with a public address can look like an upload.

## Before putting it online
- HTTPS is not included.
- Everyone shares one API key and there is no audit trail.
- The upload limit is counted per worker.
- Public addresses in alerts are sent to AlienVault OTX or AbuseIPDB unless REPUTATION_LOOKUPS=0.
- Saved reports keep evidence lines, which may contain sensitive data.

## Not tested
- Accuracy on new labelled files, live malware, HTTPS setup, Render and GitHub checks.

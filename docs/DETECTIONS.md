# Detections

Everything OmniLog looks for, most serious first. The dashboard's **Detections** tab shows the same list, with the result for the file you opened.

| Detection | Severity | MITRE | Notes |
| --- | --- | --- | --- |
| Successful login after repeated failures | Critical | T1110 | 5+ failures, then accepted |
| Log4Shell (JNDI) attempt | Critical | T1190 | |
| Reverse shell command | Critical | T1059 | |
| Credential dumping tool | Critical | T1003 | |
| Security log cleared | Critical | T1070.001 | Event 1102 |
| Confirmed Malware Signature | Critical | T1071 | 18 families in packet captures, see [Malware](#malware) |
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
| One port tried on many computers | High | T1046 | 20+ computers on one remote-access or file-sharing port. Medium for 10 to 19 when none answered |
| Web shell page opened | High | T1505.003 | Example of a rule added as one file |
| Data Exfiltration (Large Outbound Volume) | High | T1048 | To outside addresses only |
| Keeps calling an address that does not answer | Medium | T1071 | 300+ failed tries to one outside address |
| Rotating between a few outside servers | Medium | T1008 | 3+ outside addresses contacted 300+ times each, making up most of the traffic |
| Cross-site scripting attempt | Medium | T1190 | Low when sent from your network to an outside site |
| Suricata alert | Medium | — | Priority 1 and 2 alerts in `eve.json` |
| Audit policy changed | Medium | T1562.002 | |
| Command run on another computer | Medium | T1047 | |
| New user account | Medium | T1136 | |
| New service installed | Medium | T1543.003 | |
| New scheduled task | Medium | T1053.005 | |
| Privilege Escalation (sudo/group change) | Medium | T1548 | Low for routine sudo |
| Port Scan (Multi-Port Probe) | Medium | T1046 | Names the target IP or `"N hosts"` |
| DNS Anomaly (NXDOMAIN / SERVFAIL) | Medium | T1071.004 | Low for fewer than 50 different names |
| PowerShell fetched something from the internet | Medium | T1059.001 | Unencrypted downloads from outside addresses. Later downloads from the same server are kept as evidence |
| HTTP Error (4xx/5xx Response) | Low | T1595 | |
| Regular check-ins to one address | Low | T1071 | 20+ evenly spaced connections to one outside address. Ordinary software does this too |
| Generic Error / Failure | Low | — | |

An alert means an attempt was seen, not that it succeeded.

## Malware

- **Malware families it can name in captures:** STRRAT, AsyncRAT, njRAT, NanoCore, Remcos, DarkComet, WarzoneRAT, XWorm, NetSupport RAT, RMS, Emotet, QuasarRAT, Cobalt Strike, RedLine, Lumma, LokiBot, IcedID and Agent Tesla. Qakbot and Raspberry Robin are recognised from Windows command logs.
- **What it cannot name:** Meterpreter, FormBook, GootLoader, GuLoader, Sliver, Havoc, Snake Keylogger, Astaroth and SmartLoader leave no reliable fixed trace in a log or capture, so they have no signature.
- **Defaults only:** the Cobalt Strike, Lumma, IcedID and Qakbot checks match default settings or known versions. An attacker who changes them, or encrypts the traffic, is not named. Regular check-ins may still show up as a Low alert.
- **Tested on built examples:** the malware checks follow published research, but were tested on made-up samples, not on live malware.

## Details collected about each side

- **Victim:** IP address, MAC address, host name (DHCP, NetBIOS or NTLM), Windows user or machine account, and full name (LDAP). A MAC address is shown only for a computer on the local network, never for a gateway.
- **Attacker:** malware name, control server address and port.

## Add your own

One YAML file is enough, and it carries its own tests. See [Add a detection in one file](../CONTRIBUTING.md#add-a-detection-in-one-file).

What OmniLog can miss, and what can raise a false alarm, is listed in [KNOWN_GAPS.md](../KNOWN_GAPS.md).

"""Second-pass detections that work on every record, whether or not a YAML rule matched.

Each check is deliberately narrow: an alert must be explainable from the evidence
lines it carries. Signature hits mean "this was attempted", not "this succeeded".
"""
import collections
import ipaddress
import json
import math
import re
from datetime import datetime, timezone
from urllib.parse import unquote_plus

# id: (label, severity, MITRE technique, what it means, what to do)
CHECKS = {
    'compromised_login': ('Successful login after repeated failures', 'critical', 'T1110',
        'A source failed several times and then got in.', 'Reset the account password, end its sessions and review what it did.'),
    'password_spray': ('Login failures spread across many sources', 'high', 'T1110.003',
        'Many addresses each failed against the same target.', 'Turn on MFA or key-only login and rate limit by account, not only by address.'),
    'sql_injection': ('SQL injection attempt', 'high', 'T1190',
        'A request carried SQL syntax meant to change a database query.', 'Check the response for this request and use parameterised queries.'),
    'path_traversal': ('Path traversal attempt', 'high', 'T1190',
        'A request tried to read files outside the web folder.', 'Check the response status and validate file paths on the server.'),
    'xss': ('Cross-site scripting attempt', 'medium', 'T1190',
        'A request carried script meant to run in a visitor\'s browser.', 'Encode output and set a Content-Security-Policy.'),
    'log4shell': ('Log4Shell (JNDI) attempt', 'critical', 'T1190',
        'A value tried to make a Java logger fetch remote code.', 'Confirm Log4j is patched and check for outbound LDAP or RMI traffic.'),
    'download_execute': ('Download piped into a shell', 'high', 'T1105',
        'A command fetched remote content and ran it directly.', 'Isolate the host and inspect what was downloaded.'),
    'reverse_shell': ('Reverse shell command', 'critical', 'T1059',
        'A command connects a shell back to a remote machine.', 'Isolate the host now and block the remote address.'),
    'encoded_powershell': ('Encoded PowerShell', 'high', 'T1059.001',
        'PowerShell was started with a hidden, encoded command.', 'Decode the command and check the parent process.'),
    'credential_dumping': ('Credential dumping tool', 'critical', 'T1003',
        'Command text matches a tool that steals passwords from memory.', 'Isolate the host and rotate credentials used on it.'),
    'audit_log_cleared': ('Security log cleared', 'critical', 'T1070.001',
        'Someone erased the Windows security log.', 'Find out who did it and recover logs from backup or a collector.'),
    'audit_policy_changed': ('Audit policy changed', 'medium', 'T1562.002',
        'Windows logging settings were changed.', 'Confirm the change was planned.'),
    'account_created': ('New user account', 'medium', 'T1136',
        'A user account was created.', 'Confirm someone asked for this account.'),
    'service_installed': ('New service installed', 'medium', 'T1543.003',
        'A service was added, a common way to stay on a machine.', 'Check the service file path and signer.'),
    'scheduled_task_created': ('New scheduled task', 'medium', 'T1053.005',
        'A task was scheduled to run automatically.', 'Check what the task runs and who made it.'),
    'dns_tunneling': ('Possible DNS tunnelling', 'high', 'T1071.004',
        'Many long, random-looking names under one domain can carry hidden data.', 'Block the domain and inspect the host that asked.'),
}

SIGNATURES = [
    ('log4shell', re.compile(r'\$\{(?:jndi|\$\{[^}]*\}[^}]*ndi):', re.I)),
    ('sql_injection', re.compile(r"\bunion\b[\s/*()+]+(?:all[\s/*]+)?select\b|['\"]\s*or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|\bsleep\(\d+\)|\bwaitfor\s+delay\b|\binformation_schema\b|;\s*drop\s+table\b", re.I)),
    ('path_traversal', re.compile(r'(?:\.\./|\.\.\\){2,}|/etc/(?:passwd|shadow)\b', re.I)),
    ('xss', re.compile(r'<script[\s>/]|javascript:\s*\w+\(|<\w+[^>]*\son(?:error|load)\s*=', re.I)),
    ('reverse_shell', re.compile(r'/dev/tcp/[\w.\-]+/\d+|\bnc(?:at)?\b[^|;\n]*\s-e\s+/bin/(?:ba)?sh|mkfifo\s+\S+;.*\bnc\b', re.I)),
    ('download_execute', re.compile(r'\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba)?sh\b|\bIEX\b.*DownloadString|DownloadString\(.*\|\s*IEX', re.I)),
    ('encoded_powershell', re.compile(r'powershell(?:\.exe)?\b.*\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}', re.I)),
    ('credential_dumping', re.compile(r'\bmimikatz\b|sekurlsa::|lsadump::|procdump.*\blsass\b|comsvcs\.dll.*MiniDump', re.I)),
]
EVENT_TYPES = ('audit_log_cleared', 'audit_policy_changed', 'account_created',
               'service_installed', 'scheduled_task_created')
TEXT_FIELDS = ('uri', 'url', 'request', 'query', 'user_agent', 'referrer', 'command', 'command_line',
               'script_block', 'message', 'msg', 'raw_line', 'username', 'service_path')
SPRAY_MIN_SOURCES = 10
COMPROMISE_MIN_FAILS = 5
MAX_EVIDENCE = 50


def _ts(record):
    value = record.get('ts')
    try:
        number = float(value)
        return number if math.isfinite(number) and 0 < number < 4e9 else None
    except (TypeError, ValueError):
        pass
    try:
        return datetime.fromisoformat(str(value).replace('Z', '+00:00')).timestamp()
    except (TypeError, ValueError):
        return None


def _truth(value):
    if value is True or str(value).lower() in ('true', 't'):
        return True
    if value is False or str(value).lower() in ('false', 'f'):
        return False
    return None


def _entropy(text):
    counts = collections.Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values()) if text else 0


class Observer:
    def __init__(self):
        self.hits = collections.OrderedDict()   # (check, source) -> data
        self.fails = collections.defaultdict(list)
        self.targets = collections.defaultdict(dict)  # target -> {source: record}
        self.tunnel = collections.defaultdict(dict)   # (source, parent) -> {name: record}

    def _add(self, check, source, record, dest=''):
        hit = self.hits.setdefault((check, source), {'count': 0, 'evidence': [], 'start': None, 'end': None, 'dest': dest})
        hit['count'] += 1
        if len(hit['evidence']) < MAX_EVIDENCE:
            hit['evidence'].append(record)
        when = _ts(record)
        if when is not None:
            hit['start'] = when if hit['start'] is None else min(hit['start'], when)
            hit['end'] = when if hit['end'] is None else max(hit['end'], when)

    def tap(self, records):
        for record in records:
            if isinstance(record, dict) and record.get('intel_type') != 'host_profile':
                self._see(record)
            yield record

    def _see(self, r):
        source = str(r.get('id.orig_h') or r.get('source_ip') or r.get('hostname') or 'unknown')
        dest = str(r.get('id.resp_h') or '')

        text = ' '.join(str(r[k]) for k in TEXT_FIELDS if r.get(k))
        if text:
            decoded = unquote_plus(unquote_plus(text))
            for check, pattern in SIGNATURES:
                if pattern.search(decoded):
                    self._add(check, source, r, dest)

        if r.get('event_type') in EVENT_TYPES:
            self._add(r['event_type'], source, r, dest)

        auth = _truth(r.get('auth_success'))
        if auth is not None and r.get('pcap_event') != 'syn':
            key = (source, str(r.get('username') or ''))
            if auth is False:
                self.fails[source].append(r)
                target = dest or str(r.get('hostname') or '')
                if target:
                    self.targets[target].setdefault(source, r)
            elif len(self.fails[source]) >= COMPROMISE_MIN_FAILS and ('compromised_login', key[0]) not in self.hits:
                for earlier in self.fails[source][-10:]:
                    self._add('compromised_login', source, earlier, dest)
                self._add('compromised_login', source, r, dest)

        query = str(r.get('query') or '')
        if r.get('service') == 'dns' and query.count('.') >= 2:
            labels = query.rstrip('.').split('.')
            sub, parent = ''.join(labels[:-2]), '.'.join(labels[-2:])
            if len(sub) >= 30 and _entropy(sub) >= 3.5:
                self.tunnel[(source, parent)].setdefault(query, r)

    def alerts(self, existing):
        for (source, _parent), names in self.tunnel.items():
            if len(names) >= 15:
                for record in names.values():
                    self._add('dns_tunneling', source, record)
        covered = {a.get('dest_ip') for a in existing if a.get('detection_type') == 'distributed_ssh_attack'}
        for target, sources in self.targets.items():
            if len(sources) >= SPRAY_MIN_SOURCES and target not in covered:
                for source, record in sources.items():
                    self._add('password_spray', f'{len(sources)} sources', record, target)

        out = []
        for (check, source), hit in self.hits.items():
            start = datetime.fromtimestamp(hit['start'] or 0, tz=timezone.utc).isoformat()
            end = datetime.fromtimestamp(hit['end'] or 0, tz=timezone.utc).isoformat()
            verdict = 'TRUE POSITIVE' if check in ('compromised_login', 'reverse_shell', 'credential_dumping') else 'UNKNOWN'
            out.append({
                'source_ip': source, 'dest_ip': hit['dest'], 'window_start': start, 'window_end': end,
                'event_count': hit['count'], 'detection_type': check, 'raw_logs': hit['evidence'],
                'detection_confidence': 'Signature match' if any(check == s[0] for s in SIGNATURES) else 'Behaviour match',
                'dynamic_context': {}, 'preset_verdict': verdict,
            })
        return out


SEVERITY_DEFAULTS = {
    'malware_beacon': ('critical', 'T1071', 'Traffic matched a known malware pattern.', 'Isolate the host and investigate it.'),
    'ssh_brute_force': ('high', 'T1110.001', 'One source kept failing to log in.', 'Block the source and require keys or MFA.'),
    'distributed_ssh_attack': ('high', 'T1110.003', 'Several sources failed against one target.', 'Require keys or MFA on the target.'),
    'privilege_escalation': ('medium', 'T1548', 'Higher privileges were used.', 'Confirm the user was meant to do this.'),
    'port_scan': ('medium', 'T1046', 'One source probed many ports.', 'Check which ports answered and close unneeded ones.'),
    'data_exfiltration': ('high', 'T1048', 'A large amount of data left one host.', 'Identify the destination and the data.'),
    'dns_anomaly': ('medium', 'T1071.004', 'Many DNS lookups failed.', 'Look at the names asked for and the process asking.'),
    'http_error': ('low', 'T1595', 'Many web requests returned errors.', 'Check whether paths are being guessed.'),
    'generic_error': ('low', '', 'Repeated errors were logged.', 'Read the evidence lines.'),
}


def describe(alert):
    """Attach label, severity, technique and a plain summary to any alert."""
    kind = alert.get('detection_type', 'generic_error')
    if kind in CHECKS:
        label, severity, mitre, meaning, action = CHECKS[kind]
        alert['detection_label'] = label
    else:
        severity, mitre, meaning, action = SEVERITY_DEFAULTS.get(kind, SEVERITY_DEFAULTS['generic_error'])
    if alert.get('dynamic_context', {}).get('Malware'):
        severity = 'critical'
    alert.update(severity=severity, mitre=mitre, meaning=meaning, action=action,
                 time_known=not alert['window_start'].startswith('1970-01-01T00:00:00'))


def check_catalogue():
    rows = [{'name': c[0], 'severity': c[1], 'mitre': c[2], 'meaning': c[3]} for c in CHECKS.values()]
    names = {'malware_beacon': 'Malware signature (packet captures)', 'ssh_brute_force': 'SSH brute force',
             'distributed_ssh_attack': 'Distributed SSH attack', 'privilege_escalation': 'Privilege use (sudo, groups)',
             'port_scan': 'Port scan (packet captures)', 'data_exfiltration': 'Large outbound transfer',
             'dns_anomaly': 'Failed DNS lookups', 'http_error': 'Web error bursts', 'generic_error': 'Repeated errors'}
    rows += [{'name': names[k], 'severity': v[0], 'mitre': v[1], 'meaning': v[2]} for k, v in SEVERITY_DEFAULTS.items()]
    return rows

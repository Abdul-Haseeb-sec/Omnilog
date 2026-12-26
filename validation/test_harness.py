#!/usr/bin/env python3
"""
OmniLog Detection Harness
Streaming log parser → sliding-window anomaly detector → real threat-intel enrichment.

Supported formats:
  - Zeek TSV (#fields header)
  - JSON Lines (Zeek JSON, Suricata eve.json, PCAP extracts)
  - CSV (generic, header row required)
  - Syslog / auth.log (RFC 3164 BSD format)
  - Windows Event Log XML exports (Event Viewer → Save As XML)
"""
import json
import argparse
import csv
import math
import os
import re
import time
import logging
import ipaddress
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
import collections
import functools
from collections import deque
import glob
import yaml
import sys
from urllib.parse import unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import extra_detectors  # noqa: E402

from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("harness")

# ── Setup & Constants ──────────────────────────────────────────────────────────

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__)) if '__file__' in dir() else os.getcwd()
HARNESS_DIR = os.path.dirname(SCRIPT_DIR) if os.path.basename(SCRIPT_DIR) == 'validation' else SCRIPT_DIR
DATA_DIR = os.getenv("OMNILOG_DATA_DIR") or HARNESS_DIR
INTEL_CACHE_FILE = os.path.join(DATA_DIR, "intel_cache.json")
CACHE_TTL_HOURS = 24

# How logs write "nothing here"
EMPTY_VALUES = frozenset({'', '-', '(empty)', 'none', 'null', 'n/a', 'false', 'f', '0'})

# ── Custom Minimal YAML Rule Engine ────────────────────────────────────────────

class DetectionRule:
    def __init__(self, name, selection, threshold, type_name, info=None):
        self.info = info  # label, severity, technique, meaning and next step, for rules people add
        self.name = name
        self.selection = selection
        self.threshold = threshold
        self.type_name = type_name

    def match(self, record):
        for k, v in self.selection.items():
            field = k
            modifier = None
            if '|' in k:
                field, modifier = k.split('|', 1)
                
            val = record.get(field)
            
            if modifier == 'exists':
                exists = str(val if val is not None else '').strip().lower() not in EMPTY_VALUES
                expected = True if str(v).lower() in ('true', 't', '1', 'yes') else False
                if exists != expected: return False
                continue
                
            if val is None:
                return False
                
            if modifier in ('gte', 'lte', 'gt', 'lt'):
                try:
                    num_val = float(val)
                    num_v = float(v)
                    if modifier == 'gte' and not (num_val >= num_v): return False
                    if modifier == 'lte' and not (num_val <= num_v): return False
                    if modifier == 'gt' and not (num_val > num_v): return False
                    if modifier == 'lt' and not (num_val < num_v): return False
                except (ValueError, TypeError):
                    return False
                continue
                
            if modifier == 'contains':
                if not any(str(x).lower() in str(val).lower() for x in (v if isinstance(v, list) else [v])):
                    return False
                continue

            if isinstance(v, list):
                if str(val).lower() not in [str(x).lower() for x in v]:
                    return False
                continue

            if isinstance(v, bool):
                val_lower = str(val).lower()
                expected = 'true' if v else 'false'
                short = 't' if v else 'f'
                if val_lower not in (expected, short):
                    return False
            else:
                if str(val).lower() != str(v).lower():
                    return False
        return True

LOADED_RULES = []

def load_yaml_rules():
    global LOADED_RULES
    LOADED_RULES = []
    
    detections_dir = os.path.join(HARNESS_DIR, 'detections')
    if not os.path.exists(detections_dir):
        return
        
    for path in glob.glob(os.path.join(detections_dir, '*.yml')):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                docs = list(yaml.safe_load_all(f))
                selection = {}
                rule_name = None
                threshold = None
                about = {}
                
                for doc in docs:
                    about.update({k: doc[k] for k in ('level', 'description', 'tags', 'action') if k in doc})
                    if 'detection' in doc and 'selection' in doc['detection']:
                        selection = doc['detection']['selection']
                        if not rule_name:
                            rule_name = doc.get('title', 'Unknown Rule')
                    if 'correlation' in doc:
                        rule_name = doc.get('title', rule_name)
                        cond = doc['correlation'].get('condition', {})
                        if 'gte' in cond:
                            threshold = int(cond['gte'])
                            
                if selection:
                    type_name = 'ssh_brute_force' if 'SSH' in rule_name else rule_name.lower().replace(' ', '_')
                    level = str(about.get('level', 'low')).lower()
                    technique = next((t[7:].upper() for t in about.get('tags') or [] if re.match(r'attack\.t\d', t)), '')
                    LOADED_RULES.append(DetectionRule(rule_name, selection, threshold, type_name, (
                        rule_name, level if level in extra_detectors.SEVERITY_ORDER else 'low', technique,
                        ' '.join(str(about.get('description', '')).split()),
                        str(about.get('action', 'Read the evidence lines and confirm the activity was expected.')))))
        except Exception as e:
            log.warning(f"Failed to load rule {path}: {e}")

load_yaml_rules()

# ── Syslog regex patterns ─────────────────────────────────────────────────────
SYSLOG_TS = re.compile(r'^(?:<\d+>)?(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+')
# Current rsyslog / journald default: ISO time, host, then "program[pid]:"
SYSLOG_ISO = re.compile(r'^(?:<\d+>)?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(\S+)\s+[\w./()-]+(?:\[\d+\])?:\s')
SYSLOG_FAIL = re.compile(r'Failed (password|publickey|keyboard-interactive\S*|gssapi\S*|hostbased) for (?:invalid user )?(.*) from (\S+) port (\d+)')
SYSLOG_OK = re.compile(r'Accepted (?:password|publickey|keyboard-interactive\S*|gssapi\S*|hostbased) for (.*) from (\S+) port (\d+)')
SYSLOG_INVALID = re.compile(r'sshd\S*: Invalid user (.*) from (\S+)')
SYSLOG_REPEAT = re.compile(r'message repeated (\d+) times: \[')
SYSLOG_PID = re.compile(r'sshd\S*\[(\d+)\]:')
SYSLOG_SUDO = re.compile(r'sudo:\s+(\S+)\s+:.*USER=(\S+)\s*;\s*COMMAND=(.*)')
SYSLOG_SU_FAIL = re.compile(r'su(?:\[\d+\])?:.*(?:FAILED|authentication failure).*for\s+(\S+)', re.IGNORECASE)
SYSLOG_PAM_FAIL = re.compile(r'sshd.*authentication failure;.*?rhost=(\S+)(?:\s+user=(\S+))?')

ACCESS_LOG = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "(?:(\S+) )?(.*?)(?: HTTP/[\d.]+)?" (\d{3}) \S+(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?')
ANY_IP = re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])')
ISO_TS = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?')


@functools.lru_cache(4096)  # busy servers log many lines in the same second
def _access_time(when):
    try:
        return datetime.strptime(when, '%d/%b/%Y:%H:%M:%S %z').timestamp()
    except ValueError:
        return None


@functools.lru_cache(4096)
def _bsd_time(text, hour):
    """Epoch seconds for "Dec 23 10:00:00", which leaves out the year. `hour` keeps the cache fresh."""
    now = datetime.now(timezone.utc)
    dt = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    if dt > now + timedelta(days=1):  # a future date means last year's log
        dt = dt.replace(year=now.year - 1)
    return dt.timestamp()


def _parse_access_log(f, counts):
    """Apache / Nginx common and combined access logs."""
    for line in f:
        counts[0] += 1
        m = ACCESS_LOG.match(line)
        if not m:
            continue
        ip, user, when, method, uri, status, referrer, agent = m.groups()
        ts = _access_time(when)
        if ts is None:
            continue
        counts[1] += 1
        yield {'ts': str(ts), 'id.orig_h': ip, 'service': 'http', 'method': method or '', 'uri': uri,
               'status_code': status, 'user_agent': agent or '', 'referrer': referrer or ''}


def _parse_text(f, counts):
    """Unknown text: keep every line so signature checks can still read it."""
    for line in f:
        line = line.strip()
        if not line:
            continue
        counts[0] += 1
        counts[1] += 1
        ip, when = ANY_IP.search(line), ISO_TS.search(line)
        record = {'raw_line': line[:4000], 'id.orig_h': ip.group(0) if ip else 'unknown'}
        if when:
            try:
                dt = datetime.fromisoformat(when.group(0).replace('Z', '+00:00'))
                record['ts'] = str((dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp())
            except ValueError:
                pass
        yield record


# Windows Event namespace
WIN_NS = 'http://schemas.microsoft.com/win/2004/08/events/event'


# ── Format-Specific Parsers ────────────────────────────────────────────────────

def _syslog_time(line):
    """(epoch seconds, host) of a syslog line in either format, or None."""
    m = SYSLOG_ISO.match(line)
    try:
        if m:
            return datetime.fromisoformat(m[1].replace('Z', '+00:00')).timestamp(), m[2]
        m = SYSLOG_TS.match(line)
        if not m:
            return None
        return _bsd_time(m[1], time.time() // 3600), m[2]
    except ValueError:
        return None


def _parse_syslog(f, counts=None):
    """Parse syslog / auth.log (RFC 3164 BSD format, or ISO timestamps)."""
    # sshd can log one attempt on several lines (PAM, "Invalid user", one per key offered).
    # Hold the vague ones until the same process says what really happened.
    pending = collections.OrderedDict()
    for line in f:
        line = line.strip()
        if not line:
            continue
        if counts is not None: counts[0] += 1
        when = _syslog_time(line)
        if not when:
            continue
        if counts is not None: counts[1] += 1
        ts, hostname = str(when[0]), when[1]
        pid = SYSLOG_PID.search(line)
        pid = (hostname, pid[1]) if pid else None

        def attempt(ip, user, ok=False):
            return {'ts': ts, 'id.orig_h': ip, 'auth_success': ok, 'username': user or 'unknown',
                    'service': 'ssh', 'hostname': hostname}

        fail = SYSLOG_FAIL.search(line) if 'Failed ' in line else None
        if fail:
            method, user, ip, _ = fail.groups()
            if method == 'publickey' and pid:
                pending.setdefault(pid, attempt(ip, user))
                continue
            pending.pop(pid, None)
            repeat = SYSLOG_REPEAT.search(line)
            for _ in range(min(int(repeat[1]), 1000) if repeat else 1):
                yield attempt(ip, user)
            continue

        ok = SYSLOG_OK.search(line) if 'Accepted ' in line else None
        if ok:
            pending.pop(pid, None)
            yield attempt(ok[2], ok[1], True)
            continue

        vague = SYSLOG_INVALID.search(line) if 'Invalid user' in line else None
        pam_fail = SYSLOG_PAM_FAIL.search(line) if not vague and 'authentication failure;' in line else None
        if vague or pam_fail:
            record = attempt(vague[2], vague[1]) if vague else attempt(pam_fail[1], pam_fail[2])
            if pid:
                pending.setdefault(pid, record)
            else:
                yield record
            if len(pending) > 10000:
                yield pending.popitem(last=False)[1]
            continue

        sudo = SYSLOG_SUDO.search(line) if 'COMMAND=' in line else None
        if sudo:
            invoker, target_user, cmd = sudo.groups()
            yield {'ts': ts, 'id.orig_h': hostname, 'service': 'sudo',
                   'username': invoker, 'target_user': target_user,
                   'command': cmd.strip(), 'hostname': hostname,
                   'event_type': 'privilege_escalation'}
            continue

        su_fail = SYSLOG_SU_FAIL.search(line) if 'fail' in line.lower() else None
        if su_fail:
            yield {'ts': ts, 'id.orig_h': hostname, 'service': 'su',
                   'auth_success': False, 'username': su_fail.group(1),
                   'hostname': hostname}
            continue

        # Anything else still gets the signature checks.
        yield {'ts': ts, 'id.orig_h': hostname, 'service': 'syslog', 'message': line[:4000], 'hostname': hostname}
    yield from pending.values()


def _windows_record(eid, ts, fields, computer):
    """One Windows event as a normalised record, or None if no check looks at this event."""
    def user(value):
        return str(value or '').rsplit('\\', 1)[-1]  # CORP\\ana and ana are the same person

    workstation = fields.get('WorkstationName', '')
    hostname = workstation or computer
    ip = str(fields.get('IpAddress') or fields.get('SourceAddress') or '').removeprefix('::ffff:')
    if ip in ('-', '::1', '127.0.0.1', ''):
        ip = '' if workstation == '-' else workstation
    subject = user(fields.get('SubjectUserName'))

    rec = {'ts': str(ts), 'service': 'windows', 'event_id': eid}
    if computer:
        rec['computer'] = computer
    source = ip or subject or hostname

    # 4625 = failed logon, 4771 = Kerberos pre-auth failed, 4624 = successful logon
    if eid in ('4625', '4771', '4624'):
        rec['auth_success'] = eid == '4624'
        if fields.get('TargetUserName'): rec['username'] = fields['TargetUserName']
        if workstation: rec['hostname'] = workstation
        source = ip
    # 4648 = explicit credential logon (pass-the-hash / runas)
    elif eid == '4648':
        rec['event_type'] = 'explicit_credential'
        if fields.get('TargetServerName'): rec['id.resp_h'] = fields['TargetServerName']
        source = ip or subject
    elif eid == '4720':
        rec['event_type'] = 'account_created'
        rec['username'] = fields.get('TargetUserName', '')
        source = subject or ip or hostname
    # 4728 / 4732 / 4756 = user added to a global / local / universal group
    elif eid in ('4728', '4732', '4756'):
        ordinary = fields.get('TargetUserName', '').lower() in ('users', 'none', 'domain users', 'domain computers', 'guests')
        rec['event_type'] = 'group_membership' if ordinary else 'privilege_escalation'
        rec['username'] = fields.get('MemberName', fields.get('MemberSid', ''))
        rec['group'] = fields.get('TargetUserName', '')
        source = subject or ip or hostname
    # 4672 = special privileges assigned to new logon. Logged for every admin and
    # SYSTEM logon, so on its own it is context, not an alert.
    elif eid == '4672':
        rec['event_type'] = 'special_logon'
        rec['username'] = subject
        source = ip or subject
    # 4688 = process creation, Sysmon 1 = the same with different field names
    elif eid == '4688' or (eid == '1' and fields.get('Image')):
        rec['event_type'] = 'process_creation'
        rec['process_name'] = fields.get('NewProcessName') or fields.get('Image', '')
        rec['command_line'] = fields.get('CommandLine', '')
        rec['username'] = subject or user(fields.get('User'))
        source = (ip or rec['username'] or hostname) if rec['process_name'] else ''
    # Sysmon 10 = one program opened another. Only the login-secrets process matters here.
    elif eid == '10' and str(fields.get('TargetImage', '')).lower().endswith('\\lsass.exe'):
        rec['event_type'] = 'lsass_opened'
        rec['process_name'] = fields.get('SourceImage', '')
        rec['granted_access'] = fields.get('GrantedAccess', '')
        rec['username'] = user(fields.get('SourceUser'))
        source = rec['username'] or computer or 'unknown'
    # Sysmon 17 / 18 = named pipe created / connected to
    elif eid in ('17', '18') and fields.get('PipeName'):
        rec['event_type'] = 'pipe_used'
        rec['process_name'] = fields.get('Image', '')
        rec['pipe_name'] = fields['PipeName']
        rec['username'] = user(fields.get('User'))
        source = rec['username'] or computer or 'unknown'
    # Sysmon 11 = file created
    elif eid == '11' and fields.get('TargetFilename'):
        rec['event_type'] = 'file_created'
        rec['process_name'] = fields.get('Image', '')
        rec['file_created'] = fields['TargetFilename']
        rec['username'] = user(fields.get('User'))
        source = rec['username'] or computer or 'unknown'
    # 4697 / 7045 = service installed
    elif eid in ('4697', '7045'):
        rec['event_type'] = 'service_installed'
        rec['service_name'] = fields.get('ServiceName', '')
        rec['service_path'] = fields.get('ServiceFileName') or fields.get('ImagePath', '')
        rec['username'] = subject
    elif eid == '4698':
        rec['event_type'] = 'scheduled_task_created'
        rec['task_name'] = fields.get('TaskName', '')
        rec['command'] = fields.get('TaskContent', '')[:4000]
        rec['username'] = subject
    elif eid in ('4740', '4767'):
        rec['event_type'] = 'account_lockout' if eid == '4740' else 'account_unlocked'
        rec['username'] = fields.get('TargetUserName', '')
    # 4719 = audit policy changed, 1102 = security log cleared
    elif eid in ('4719', '1102'):
        rec['event_type'] = 'audit_policy_changed' if eid == '4719' else 'audit_log_cleared'
        rec['username'] = subject
    # 4104 = PowerShell script block logging
    elif eid == '4104':
        rec['event_type'] = 'powershell_script_block'
        rec['script_block'] = fields.get('ScriptBlockText', '')
        source = (ip or hostname) if rec['script_block'] else ''
    # 5140 / 5145 = network share access
    elif eid in ('5140', '5145'):
        rec['event_type'] = 'network_share_access'
        rec['share_name'] = fields.get('ShareName', '')
        rec['target_name'] = fields.get('RelativeTargetName', '')
        rec['username'] = subject
    else:
        return None
    if not source:
        return None
    rec['id.orig_h'] = source
    return rec


def _parse_windows_xml(filepath, counts=None):
    """Parse Windows Event Log XML exports (Event Viewer → Save All Events As → XML)."""
    counts = counts if counts is not None else [0, 0]
    matched = 0
    try:
        # One event at a time, so a large export does not have to fit in memory
        for _, event in ET.iterparse(filepath):
            if event.tag.rsplit('}', 1)[-1] != 'Event':
                continue
            counts[0] += 1
            ns = event.tag[:-len('Event')]
            system, edata = event.find(f'{ns}System'), event.find(f'{ns}EventData')
            if edata is None:
                edata = event.find(f'{ns}UserData')
            stamp = system.find(f'{ns}TimeCreated') if system is not None else None
            eid = (system.findtext(f'{ns}EventID') or '').strip() if system is not None else ''
            ts = _iso_epoch(stamp.get('SystemTime', '')) if stamp is not None else None
            if not eid or ts is None:
                event.clear()
                continue
            fields = {d.get('Name') or d.tag.rsplit('}', 1)[-1]: d.text or '' for d in (edata.iter() if edata is not None else ())}
            rec = _windows_record(eid, ts, fields, system.findtext(f'{ns}Computer') or '')
            event.clear()
            counts[1] += 1  # read and understood, even if no check needs this kind of event
            if rec:
                matched += 1
                yield rec
    except ET.ParseError as e:
        # Keep what came before the damage, and count the rest as one unreadable record
        counts[0] += 1
        log.error("XML parse error: %s", e)

    if counts[0] > 0:
        log.info(f"Parsed XML: {counts[0]} events found, {matched} matched known EventIDs")


def _iso_epoch(value):
    try:
        text = re.sub(r'(\.\d{6})\d+', r'\1', str(value).strip().replace('Z', '+00:00'))
        dt = datetime.fromisoformat(text)
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        return None


def _windows_json(item):
    """(is a Windows event, normalised record or None) for the common JSON export layouts."""
    fields, eid, computer, when = None, None, '', None
    if isinstance(item.get('winlog'), dict):  # Winlogbeat / Elastic Agent
        log_part = item['winlog']
        fields, eid, computer = log_part.get('event_data') or {}, log_part.get('event_id'), log_part.get('computer_name')
        when = item.get('@timestamp')
    elif isinstance(item.get('Event'), dict) and isinstance(item['Event'].get('System'), dict):  # evtx_dump
        system = item['Event']['System']
        fields, eid, computer = item['Event'].get('EventData') or {}, system.get('EventID'), system.get('Computer')
        created = system.get('TimeCreated') or {}
        when = (created.get('#attributes') or created).get('SystemTime') if isinstance(created, dict) else created
    elif 'EventID' in item and any(k in item for k in ('Channel', 'ProviderGuid', 'SourceName', 'SourceModuleType')):  # NXLog and similar
        fields, eid, computer = item, item['EventID'], item.get('Hostname') or item.get('Computer') or item.get('host')
        when = item.get('@timestamp') or item.get('TimeCreated') or item.get('EventTime') or item.get('UtcTime')
    if fields is None or not isinstance(fields, dict):
        return False, None
    if isinstance(eid, dict):
        eid = eid.get('#text')
    text = {k: v if isinstance(v, str) else '' if v is None else str(v) for k, v in fields.items()}
    ts = _iso_epoch(when)
    return True, _windows_record(str(eid), ts if ts is not None else '', text, computer if isinstance(computer, str) else '')


APACHE_ERROR = re.compile(r'\[\w{3} (\w{3} +\d+ \d\d:\d\d:\d\d)(?:\.\d+)? (\d{4})\] (.*)')
APACHE_CLIENT = re.compile(r'\[client ([0-9a-fA-F.:]+?)(?::\d+)?\]')
APACHE_LOGIN = re.compile(r'\buser ([^\s:]+):? (?:authentication failure|not found|.*password mismatch)', re.I)


def _parse_apache_error(f, counts):
    for line in f:
        line = line.strip()
        if not line:
            continue
        counts[0] += 1
        m = APACHE_ERROR.match(line)
        if not m:
            continue
        try:
            ts = datetime.strptime(f'{m[1]} {m[2]}', '%b %d %H:%M:%S %Y').replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
        counts[1] += 1
        client, login = APACHE_CLIENT.search(m[3]), APACHE_LOGIN.search(m[3])
        rec = {'ts': str(ts), 'id.orig_h': client[1] if client else 'web server', 'raw_line': line[:4000]}
        if client and login:
            rec.update(auth_success=False, username=login[1], service='http')
        yield rec


def _to_epoch(value):
    """Return epoch seconds as a string for recognised dates, else the value unchanged."""
    if isinstance(value, (int, float)) or (isinstance(value, str) and re.fullmatch(r'\d{13}(?:\.\d+)?', value)):
        return str(float(value) / 1000) if 1e12 <= float(value) < 1e13 else value  # milliseconds
    if not isinstance(value, str):
        return value
    if ISO_TS.match(value):
        try:
            dt = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
            return str((dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp())
        except ValueError:
            return value
    # 12/25/2026 and 25/12/2026 can each mean one thing. 01/02/2026 cannot, so it stays unread.
    slash = re.fullmatch(r'(\d{1,2})/(\d{1,2})/(\d{4})[ ,]+(\d{1,2}):(\d\d)(?::(\d\d))?', value.strip())
    if slash:
        a, b, year, hour, minute, second = (int(x or 0) for x in slash.groups())
        if a == b or a > 12 or b > 12:
            month, day = (b, a) if a > 12 else (a, b)
            try:
                return str(datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc).timestamp())
            except ValueError:
                return value
    for layout in ('%d/%b/%Y:%H:%M:%S %z', '%Y/%m/%d %H:%M:%S'):
        try:
            dt = datetime.strptime(value.strip(), layout)
            return str((dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp())
        except ValueError:
            continue
    return value


def _normalize_suricata(rec):
    """Map Suricata eve.json fields into the canonical schema."""
    n = {
        'ts': rec.get('timestamp', ''),
        'id.orig_h': rec.get('src_ip', ''),
        'id.resp_h': rec.get('dest_ip', ''),
        'id.resp_p': rec.get('dest_port', ''),
    }
    etype = rec.get('event_type', '')
    if etype == 'dns':
        dns = rec.get('dns', {})
        n['rcode_name'] = dns.get('rcode', 'NOERROR')
        n['query'] = dns.get('rrname', '')
        n['service'] = 'dns'
    elif etype == 'http':
        http = rec.get('http', {})
        n['status_code'] = str(http.get('status', ''))
        n['uri'] = http.get('url', '')
        n['user_agent'] = http.get('http_user_agent', '')
        n['service'] = 'http'
    elif etype == 'alert':
        info = rec.get('alert', {})
        sig = str(info.get('signature', ''))
        if 'brute' in sig.lower() or ('ssh' in sig.lower() and 'scan' in sig.lower()):
            n['auth_success'] = False
        n['service'] = 'ssh' if 'ssh' in sig.lower() else 'alert'
        if str(info.get('severity')) in ('1', '2'):
            n['ids_signature'], n['ids_severity'] = sig, info.get('severity')
    elif etype == 'flow':
        n['orig_bytes'] = (rec.get('flow') or {}).get('bytes_toserver')
    elif etype == 'ssh':
        n['service'] = 'ssh'  # the event says a session happened, not whether login worked
    return n


# ── Master Parser (format auto-detection) ──────────────────────────────────────

ZEEK_SSH_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "version", "auth_success", "auth_attempts", "direction", "client", "server", "cipher_alg", "mac_alg", "compression_alg", "kex_alg", "host_key_alg", "host_key"]
ZEEK_DNS_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "trans_id", "query", "qclass", "qclass_name", "qtype", "qtype_name", "rcode", "rcode_name", "AA", "TC", "RD", "RA", "Z", "answers", "TTLs", "rejected"]
ZEEK_HTTP_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "trans_depth", "method", "host", "uri", "referrer", "version", "user_agent", "request_body_len", "response_body_len", "status_code", "status_msg", "info_code", "info_msg", "tags", "username", "password", "proxied", "orig_fuids", "orig_filenames", "orig_mime_types", "resp_fuids", "resp_filenames", "resp_mime_types"]

# Names other tools use for the same thing
ALIASES = {
    'ts': ('timestamp', '@timestamp', 'time', 'datetime', 'date_time', 'event_time', 'eventtime', '_time'),
    'id.orig_h': ('src_ip', 'source_ip', 'srcip', 'sourceip', 'src', 'client_ip', 'clientip', 'remote_addr', 'remote_ip', 'source.ip'),
    'id.resp_h': ('dest_ip', 'dst_ip', 'destination_ip', 'dstip', 'destip', 'dst', 'server_ip', 'destination.ip'),
    'id.resp_p': ('dest_port', 'dst_port', 'destination_port', 'dstport', 'dpt'),
    'status_code': ('http_status', 'response_code'),
    'uri': ('url', 'request_uri', 'cs_uri_stem'),
    'user_agent': ('useragent', 'http_user_agent'),
    'command_line': ('commandline', 'process_command_line'),
    'malware_name': ('malware', 'threat_name', 'virus'),
}
LOGIN_WORDS = re.compile(r'log[\s_-]?(?:in|on)|auth|sign[\s_-]?in|password', re.I)
FAIL_WORDS = re.compile(r'fail|denied|invalid|reject|incorrect|unsuccessful', re.I)
OK_WORDS = re.compile(r'succe|accept|granted', re.I)


def _normalize_generic(rec):
    if not isinstance(rec, dict): return rec
    lower = {k.strip().lower(): k for k in rec if isinstance(k, str)}
    for name, others in ALIASES.items():
        if rec.get(name) in (None, ''):
            for other in (name, *others):
                value = rec.get(lower.get(other))
                if value not in (None, '') and not isinstance(value, (dict, list)):
                    rec[name] = value
                    break
    rec['ts'] = _to_epoch(rec.get('ts'))
    if 'user' in rec and not rec.get('windows_user_account'): rec['windows_user_account'] = rec['user']
    if 'username' in rec and not rec.get('windows_user_account'): rec['windows_user_account'] = rec['username']
    if 'user' in rec and not rec.get('username'): rec['username'] = rec['user']
    # In web logs "host" is the site that was asked for, not the machine that asked.
    if 'host' in rec and not rec.get('hostname') and not (rec.get('uri') or rec.get('status_code')): rec['hostname'] = rec['host']
    if 'workstation' in rec and not rec.get('hostname'): rec['hostname'] = rec['workstation']

    # "action=login failed", "event=logon, outcome=failure" and similar
    if rec.get('auth_success') in (None, '') and not rec.get('pcap_event') and not rec.get('uri'):
        text = ' '.join(str(rec[lower[k]]) for k in ('event', 'event_type', 'event_name', 'action', 'category', 'outcome', 'result', 'status')
                        if k in lower and isinstance(rec[lower[k]], str))
        if LOGIN_WORDS.search(text):
            failed = bool(FAIL_WORDS.search(text))
            if failed or OK_WORDS.search(text):
                rec['auth_success'] = not failed
                if not rec.get('service'): rec['service'] = 'login'
    return rec

def parse_log(log_path):
    """Auto-detect format and yield normalized records."""
    import gzip
    counts = [0, 0]
    fmt = "Unknown"
    
    def _open_file(path, mode='r', **kwargs):
        if path.endswith('.gz'):
            return gzip.open(path, mode + 't' if 'b' not in mode else mode, **kwargs)
        return open(path, mode, **kwargs)

    try:
        # Binary/XML check: read first bytes
        with _open_file(log_path, 'rb') as bf:
            head = bf.read(512).removeprefix(b'\xef\xbb\xbf').lstrip()

        # ── XML (Windows Event Log exports) ────────────────────────
        if head.startswith(b'<?xml') or head.startswith(b'<Events') or head.startswith(b'<Event'):
            fmt = "Windows Event Log XML"
            log.info("Detected format: Windows Event Log XML")
            yield from _parse_windows_xml(log_path, counts)
            log.info(f"Parsed {counts[1]}/{counts[0]} usable records")
            if counts[1] == 0 and counts[0] > 0:
                log.warning(f"0 usable records extracted from {fmt} format — check schema compatibility")
            return

        with _open_file(log_path, 'r', encoding='utf-8-sig', errors='ignore') as f:
            first_line = next((line.strip() for _, line in zip(range(50), f) if line.strip()), '')
            f.seek(0)

            if ACCESS_LOG.match(first_line):
                fmt = "Web access log"
                log.info("Detected format: Web access log")
                yield from _parse_access_log(f, counts)

            elif APACHE_ERROR.match(first_line):
                fmt = "Apache error log"
                log.info("Detected format: Apache error log")
                yield from _parse_apache_error(f, counts)

            # ── Zeek TSV ───────────────────────────────────────────
            elif first_line.startswith('#') or ('\t' in first_line and not first_line.startswith('{')):
                fmt = "Zeek TSV"
                log.info("Detected format: Zeek TSV")
                reader = csv.reader(f, delimiter='\t')
                fields = []
                warned_unrecognized = False
                for row in reader:
                    if not row:
                        continue
                    if row[0] == '#fields':
                        fields = row[1:]
                    elif not row[0].startswith('#'):
                        counts[0] += 1
                        if fields:
                            counts[1] += 1
                            # "-" and "(empty)" are how Zeek writes an unset field
                            yield _normalize_generic({k: v for k, v in zip(fields, row) if v not in ('-', '(empty)')})
                        else:
                            rl = len(row)
                            fname = os.path.basename(log_path).lower() if log_path else ""
                            schema = None
                            
                            if "ssh" in fname and rl == 18: schema = ZEEK_SSH_FIELDS
                            elif "dns" in fname and rl == 23: schema = ZEEK_DNS_FIELDS
                            elif "http" in fname and rl == 27: schema = ZEEK_HTTP_FIELDS
                            elif rl == 18: schema = ZEEK_SSH_FIELDS
                            elif rl == 23: schema = ZEEK_DNS_FIELDS
                            elif rl == 27: schema = ZEEK_HTTP_FIELDS
                            
                            if schema:
                                counts[1] += 1
                                yield _normalize_generic({k: v for k, v in zip(schema, row) if v not in ('-', '(empty)')})
                            elif not warned_unrecognized:
                                log.warning(f"Headerless Zeek log with unrecognized column count ({rl})")
                                warned_unrecognized = True

            # ── Syslog / auth.log ──────────────────────────────────
            elif SYSLOG_TS.match(first_line) or SYSLOG_ISO.match(first_line):
                fmt = "syslog / auth.log"
                log.info("Detected format: syslog / auth.log")
                yield from _parse_syslog(f, counts)

            # ── CSV ────────────────────────────────────────────────
            elif ',' in first_line and not first_line.startswith(('{', '[')) and not ISO_TS.match(first_line) and not ANY_IP.search(first_line):
                fmt = "CSV"
                log.info("Detected format: CSV")
                reader = csv.DictReader(f)
                for row in reader:
                    counts[0] += 1
                    counts[1] += 1
                    yield _normalize_generic(row)

            # ── Unstructured text ─────────────────────────────────
            elif not first_line.startswith(('{', '[')):
                fmt = "Plain text"
                log.info("Detected format: Plain text")
                yield from _parse_text(f, counts)

            # ── JSON Lines (Zeek JSON / Suricata / PCAP extract) ──
            else:
                fmt = "JSON Lines"
                log.info("Detected format: JSON Lines")
                f.seek(0)
                full_parsed = False
                try:
                    # Note: json.load() reads the entire file into memory.
                    # For files near the MAX_UPLOAD_MB limit, this can use significant RAM.
                    # Acceptable for typical upload sizes; for truly large arrays, use ijson.
                    full_json = json.load(f)
                    if isinstance(full_json, dict):
                        # {"events": [...]} wrappers, or one event on its own
                        full_json = next((v for v in full_json.values() if isinstance(v, list) and v and isinstance(v[0], dict)), [full_json])
                    if isinstance(full_json, list):
                        log.info("Successfully loaded as a JSON array")
                        for item in full_json:
                            counts[0] += 1
                            if not isinstance(item, dict): continue
                            is_windows, rec = _windows_json(item)
                            if is_windows:
                                counts[1] += 1
                                if rec: yield rec
                                continue
                            if 'event_type' in item and 'src_ip' in item and 'id.orig_h' not in item:
                                item = _normalize_suricata(item)
                            counts[1] += 1
                            yield _normalize_generic(item)
                        full_parsed = True
                except json.JSONDecodeError:
                    pass
                
                if not full_parsed:
                    f.seek(0)
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        counts[0] += 1
                        try:
                            record = json.loads(line)
                            is_windows, rec = _windows_json(record) if isinstance(record, dict) else (False, None)
                            if is_windows:
                                counts[1] += 1
                                if rec: yield rec
                                continue
                            if isinstance(record, dict) and 'event_type' in record and 'src_ip' in record and 'id.orig_h' not in record:
                                record = _normalize_suricata(record)
                            if not isinstance(record, dict): continue
                            counts[1] += 1
                            yield _normalize_generic(record)
                        except json.JSONDecodeError:
                            continue

        log.info(f"Parsed {counts[1]}/{counts[0]} usable records")
        if counts[1] == 0 and counts[0] > 0:
            if fmt == "JSON Lines":
                log.warning("0/N lines parsed as standalone JSON — if this is a pretty-printed JSON array rather than newline-delimited JSON, that's why")
            else:
                log.warning(f"0 usable records extracted from {fmt} format — check schema compatibility")

    except FileNotFoundError:
        log.error("Log file not found: %s", log_path)


# ── Cumulative Anomaly Detection Engine ────────────────────────────────────────


def _compute_timing_stddev(ts_list):
    """Compute standard deviation of inter-arrival gaps from a list of timestamps."""
    if len(ts_list) < 2:
        return None
    gaps = [ts_list[i] - ts_list[i-1] for i in range(1, len(ts_list))]
    mean_gap = sum(gaps) / len(gaps)
    variance = sum((g - mean_gap) ** 2 for g in gaps) / len(gaps)
    return math.sqrt(variance)


def _shannon_entropy(s):
    """Compute Shannon entropy of a string."""
    if not s:
        return 0
    counts = collections.Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _leaves_network(dest):
    """False for downloads and internal copies: only bytes sent to an outside address count."""
    try:
        dst = ipaddress.ip_address(str(dest))
    except ValueError:
        return True  # destination not logged: count it rather than miss it
    return not dst.is_private and not dst.is_multicast


SSH_BURST, SSH_BURST_SECONDS, SSH_SLOW_TOTAL = 10, 300, 40
# Repeated failures must be close together, or very many, to count as one problem.
REPEAT_WINDOW_SECONDS, REPEAT_SLOW_TOTAL = 86400, 40
# Ports used to move between computers. Many hosts on 80 or 443 is ordinary browsing.
SWEEP_PORTS = frozenset({21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5900, 5985, 5986})
SWEEP_THRESHOLD = 20
SWEEP_FAILED_THRESHOLD = 10  # fewer computers are enough when none of them answered
DGA_MIN_NAMES = 50  # malware that guesses domain names fails on many different ones; people mistype a few


def _close_together(times, needed):
    times = sorted(times)
    return any(times[i + needed - 1] - times[i] <= REPEAT_WINDOW_SECONDS for i in range(len(times) - needed + 1))


# Windows asks for these by itself to find a proxy or a domain controller, and often gets no answer
WINDOWS_LOOKUPS = re.compile(r'(?:wpad|_ldap|_kerberos|_gc)\.', re.I)


def evaluate_rules(records, threshold=None, window_hours=1, stats=None):
    """
    O(N) streaming cumulative anomaly detection.

    Repeated failures raise an alert when enough of them fall within 24 hours
    (a sliding window, so there is no boundary to straddle) or when there are
    very many in total. window_hours is accepted for API compatibility only.
    """
    alerts = []
    windows = {}
    counts = collections.Counter()  # (orig_h, detection) → events
    pcap_counts = collections.Counter()
    alerted = {}  # (orig_h, detection) → index in alerts[]
    needed = {}
    first_dt = {}
    last_dt = {}
    first_dest = {}
    
    unique_domains = collections.defaultdict(set)
    unique_usernames = collections.defaultdict(set)
    unique_uris = collections.defaultdict(set)
    dns_arrival_times = collections.defaultdict(list)
    ssh_arrival_times = collections.defaultdict(list)
    http_arrival_times = collections.defaultdict(list)
    mac_to_hostname = {}
    ip_to_mac = {}
    ip_to_macs = collections.defaultdict(set)
    mac_to_ips = collections.defaultdict(set)
    
    # Trackers for thread intelligence enrichment
    ip_to_hostname_direct = collections.defaultdict(set)
    ip_to_windows_user = collections.defaultdict(dict)
    ip_to_machine_account = collections.defaultdict(dict)
    ip_to_full_name = collections.defaultdict(set)
    ip_to_username = collections.defaultdict(set)
    ip_to_malware = collections.defaultdict(set)
    malware_since = {}  # address -> time of its first malware traffic
    ip_to_c2_port = collections.defaultdict(set)
    ip_to_c2_ip = collections.defaultdict(set)

    # ── Pre-filter trackers (run on ALL records, not just errors) ───────────
    port_diversity = collections.defaultdict(set)
    port_scan_targets = collections.defaultdict(set)
    port_scan_ts = {}
    distributed_ssh = collections.defaultdict(collections.Counter)
    syn_only_ssh = set()
    distributed_services = collections.defaultdict(set)
    distributed_ssh_ts = {}
    outbound_bytes = collections.defaultdict(collections.Counter)
    bytes_ts = {}
    swept = collections.defaultdict(set)  # (source, port) -> computers tried
    sweep_failed = collections.defaultdict(set)
    swept_ts = {}
    key_times = collections.defaultdict(list)
    untimed_keys = collections.Counter()
    untimed = 0

    observer = extra_detectors.Observer()
    for record in observer.tap(records):
        if record.get('intel_type') == 'host_profile':
            ip = record.get('ip')
            mac = record.get('mac')
            hostname = record.get('hostname')
            
            if mac and hostname:
                mac_to_hostname[mac] = hostname
            if ip and mac and ip != '0.0.0.0':
                ip_to_macs[ip].add(mac)
                mac_to_ips[mac].add(ip)
                
            if ip:
                if record.get('windows_user_account'):
                    val = str(record['windows_user_account'])
                    if val.endswith('$'): ip_to_machine_account[ip][val.lower()] = val
                    else: ip_to_windows_user[ip][val.lower()] = val
                if record.get('full_user_name'): ip_to_full_name[ip].add(str(record['full_user_name']))
                if record.get('username'): ip_to_username[ip].add(str(record['username']))
                if record.get('hostname'): ip_to_hostname_direct[ip].add(str(record['hostname']))
            continue

        # Extract common fields early for pre-filter tracking
        ts_val = record.get('ts')
        orig_h = record.get('id.orig_h') or (record['id'].get('orig_h') if isinstance(record.get('id'), dict) else None)
        resp_h = record.get('id.resp_h', '')

        is_malware = record.get('malware_confidence') != 'Weak Heuristic' and (
            record.get('pcap_event') == 'malware_beacon' or str(record.get('malware_name') or '').lower() not in EMPTY_VALUES)

        # ── Pre-filter: track patterns across ALL records ──────────────────
        try:
            _tsf = float(ts_val) if ts_val else None
            if _tsf is not None and not 0 <= _tsf < 4e9:
                _tsf = None
        except (ValueError, TypeError):
            _tsf = None
        if _tsf is None:
            untimed += 1
        if orig_h:
            if _tsf is not None:
                # A SYN in a capture, or a connection Zeek saw go unanswered or refused
                if record.get('pcap_event') == 'syn' or record.get('conn_state') in ('S0', 'REJ', 'RSTOS0'):
                    rp = record.get('id.resp_p')
                    if rp is not None:
                        try:
                            port_diversity[orig_h].add(int(rp))
                            if resp_h:
                                port_scan_targets[orig_h].add(resp_h)
                            port_scan_ts.setdefault(orig_h, [_tsf, _tsf])[1] = _tsf
                        except (ValueError, TypeError):
                            pass
                if resp_h and (record.get('pcap_event') == 'syn' or record.get('conn_state')):
                    try:
                        port = int(record.get('id.resp_p'))
                    except (ValueError, TypeError):
                        port = None
                    if port in SWEEP_PORTS:
                        swept[(orig_h, port)].add(resp_h)
                        if record.get('conn_state') in ('S0', 'REJ', 'RSTOS0'):
                            sweep_failed[(orig_h, port)].add(resp_h)
                        span = swept_ts.setdefault((orig_h, port), [_tsf, _tsf])
                        span[0], span[1] = min(span[0], _tsf), max(span[1], _tsf)
                auth = record.get('auth_success')
                if resp_h and auth in (False, 'F', 'f', 'false'):
                    distributed_ssh[resp_h][orig_h] += 1
                    distributed_services[resp_h].add(str(record.get('service') or 'ssh'))
                    if record.get('pcap_event') in ('syn', 'ssh_open'):
                        syn_only_ssh.add(resp_h)
                    distributed_ssh_ts.setdefault(resp_h, [_tsf, _tsf])[1] = _tsf
                pb = record.get('payload_bytes') or record.get('orig_bytes')
                if pb and not record.get('from_server') and _leaves_network(resp_h):
                    try:
                        outbound_bytes[orig_h][resp_h] += int(pb)
                        bytes_ts.setdefault(orig_h, [_tsf, _tsf])[1] = _tsf
                    except (ValueError, TypeError):
                        pass

            # Dynamically extract thread intel context from ALL records
            if record.get('windows_user_account'):
                val = str(record['windows_user_account'])
                if val.endswith('$'): ip_to_machine_account[orig_h][val.lower()] = val
                else: ip_to_windows_user[orig_h][val.lower()] = val
            if record.get('full_user_name'): ip_to_full_name[orig_h].add(str(record['full_user_name']))
            if record.get('username'): ip_to_username[orig_h].add(str(record['username']))
            if record.get('hostname'): ip_to_hostname_direct[orig_h].add(str(record['hostname']))
            
            if is_malware:
                if record.get('malware_name'): ip_to_malware[orig_h].add(str(record['malware_name']))
                if _tsf is not None: malware_since[orig_h] = min(_tsf, malware_since.get(orig_h, _tsf))
                if record.get('id.resp_p'): ip_to_c2_port[orig_h].add(str(record['id.resp_p']))
                if record.get('id.resp_h'): ip_to_c2_ip[orig_h].add(str(record['id.resp_h']))
                
        is_error = False
        detection_type = None

        # Check YAML rules first
        for rule in LOADED_RULES:
            if rule.match(record):
                is_error = True
                detection_type = rule.type_name
                break

        # Fallback to legacy hardcoded rules ONLY as a last resort
        if not LOADED_RULES:
            if not getattr(evaluate_rules, "_warned_no_rules", False):
                log.warning("No YAML rules loaded! Falling back to legacy hardcoded rules. Please ensure detections/ has valid .yml files.")
                evaluate_rules._warned_no_rules = True
                
            if not is_error:
                if 'rcode_name' in record:
                    rcode = record['rcode_name']
                    if rcode in ('NXDOMAIN', 'SERVFAIL'):
                        is_error = True
                        detection_type = 'dns_anomaly'
                elif 'status_code' in record:
                    try:
                        if int(record['status_code']) >= 400:
                            is_error = True
                            detection_type = 'http_error'
                    except (ValueError, TypeError):
                        pass
                elif record.get('error') or record.get('failure'):
                    is_error = True
                    detection_type = 'generic_error'
                elif record.get('event_type') == 'privilege_escalation':
                    is_error = True
                    detection_type = 'privilege_escalation'

        if is_malware:
            is_error = True
            detection_type = 'malware_beacon'
        elif detection_type == 'ssh_brute_force' and record.get('service') not in (None, '', 'ssh'):
            detection_type = 'login_brute_force'  # Windows, su and application logins are not SSH
        elif detection_type == 'dns_anomaly' and str(record.get('query') or '').rstrip('.').lower().endswith('.arpa'):
            continue  # reverse lookups without an answer are ordinary
        elif detection_type == 'dns_anomaly' and WINDOWS_LOOKUPS.match(str(record.get('query') or '')):
            continue

        if not is_error:
            continue

        if not orig_h:
            continue

        # A record with no readable time is still counted; its alert says the time is unknown.
        dt = datetime.fromtimestamp(_tsf or 0, tz=timezone.utc)

        key = (orig_h, detection_type)
        if key not in windows:
            windows[key] = deque(maxlen=100)
            first_dt[key] = last_dt[key] = dt
            first_dest[key] = record.get('id.resp_h', '')
        if _tsf is None:
            untimed_keys[key] += 1
        else:
            if first_dt[key].timestamp() == 0:
                first_dt[key] = dt
            first_dt[key], last_dt[key] = min(first_dt[key], dt), max(last_dt[key], dt)
            if len(key_times[key]) < 10000:
                key_times[key].append(_tsf)
        windows[key].append(record)
        counts[key] += 1
        pcap_counts[key] += bool(record.get('pcap_event'))

        if detection_type == 'dns_anomaly':
            query = record.get('query')
            if query and len(unique_domains[orig_h]) < 10000:
                unique_domains[orig_h].add(query)
            if len(dns_arrival_times[orig_h]) < 10000:
                dns_arrival_times[orig_h].append(_tsf or 0)
        elif detection_type in ('ssh_brute_force', 'login_brute_force'):
            username = record.get('username')
            if username and len(unique_usernames[orig_h]) < 10000:
                unique_usernames[orig_h].add(username)
            if len(ssh_arrival_times[orig_h]) < 10000:
                ssh_arrival_times[orig_h].append(_tsf or 0)
        elif detection_type == 'http_error':
            uri = record.get('uri') or record.get('query', '')
            if uri and len(unique_uris[orig_h]) < 10000:
                unique_uris[orig_h].add(uri)
            if len(http_arrival_times[orig_h]) < 10000:
                http_arrival_times[orig_h].append(_tsf or 0)

        # Cumulative counting — no eviction. See docstring for rationale.
        # Each detection is counted on its own, so unrelated errors never add up to
        # an alert and one kind of attack never hides another.
        if detection_type in ('malware_beacon', 'privilege_escalation'):
            rule_threshold = 1
        elif threshold is not None:
            rule_threshold = threshold
        else:
            rule_threshold = next((r.threshold for r in LOADED_RULES
                                   if r.type_name == detection_type and r.threshold is not None), 5)

        needed[key] = rule_threshold
        if counts[key] >= rule_threshold and key not in alerted:
            alerted[key] = len(alerts)
            alerts.append({'source_ip': orig_h, 'dest_ip': first_dest[key], 'detection_type': detection_type})
            info = next((r.info for r in LOADED_RULES if r.type_name == detection_type), None)
            if info and detection_type not in extra_detectors.ENGINE_CHECKS:
                alerts[-1].update(rule_info=info, detection_label=info[0])

    # A capture shows that SSH connections were opened, not that logins failed.
    # Ordinary use opens a few over a day; guessing opens many in a short time.
    for key in [k for k in alerted if k[1] == 'ssh_brute_force' and pcap_counts[k] == counts[k]]:
        times = sorted(ssh_arrival_times[key[0]])
        burst = any(times[i + SSH_BURST - 1] - times[i] <= SSH_BURST_SECONDS for i in range(len(times) - SSH_BURST + 1))
        if not burst and len(times) < SSH_SLOW_TOTAL:
            alerts[alerted.pop(key)] = None

    for key in [k for k in alerted if k[1] not in ('malware_beacon', 'privilege_escalation')]:
        if not (untimed_keys[key] or counts[key] >= REPEAT_SLOW_TOTAL or _close_together(key_times[key], needed[key])):
            alerts[alerted.pop(key)] = None

    for key, index in alerted.items():
        alerts[index].update({
            'window_start': first_dt[key].isoformat(),
            'window_end': last_dt[key].isoformat(),
            'event_count': counts[key],
            'raw_logs': list(windows[key]),
            'detection_confidence': 'Heuristic (PCAP)' if pcap_counts[key] else 'Parsed Log',
        })
        if key[1] == 'malware_beacon':
            alerts[index]['dest_ip'] = windows[key][-1].get('id.resp_h', '')

    alerts = [a for a in alerts if a]

    # Keep a MAC only for hosts on the local network: drop shared gateway MACs
    # (seen with >1 IP), ambiguous IPs (>1 MAC), and lone IPv4 hosts outside any
    # multi-host /24 subnet inferred from the capture itself (never is_private).
    unique_ip_to_mac = {
        ip: next(iter(macs))
        for ip, macs in ip_to_macs.items()
        if len(macs) == 1 and len(mac_to_ips[next(iter(macs))]) == 1
    }
    subnet_counts = collections.Counter()
    for ip in unique_ip_to_mac:
        try:
            addr = ipaddress.ip_address(ip)
            if addr.version == 4:
                subnet_counts[ipaddress.ip_network(f'{ip}/24', strict=False)] += 1
        except ValueError:
            pass
    local_subnets = {net for net, n in subnet_counts.items() if n >= 2}
    ip_to_mac = {}
    for ip, mac in unique_ip_to_mac.items():
        if local_subnets:
            try:
                addr = ipaddress.ip_address(ip)
                if addr.version == 4 and ipaddress.ip_network(f'{ip}/24', strict=False) not in local_subnets:
                    continue
            except ValueError:
                continue
        ip_to_mac[ip] = mac

    for alert in alerts:
        orig_h = alert['source_ip']
        # ── Compute detection-type-specific metrics ──────────────────────
        if alert['detection_type'] == 'dns_anomaly' and orig_h in unique_domains:
            domains = unique_domains[orig_h]
            diversity = len(domains)
            avg_entropy = sum(_shannon_entropy(d) for d in domains) / diversity if diversity else 0
            stddev = _compute_timing_stddev(dns_arrival_times[orig_h])

            if diversity < DGA_MIN_NAMES:
                alert['severity'] = 'low'
            alert['metrics'] = {
                'diversity': diversity,
                'avg_entropy': round(avg_entropy, 2),
                'timing_stddev': round(stddev, 2) if stddev is not None else None
            }

        elif alert['detection_type'] in ('ssh_brute_force', 'login_brute_force'):
            usernames = unique_usernames.get(orig_h, set())
            username_diversity = len(usernames)
            stddev = _compute_timing_stddev(ssh_arrival_times.get(orig_h, []))

            alert['metrics'] = {
                'username_diversity': username_diversity,
                'timing_stddev': round(stddev, 2) if stddev is not None else None
            }

        elif alert['detection_type'] == 'http_error':
            uris = unique_uris.get(orig_h, set())
            uri_diversity = len(uris)
            stddev = _compute_timing_stddev(http_arrival_times.get(orig_h, []))

            alert['metrics'] = {
                'uri_diversity': uri_diversity,
                'timing_stddev': round(stddev, 2) if stddev is not None else None
            }

    # ── Post-loop: generate alerts for new detection types ────────────────
    # Note: The following three heuristics (Port Scan, Distributed SSH, 
    # and Data Exfiltration) operate cumulatively over the full input span
    # of the parsed dataset rather than a rolling time window. This is
    # intentional to catch slow-burn activity that spans the entire capture.

    # Port scan: one IP probing many unique destination ports
    PORT_SCAN_THRESHOLD = 25
    for ip, ports in port_diversity.items():
        if len(ports) >= PORT_SCAN_THRESHOLD:
            ts_r = port_scan_ts.get(ip, [0, 0])
            targets = port_scan_targets.get(ip, set())
            dest = next(iter(targets)) if len(targets) == 1 else (f'{len(targets)} hosts' if targets else '')
            alerts.append({
                'source_ip': ip, 'dest_ip': dest,
                'window_start': datetime.fromtimestamp(ts_r[0], tz=timezone.utc).isoformat(),
                'window_end': datetime.fromtimestamp(ts_r[1], tz=timezone.utc).isoformat(),
                'event_count': len(ports),
                'detection_type': 'port_scan',
                'raw_logs': [],
                'detection_confidence': 'Heuristic (PCAP)',
                'metrics': {'unique_ports': len(ports), 'sample_ports': sorted(ports)[:25]},
            })

    # Distributed SSH: many source IPs attacking the same target
    # Five sources, or three that each kept trying. A capture only shows that a
    # connection was opened, not that login failed, so there it takes persistence.
    for target, tries in distributed_ssh.items():
        persistent = [ip for ip, n in tries.items() if n >= 3]
        sources = persistent if target in syn_only_ssh or len(tries) < 5 else list(tries)
        if len(sources) >= 3:
            ts_r = distributed_ssh_ts.get(target, [0, 0])
            alerts.append({
                'source_ip': sorted(sources)[0], 'dest_ip': target,
                'window_start': datetime.fromtimestamp(ts_r[0], tz=timezone.utc).isoformat(),
                'window_end': datetime.fromtimestamp(ts_r[1], tz=timezone.utc).isoformat(),
                'event_count': len(sources),
                'detection_type': 'distributed_ssh_attack',
                'raw_logs': [],
                'detection_confidence': 'Parsed Log',
                'metrics': {'unique_source_ips': len(sources), 'source_ips': sorted(sources)[:25]},
                'not_ssh': distributed_services[target] != {'ssh'},
            })

    for (ip, port), targets in swept.items():
        if len(targets) >= SWEEP_THRESHOLD or len(sweep_failed[(ip, port)]) >= SWEEP_FAILED_THRESHOLD:
            ts_r = swept_ts[(ip, port)]
            alerts.append({
                'source_ip': ip, 'dest_ip': f'{len(targets)} hosts',
                'window_start': datetime.fromtimestamp(ts_r[0], tz=timezone.utc).isoformat(),
                'window_end': datetime.fromtimestamp(ts_r[1], tz=timezone.utc).isoformat(),
                'event_count': len(targets),
                'detection_type': 'host_sweep',
                **({} if len(targets) >= SWEEP_THRESHOLD else {'severity': 'medium'}),
                'raw_logs': [],
                'detection_confidence': 'Behaviour match',
                'metrics': {'port': port, 'hosts': len(targets), 'sample_hosts': sorted(targets)[:25]},
            })

    # Data exfiltration: unusually large outbound data volume
    EXFIL_THRESHOLD = 50 * 1024 * 1024  # 50 MB
    for ip, by_dest in outbound_bytes.items():
        total = sum(by_dest.values())
        if total >= EXFIL_THRESHOLD:
            ts_r = bytes_ts.get(ip, [0, 0])
            alerts.append({
                'source_ip': ip, 'dest_ip': by_dest.most_common(1)[0][0],
                'window_start': datetime.fromtimestamp(ts_r[0], tz=timezone.utc).isoformat(),
                'window_end': datetime.fromtimestamp(ts_r[1], tz=timezone.utc).isoformat(),
                'event_count': 1,
                'detection_type': 'data_exfiltration',
                'raw_logs': [],
                'detection_confidence': 'Heuristic (PCAP)',
                'metrics': {'total_bytes': total, 'total_mb': round(total / (1024*1024), 2)},
            })

    alerts.extend(observer.alerts(alerts))

    # Host context applies to every alert type, including the second-pass ones
    for alert in alerts:
        orig_h = alert['source_ip']
        alert['dynamic_context'] = {}
        if orig_h in ip_to_mac:
            mac = ip_to_mac[orig_h]
            alert['dynamic_context']['MAC Address'] = mac
            if mac in mac_to_hostname:
                alert['dynamic_context']['Host Name'] = mac_to_hostname[mac]

        if orig_h in ip_to_hostname_direct:
            h_names = list(ip_to_hostname_direct[orig_h])
            if 'Host Name' not in alert['dynamic_context']:
                alert['dynamic_context']['Host Name'] = ", ".join(h_names)
                
        if orig_h in ip_to_windows_user and ip_to_windows_user[orig_h]:
            alert['dynamic_context']['Windows User Account'] = ", ".join(list(ip_to_windows_user[orig_h].values()))
            
        if orig_h in ip_to_machine_account and ip_to_machine_account[orig_h]:
            alert['dynamic_context']['Machine Account'] = ", ".join(list(ip_to_machine_account[orig_h].values()))
            
        if orig_h in ip_to_full_name:
            alert['dynamic_context']['Full Name'] = ", ".join(list(ip_to_full_name[orig_h]))
            
        if orig_h in ip_to_username and 'Windows User Account' not in alert['dynamic_context']:
            alert['dynamic_context']['Windows User Account'] = ", ".join(list(ip_to_username[orig_h]))

        if orig_h in ip_to_malware:
            alert['dynamic_context']['Malware'] = ", ".join(list(ip_to_malware[orig_h]))
            
        if orig_h in ip_to_c2_port:
            alert['dynamic_context']['C2 Port'] = ", ".join(list(ip_to_c2_port[orig_h]))
            
        if orig_h in ip_to_c2_ip:
            alert['dynamic_context']['C2 IP'] = ", ".join(list(ip_to_c2_ip[orig_h]))
            
        # "On {weekday}, {date_str} at approximately {hh:mm} UTC, {host_kind}{host_clause} at {orig_h}{user_clause} was {action_clause}."
        # If a C2 port/IP is known, optionally append a clause like `f" (C2: {c2_ip}:{c2_port})"`
        
        try:
            # Another alert on the same computer may start before the infection did
            dt_obj = (datetime.fromtimestamp(malware_since[orig_h], tz=timezone.utc) if ip_to_malware.get(orig_h) and orig_h in malware_since
                      else datetime.fromisoformat(alert['window_start']))
            weekday = dt_obj.strftime("%A")
            date_str = dt_obj.strftime("%Y-%m-%d")
            hh_mm = dt_obj.strftime("%H:%M")
        except Exception:
            weekday = "Unknown"
            date_str = alert['window_start'][:10]
            hh_mm = "00:00"

        h_name = alert['dynamic_context'].get('Host Name', '')
        uname = alert['dynamic_context'].get('Full Name', '')
        if not uname:
            uname = alert['dynamic_context'].get('Windows User Account', '')
        malware = alert['dynamic_context'].get('Malware', '')
        c2_port = alert['dynamic_context'].get('C2 Port', '')
        c2_ip = alert['dynamic_context'].get('C2 IP', '')
        
        is_windows = any(e.get('service') == 'windows' for e in alert['raw_logs']) or orig_h in ip_to_machine_account
        host_kind = "a Windows host" if is_windows else "a host"
        host_clause = f" ({h_name})" if h_name else ""
        user_clause = f" used by {uname}" if uname else ""
        action_clause = f"infected with {malware}" if malware else "flagged for suspicious activity"
        
        c2_clause = ""
        if c2_ip or c2_port:
            c2_clause = f" (C2: {c2_ip if c2_ip else 'unknown'}:{c2_port if c2_port else 'unknown'})"
            
        alert['dynamic_context']['Executive Summary'] = f"On {weekday}, {date_str} at approximately {hh_mm} UTC, {host_kind}{host_clause} at {orig_h}{user_clause} was {action_clause}.{c2_clause}"

    if stats is not None:
        stats['untimed'] = untimed
    return alerts


# ── Threat Intelligence ────────────────────────────────────────────────────────

DETECTION_LABELS = {k: v[0] for k, v in extra_detectors.ENGINE_CHECKS.items()}


def _load_json(path):
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            pass
    return {}


def _save_json(path, data):
    """Write JSON atomically via temp file + os.replace to prevent corruption."""
    dir_name = os.path.dirname(path) or '.'
    try:
        import tempfile as _tmpmod
        fd, tmp_path = _tmpmod.mkstemp(dir=dir_name, suffix='.tmp')
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
            os.replace(tmp_path, path)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
    except OSError:
        log.warning("Failed to write %s", path)


# Lookups must never hold up the answer: with a slow connection or thousands of addresses,
# the rest are marked "Not looked up" instead of timing out the whole analysis.
LOOKUPS = {'on': os.getenv('REPUTATION_LOOKUPS', '1').strip().lower() not in ('0', 'false', 'off', 'no'), 'until': None}
LOOKUP_SECONDS = 20


def _check_abuseipdb(ip):
    if not ABUSEIPDB_KEY:
        return None
    try:
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        req = urllib.request.Request(url, headers={
            'Key': ABUSEIPDB_KEY, 'Accept': 'application/json',
            'User-Agent': 'OmniLog-SIEM/1.0',
        })
        resp = json.loads(urllib.request.urlopen(req, timeout=5).read().decode())
        data = resp.get('data', {})
        score = data.get('abuseConfidenceScore', 0)
        details = {
            'abuse_score': score,
            'country': data.get('countryCode', ''),
            'isp': data.get('isp', ''),
            'total_reports': data.get('totalReports', 0),
        }
        if score >= 50:
            return 'TRUE POSITIVE', details
        elif score == 0 and data.get('isWhitelisted'):
            return 'FALSE POSITIVE', details
        return 'UNKNOWN', details
    except Exception as e:
        log.debug("AbuseIPDB failed for %s: %s", ip, e)
        return None


def _check_otx(ip):
    """
    AlienVault OTX (no key required). Maps pulse_count > 0 → TRUE POSITIVE.
    OTX doesn't have a confidence score — it's a binary "appears in threat feeds or not."
    pulse_count=0 means the IP isn't in any OTX community threat feed, which is NOT
    the same as "safe" — it just means no one has reported it. Hence → UNKNOWN, not FP.
    """
    try:
        time.sleep(0.3)
        family = 'IPv6' if ':' in ip else 'IPv4'
        url = f"https://otx.alienvault.com/api/v1/indicators/{family}/{ip}/general"
        req = urllib.request.Request(url, headers={'User-Agent': 'OmniLog-SIEM/1.0'})
        resp = json.loads(urllib.request.urlopen(req, timeout=3).read().decode())
        pulse_count = resp.get('pulse_info', {}).get('count', 0)
        details = {'pulse_count': pulse_count, 'country': resp.get('country_code', '')}
        if pulse_count > 0:
            return 'TRUE POSITIVE', details
        return 'UNKNOWN', details
    except Exception as e:
        log.debug("OTX failed for %s: %s", ip, e)
        return None


def enrich_ip(ip, alert_data, local_intel, cache):
    """Multi-source enrichment: Manual Tag → Cache → AbuseIPDB → OTX → Heuristic."""
    base_details = {}
    if alert_data.get('dynamic_context'):
        base_details.update(alert_data['dynamic_context'])

    if ip in local_intel:
        entry = local_intel[ip]
        cls = entry.get('classification', entry) if isinstance(entry, dict) else entry
        return cls, 'Manual Tag', base_details

    if ip in cache:
        cached = cache[ip]
        if time.time() - cached.get('cached_at', 0) < CACHE_TTL_HOURS * 3600:
            details = {**cached.get('details', {}), **base_details}  # never write host context into the shared cache
            return cached['classification'], cached['source'] + ' (cached)', details

    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback:
            dc = alert_data.get('dynamic_context', {})
            if dc.get('Malware') and alert_data.get('detection_type') == 'malware_beacon':
                reason = f"{dc['Malware']} signature matched in payload"
                if dc.get('Host Name'):
                    reason += f" — host {dc['Host Name']}"
                if dc.get('Full Name'):
                    reason += f", user {dc['Full Name']}"
                elif dc.get('Windows User Account'):
                    reason += f", user {dc['Windows User Account']}"
                details = {'reason': reason}
                details.update(base_details)
                return 'TRUE POSITIVE', 'Confirmed Malware Signature', details

            # Automated classification based on advanced metrics
            metrics = alert_data.get('metrics')
            event_count = alert_data.get('event_count', 0)
            
            if alert_data.get('detection_type') == 'dns_anomaly' and metrics:
                diversity = metrics.get('diversity', 0)
                entropy = metrics.get('avg_entropy', 0)
                stddev = metrics.get('timing_stddev')
                
                env_avg = alert_data.get('env_baseline', {}).get('dns_anomaly_avg_count', 10)
                
                # Ratio-based: if we have massive volume but very few unique domains, it's a misconfig
                if diversity / max(1, event_count) < 0.05 and event_count > max(20, env_avg * 0.5):
                    d = {'reason': f'Very low diversity ratio ({diversity}/{event_count}) implies application retry logic'}
                    d.update(base_details)
                    return 'FALSE POSITIVE', 'Automated Triage (Misconfig)', d

                # High entropy + high diversity = DGA (True Positive)
                if entropy > 3.5 and diversity > max(20, event_count * 0.3):
                    d = {'reason': f'High entropy ({entropy}) and high diversity ratio ({diversity}/{event_count}) indicates DGA'}
                    d.update(base_details)
                    return 'TRUE POSITIVE', 'Automated Triage (DGA/Beacon)', d
                
                # Strict regularity = Slow Beacon (True Positive)
                if stddev is not None and stddev < 2.0 and event_count >= 20:
                    d = {'reason': f'Rigid beaconing (stddev {stddev}s)'}
                    d.update(base_details)
                    return 'TRUE POSITIVE', 'Automated Triage (Rigid Timing)', d

            elif alert_data.get('detection_type') in ('ssh_brute_force', 'login_brute_force') and metrics:
                username_diversity = metrics.get('username_diversity', 0)
                stddev = metrics.get('timing_stddev')
                
                env_avg = alert_data.get('env_baseline', {}).get('ssh_brute_force_avg_count', 10)

                # Ratio-based: high ratio of unique usernames to attempts = credential spray
                if username_diversity / max(1, event_count) > 0.4 and event_count >= 5:
                    d = {'reason': f'High username diversity ratio ({username_diversity}/{event_count}) — credential spray pattern'}
                    d.update(base_details)
                    return 'TRUE POSITIVE', 'Automated Triage (Credential Spray)', d

                # Low-variance timing across many attempts = scripted attack
                if stddev is not None and stddev < 5.0 and event_count > max(10, env_avg * 0.2):
                    d = {'reason': f'Rigid timing cadence (stddev {stddev}s) across {event_count} attempts — scripted behavior'}
                    d.update(base_details)
                    return 'TRUE POSITIVE', 'Automated Triage (Scripted Attack)', d

                # Single username retried many times could be a legit user with a stale password.
                # Don't auto-FP — lockout scenarios are security-relevant. Leave as UNKNOWN.

            elif alert_data.get('detection_type') == 'http_error' and metrics:
                uri_diversity = metrics.get('uri_diversity', 0)
                stddev = metrics.get('timing_stddev')
                
                env_avg = alert_data.get('env_baseline', {}).get('http_error_avg_count', 20)

                # Ratio-based: many unique URIs relative to errors = path scanning
                if uri_diversity / max(1, event_count) > 0.3 and event_count >= 10:
                    d = {'reason': f'High URI diversity ratio ({uri_diversity}/{event_count}) — directory/path scanning pattern'}
                    d.update(base_details)
                    return 'TRUE POSITIVE', 'Automated Triage (Path Scanning)', d

                # Same endpoint hit repeatedly with low diversity = app retry logic
                if uri_diversity / max(1, event_count) < 0.05 and event_count > max(30, env_avg * 0.5):
                    d = {'reason': f'Extremely low URI diversity ratio ({uri_diversity}/{event_count}) implies application retry logic'}
                    d.update(base_details)
                    return 'FALSE POSITIVE', 'Automated Triage (App Retry)', d

            # Dynamic Host Profile Context
            lab_details = {'reason': 'Internal network, manual triage required'}
            lab_details.update(base_details)

            # All other unverified internal traffic requires human triage.
            return 'UNKNOWN', 'Unverified (Private IP)', lab_details
    except ValueError:
        return 'UNKNOWN', 'Invalid IP', {}

    if not LOOKUPS['on'] or (LOOKUPS['until'] is not None and time.monotonic() > LOOKUPS['until']):
        return 'UNKNOWN', 'Not looked up', {}

    result = _check_abuseipdb(ip)
    if result:
        cls, details = result
        cache[ip] = {'classification': cls, 'source': 'AbuseIPDB',
                     'details': details, 'cached_at': time.time()}
        return cls, 'AbuseIPDB', details

    result = _check_otx(ip)
    if result:
        cls, details = result
        cache[ip] = {'classification': cls, 'source': 'OTX',
                     'details': details, 'cached_at': time.time()}
        return cls, 'OTX', details

    return 'UNKNOWN', 'Unverified', {}


def _tags_for(alert, local_intel):
    """Your tag applies to the address an alert accuses, never to your own machine in the same alert."""
    source = alert['source_ip']
    if alert.get('tag_ip') == source:
        return local_intel
    return {k: v for k, v in local_intel.items() if k != source}


# ── Ground Truth ───────────────────────────────────────────────────────────────

def load_ground_truth(gt_path):
    truth = []
    if not gt_path:
        return truth
    try:
        with open(gt_path, 'r', encoding='utf-8') as f:
            for line in f:
                if line.strip():
                    truth.append(json.loads(line))
    except FileNotFoundError:
        log.error("Ground truth not found: %s", gt_path)
    return truth


def parse_isoformat(ts_str):
    if ts_str.endswith('Z'):
        ts_str = ts_str[:-1] + '+00:00'
    return datetime.fromisoformat(ts_str)


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="OmniLog Detection Harness")
    parser.add_argument("--zeek-log", required=True, help="Path to log file (any supported format)")
    parser.add_argument("--ground-truth", help="Path to attack_ground_truth.jsonl")
    parser.add_argument("--threshold", type=int, default=None, help="Event count threshold")
    parser.add_argument("--output", default="validation_report.json", help="Report output path")
    args = parser.parse_args()

    log.info("Loading logs (streaming mode)...")
    records = parse_log(args.zeek_log)
    gt_records = load_ground_truth(args.ground_truth)
    stats = {}
    alerts = evaluate_rules(records, threshold=args.threshold, stats=stats)

    mode = "lab" if gt_records else "live"
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "rule_id": "generic-anomaly-001",
        "rule_name": "High Volume Anomalies (SSH / DNS / HTTP)",
        "threshold": args.threshold if args.threshold is not None else "auto",
        "alerts": [],
        "incidents": [],
        "untimed_records": stats.get("untimed", 0),
        "checks": extra_detectors.check_catalogue() + [
            {"id": r.type_name, "name": r.info[0], "severity": r.info[1], "mitre": r.info[2], "meaning": r.info[3]}
            for r in LOADED_RULES if r.type_name not in extra_detectors.ENGINE_CHECKS],
    }

    if not alerts:
        log.info("No alerts generated.")
        if gt_records:
            log.warning("FALSE NEGATIVE: Ground truth provided but no alerts fired.")
    else:
        attacker_ips = set()
        gt_start = gt_end = None
        if gt_records:
            times = []
            for r in gt_records:
                try:
                    times.append(parse_isoformat(r['timestamp_utc']))
                except (KeyError, ValueError):
                    continue
                if 'source_ip' in r:
                    attacker_ips.add(r['source_ip'])
            if times:
                gt_start, gt_end = min(times), max(times)

        for alert in alerts:
            extra_detectors.describe(alert)
        report['incidents'] = extra_detectors.group_incidents(alerts)

        local_intel = _load_json(os.path.join(DATA_DIR, 'threat_intel.json'))
        cache = _load_json(INTEL_CACHE_FILE)

        if not gt_records:
            log.info("Enriching %d IPs via Threat Intel...", len(alerts))
            import concurrent.futures
            
            # --- Dynamic Environmental Baselining ---
            env_baseline = {}
            if alerts:
                for dtype in set(a.get('detection_type') for a in alerts):
                    type_alerts = [a for a in alerts if a.get('detection_type') == dtype]
                    if type_alerts:
                        avg_count = sum(a.get('event_count', 0) for a in type_alerts) / len(type_alerts)
                        env_baseline[f'{dtype}_avg_count'] = avg_count
            
            for a in alerts:
                a['env_baseline'] = env_baseline
            # ----------------------------------------
            
            LOOKUPS['until'] = time.monotonic() + LOOKUP_SECONDS
            by_ip = collections.defaultdict(list)
            for index, a in enumerate(alerts):
                by_ip[a['source_ip']].append(index)

            def _enrich_worker(indexes):
                """One lookup per address; each alert still gets its own verdict."""
                out = []
                for index in indexes:
                    if out and out[0][1][1] == 'Unverified':  # lookup failed once, do not retry per alert
                        out.append((index, out[0][1]))
                    else:
                        out.append((index, enrich_ip(alerts[index]['source_ip'], alerts[index], _tags_for(alerts[index], local_intel), cache)))
                return out

            intel_results = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
                for rows in executor.map(_enrich_worker, by_ip.values()):
                    intel_results.update(rows)

        remote_seen = {}
        for index, alert in enumerate(alerts):
            ip = alert['source_ip']
            start = parse_isoformat(alert['window_start'])
            end = parse_isoformat(alert['window_end'])
            det_type = alert.get('detection_type', 'generic_error')
            # describe() already chose the label; it knows cases this table does not
            alert.setdefault('detection_label', DETECTION_LABELS.get(det_type, det_type))

            preset = alert.pop('preset_verdict', None)

            if preset and not gt_records:
                cls, source, details = intel_results[index]
                manual = source == 'Manual Tag'
                alert['classification'] = cls if manual else preset
                alert['classification_source'] = source if manual else alert['detection_confidence']
                alert['intel_details'] = {}
            elif gt_records:
                ip_match = (ip in attacker_ips) if attacker_ips else True
                time_ok = (start <= gt_end and end >= gt_start) if gt_start else True
                is_tp = ip_match and time_ok
                alert['classification'] = 'TRUE POSITIVE' if is_tp else 'FALSE POSITIVE'
                alert['classification_source'] = 'Ground Truth'
                alert['intel_details'] = alert.get('dynamic_context', {})
            else:
                cls, source, details = intel_results[index]
                alert['classification'] = cls
                alert['classification_source'] = source
                alert['intel_details'] = details

            remote = alert.get('tag_ip')
            if not gt_records and remote and remote != ip and alert['classification_source'] != 'Manual Tag':
                if remote not in remote_seen:
                    remote_seen[remote] = enrich_ip(remote, {}, local_intel, cache)
                cls, source, details = remote_seen[remote]
                if source == 'Manual Tag' or cls == 'TRUE POSITIVE':
                    alert['classification'], alert['classification_source'] = cls, source
                if not ipaddress.ip_address(remote).is_private:
                    alert['intel_details'] = {**alert['intel_details'], 'remote_address': remote,
                                              'remote_reputation': f'{cls} ({source})'}

            report['alerts'].append(alert)
            sym = '+' if alert['classification'] == 'TRUE POSITIVE' else (
                '~' if alert['classification'] == 'UNKNOWN' else '-')
            log.info("[%s] %s (%s): %s — %d events from %s",
                     sym, alert['classification'], alert['classification_source'],
                     alert['detection_label'], alert['event_count'], ip)

        _save_json(INTEL_CACHE_FILE, cache)

    with open(args.output, 'w', encoding='utf-8') as f:
        json.dump(report, f)
    log.info("Report written: %s (%d alerts)", args.output, len(report['alerts']))


if __name__ == "__main__":
    main()

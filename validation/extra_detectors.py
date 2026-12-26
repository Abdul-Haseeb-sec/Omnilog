"""Second-pass detections that work on every record, whether or not a YAML rule matched.

Each check is deliberately narrow: an alert must be explainable from the evidence
lines it carries. Signature hits mean "this was attempted", not "this succeeded".
"""

import base64
import binascii
import collections
import ipaddress
import math
import re
import statistics
from datetime import datetime, timezone
from urllib.parse import unquote_plus

# id: (label, severity, MITRE technique, what it means, what to do)
CHECKS = {
    "compromised_login": (
        "Successful login after repeated failures",
        "critical",
        "T1110",
        "A source failed several times and then got in.",
        "Reset the account password, end its sessions and review what it did.",
    ),
    "password_spray": (
        "Login failures spread across many sources",
        "high",
        "T1110.003",
        "Many addresses each failed against the same target.",
        "Turn on MFA or key-only login and rate limit by account, not only by address.",
    ),
    "sql_injection": (
        "SQL injection attempt",
        "high",
        "T1190",
        "A request carried SQL syntax meant to change a database query.",
        "Check the response for this request and use parameterised queries.",
    ),
    "path_traversal": (
        "Path traversal attempt",
        "high",
        "T1190",
        "A request tried to read files outside the web folder.",
        "Check the response status and validate file paths on the server.",
    ),
    "xss": (
        "Cross-site scripting attempt",
        "medium",
        "T1190",
        "A request carried script meant to run in a visitor's browser.",
        "Encode output and set a Content-Security-Policy.",
    ),
    "log4shell": (
        "Log4Shell (JNDI) attempt",
        "critical",
        "T1190",
        "A value tried to make a Java logger fetch remote code.",
        "Confirm Log4j is patched and check for outbound LDAP or RMI traffic.",
    ),
    "download_execute": (
        "Download piped into a shell",
        "high",
        "T1105",
        "A command fetched remote content and ran it directly.",
        "Isolate the host and inspect what was downloaded.",
    ),
    "reverse_shell": (
        "Reverse shell command",
        "critical",
        "T1059",
        "A command connects a shell back to a remote machine.",
        "Isolate the host now and block the remote address.",
    ),
    "encoded_shell": (
        "Encoded command piped into a shell",
        "high",
        "T1027",
        "Hidden text was decoded and run straight away.",
        "Decode the text and check the host it ran on.",
    ),
    "encoded_powershell": (
        "Encoded PowerShell",
        "high",
        "T1059.001",
        "PowerShell was started with a hidden, encoded command.",
        "Decode the command and check the parent process.",
    ),
    "credential_dumping": (
        "Credential dumping tool",
        "critical",
        "T1003",
        "Command text matches a tool that steals stored passwords.",
        "Isolate the host and rotate credentials used on it.",
    ),
    "lsass_access": (
        "Program read Windows login memory",
        "high",
        "T1003.001",
        "A program opened lsass, where Windows keeps passwords, with permission to read it.",
        "Check the program. Some security tools do this; if it is not one, isolate the host and reset its passwords.",
    ),
    "logging_disabled": (
        "Logging or protection turned off",
        "high",
        "T1562",
        "A command cleared logs, or switched off logging or antivirus.",
        "Find out who ran it, then look at what happened just before and after.",
    ),
    "remote_execution": (
        "Command run on another computer",
        "medium",
        "T1047",
        "WMIC or PsExec was used to start a program on another machine.",
        "Confirm an administrator did this, and check the target machine.",
    ),
    "ids_alert": (
        "Suricata alert",
        "medium",
        "",
        "Suricata raised a high or medium priority alert.",
        "Read the signature name in the evidence lines.",
    ),
    "cobalt_strike_pipe": (
        "Cobalt Strike default pipe",
        "critical",
        "T1055",
        "A program used a pipe name that the Cobalt Strike attack tool picks by default.",
        "Isolate the host now and find the program that opened the pipe.",
    ),
    "malware_trace": (
        "Known malware command",
        "critical",
        "T1218",
        "This matches the way a known malware family starts itself.",
        "Isolate the host and check the file or address in the evidence.",
    ),
    "powershell_download": (
        "PowerShell fetched something from the internet",
        "medium",
        "T1059.001",
        "PowerShell asked an outside web server for a page or file over an unencrypted connection. Fake CAPTCHA and fake update pages start infections this way.",
        "Ask the user whether they pasted or ran a command. Check what came back from that server and what the computer did next.",
    ),
    "regular_checkins": (
        "Regular check-ins to one address",
        "low",
        "T1071",
        "A computer contacted the same outside address at even intervals. Ordinary software does this too, but so does hidden remote-control malware.",
        "Find out which program is connecting and whether you recognise the address.",
    ),
    "unanswered_calls": (
        "Keeps calling an address that does not answer",
        "medium",
        "T1071",
        "A computer tried the same outside address hundreds of times and mostly got no answer. Malware does this when its control server is gone.",
        "Find out which program is connecting. If nobody recognises the address, scan the computer.",
    ),
    "server_rotation": (
        "Rotating between a few outside servers",
        "medium",
        "T1008",
        "Most of a computer's outside connections went to a short list of addresses, each contacted hundreds of times. Malware does this to keep a spare control server.",
        "Find out which program is connecting. If nobody recognises the addresses, isolate and scan the computer.",
    ),
    "audit_log_cleared": (
        "Security log cleared",
        "critical",
        "T1070.001",
        "Someone erased the Windows security log.",
        "Find out who did it and recover logs from backup or a collector.",
    ),
    "audit_policy_changed": (
        "Audit policy changed",
        "medium",
        "T1562.002",
        "Windows logging settings were changed.",
        "Confirm the change was planned.",
    ),
    "account_created": (
        "New user account",
        "medium",
        "T1136",
        "A user account was created.",
        "Confirm someone asked for this account.",
    ),
    "service_installed": (
        "New service installed",
        "medium",
        "T1543.003",
        "A service was added, a common way to stay on a machine.",
        "Check the service file path and signer.",
    ),
    "scheduled_task_created": (
        "New scheduled task",
        "medium",
        "T1053.005",
        "A task was scheduled to run automatically.",
        "Check what the task runs and who made it.",
    ),
    "dns_tunneling": (
        "Possible DNS tunnelling",
        "high",
        "T1071.004",
        "Many long, random-looking names under one domain can carry hidden data.",
        "Block the domain and inspect the host that asked.",
    ),
}

SIGNATURES = [
    ("log4shell", re.compile(r"\$\{(?:jndi|\$\{[^}]*\}[^}]*ndi):", re.I)),
    (
        "sql_injection",
        re.compile(
            r"\bunion\b[\s/*()+]+(?:all[\s/*]+)?select\b"
            r"|['\"]\s*or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+"
            r"|['\"]\s*(?:or|and)\s+(['\"])(\w*)\1\s*=\s*\1\2"
            r"|\b(?:or|and)\s+(\d+)\s*=\s*\3\b"
            r"|(?:['\";(,|]|\b(?:and|or|select|if)\b)[\s(]*(?:pg_)?sleep\(\d+"
            r"|\bbenchmark\(\d+,|\bextractvalue\(|\bupdatexml\(|\bxp_cmdshell\b"
            r"|\bwaitfor\s+delay\b|\binformation_schema\b|;\s*drop\s+table\b",
            re.I,
        ),
    ),
    (
        "path_traversal",
        re.compile(
            r"(?:\.\./|\.\.\\){2,}|(?:\.{4}//){2,}|/etc/(?:passwd|shadow)\b|/proc/self/environ\b"
            r"|php://(?:filter|input)|\b(?:win|boot)\.ini\b",
            re.I,
        ),
    ),
    (
        "xss",
        re.compile(
            r'<script[\s>/]|javascript:[^&\s]{0,40}?\s*\b(?:alert|prompt|confirm|eval|fetch|atob|import|document|window|location|String)\b\s*[.(\[]|<\w+[^>]*[\s/"\']on(?:error|load|mouseover|focus|toggle)\s*=',
            re.I,
        ),
    ),
    (
        "reverse_shell",
        re.compile(
            r"/dev/(?:tcp|udp)/[\w.\-]+/\d+"
            r'|\bnc(?:at)?\b[^|;\n]*\s(?:-e|-c|--exec|--sh-exec)\s+["\']?(?:/\w+)*/?(?:(?:ba|z|da)?sh|cmd(?:\.exe)?)\b'
            r"|mkfifo\s+\S+;.*\bnc\b"
            r"|\bsocat\b.*\bexec:"
            r"|\bpython[\d.]*\s+-c\b.*\bsocket\b.*(?:\bdup2\b|pty\.spawn|subprocess)"
            r"|\b(?:perl|ruby|php)\s+-\w*[er]\w*\b.*sock.*(?:/bin/(?:ba)?sh|exec)"
            r"|Net\.Sockets\.TCPClient\b.*GetStream",
            re.I,
        ),
    ),
    (
        "download_execute",
        re.compile(
            r"\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:/\w+)*/?(?:ba|z|da)?sh\b"
            r'|\b(?:ba|z|da)?sh\b\s+(?:<\(|-c\s+["\']?(?:\$\(|`))\s*(?:curl|wget)\b'
            r"|\bIEX\b.*DownloadString|DownloadString\(.*\|\s*IEX"
            r'|\bcertutil(?:\.exe)?\b.*-urlcache\b.*https?://|\bmshta(?:\.exe)?\s+["\']?https?://',
            re.I,
        ),
    ),
    (
        "encoded_shell",
        re.compile(
            r"\bbase64\s+(?:-d|-D|--decode)\b[^\n;|]*\|\s*(?:sudo\s+)?(?:/\w+)*/?(?:ba|z|da)?sh\b"
        ),
    ),
    (
        "encoded_powershell",
        re.compile(
            r'\b(?:powershell|pwsh)(?:\.exe)?\b.*\s[-/]e(?:c|n\w*)?\s+["\']?[A-Za-z0-9+/=]{20,}',
            re.I,
        ),
    ),
    (
        "credential_dumping",
        re.compile(
            r"\bmimikatz\b|sekurlsa::|lsadump::|procdump.*\blsass\b|comsvcs\.dll.*MiniDump"
            r"|\b(?:\w+-)?(?:dumpert|nanodump|safetykatz|pypykatz|lazagne)(?:\.exe|\.py)?\b"
            r"|\\lsass[^\\\s]*\.dmp\b"
            r"|\b(?:esentutl|copy|xcopy|robocopy|cp)\b.*(?:[\\/]config[\\/](?:sam|security)\b|\bntds\.dit\b)"
            r"|\breg(?:\.exe)?[\"']?\s+save\s+(?:hklm|hkey_local_machine)\\(?:sam|security|system)\b|\bntdsutil\b.*\bifm\b",
            re.I,
        ),
    ),
]
SIGNATURES += [
    (
        "logging_disabled",
        re.compile(
            r"\bauditpol(?:\.exe)?\b.*(?:/clear\b|/remove\b|/set\b.*:disable)"
            r"|\bwevtutil(?:\.exe)?[\"']?\s+(?:cl|clear-log)\b|\bClear-EventLog\b"
            r"|\bSet-MpPreference\b.*-Disable\w+\s+(?:\$?true|1)\b"
            r"|\bsc(?:\.exe)?[\"']?\s+(?:stop|config)\s+(?:eventlog|windefend)\b",
            re.I,
        ),
    ),
    (
        "account_created",
        re.compile(r"\bnet1?(?:\.exe)?[\"']?\s+user\s+.*/add\b|\bNew-LocalUser\b", re.I),
    ),
    (
        "remote_execution",
        re.compile(
            r"\bwmic(?:\.exe)?[\"']?\s+.*/node:.*\bprocess\s+call\s+create\b"
            r"|\bpsexec(?:64)?(?:\.exe)?[\"']?\s+.*\\\\[\w.\-]+",
            re.I,
        ),
    ),
]
# Traces published for one family each. Every line of MALWARE_TRACES belongs to "malware_trace".
MALWARE_TRACES = {
    # Export names from the Sigma rules "Qakbot Rundll32 Exports Execution" and "Regsvr32 Calc Pattern".
    # Names that ordinary programs also use (print, Test, Time, next, bind) are left out.
    "Qakbot": r"\brundll32(?:\.exe)?\b.*(?:\\ProgramData\\|\\Users\\Public\\|\\AppData\\(?:Local\\Temp|Roaming)\\)[^,]*,\s*"
    r"(?:DrawThemeIcon|GG10|GL70|jhbvygftr|kjhbhkjvydrt|LS88|Motd|N115|Nikn|qqqb|qqqq|RS32|Updt|vips|Wind|WW50|X555|XL55|xlAutoOpen|XS88)(?!\w)"
    r"|\bregsvr32(?:\.exe)?[\"']?\s+[-/]s\s+calc(?!\S)",
    # redcanary.com/threat-detection-report/threats/raspberry-robin
    "Raspberry Robin": r"\bmsiexec(?:\.exe)?\b(?=.*\s[-/]q).*https?://[^\s/]+:8080/",
    # cofense.com/blog/lokibot-phishing-malware-baseline
    "LokiBot": r"Mozilla/4\.08 \(Charon; Inferno\)",
}
MALWARE_TRACES = {family: re.compile(p, re.I) for family, p in MALWARE_TRACES.items()}
SIGNATURES.append(
    ("malware_trace", re.compile("|".join(p.pattern for p in MALWARE_TRACES.values()), re.I))
)
# Sigma "CobaltStrike Named Pipe". Windows pipe names it shares a prefix with are left out.
COBALT_STRIKE_PIPE = re.compile(
    r"^\\(?:MSSE-[0-9a-f]+-server|(?:msagent|postex|postex_ssh|status)_[0-9a-f]+)$", re.I
)
SIGNATURE_IDS = {name for name, _ in SIGNATURES}
PATTERNS = dict(SIGNATURES)
# Plain words that must appear before a pattern can match. Looking for them first is many
# times faster than running every pattern on every line. A tuple needs all of its words.
# A new pattern needs a sample in tests/test_accuracy.py (ONE_SAMPLE_PER_PATTERN).
WORDS = {
    "log4shell": ["${"],
    "sql_injection": [
        ("union", "select"), ("or ", "="), ("and ", "="), "sleep(", "benchmark(", "extractvalue(",
        "updatexml(", "xp_cmdshell", "waitfor", "information_schema", ("drop", "table"),
    ],
    "path_traversal": ["../", "..\\", "..../", "/etc/", "/proc/self", "php://", ".ini"],
    "xss": ["<", "javascript:"],
    "reverse_shell": [
        "/dev/", ("nc", " -e"), ("nc", " -c"), ("nc", " --exec"), ("nc", " --sh-exec"), "mkfifo", "socat",
        ("python", "socket"), ("sock", "exec"), ("sock", "/bin/"), "tcpclient",
    ],
    "download_execute": ["curl", "wget", "downloadstring", "certutil", "mshta"],
    "encoded_shell": ["base64"],
    "encoded_powershell": ["powershell", "pwsh"],
    "credential_dumping": [
        "mimikatz", "sekurlsa", "lsadump", "lsass", "comsvcs", "dumpert", "nanodump", "safetykatz", "pypykatz",
        "lazagne", ("config", "sam"), ("config", "security"), "ntds.dit", ("reg", "save"), "ntdsutil",
    ],
    "logging_disabled": [
        "auditpol", "wevtutil", "clear-eventlog", "set-mppreference", ("sc", "eventlog"), ("sc", "windefend"),
    ],
    "account_created": [("net", "user", "/add"), "new-localuser"],
    "remote_execution": [("wmic", "/node:"), "psexec"],
    "malware_trace": ["rundll32", ("regsvr32", "calc"), ("msiexec", ":8080"), "charon; inferno"],
}  # fmt: skip
NEEDLES = [
    (check, need if isinstance(need, tuple) else (need,))
    for check, needs in WORDS.items()
    for need in needs
]


def possible_checks(text):
    """Signature checks that could match this text. Never leaves out one that would."""
    if not text.isprintable():  # tabs and line breaks: too many kinds of space to shortcut
        return list(PATTERNS)
    low = text.lower()
    return {
        check
        for check, words in NEEDLES
        if words[0] in low and all(w in low for w in words[1:])
    }


# Only meaningful inside a web request; the same text in a build log is ordinary.
WEB_ONLY = {"sql_injection", "path_traversal", "xss"}
# Only meaningful as a command that ran; a page address naming a tool is ordinary.
NOT_IN_WEB = {"credential_dumping", "logging_disabled", "account_created", "remote_execution"}
WEB_REQUEST = re.compile(
    r"\b(?:GET|POST|PUT|HEAD|DELETE|PATCH|OPTIONS)\s+(?:/|https?://)|https?://\S+\?|\s/\S*\?\S+="
)
BASE64_USE = re.compile(r"base64|\b(?:powershell|pwsh)(?:\.exe)?\b.*\s[-/]e", re.I)
BASE64_TEXT = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
LOG4J_LOOKUP = re.compile(
    r"\$\{(?:lower|upper):([^${}]*)\}|\$\{[^${}]*:-([^${}]*)\}", re.I
)

EVENT_TYPES = (
    "audit_log_cleared",
    "audit_policy_changed",
    "account_created",
    "service_installed",
    "scheduled_task_created",
)
TEXT_FIELDS = (
    "uri",
    "url",
    "request",
    "query",
    "user_agent",
    "referrer",
    "command",
    "command_line",
    "script_block",
    "message",
    "msg",
    "raw_line",
    "username",
    "service_path",
    "file_created",
)
# Reading memory needs this permission; merely asking for a program's status does not.
PROCESS_VM_READ = 0x10
# Windows itself and Microsoft Defender open lsass in the ordinary course of work.
LSASS_READERS = re.compile(
    r"\\windows\\system32\\(?:csrss|wininit|lsass|lsm|smss|services|svchost|wbem\\wmiprvse|msiexec|werfault)\.exe$"
    r"|\\(?:MsMpEng|MsSense|SenseIR|MpDefenderCoreService)\.exe$",
    re.I,
)
POWERSHELL_AGENT = re.compile(r"\b(?:Windows)?PowerShell/\d", re.I)
SPRAY_MIN_SOURCES = 10
FAST_SPRAY_MIN_SOURCES = 5  # same account, within FAST_SPRAY_SECONDS
FAST_SPRAY_SECONDS = 600
SLOW_SPRAY_MIN_SOURCES = 5  # same account, outside addresses, any length of time
CHECKIN_MIN = 20  # connections to one address
CHECKIN_MIN_GAP, CHECKIN_MAX_GAP = 5, 7200  # seconds between them
CHECKIN_JITTER = 0.15  # how uneven the gaps may be, as a share of the usual gap
MAX_CHECKIN_PAIRS = 50_000  # bounds memory on scans
UNANSWERED_MIN, UNANSWERED_SHARE = 300, 0.8  # failed tries to one address, and their share of all tries
ROTATION_MIN_SERVERS, ROTATION_MIN_EACH, ROTATION_SHARE = 3, 300, 0.6
# Names under these belong to the provider, so nobody else can run the name server a DNS tunnel needs.
# The last three are antivirus lookups, which put file fingerprints in the name.
PROVIDER_DOMAINS = (
    "amazonaws.com", "cloudfront.net", "akamai.net", "akamaiedge.net", "akamaized.net", "edgekey.net", "edgesuite.net",
    "fastly.net", "azure.com", "azureedge.net", "cloudapp.net", "trafficmanager.net", "windows.net", "googleusercontent.com",
    "mcafee.com", "sophosxl.net", "avast.com",
)  # fmt: skip
LOCAL_NETWORKS = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "224.0.0.0/4", "255.255.255.255/32", "0.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    )
]  # fmt: skip
COMPROMISE_MIN_FAILS = 5  # same account, within a day
COMPROMISE_MIN_ANY_USER = 10  # any account, within an hour
MAX_EVIDENCE = 50


def _ts(record):
    value = record.get("ts")
    try:
        number = float(value)
        return number if math.isfinite(number) and 0 < number < 4e9 else None
    except (TypeError, ValueError):
        pass
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


def _truth(value):
    if value is True or str(value).lower() in ("true", "t"):
        return True
    if value is False or str(value).lower() in ("false", "f"):
        return False
    return None


def _entropy(text):
    counts = collections.Counter(text)
    return (
        -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())
        if text
        else 0
    )


def _is_outside(value):
    """An address on the internet, as opposed to this network or no address at all."""
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return not any(address in n for n in LOCAL_NETWORKS if n.version == address.version)


SHELL_ASSIGN = re.compile(r"""(?:^|[\s;&|(])(\w+)=(?:'([^']*)'|"([^"]*)"|([^\s;&|"']*))""")
SHELL_USE = re.compile(r"\$(?:\{(\w+)\}|(\w+))")


def _joined(text):
    """A command with splitting tricks undone: empty quotes, carets, $IFS and simple variables."""
    if "''" in text or '""' in text or "^" in text:
        text = re.sub(r"(?<=\w)(?:''|\"\"|\^)(?=\w)", "", text)
    if "$" in text:
        text = re.sub(r"\$\{IFS\}|\$IFS\b", " ", text)
        values = {m[1]: m[2] or m[3] or m[4] or "" for m in SHELL_ASSIGN.finditer(text)} if "=" in text else {}
        for _ in range(4 if values else 0):  # a value can itself use another variable
            step = SHELL_USE.sub(lambda m: values.get(m[1] or m[2], m[0]), text)
            if step == text or len(step) > 20_000:
                break
            text = step
    return text


def _variants(text):
    """The text as written, then with common disguises removed."""
    if "\\x" in text:  # hex escapes, and the printf wrapper usually around them
        text = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), text)
        text = re.sub(r"\$\(\s*(?:printf|echo -e)\s+(['\"])([\w./-]+)\1\s*\)", r"\2", text)
    plain = (
        unquote_plus(unquote_plus(text)) if "%" in text or "+" in text else text
    )
    out = [plain]
    joined = _joined(plain)
    if joined != plain:
        out.append(joined)
    if "/*" in plain:
        out.append(re.sub(r"/\*!\d*|/\*.*?\*/|\*/", "", plain))
    if "${" in plain:
        undone = plain
        for _ in range(20):
            step = LOG4J_LOOKUP.sub(lambda m: m[1] or m[2] or "", undone)
            if step == undone:
                break
            undone = step
        out.append(undone)
    if BASE64_USE.search(text):
        for token in BASE64_TEXT.findall(text)[:20]:
            try:
                raw = base64.b64decode(token + "=" * (-len(token) % 4))
            except (binascii.Error, ValueError):
                continue
            out.append(
                raw.decode(
                    "utf-16le" if raw[1:2] == b"\x00" else "utf-8", errors="ignore"
                )
            )
    return out


class Observer:
    def __init__(self):
        self.hits = collections.OrderedDict()  # (check, source) -> data
        self.fails = collections.defaultdict(lambda: collections.deque(maxlen=1000))
        self.logged_in = set()  # (source, target) that got in without looking hostile
        self.targets = collections.defaultdict(dict)  # target -> {source: record}
        self.tunnel = collections.defaultdict(
            dict
        )  # (source, parent) -> {name: record}
        self.checkins = {}  # (source, dest, port) -> latest connections
        self.contacts = {}  # (source, dest, port) -> tries, failures and latest records, TCP only
        self.capture_shows_answers = False
        self.powershell_servers = set()  # (source, dest) where PowerShell fetched something

    def _add(self, check, source, record, dest=""):
        hit = self.hits.setdefault(
            (check, source),
            {"count": 0, "evidence": [], "start": None, "end": None, "dest": dest},
        )
        hit["count"] += 1
        if len(hit["evidence"]) < MAX_EVIDENCE:
            hit["evidence"].append(record)
        when = _ts(record)
        if when is not None:
            hit["start"] = when if hit["start"] is None else min(hit["start"], when)
            hit["end"] = when if hit["end"] is None else max(hit["end"], when)
        return hit

    def tap(self, records):
        for record in records:
            if isinstance(record, dict) and record.get("intel_type") != "host_profile":
                self._see(record)
            yield record

    def _see(self, r):
        source = str(
            r.get("id.orig_h") or r.get("source_ip") or r.get("hostname") or "unknown"
        )
        dest = str(r.get("id.resp_h") or "")

        text = " ".join(str(r[k]) for k in TEXT_FIELDS if r.get(k))
        if text:
            found = {
                check
                for v in _variants(text)
                for check in possible_checks(v)
                if PATTERNS[check].search(v)
            }
            if found:
                web = bool(
                    r.get("uri")
                    or r.get("url")
                    or r.get("request")
                    or WEB_REQUEST.search(text)
                )
                for check in sorted(found - (NOT_IN_WEB if web else WEB_ONLY)):
                    hit = self._add(check, source, r, dest)
                    if check == "xss" and _is_outside(dest) and not _is_outside(source):
                        hit["severity"] = "low"  # someone here visiting a site, not an attack on this network
                    # A malware trace is about the machine that made it, whichever log it is in.
                    hit["ran"] = hit.get("ran") or not web or check == "malware_trace"
                    if check == "malware_trace":
                        families = {f for f, p in MALWARE_TRACES.items() for v in _variants(text) if p.search(v)}
                        hit["families"] = hit.get("families", set()) | families

        if r.get("event_type") == "pipe_used" and COBALT_STRIKE_PIPE.match(str(r.get("pipe_name"))):
            self._add("cobalt_strike_pipe", source, r, dest)

        if (r.get("pcap_event") == "syn" or r.get("conn_state")) and _is_outside(dest):
            pair = (source, dest, str(r.get("id.resp_p")))
            if pair in self.checkins or len(self.checkins) < MAX_CHECKIN_PAIRS:
                self.checkins.setdefault(pair, collections.deque(maxlen=500)).append(r)

        if _is_outside(dest) and str(r.get("proto") or "tcp").lower() == "tcp":
            self._contact(r, (source, dest, str(r.get("id.resp_p"))))

        if _is_outside(dest) and not _is_outside(source) and (r.get("uri") or r.get("url")):
            if POWERSHELL_AGENT.search(str(r.get("user_agent") or "")):
                self.powershell_servers.add((source, dest))
            # Whatever else came from the same server belongs to the same story
            if (source, dest) in self.powershell_servers:
                self._add("powershell_download", source, r, dest)

        if r.get("ids_signature"):
            hit = self._add("ids_alert", source, r, dest)
            if str(r.get("ids_severity")) == "1":
                hit["severity"] = "high"

        if r.get("event_type") == "lsass_opened":
            try:
                access = int(str(r.get("granted_access")), 16)
            except ValueError:
                access = 0
            if access & PROCESS_VM_READ and not LSASS_READERS.search(
                str(r.get("process_name"))
            ):
                self._add("lsass_access", source, r, dest)

        if r.get("event_type") in EVENT_TYPES:
            self._add(r["event_type"], source, r, dest)

        auth = _truth(r.get("auth_success"))
        if auth is not None and r.get("pcap_event") not in ("syn", "ssh_open"):
            target = dest or str(r.get("hostname") or "")
            if auth is False:
                self.fails[source].append(r)
                if target:
                    self.targets[target].setdefault(source, r)
            else:
                self._login(source, target, dest, r)

        query = str(r.get("query") or "")
        is_dns = r.get("service") == "dns" or (
            not r.get("uri") and any(k in r for k in ("rcode_name", "qtype_name"))
        )
        # Reverse lookups (*.arpa) are long and look random, but are ordinary.
        if (
            is_dns
            and query.count(".") >= 2
            and not query.rstrip(".").lower().endswith(".arpa")
        ):
            labels = query.rstrip(".").split(".")
            sub, parent = "".join(labels[:-2]), ".".join(labels[-2:])
            if len(sub) >= 30 and _entropy(sub) >= 3.5 and parent.lower() not in PROVIDER_DOMAINS:
                self.tunnel[(source, parent)].setdefault(query, r)

    def _contact(self, r, pair):
        event, state = r.get("pcap_event"), r.get("conn_state")
        if event == "answered":
            self.capture_shows_answers = True
            if pair in self.contacts:
                self.contacts[pair]["failed"] -= 1
        elif event == "syn" or state:
            if pair not in self.contacts:
                if len(self.contacts) >= MAX_CHECKIN_PAIRS:
                    return
                self.contacts[pair] = {"tries": 0, "failed": 0, "from_capture": event == "syn",
                                       "records": collections.deque(maxlen=MAX_EVIDENCE), "start": _ts(r)}
            seen = self.contacts[pair]
            seen["tries"] += 1
            # In a capture every try counts as failed until the answer turns up
            seen["failed"] += event == "syn" or state in ("S0", "REJ", "RSTOS0")
            seen["records"].append(r)

    def _repeated_contacts(self):
        """Dead or rotating control servers, seen from how often one computer calls out."""
        totals, busy = collections.Counter(), collections.defaultdict(list)
        for (source, dest, _port), seen in self.contacts.items():
            totals[source] += seen["tries"]
            if seen["tries"] >= ROTATION_MIN_EACH:
                busy[source].append((dest, seen))
            readable = self.capture_shows_answers or not seen["from_capture"]
            if readable and seen["failed"] >= UNANSWERED_MIN and seen["failed"] >= UNANSWERED_SHARE * seen["tries"]:
                self._add_contact("unanswered_calls", source, seen, dest)
        for source, servers in busy.items():
            addresses = {dest for dest, _ in servers}
            share = sum(seen["tries"] for _, seen in servers) / totals[source]
            if len(addresses) >= ROTATION_MIN_SERVERS and share >= ROTATION_SHARE:
                for _, seen in servers:
                    self._add_contact("server_rotation", source, seen, f"{len(addresses)} addresses")

    def _add_contact(self, check, source, seen, dest):
        """Keep a few records of each address, but count every try."""
        for record in list(seen["records"])[-10:]:
            hit = self._add(check, source, record, dest)
        hit["count"] += seen["tries"] - min(10, len(seen["records"]))
        if seen["start"] is not None:
            hit["start"] = min(hit["start"] or seen["start"], seen["start"])

    def _login(self, source, target, dest, r):
        """A login worked: was it guessed, or did someone just mistype first?"""
        user, now = r.get("username"), _ts(r)

        def recent(record, seconds):
            when = _ts(record)
            return now is None or when is None or 0 <= now - when <= seconds

        fails = self.fails[source]
        same = [f for f in fails if f.get("username") == user and recent(f, 86400)]
        anyone = [f for f in fails if recent(f, 3600)]
        guessed = (
            same
            if len(same) >= COMPROMISE_MIN_FAILS
            else anyone
            if len(anyone) >= COMPROMISE_MIN_ANY_USER
            else None
        )
        if guessed:
            if ("compromised_login", source) not in self.hits:
                for earlier in guessed[-10:]:
                    self._add("compromised_login", source, earlier, dest)
                self._add("compromised_login", source, r, dest)
        elif ("compromised_login", source) not in self.hits:
            self.logged_in.add((source, target))
            kept = [f for f in fails if f.get("username") != user]
            fails.clear()
            fails.extend(kept)

    @staticmethod
    def _fast_spray(sources):
        """Sources that failed on one shared account within a few minutes."""
        by_user = collections.defaultdict(list)
        for source, record in sources.items():
            if record.get("username") and _ts(record) is not None:
                by_user[record["username"]].append((_ts(record), source))
        for rows in by_user.values():
            rows.sort()
            for i in range(len(rows) - FAST_SPRAY_MIN_SOURCES + 1):
                if (
                    rows[i + FAST_SPRAY_MIN_SOURCES - 1][0] - rows[i][0]
                    <= FAST_SPRAY_SECONDS
                ):
                    return {source: sources[source] for _, source in rows}
        return {}

    @staticmethod
    def _slow_spray(sources):
        """Outside addresses that each failed on one shared account, however far apart."""
        by_user = collections.defaultdict(dict)
        for source, record in sources.items():
            if record.get("username") and _is_outside(source):
                by_user[record["username"]][source] = record
        most = max(by_user.values(), key=len, default={})
        return most if len(most) >= SLOW_SPRAY_MIN_SOURCES else {}

    def _regular(self, records):
        """Were these connections made at even intervals, like a timer rather than a person?"""
        times = sorted(t for t in map(_ts, records) if t is not None)
        if len(times) < CHECKIN_MIN:
            return False
        gaps = [b - a for a, b in zip(times, times[1:])]
        usual = statistics.median(gaps)
        if not CHECKIN_MIN_GAP <= usual <= CHECKIN_MAX_GAP:
            return False
        even = sum(abs(g - usual) <= usual * CHECKIN_JITTER for g in gaps)
        return even >= 0.9 * len(gaps)

    def alerts(self, existing):
        for (source, dest, _port), records in self.checkins.items():
            if self._regular(records):
                for record in records:
                    self._add("regular_checkins", source, record, dest)
        self._repeated_contacts()
        for (source, _parent), names in self.tunnel.items():
            if len(names) >= 15:
                for record in names.values():
                    self._add("dns_tunneling", source, record)
        covered = {
            a.get("dest_ip")
            for a in existing
            if a.get("detection_type") == "distributed_ssh_attack"
        }
        for target, seen in self.targets.items():
            sources = {
                s: r for s, r in seen.items() if (s, target) not in self.logged_in
            }
            if len(sources) < SPRAY_MIN_SOURCES:
                fast = self._fast_spray(sources)
                slow = {} if fast else self._slow_spray(sources)
                sources = fast or slow
            else:
                slow = {}
            if sources and target not in covered:
                for record in sources.values():
                    hit = self._add(
                        "password_spray", f"{len(sources)} sources", record, target
                    )
                    if slow:
                        hit["severity"] = "medium"

        out = []
        for (check, source), hit in self.hits.items():
            start = datetime.fromtimestamp(
                hit["start"] or 0, tz=timezone.utc
            ).isoformat()
            end = datetime.fromtimestamp(hit["end"] or 0, tz=timezone.utc).isoformat()
            # A web request carrying a command is only an attempt; a logged command is something that ran.
            web = check in SIGNATURE_IDS and not hit.get("ran")
            proven = check == "compromised_login" or (
                check in ("reverse_shell", "credential_dumping") and not web
            )
            out.append(
                {
                    "source_ip": source,
                    "dest_ip": hit["dest"],
                    "window_start": start,
                    "window_end": end,
                    "event_count": hit["count"],
                    "detection_type": check,
                    "raw_logs": hit["evidence"],
                    "detection_confidence": "Signature match"
                    if check in SIGNATURE_IDS
                    else "Behaviour match",
                    "dynamic_context": {},
                    "preset_verdict": "TRUE POSITIVE" if proven else "UNKNOWN",
                    "web_request": web,
                    **({"severity": hit["severity"]} if "severity" in hit else {}),
                    **({"malware_families": sorted(hit["families"])} if hit.get("families") else {}),
                }
            )
        return out


# id: (label, severity, MITRE technique, what it means, what to do)
ENGINE_CHECKS = {
    "malware_beacon": (
        "Confirmed Malware Signature",
        "critical",
        "T1071",
        "Traffic matched a known malware pattern.",
        "Isolate the host and investigate it.",
    ),
    "ssh_brute_force": (
        "SSH Brute Force (Failed Authentication)",
        "high",
        "T1110.001",
        "One source kept failing to log in over SSH.",
        "Block the source and require keys or MFA.",
    ),
    "login_brute_force": (
        "Repeated failed logins",
        "high",
        "T1110.001",
        "One source kept failing to log in.",
        "Ask whether the user is locked out, then block the source if nobody recognises it.",
    ),
    "distributed_ssh_attack": (
        "Distributed SSH Attack (Multi-Source)",
        "high",
        "T1110.003",
        "Several sources failed against one target.",
        "Require keys or MFA on the target.",
    ),
    "privilege_escalation": (
        "Privilege Escalation (sudo/group change)",
        "medium",
        "T1548",
        "Higher privileges were used or granted.",
        "Confirm the user was meant to do this.",
    ),
    "port_scan": (
        "Port Scan (Multi-Port Probe)",
        "medium",
        "T1046",
        "One source probed many ports.",
        "Check which ports answered and close unneeded ones.",
    ),
    "host_sweep": (
        "One port tried on many computers",
        "high",
        "T1046",
        "One source tried the same remote-access or file-sharing port on many computers, as worms do.",
        "Isolate the source unless it is a scanner or management server you run.",
    ),
    "data_exfiltration": (
        "Data Exfiltration (Large Outbound Volume)",
        "high",
        "T1048",
        "A large amount of data left one host.",
        "Identify the destination and the data.",
    ),
    "dns_anomaly": (
        "DNS Anomaly (NXDOMAIN / SERVFAIL)",
        "medium",
        "T1071.004",
        "Many DNS lookups failed.",
        "Look at the names asked for and the process asking.",
    ),
    "http_error": (
        "HTTP Error (4xx/5xx Response)",
        "low",
        "T1595",
        "Many web requests returned errors.",
        "Check whether paths are being guessed.",
    ),
    "generic_error": (
        "Generic Error / Failure",
        "low",
        "",
        "Repeated errors were logged.",
        "Read the evidence lines.",
    ),
}
# In these the alert's source is the one attacking, so the victim is the other side.
INBOUND = {
    "ssh_brute_force",
    "login_brute_force",
    "distributed_ssh_attack",
    "compromised_login",
    "password_spray",
    "port_scan",
    "host_sweep",
    "http_error",
    "sql_injection",
    "path_traversal",
    "xss",
    "log4shell",
}
POWERFUL_SUDO = re.compile(
    r"(?:^|/)(?:ba|z|da|k)?sh\b|\bsu\b|/etc/(?:shadow|sudoers)|\b(?:visudo|useradd|usermod|passwd|chattr|insmod)\b"
)


def _is_ip(value):
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def _parties(alert):
    """(victim, attacker) as the evidence shows them. Unknown fields are left out."""
    ctx, logs = alert.get("dynamic_context") or {}, alert.get("raw_logs") or []
    source, dest = alert.get("source_ip"), alert.get("dest_ip")
    if alert.get("detection_type") in INBOUND or alert.get("web_request"):
        # Windows puts the caller's workstation in hostname; syslog puts the machine that logged it.
        hosts = sorted(
            {
                str(r.get("computer") or r["hostname"])
                for r in logs
                if r.get("computer")
                or (r.get("hostname") and r.get("service") in ("ssh", "su", "syslog"))
            }
        )
        users = sorted({str(r["username"]) for r in logs if r.get("username")})
        victim = {
            "ip": dest if _is_ip(dest) else None,
            "host": ", ".join(hosts),
            "user": ", ".join(users[:5])
            + (f" and {len(users) - 5} more" if len(users) > 5 else ""),
        }
        attacker = {"ip": source if _is_ip(source) else None}
    else:
        victim = {
            "ip": source if _is_ip(source) else None,
            "mac": ctx.get("MAC Address"),
            "host": ctx.get("Host Name")
            or ", ".join(sorted({str(r["computer"]) for r in logs if r.get("computer")})),
            "user": ctx.get("Windows User Account") or ctx.get("Machine Account"),
            "name": ctx.get("Full Name"),
        }
        attacker = {
            "ip": dest
            if alert.get("detection_type") in ("data_exfiltration", "regular_checkins", "malware_beacon", "unanswered_calls", "powershell_download") and _is_ip(dest)
            else None
        }
    return tuple({k: v for k, v in side.items() if v} for side in (victim, attacker))


def describe(alert):
    """Attach label, severity, technique, a plain summary and who is who to any alert."""
    kind = alert.get("detection_type", "generic_error")
    known = CHECKS.get(kind) or ENGINE_CHECKS.get(kind)
    label, severity, mitre, meaning, action = known or alert.pop("rule_info", None) or ENGINE_CHECKS["generic_error"]
    if known:
        alert["detection_label"] = label
    logs = alert.get("raw_logs") or []
    if (
        kind == "privilege_escalation"
        and logs
        and all(
            r.get("service") == "sudo"
            and not POWERFUL_SUDO.search(str(r.get("command", "")))
            for r in logs
        )
    ):
        severity, meaning = "low", "Someone ran ordinary commands with sudo."
    if alert.get("malware_families"):
        meaning = f"This matches the way {' and '.join(alert['malware_families'])} malware behaves."
    if alert.pop("not_ssh", False):
        alert["detection_label"] = "Login failures from several sources"
        meaning = "Several sources failed to log in to one target."
        action = "Require multi-factor login on the target and rate limit by account."
    victim, attacker = _parties(alert)
    alert.update(
        severity=alert.get("severity") or severity,
        mitre=mitre,
        meaning=meaning,
        action=action,
        victim=victim,
        attacker=attacker,
        # The only address "mark safe" may tag. None when the alert accuses no address.
        tag_ip=attacker.get("ip"),
        time_known=not alert["window_start"].startswith("1970-01-01T00:00:00"),
    )


SEVERITY_ORDER = ("critical", "high", "medium", "low")


def group_incidents(alerts):
    """Join alerts that tell one story: the same source, or a victim that went on to act itself.

    Every alert gets an "incident" number. Needs describe() to have run.
    """
    parent = list(range(len(alerts)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    first_from = {}  # source -> first alert it raised
    for i, alert in enumerate(alerts):
        parent[root(i)] = root(first_from.setdefault(alert["source_ip"], i))
    for i, alert in enumerate(alerts):
        victim = alert["victim"].get("ip")
        if victim in first_from:
            parent[root(i)] = root(first_from[victim])

    groups = collections.OrderedDict()
    for i in range(len(alerts)):
        groups.setdefault(root(i), []).append(i)

    def rank(i):
        return SEVERITY_ORDER.index(alerts[i]["severity"])

    incidents = []
    for members in groups.values():
        timed = sorted((alerts[i]["window_start"], i) for i in members if alerts[i]["time_known"])
        steps = [alerts[i].get("detection_label") or alerts[i]["detection_type"] for _, i in timed] + [
            alerts[i].get("detection_label") or alerts[i]["detection_type"] for i in members if not alerts[i]["time_known"]
        ]
        worst = min(members, key=rank)
        seen = collections.Counter(
            a for i in members for a in {alerts[i]["source_ip"], alerts[i].get("dest_ip")} if a
        )
        incidents.append(
            {
                "severity": alerts[worst]["severity"],
                "title": alerts[worst].get("detection_label") or alerts[worst]["detection_type"],
                "address": max(seen, key=lambda a: (seen[a], a == alerts[worst]["source_ip"])),
                "steps": list(dict.fromkeys(steps)),
                "alert_count": len(members),
                "start": timed[0][0] if timed else None,
                "end": max(alerts[i]["window_end"] for _, i in timed) if timed else None,
                "members": members,
            }
        )
    incidents.sort(key=lambda x: (SEVERITY_ORDER.index(x["severity"]), -x["alert_count"]))
    for number, incident in enumerate(incidents, 1):
        incident["id"] = number
        for i in incident.pop("members"):
            alerts[i]["incident"] = number
    return incidents


def check_catalogue():
    return [
        {"id": k, "name": c[0], "severity": c[1], "mitre": c[2], "meaning": c[3]}
        for k, c in {**CHECKS, **ENGINE_CHECKS}.items()
    ]

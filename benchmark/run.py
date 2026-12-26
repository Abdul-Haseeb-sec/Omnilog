#!/usr/bin/env python3
"""Score OmniLog on public labelled traffic that was not used to build it.

    python benchmark/run.py            # downloads about 135 MB of Zeek logs once, then scores them

The sessions come from the Stratosphere Laboratory (CTU Prague). Each is one computer that is
either running known malware or being used normally. See benchmark/README.md for how they were picked.
"""
import argparse
import collections
import concurrent.futures
import csv
import hashlib
import ipaddress
import json
import logging
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LEVELS = ["critical", "high", "medium", "low"]


def fetch(item, cache):
    """Download one log, or reuse it. The checksum keeps results comparable between machines."""
    path = os.path.join(cache, item["file"])
    if not os.path.exists(path):
        with urllib.request.urlopen(item["url"], timeout=120) as reply:
            data = reply.read()
        with open(path + ".part", "wb") as handle:
            handle.write(data)
        os.replace(path + ".part", path)
    with open(path, "rb") as handle:
        if hashlib.sha256(handle.read()).hexdigest() != item["sha256"]:
            raise SystemExit(f"{path} does not match its checksum. Delete it and run again.")
    return path


def busiest_local_host(path):
    """The computer under test, for sessions whose notes do not name it."""
    counts = collections.Counter()
    with open(path, encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            cells = line.split("\t")
            if len(cells) > 4 and not line.startswith("#"):
                counts[cells[2]] += 1
    for host, _ in counts.most_common():
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            continue
        if address.version == 4 and address.is_private and not address.is_unspecified:
            return host
    return None


def score(job):
    session, paths, engine_root = job
    sys.path.insert(0, os.path.join(engine_root, "validation"))
    logging.disable(logging.CRITICAL)
    import extra_detectors
    import test_harness as engine

    host = session.get("host") or busiest_local_host(paths[0])
    found = {}
    for path in paths:
        for alert in engine.evaluate_rules(engine.parse_log(path)):
            extra_detectors.describe(alert)
            if alert["source_ip"] == host:
                kind, level = alert["detection_type"], alert["severity"]
                if kind not in found or LEVELS.index(level) < LEVELS.index(found[kind]):
                    found[kind] = level
    return {**{k: session[k] for k in ("name", "malware", "label")}, "host": host, "found": found}


def summarise(rows):
    out = {}
    for label in ("malware", "normal"):
        group = [r for r in rows if r["label"] == label]
        out[label] = {"sessions": len(group)}
        for name, levels in (("medium_or_higher", LEVELS[:3]), ("any_alert", LEVELS)):
            out[label][name] = sum(any(v in levels for v in r["found"].values()) for r in group)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", default=os.path.join(HERE, "data"), help="where downloaded logs are kept")
    parser.add_argument("--engine", default=os.path.dirname(HERE), help="OmniLog folder to score")
    parser.add_argument("--set", choices=["final", "practice"], default="final",
                        help="practice sessions were used to improve the rules, so only 'final' is a fair score")
    parser.add_argument("--csv", help="also write one row per session here")
    args = parser.parse_args()
    os.makedirs(args.cache, exist_ok=True)
    with open(os.path.join(HERE, "sessions.json"), encoding="utf-8") as handle:
        sessions = [s for s in json.load(handle) if s["set"] == args.set]

    with concurrent.futures.ThreadPoolExecutor(4) as pool:  # gentle on a free university server
        paths = list(pool.map(lambda s: [fetch(f, args.cache) for f in s["files"]], sessions))
    jobs = [(s, p, os.path.abspath(args.engine)) for s, p in zip(sessions, paths)]
    with concurrent.futures.ProcessPoolExecutor(max(1, min(4, (os.cpu_count() or 2) - 1))) as pool:
        rows = list(pool.map(score, jobs))

    for r in rows:
        found = ", ".join(f"{k} ({v})" for k, v in sorted(r["found"].items(), key=lambda x: LEVELS.index(x[1])))
        print(f"{r['label']:8} {r['name']:32} {r['malware'][:24]:25} {found or '-'}")
    totals = summarise(rows)
    print()
    for label, text in (("malware", "Infected computers flagged"), ("normal", "Normal computers flagged by mistake")):
        t = totals[label]
        print(f"{text}: {t['medium_or_higher']}/{t['sessions']} at Medium or higher, {t['any_alert']}/{t['sessions']} at any level")
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(["session", "label", "malware", "alerts"])
            for r in rows:
                writer.writerow([r["name"], r["label"], r["malware"], "; ".join(f"{k}:{v}" for k, v in sorted(r["found"].items()))])


if __name__ == "__main__":
    main()

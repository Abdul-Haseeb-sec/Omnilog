"""How an infection arrived, and when. Found missing on a public training capture."""
import dpkt
from test_accuracy import raw_capture

import api_server
import extra_detectors
import test_harness as engine

T0 = 1766484000
PC, SITE, CONTROL = "10.0.0.5", "203.0.113.20", "198.51.100.7"
POWERSHELL = b"Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26100.1"
BROWSER = b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0.0.0"
PUSH = dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH


def get(when, path, agent, server=SITE):
    return (T0 + when, (PC, 50000 + when), (server, 80), b"GET %s HTTP/1.1\r\nHost: files.example\r\nUser-Agent: %s\r\n\r\n" % (path, agent), PUSH)


def analyse(tmp_path, packets):
    source, extracted = tmp_path / "c.pcap", tmp_path / "c.jsonl"
    source.write_bytes(raw_capture(packets))
    api_server.extract_pcap_to_jsonl(str(source), str(extracted))
    alerts = engine.evaluate_rules(engine.parse_log(str(extracted)), threshold=5)
    for a in alerts:
        extra_detectors.describe(a)
    return {a["detection_type"]: a for a in alerts}


def test_powershell_download_is_reported_with_what_followed(tmp_path):
    found = analyse(tmp_path, [
        get(1, b"/", POWERSHELL), get(9, b"/video.mp4", b"Mozilla/5.0"), get(12, b"/news", BROWSER, "203.0.113.99"),
    ])
    alert = found["powershell_download"]
    assert (alert["severity"], alert["event_count"], alert["attacker"]["ip"], alert["victim"]["ip"]) == ("medium", 2, SITE, PC)
    assert alert["raw_logs"][0]["http_host"] == "files.example"
    assert "video.mp4" in alert["raw_logs"][1]["uri"]


def test_browsing_and_internal_scripts_are_quiet(tmp_path):
    found = analyse(tmp_path, [
        get(1, b"/", BROWSER), get(2, b"/docs/PowerShell/7", BROWSER), get(3, b"/inventory", POWERSHELL, "10.0.0.9"),
    ])
    assert "powershell_download" not in found


def test_infection_time_is_the_first_malware_traffic():
    lookups = [{"ts": T0 + i, "id.orig_h": PC, "id.resp_h": "10.0.0.1", "query": f"x{i}.example", "rcode_name": "NXDOMAIN"} for i in range(20)]
    beacon = {"ts": T0 + 3600, "id.orig_h": PC, "id.resp_h": CONTROL, "id.resp_p": 443, "pcap_event": "malware_beacon",
              "malware_name": "NetSupport RAT", "malware_confidence": "Signature Match"}
    alerts = engine.evaluate_rules(iter([*lookups, beacon]), threshold=5)
    assert {a["detection_type"] for a in alerts} >= {"dns_anomaly", "malware_beacon"}
    assert all("at approximately 11:00 UTC" in a["dynamic_context"]["Executive Summary"] for a in alerts)


def test_automatic_windows_lookups_are_not_an_anomaly():
    names = ("wpad.corp.example", "_ldap._tcp.DC1.corp.example")
    records = [{"ts": T0 + i * 60, "id.orig_h": PC, "id.resp_h": "10.0.0.1", "query": names[i % 2], "rcode_name": "NXDOMAIN"} for i in range(80)]
    assert engine.evaluate_rules(iter(records), threshold=5) == []

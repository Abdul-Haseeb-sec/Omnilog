"""Rules carry their own samples, and related alerts become one incident."""
import glob
import os

import pytest
import yaml

import extra_detectors
import test_harness as engine

RULES = sorted(glob.glob(os.path.join(engine.HARNESS_DIR, "detections", "*.yml")))
SAMPLES = []
for path in RULES:
    with open(path, encoding="utf-8") as handle:
        for doc in yaml.safe_load_all(handle):
            for kind in ("match", "ignore"):
                for sample in (doc.get("tests") or {}).get(kind, []):
                    SAMPLES.append(pytest.param(doc, sample, kind == "match", id=f"{os.path.basename(path)}-{kind}"))


@pytest.mark.parametrize("doc,sample,expected", SAMPLES)
def test_rule_samples(doc, sample, expected):
    times = int(doc.get("correlation", {}).get("condition", {}).get("gte", 5))
    records = [{"ts": 1766484000 + i, "id.orig_h": "203.0.113.5", **sample} for i in range(times)]
    alerts = described(records)
    assert (doc["title"] in {a.get("detection_label") for a in alerts}) is expected


def described(records):
    alerts = engine.evaluate_rules(iter(records))
    for alert in alerts:
        extra_detectors.describe(alert)
    return alerts


def test_an_added_rule_brings_its_own_wording():
    alert = described([{"ts": 1766484000, "id.orig_h": "203.0.113.5", "uri": "/c99.php", "status_code": 200}])[0]
    assert (alert["severity"], alert["mitre"]) == ("high", "T1505.003")
    assert "web shell" in alert["meaning"] and "web server" in alert["action"]


def login(i, source, dest, ok=False):
    return {"ts": 1766484000 + i, "id.orig_h": source, "id.resp_h": dest, "auth_success": ok, "username": "root", "service": "ssh"}


def test_break_in_and_what_the_victim_did_next_are_one_incident():
    records = [login(i, "203.0.113.5", "10.0.0.2") for i in range(8)] + [login(9, "203.0.113.5", "10.0.0.2", True)]
    records += [{"ts": 1766484100 + i, "id.orig_h": "10.0.0.2", "id.resp_h": f"10.0.1.{i}", "id.resp_p": 445, "conn_state": "S0"}
                for i in range(30)]
    records += [login(500 + i, "198.51.100.9", "10.0.0.77") for i in range(8)]  # somebody else
    alerts = described(records)
    incidents = extra_detectors.group_incidents(alerts)
    assert len(incidents) == 2
    assert incidents[0]["severity"] == "critical" and incidents[0]["address"] in ("10.0.0.2", "203.0.113.5")
    assert incidents[0]["steps"][-1] == "One port tried on many computers"
    assert sum(i["alert_count"] for i in incidents) == len(alerts)
    assert {a["incident"] for a in alerts} == {1, 2}


def test_no_alerts_no_incidents():
    assert extra_detectors.group_incidents([]) == []

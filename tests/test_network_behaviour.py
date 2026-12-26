"""Lessons from public malware and ordinary-use sessions (see benchmark/)."""
import json

import dpkt
import pytest
from test_accuracy import capture_kinds, raw_capture, run

import extra_detectors
import test_harness as engine

T0 = 1766484000


def conn(i, dest, port=443, state="S0", source="10.0.0.5", **extra):
    return {"ts": T0 + i, "id.orig_h": source, "id.resp_h": dest, "id.resp_p": port, "proto": "tcp", "conn_state": state, **extra}


def found(records):
    alerts = engine.evaluate_rules(iter(records))
    for a in alerts:
        extra_detectors.describe(a)
    return {a["detection_type"]: a for a in alerts}


def test_calling_a_dead_server_is_reported_with_the_full_count():
    alert = found(conn(i * 7 % 5000, "203.0.113.9") for i in range(400))["unanswered_calls"]
    assert (alert["severity"], alert["event_count"], alert["dest_ip"]) == ("medium", 400, "203.0.113.9")
    assert alert["victim"]["ip"] == "10.0.0.5" and alert["tag_ip"] == "203.0.113.9"


@pytest.mark.parametrize(
    "records",
    [
        [conn(i * 7 % 5000, "203.0.113.9") for i in range(100)],
        [conn(i * 7 % 5000, "203.0.113.9", state="SF" if i % 2 else "S0") for i in range(900)],
        [conn(i * 7 % 5000, "10.0.0.77") for i in range(900)],
        [conn(i * 7 % 5000, "203.0.113.9", proto="udp") for i in range(900)],
    ],
    ids=["a short outage", "a flaky server that often answers", "inside the network", "UDP"],
)
def test_ordinary_failures_are_not_dead_servers(records):
    assert "unanswered_calls" not in found(records)


def test_rotating_between_a_few_servers():
    records = [conn(i, f"203.0.113.{i % 4}", state="SF") for i in range(2000)]
    alert = found(records)["server_rotation"]
    assert alert["dest_ip"] == "4 addresses" and alert["event_count"] == 2000


@pytest.mark.parametrize(
    "records",
    [
        [conn(i, f"203.0.{i % 100}.7", state="SF") for i in range(5000)],
        [conn(i, "203.0.113.9", state="SF") for i in range(5000)],
        [conn(i, f"203.0.113.{i % 3}", state="SF") for i in range(1200)]
        + [conn(i, f"198.51.{i % 200}.7", state="SF") for i in range(3000)],
    ],
    ids=["browsing many sites", "one busy service", "a few favourites among much else"],
)
def test_ordinary_browsing_is_not_rotation(records):
    assert "server_rotation" not in found(records)


@pytest.mark.parametrize("answers,expected", [(False, True), (True, False)])
def test_unanswered_calls_in_a_capture(tmp_path, answers, expected):
    packets = [(T0 - 2, ("10.0.0.5", 40000), ("198.51.100.1", 443), b"", dpkt.tcp.TH_SYN),
               (T0 - 1, ("198.51.100.1", 443), ("10.0.0.5", 40000), b"", dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)]
    for i in range(320):
        client, server = ("10.0.0.5", 41000 + i), ("203.0.113.9", 443)
        packets.append((T0 + i, client, server, b"", dpkt.tcp.TH_SYN))
        if answers:
            packets.append((T0 + i + 0.1, server, client, b"", dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK))
    assert ("unanswered_calls" in capture_kinds(tmp_path, raw_capture(packets))) is expected


@pytest.mark.parametrize("state,hosts,expected", [("REJ", 11, True), ("SF", 11, False), ("REJ", 6, False)])
def test_failed_sweep_of_a_small_network(state, hosts, expected):
    alerts = found(conn(i, f"10.0.0.{i + 20}", 445, state) for i in range(hosts))
    assert ("host_sweep" in alerts) is expected
    if expected:
        assert alerts["host_sweep"]["severity"] == "medium"


def lookups(names, rcode="NOERROR"):
    return [{"ts": T0 + i, "id.orig_h": "10.0.0.5", "service": "dns", "rcode_name": rcode, "query": n} for i, n in enumerate(names)]


def test_cloud_load_balancer_names_are_not_a_tunnel():
    names = [f"shield-normandy-elb-prod-20990{i:05d}.us-west-2.elb.amazonaws.com" for i in range(60)]
    assert found(lookups(names)) == {}


@pytest.mark.parametrize("count,severity", [(12, "low"), (80, "medium")])
def test_a_few_mistyped_names_are_low_and_many_different_ones_are_not(count, severity):
    assert found(lookups([f"x{i}q.example{i}.com" for i in range(count)], "NXDOMAIN"))["dns_anomaly"]["severity"] == severity


@pytest.mark.parametrize("value,expected", [
    ("javascript:void(0)", False), ("javascript:menuOpen();", False),
    ("javascript:alert(1)", True), ("javascript:document.location='//x'", True),
])
def test_click_trackers_are_not_script_injection(tmp_path, value, expected):
    line = json.dumps({"ts": T0, "id.orig_h": "10.0.0.5", "uri": f"/hit?link={value}", "service": "http"})
    assert ("xss" in {a["detection_type"] for a in run(tmp_path, "h.json", line)[1]}) is expected


@pytest.mark.parametrize("source,dest,severity", [("10.0.0.5", "203.0.113.9", "low"), ("203.0.113.9", "10.0.0.5", "medium")])
def test_script_sent_to_an_outside_site_is_low(source, dest, severity):
    record = {"ts": T0, "id.orig_h": source, "id.resp_h": dest, "uri": "/?q=<script>x</script>", "service": "http"}
    assert found([record])["xss"]["severity"] == severity

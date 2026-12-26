"""Regression tests: stuck lock, SSH on unusual ports, upload limit, deleting reports."""
import json
import os
import subprocess
import sys
import threading

import dpkt
import pytest
from test_accuracy import capture_kinds, raw_capture

import api_server

SYN, ACK = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(api_server, "API_KEY", None)
    monkeypatch.setattr(api_server, "REPORTS_DIR", str(tmp_path))
    return api_server.app.test_client()


def test_lock_left_by_a_killed_server_does_not_block(tmp_path):
    target = str(tmp_path / "x.json")
    code = f"import os, api_server; api_server.FileLock({target!r}).__enter__(); os._exit(1)"
    root = os.path.dirname(os.path.abspath(api_server.__file__))
    subprocess.run([sys.executable, "-c", code], cwd=root, check=False)
    assert os.path.exists(target + ".lock")
    with api_server.FileLock(target, timeout=1):
        pass


def test_lock_lets_one_writer_in_at_a_time(tmp_path):
    target, inside, most = str(tmp_path / "x.json"), [], []

    def work():
        for _ in range(20):
            with api_server.FileLock(target):
                inside.append(1)
                most.append(len(inside))
                inside.pop()

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(most) == 80 and max(most) == 1


def test_a_held_lock_times_out(tmp_path):
    target = str(tmp_path / "x.json")
    with api_server.FileLock(target), pytest.raises(TimeoutError), api_server.FileLock(target, timeout=0.1):
        pass


def sessions(times, port, banner):
    packets = []
    for i, t in enumerate(times):
        client, server = ("10.0.0.9", 50000 + i), ("10.0.0.2", port)
        packets.append((1766484000 + t, client, server, b"", SYN))
        packets.append((1766484000 + t + 0.1, server, client, banner, ACK))
        packets.append((1766484000 + t + 0.2, server, client, banner, ACK))  # sent again
    return raw_capture(packets)


@pytest.mark.parametrize(
    "times,port,banner,expected",
    [
        (range(0, 72, 6), 2222, b"SSH-2.0-OpenSSH_9.6\r\n", True),
        (range(0, 72, 6), 2222, b"220 mail ready\r\n", False),
        (range(0, 9 * 1800, 1800), 2222, b"SSH-2.0-OpenSSH_9.6\r\n", False),
    ],
    ids=["fast SSH on 2222", "not SSH", "a few sessions over a day"],
)
def test_ssh_is_recognised_on_any_port(tmp_path, times, port, banner, expected):
    assert ("ssh_brute_force" in capture_kinds(tmp_path, sessions(times, port, banner))) is expected


def test_dashboard_can_ask_for_the_upload_limit(client, monkeypatch):
    monkeypatch.setattr(api_server, "MAX_UPLOAD_MB", 900)
    assert client.get("/health").get_json()["max_upload_mb"] == 900


def test_deleting_a_report(client, tmp_path):
    (tmp_path / "abc.json").write_text(json.dumps({"alerts": []}))
    assert client.delete("/reports/abc").status_code == 200
    assert client.get("/reports").get_json() == []
    assert client.delete("/reports/abc").status_code == 404


def test_deleting_a_report_needs_the_key_and_stays_in_its_folder(client, monkeypatch, tmp_path):
    outside = tmp_path.parent / "keep.json"
    outside.write_text("{}")
    client.delete("/reports/..%2Fkeep")
    assert outside.exists()
    monkeypatch.setattr(api_server, "API_KEY", "k")
    assert client.delete("/reports/abc").status_code == 401


def test_old_reports_are_removed_only_when_asked(monkeypatch, tmp_path):
    monkeypatch.setattr(api_server, "REPORTS_DIR", str(tmp_path))
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    old.write_text("{}")
    new.write_text("{}")
    os.utime(old, (1, 1))
    api_server.prune_reports()
    assert old.exists()
    monkeypatch.setattr(api_server, "REPORT_RETENTION_DAYS", 30)
    api_server.prune_reports()
    assert not old.exists() and new.exists()

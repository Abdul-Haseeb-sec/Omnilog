"""The public demo must never keep, or show anyone, what a visitor uploads."""
import io
import json
import os

import pytest

import api_server

LOG = "\n".join(f"Dec 23 10:00:{i} web01 sshd[{i}]: Failed password for root from 203.0.113.9 port 40{i} ssh2" for i in range(10, 40))


@pytest.fixture
def demo(monkeypatch, tmp_path):
    monkeypatch.setattr(api_server, "API_KEY", None)
    monkeypatch.setattr(api_server, "PUBLIC_DEMO", True)
    monkeypatch.setattr(api_server, "REPORTS_DIR", str(tmp_path))
    monkeypatch.setattr(api_server, "INTEL_FILE", str(tmp_path / "threat_intel.json"))
    api_server.upload_rates.clear()
    return api_server.app.test_client()


def test_a_file_is_analysed_but_not_kept(demo, tmp_path):
    reply = demo.post("/upload", data={"file": (io.BytesIO(LOG.encode()), "auth.log")})
    assert [a["detection_type"] for a in reply.get_json()["alerts"]] == ["ssh_brute_force"]
    assert os.listdir(tmp_path) == []
    assert demo.get("/reports").get_json() == []


def test_saved_reports_and_tags_cannot_be_read_or_changed(demo, tmp_path):
    (tmp_path / "abc.json").write_text(json.dumps({"alerts": []}))
    (tmp_path / "threat_intel.json").write_text(json.dumps({"203.0.113.9": {}}))
    assert demo.get("/reports").get_json() == []
    assert demo.get("/threat_intel").get_json() == {}
    tag = {"ip": "203.0.113.9", "classification": "FALSE POSITIVE"}
    assert demo.get("/reports/abc").status_code == 403
    assert demo.delete("/reports/abc").status_code == 403
    assert demo.post("/mark_intel", json=tag).status_code == 403
    assert demo.delete("/threat_intel/203.0.113.9").status_code == 403


def test_the_dashboard_is_told_it_is_a_demo(demo, monkeypatch):
    assert demo.get("/health").get_json()["demo"] is True
    monkeypatch.setattr(api_server, "PUBLIC_DEMO", False)
    assert demo.get("/health").get_json()["demo"] is False

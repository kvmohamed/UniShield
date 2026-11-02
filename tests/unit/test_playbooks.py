"""Advisory response playbooks: coverage, wording, site overlay, rendering for alerts, API and notifications."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest

from unishield.config import reset_config
from unishield.export.notify import notification_view
from unishield.playbooks import (
    NOTICE, PLAYBOOKS, SitePlaybooks, first_steps, load_site_playbooks, render, reset_site_playbooks,
)
from unishield.schemas.alert import Alert, Severity, ThreatClass

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _alert(threat=ThreatClass.C2_BEACONING, **evidence):
    return Alert(window_start=T0, window_end=T0 + timedelta(seconds=10), threat_class=threat, severity=Severity.HIGH,
                 confidence=0.9, detector_name="beaconing_detector", source_ip="10.0.1.50",
                 destination_ip="198.51.100.42", evidence=evidence)


@pytest.fixture(autouse=True)
def _fresh_overlay():
    reset_site_playbooks()
    yield
    reset_site_playbooks()
    reset_config()


def test_every_threat_class_has_a_complete_playbook():
    assert set(PLAYBOOKS) == set(ThreatClass)
    for threat, pb in PLAYBOOKS.items():
        assert pb.threat_class == threat and pb.title and pb.objective
        for name in ("triage", "containment", "evidence", "escalate_if", "benign_if"):
            assert getattr(pb, name), (threat, name)


def test_playbooks_never_ask_for_active_measures_by_unishield():
    """Steps are for people: no step orders an active measure, and blocking or isolation is always a request
    to the network's owners under their procedure; UniShield is never said to act."""
    for pb in PLAYBOOKS.values():
        for step in pb.triage + pb.containment + pb.evidence + pb.escalate_if + pb.benign_if:
            lowered = step.lower()
            assert "unishield will" not in lowered and "unishield blocks" not in lowered, step
            assert not re.match(r"(scan|probe|ping|traceroute|nmap|connect|block|isolate|shut|disable|hack)\b",
                                lowered), step
            if re.search(r"\b(block|blocking|isolat\w*|sinkhole|rate-limit|lock)\b", lowered):
                assert re.search(r"\b(ask|owners|procedure|do not)\b", lowered), step
    assert "does not execute" in NOTICE


def test_render_fills_in_the_alert():
    rendered = render(ThreatClass.C2_BEACONING, _alert(destination_port=443))
    text = " ".join(rendered["triage"] + rendered["containment"])
    assert "10.0.1.50" in text and "198.51.100.42:443" in text and "{" not in text
    assert rendered["severity"] == "HIGH" and rendered["response_target"] == "start within 1 hour"
    generic = render(ThreatClass.HOST_SCAN)
    assert "<source>" in generic["triage"][0] and "<port>" in generic["triage"][0]
    flood = render(ThreatClass.SYN_FLOOD, _alert(ThreatClass.SYN_FLOOD, target_ip="10.0.1.100").model_copy(
        update={"destination_ip": None}))
    assert "10.0.1.100" in flood["objective"]


def test_site_overlay_adds_steps_contacts_and_targets(tmp_path, monkeypatch):
    path = tmp_path / "pb.yaml"
    path.write_text("contacts: ['SOC on-call: 4411']\nresponse_targets: {HIGH: 'within 30 minutes'}\n"
                    "playbooks:\n  C2_BEACONING:\n    contacts: ['Endpoint team']\n"
                    "    steps: ['Ask for an EDR package from {source}.']\n", encoding="utf-8")
    monkeypatch.setenv("UNISHIELD_PLAYBOOKS_FILE", str(path))
    reset_config()
    rendered = render(ThreatClass.C2_BEACONING, _alert())
    assert rendered["site_steps"] == ["Ask for an EDR package from 10.0.1.50."]
    assert rendered["contacts"] == ["Endpoint team", "SOC on-call: 4411"]
    assert rendered["response_target"] == "within 30 minutes" and rendered["response_targets_from_site"]
    assert render(ThreatClass.PORT_SCAN)["site_steps"] == []
    assert len(rendered["triage"]) == len(PLAYBOOKS[ThreatClass.C2_BEACONING].triage)   # built-ins stay


def test_invalid_or_missing_site_files(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="unknown threat classes"):
        SitePlaybooks(playbooks={"NOT_A_CLASS": {}})
    with pytest.raises(ValueError, match="unknown severities"):
        SitePlaybooks(response_targets={"URGENT": "now"})
    monkeypatch.setenv("UNISHIELD_PLAYBOOKS_FILE", str(tmp_path / "missing.yaml"))
    reset_config()
    with pytest.raises(FileNotFoundError):
        load_site_playbooks()
    monkeypatch.setenv("UNISHIELD_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv("UNISHIELD_PLAYBOOKS_FILE")
    reset_config()
    reset_site_playbooks()
    assert load_site_playbooks() == SitePlaybooks()                   # the default file may be absent


def test_shipped_site_file_is_valid():
    from pathlib import Path

    from unishield.config import load_yaml

    SitePlaybooks(**load_yaml(Path(__file__).resolve().parents[2] / "configs" / "playbooks.yaml"))


def test_first_steps_in_notifications_are_opt_in_and_redacted():
    alert = _alert(destination_port=443)
    assert "first_steps" not in notification_view(alert)
    view = notification_view(alert, ("threat_class", "first_steps"))
    assert view["first_steps"] == first_steps(alert) and len(view["first_steps"]) == 3
    redacted = notification_view(alert, ("first_steps",), redact_ips=True)
    assert not any("10.0.1.50" in s or "198.51.100.42" in s for s in redacted["first_steps"])


def test_playbook_api(api_client, client_as):
    client, _ = api_client
    viewer = client_as("viewer")
    listing = viewer.get("/playbooks").json()
    assert len(listing["playbooks"]) == len(ThreatClass) and listing["notice"] == NOTICE
    assert viewer.get("/playbooks/PORT_SCAN").json()["title"] == "Port scan"
    assert viewer.get("/playbooks/NOPE").status_code == 422
    client.post("/replay/demo", params={"scenario": "port_scan", "seed": 1, "wait": True})
    alert = client.get("/alerts", params={"threat_class": "PORT_SCAN"}).json()[0]
    rendered = viewer.get(f"/alerts/{alert['alert_id']}/playbook").json()
    assert rendered["alert_id"] == alert["alert_id"] and alert["source_ip"] in " ".join(rendered["triage"])
    assert viewer.get("/alerts/US-NOPE/playbook").status_code == 404

"""Recovery keeps new alerts while restoring only missing historical alerts."""

from __future__ import annotations

import importlib.util
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from unishield.schemas.alert import Alert, Severity, ThreatClass
from unishield.storage import AlertRepository

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "merge_alert_backup.py"
SPEC = importlib.util.spec_from_file_location("merge_alert_backup", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def _add(path: Path, alert_id: str, threat_class: ThreatClass, run_id: str) -> None:
    repo = AlertRepository.from_url(f"sqlite:///{path.as_posix()}")
    if not any(run["run_id"] == run_id for run in repo.runs()):
        repo.start_run(run_id, "test", "rules")
    moment = datetime(2026, 1, 1, tzinfo=UTC)
    alert = Alert(
        alert_id=alert_id, window_start=moment, window_end=moment,
        threat_class=threat_class, severity=Severity.HIGH, confidence=1,
        detector_name="test_detector", evidence={"value": alert_id}, run_id=run_id,
    )
    repo.add(alert)
    repo.engine.dispose()


def _ids(path: Path) -> set[str]:
    with sqlite3.connect(path) as db:
        return {row[0] for row in db.execute("SELECT alert_id FROM alerts")}


def test_merge_preserves_live_alert_and_creates_safety_copy(tmp_path):
    source, live, safety = (tmp_path / name for name in ("old.db", "live.db", "safety.db"))
    _add(source, "US-OLD0001", ThreatClass.PORT_SCAN, "old-run")
    _add(source, "US-OLD0002", ThreatClass.PORT_SCAN, "old-run")
    _add(live, "US-NEW0001", ThreatClass.SYN_FLOOD, "new-run")

    preview = MODULE.merge(source, live, {"US-OLD0001", "US-OLD0002"})
    assert preview["missing_ids"] == ["US-OLD0001", "US-OLD0002"]
    assert _ids(live) == {"US-NEW0001"}
    assert not safety.exists()

    result = MODULE.merge(source, live, {"US-OLD0001", "US-OLD0002"}, safety)
    assert result["inserted"] == 2
    assert _ids(safety) == {"US-NEW0001"}
    assert _ids(live) == {"US-OLD0001", "US-OLD0002", "US-NEW0001"}
    with sqlite3.connect(live) as db:
        assert {row[0] for row in db.execute("SELECT run_id FROM runs")} == {"old-run", "new-run"}

    with pytest.raises(ValueError, match="new, separate path"):
        MODULE.merge(source, live, set(), safety)


def test_merge_rejects_unexpected_source_before_writing(tmp_path):
    source, live, safety = (tmp_path / name for name in ("old.db", "live.db", "safety.db"))
    _add(source, "US-OLD0001", ThreatClass.PORT_SCAN, "old-run")
    _add(live, "US-NEW0001", ThreatClass.SYN_FLOOD, "new-run")
    with pytest.raises(ValueError, match="differ from expected"):
        MODULE.merge(source, live, {"US-SOMETHINGELSE"}, safety)
    assert not safety.exists()
    assert _ids(live) == {"US-NEW0001"}

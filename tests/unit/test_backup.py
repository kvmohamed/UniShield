"""Online SQLite backups retain verified copies without changing the live database."""

from __future__ import annotations

import sqlite3

import pytest

from unishield.storage.backup import SQLiteBackupManager


def test_backup_restore_check_and_retention(tmp_path):
    live = tmp_path / "live.db"
    with sqlite3.connect(live) as db:
        db.execute("CREATE TABLE alerts (alert_id TEXT PRIMARY KEY)")
        db.execute("INSERT INTO alerts VALUES ('US-1')")

    manager = SQLiteBackupManager(live, tmp_path / "backups", interval_hours=24, keep=1)
    first = manager.run_if_due()
    assert first["created"] is True
    assert first["alerts"] == 1
    assert manager.run_if_due()["created"] is False

    with sqlite3.connect(live) as db:
        db.execute("INSERT INTO alerts VALUES ('US-2')")
    second = manager.run_if_due(force=True)
    assert second["created"] is True
    assert second["alerts"] == 2
    assert manager.status()["count"] == 1
    assert not (tmp_path / "backups" / first["file"]).exists()
    with sqlite3.connect(tmp_path / "backups" / second["file"]) as restored:
        assert restored.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert [row[0] for row in restored.execute("SELECT alert_id FROM alerts ORDER BY alert_id")] == [
            "US-1", "US-2"]


def test_missing_database_does_not_publish_backup(tmp_path):
    manager = SQLiteBackupManager(tmp_path / "missing.db", tmp_path / "backups")
    with pytest.raises(FileNotFoundError):
        manager.run_if_due()
    assert manager.status()["count"] == 0
    assert manager.status()["last_error"].startswith("FileNotFoundError:")

"""Scheduled, local SQLite backups with a temporary on-disk restore check."""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
import time
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("unishield.storage.backup")


class SQLiteBackupManager:
    def __init__(self, database_path: str | Path, directory: str | Path,
                 interval_hours: int = 24, keep: int = 14):
        self.database_path = Path(database_path).expanduser().resolve()
        self.directory = Path(directory).expanduser().resolve()
        self.interval_seconds = interval_hours * 3600
        self.keep = keep
        self._lock = threading.Lock()
        self.last_result: dict[str, Any] | None = None
        self.last_error: str | None = None

    def _backups(self) -> list[Path]:
        return sorted(self.directory.glob("unishield-*.db"), key=lambda p: p.stat().st_mtime, reverse=True)

    def status(self) -> dict[str, Any]:
        backups = self._backups() if self.directory.is_dir() else []
        return {"enabled": True, "directory": str(self.directory), "count": len(backups),
                "latest": backups[0].name if backups else None, "last_result": self.last_result,
                "last_error": self.last_error}

    def run_if_due(self, *, force: bool = False) -> dict[str, Any]:
        """Take one online backup if the newest copy is old enough; safe to call hourly."""
        with self._lock:
            try:
                self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                os.chmod(self.directory, 0o700)
                existing = self._backups()
                if not force and existing and time.time() - existing[0].stat().st_mtime < self.interval_seconds:
                    return {"created": False, "latest": existing[0].name, "count": len(existing)}
                result = self._create_backup()
                self.last_result = result
                self.last_error = None
                logger.info("SQLite backup verified: %s (%d alerts)", result["file"], result["alerts"])
                return result
            except Exception as exc:
                self.last_error = f"{type(exc).__name__}: {exc}"
                raise

    def _create_backup(self) -> dict[str, Any]:
        if not self.database_path.is_file():
            raise FileNotFoundError(f"SQLite database missing: {self.database_path}")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        filename = f"unishield-{stamp}-{uuid.uuid4().hex[:8]}.db"
        target = self.directory / filename
        temporary = self.directory / f".{filename}.tmp"
        restore_check = self.directory / f".{filename}.restore.tmp"
        try:
            descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(descriptor)
            with closing(sqlite3.connect(self.database_path.as_uri() + "?mode=ro", uri=True)) as source:
                with closing(sqlite3.connect(temporary)) as backup:
                    source.backup(backup)
                    if backup.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                        raise RuntimeError("SQLite backup integrity check failed")
                    alerts = backup.execute("SELECT count(*) FROM alerts").fetchone()[0]
                    descriptor = os.open(restore_check, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    os.close(descriptor)
                    with closing(sqlite3.connect(restore_check)) as restored:
                        backup.backup(restored)
                        if restored.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                            raise RuntimeError("SQLite restore integrity check failed")
                        if restored.execute("SELECT count(*) FROM alerts").fetchone()[0] != alerts:
                            raise RuntimeError("SQLite restore alert count differs from backup")
            os.chmod(temporary, 0o600)
            os.replace(temporary, target)
            for old in self._backups()[self.keep:]:
                old.unlink()
            return {"created": True, "file": filename, "alerts": alerts,
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "count": len(self._backups())}
        finally:
            temporary.unlink(missing_ok=True)
            restore_check.unlink(missing_ok=True)

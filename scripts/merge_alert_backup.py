"""Merge missing alerts from a verified SQLite backup into a live SQLite store.

Dry-run by default. This does not restore users, configuration or suppression
rules, and it refuses backups containing suppressed alerts.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

TABLES = ("runs", "alerts", "alert_feedback")


def _columns(db: sqlite3.Connection, table: str) -> list[str]:
    return [row[1] for row in db.execute(f"PRAGMA table_info({table})")]


def _insert_missing(db: sqlite3.Connection, table: str, columns: list[str], rows: list[tuple]) -> None:
    if not rows:
        return
    names = ", ".join(f'"{name}"' for name in columns)
    placeholders = ", ".join("?" for _ in columns)
    db.executemany(f"INSERT OR IGNORE INTO {table} ({names}) VALUES ({placeholders})", rows)


def merge(source_path: Path, target_path: Path, expected_ids: set[str],
          safety_backup: Path | None = None) -> dict[str, object]:
    source_path, target_path = source_path.resolve(), target_path.resolve()
    if source_path == target_path or not source_path.is_file() or not target_path.is_file():
        raise ValueError("source and target must be different existing SQLite files")
    if safety_backup is not None:
        safety_backup = safety_backup.resolve()
        if safety_backup in (source_path, target_path) or safety_backup.exists():
            raise ValueError("safety backup must be a new, separate path")

    source = sqlite3.connect(source_path.as_uri() + "?mode=ro", uri=True)
    target = sqlite3.connect(target_path)
    try:
        for name, db in (("source", source), ("target", target)):
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError(f"{name} database failed integrity_check")
        schemas = {table: _columns(source, table) for table in TABLES}
        if any(not cols or cols != _columns(target, table) for table, cols in schemas.items()):
            raise ValueError("source and target alert/run schemas differ")

        ids = {row[0] for row in source.execute("SELECT alert_id FROM alerts")}
        if expected_ids and ids != expected_ids:
            raise ValueError(f"backup alert IDs differ from expected IDs: {sorted(ids)}")
        if source.execute("SELECT 1 FROM alerts WHERE suppressed_by IS NOT NULL LIMIT 1").fetchone():
            raise ValueError("backup has suppressed alerts; their rules need separate review")
        existing = {row[0] for row in target.execute("SELECT alert_id FROM alerts")}
        missing = sorted(ids - existing)
        result: dict[str, object] = {"backup_alerts": len(ids), "live_alerts": len(existing),
                                     "missing_ids": missing, "inserted": 0}
        if safety_backup is None:
            return result

        # SQLite's online backup API produces a consistent safety copy even
        # while the API process has the target database open.
        safety = sqlite3.connect(safety_backup)
        try:
            safety_backup.chmod(0o600)
            target.backup(safety)
            if safety.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("new safety backup failed integrity_check")
        finally:
            safety.close()

        run_ids = {row[0] for row in source.execute("SELECT DISTINCT run_id FROM alerts WHERE run_id IS NOT NULL")}
        runs = [row for row in source.execute("SELECT * FROM runs") if row[0] in run_ids]
        alerts = [row for row in source.execute("SELECT * FROM alerts") if row[0] in missing]
        feedback = [row for row in source.execute("SELECT * FROM alert_feedback") if row[0] in missing]
        try:
            target.execute("BEGIN IMMEDIATE")
            _insert_missing(target, "runs", schemas["runs"], runs)
            _insert_missing(target, "alerts", schemas["alerts"], alerts)
            _insert_missing(target, "alert_feedback", schemas["alert_feedback"], feedback)
            target.commit()
        except Exception:
            target.rollback()
            raise
        after = {row[0] for row in target.execute("SELECT alert_id FROM alerts")}
        if not ids <= after:
            raise RuntimeError("merge did not restore every source alert; safety backup is available")
        result.update(inserted=len(after - existing), live_alerts_after=len(after),
                      safety_backup=str(safety_backup))
        return result
    finally:
        source.close()
        target.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="read-only source backup")
    parser.add_argument("--target", required=True, type=Path, help="current SQLite database")
    parser.add_argument("--expect-id", action="append", default=[], help="require exactly these source alert IDs")
    parser.add_argument("--apply", action="store_true", help="insert missing alerts after creating a safety backup")
    parser.add_argument("--safety-backup", type=Path, help="new path for a copy of the live database")
    args = parser.parse_args()
    if args.apply != (args.safety_backup is not None):
        parser.error("--apply requires --safety-backup; omit both for a dry run")
    if args.apply and not args.expect_id:
        parser.error("--apply requires at least one --expect-id")
    print(json.dumps(merge(args.source, args.target, set(args.expect_id), args.safety_backup), indent=2))


if __name__ == "__main__":
    main()

#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || ! -f "$1" ]]; then
  echo "Usage: $0 /path/to/unishield-backup.db" >&2
  exit 2
fi

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
backup_file="$(realpath "$1")"
cd "$repo_dir"

source_count="$(python3 - "$backup_file" <<'PY'
import sqlite3
import sys
from pathlib import Path

db = sqlite3.connect(Path(sys.argv[1]).resolve().as_uri() + "?mode=ro", uri=True)
assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
print(db.execute("SELECT count(*) FROM alerts").fetchone()[0])
db.close()
PY
)"

project="unishield-restore-$(date +%s)-$$"
compose=(docker compose -p "$project" -f docker-compose.yml -f compose.restore-check.yml)
cleanup() {
  "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

"${compose[@]}" config --quiet
cat "$backup_file" | "${compose[@]}" run --rm -T --no-deps api sh -c 'cat > /app/state/unishield.db'
"${compose[@]}" up -d --no-build --wait --wait-timeout 90

python3 - <<'PY'
import json
import urllib.request

with urllib.request.urlopen("http://127.0.0.1:18000/health", timeout=10) as response:
    health = json.load(response)
assert health["database_connected"] is True, health
assert health["components"]["storage"] == "connected", health
print("Restored service health:", health["status"])
PY

restored_count="$("${compose[@]}" exec -T api python - <<'PY'
import sqlite3

db = sqlite3.connect('/app/state/unishield.db')
assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
print(db.execute('SELECT count(*) FROM alerts').fetchone()[0])
db.close()
PY
)"

if [[ "$restored_count" != "$source_count" ]]; then
  echo "Alert count mismatch: backup=$source_count restored=$restored_count" >&2
  exit 1
fi
echo "Separate Compose restore OK; alerts: $restored_count"

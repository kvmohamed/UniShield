#!/usr/bin/env bash
set -Eeuo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$repo_dir"

name=$(sudo docker compose exec -T api python - <<'PY'
from pathlib import Path

backups = sorted(Path('/app/backups').glob('unishield-*.db'), key=lambda p: p.stat().st_mtime)
if not backups:
    raise SystemExit('No scheduled SQLite backup exists yet')
print(backups[-1].name)
PY
)
if [[ ! $name =~ ^unishield-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\.db$ ]]; then
  printf 'Unexpected backup filename: %s\n' "$name" >&2
  exit 1
fi

destination="$HOME/unishield-backups"
install -d -m 700 "$destination"
host_copy=$(mktemp "$destination/restore-check-XXXXXXXX.db")
if ! sudo docker cp "unishield-api:/app/backups/$name" "$host_copy"; then
  rm -f -- "$host_copy"
  exit 1
fi
sudo chown "$(id -u):$(id -g)" "$host_copy"
chmod 600 "$host_copy"

printf 'Checking isolated service restore from %s\n' "$host_copy"
sudo bash "$repo_dir/scripts/verify_compose_restore.sh" "$host_copy"
printf 'Verified host copy kept at %s\n' "$host_copy"

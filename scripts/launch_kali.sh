#!/usr/bin/env bash
set -Eeuo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$repo_dir"

pause_on_error() {
  status=$?
  printf '\nUniShield did not start (exit %s). Check the message above.\n' "$status" >&2
  read -r -p 'Press Enter to close this window...' _ || true
  exit "$status"
}
trap pause_on_error ERR

printf 'Starting UniShield from %s\n' "$repo_dir"
if ! command -v docker >/dev/null 2>&1; then
  printf 'Docker is not installed. See docs/installation.md.\n' >&2
  false
fi
if ! docker compose version >/dev/null 2>&1; then
  printf 'Docker Compose is not available. See docs/installation.md.\n' >&2
  false
fi

sudo -v
if command -v systemctl >/dev/null 2>&1 && ! sudo systemctl is-active --quiet docker; then
  sudo systemctl start docker
fi
sudo docker info --format '{{.ServerVersion}}' >/dev/null
sudo docker compose config --quiet
sudo docker compose build

users=$(sudo docker compose run --rm --no-deps api unishield-admin user list)
if grep -q '^No users\.' <<< "$users"; then
  printf '\nFirst start: create the administrator account.\n'
  sudo docker compose run --rm --no-deps api unishield-admin user create admin --role admin
fi

sudo docker compose up -d --no-build --wait --wait-timeout 180
python3 -c 'import json, urllib.request; h=json.load(urllib.request.urlopen("http://127.0.0.1:8000/health", timeout=8)); assert h["status"] == "healthy", h'

printf '\nUniShield is healthy. Opening the dashboard...\n'
url=http://127.0.0.1:8000/dashboard
if ! command -v xdg-open >/dev/null 2>&1 || ! xdg-open "$url" >/dev/null 2>&1; then
  printf 'Open %s in your browser.\n' "$url"
  read -r -p 'Press Enter to close this window...' _ || true
fi

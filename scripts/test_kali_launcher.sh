#!/usr/bin/env bash
set -Eeuo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
test_dir=$(mktemp -d)
calls="$test_dir/calls"

cat > "$test_dir/docker" <<'EOF'
#!/usr/bin/env bash
[[ "$*" == 'compose version' || "$*" == 'buildx version' ]]
EOF
cat > "$test_dir/sudo" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$UNISHIELD_TEST_CALLS"
if [[ "$*" == 'docker compose run --rm --no-deps api unishield-admin user list' ]]; then
  if [[ "$UNISHIELD_TEST_USERS" == empty ]]; then
    printf 'No users. Create the first administrator.\n'
  else
    printf 'USERNAME ROLE STATE\nadmin admin active\n'
  fi
fi
EOF
cat > "$test_dir/python3" <<'EOF'
#!/usr/bin/env bash
printf 'health check\n' >> "$UNISHIELD_TEST_CALLS"
EOF
cat > "$test_dir/xdg-open" <<'EOF'
#!/usr/bin/env bash
printf 'open %s\n' "$*" >> "$UNISHIELD_TEST_CALLS"
EOF
chmod 755 "$test_dir/docker" "$test_dir/sudo" "$test_dir/python3" "$test_dir/xdg-open"

: > "$calls"
PATH="$test_dir:$PATH" UNISHIELD_TEST_CALLS="$calls" UNISHIELD_TEST_USERS=empty \
  bash "$repo_dir/scripts/launch_kali.sh" > "$test_dir/fresh-output"
grep -q '^docker compose run --rm --no-deps api unishield-admin user create admin --role admin$' "$calls"
grep -q '^docker compose up -d --no-build --wait --wait-timeout 180$' "$calls"
grep -q '^health check$' "$calls"
grep -q '^open http://127.0.0.1:8000/dashboard$' "$calls"

: > "$calls"
PATH="$test_dir:$PATH" UNISHIELD_TEST_CALLS="$calls" UNISHIELD_TEST_USERS=existing \
  bash "$repo_dir/scripts/launch_kali.sh" > "$test_dir/existing-output"
if grep -q 'user create' "$calls"; then
  printf 'Existing account was replaced on repeat launch\n' >&2
  exit 1
fi
grep -q '^docker compose up -d --no-build --wait --wait-timeout 180$' "$calls"
grep -q '^open http://127.0.0.1:8000/dashboard$' "$calls"

mkdir -p "$test_dir/bundle/scripts"
cp "$repo_dir/scripts/launch_kali.sh" "$repo_dir/scripts/kali_prerequisites.sh" "$test_dir/bundle/scripts/"
: > "$test_dir/bundle/unishield-image.tar.gz"
: > "$calls"
PATH="$test_dir:$PATH" UNISHIELD_TEST_CALLS="$calls" UNISHIELD_TEST_USERS=existing \
  bash "$test_dir/bundle/scripts/launch_kali.sh" > "$test_dir/bundle-output"
grep -q '^docker load -i .*unishield-image.tar.gz$' "$calls"
if grep -q '^docker compose build$' "$calls"; then
  printf 'Bundle unexpectedly built instead of loading its image\n' >&2
  exit 1
fi

printf 'Kali launch branches OK\n'

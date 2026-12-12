#!/usr/bin/env bash
set -Eeuo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
# shellcheck source=kali_prerequisites.sh
source "$repo_dir/scripts/kali_prerequisites.sh"

engine=0
compose=0
buildx=0
daemon=0
calls=()

is_kali() { return 0; }
has_docker() { [[ $engine == 1 ]]; }
has_compose() { [[ $compose == 1 ]]; }
has_buildx() { [[ $buildx == 1 ]]; }
docker_daemon_ready() { [[ $daemon == 1 ]]; }
systemctl() { :; }
sudo() {
  calls+=("$*")
  case "$*" in
    'apt-get install -y docker.io docker-compose docker-buildx') engine=1; compose=1; buildx=1 ;;
    'apt-get install -y docker-compose') compose=1 ;;
    'apt-get install -y docker-buildx') buildx=1 ;;
    'systemctl enable --now docker') daemon=1 ;;
  esac
}

ensure_kali_docker
[[ $engine == 1 && $compose == 1 && $buildx == 1 && $daemon == 1 ]]
[[ " ${calls[*]} " == *' apt-get install -y docker.io docker-compose docker-buildx '* ]]
[[ " ${calls[*]} " == *' systemctl enable --now docker '* ]]

calls=()
ensure_kali_docker
[[ " ${calls[*]} " != *' apt-get '* ]]
[[ " ${calls[*]} " != *' systemctl '* ]]

compose=0
calls=()
ensure_kali_docker
[[ " ${calls[*]} " == *' apt-get install -y docker-compose '* ]]
[[ " ${calls[*]} " != *' apt-get install -y docker.io '* ]]

buildx=0
calls=()
ensure_kali_docker
[[ " ${calls[*]} " == *' apt-get install -y docker-buildx '* ]]

engine=0
compose=0
buildx=0
calls=()
is_kali() { return 1; }
if ensure_kali_docker 2>/dev/null; then
  printf 'Expected unsupported-OS failure\n' >&2
  exit 1
fi
[[ " ${calls[*]} " != *' apt-get '* ]]

printf 'Kali prerequisite branches OK\n'

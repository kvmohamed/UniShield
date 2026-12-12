#!/usr/bin/env bash

# Sourced by launch_kali.sh. Keep the package choice specific to Kali: its
# container engine package is docker.io, while docker is a different package.
is_kali() {
  local ID=
  # shellcheck disable=SC1091
  . /etc/os-release
  [[ "$ID" == kali ]]
}

has_docker() {
  command -v docker >/dev/null 2>&1
}

has_compose() {
  docker compose version >/dev/null 2>&1
}

docker_daemon_ready() {
  sudo docker info --format '{{.ServerVersion}}' >/dev/null 2>&1
}

ensure_kali_docker() {
  if ! has_docker || ! has_compose; then
    if ! is_kali; then
      printf 'Docker Engine and Compose are required. Automatic package installation is supported on Kali only.\n' >&2
      return 1
    fi
    printf 'Installing missing Docker components from the Kali package repository...\n'
    sudo -v
    sudo apt-get update
    if ! has_docker; then
      sudo apt-get install -y docker.io docker-compose
    else
      sudo apt-get install -y docker-compose
    fi
  fi

  if ! has_docker || ! has_compose; then
    printf 'Docker Engine or Compose is still unavailable after setup.\n' >&2
    return 1
  fi

  sudo -v
  if ! docker_daemon_ready; then
    if ! command -v systemctl >/dev/null 2>&1; then
      printf 'Docker is installed but its daemon is unavailable, and systemctl is missing.\n' >&2
      return 1
    fi
    sudo systemctl enable --now docker
  fi
  if ! docker_daemon_ready; then
    printf 'Docker daemon is unavailable after starting the service.\n' >&2
    return 1
  fi
}

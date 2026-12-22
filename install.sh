#!/usr/bin/env bash
# Pulsr installer
#   curl -fsSL https://raw.githubusercontent.com/jauwkoost/pulsr/main/install.sh | sudo bash
set -euo pipefail

main() {
  local repo="${PULSR_REPO:-https://github.com/jauwkoost/pulsr.git}" dir="${PULSR_DIR:-/opt/pulsr}" lang="" yes="" args=("$@") a i
  for ((i = 0; i < ${#args[@]}; i++)); do
    a="${args[$i]}"
    [ "$a" = --lang ] && lang="${args[$((i + 1))]:-}"
    [ "$a" = --yes ] && yes=1
  done

  # with "curl | bash" the script itself is on stdin, so read the answers from the terminal
  if [ -t 0 ]; then exec 3<&0; elif { exec 3</dev/tty; } 2>/dev/null; then :; else exec 3</dev/null; fi

  if [ "$lang" != en ] && [ "$lang" != nl ]; then
    lang=en
    if [ -z "$yes" ]; then
      printf '\n  \033[1mPulsr\033[0m\n\n  Which language? / Welke taal?\n    1) English\n    2) Nederlands\n  [1]: '
      read -r a <&3 || a=""
      case "$a" in 2 | nl | NL | n* | N*) lang=nl ;; esac
    fi
    args+=(--lang "$lang")
  fi
  t() { if [ "$lang" = nl ]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi; }
  die() { printf '\033[31m✗ %s\033[0m\n' "$(t "$1" "$2")" >&2; exit 1; }

  [ "$(uname -s)" = Linux ] || die "Pulsr runs on Linux servers." "Pulsr draait op Linux-servers."
  [ "$(id -u)" = 0 ] || die "Run this as root: add sudo before bash." "Voer dit uit als root: zet sudo voor bash."

  local need=()
  command -v git >/dev/null || need+=(git)
  command -v curl >/dev/null || need+=(curl)
  if [ ${#need[@]} -gt 0 ]; then
    t "› installing ${need[*]}" "› ${need[*]} installeren"
    if command -v apt-get >/dev/null; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}" ca-certificates >/dev/null
    elif command -v dnf >/dev/null; then dnf install -y -q "${need[@]}"
    elif command -v yum >/dev/null; then yum install -y -q "${need[@]}"
    elif command -v zypper >/dev/null; then zypper -nq install "${need[@]}"
    elif command -v pacman >/dev/null; then pacman -Sy --noconfirm "${need[@]}"
    elif command -v apk >/dev/null; then apk add --quiet "${need[@]}"
    else die "Install ${need[*]} first." "Installeer eerst ${need[*]}."; fi
  fi

  if ! command -v docker >/dev/null; then
    t "Pulsr runs in Docker, which is not on this server yet." "Pulsr draait in Docker, en dat staat nog niet op deze server."
    a=y
    if [ -z "$yes" ]; then
      printf '  %s [Y/n]: ' "$(t "Install Docker now (official script from get.docker.com)?" "Docker nu installeren (officieel script van get.docker.com)?")"
      read -r a <&3 || a=""
    fi
    case "$a" in n* | N*) die "Install Docker first and run this again." "Installeer eerst Docker en voer dit opnieuw uit." ;; esac
    curl -fsSL https://get.docker.com | sh
  fi
  docker info >/dev/null 2>&1 || { command -v systemctl >/dev/null && systemctl enable --now docker >/dev/null 2>&1 || true; }
  docker info >/dev/null 2>&1 || die "Docker is installed but not running." "Docker is geïnstalleerd, maar draait niet."
  docker compose version >/dev/null 2>&1 || die "The Docker Compose plugin is missing (package docker-compose-plugin)." "De Docker Compose-plugin ontbreekt (pakket docker-compose-plugin)."

  if [ -d "$dir/.git" ]; then
    t "› Pulsr is already in $dir, fetching the latest version" "› Pulsr staat al in $dir, nieuwste versie ophalen"
    git -C "$dir" pull -q --ff-only
  else
    if [ -e "$dir" ] && [ -n "$(ls -A "$dir" 2>/dev/null)" ]; then die "$dir already exists and is not Pulsr." "$dir bestaat al en is geen Pulsr."; fi
    t "› downloading Pulsr to $dir" "› Pulsr downloaden naar $dir"
    # the branch stable holds the released versions
    git clone -q -b "${PULSR_BRANCH:-stable}" "$repo" "$dir" 2>/dev/null || git clone -q "$repo" "$dir"
  fi
  exec bash "$dir/bin/pulsr" setup ${args[@]+"${args[@]}"} <&3
}

main "$@"

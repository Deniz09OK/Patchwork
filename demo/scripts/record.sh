#!/usr/bin/env bash
# Records the terminal demo: one real scan of nginx-lab, from the code of this repository.
#
#   demo/scripts/record.sh [--cold]
#
#   --cold   empties the NVD, CISA KEV and EPSS cache of the recorder first
#
# In order: build, start of nginx-lab, wait until it is healthy, a first scan off camera that fills
# the cache, the recording, the checks, the export to demo-recording/<date>/ (ignored by Git), and
# the cleanup, even after a failure. A lab that was already running is left running.
#
# Needs Docker with Compose v2 and Bash (Git Bash or WSL on Windows). The scans only contact
# 127.0.0.1, plus the public NVD, CISA KEV and FIRST EPSS services. Exit code: 0 the recording is
# valid, 1 a step or a check failed, 2 usage or missing prerequisite.
set -euo pipefail

# Work from the folder of compose.yaml. No argument of a container command starts with "/": Git Bash
# would turn it into a Windows path.
cd "$(dirname "${BASH_SOURCE[0]}")/.."
COMPOSE=(docker compose -f compose.yaml --profile record)
OUTPUT="../demo-recording/$(date -u +%Y%m%d-%H%M%S)"

say() { printf '%s\n' "$*"; }
die() { say "error: $*" >&2; exit "${2:-1}"; }
usage() { say "usage: record.sh [--cold]" >&2; exit 2; }

COLD=0
case "$#:${1:-}" in 0:) ;; 1:--cold) COLD=1 ;; *) usage ;; esac
docker compose version > /dev/null 2>&1 || { say "error: Docker with Compose v2 is needed" >&2; exit 2; }
BEFORE="$("${COMPOSE[@]}" ps --all --services)" || { say "error: Docker is not running" >&2; exit 2; }
RUNNING="$("${COMPOSE[@]}" ps --services --status running)"
if grep -qx recorder <<< "$RUNNING"; then
  say "error: a recording is already running" >&2
  exit 2
fi
VERSION="$(sed -n 's/^version = "\([^"]*\)".*/\1/p' ../pyproject.toml | head -n 1)"

cleanup() {
  local code=$?
  trap - EXIT INT TERM
  say "== cleanup"
  if [ -z "$BEFORE" ]; then
    "${COMPOSE[@]}" down --timeout 5 > /dev/null 2>&1 || code=1
  else
    # Part of the lab was there before: only what this script started is removed.
    "${COMPOSE[@]}" rm --stop --force recorder > /dev/null 2>&1 || code=1
    if ! grep -qx nginx-lab <<< "$RUNNING"; then
      "${COMPOSE[@]}" stop --timeout 5 nginx-lab > /dev/null 2>&1 || code=1
    fi
  fi
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Runs one step and prints its duration.
step() {
  local title="$1" start=$SECONDS
  shift
  say "== $title"
  "$@" || die "$title: failed"
  say "   $((SECONDS - start)) s"
}
in_recorder() { "${COMPOSE[@]}" exec -T recorder recorder "$@"; }
empty_cache() {
  "${COMPOSE[@]}" rm --stop --force recorder > /dev/null 2>&1
  if docker volume inspect patchwork-demo_recorder-cache > /dev/null 2>&1; then
    docker volume rm patchwork-demo_recorder-cache > /dev/null
  fi
}
export_recording() {
  mkdir -p "$OUTPUT"
  in_recorder export | tar -xf - -C "$OUTPUT"
}
# The recorder knows nothing about this machine: this only proves it on the result.
no_personal_name() {
  local name found=0 text
  # Captured first: with "pipefail", a "grep -q" that stops early could hide a match.
  text="$(cat "$OUTPUT"/report/* && in_recorder text)" || return 1
  for name in "$(id -un 2> /dev/null || true)" "$(hostname 2> /dev/null || true)"; do
    case "$name" in "" | user | root | admin | test | debian | ubuntu) continue ;; esac
    if grep -qiwF -- "$name" <<< "$text"; then
      say "FAIL  the name of the user or of the machine is in the recording"
      found=1
    fi
  done
  [ "$found" -eq 0 ] && say "ok    no user name and no machine name"
}

[ "$COLD" -eq 0 ] || step "empty the cache of the recorder" empty_cache
step "build the images" "${COMPOSE[@]}" build --quiet nginx-lab recorder
step "start the lab and wait until it is healthy" \
  "${COMPOSE[@]}" up --detach --wait --quiet-pull nginx-lab recorder
step "fill the cache, off camera" in_recorder warm
step "record the demo" in_recorder record
step "export the recording" export_recording
step "check the recording" in_recorder check "$VERSION"
step "check the names" no_personal_name
say "== last screen"
in_recorder text
say "== written to demo-recording/$(basename "$OUTPUT")/"

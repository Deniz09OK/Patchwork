#!/usr/bin/env bash
# Steps of the recording, inside the recorder container. Called by demo/scripts/record.sh.
#
#   recorder warm            fills the NVD, CISA KEV and EPSS cache with the same scan, off camera
#   recorder record          plays the tape in /vhs, from an empty folder
#   recorder check VERSION   checks what was recorded; VERSION is the one of pyproject.toml
#   recorder text            prints the last screen of the recording
#   recorder export          writes the recording as a tar archive to the standard output
set -euo pipefail

cd /vhs
CHECK=(python /opt/recorder/check.py)
case "${1:-}" in
  warm)
    work="$(mktemp -d)"
    code=0
    patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private --mode active-safe \
      --check-cve --format json --output "$work" > "$work/log.txt" 2>&1 || code=$?
    [ "$code" -eq 0 ] || tail -n 5 "$work/log.txt" >&2
    rm -rf "$work"
    exit "$code"
    ;;
  record)
    find /vhs -mindepth 1 -delete
    vhs /opt/recorder/demo.tape > vhs.log 2>&1 || { tail -n 15 vhs.log >&2; exit 1; }
    ;;
  check) exec "${CHECK[@]}" check /vhs "${2:?the expected version is missing}" ;;
  text) exec "${CHECK[@]}" text /vhs ;;
  export) exec tar -cf - demo.gif demo.png report ;;
  *) echo "usage: recorder warm|record|check VERSION|text|export" >&2; exit 2 ;;
esac

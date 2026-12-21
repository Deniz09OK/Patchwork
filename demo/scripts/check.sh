#!/usr/bin/env bash
# Checks the invariants of the demo lab: what must stay true whatever the public data says.
# It never checks a value that changes over time (an EPSS score, the number of CVEs).
#
#   demo/scripts/check.sh [lab|apache|nginx|all]      (default: all)
#
#   lab     the containers: ports on 127.0.0.1 only, no CGI module, "Require all denied" on "/"
#   apache  scans http://127.0.0.1:8081 in active-safe mode and checks the JSON report
#   nginx   scans http://127.0.0.1:8082 in active-safe mode and checks the JSON report
#
# Needs: the lab running (docker compose -f demo/compose.yaml up -d --build --wait), the
# "patchwork" command and Python 3 on the PATH. The scans only contact 127.0.0.1, plus the public
# NVD, CISA KEV and FIRST EPSS services for the CVE correlation. Exit code: 0 all invariants hold,
# 1 an invariant is broken, 2 a prerequisite is missing or a scan could not complete.
set -euo pipefail

# Work from the folder of compose.yaml: a relative path works with every shell and docker build.
cd "$(dirname "${BASH_SOURCE[0]}")/.."
COMPOSE=(docker compose -f compose.yaml)
WHAT="${1:-all}"
FAILED=0

say() { printf '%s\n' "$*"; }
pass() { say "ok    $*"; }
fail() { say "FAIL  $*"; FAILED=1; }
die() { say "error: $*" >&2; exit 2; }

case "$WHAT" in lab | apache | nginx | all) ;; *) die "usage: check.sh [lab|apache|nginx|all]" ;; esac

PY=""
for candidate in python3 python; do
  if "$candidate" -c 'import sys' > /dev/null 2>&1; then PY="$candidate"; break; fi
done
[ -n "$PY" ] || die "Python 3 is needed to read the reports"

check_lab() {
  command -v docker > /dev/null || die "docker is needed for the 'lab' checks"
  local ports
  for service_port in apache-lab:8081 nginx-lab:8082; do
    ports="$("${COMPOSE[@]}" port "${service_port%%:*}" "${service_port##*:}" 2> /dev/null || true)"
    case "$ports" in
      127.0.0.1:*) pass "${service_port%%:*} is published on $ports only" ;;
      "") fail "${service_port%%:*} is not running or publishes no port" ;;
      *) fail "${service_port%%:*} is published on $ports: it must be 127.0.0.1 only" ;;
    esac
  done
  # The output is captured first: with "pipefail", a "grep -q" that stops early could hide a match.
  local modules root_block
  modules="$("${COMPOSE[@]}" exec -T apache-lab httpd -M 2> /dev/null || true)"
  [ -n "$modules" ] || fail "apache-lab does not list its modules (is it running?)"
  if grep -qi 'cgi' <<< "$modules"; then
    fail "apache-lab loads a CGI module"
  else
    pass "apache-lab loads no CGI module (no mod_cgi, no mod_cgid)"
  fi
  root_block="$("${COMPOSE[@]}" exec -T apache-lab sh -c     "sed -n '/^<Directory \/>/,/^<\/Directory>/p' /usr/local/apache2/conf/httpd.conf" 2> /dev/null || true)"
  if grep -q 'Require all denied' <<< "$root_block"; then
    pass "apache-lab keeps 'Require all denied' on the root directory"
  else
    fail "apache-lab does not deny access to the root directory"
  fi
}

# Evaluates the invariants of one report. Arguments: report file, target name (apache or nginx).
evaluate() {
  "$PY" - "$1" "$2" << 'PYTHON'
import json
import sys

path, target = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as handle:
    report = json.load(handle)

components = {item["name"]: item for item in report["components"]}
findings = {item["id"]: item for item in report["findings"]}
probes = {item["id"]: item["outcome"] for item in report["probes"]["results"]}
failed = False


def check(condition: bool, description: str) -> None:
    global failed
    print(("ok    " if condition else "FAIL  ") + description)
    failed = failed or not condition


def direct_remediation(cve: str) -> bool:
    remediation = findings.get(cve, {}).get("remediation", {})
    return remediation.get("relation") == "direct" and remediation.get("status") == "available"


check(report["scan"]["mode"] == "active-safe", "the scan ran in active-safe mode")
check(report["ownership"]["status"] == "loopback_exempt", "ownership: loopback exemption")
check(report["cve_correlation"]["complete"] is True, "the CVE correlation is complete")
check(report["data_quality"]["probes"]["complete"] is True, "every probe reached a conclusion")

if target == "apache":
    check(components.get("apache", {}).get("version") == "2.4.49", "apache 2.4.49 is detected")
    check(components.get("jquery", {}).get("version") == "3.4.1", "jquery 3.4.1 is detected")
    check(findings.get("CVE-2021-41773", {}).get("kev") is True, "CVE-2021-41773 is in CISA KEV")
    check(direct_remediation("CVE-2021-41773"), "CVE-2021-41773 has a remediation of the base")
    check(direct_remediation("CVE-2020-11022"), "CVE-2020-11022 has a remediation of the base")
    for probe in ("git-head", "server-status", "directory-listing"):
        check(probes.get(probe) == "exposed", f"probe {probe}: exposed")
else:
    check(set(components) == {"nginx", "jquery"}, "exactly two components: nginx and jquery")
    check(components.get("nginx", {}).get("version") == "1.18.0", "nginx 1.18.0 is detected")
    check(components.get("jquery", {}).get("version") == "3.4.1", "jquery 3.4.1 is detected")
    check("CVE-2020-11023" in findings, "CVE-2020-11023 is reported for jquery")
    check(direct_remediation("CVE-2021-23017"), "CVE-2021-23017 has a remediation of the base")
    for probe in ("git-head", "directory-listing"):
        check(probes.get(probe) == "exposed", f"probe {probe}: exposed")
    check(probes.get("server-status") == "not_exposed", "probe server-status: not exposed")

sys.exit(1 if failed else 0)
PYTHON
}

check_scan() {
  local name="$1" url="$2" work code=0
  command -v patchwork > /dev/null || die "the 'patchwork' command is not on the PATH"
  work="$(mktemp -d)"
  say "scan $name: $url (active-safe, with the CVE correlation; this can take a minute)"
  patchwork scan "$url" --i-am-authorized --allow-private --mode active-safe --check-cve \
    --format json --output "$work" > "$work/stdout.txt" 2> "$work/stderr.txt" || code=$?
  if [ "$code" -ne 0 ]; then
    say "$(tail -n 3 "$work/stderr.txt")" >&2
    rm -rf "$work"
    die "$name: patchwork exited with code $code (3 means that NVD, KEV or EPSS was unavailable: try again later)"
  fi
  evaluate "$work/patchwork-report.json" "$name" || FAILED=1
  rm -rf "$work"
}

case "$WHAT" in lab | all) check_lab ;; esac
case "$WHAT" in apache | all) check_scan apache http://127.0.0.1:8081 ;; esac
case "$WHAT" in nginx | all) check_scan nginx http://127.0.0.1:8082 ;; esac

if [ "$FAILED" -eq 0 ]; then say "all invariants hold"; else say "some invariants are broken"; fi
exit "$FAILED"

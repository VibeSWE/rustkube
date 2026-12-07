#!/usr/bin/env bash
# `dogfood-shadow-control-plane` 72-hour K3s -> RustKube shadow soak harness with
# three co-resident unprivileged user-mode voters next to K3s.
#
# Usage (every value is a parameter; nothing host-specific lives here):
#   tools/shadow-soak/run.sh preflight    --config <soak.json>
#   tools/shadow-soak/run.sh render-unit  --config <soak.json> [--out <unit>] [--health-timer-dir <dir>]
#   tools/shadow-soak/run.sh start-verified ...   # the rendered unit's ExecStart (re-verify, then exec)
#   tools/shadow-soak/run.sh check-health --config <soak.json> [--verify-drift]
#   tools/shadow-soak/run.sh soak-report  --config <soak.json> [--report-out <json>]
#   tools/shadow-soak/run.sh rollback     --config <soak.json> [--dry-run] [--disable]
#   tools/shadow-soak/run.sh voter-preflight --config <soak.json>   # read-only guardrails, all hosts
#   tools/shadow-soak/run.sh voter-deploy    --config <soak.json> [--dry-run]
#   tools/shadow-soak/run.sh kill-switch     --config <soak.json> [--purge-data] [--dry-run]
#   tools/shadow-soak/run.sh kill-switch-sh  [--purge-data] [--host SSH_DEST]... [NODE...]  # no python needed
#   tools/shadow-soak/run.sh watchdog-arm|watchdog-tick --home <home>  # per-host K3s-health kill switch
#   tools/shadow-soak/run.sh unit-tests   # stdlib unittest, normal + PYTHONOPTIMIZE=1 and =2
#   tools/shadow-soak/run.sh mutation [--workers N] [ID_PREFIX...]  # tests catch safety regressions
#
# unit-tests / mutation run inside a capped user scope (never starve K3s on a
# shared host): CPUQuota=600%, MemoryMax=12G, nice 15, idle I/O class.
#
# Config template: tools/shadow-soak/soak-config.template.json (keys = flag names).
# Exit codes: 0 ok/PASS, 1 check or SLO failure, 2 usage, 3 soak IN_PROGRESS.
set -euo pipefail

capped() {
  systemd-run --user --scope --quiet -p CPUQuota=600% -p MemoryMax=12G -- nice -n 15 ionice -c3 "$@"
}

script_dir=$(cd "$(dirname "$0")" && pwd)

case "${1:-}" in
  unit-tests)
    capped python3 -m unittest discover -s "$script_dir" -p 'test_unit.py'
    PYTHONOPTIMIZE=1 capped python3 -m unittest discover -s "$script_dir" -p 'test_unit.py'
    PYTHONOPTIMIZE=2 capped python3 -m unittest discover -s "$script_dir" -p 'test_unit.py'
    ;;
  mutation)
    shift
    capped python3 "$script_dir/mutation_check.py" "$@"
    ;;
  kill-switch-sh)
    shift
    exec "$script_dir/kill-switch.sh" "$@"
    ;;
  *)
    exec python3 "$script_dir/shadow_soak.py" "$@"
    ;;
esac

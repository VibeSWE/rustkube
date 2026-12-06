#!/usr/bin/env bash
# `dogfood-shadow-control-plane` 30-day K3s -> RustKube shadow soak harness.
#
# Usage (every value is a parameter; nothing host-specific lives here):
#   tools/shadow-soak/run.sh preflight    --config <soak.json>
#   tools/shadow-soak/run.sh render-unit  --config <soak.json> [--out <unit>] [--health-timer-dir <dir>]
#   tools/shadow-soak/run.sh start-verified ...   # the rendered unit's ExecStart (re-verify, then exec)
#   tools/shadow-soak/run.sh check-health --config <soak.json> [--verify-drift]
#   tools/shadow-soak/run.sh soak-report  --config <soak.json> [--report-out <json>]
#   tools/shadow-soak/run.sh rollback     --config <soak.json> [--dry-run] [--disable]
#   tools/shadow-soak/run.sh unit-tests   # stdlib unittest, normal + PYTHONOPTIMIZE=1 and =2
#   tools/shadow-soak/run.sh mutation     # proves the tests catch safety regressions
#
# Config template: tools/shadow-soak/soak-config.template.json (keys = flag names).
# Exit codes: 0 ok/PASS, 1 check or SLO failure, 2 usage, 3 soak IN_PROGRESS.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)

case "${1:-}" in
  unit-tests)
    python3 -m unittest discover -s "$script_dir" -p 'test_unit.py'
    PYTHONOPTIMIZE=1 python3 -m unittest discover -s "$script_dir" -p 'test_unit.py'
    PYTHONOPTIMIZE=2 python3 -m unittest discover -s "$script_dir" -p 'test_unit.py'
    ;;
  mutation)
    exec python3 "$script_dir/mutation_check.py"
    ;;
  *)
    exec python3 "$script_dir/shadow_soak.py" "$@"
    ;;
esac

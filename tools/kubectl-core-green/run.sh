#!/usr/bin/env bash
# RustKube Phase-1 milestone gate `kubectl-core-green`:
# Builds the live `rk-apiserver` HTTPS/HTTP2 harness (`client_go_harness`) ONCE
# (or reuses `RK_APISERVER_HARNESS_BIN`) and runs:
#   1. All 12 Phase-1 kubectl capability groups across pinned kubectl v1.36,
#      v1.37, and v1.38 (`tools/kubectl-skew-harness/versions.json`), passing
#      `RK_APISERVER_HARNESS_BIN` to each group runner for zero redundant builds.
#   2. Normalized K3s v1.38.0 golden transcript verification against
#      `tools/kubectl-skew-harness/golden/k3s-v1.38.0/full-cluster`.
#
# Environment knobs:
#   RK_HARNESS_PROFILE=debug|release      Cargo profile for `client_go_harness` (default: debug)
#   RK_APISERVER_HARNESS_BIN=<path>       Use a pre-built harness binary instead of running cargo
#   RK_CORE_GREEN_GROUP_TIMEOUT_S=<secs>  Per-group execution timeout in seconds (default: 300)
#   RK_CORE_GREEN_JOBS=<n>                Max concurrent groups / golden batches (default: min(4, nproc))
#   SKEW_HARNESS_CACHE=<dir>              Pinned binary cache directory
#   (Note: inherited KUBECTL_SLOTS is ignored; pass `--kubectl 1.36,...` for scoped runs.)
#
# Usage:
#   tools/kubectl-core-green/run.sh [run_core_green.py options...]
set -euo pipefail
trap 'exit 130' INT
trap 'exit 143' TERM

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "${script_dir}/run_core_green.py" "$@"

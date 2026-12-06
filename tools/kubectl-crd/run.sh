#!/usr/bin/env bash
# RustKube Phase-1 build-graph gate `test-kubectl-crd`:
# Builds the live `rk-apiserver` HTTPS/HTTP2 harness (`client_go_harness`),
# starts it with `RK_HARNESS_CRDS=1` and runs real unmodified pinned `kubectl`
# binaries (v1.36 / v1.37 / v1.38 from `tools/kubectl-skew-harness/versions.json`)
# through the CRD lifecycle: apply + Established within 1.0s of creation,
# printer columns in `kubectl get` / `-o wide`, server-side apply, and CRD
# deletion finalizing every custom resource (a recreated CRD lists none).
# INT / TERM stop the harness build (and, via `test_crd.py`, the harness
# process group) cleanly.
#
# Environment knobs:
#   RK_HARNESS_PROFILE=debug|release   Cargo profile for `client_go_harness` (default: debug)
#   RK_APISERVER_HARNESS_BIN=<path>    Use a pre-built harness binary instead of running cargo
#   KUBECTL_SLOTS=1.36,1.37,1.38       Subset of pinned kubectl minors (default: all pinned)
#   SKEW_HARNESS_CACHE=<dir>           Pinned binary cache directory
#
# Usage:
#   tools/kubectl-crd/run.sh [extra test_crd.py args...]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

profile="${RK_HARNESS_PROFILE:-debug}"
if [[ -z "${RK_APISERVER_HARNESS_BIN:-}" ]]; then
    echo "==> [test-kubectl-crd] building rk-apiserver example client_go_harness (profile=${profile})"
    cargo_args=(build --locked -p rk-apiserver --example client_go_harness --message-format=json-render-diagnostics)
    if [[ "$profile" == "release" ]]; then
        cargo_args+=(--release)
    elif [[ "$profile" != "debug" ]]; then
        echo "ERROR: unsupported RK_HARNESS_PROFILE=${profile} (expected debug or release)" >&2
        exit 1
    fi
    # The build runs as a tracked child (not a `$(...)` subshell) so an
    # INT / TERM delivered to this script stops cargo too, and its JSON
    # goes to a temp file that is always removed.
    cargo_pid=""
    build_json_file=$(mktemp)

    cleanup_build() {
        if [[ -n "${cargo_pid}" ]] && kill -0 "${cargo_pid}" 2>/dev/null; then
            kill -TERM "${cargo_pid}" 2>/dev/null || true
            wait "${cargo_pid}" 2>/dev/null || true
        fi
        cargo_pid=""
        if [[ -n "${build_json_file}" ]]; then
            rm -f "${build_json_file}"
            build_json_file=""
        fi
    }

    on_build_signal() {
        local code="$1"
        trap - EXIT INT TERM
        cleanup_build
        exit "${code}"
    }

    trap cleanup_build EXIT
    trap 'on_build_signal 130' INT
    trap 'on_build_signal 143' TERM

    (cd "$repo_root" && exec cargo "${cargo_args[@]}") >"$build_json_file" &
    cargo_pid=$!
    build_rc=0
    wait "$cargo_pid" || build_rc=$?
    cargo_pid=""
    if [[ "$build_rc" -ne 0 ]]; then
        exit "$build_rc"
    fi

    harness_bin=$(
        env -u PYTHONOPTIMIZE python3 -c '
import json, sys
exe = ""
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    msg = json.loads(line)
    if (
        msg.get("reason") == "compiler-artifact"
        and msg.get("target", {}).get("name") == "client_go_harness"
        and "example" in msg.get("target", {}).get("kind", [])
        and msg.get("executable")
    ):
        exe = msg["executable"]
if not exe:
    raise SystemExit("ERROR: cargo did not report client_go_harness executable path")
print(exe)
' < "$build_json_file"
    )
    cleanup_build
    trap - EXIT INT TERM
else
    harness_bin="${RK_APISERVER_HARNESS_BIN}"
fi

if [[ ! -x "$harness_bin" ]]; then
    echo "ERROR: harness binary not found or not executable: ${harness_bin}" >&2
    exit 1
fi

extra_args=()
if [[ -n "${KUBECTL_SLOTS:-}" ]]; then
    extra_args+=(--kubectl "$KUBECTL_SLOTS")
fi

exec env -u PYTHONOPTIMIZE RK_HARNESS_CRDS=1 python3 "${script_dir}/test_crd.py" --harness-bin "$harness_bin" "${extra_args[@]}" "$@"

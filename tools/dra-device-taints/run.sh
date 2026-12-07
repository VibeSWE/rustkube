#!/usr/bin/env bash
# RustKube `rk-scheduler-preemption-dra` DeviceTaintRules (KEP-5055) release
# gate: the shipped release `rustkube-server-single` (`server --single-node
# --fake-runtime`, embedded scheduler + in-process device-taint-eviction
# controller) driven by the real sha256-pinned upstream `kubectl v1.37.3`,
# proving
#   * discovery of `resource.k8s.io/v1` `devicetaintrules` (+ `/status`);
#   * CRUD, patch, validation (`422`), `--subresource=status` writes and
#     deletecollection of the cluster-scoped rules;
#   * a `NoSchedule` rule blocks untolerated allocation (tolerated claims
#     still allocate), and a `NoExecute` rule evicts the bound pods
#     (`DisruptionTarget`) and reports `EvictionInProgress` on the rule.
#
# Environment knobs:
#   RK_PROFILE=release|debug          cargo profile (default: release)
#   RK_SERVER_SINGLE_BIN=<path>       prebuilt rustkube-server-single (skips cargo)
#   KUBECTL=<path>                    kubectl v1.37.3 (default: pinned from
#                                     tools/kubectl-skew-harness/versions.json, sha256-verified)
#   SKEW_HARNESS_CACHE=<dir>          pinned binary cache directory
#
# Verdicts never use `assert`, so the gate is also run as
# `PYTHONOPTIMIZE=1 tools/dra-device-taints/run.sh`.
#
# Usage:
#   tools/dra-device-taints/run.sh [--self-test] [--keep] [--work-dir DIR]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))
test_py="${script_dir}/test_dra_device_taints.py"

for arg in "$@"; do
    if [[ "$arg" == "--self-test" ]]; then
        exec python3 "$test_py" "$@"
    fi
done

server_bin="${RK_SERVER_SINGLE_BIN:-}"
if [[ -z "$server_bin" ]]; then
    profile="${RK_PROFILE:-release}"
    cargo_args=(build --locked -p rustkube-server-single --bin rustkube-server-single --message-format=json-render-diagnostics)
    case "$profile" in
        release) cargo_args+=(--release) ;;
        debug) ;;
        *) echo "ERROR: unsupported RK_PROFILE=${profile} (expected release or debug)" >&2; exit 1 ;;
    esac
    echo "==> [dra-device-taints] building rustkube-server-single (profile=${profile})"
    build_json=$(cd "$repo_root" && cargo "${cargo_args[@]}")
    server_bin=$(
        python3 -c '
import json, sys
exe = ""
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    msg = json.loads(line)
    if (
        msg.get("reason") == "compiler-artifact"
        and msg.get("target", {}).get("name") == "rustkube-server-single"
        and "bin" in msg.get("target", {}).get("kind", [])
        and msg.get("executable")
    ):
        exe = msg["executable"]
if not exe:
    raise SystemExit("ERROR: cargo did not report the rustkube-server-single executable")
print(exe)
' <<< "$build_json"
    )
fi

if [[ ! -x "$server_bin" ]]; then
    echo "ERROR: rustkube-server-single not found or not executable: ${server_bin}" >&2
    exit 1
fi

exec python3 "$test_py" --server-bin "$server_bin" "$@"

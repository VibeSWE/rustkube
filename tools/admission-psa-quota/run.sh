#!/usr/bin/env bash
# RustKube Phase-3 node `rk-admission-psa-quota` release gate:
# the shipped release `rustkube-server-single` (`server --single-node
# --fake-runtime`, built-in admission chain + in-process controllers) driven
# by the real sha256-pinned upstream `kubectl v1.37.3`, proving
#   * PodSecurity: `restricted` / `baseline` enforce (`403 violates
#     PodSecurity …`), the `warn` `299` header (`Warning: would violate …`),
#     controller templates warn-only, namespace label validation (`422`) and
#     the enforce-tightening warning;
#   * ResourceQuota: `pods`, `requests.cpu`, `requests.memory` enforcement
#     (`403 exceeded quota: …`, `failed quota: … must specify`), exact
#     `status.used` (also via `kubectl describe`) and release on delete;
#   * LimitRanger: `default` / `defaultRequest` injection (+ annotation) and
#     `max` rejection (`403`).
#
# Environment knobs:
#   RK_PROFILE=release|debug          cargo profile (default: release)
#   RK_SERVER_SINGLE_BIN=<path>       prebuilt rustkube-server-single (skips cargo)
#   KUBECTL=<path>                    kubectl v1.37.3 (default: pinned from
#                                     tools/kubectl-skew-harness/versions.json, sha256-verified)
#   SKEW_HARNESS_CACHE=<dir>          pinned binary cache directory
#
# Verdicts never use `assert`, so the gate is also run as
# `PYTHONOPTIMIZE=1 tools/admission-psa-quota/run.sh`.
#
# Usage:
#   tools/admission-psa-quota/run.sh [--self-test] [--keep] [--work-dir DIR]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))
test_py="${script_dir}/test_admission_psa_quota.py"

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
    echo "==> [admission-psa-quota] building rustkube-server-single (profile=${profile})"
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

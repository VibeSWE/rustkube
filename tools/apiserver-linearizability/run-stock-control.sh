#!/usr/bin/env bash
# Real stock-control run for `rk-linearizability` (Porcupine KvModel + WatchValidator):
#
#   1. downloads + SHA-256-verifies the pinned upstream `etcd` and
#      `kube-apiserver v1.37.3` (tools/kubectl-skew-harness/versions.json),
#   2. starts them on loopback with fresh PKI (authenticated mTLS admin
#      kubeconfig, authorization Node,RBAC) via the skew harness control plane,
#   3. verifies `/version` reports the stock `v1.37.3` build,
#   4. runs `rk-linearizability --kubeconfig <admin.kubeconfig>` over JSON and
#      over Protobuf; each run must exit 0 (linearizable, watch-valid, every
#      watch positively covered the drain fence, UID-guarded cleanup clean),
#   5. tears the control plane down (also on failure / signal).
#
# Sandbox only (spawns etcd + kube-apiserver on 127.0.0.1:2379/2380/6443):
# refuses to run unless SKEW_HARNESS_SANDBOX=1, exactly like the skew harness.
#
# Environment knobs:
#   RK_LINEARIZABILITY_BIN=<path>  pre-built binary (default: cargo build --locked)
#   RK_LINCHECK_WORKDIR=<dir>      scratch dir (default: mktemp -d)
#   RK_LINCHECK_ARGS="..."         extra rk-linearizability args (e.g. "--workers 8")
#   SKEW_HARNESS_CACHE=<dir>       pinned binary cache (default: harness default)
#
# Exit status: 0 only when the version check and BOTH runs pass.
set -euo pipefail

if [[ "${SKEW_HARNESS_SANDBOX:-}" != "1" ]]; then
    echo "refusing to start etcd + kube-apiserver outside a throwaway sandbox (set SKEW_HARNESS_SANDBOX=1 inside gboat)" >&2
    exit 2
fi

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))
harness="$repo_root/tools/kubectl-skew-harness/run.py"
cache_args=()
if [[ -n "${SKEW_HARNESS_CACHE:-}" ]]; then
    cache_args=(--cache-dir "$SKEW_HARNESS_CACHE")
fi

work="${RK_LINCHECK_WORKDIR:-$(mktemp -d)}"
mkdir -p "$work"
cp_dir="$work/control-plane"

if [[ -z "${RK_LINEARIZABILITY_BIN:-}" ]]; then
    echo "==> building rk-linearizability"
    (cd "$repo_root" && cargo build --locked -p rk-dst --bin rk-linearizability)
    target_dir=$(cd "$repo_root" && cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
    RK_LINEARIZABILITY_BIN="$target_dir/debug/rk-linearizability"
fi

echo "==> installing pinned control-plane binaries (SHA-256 verified)"
python3 "$harness" "${cache_args[@]}" install --control-plane

teardown() {
    echo "==> tearing down control plane"
    python3 "$harness" "${cache_args[@]}" control-plane down --dir "$cp_dir" || true
}
trap teardown EXIT INT TERM

echo "==> starting stock etcd + kube-apiserver (mTLS, Node,RBAC)"
python3 "$harness" "${cache_args[@]}" control-plane up --dir "$cp_dir" --no-controllers
harness_kubeconfig="$cp_dir/admin.kubeconfig"

# The harness writes the kubeconfig as JSON (valid YAML, accepted by kubectl),
# while rk-client-remote's kubeconfig reader accepts the block-YAML subset that
# kubectl itself emits. Re-emit the same document as block YAML (stdlib only;
# every scalar is JSON-quoted, which is valid double-quoted YAML).
kubeconfig="$work/admin.kubeconfig.yaml"
python3 -I - "$harness_kubeconfig" "$kubeconfig" <<'PY'
import json
import os
import sys

SIMPLE_KEY = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")

def key(k):
    return k if k and set(k) <= SIMPLE_KEY else json.dumps(k)

def emit(value, indent, out):
    pad = " " * indent
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, (dict, list)) and v:
                out.append(f"{pad}{key(k)}:")
                emit(v, indent + 2, out)
            else:
                out.append(f"{pad}{key(k)}: {scalar(v)}")
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and item:
                sub = []
                emit(item, indent + 2, sub)
                first = sub[0][indent + 2:]
                out.append(f"{pad}- {first}")
                out.extend(sub[1:])
            else:
                out.append(f"{pad}- {scalar(item)}")

def scalar(v):
    if isinstance(v, dict):
        return "{}"
    if isinstance(v, list):
        return "[]"
    return json.dumps(v)

with open(sys.argv[1], encoding="utf-8") as f:
    doc = json.load(f)
lines = []
emit(doc, 0, lines)
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
PY

kubectl=$(cd "$repo_root/tools/kubectl-skew-harness" && python3 -c '
import sys
from pathlib import Path
from skewharness import install
cache = Path(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1] else install.default_cache_dir()
print(install.resolve(cache, "kubectl", "1.37"))
' "${SKEW_HARNESS_CACHE:-}")

echo "==> /version"
version_json=$("$kubectl" --kubeconfig "$kubeconfig" get --raw /version)
echo "$version_json"
git_version=$(printf '%s' "$version_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["gitVersion"])')
if [[ "$git_version" != "v1.37.3" ]]; then
    echo "FAIL: expected stock kube-apiserver v1.37.3, got $git_version" >&2
    exit 1
fi

rc=0
for format in json protobuf; do
    report="$work/report-$format.json"
    echo "==> rk-linearizability --format $format"
    set +e
    # shellcheck disable=SC2086
    "$RK_LINEARIZABILITY_BIN" --kubeconfig "$kubeconfig" --namespace default \
        --format "$format" --workers 4 --ops-per-worker 25 --keys 4 --watches 2 \
        --seed "$((RANDOM + 1))" --json-report "$report" ${RK_LINCHECK_ARGS:-}
    status=$?
    set -e
    echo "    exit=$status report=$report"
    if [[ $status -ne 0 ]]; then
        rc=1
    fi
done

if [[ $rc -eq 0 ]]; then
    echo "PASS: stock kube-apiserver $git_version linearizability control (json + protobuf)"
else
    echo "FAIL: stock kube-apiserver $git_version linearizability control" >&2
fi
exit $rc

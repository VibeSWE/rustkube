#!/usr/bin/env bash
# Release gate of build-graph node `rk-csi-local`: built-in
# local.csi.rustkube.io provisioner + `local-path` StorageClass shim, proven
# against the shipped release `rustkube-server-single` with pinned kubectl
# v1.37.3 (docs/build-graph/graph.yaml).
#
# Usage:
#   tools/csi-local/run.sh                       # builds the release binary
#   RK_CSI_LOCAL_BIN=/path/rustkube-server-single tools/csi-local/run.sh
#   tools/csi-local/run.sh --server-bin <bin> [--work-dir DIR] [--keep]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)

for arg in "$@"; do
    if [[ "$arg" == "--server-bin" || "$arg" == --server-bin=* ]]; then
        exec python3 "$script_dir/test_csi_local.py" "$@"
    fi
done

bin=${RK_CSI_LOCAL_BIN:-}
if [[ -z "$bin" ]]; then
    (cd "$repo_root" && cargo build --release --locked -p rustkube-server-single --bin rustkube-server-single)
    bin="${CARGO_TARGET_DIR:-$repo_root/target}/release/rustkube-server-single"
fi
exec python3 "$script_dir/test_csi_local.py" --server-bin "$bin" "$@"

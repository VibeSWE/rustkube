#!/usr/bin/env bash
# Release-binary stage of the Phase-2 gate `test-kubectl-krew-plugins`:
# `kubectl logs`, `kubectl logs -f` and the krew plugin `stern` against the SHIPPED
# `rustkube server --single-node` binary, through the apiserver's `pods/log` and the
# kubelet's log endpoint (see test_release_server.py for the exit criteria).
#
# Usage (unprivileged sandbox: --fake-runtime, logs written by the runtime's own
# rotation code through the `crilog_writer` helper):
#   tools/kubectl-krew-plugins/run-release.sh
#
# Usage (real containers, directly on a Linux node as root):
#   tools/kubectl-krew-plugins/run-release.sh --node-local --bin-dir <dir> [--work-dir <dir>]
#
# Usage (real containers on a remote Linux node via SSH + sudo):
#   tools/kubectl-krew-plugins/run-release.sh --ssh-host <host> [--ssh-config <path>] [--bin-dir <dir>]
#
# Without --bin-dir the release binaries are built first (RK_RELEASE_BIN_DIR=<dir>
# skips the build as well).
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

have_bin_dir=0
for arg in "$@"; do
    case "$arg" in
        --bin-dir | --bin-dir=* | --self-test) have_bin_dir=1 ;;
    esac
done

if (( have_bin_dir )); then
    exec python3 "${script_dir}/test_release_server.py" "$@"
fi

bin_dir="${RK_RELEASE_BIN_DIR:-}"
if [[ -z "$bin_dir" ]]; then
    echo "==> [test-kubectl-krew-plugins/release] building release binaries" >&2
    (
        cd "$repo_root"
        cargo build --release --locked \
            -p rustkube -p rustkube-server-single -p rustkube-anchor -p rustkube-rt \
            --bins --example crilog_writer
    )
    bin_dir="${CARGO_TARGET_DIR:-$repo_root/target}/release"
fi
exec python3 "${script_dir}/test_release_server.py" --bin-dir "$bin_dir" "$@"

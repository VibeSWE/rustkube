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
# Without --bin-dir, `rustkube` is built first with tools/lib/build-rk.sh (`gate`
# profile -> target/gate/ + historical-name symlinks; RK_BUILD_PROFILE=release only
# for qualifying/measured runs), plus rustkube-rt's `crilog_writer` example in the
# same profile (<bin dir>/examples/). RK_RELEASE_BIN_DIR=<dir> skips the build as
# well (Colab-built binaries for non-qualifying runs: RK_COLAB_PROFILE=gate).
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
    echo "==> [test-kubectl-krew-plugins/release] building rustkube with tools/lib/build-rk.sh" >&2
    bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
    # The sandbox stage's log writer, in the same profile (Cargo's profile dir name; `debug` is `dev`).
    profile=$(basename -- "$bin_dir")
    [[ "$profile" == debug ]] && profile=dev
    echo "==> [test-kubectl-krew-plugins/release] cargo build --locked -p rustkube-rt --example crilog_writer --profile $profile" >&2
    (cd "$repo_root" && cargo build --locked -p rustkube-rt --example crilog_writer --profile "$profile")
fi
exec python3 "${script_dir}/test_release_server.py" --bin-dir "$bin_dir" "$@"

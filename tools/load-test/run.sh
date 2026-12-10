#!/usr/bin/env bash
# Load test the apiserver: one single-voter RustKube server on loopback plus a
# mixed ConfigMap CRUD/list workload from --concurrency threads.
#
#   tools/load-test/run.sh --duration 30 --concurrency 8 [--report-out FILE]
#   tools/load-test/run.sh --self-test
#
# Without --bin-dir (or RK_LOAD_TEST_BIN_DIR) builds the release
# rustkube-server-single binary. Iteration harness: no RC evidence.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)
have_bin_dir=0
is_self_test=0
for arg in "$@"; do
    case "$arg" in
        --bin-dir|--bin-dir=*) have_bin_dir=1 ;;
        --self-test) is_self_test=1 ;;
    esac
done

if [[ $is_self_test -eq 1 ]]; then
    exec python3 -m unittest discover -s "$script_dir" -p 'test_*.py' -v
fi

if [[ $have_bin_dir -eq 0 && -z "${RK_LOAD_TEST_BIN_DIR:-}" ]]; then
    echo "==> [load-test] cargo build --release --locked -p rustkube-server-single" >&2
    (cd "$repo_root" && cargo build --release --locked -p rustkube-server-single)
    export RK_LOAD_TEST_BIN_DIR="${CARGO_TARGET_DIR:-$repo_root/target}/release"
fi

exec python3 "$script_dir/load_test.py" "$@"

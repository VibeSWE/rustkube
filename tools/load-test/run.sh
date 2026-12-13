#!/usr/bin/env bash
# Load test the apiserver: one single-voter RustKube server on loopback plus a
# mixed ConfigMap CRUD/list workload from --concurrency threads.
#
#   tools/load-test/run.sh --duration 30 --concurrency 8 [--report-out FILE]
#   tools/load-test/run.sh --self-test
#
# Without --bin-dir (or RK_LOAD_TEST_BIN_DIR) builds rustkube first:
#   RK_LOAD_TEST_BUILD=forge (default)  ./dev release, Forge z + native PGO,
#                                       target/forge-pgo/release/rustkube
#   RK_LOAD_TEST_BUILD=forge-mixed      ./dev release mixed (faster imports)
#   RK_LOAD_TEST_BUILD=cargo            cargo build --release, Cargo/LLVM control
# CI always passes --bin-dir, and builds here under CI use Cargo.
# Iteration harness: no RC evidence. ./dev release trains on this workload,
# so compare Forge and Cargo binaries on other workloads too.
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
    build=${RK_LOAD_TEST_BUILD:-forge}
    if [[ ${CI:-false} != false && ${CI:-} != 0 ]]; then build=cargo; fi
    case "$build" in
        forge|forge-mixed)
            policy=z
            if [[ $build == forge-mixed ]]; then policy=mixed; fi
            echo "==> [load-test] ./dev release $policy (Forge native PGO)" >&2
            "$repo_root/dev" release "$policy"
            export RK_LOAD_TEST_BIN_DIR="$repo_root/target/forge-pgo/release" ;;
        cargo)
            echo "==> [load-test] cargo build --release --locked -p rustkube --bin rustkube" >&2
            (cd "$repo_root" && cargo build --release --locked -p rustkube --bin rustkube)
            export RK_LOAD_TEST_BIN_DIR="${CARGO_TARGET_DIR:-$repo_root/target}/release" ;;
        *)
            echo "RK_LOAD_TEST_BUILD must be forge, forge-mixed or cargo" >&2
            exit 2 ;;
    esac
fi

exec python3 "$script_dir/load_test.py" "$@"

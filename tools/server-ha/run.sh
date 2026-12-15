#!/usr/bin/env bash
# Repeatable release gate `rustkube-server-ha`: three real release
# `rustkube-server-single server --ha-cluster --disable-agent` processes with
# shared `ha-pki` cluster PKI + Raft peer mTLS, `rk-crypto-kms` Secrets
# encryption at rest, `with_crds()`, Lease-fenced controllers/scheduler,
# pinned `kubectl v1.37.3` CRUD/CRD/Secret checks, and leader SIGKILL failover (< 5s).
#
# Usage:
#   tools/server-ha/run.sh [--bin-dir <dir>] [--report-out <json>] [--self-test]
#
# Without --bin-dir (or RK_SERVER_HA_BIN_DIR), builds rustkube with tools/lib/build-rk.sh
# (RK_BUILD_PROFILE, default gate -> target/gate/; release only for qualifying/measured
# runs) unless --self-test is passed.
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

if [[ $is_self_test -eq 0 && $have_bin_dir -eq 0 && -z "${RK_SERVER_HA_BIN_DIR:-}" ]]; then
    bin_dir=$("$repo_root/tools/lib/build-rk.sh" --default-profile gate --repo-root "$repo_root")
    export RK_SERVER_HA_BIN_DIR="$bin_dir"
fi

exec python3 "$script_dir/test_server_ha.py" "$@"

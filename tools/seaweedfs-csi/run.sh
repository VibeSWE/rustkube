#!/usr/bin/env bash
# Phase-2 test-gate `test-seaweedfs-csi`:
# "Unmodified SeaweedFS CSI driver works" (docs/build-graph/graph.yaml).
#
# Against an existing cluster (must report RustKube identity in /version):
#   tools/seaweedfs-csi/run.sh --kubeconfig <path> [--report-out <file>]
#
# Control run against any cluster (never counts for the gate, even when the
# target reports RustKube identity):
#   tools/seaweedfs-csi/run.sh --kubeconfig <path> --allow-control
#
# On a Linux node as root, against the release rustkube-server-single
# (`server --single-node`, run dir created exclusively under a trusted
# root-owned --work-dir, default /var/lib/rkcsi):
#   tools/seaweedfs-csi/run.sh --node-local --bin-dir <dir> --cni-bin-dir <dir>
#
# SIGTERM / SIGINT in either mode run the bounded teardown and fail the run.
# Report commit cutoff: SIGTERM / SIGINT stay blocked from the cutoff check
# through os.replace, the directory fsync and close. The cutoff is the last
# sigpending() read made immediately before os.replace. A signal before it
# discards the staged verdict and publishes FAIL (exit 128 + signum). A
# signal after it (during the rename or the fsync) is absorbed: the
# committed verdict and its exit status stand.
#
# Offline unit + mutation tests:
#   tools/seaweedfs-csi/run.sh --self-test
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)

if [[ "${1:-}" == "--self-test" ]]; then
    shift
    py_cache=$(mktemp -d)
    trap 'rm -rf "$py_cache"' EXIT
    for opt in "" "-O" "-OO"; do
        echo "==> unit + mutation tests (python3 ${opt:-no -O})"
        # shellcheck disable=SC2086
        PYTHONPYCACHEPREFIX="$py_cache" python3 $opt -m unittest discover \
            -s "$script_dir" -p 'test_unit.py' "$@"
    done
    exit 0
fi

exec python3 "$script_dir/test_seaweedfs_csi.py" "$@"

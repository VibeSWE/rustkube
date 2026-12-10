#!/usr/bin/env bash
# RustKube Phase-3 build-graph gate `test-crictl`:
# Verifies unmodified upstream `crictl` (`version`, `pods`, `ps`, `logs`,
# `exec`, `images`, `inspect`, `stats`) against a RustKube node running the
# opt-in delegated `cri:<socket>` backend (`rustkube-cri-client`), confirms
# the native `rustkube-rt` runtime
# exposes NO CRI server facade by design, and verifies the documented
# `rustkube ctl` native-runtime inspection equivalent (`pods`/`ps`/`logs`/`exec`).
#
# Live mode usage:
#   tools/crictl/run.sh \
#     --runtime-endpoint unix:///run/containerd/containerd.sock \
#     --crictl-bin /path/to/crictl --crictl-sha256 <64-hex> \
#     --rustkube-ctl-bin /path/to/rustkube \
#     --native-runtime-socket /run/rustkube/rt.sock \
#     --native-pod-name <name> --native-pod-namespace <ns> --native-pod-uid <uid> \
#     --native-container-name <cname> \
#     --pod-name <name> --pod-namespace <ns> --pod-uid <uid> \
#     --container-name <cname> \
#     --report-json /tmp/crictl-report.json
#
# Hermetic offline self-test & mutation suite (zero cluster/network/sudo):
#   TMPDIR=/var/tmp tools/crictl/run.sh --self-test [--report-json <path>]
#
# All checks use explicit conditionals (never bare `assert`), so the suite
# runs identically under python3 (-O0), python3 -O (-O1), and python3 -OO (-O2).
# Exit codes: 0 PASS, 1 FAIL, 130/143 INTERRUPTED (SIGINT/SIGTERM).
# A report counts for the gate ONLY with exit 0 AND `counts_for_gate: true`; an
# unretractable publication failure prints a `publication_recovery` JSON line
# on stdout and stderr and exits non-zero.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
python_bin="${PYTHON_BIN:-python3}"

if ! command -v "$python_bin" >/dev/null 2>&1; then
    echo "ERROR: python interpreter not found: ${python_bin}" >&2
    exit 1
fi

exec "$python_bin" "${script_dir}/test_crictl.py" "$@"

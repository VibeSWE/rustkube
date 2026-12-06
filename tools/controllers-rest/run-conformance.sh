#!/usr/bin/env bash
# Phase-3 build-graph node `rk-controllers-rest` (round R2): shipped-server
# proof for the 3 conformance-required controllers:
#   * ReplicationController (`core/v1`)
#   * Selector-backed legacy `v1` Endpoints
#   * EndpointSliceMirroring (`discovery.k8s.io/v1`)
#
# Usage:
#   tools/controllers-rest/run-conformance.sh [--bin <rustkube-server-single>] \
#       [--kubectl <kubectl>] [--report <report.json>] [--keep-workdir] \
#       [--only <check>[,<check>...]]
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/test_conformance_controllers.py" "$@"

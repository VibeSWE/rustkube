#!/usr/bin/env bash
# Phase-2 graph node `tool-import-snapshot`: `rustkube migrate import-snapshot` and the
# 28-CRD synthetic replay gate (docs/build-graph/graph.yaml).
#
# Usage:
#   tools/import-snapshot/run.sh --bin-dir target/release [--kubectl PATH] [--work-dir DIR] [--keep]
#   tools/import-snapshot/run.sh --self-test        # fixture generator + helpers only
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/test_import_snapshot.py" "$@"

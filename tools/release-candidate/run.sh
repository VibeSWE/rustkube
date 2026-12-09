#!/usr/bin/env bash
# Policy-18 release-candidate manifest tool (`cut`, `verify`, `record`, `status`,
# `record-conformance`, `--self-test`).
#
# Usage:
#   tools/release-candidate/workspace-test.sh <commit> <evidence-dir>   # non-root, on a big VM, first
#   tools/release-candidate/run.sh cut --rc-id rc2 --commit <sha> --workspace-evidence <evidence-dir> \
#       [--known-reds <test-id<TAB>F-id tsv>] [--builder colab|gboat]
#   tools/release-candidate/run.sh verify --rc <manifest.json> --bin-dir <dir> [--binaries a,b]
#   tools/release-candidate/run.sh stage --rc <manifest.json> --out <gate-bin-dir>   # rustkube + alias symlinks, verified
#   tools/release-candidate/run.sh record --rc <manifest.json> --gate <id> --verdict PASS|FAIL|INCOMPLETE --log-ref <ref>
#   tools/release-candidate/run.sh record-conformance --rc <manifest.json> --run-dir <nightly/<date>-<sha8>>
#   tools/release-candidate/run.sh status --rc <manifest.json>   # exit 0 only if every gate qualifies, no unwaived FAIL
#   tools/release-candidate/run.sh waive --rc <manifest.json> --fail-id <id> --reason <why> --by supervisor
#   tools/release-candidate/run.sh --self-test
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)

if [[ "${1:-}" == "--self-test" ]]; then
    shift
    for opt in "" "-O" "-OO"; do
        echo "==> [release-candidate] unit tests (python3 ${opt:--O0})"
        # shellcheck disable=SC2086
        python3 -I -B $opt -m unittest discover -s "$script_dir" -p 'test_*.py' -v "$@"
    done
    exit 0
fi

exec python3 -I -B "$script_dir/rc.py" "$@"

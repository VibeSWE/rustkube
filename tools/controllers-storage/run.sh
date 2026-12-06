#!/usr/bin/env bash
# Release gate of build-graph node `rk-controllers-storage`
# ("WFFC binds after scheduling", "VolumeAttachment lifecycle", "PVC
# protection finalizers"; docs/build-graph/graph.yaml), under the
# shipped-server definition of done: the release `rustkube-server-single`
# binary (`--fake-runtime --no-proxy`, unprivileged) driven by the pinned
# real kubectl v1.37.3 (tools/kubectl-skew-harness/versions.json).
#
#     cargo build --release --locked -p rustkube-server-single --bins
#     tools/controllers-storage/run.sh [--bin-dir target/release] [--work-dir <dir>]
#
# Unit tests of the gate itself (no server, no kubectl):
#     tools/controllers-storage/run.sh --self-test
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
exec python3 "$script_dir/test_controllers_storage.py" "$@"

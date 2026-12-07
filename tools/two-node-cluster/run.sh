#!/usr/bin/env bash
# Two-node RustKube test cluster: control plane on node A
# (`rustkube-server-single server --single-node --spawn-runtime` with agent
# join) + `rustkube agent` worker with its own rustkube-rt on node B, which
# may run a permanent test K3s (every port, dir, cgroup, CNI config/IPAM,
# pod/service CIDR and NodePort range is private; see COEXISTENCE in
# two_node_cluster.py). Hosts and binary dirs always come from flags.
#
#   full cycle (bring up, verify, optional hooks, tear down):
#     tools/two-node-cluster/run.sh run --server-host <A> --agent-host <B> \
#         --server-bin-dir <dir-on-A> --agent-bin-dir <dir-on-B> \
#         --server-cni-bin-dir <dir-on-A> --agent-cni-bin-dir <dir-on-B> \
#         [--kubectl <path-on-A>] [--report <json>] \
#         [--keep-alive] [--run-cmd '<cmd on A>'] \
#         [--conformance-focus multinode --e2e-test <e2e.test on A>]
#   leave it running / tear down later / print the rendered plan offline:
#     tools/two-node-cluster/run.sh up ...
#     tools/two-node-cluster/run.sh teardown --server-host <A> --agent-host <B> --run-id <id>
#     tools/two-node-cluster/run.sh plan ...
#   offline unit tests:
#     tools/two-node-cluster/run.sh --self-test
#
# The release binaries must already be staged on both nodes; this wrapper
# never builds. SIGINT/SIGTERM/SIGHUP tear both nodes down (python handles
# them; `exec` keeps it the signalled process).
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
if [[ "${1:-}" == "--self-test" ]]; then
    exec python3 -B -m unittest discover -s "$script_dir" -p 'test_*.py' -v
fi
exec python3 -B "$script_dir/two_node_cluster.py" "$@"

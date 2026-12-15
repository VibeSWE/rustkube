#!/usr/bin/env python3
"""Pick and prepare the approval of a node's pending kubelet-serving CSR for
proof.sh, with the SAME checks tools/two-node-cluster runs before it approves
one (`pending_serving_csr`): signer kubernetes.io/kubelet-serving, requester
`system:node:<node>`, undecided, and a request naming exactly
`CN=system:node:<node>`, DNS SAN `<node>` and IP SAN `<ip>`. Anything else is
refused and never approved.

Usage: approve_serving_csr.py <node> <ip> <payload-out> < `kubectl get csr -o json`
Exit 0: prints the CSR name and writes the UID+resourceVersion-bound /approval
payload to <payload-out> (PUT it with
`kubectl replace --raw /apis/certificates.k8s.io/v1/certificatesigningrequests/<name>/approval -f <payload-out>`).
Exit 3: no pending serving CSR for that node yet. Exit 1: one exists but fails a check.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "two-node-cluster"))
import two_node_cluster as t  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    node, ip, out = argv[1], argv[2], argv[3]
    items = json.load(sys.stdin).get("items", [])
    try:
        csr = t.pending_serving_csr(items, node, ip)
    except t.HarnessError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    if csr is None:
        return 3
    name = csr["metadata"]["name"]
    t.serving_approve_args(name)  # validates the name that goes into the URL
    Path(out).write_text(json.dumps(t.serving_approve_payload(csr)))
    print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

#!/usr/bin/env bash
# setup-node.sh: idempotent node prep for nightly conformance (run as the ssh user on the test VM).
# Fetches the pinned upstream artifacts (sha256-verified) into /var/tmp/rk-conf-nightly. No builds here.
set -euo pipefail
C=/var/tmp/rk-conf-nightly
[ -d "$C" ] || { sudo -n mkdir -p "$C"; sudo -n chown "$(id -un):$(id -gn)" "$C"; }
mkdir -p "$C/dl" "$C/upstream/bin" "$C/cni" "$C/kt" "$C/podlogs"
fetch() { # url sha dest
  [ -s "$3" ] && echo "$2  $3" | sha256sum -c --quiet - 2>/dev/null && return 0
  curl -fsSL --retry 3 -o "$3.part" "$1"; echo "$2  $3.part" | sha256sum -c --quiet -; mv "$3.part" "$3"; echo "fetched $(basename "$3")"
}
fetch https://dl.k8s.io/v1.37.3/kubernetes-test-linux-amd64.tar.gz 57a065c5e43fb40a7cc8976290dee761b5563921f5b6641fe774814d28ba9b33 "$C/dl/kubernetes-test-linux-amd64.tar.gz"
fetch https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl 9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c "$C/upstream/bin/kubectl"
chmod 0755 "$C/upstream/bin/kubectl"
fetch https://github.com/containernetworking/plugins/releases/download/v1.9.0/cni-plugins-linux-amd64-v1.9.0.tgz 58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28 "$C/dl/cni-plugins-linux-amd64-v1.9.0.tgz"
[ -x "$C/kt/kubernetes/test/bin/e2e.test" ] || tar -xzf "$C/dl/kubernetes-test-linux-amd64.tar.gz" -C "$C/kt"
[ -x "$C/cni/ptp" ] || tar -xzf "$C/dl/cni-plugins-linux-amd64-v1.9.0.tgz" -C "$C/cni"
"$C/kt/kubernetes/test/bin/e2e.test" --version 2>&1 | tail -1
echo SETUP_NODE_OK

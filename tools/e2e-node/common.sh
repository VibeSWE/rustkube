# shellcheck shell=bash
# common.sh - sourced by run-rustkube.sh and run-upstream.sh: pinned downloads and THE one
# e2e_node.test invocation both sides use, so a spec that passes upstream and fails on RustKube is a
# RustKube gap, not a flag difference. Not executable on its own.
K8S=v1.38.0
# kubernetes-test-linux-amd64.tar.gz (conformance/ledger.toml): e2e_node.test + ginkgo.
KT_SHA256=89e7fd9a555575ac5a2ba9a093474fbb094ba2692d41ecffbe179ab067487b29
KUBECTL_SHA256=1926169e7cc6b4db41157ea544fb523ef2bf610602d2685839e5628fea9c6cdd
NODE_E2E_TIMEOUT_MIN=${NODE_E2E_TIMEOUT_MIN:-150}

say() { echo "[$(date +%FT%T)] $*"; }

# claim_host <side> <out dir> [binary]: takes this host for ONE run and records it in <out>/host.txt.
# Exit 4 if the host cannot run the suite, ran it before (either side, even before a reboot), or has
# state of another Kubernetes node: a case may only see what its own side left behind. Call it before
# anything else touches the host. RK_E2E_ROOT: another root directory (unit tests).
claim_host() {
  local side=$1 out=$2 bin=${3:-} root=${RK_E2E_ROOT:-} p version=""
  [ "$(uname -m)" = x86_64 ] || { echo "$(uname -m) host: the pinned binaries are linux/amd64"; exit 4; }
  [ -f "$root/sys/fs/cgroup/cgroup.controllers" ] || { echo "the host does not use cgroup v2"; exit 4; }
  [ -d "$root/run/systemd/system" ] || { echo "systemd does not run this host"; exit 4; }
  if [ -n "$bin" ]; then
    version=$("$bin" --version 2>&1) || { echo "$bin does not run on this host: $version"; exit 4; }
  fi
  local claim=$root/var/lib/rk-node-e2e-host
  if [ -e "$claim" ]; then
    echo "this host already ran the suite ($(cat "$claim/claim" 2>/dev/null || echo unknown)): each case and side needs a fresh host"; exit 4
  fi
  for p in /var/lib/rustkube /var/lib/rustkube-agent /run/rustkube /sys/fs/cgroup/rustkube \
    /sys/fs/cgroup/kubepods /sys/fs/cgroup/kubepods.slice /sys/class/net/cni0 \
    /etc/cni/net.d/10-node-e2e.conflist /run/containerd/io.containerd.runtime.v2.task/k8s.io; do
    [ ! -e "$root$p" ] || { echo "$p exists: run on a fresh host"; exit 4; }
  done
  for p in /var/lib/kubelet /var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes; do
    if [ -L "$root$p" ] || [ -n "$(ls -A "$root$p" 2>/dev/null)" ]; then
      echo "$p is not empty: run on a fresh host"; exit 4
    fi
  done
  # mkdir fails for the second of two runs that start together.
  mkdir -p "$root/var/lib" "$out"
  mkdir "$claim" || { echo "another run just took this host"; exit 4; }
  echo "$side, $(date -u +%FT%TZ)" > "$claim/claim"
  {
    echo "side=$side"
    echo "runner=${RK_E2E_RUNNER:-local}"
    echo "arch=$(uname -m)"
    echo "kernel=$(uname -r)"
    echo "os=$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}" || echo unknown)"
    echo "glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unknown)"
    echo "systemd=$(systemctl --version 2>/dev/null | awk 'NR == 1 {print $2}')"
    if [ -n "$version" ]; then echo "binary=$(head -1 <<< "$version")"; fi
  } > "$out/host.txt"
}

fetch() { # url sha256 dest
  [ -s "$3" ] && echo "$2  $3" | sha256sum -c --quiet - 2>/dev/null && return 0
  curl -fsSL --retry 3 -o "$3.part" "$1"
  echo "$2  $3.part" | sha256sum -c --quiet - || { echo "sha256 mismatch for $1"; exit 4; }
  mv "$3.part" "$3"
}

# fetch_suite <work dir>: sets T (dir with e2e_node.test + ginkgo) and KUBECTL.
fetch_suite() {
  local w=$1
  mkdir -p "$w/dl" "$w/kt" "$w/bin"
  fetch "https://dl.k8s.io/$K8S/kubernetes-test-linux-amd64.tar.gz" "$KT_SHA256" "$w/dl/kubernetes-test-linux-amd64.tar.gz"
  [ -x "$w/kt/kubernetes/test/bin/e2e_node.test" ] || tar -xzf "$w/dl/kubernetes-test-linux-amd64.tar.gz" -C "$w/kt" \
    kubernetes/test/bin/e2e_node.test kubernetes/test/bin/ginkgo
  fetch "https://dl.k8s.io/release/$K8S/bin/linux/amd64/kubectl" "$KUBECTL_SHA256" "$w/bin/kubectl"
  chmod 0755 "$w/bin/kubectl"
  T=$w/kt/kubernetes/test/bin
  KUBECTL=$w/bin/kubectl
}

# read_focus <file>: never run with an empty focus (ginkgo would run every spec).
read_focus() {
  FOCUS=$(cat "$1")
  [ -n "$FOCUS" ] || { echo "empty focus in $1"; exit 2; }
}

# ensure_nfs_client: the serial MirrorPod unmount-failure spec mounts an in-tree NFS volume
# (`mount -t nfs`), which needs /sbin/mount.nfs (nfs-common) and Linux NFS modules on both the
# RustKube and upstream runners. No-op unless $FOCUS selects that spec.
ensure_nfs_client() {
  case "${FOCUS:-}" in
    *volume*failing*to*unmount*) ;;
    *) return 0 ;;
  esac
  local mount_nfs=${RK_E2E_MOUNT_NFS:-/sbin/mount.nfs}
  if [ ! -x "$mount_nfs" ]; then
    say "installing nfs-common for serial NFS MirrorPod spec"
    DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 update -qq
    DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y -qq nfs-common
  fi
  modprobe -a nfs nfsv3 nfsv4 nfsd 2>/dev/null || true
  [ -x "$mount_nfs" ] || { echo "$mount_nfs missing after nfs-common install"; exit 4; }
}

# The device plugin pod of the SR-IOV specs has imagePullPolicy Never (testing-manifests/sriovdp-ds.yaml)
# and the suite runs without --prepull-images: both sides load the image into their store first.
SRIOVDP_IMAGE=docker.io/nfvpe/sriov-device-plugin:v3.1
needs_sriovdp_image() {
  case "${FOCUS:-}" in *"with +SRIOV +devices"*) return 0 ;; *) return 1 ;; esac
}

# run_suite <out dir> <procs> <side-specific e2e_node.test flags...>: ginkgo over e2e_node.test with
# the shared flags; JUnit lands in <out>/junit_01.xml, the log in <out>/ginkgo.log. Returns ginkgo's
# exit code (spec failures are in the JUnit). Run as root (the suite reads host logs, cgroups, /proc).
run_suite() {
  local out=$1 procs=$2 rc=0
  shift 2
  # The suite writes ./kubelet.conf.d (and, upstream, ./kubelet-config) into its working directory.
  mkdir -p "$out/cwd"
  ( cd "$out/cwd" && HOME=${HOME:-/root} timeout -k 120 $((NODE_E2E_TIMEOUT_MIN + 5))m \
      "$T/ginkgo" --procs="$procs" --timeout="${NODE_E2E_TIMEOUT_MIN}m" --no-color --poll-progress-after=20m \
      --focus="$FOCUS" "$T/e2e_node.test" -- \
      --prepull-images=false --report-dir="$out" --kubectl-path="$KUBECTL" \
      "$@" ) > "$out/ginkgo.log" 2>&1 || rc=$?
  echo "EXIT=$rc" >> "$out/ginkgo.log"
  say "ginkgo exit $rc: $(grep -oE 'Ran [0-9]+ of [0-9]+ Specs in [0-9.]+ seconds' "$out/ginkgo.log" | tail -1)"
  return "$rc"
}

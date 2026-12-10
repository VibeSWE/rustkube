#!/usr/bin/env bash
# RustKube Phase-1 critical-path milestone `first-pod-single-node`:
# "First pod running on RustKube alone" (docs/build-graph/graph.yaml).
#
# One `rustkube server --single-node --spawn-runtime` process (Raft store, HTTPS
# apiserver, rk-scheduler, rk-kubelet + rustkube-kubelet-rt + rk-cni) and the
# rustkube-anchor -> rustkube-rt -> rustkube-launch runtime it supervises run a
# real busybox `httpd` container in real Linux namespaces on a stock CNI
# bridge/host-local pod network. Zero k3s / containerd / runc / etcd.
#
# Everything runs inside fresh net+mount+pid namespaces (`unshare`), so the pod
# bridge, veths, mounts and processes can never leak onto the host:
#   * root:      unshare --net --mount --pid (cgroups under /sys/fs/cgroup)
#   * rootless:  unshare --user --map-auto --map-root-user --net --mount --pid
#                inside a delegated `systemd-run --user --scope -p Delegate=yes`
#                cgroup (needs unprivileged user namespaces + newuidmap/newgidmap
#                with /etc/subuid,subgid: such a namespace allows setgroups(2), so
#                rustkube-launch drops the host's supplementary groups; a plain
#                --map-root-user namespace is used only when the process holds no
#                supplementary group at all).
#
# Checks (each one fails the run):
#   EC1 pod Running with a CNI IP: phase Running, podIP inside the pod CIDR,
#       container pid alive in its own net/pid/mnt namespaces + pod cgroup,
#       veth on the bridge, host-local lease on disk, HTTP GET podIP:8080 OK.
#   EC2 status via GET: HTTPS GET with the generated admin client cert and
#       real `kubectl get nodes|pods -o wide`: nodeName set by rk-scheduler,
#       containerStatuses[0].ready, state.running.startedAt.
#   EC3 no K3s component: no k3s/containerd/runc/crun/etcd/dockerd/kubelet/
#       kube-apiserver process in the namespace; runtime = rustkube-* only.
#   EC4 clean teardown: `kubectl delete pod` -> 404, container exited, veth +
#       IP lease + sandbox netns pin + rootfs overlay + pod cgroup gone; SIGTERM
#       -> server exit 0, no rustkube-anchor/-rt/-launch left, no leaked links.
#   EC5 SIGTERM with a LIVE pod: the server tears its owned sandbox down through
#       rt + CNI DEL before stopping its runtime -> exit 0 with zero veths, IP
#       leases, netns pins, overlay mounts, cgroups and processes left; the Pod
#       object survives and a restarted server recreates it (Running again).
#   EC6 runtime supervision: `kill -9` of rustkube-anchor WHILE A POD IS RUNNING
#       (rt exits with it) -> the server shuts down in order, tears the live pod
#       down OFFLINE (cgroup kill, CNI DEL, netns unpin, overlay unmount) and
#       exits NON-zero with zero veths, IP leases, netns pins, overlay mounts,
#       cgroups and processes left.
#
# Environment knobs:
#   RK_PROFILE=release|debug        cargo profile (default: release)
#   RK_FIRST_POD_BIN_DIR=<dir>      prebuilt rustkube{,-server-single,-anchor,-rt,-launch}
#                                   (skips cargo)
#   BUSYBOX=<path>                  static busybox for the image (default: `command -v busybox`)
#   KUBECTL=<path>                  upstream kubectl (default: pinned v1.37 from
#                                   tools/kubectl-skew-harness/versions.json, sha256-verified)
#   CNI_BIN_DIR=<dir>               explicit opt-in override: use these (unverified) CNI plugins
#                                   (default: the pinned containernetworking/plugins archive,
#                                   sha256-verified, extracted into a fresh per-run directory)
#   RK_FIRST_POD_CACHE=<dir>        download cache (default: ~/.cache/rustkube/first-pod)
#   RK_FIRST_POD_WORK=<dir>         work root (default: <repo>/target/first-pod-single-node)
#   RK_FIRST_POD_KEEP=1             keep the run's work dir
#   RK_REQUIRE_PRIVILEGED=1         fail (exit 1) instead of skipping (exit 77) when neither
#                                   root nor unprivileged user namespaces are available
#
# Usage: tools/first-pod-single-node/run.sh
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
self="$script_dir/$(basename "$0")"
repo_root=$(git -C "$script_dir/../.." rev-parse --show-toplevel 2>/dev/null || (cd "$script_dir/../.." && pwd))

POD_CIDR="10.244.0.0/16"
CNI_SUBNET="10.244.0.0/24"
CNI_GATEWAY="10.244.0.1"
CNI_BRIDGE="rkfp0"
CNI_NET="rk-first-pod"
NODE_NAME="rk-first-pod-node"
POD_NAME="first-pod"
API_PORT=6443
REG_PORT=5000
MARKER="rustkube-first-pod-ok"
CNI_PLUGINS_VERSION="v1.9.0"
CNI_PLUGINS_SHA256_AMD64="58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28"
FORBIDDEN_PROCS='^(k3s|k3s-server|k3s-agent|containerd|containerd-shim.*|runc|crun|etcd|dockerd|kubelet|kube-apiserver|kube-scheduler|conmon)$'

log() { printf '==> [first-pod] %s\n' "$*" >&2; }
die() { printf 'FAIL [first-pod] %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS [first-pod] %s\n' "$*" >&2; }

# Diagnostics only (never changes a verdict): every task's state and wait
# channel, plus the kernel stack of each task that is uninterruptible (D),
# a zombie (Z), or one of ours, so a stuck exit names the kernel wait it is
# in. Run as root; `/proc/<tid>/stack` is unreadable otherwise.
task_dump() { # <label>
    local t st comm
    {
        echo "---- task dump: $1 (kernel $(uname -r)) ----"
        ps -eLo pid,tid,ppid,pgid,stat,wchan:32,comm 2>&1
        for t in /proc/[0-9]*/task/[0-9]*; do
            st=$(awk '{ sub(/.*\) /, ""); print $1 }' "$t/stat" 2>/dev/null) || continue
            comm=$(cat "$t/comm" 2>/dev/null) || continue
            case "$st:$comm" in
                D:* | Z:* | *:rustkube* | *:busybox | *:httpd | *:unshare) ;;
                *) continue ;;
            esac
            printf '## %s state=%s comm=%s wchan=%s\n' "$t" "$st" "$comm" "$(cat "$t/wchan" 2>/dev/null)"
            cat "$t/stack" 2>/dev/null
        done
        echo "---- end task dump: $1 ----"
    } >&2
}

# --------------------------------------------------------------------------
# Inner phase: runs as (namespaced) root inside fresh net+mount+pid namespaces.
# --------------------------------------------------------------------------
inner() {
    : "${WORK:?}" "${BIN:?}" "${KUBECTL:?}" "${CNI_BIN_DIR:?}" "${CG_BASE:?}" "${IMAGE_DIR:?}"
    # rt.sock must fit sun_path (108 B): the runtime gets a private tmpfs /run.
    # Globals (not `local`): the EXIT trap runs after this function's scope is gone.
    data="$WORK/data" run="/run/rustkube" kc="$WORK/data/admin.kubeconfig"
    server_pid="" reg_pid="" server_rc="" ev="$WORK/evidence" server_log="$WORK/server.log"
    mkdir -p "$ev"

    # Every stop below is a SIGTERM. An ignored-at-entry SIGTERM is inherited by
    # every child and a non-interactive bash cannot `trap` it back, so each
    # `kill` would be a silent no-op and each `wait` after it would block (the
    # 900 s stall on ubuntu-22.04: util-linux 2.37 `unshare --fork` leaks its
    # SIG_IGN of SIGINT/SIGTERM into the child). Refuse to run like that.
    local sigign
    sigign=$(awk '/^SigIgn:/ { print $2 }' /proc/self/status)
    (( (16#$sigign >> 14) & 1 )) \
        && die "SIGTERM is ignored in the inner phase (SigIgn=$sigign): kill/wait of its children could never finish; start it through \`env --default-signal=INT,TERM\`"

    # Bounded stop of the server: signal it, then (after $2 s) SIGKILL the
    # server and every runtime process of this pid namespace (all ours).
    # Sets server_rc; never waits unboundedly.
    stop_server() { # [signal] [limit-s]
        local sig=${1:-TERM} limit=${2:-60} watchdog
        server_rc=""
        [[ -n "$server_pid" ]] || return 0
        kill "-$sig" "$server_pid" 2>/dev/null || true
        # A watchdog that fires is worth a loud note: a server that already
        # exit()ed but is not yet reapable still reports its own exit code.
        # It only claims "not reaped" when the server's /proc entry still
        # exists (an already-reaped server is not a stall).
        ( sleep "$limit"
          [[ -e "/proc/$server_pid" ]] || exit 0
          log "WARN: server $server_pid not reaped ${limit}s after SIG$sig; dumping tasks before SIGKILL"
          task_dump "stop_server SIG$sig after ${limit}s"
          kill -KILL "$server_pid" 2>/dev/null \
            && pkill -KILL -x 'rustkube-anchor|rustkube-rt|rustkube-launch' 2>/dev/null ) &
        watchdog=$!
        server_rc=0
        wait "$server_pid" || server_rc=$?
        # SIGKILL: the watchdog must stop now, whatever its SIGTERM disposition.
        kill -KILL "$watchdog" 2>/dev/null; wait "$watchdog" 2>/dev/null || true
        server_pid=""
    }

    inner_cleanup() {
        local rc=$?
        set +e
        stop_server TERM 30
        pkill -KILL -x 'rustkube-anchor|rustkube-rt|rustkube-launch' 2>/dev/null
        [[ -n "$reg_pid" ]] && kill "$reg_pid" 2>/dev/null
        if (( rc != 0 )); then
            echo "---- server log (tail) ----" >&2; tail -n 60 "$server_log" >&2
            echo "---- rustkube-rt log (tail) ----" >&2; tail -n 60 "$data/rustkube-rt.log" >&2
        fi
        return "$rc"
    }
    trap inner_cleanup EXIT

    # Private /sys for this netns (so sysfs shows only our links), keeping cgroupfs.
    mkdir -p "$WORK/.cgroupfs"
    if mount --rbind /sys/fs/cgroup "$WORK/.cgroupfs" 2>/dev/null \
        && mount -t sysfs sysfs /sys 2>/dev/null \
        && mount --move "$WORK/.cgroupfs" /sys/fs/cgroup 2>/dev/null; then
        :
    else
        log "note: could not remount /sys for the private netns (continuing with host sysfs view)"
    fi
    mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
    ip link set lo up

    # The harness lives in $CG_BASE/harness (set by the outer phase); the server
    # creates and owns $CG_BASE/rustkube/rk-managed-<pid>-<nonce> for rt.
    cg_rt="$CG_BASE/rustkube" cg_own=""

    # CNI: stock bridge + host-local in a private conf/IPAM dir.
    mkdir -p "$WORK/cni/net.d" "$WORK/cni/ipam"
    cat > "$WORK/cni/net.d/10-rk-first-pod.conflist" <<CONF
{
  "cniVersion": "1.0.0",
  "name": "$CNI_NET",
  "plugins": [
    {
      "type": "bridge",
      "bridge": "$CNI_BRIDGE",
      "isGateway": true,
      "ipMasq": false,
      "hairpinMode": true,
      "ipam": {
        "type": "host-local",
        "dataDir": "$WORK/cni/ipam",
        "ranges": [[{"subnet": "$CNI_SUBNET", "gateway": "$CNI_GATEWAY"}]],
        "routes": [{"dst": "0.0.0.0/0"}]
      }
    }
  ]
}
CONF

    # Local OCI registry (plain HTTP, loopback of this netns only).
    python3 "$script_dir/oci_registry.py" serve --dir "$IMAGE_DIR" --port "$REG_PORT" \
        --ready-file "$WORK/registry.ready" 2>"$WORK/registry.log" &
    reg_pid=$!
    for _ in $(seq 1 100); do [[ -s "$WORK/registry.ready" ]] && break; sleep 0.05; done
    [[ -s "$WORK/registry.ready" ]] || die "local OCI registry did not start"

    start_server() { # <log-suffix>
        server_log="$WORK/server-$1.log"
        log "starting rustkube server --single-node --spawn-runtime ($1)"
        # --no-coredns: this milestone proves ONE pod on an offline, unshared
        # network. The default-on CoreDNS add-on would schedule a second pod whose
        # registry.k8s.io image can never be pulled here; its sandbox (veth on the
        # bridge, lease, pod cgroup, token mount) stays up for the server's whole
        # life and fails the "nothing left after delete" check below (EC4a).
        "$BIN/rustkube" server --single-node --spawn-runtime --stop-runtime-on-exit \
            --no-coredns \
            --data-dir "$data" \
            --bind-addr "127.0.0.1:$API_PORT" \
            --metrics-bind-addr "127.0.0.1:10260" \
            --node-name "$NODE_NAME" \
            --pod-cidr "$POD_CIDR" \
            --runtime-socket "$run/rt.sock" \
            --runtime-bin-dir "$BIN" \
            --rt-cgroup-parent "$cg_rt" \
            --cni-conf-dir "$WORK/cni/net.d" \
            --cni-bin-dir "$CNI_BIN_DIR" \
            --insecure-registry "127.0.0.1:$REG_PORT" \
            --wal-fdatasync ${ALLOW_VOLATILE_WAL:+--allow-volatile-wal} \
            > "$server_log" 2>&1 &
        server_pid=$!
        local t0=$SECONDS
        until [[ -s "$kc" ]] && "$KUBECTL" --kubeconfig="$kc" --request-timeout=5s get --raw /readyz >/dev/null 2>&1; do
            kill -0 "$server_pid" 2>/dev/null || die "server exited during startup"
            (( SECONDS - t0 < 90 )) || die "timed out waiting for /readyz"
            sleep 0.2
        done
        pass "/readyz = ok after $((SECONDS - t0))s ($(grep -m1 'ready in' "$server_log" || true))"
        until [[ "$("$KUBECTL" --kubeconfig="$kc" --request-timeout=5s get node "$NODE_NAME" \
                -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" == "True" ]]; do
            (( SECONDS - t0 < 90 )) || die "timed out waiting for Node Ready"
            sleep 0.2
        done
        # The runtime runs in a server-owned subtree, never in the shared parent.
        cg_own=$(sed -n 's/.*runtime ready: .* cgroup=\([^ ]*\).*/\1/p' "$server_log" | head -n1)
        [[ "$cg_own" == "$cg_rt"/rk-managed-* && -d "$cg_own" ]] \
            || die "managed runtime cgroup '$cg_own' is not an owned subtree of $cg_rt"
    }

    # Asserts nothing of the pod/runtime survived a server exit: no runtime or
    # container processes, no cgroups under the rt parent, no mounts under the
    # data dir or runtime dir (overlays, netns pins), no veths, no IP leases.
    assert_nothing_left() { # <what>
        sleep 0.2
        if pgrep -x 'rustkube-anchor|rustkube-rt|rustkube-launch|busybox' >/dev/null; then
            ps -eo pid,ppid,comm,args >&2; die "$1: leaked runtime/container processes"
        fi
        if find "$cg_rt" -mindepth 1 -type d 2>/dev/null | grep -q .; then
            find "$cg_rt" -mindepth 1 -type d >&2; die "$1: leaked cgroups under $cg_rt"
        fi
        if grep -E " ($data|$run)/" /proc/self/mountinfo >&2; then
            die "$1: leaked mounts (overlay / netns pin) under $data or $run"
        fi
        if [[ -d "$run/sandboxes" ]] && find "$run/sandboxes" -mindepth 1 | grep -q .; then
            find "$run/sandboxes" -mindepth 1 >&2; die "$1: leaked sandbox dirs (netns pins)"
        fi
        if ip -o link show master "$CNI_BRIDGE" 2>/dev/null | grep -q .; then
            ip -o link show master "$CNI_BRIDGE" >&2; die "$1: leaked veths on $CNI_BRIDGE"
        fi
        if ip -o link show | grep -v -E ": (lo|$CNI_BRIDGE)[:@]" | grep -q .; then
            ip -o link show >&2; die "$1: leaked links"
        fi
        if find "$WORK/cni/ipam/$CNI_NET" -name '10.*' 2>/dev/null | grep -q .; then
            ls -la "$WORK/cni/ipam/$CNI_NET" >&2; die "$1: leaked host-local IP leases"
        fi
    }

    start_server initial
    "$KUBECTL" --kubeconfig="$kc" get nodes -o wide | tee "$ev/kubectl-get-nodes.txt" >&2
    pass "Node $NODE_NAME Ready (runtime cgroup $cg_own)"

    # Client cert / CA from the generated admin kubeconfig for raw HTTPS GETs.
    python3 - "$kc" "$WORK/tls" <<'PY'
import base64, os, sys, re
kc, out = sys.argv[1], sys.argv[2]
os.makedirs(out, mode=0o700, exist_ok=True)
text = open(kc).read()
for key, name in (("certificate-authority-data", "ca.crt"),
                  ("client-certificate-data", "client.crt"),
                  ("client-key-data", "client.key")):
    m = re.search(r"^\s*" + key + r":\s*(\S+)\s*$", text, re.M)
    if not m:
        raise SystemExit(f"{key} missing from {kc}")
    p = os.path.join(out, name)
    with open(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(base64.b64decode(m.group(1)))
PY
    api_get() {
        curl -sS --max-time 5 --cacert "$WORK/tls/ca.crt" --cert "$WORK/tls/client.crt" \
            --key "$WORK/tls/client.key" -o "$2" -w '%{http_code}' "https://127.0.0.1:$API_PORT$1"
    }
    pod_json="$WORK/pod.json"
    wait_pod_running() { # <timeout-s>
        local t0=$SECONDS code
        while :; do
            code=$(api_get "/api/v1/namespaces/default/pods/$POD_NAME" "$pod_json" || true)
            if [[ "$code" == 200 ]] && python3 - "$pod_json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
cs = (p.get("status", {}).get("containerStatuses") or [{}])[0]
sys.exit(0 if p.get("status", {}).get("phase") == "Running" and cs.get("ready") else 1)
PY
            then break; fi
            (( SECONDS - t0 < $1 )) || { cat "$pod_json" >&2; die "pod did not reach Running+ready in $1s"; }
            sleep 0.25
        done
        pass "pod Running+ready after $((SECONDS - t0))s"
    }
    container_pid() {
        pgrep -f '^/bin/busybox httpd -f -v -p 8080' | head -n1 || true
    }

    # ---- Create the pod with real kubectl ----
    cat > "$WORK/pod.yaml" <<POD
apiVersion: v1
kind: Pod
metadata:
  name: $POD_NAME
  namespace: default
  labels:
    app: first-pod
spec:
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 5
  containers:
  - name: web
    image: 127.0.0.1:$REG_PORT/rustkube/first-pod:v1
    imagePullPolicy: IfNotPresent
    command: ["/bin/busybox", "httpd", "-f", "-v", "-p", "8080", "-h", "/www"]
    ports:
    - containerPort: 8080
POD
    "$KUBECTL" --kubeconfig="$kc" apply -f "$WORK/pod.yaml" >&2
    wait_pod_running 120

    # ---- EC2: status via HTTPS GET (admin client cert) ----
    cp "$pod_json" "$ev/pod.json"
    local fields pod_ip pod_uid
    fields=$(python3 - "$pod_json" "$NODE_NAME" "$POD_CIDR" "$CNI_SUBNET" <<'PY'
import ipaddress, json, sys
p = json.load(open(sys.argv[1])); node, cidr, subnet = sys.argv[2:5]
spec, st = p["spec"], p["status"]
cs = st["containerStatuses"][0]
errs = []
if spec.get("nodeName") != node: errs.append(f"spec.nodeName={spec.get('nodeName')!r} != {node!r}")
if st.get("phase") != "Running": errs.append(f"phase={st.get('phase')!r}")
ip = st.get("podIP") or ""
try:
    a = ipaddress.ip_address(ip)
    if a not in ipaddress.ip_network(cidr) or a not in ipaddress.ip_network(subnet):
        errs.append(f"podIP {ip} outside {cidr} / CNI subnet {subnet}")
except ValueError:
    errs.append(f"podIP {ip!r} is not an IP")
if [x.get("ip") for x in st.get("podIPs", [])][:1] != [ip]: errs.append(f"podIPs={st.get('podIPs')!r}")
if cs.get("ready") is not True: errs.append(f"containerStatuses[0].ready={cs.get('ready')!r}")
if not (cs.get("state", {}).get("running", {}) or {}).get("startedAt"): errs.append(f"state={cs.get('state')!r}")
if not cs.get("containerID"): errs.append("containerID empty")
conds = {c["type"]: c["status"] for c in st.get("conditions", [])}
for t in ("PodScheduled", "Initialized", "ContainersReady", "Ready"):
    if conds.get(t) != "True": errs.append(f"condition {t}={conds.get(t)!r}")
if errs:
    print("\n".join(errs), file=sys.stderr); sys.exit(1)
print(ip, p["metadata"]["uid"], cs["containerID"], cs["state"]["running"]["startedAt"], st.get("hostIP"))
PY
    ) || die "pod status assertions failed (see $ev/pod.json)"
    read -r pod_ip pod_uid _cid _started _hostip <<< "$fields"
    pass "HTTPS GET /api/v1/namespaces/default/pods/$POD_NAME: nodeName=$NODE_NAME phase=Running podIP=$pod_ip ready=true startedAt=$_started containerID=$_cid"
    "$KUBECTL" --kubeconfig="$kc" get pods -o wide | tee "$ev/kubectl-get-pods-wide.txt" >&2
    grep -qE "^$POD_NAME +1/1 +Running .* $pod_ip +$NODE_NAME " "$ev/kubectl-get-pods-wide.txt" \
        || die "kubectl get pods -o wide does not show 1/1 Running $pod_ip on $NODE_NAME"
    "$KUBECTL" --kubeconfig="$kc" get pod "$POD_NAME" -o json > "$ev/kubectl-get-pod.json"
    pass "kubectl get pods -o wide: 1/1 Running $pod_ip $NODE_NAME"

    # ---- EC1: real process, namespaces, cgroup, CNI wiring, reachability ----
    local cpid
    cpid=$(container_pid)
    [[ -n "$cpid" ]] || die "container process (busybox httpd) not found"
    local ns cns hns
    for ns in net pid mnt uts ipc; do
        cns=$(readlink "/proc/$cpid/ns/$ns" 2>/dev/null || true)
        hns=$(readlink "/proc/self/ns/$ns" 2>/dev/null || true)
        [[ -n "$cns" && -n "$hns" ]] \
            || die "cannot read the $ns namespace of pid $cpid ('$cns') or of the harness ('$hns')"
        [[ "$cns" != "$hns" ]] || die "container pid $cpid shares the host $ns namespace ($cns)"
    done
    local ccg
    ccg=$(cut -d: -f3 "/proc/$cpid/cgroup")
    [[ "/sys/fs/cgroup$ccg" == "$cg_own"/* ]] || die "container cgroup $ccg not under the owned subtree $cg_own"
    [[ "$(cat "/proc/$cpid/root/www/index.html" 2>/dev/null)" == "$MARKER" ]] \
        || die "container rootfs is not the pulled image"
    # The container must never keep the launcher's (host) supplementary groups.
    local cgroups_line
    cgroups_line=$(awk '/^Groups:/{ $1=""; print }' "/proc/$cpid/status" | xargs)
    [[ -z "$cgroups_line" ]] \
        || die "container pid $cpid holds supplementary groups '$cgroups_line' (none requested)"
    pass "container pid=$cpid in own net/pid/mnt/uts/ipc namespaces, cgroup=$ccg, rootfs=OCI image, groups='$cgroups_line'"
    local veths
    veths=$(ip -o link show master "$CNI_BRIDGE" | awk -F': ' '{print $2}' | cut -d@ -f1)
    [[ -n "$veths" ]] || die "no veth attached to $CNI_BRIDGE"
    [[ -f "$WORK/cni/ipam/$CNI_NET/$pod_ip" ]] || die "no host-local lease for $pod_ip"
    ip -4 -o addr show dev "$CNI_BRIDGE" | grep -q "$CNI_GATEWAY/" || die "bridge has no gateway IP"
    local body
    body=$(curl -fsS --max-time 5 "http://$pod_ip:8080/") || die "HTTP GET http://$pod_ip:8080/ failed"
    [[ "$body" == "$MARKER" ]] || die "unexpected body from pod: $body"
    {
        echo "# ip -d link show $CNI_BRIDGE / master $CNI_BRIDGE"; ip -br link show "$CNI_BRIDGE"; ip -br link show master "$CNI_BRIDGE"
        echo "# ip -4 route"; ip -4 route
        echo "# pod netns (via /proc/$cpid/ns/net)"; nsenter --net="/proc/$cpid/ns/net" ip -4 -br addr
        echo "# curl http://$pod_ip:8080/"; echo "$body"
    } > "$ev/network.txt" 2>&1
    pass "CNI: veth $(echo "$veths" | tr '\n' ' ')on $CNI_BRIDGE, lease $pod_ip, HTTP GET http://$pod_ip:8080/ -> '$body'"

    # ---- EC3: zero K3s/containerd/runc/etcd ----
    ps -eo pid,ppid,comm,args > "$ev/ps.txt"
    if ps -eo comm= | grep -Eq "$FORBIDDEN_PROCS"; then
        cat "$ev/ps.txt" >&2; die "forbidden K3s/containerd/runc/etcd process present"
    fi
    for b in rustkube-anchor rustkube-rt; do
        pgrep -x "$b" >/dev/null || die "$b is not running"
    done
    pass "zero k3s/containerd/runc/crun/etcd/kubelet processes; runtime = rustkube-anchor + rustkube-rt"

    # ---- EC5: SIGTERM with a LIVE pod -> owned sandbox torn down, nothing left ----
    stop_server TERM 60
    (( server_rc == 0 )) || die "server exited with $server_rc on SIGTERM with a live pod"
    ! kill -0 "$cpid" 2>/dev/null || die "container pid $cpid survived SIGTERM"
    assert_nothing_left "SIGTERM with a live pod"
    grep -E 'runtime stopped|stopped$' "$server_log" >&2 || true
    pass "SIGTERM with live pod: exit 0; CNI DEL + netns unpin + overlay unmount + cgroups released; zero veths/leases/pins/mounts/cgroups/processes"

    # ---- EC5b: the Pod object survived; a restarted server recreates it ----
    start_server restart
    # The API still shows the pre-shutdown status: wait for a NEW container
    # process (EC5 proved the old one is gone) that is Running+ready and serving.
    local t0=$SECONDS new_uid new_cid
    while :; do
        if [[ "$(api_get "/api/v1/namespaces/default/pods/$POD_NAME" "$pod_json" || true)" == 200 ]]; then
            read -r new_uid new_cid pod_ip < <(python3 - "$pod_json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1])); st = p.get("status", {})
cs = (st.get("containerStatuses") or [{}])[0]
ok = st.get("phase") == "Running" and cs.get("ready") and (cs.get("state", {}).get("running"))
print(p["metadata"]["uid"], cs.get("containerID") if ok else "-", st.get("podIP") or "-")
PY
            )
            [[ "$new_uid" == "$pod_uid" ]] || die "pod UID changed across restart ($pod_uid -> $new_uid)"
            if [[ "$new_cid" != - && "$pod_ip" != - && -n "$(container_pid)" ]] \
                && body=$(curl -fsS --max-time 2 "http://$pod_ip:8080/" 2>/dev/null); then
                break
            fi
        fi
        (( SECONDS - t0 < 120 )) || { cat "$pod_json" >&2; die "pod not recreated after restart"; }
        sleep 0.25
    done
    [[ "$body" == "$MARKER" ]] || die "unexpected body from recreated pod: $body"
    cpid=$(container_pid)
    [[ -n "$cpid" ]] || die "recreated container process not found"
    pass "restart: Pod $POD_NAME (uid $pod_uid) recreated after $((SECONDS - t0))s: new container process ($new_cid) Running at $pod_ip, HTTP GET OK"

    # ---- EC4a: kubectl delete pod -> clean pod teardown ----
    "$KUBECTL" --kubeconfig="$kc" delete pod "$POD_NAME" --wait=true --timeout=90s >&2
    t0=$SECONDS
    until [[ "$(api_get "/api/v1/namespaces/default/pods/$POD_NAME" /dev/null || true)" == 404 ]]; do
        (( SECONDS - t0 < 60 )) || die "pod still present after delete"
        sleep 0.2
    done
    ! kill -0 "$cpid" 2>/dev/null || die "container pid $cpid still alive after delete"
    t0=$SECONDS
    while ip -o link show master "$CNI_BRIDGE" | grep -q . \
        || [[ -e "$WORK/cni/ipam/$CNI_NET/$pod_ip" ]] \
        || [[ -e "$run/sandboxes/$pod_uid" ]] \
        || grep -q " $data/kubelet-rt/" /proc/self/mountinfo \
        || find "$cg_own" -mindepth 1 -type d 2>/dev/null | grep -q .; do
        (( SECONDS - t0 < 30 )) || {
            ip -o link show master "$CNI_BRIDGE" >&2; ls -la "$WORK/cni/ipam/$CNI_NET" "$run/sandboxes" >&2 || true
            grep " $data/" /proc/self/mountinfo >&2 || true; find "$cg_own" -mindepth 1 -type d >&2 || true
            die "pod resources not released after delete"
        }
        sleep 0.2
    done
    "$KUBECTL" --kubeconfig="$kc" get pods -o wide > "$ev/kubectl-get-pods-after-delete.txt" 2>&1 || true
    pass "kubectl delete pod: 404, container exited, veth + IP lease + netns pin + overlay + cgroup released"

    # ---- EC4b: SIGTERM -> exit 0, no leaked runtime processes ----
    stop_server TERM 60
    (( server_rc == 0 )) || die "server exited with $server_rc on SIGTERM"
    assert_nothing_left "SIGTERM"
    grep -E 'runtime stopped|stopped$' "$server_log" >&2 || true
    pass "SIGTERM: rustkube-server-single exit 0, zero rustkube-anchor/-rt/-launch/container processes, zero leaked cgroups/mounts/veths"

    # ---- EC6: kill -9 rustkube-anchor WHILE A POD RUNS -> offline teardown, non-zero exit ----
    start_server anchor-kill
    "$KUBECTL" --kubeconfig="$kc" --request-timeout=10s apply -f "$WORK/pod.yaml" >&2
    wait_pod_running 120
    cpid=$(container_pid)
    [[ -n "$cpid" ]] || die "EC6: container process not found"
    pod_uid=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["metadata"]["uid"])' "$pod_json")
    pod_ip=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["status"]["podIP"])' "$pod_json")
    body=$(curl -fsS --max-time 5 "http://$pod_ip:8080/") || die "EC6: HTTP GET http://$pod_ip:8080/ failed"
    [[ "$body" == "$MARKER" ]] || die "EC6: unexpected body from pod: $body"
    ip -o link show master "$CNI_BRIDGE" | grep -q . || die "EC6: no veth for the live pod"
    [[ -f "$WORK/cni/ipam/$CNI_NET/$pod_ip" ]] || die "EC6: no host-local lease for $pod_ip"
    [[ -e "$run/sandboxes/$pod_uid/net" ]] || die "EC6: no netns pin for pod $pod_uid"
    grep -q " $data/kubelet-rt/" /proc/self/mountinfo || die "EC6: no rootfs overlay for the live pod"
    local apid
    apid=$(pgrep -x rustkube-anchor | head -n1)
    [[ -n "$apid" ]] || die "rustkube-anchor not running"
    log "EC6: kill -9 rustkube-anchor (pid $apid) with pod $pod_uid (container pid $cpid, $pod_ip) running"
    kill -KILL "$apid"
    t0=$SECONDS
    while [[ -e "/proc/$server_pid" && "$(awk '{print $3}' "/proc/$server_pid/stat" 2>/dev/null)" != Z ]]; do
        (( SECONDS - t0 < 90 )) || die "server kept running after rustkube-anchor was killed"
        sleep 0.2
    done
    local took=$((SECONDS - t0))
    stop_server TERM 5
    (( server_rc != 0 )) || die "server exited 0 after its runtime died"
    grep -q 'rustkube-anchor .* exited unexpectedly' "$server_log" \
        || { tail -n 30 "$server_log" >&2; die "no anchor-death diagnostic in the server log"; }
    ! kill -0 "$cpid" 2>/dev/null || die "EC6: container pid $cpid survived the anchor kill"
    [[ ! -e "$WORK/cni/ipam/$CNI_NET/$pod_ip" ]] || die "EC6: IP lease $pod_ip leaked"
    assert_nothing_left "anchor kill with a live pod"
    grep -E 'error|stopped' "$server_log" | tail -n 5 >&2 || true
    pass "kill -9 rustkube-anchor with a LIVE pod: server exited $server_rc after ${took}s; pod torn down offline (cgroup kill, CNI DEL, netns unpin, overlay unmount); zero veths/leases/pins/mounts/cgroups/processes"

    # Bounded: the registry gets 10 s to honour SIGTERM; one that does not is a
    # harness failure with a named cause, never an unbounded `wait`.
    kill "$reg_pid" 2>/dev/null || true
    local i
    for (( i = 0; i < 100; i++ )); do kill -0 "$reg_pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$reg_pid" 2>/dev/null; then
        local stuck=$reg_pid
        kill -KILL "$reg_pid" 2>/dev/null || true; wait "$reg_pid" 2>/dev/null || true; reg_pid=""
        die "local OCI registry (pid $stuck) ignored SIGTERM for 10s (SigIgn=$(awk '/^SigIgn:/ { print $2 }' /proc/self/status)); killed it"
    fi
    wait "$reg_pid" 2>/dev/null || true; reg_pid=""
    trap - EXIT
}

if [[ "${1:-}" == "__inner" ]]; then
    inner
    exit 0
fi

# --------------------------------------------------------------------------
# Outer phase: build, fetch pinned tools, build image, pick isolation mode.
# --------------------------------------------------------------------------
cache="${RK_FIRST_POD_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/rustkube/first-pod}"
mkdir -p "$cache"

fetch_pinned() { # url sha256 dest
    local url=$1 sum=$2 dest=$3
    if [[ -f "$dest" ]] && echo "$sum  $dest" | sha256sum -c --status; then return 0; fi
    log "downloading $url"
    curl -fsSL --retry 3 -o "$dest.tmp" "$url"
    echo "$sum  $dest.tmp" | sha256sum -c --status || { rm -f "$dest.tmp"; die "sha256 mismatch for $url"; }
    mv "$dest.tmp" "$dest"
}

capability_report() {
    {
        echo "---- capability report ----"
        echo "id: $(id)"
        echo "kernel: $(uname -r)"
        echo "sudo -n: $(sudo -n true 2>&1 && echo ok || true)"
        echo "unprivileged_userns_clone: $(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo n/a)"
        echo "apparmor_restrict_unprivileged_userns: $(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a)"
        echo "unshare -Ur: $(unshare --user --map-root-user true 2>&1 && echo ok || true)"
        echo "cgroup: $(stat -fc %T /sys/fs/cgroup) $(cat /proc/self/cgroup)"
        command -v capsh >/dev/null && capsh --print | head -n 2
    } >&2
}

# ---- isolation mode ----
mode="" userns_map=()
if [[ "$(id -u)" == 0 ]]; then
    mode=root
elif unshare --user --map-auto --map-root-user --net --mount \
        sh -c '[ "$(cat /proc/self/setgroups)" = allow ]' 2>/dev/null; then
    # newuidmap/newgidmap mapping: setgroups(2) allowed, so the launcher can
    # drop the host's supplementary groups for the container.
    mode=rootless userns_map=(--map-auto --map-root-user)
elif [[ -z "$(awk '/^Groups:/{ $1=""; print }' /proc/self/status | xargs)" ]] \
        && unshare --user --map-root-user --net --mount true 2>/dev/null; then
    # setgroups=deny, but the process holds NO supplementary group at all
    # (not even a copy of its primary gid): rustkube-launch verifies the raw
    # inherited list is exactly the (empty) requested set.
    mode=rootless userns_map=(--map-root-user)
else
    capability_report
    msg="needs root, or unprivileged user namespaces with newuidmap/newgidmap (/etc/subuid,subgid) when the user has supplementary groups (real namespaces, veth/bridge and cgroups are required; no fake runtime)"
    if [[ "${RK_REQUIRE_PRIVILEGED:-0}" == 1 ]]; then die "$msg"; fi
    echo "SKIP [first-pod] $msg" >&2
    exit 77
fi
[[ "$(stat -fc %T /sys/fs/cgroup)" == cgroup2fs ]] || die "cgroup v2 required"

# Rootless: re-exec inside a delegated user scope so we may create cgroups.
if [[ "$mode" == rootless && -z "${RK_FP_IN_SCOPE:-}" ]]; then
    command -v systemd-run >/dev/null || die "rootless mode needs systemd-run --user (cgroup delegation)"
    log "rootless: re-executing inside a delegated systemd --user scope"
    exec systemd-run --user --scope --quiet --collect -p Delegate=yes \
        env RK_FP_IN_SCOPE=1 "$self" "$@"
fi

# ---- binaries ----
profile="${RK_PROFILE:-release}"
if [[ -n "${RK_FIRST_POD_BIN_DIR:-}" ]]; then
    BIN=$(cd "$RK_FIRST_POD_BIN_DIR" && pwd)
else
    log "building rustkube, rustkube-server-single, rustkube-anchor, rustkube-rt (profile=$profile)"
    cargo_args=(build --locked -p rustkube -p rustkube-server-single -p rustkube-anchor -p rustkube-rt)
    [[ "$profile" == release ]] && cargo_args+=(--release)
    (cd "$repo_root" && cargo "${cargo_args[@]}")
    target_dir=$(cd "$repo_root" && cargo metadata --format-version 1 --no-deps \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
    BIN="$target_dir/$([[ "$profile" == release ]] && echo release || echo debug)"
fi
for b in rustkube rustkube-server-single rustkube-anchor rustkube-rt rustkube-launch; do
    [[ -x "$BIN/$b" ]] || die "missing binary $BIN/$b"
done

# ---- kubectl (pinned upstream dl.k8s.io build; never a k3s-built kubectl) ----
if [[ -z "${KUBECTL:-}" ]]; then
    arch=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
    read -r kurl ksum < <(python3 - "$repo_root/tools/kubectl-skew-harness/versions.json" "linux/$arch" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))["kubectl"]["1.37"]["artifacts"][sys.argv[2]]
print(a["url"], a["sha256"])
PY
    )
    fetch_pinned "$kurl" "$ksum" "$cache/kubectl-1.37"
    chmod +x "$cache/kubectl-1.37"
    KUBECTL="$cache/kubectl-1.37"
fi

if "$KUBECTL" version --client 2>/dev/null | grep -q '+k3s'; then
    die "KUBECTL=$KUBECTL is a k3s build; use an upstream kubectl (unset KUBECTL for the pinned one)"
fi

# ---- stock CNI plugins (containernetworking/plugins; not part of K3s) ----
# Default: the pinned archive, sha256-verified on EVERY run (fetch_pinned) and
# extracted into a fresh per-run directory below. CNI_BIN_DIR is an explicit,
# unverified opt-in override (never an implicit /opt/cni/bin).
cni_tgz=""
if [[ -n "${CNI_BIN_DIR:-}" ]]; then
    log "note: using unverified CNI plugins from CNI_BIN_DIR=$CNI_BIN_DIR (explicit override)"
    for p in bridge host-local; do [[ -x "$CNI_BIN_DIR/$p" ]] || die "missing CNI plugin $CNI_BIN_DIR/$p"; done
else
    [[ "$(uname -m)" == x86_64 ]] || die "set CNI_BIN_DIR (pinned plugin download is amd64-only)"
    cni_tgz="$cache/cni-plugins-linux-amd64-$CNI_PLUGINS_VERSION.tgz"
    fetch_pinned "https://github.com/containernetworking/plugins/releases/download/$CNI_PLUGINS_VERSION/cni-plugins-linux-amd64-$CNI_PLUGINS_VERSION.tgz" \
        "$CNI_PLUGINS_SHA256_AMD64" "$cni_tgz"
fi

# ---- tools used inside ----
for t in python3 curl ip nsenter pgrep unshare; do command -v "$t" >/dev/null || die "missing tool: $t"; done

BUSYBOX="${BUSYBOX:-$(command -v busybox || true)}"
[[ -n "$BUSYBOX" ]] || die "static busybox required for the hermetic image (set BUSYBOX=)"

# ---- cleanup: armed BEFORE the work dir exists and before the first cgroup
# mutation; restores the harness to the cgroup it started in ----
WORK=""
orig_cg="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
CG_BASE="" cg_created=""
outer_cleanup() {
    local rc=$?
    set +e
    # Only a cgroup base THIS run created is ever traversed or cleaned up: a
    # pre-existing CG_BASE (and anything else under it) is never touched.
    if [[ "$cg_created" == 1 && -n "$CG_BASE" && -d "$CG_BASE" ]]; then
        # Leave our subtree first (root: back to where we started; rootless: the
        # delegated scope itself cannot hold processes once it delegates, and
        # systemd collects it after we exit).
        [[ "$mode" == root ]] && echo $$ > "$orig_cg/cgroup.procs"
        # Any (failed run's) leftovers below the rt parent, deepest first.
        find "$CG_BASE" -depth -mindepth 1 -type d ! -path "$CG_BASE/harness" -exec rmdir {} \; 2>/dev/null
        [[ "$mode" == root ]] && rmdir "$CG_BASE/harness" 2>/dev/null
        [[ "$mode" == root ]] && rmdir "$CG_BASE" 2>/dev/null
    fi
    if [[ -z "$WORK" ]]; then
        :
    elif (( rc == 0 )) && [[ "${RK_FIRST_POD_KEEP:-0}" != 1 ]]; then
        # Overlay upper dirs written as namespaced root may need the namespace to delete.
        rm -rf "$WORK" 2>/dev/null \
            || unshare --user "${userns_map[@]}" rm -rf "$WORK" 2>/dev/null \
            || log "note: could not fully remove $WORK"
    else
        log "work dir kept: $WORK"
    fi
    return "$rc"
}
trap outer_cleanup EXIT

# ---- work dir + image ----
work_root="${RK_FIRST_POD_WORK:-$repo_root/target/first-pod-single-node}"
mkdir -p "$work_root"
WORK=$(mktemp -d "$work_root/run-XXXXXX")
if [[ -n "$cni_tgz" ]]; then
    # Re-verify right before use, then extract into this run's own directory.
    echo "$CNI_PLUGINS_SHA256_AMD64  $cni_tgz" | sha256sum -c --status || die "sha256 mismatch for $cni_tgz"
    CNI_BIN_DIR="$WORK/cni-bin"
    mkdir "$CNI_BIN_DIR"
    tar -xzf "$cni_tgz" -C "$CNI_BIN_DIR" ./bridge ./host-local ./loopback
    for p in bridge host-local; do [[ -x "$CNI_BIN_DIR/$p" ]] || die "missing CNI plugin $CNI_BIN_DIR/$p"; done
fi
IMAGE_DIR="$WORK/image"
python3 "$script_dir/oci_registry.py" build --busybox "$BUSYBOX" --out "$IMAGE_DIR" --marker "$MARKER" >/dev/null
ALLOW_VOLATILE_WAL=""
case "$(stat -fc %T "$WORK")" in tmpfs|ramfs) ALLOW_VOLATILE_WAL=1 ;; esac

# ---- cgroup base (the EXIT trap above is already armed) ----
if [[ "$mode" == root ]]; then
    CG_BASE="/sys/fs/cgroup/rk-first-pod-$$"
    mkdir "$CG_BASE"
    cg_created=1
else
    # The transient `systemd-run --user --scope` unit this script re-executed
    # itself in (RK_FP_IN_SCOPE=1 is set only by that exec) was created for
    # this run: its cgroup is ours (systemd collects the scope itself).
    CG_BASE="$orig_cg"
    [[ "${RK_FP_IN_SCOPE:-}" == 1 ]] && cg_created=1
fi
mkdir -p "$CG_BASE/harness"
echo $$ > "$CG_BASE/harness/cgroup.procs"
for c in memory pids cpu; do echo "+$c" > "$CG_BASE/cgroup.subtree_control" 2>/dev/null || true; done
grep -qw memory "$CG_BASE/cgroup.subtree_control" && grep -qw pids "$CG_BASE/cgroup.subtree_control" \
    || die "cannot delegate memory+pids controllers under $CG_BASE"

links_before=$(ip -o link show | awk -F': ' '{print $2}' | sort)

log "mode=$mode bin=$BIN kubectl=$("$KUBECTL" version --client 2>/dev/null | head -n1) cni=$CNI_BIN_DIR work=$WORK"
ns_args=(--net --mount --pid --fork --mount-proc --propagation private)
[[ "$mode" == rootless ]] && ns_args=(--user "${userns_map[@]}" "${ns_args[@]}")
export WORK BIN KUBECTL CNI_BIN_DIR CG_BASE IMAGE_DIR ALLOW_VOLATILE_WAL
# Bounded: a pid namespace whose init cannot finish exiting (a task that
# never dies) would otherwise hang until the CI job is cancelled.
inner_limit="${RK_FIRST_POD_INNER_TIMEOUT:-900}"
inner_rc=0
# util-linux 2.37 (ubuntu-22.04; not 2.39) `unshare --fork` sets SIGINT and
# SIGTERM to SIG_IGN before it forks, and the inner bash (and everything it
# starts) would inherit that across exec: `env --default-signal` restores the
# defaults (the inner phase refuses to run without them).
env --default-signal=INT,TERM true 2>/dev/null \
    || die "env --default-signal unsupported (needs a GNU coreutils env that has it)"
timeout --kill-after=10 "$inner_limit" unshare "${ns_args[@]}" \
    env --default-signal=INT,TERM bash "$self" __inner || inner_rc=$?
if (( inner_rc == 124 || inner_rc == 137 )); then
    task_dump "inner phase still running after ${inner_limit}s"
    die "inner phase did not finish within ${inner_limit}s (RK_FIRST_POD_INNER_TIMEOUT)"
fi
(( inner_rc == 0 )) || exit "$inner_rc"

links_after=$(ip -o link show | awk -F': ' '{print $2}' | sort)
[[ "$links_before" == "$links_after" ]] || die "host network links changed: $(diff <(echo "$links_before") <(echo "$links_after") || true)"
# rt's cgroup parent must be empty (no leaves, no processes): rmdir proves it.
if [[ -d "$CG_BASE/rustkube" ]]; then
    rmdir "$CG_BASE/rustkube" || die "rt cgroup parent $CG_BASE/rustkube is not empty"
fi
if find "$CG_BASE" -mindepth 1 -type d ! -path "$CG_BASE/harness" | grep -q .; then
    die "leaked cgroups under $CG_BASE"
fi
if [[ "${RK_FIRST_POD_KEEP:-0}" == 1 || -n "${RK_FIRST_POD_EVIDENCE:-}" ]]; then
    dest="${RK_FIRST_POD_EVIDENCE:-$WORK/evidence}"
    mkdir -p "$dest"; cp -r "$WORK/evidence/." "$dest/" 2>/dev/null || true
    log "evidence: $dest"
fi
pass "first-pod-single-node: ALL EXIT CRITERIA MET (mode=$mode)"

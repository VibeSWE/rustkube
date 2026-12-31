#!/usr/bin/env bash
# Root, on a privileged VM (gboat large, or a GitHub-hosted ubuntu runner): two booted systemd-nspawn "nodes"
# (rkA, rkB) on a private bridge for the two-node conformance venue that nightly-2n.sh drives
# (RK_2N_IFACE=host0). Host keys are generated here and pinned for the driver user (no TOFU).
# Usage: setup-nspawn.sh <driver-user>
# Env: RK_NSPAWN_MIRROR (debootstrap mirror), RK_NSPAWN_DNS (node resolver(s), space-separated; default the
# GCE metadata resolver, so set it off GCE, e.g. "1.1.1.1 8.8.8.8" on GitHub runners), RK_NSPAWN_NET (the
# bridge /24 as its first three octets; default 10.77.0: bridge .1, rkA .11, rkB .12), RK_NSPAWN_LOOP (default 0:
# the number of host loop devices /dev/loop0..N-1 bound into both nodes with /dev/loop-control, for the storage
# e2e venue's local block volumes; off for the conformance venue), RK_NSPAWN_NFS (default 0: set to 1 to install
# nfs-common and load NFS kernel modules for in-tree NFS / NFSv3 volume e2e tests; off for conformance),
# RK_NSPAWN_NODES (default "rkA rkB": the nodes to boot, rkA .11 up to rkH .18; more than two for the zones e2e tier),
# RK_NSPAWN_SECURITY (default 0: set to 1 for nodes with AppArmor (securityfs, the parser and its includes) and
# subordinate IDs for user `kubelet`, as an Ubuntu server has them, for the AppArmor and user namespace specs),
# RK_NSPAWN_NODE_SSH (default 0: set to 1 to give root on the first node a key to every node, for the specs that
# stop a node's kubelet over SSH; nightly-2n.sh RK_2N_E2E_SSH=1 uses it),
# RK_NSPAWN_XFS (default 0: set to 1 to install xfsprogs and load xfs module for VolumeSourceXFS tests).
# RK_NSPAWN_LOCAL_SSD=1 exposes a separate pre-mounted filesystem per node
# for local-volume tests. See tools/e2e-extended/local_ssd.py for the layout.
# RK_NSPAWN_DATA_DISK=1 uses the guest disk created by prepare-lab-disk.sh.
# Attach it as virtio-blk with serial=rk-lab-data. Each node gets a separate
# directory. Mount it again before restarting nodes after a guest reboot.
set -euo pipefail
exec 9>/var/tmp/setup-nspawn.lock; flock -n 9 || { echo "another setup-nspawn.sh is running"; exit 75; }
DRV=${1:?driver user}
DH=$(getent passwd "$DRV" | cut -d: -f6)
S=$DH/.ssh   # the driver's key, pinned known_hosts and ssh config for rkA/rkB
export DEBIAN_FRONTEND=noninteractive
# No host package upgrades during a run: on 2026-12-08 apt-daily-upgrade upgraded systemd mid-run, PID 1
# re-executed and restarted systemd-nspawn@rk*, killing both nodes (F-066 repro). Stop + mask before anything.
systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
systemctl mask apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service >/dev/null 2>&1 || true
for i in $(seq 1 120); do pgrep -x unattended-upgr >/dev/null || pgrep -f '^/usr/bin/python3 /usr/bin/unattended-upgrade' >/dev/null || break; sleep 2; done
# The regional GCE mirror stalled for minutes per package on 2026-12-08; archive.ubuntu.com did not.
MIRROR=${RK_NSPAWN_MIRROR:-http://archive.ubuntu.com/ubuntu/}
DNS=${RK_NSPAWN_DNS:-169.254.169.254}
[[ "$DNS" =~ ^[0-9a-fA-F:.\ ]+$ ]] || { echo "bad RK_NSPAWN_DNS '$DNS'"; exit 2; }
LOOPS=${RK_NSPAWN_LOOP:-0}
[[ "$LOOPS" =~ ^[0-9]{1,2}$ ]] || { echo "bad RK_NSPAWN_LOOP '$LOOPS' (0..99)"; exit 2; }
NFS=${RK_NSPAWN_NFS:-0}
[[ "$NFS" =~ ^[01]$ ]] || { echo "bad RK_NSPAWN_NFS '$NFS' (0 or 1)"; exit 2; }
XFS=${RK_NSPAWN_XFS:-0}
[[ "$XFS" =~ ^[01]$ ]] || { echo "bad RK_NSPAWN_XFS '$XFS' (0 or 1)"; exit 2; }
SEC=${RK_NSPAWN_SECURITY:-0}
[[ "$SEC" =~ ^[01]$ ]] || { echo "bad RK_NSPAWN_SECURITY '$SEC' (0 or 1)"; exit 2; }
NSSH=${RK_NSPAWN_NODE_SSH:-0}
[[ "$NSSH" =~ ^[01]$ ]] || { echo "bad RK_NSPAWN_NODE_SSH '$NSSH' (0 or 1)"; exit 2; }
NODES=${RK_NSPAWN_NODES:-rkA rkB}
[[ "$NODES" =~ ^rk[A-H](\ rk[A-H])*$ ]] || { echo "bad RK_NSPAWN_NODES '$NODES' (rkA .. rkH, space-separated)"; exit 2; }
NET=${RK_NSPAWN_NET:-10.77.0}
[[ "$NET" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || { echo "bad RK_NSPAWN_NET '$NET'"; exit 2; }
node_ip() { echo "$NET.$(($(printf '%d' "'${1#rk}") - 54))"; } # rkA .11, rkB .12, ... ("A" is 65)
LOCAL_SSD=${RK_NSPAWN_LOCAL_SSD:-0}
[[ $LOCAL_SSD =~ ^[01]$ ]] || { echo "bad RK_NSPAWN_LOCAL_SSD"; exit 2; }
declare -A SSD_BINDS=()
if [[ $LOCAL_SSD == 1 ]]; then
  # NODES is validated above. Never silently fall back to the root filesystem.
  read -ra node_list <<< "$NODES"
  bindings=$(python3 -IB "$(dirname "$0")/../e2e-extended/local_ssd.py" "${node_list[@]}")
  while read -r node bind; do SSD_BINDS[$node]=$bind; done <<< "$bindings"
fi
DATA_DISK=${RK_NSPAWN_DATA_DISK:-0}
[[ "$DATA_DISK" =~ ^[01]$ ]] || { echo "bad RK_NSPAWN_DATA_DISK"; exit 2; }
# Give one node a separate flush queue. Set RK_NSPAWN_SECOND_DISK_NODE
# to rkB when the remote rk-lab-data SSD has lower tail latency than the
# local rk-control disk, or rkA when the local disk is faster.
SECOND_NODE=${RK_NSPAWN_SECOND_DISK_NODE:-}
NETPOOL=${RK_NSPAWN_NETPOOL:-0}
[[ $NETPOOL =~ ^[01]$ ]] || exit 2
if [[ -n $SECOND_NODE ]]; then
  [[ $SECOND_NODE =~ ^rk[A-H]$ && " $NODES " == *" $SECOND_NODE "* ]] || exit 2
fi
if [[ -n $SECOND_NODE || $NETPOOL == 1 ]]; then
  [[ $DATA_DISK == 1 ]] || { echo "set RK_NSPAWN_DATA_DISK=1" >&2; exit 2; }
fi
mount_lab_disk() {
  local label=$1 disk=/dev/disk/by-id/virtio-$1 data=/mnt/$1
  [[ -b $disk && $(blkid -s LABEL -o value "$disk") == "$label" ]] || {
    echo "missing dedicated $label disk" >&2; exit 1
  }
  mkdir -p "$data"
  mountpoint -q "$data" || mount -t ext4 -o noatime,nodiscard "$disk" "$data"
  findmnt -n -t ext4 -S "$(readlink -f "$disk")" -M "$data" >/dev/null
}
if [[ $DATA_DISK == 1 ]]; then mount_lab_disk rk-lab-data; fi
if [[ -n $SECOND_NODE ]]; then mount_lab_disk rk-control; fi
if [[ $NETPOOL == 1 ]]; then
  [[ $LOOPS != 0 ]] || { echo "network block needs RK_NSPAWN_LOOP" >&2; exit 2; }
  install -d /mnt/rk-lab-data/pool
fi
apt-get -o Acquire::Retries=5 update -q >/dev/null
apt-get -o Acquire::Retries=5 install -y -q systemd-container debootstrap >/dev/null
modprobe -a overlay br_netfilter nf_tables nf_conntrack veth ip_tables iptable_nat iptable_filter xt_MASQUERADE \
  xt_conntrack xt_comment xt_mark nft_chain_nat nft_masq nft_ct nft_compat sctp 2>/dev/null || true
if [ "$NFS" = "1" ]; then
  modprobe -a nfs nfsv3 nfsv4 nfsd 2>/dev/null || true
fi
if [ "$XFS" = "1" ]; then
  modprobe -a xfs 2>/dev/null || true
fi
sysctl -qw net.ipv4.ip_forward=1
# Bridged node<->node frames must not traverse the HOST's iptables.
sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0 || true

B=/var/lib/machines/rkbase
PKGS=systemd,systemd-sysv,systemd-resolved,dbus,openssh-server,sudo,python3,iptables,nftables,iproute2,curl,ca-certificates,kmod,procps,util-linux,conntrack,tar,xz-utils,less,iputils-ping
if [ "$NFS" = "1" ]; then PKGS="$PKGS,nfs-common"; fi
if [ "$XFS" = "1" ]; then PKGS="$PKGS,xfsprogs"; fi
if [ "$SEC" = "1" ]; then PKGS="$PKGS,apparmor,uidmap"; fi
if [ ! -x "$B/usr/bin/python3" ] || [ ! -e "$B/.rk-debootstrap-ok" ] || { [ "$NFS" = "1" ] && [ ! -x "$B/sbin/mount.nfs" ]; } || { [ "$XFS" = "1" ] && [ ! -x "$B/sbin/mkfs.xfs" ]; } || { [ "$SEC" = "1" ] && [ ! -x "$B/usr/bin/getsubids" ]; }; then
  rm -rf "$B"
  debootstrap --variant=minbase --components=main,universe \
    --include="$PKGS" \
    noble "$B" "$MIRROR" >/var/tmp/debootstrap.log 2>&1 || { tail -20 /var/tmp/debootstrap.log; exit 1; }
  touch "$B/.rk-debootstrap-ok"
fi
chroot "$B" bash -c 'id rk >/dev/null 2>&1 || useradd -m -s /bin/bash rk; echo "rk ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/rk; chmod 0440 /etc/sudoers.d/rk
  systemctl enable systemd-networkd systemd-resolved ssh >/dev/null 2>&1; systemctl mask systemd-networkd-wait-online >/dev/null 2>&1 || true
  rm -f /etc/ssh/ssh_host_*'
if [ "$SEC" = "1" ]; then
  # 110 pods x 65536 IDs, far from the default range so a kubelet that ignores the setting shows up.
  chroot "$B" bash -c 'id kubelet >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin kubelet
    echo kubelet:2147483648:7208960 > /etc/subuid; cp /etc/subuid /etc/subgid'
fi

# Driver key
install -d -m 0700 -o "$DRV" -g "$DRV" "$S"
[ -s "$S/id_ed25519" ] || sudo -u "$DRV" ssh-keygen -q -t ed25519 -N '' -f "$S/id_ed25519"
: > "$S/known_hosts_rk"

# Keep the host's systemd-networkd off the bridge and the container veths (it would configure vb-*).
printf '[Match]\nName=vb-rk* br-rk\n\n[Link]\nUnmanaged=yes\n' > /etc/systemd/network/05-rk-pilot-unmanaged.network
networkctl reload 2>/dev/null || true
ip link show br-rk >/dev/null 2>&1 || { ip link add br-rk type bridge; ip addr add "$NET.1/24" dev br-rk; }
ip link set br-rk up
iptables -t nat -C POSTROUTING -s "$NET.0/24" ! -o br-rk -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s "$NET.0/24" ! -o br-rk -j MASQUERADE
iptables -C FORWARD -i br-rk -j ACCEPT 2>/dev/null || iptables -I FORWARD -i br-rk -j ACCEPT
iptables -C FORWARD -o br-rk -j ACCEPT 2>/dev/null || iptables -I FORWARD -o br-rk -j ACCEPT

mkdir -p /etc/systemd/nspawn
# Venue fixes from the rc1 run (F-066). (1) rustkube-rt refuses cpu limits unless the cpu controller reaches
# its cgroup: CPUWeight on the nspawn unit makes the host enable cpu down to the container payload, and the
# system.slice drop-in below makes the container's systemd enable +cpu in the container root's subtree.
# (2) nspawn mounts /proc/sys read-only; pod sysctls (kernel.shm_rmid_forced, ...) need it writable.
# (3) Disable nspawn's inherited seccomp filter (SYSTEMD_SECCOMP=0) so node PID 1 and unconfined pods run with
#     Seccomp: 0 (matching a real Linux node) while allowing bpf(2) for rustkube-rt device cgroups (F-301);
#     RuntimeDefault/Localhost pods still get Seccomp: 2 from rustkube-rt's own container seccomp filter.
# (4) Allow mknod-only (`m`, never `r`/`w`) for arbitrary character and block devices (`c *:* m`, `b *:* m`)
#     under systemd-nspawn@.service's `DevicePolicy=closed`, matching a real Linux node and rustkube-rt's
#     `RUNC_DEFAULT_ALLOW`. Upstream HostPathType Block/Character Device e2e specs run `mknod ... b/c 89 1`
#     inside a non-privileged test pod; without this, the ancestor nspawn device cgroup rejects mknod (EPERM).
mkdir -p /etc/systemd/system/systemd-nspawn@.service.d
printf '[Service]\nDelegate=yes\nCPUWeight=100\nEnvironment=SYSTEMD_NSPAWN_API_VFS_WRITABLE=yes\nEnvironment=SYSTEMD_SECCOMP=0\nDeviceAllow=char-* m\nDeviceAllow=block-* m\n' \
  > /etc/systemd/system/systemd-nspawn@.service.d/10-rk-venue.conf
# (5) Opt-in loop devices (storage venue): the upstream local-volume e2e driver runs `losetup -f` on the
# node, so the node needs /dev/loop-control plus device nodes for whatever index the kernel hands out.
LOOP_BINDS=""
loop_rules=/etc/tmpfiles.d/rk-nspawn-loop.conf
loop_module=/etc/modules-load.d/rk-nspawn-loop.conf
if [ "$LOOPS" -gt 0 ]; then
  modprobe loop 2>/dev/null || true
  [ -c /dev/loop-control ] || { echo "RK_NSPAWN_LOOP=$LOOPS but the host has no /dev/loop-control"; exit 1; }
  printf '[Service]\nDeviceAllow=/dev/loop-control rwm\nDeviceAllow=block-loop rwm\n' \
    > /etc/systemd/system/systemd-nspawn@.service.d/20-rk-loop.conf
  LOOP_BINDS="Bind=/dev/loop-control"
  # /dev is volatile. Recreate the otherwise missing high loop indices
  # before nspawn binds them on subsequent boots of the storage guest.
  mkdir -p /etc/tmpfiles.d /etc/modules-load.d
  printf 'loop\n' > "$loop_module"
  : > "$loop_rules"
  for i in $(seq 0 $((LOOPS - 1))); do
    printf 'b /dev/loop%s :0660 - - - 7:%s\n' "$i" "$i" >> "$loop_rules"
    LOOP_BINDS="$LOOP_BINDS
Bind=/dev/loop$i"
  done
  systemd-tmpfiles --create "$loop_rules"
else
  rm -f /etc/systemd/system/systemd-nspawn@.service.d/20-rk-loop.conf "$loop_rules" "$loop_module"
fi
systemctl daemon-reload
NK=$(mktemp -d); trap 'rm -rf "$NK"' EXIT
[ "$NSSH" = 0 ] || { ssh-keygen -q -t ed25519 -N '' -f "$NK/key"; echo rk > "$NK/user"; }
for M in $NODES; do
  R=/var/lib/machines/$M; IP=$(node_ip "$M")
  # machinectl terminate returns before nspawn has unmounted the guest.
  # Wait for the unit that machinectl start created before replacing its root.
  systemctl stop "systemd-nspawn@$M.service"
  if machinectl show "$M" >/dev/null 2>&1; then
    echo "VENUE_BROKEN $M: machine still registered after stopping nspawn" >&2
    exit 1
  fi
  rm -rf "$R"; cp -a "$B" "$R"
  echo "$M" > "$R/etc/hostname"; printf '127.0.0.1 localhost\n127.0.1.1 %s\n' "$M" > "$R/etc/hosts"
  mkdir -p "$R/etc/systemd/network"
  mkdir -p "$R/etc/systemd/system/system.slice.d"
  printf '[Slice]\nCPUWeight=100\n' > "$R/etc/systemd/system/system.slice.d/10-rk-cpu.conf"
  # Minimal containerd config so upstream NodeSupportsPreconfiguredRuntimeClassHandler
  # detects the `test-handler` RuntimeClass fixture instead of skipping it.
  mkdir -p "$R/etc/containerd"
  printf '[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.test-handler]\n' \
    > "$R/etc/containerd/config.toml"
  printf '[Match]\nName=host0\n\n[Network]\nAddress=%s/24\nGateway=%s.1\nDNS=%s\n' "$IP" "$NET" "$DNS" > "$R/etc/systemd/network/10-host0.network"
  ssh-keygen -q -t ed25519 -N '' -f "$R/etc/ssh/ssh_host_ed25519_key" -C "$M"
  RKH=$(chroot "$R" getent passwd rk | cut -d: -f6)/.ssh   # the node user's ssh dir, inside the node root
  install -d -m 0700 "$R$RKH"; cp "$S/id_ed25519.pub" "$R$RKH/authorized_keys"
  if [ "$NSSH" = 1 ]; then
    install -d -m 0700 "$R/var/lib/rk-e2e-ssh"
    touch "$R/var/lib/rk-e2e-ssh/nspawn"
    cat "$NK/key.pub" >> "$R$RKH/authorized_keys"
    chroot "$R" usermod -aG systemd-journal rk # the specs read a node's journal without sudo
    [ "$M" != "${NODES%% *}" ] || install -m 0600 "$NK/key" "$NK/user" "$R/var/lib/rk-e2e-ssh/"
  fi
  chroot "$R" chown -R rk:rk "$RKH"
  echo "$IP $(cut -d' ' -f1,2 "$R/etc/ssh/ssh_host_ed25519_key.pub")" >> "$S/known_hosts_rk"
  echo "$M $(cut -d' ' -f1,2 "$R/etc/ssh/ssh_host_ed25519_key.pub")" >> "$S/known_hosts_rk"
  # No SystemCallFilter= here: 10-rk-venue.conf sets SYSTEMD_SECCOMP=0 so bpf(2) works for rustkube-rt
  # device cgroups (F-301) AND unconfined pods observe Seccomp: 0 (not an inherited nspawn filter).
  cat > "/etc/systemd/nspawn/$M.nspawn" <<EOF
[Exec]
Boot=yes
Capability=all
PrivateUsers=no
[Network]
Bridge=br-rk
EOF
  if [[ $DATA_DISK == 1 ]]; then
    data=/mnt/rk-lab-data
    if [[ $M == "$SECOND_NODE" ]]; then data=/mnt/rk-control; fi
    install -d -m 0700 "$data/$M"
    printf '[Files]\nBind=%s/%s:/var/lib/rk-two-node\n' "$data" "$M" >> "/etc/systemd/nspawn/$M.nspawn"
  fi
  if [[ $NETPOOL == 1 ]]; then
    printf 'Bind=/mnt/rk-lab-data/pool:/srv/rk-netpool\n' >> "/etc/systemd/nspawn/$M.nspawn"
  fi
  if [[ $LOCAL_SSD == 1 ]]; then
    printf '[Files]\n%s\n' "${SSD_BINDS[$M]}" >> "/etc/systemd/nspawn/$M.nspawn"
  fi
  if [ -n "$LOOP_BINDS" ]; then printf '[Files]\n%s\n' "$LOOP_BINDS" >> "/etc/systemd/nspawn/$M.nspawn"; fi
  grep -q "^$IP $M\$" /etc/hosts || echo "$IP $M" >> /etc/hosts
done
chown "$DRV:$DRV" "$S/known_hosts_rk"
: > "$S/config"
for M in $NODES; do
  printf 'Host %s\n  HostName %s\n' "$M" "$(node_ip "$M")" >> "$S/config"
done
cat >> "$S/config" <<EOF
Host $NODES
  User rk
  IdentityFile $S/id_ed25519
  UserKnownHostsFile $S/known_hosts_rk
  StrictHostKeyChecking yes
  CheckHostIP no
EOF
chown "$DRV:$DRV" "$S/config"; chmod 0600 "$S/config"
if [ "${RK_2N_DUAL_STACK:-}" = 1 ]; then
  [ "$NODES" = "rkA rkB" ] || { echo "dual-stack requires rkA rkB"; exit 2; }
  modprobe sctp
  modprobe ip6table_nat
  if [ "${RK_2N_IPV6_EGRESS:-}" = 1 ]; then
    ip -6 route show default | grep -q '^default' || { echo "ipv6-egress requires an IPv6 default route"; exit 4; }
    sysctl -qw net.ipv6.conf.all.forwarding=1
    ip -6 addr add fd77:1::ff/64 dev br-rk nodad
    ip6tables -t nat -A POSTROUTING -s fd77:1::/64 ! -o br-rk -j MASQUERADE
    ip6tables -I FORWARD -i br-rk -s fd77:1::/64 -j ACCEPT
    ip6tables -I FORWARD -o br-rk -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  fi
fi
for M in $NODES; do machinectl start "$M"; done
for M in $NODES; do
  for i in $(seq 1 60); do sudo -u "$DRV" ssh -o BatchMode=yes -o ConnectTimeout=3 "$M" true 2>/dev/null && break; sleep 2; done
  if [ "${RK_2N_DUAL_STACK:-}" = 1 ]; then
    case "$M" in rkA) local_id=1; peer=2 ;; rkB) local_id=2; peer=1 ;; esac
    # Locally generated packets need an initial route before nftables OUTPUT
    # can DNAT the Service VIP. The isolated nodes have no IPv6 default route.
    sudo -u "$DRV" ssh -o BatchMode=yes "$M" "sudo -n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.host0.disable_ipv6=0 net.ipv6.conf.all.forwarding=1 &&
      sudo -n ip -6 addr add fd77:1::$local_id/64 dev host0 nodad &&
      sudo -n ip -6 route add fd77:3::/112 dev host0 src fd77:1::$local_id &&
      sudo -n ip -6 route add fd77:2:0:$peer::/64 via fd77:1::$peer dev host0"
    if [ "${RK_2N_IPV6_EGRESS:-}" = 1 ]; then
      sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'sudo -n ip -6 route add default via fd77:1::ff dev host0'
    fi
  fi
  # Fail closed: a venue without these turns ~20 conformance specs into venue failures.
  sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control && sudo -n test -w /proc/sys/kernel/shm_rmid_forced && grep -Eq "^Seccomp:[[:space:]]+0$" /proc/self/status' || {
    echo "VENUE_BROKEN $M: cpu not in container root subtree_control, /proc/sys read-only, or Seccomp != 0"
    sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'cat /sys/fs/cgroup/cgroup.controllers /sys/fs/cgroup/cgroup.subtree_control; grep " /proc/sys " /proc/self/mounts; grep "^Seccomp:" /proc/self/status' || true
    cat /sys/fs/cgroup/cgroup.subtree_control /sys/fs/cgroup/machine.slice/cgroup.subtree_control 2>&1 || true
    exit 1; }
  # Fail closed: verify mknod of arbitrary char/block device nodes works under DeviceAllow=char-*/block-* m.
  sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'd=$(mktemp -d) && trap "rm -rf \"\$d\"" EXIT && sudo -n mknod "$d/c" c 89 1 && sudo -n mknod "$d/b" b 89 1' || {
    echo "VENUE_BROKEN $M: mknod c/b 89 1 denied (check DeviceAllow=char-*/block-* m)"
    exit 1; }
  if [ "$NFS" = "1" ]; then
    sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'test -x /sbin/mount.nfs' || {
      echo "VENUE_BROKEN $M: RK_NSPAWN_NFS=1 but /sbin/mount.nfs is missing"
      exit 1; }
  fi
  if [ "$XFS" = "1" ]; then
    sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'test -x /sbin/mkfs.xfs' || {
      echo "VENUE_BROKEN $M: RK_NSPAWN_XFS=1 but /sbin/mkfs.xfs is missing"
      exit 1; }
  fi
  if [ "$SEC" = "1" ]; then
    # nspawn leaves securityfs and /sys/module out (it mounts six directories of sysfs), so the node would look
    # like one without AppArmor: a kubelet reads both, and `enabled` below is what it reads.
    sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'sudo -n mount -t securityfs securityfs /sys/kernel/security &&
      T=$(mktemp -d) && sudo -n mount -t sysfs sysfs "$T" && sudo -n mkdir -p /sys/module &&
      sudo -n mount --bind "$T/module" /sys/module && sudo -n umount "$T" && rmdir "$T" &&
      sudo -n test -d /sys/kernel/security/apparmor && [ "$(cat /sys/module/apparmor/parameters/enabled)" = Y ] &&
      test -x /sbin/apparmor_parser && getsubids kubelet' || {
      echo "VENUE_BROKEN $M: RK_NSPAWN_SECURITY=1 but AppArmor or the subordinate IDs of user kubelet are missing"
      exit 1; }
  fi
  sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'echo "$(hostname) up: $(sudo -n id -u) $(stat -fc %T /sys/fs/cgroup) $(systemctl is-system-running)"; ip -4 -o addr show host0 | awk "{print \$4}"; curl -sS -o /dev/null -w "egress %{http_code}\n" https://dl.k8s.io/'
done
echo SETUP_NSPAWN_OK

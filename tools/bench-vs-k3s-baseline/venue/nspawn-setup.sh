#!/usr/bin/env bash
# Root, on a privileged gboat VM: three booted systemd-nspawn "nodes" rkn1..rkn3 (10.77.0.11-13) on the
# private bridge br-rk, reachable from root over ssh with pinned host keys (no TOFU). Copied from the
# two-node conformance venue (~/.cache/rk-conformance/two-node/setup-nspawn.sh) with its venue fixes:
#   * apt timers / unattended-upgrades stopped + masked before anything (F-066: a mid-run systemd upgrade
#     re-executed PID 1 and restarted systemd-nspawn@rk*, killing the nodes);
#   * archive.ubuntu.com mirror (the regional GCE mirror stalled for minutes per package);
#   * cpu controller delegated down to the container payload + writable /proc/sys, checked fail-closed
#     (VENUE_BROKEN) on every node;
# plus, for the K3s side of F-087, /dev/kmsg bound into each node (kubelet reads it). Same venue for both
# systems: the RustKube run gets the identical nodes.
# Env: RK_NSPAWN_MIRROR (debootstrap mirror), RK_NSPAWN_DNS (node resolver(s), space-separated; default the
# gboat metadata resolver 169.254.169.254, which other hosts such as GitHub runners lack: pass e.g. "1.1.1.1 8.8.8.8").
set -euo pipefail
exec 9>/var/tmp/setup-nspawn.lock; flock -n 9 || { echo "another nspawn-setup.sh is running"; exit 75; }
NODES=(rkn1 rkn2 rkn3)
DH=/root
export DEBIAN_FRONTEND=noninteractive
systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
systemctl mask apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service >/dev/null 2>&1 || true
for _ in $(seq 1 120); do pgrep -x unattended-upgr >/dev/null || pgrep -f '^/usr/bin/python3 /usr/bin/unattended-upgrade' >/dev/null || break; sleep 2; done
MIRROR=${RK_NSPAWN_MIRROR:-http://archive.ubuntu.com/ubuntu/}
DNS=${RK_NSPAWN_DNS:-169.254.169.254}
[[ "$DNS" =~ ^[0-9a-fA-F:.\ ]+$ ]] || { echo "bad RK_NSPAWN_DNS '$DNS'"; exit 2; }
DNS_LINES=$(for d in $DNS; do printf 'DNS=%s\\n' "$d"; done)
echo "node resolvers: $DNS"
# Mount targets at or under <root>, deepest first (findmnt -r escapes blanks as \xNN). Non-zero when the mount
# table cannot be read: the caller then refuses to touch the root (fail closed).
mounts_under() {
  local all
  all=$(findmnt -rn -o TARGET) || return 1
  printf '%s\n' "$all" | while IFS= read -r t; do
    t=$(printf '%b' "$t")
    case $t in "$1" | "$1"/*) printf '%s\n' "$t" ;; esac
  done | sort -r
}
apt-get update -q >/dev/null
apt-get install -y -q systemd-container debootstrap >/dev/null
modprobe -a overlay br_netfilter nf_tables nf_conntrack veth vxlan ip_tables iptable_nat iptable_filter xt_MASQUERADE \
  xt_conntrack xt_comment xt_mark nft_chain_nat nft_masq nft_ct nft_compat 2>/dev/null || true
sysctl -qw net.ipv4.ip_forward=1
# Bridged node<->node frames must not traverse the HOST's iptables.
sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0 || true

B=/var/lib/machines/rkbase
if [ ! -x "$B/usr/bin/python3" ] || [ ! -e "$B/.rk-debootstrap-ok" ]; then
  rm -rf "$B"
  debootstrap --variant=minbase --components=main,universe \
    --include=systemd,systemd-sysv,systemd-resolved,dbus,openssh-server,sudo,python3,iptables,nftables,iproute2,curl,ca-certificates,kmod,procps,util-linux,conntrack,tar,xz-utils,less,iputils-ping \
    noble "$B" "$MIRROR" >/var/tmp/debootstrap.log 2>&1 || { tail -20 /var/tmp/debootstrap.log; exit 1; }
  touch "$B/.rk-debootstrap-ok"
fi
chroot "$B" bash -c 'id rk >/dev/null 2>&1 || useradd -m -s /bin/bash rk; echo "rk ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/rk; chmod 0440 /etc/sudoers.d/rk
  systemctl enable systemd-networkd systemd-resolved ssh >/dev/null 2>&1; systemctl mask systemd-networkd-wait-online >/dev/null 2>&1 || true
  rm -f /etc/ssh/ssh_host_*'

install -d -m 0700 "$DH/.ssh"
[ -s "$DH/.ssh/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -f "$DH/.ssh/id_ed25519"
: > "$DH/.ssh/known_hosts_rk"

# Keep the host's systemd-networkd off the bridge and the container veths.
printf '[Match]\nName=vb-rk* br-rk\n\n[Link]\nUnmanaged=yes\n' > /etc/systemd/network/05-rk-pilot-unmanaged.network
networkctl reload 2>/dev/null || true
ip link show br-rk >/dev/null 2>&1 || { ip link add br-rk type bridge; ip addr add 10.77.0.1/24 dev br-rk; }
ip link set br-rk up
iptables -t nat -C POSTROUTING -s 10.77.0.0/24 ! -o br-rk -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s 10.77.0.0/24 ! -o br-rk -j MASQUERADE
iptables -C FORWARD -i br-rk -j ACCEPT 2>/dev/null || iptables -I FORWARD -i br-rk -j ACCEPT
iptables -C FORWARD -o br-rk -j ACCEPT 2>/dev/null || iptables -I FORWARD -o br-rk -j ACCEPT

# Venue fixes from the rc1 run (F-066): CPUWeight on the nspawn unit makes the host enable cpu down to the
# container payload, the system.slice drop-in makes the container's systemd enable +cpu in its root
# subtree; nspawn mounts /proc/sys read-only unless SYSTEMD_NSPAWN_API_VFS_WRITABLE=yes.
mkdir -p /etc/systemd/nspawn /etc/systemd/system/systemd-nspawn@.service.d
# DeviceAllow: the unit's device cgroup otherwise denies the bound /dev/kmsg (EPERM on open; K3s kubelet
# exits 'open /dev/kmsg: operation not permitted', F-087 smoke 2026-12-08).
printf '[Service]\nDelegate=yes\nCPUWeight=100\nEnvironment=SYSTEMD_NSPAWN_API_VFS_WRITABLE=yes\nDeviceAllow=/dev/kmsg rw\n' \
  > /etc/systemd/system/systemd-nspawn@.service.d/10-rk-venue.conf
systemctl daemon-reload
n=10
cfg=""
for M in "${NODES[@]}"; do
  n=$((n + 1)); R=/var/lib/machines/$M; IP=10.77.0.$n
  # A node left by an earlier run on this host (GitHub-runner pair job): wait until it is gone, detach every
  # mount still under its root, and remove the root only once the mount table shows none left (a same-filesystem
  # bind mount is invisible to --one-file-system). Any failure to list, detach or verify is VENUE_BROKEN.
  machinectl terminate "$M" 2>/dev/null || true
  for _ in $(seq 1 60); do machinectl show "$M" >/dev/null 2>&1 || break; sleep 1; done
  machinectl show "$M" >/dev/null 2>&1 && { echo "VENUE_BROKEN $M: earlier node still running after 60 s"; exit 1; }
  under=$(mounts_under "$R") || { echo "VENUE_BROKEN $M: cannot read the mount table (findmnt failed)"; exit 1; }
  while IFS= read -r t; do
    [ -n "$t" ] || continue
    umount -l "$t" || { echo "VENUE_BROKEN $M: cannot detach $t"; exit 1; }
  done <<<"$under"
  left=$(mounts_under "$R") || { echo "VENUE_BROKEN $M: cannot read the mount table (findmnt failed)"; exit 1; }
  [ -z "$left" ] || { echo "VENUE_BROKEN $M: mount(s) still under $R after detach: $left"; exit 1; }
  rm -rf --one-file-system "$R"
  [ ! -e "$R" ] || { echo "VENUE_BROKEN $M: $R could not be removed (a mount left under it?)"; exit 1; }
  cp -a "$B" "$R"
  echo "$M" > "$R/etc/hostname"; printf '127.0.0.1 localhost\n127.0.1.1 %s\n' "$M" > "$R/etc/hosts"
  mkdir -p "$R/etc/systemd/network" "$R/etc/systemd/system/system.slice.d"
  printf '[Slice]\nCPUWeight=100\n' > "$R/etc/systemd/system/system.slice.d/10-rk-cpu.conf"
  printf '[Match]\nName=host0\n\n[Network]\nAddress=%s/24\nGateway=10.77.0.1\n%b' "$IP" "$DNS_LINES" > "$R/etc/systemd/network/10-host0.network"
  ssh-keygen -q -t ed25519 -N '' -f "$R/etc/ssh/ssh_host_ed25519_key" -C "$M"
  install -d -m 0700 "$R/home/rk/.ssh"; cp "$DH/.ssh/id_ed25519.pub" "$R/home/rk/.ssh/authorized_keys"
  chroot "$R" chown -R rk:rk /home/rk/.ssh
  echo "$IP $(cut -d' ' -f1,2 "$R/etc/ssh/ssh_host_ed25519_key.pub")" >> "$DH/.ssh/known_hosts_rk"
  echo "$M $(cut -d' ' -f1,2 "$R/etc/ssh/ssh_host_ed25519_key.pub")" >> "$DH/.ssh/known_hosts_rk"
  # SystemCallFilter: nspawn's default seccomp list blocks the keyring syscalls; runc (K3s containerd) needs a
  # session keyring per container (F-087 smoke 2) and bpf for cgroup-v2 device programs (smoke 3). Same venue for both.
  printf '[Exec]\nBoot=yes\nCapability=all\nPrivateUsers=no\nSystemCallFilter=add_key keyctl request_key bpf\n[Files]\nBind=/dev/kmsg\n[Network]\nBridge=br-rk\n' > "/etc/systemd/nspawn/$M.nspawn"
  grep -q "^$IP $M\$" /etc/hosts || echo "$IP $M" >> /etc/hosts
  cfg+="Host $M"$'\n'"  HostName $IP"$'\n'
done
cat > "$DH/.ssh/config" <<EOF
${cfg}Host ${NODES[*]}
  User rk
  IdentityFile $DH/.ssh/id_ed25519
  UserKnownHostsFile $DH/.ssh/known_hosts_rk
  StrictHostKeyChecking yes
  CheckHostIP no
EOF
chmod 0600 "$DH/.ssh/config"
for M in "${NODES[@]}"; do machinectl start "$M"; done
for M in "${NODES[@]}"; do
  for _ in $(seq 1 60); do ssh -o BatchMode=yes -o ConnectTimeout=3 "$M" true 2>/dev/null && break; sleep 2; done
  # Fail closed: a venue without these makes RustKube refuse cpu limits / pod sysctls (venue failures).
  ssh -o BatchMode=yes "$M" 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control && sudo -n test -w /proc/sys/kernel/shm_rmid_forced && sudo -n sh -c ": < /dev/kmsg"' || {
    echo "VENUE_BROKEN $M: cpu not in container root subtree_control, /proc/sys read-only or /dev/kmsg not openable"
    ssh -o BatchMode=yes "$M" 'cat /sys/fs/cgroup/cgroup.controllers /sys/fs/cgroup/cgroup.subtree_control; grep " /proc/sys " /proc/self/mounts' || true
    cat /sys/fs/cgroup/cgroup.subtree_control /sys/fs/cgroup/machine.slice/cgroup.subtree_control 2>&1 || true
    exit 1; }
  ssh -o BatchMode=yes "$M" 'echo "$(hostname) up: $(sudo -n id -u) $(stat -fc %T /sys/fs/cgroup) $(systemctl is-system-running)"; ip -4 -o addr show host0 | awk "{print \$4}"; curl -sS -o /dev/null -w "egress %{http_code}\n" https://dl.k8s.io/'
done
echo SETUP_NSPAWN_OK

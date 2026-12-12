#!/usr/bin/env bash
# Root, on a privileged VM or a GitHub-hosted ubuntu runner: booted systemd-nspawn "nodes" on a private bridge
# for the multi-node quick-start proof (proof.sh). A fork of tools/nightly-conformance/setup-nspawn.sh (kept
# separate so the qualification venue never changes with this proof) that boots $RK_NSPAWN_NODES (default six,
# rkA..rkF at .11-.16 of the bridge /24) and installs the distro CNI plugins and openssl in every node, as the
# README's quick-start expects. Host keys are generated here and pinned for the driver user (no TOFU).
# Usage: setup-nodes.sh <driver-user>
# Env: RK_NSPAWN_MIRROR, RK_NSPAWN_DNS, RK_NSPAWN_NET as in setup-nspawn.sh; RK_NSPAWN_NODES (machine names).
set -euo pipefail
exec 9>/var/tmp/setup-nspawn.lock; flock -n 9 || { echo "another setup-nspawn.sh / setup-nodes.sh is running"; exit 75; }
DRV=${1:?driver user}
DH=$(getent passwd "$DRV" | cut -d: -f6)
S=$DH/.ssh   # the driver's key, pinned known_hosts and ssh config for the nodes
NODES=${RK_NSPAWN_NODES:-rkA rkB rkC rkD rkE rkF}
[[ "$NODES" =~ ^[A-Za-z0-9\ ]+$ ]] || { echo "bad RK_NSPAWN_NODES '$NODES'"; exit 2; }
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
NET=${RK_NSPAWN_NET:-10.77.0}
[[ "$NET" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || { echo "bad RK_NSPAWN_NET '$NET'"; exit 2; }
apt-get update -q >/dev/null
apt-get install -y -q systemd-container debootstrap >/dev/null
modprobe -a overlay br_netfilter nf_tables nf_conntrack veth ip_tables iptable_nat iptable_filter xt_MASQUERADE \
  xt_conntrack xt_comment xt_mark nft_chain_nat nft_masq nft_ct nft_compat 2>/dev/null || true
sysctl -qw net.ipv4.ip_forward=1
# Bridged node<->node frames must not traverse the HOST's iptables.
sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0 || true

B=/var/lib/machines/rkbase-mnq
if [ ! -x "$B/usr/bin/python3" ] || [ ! -e "$B/.rk-debootstrap-ok" ]; then
  rm -rf "$B"
  debootstrap --variant=minbase --components=main,universe \
    --include=systemd,systemd-sysv,systemd-resolved,dbus,openssh-server,sudo,python3,iptables,nftables,iproute2,curl,ca-certificates,kmod,procps,util-linux,conntrack,tar,xz-utils,less,iputils-ping,openssl,containernetworking-plugins \
    noble "$B" "$MIRROR" >/var/tmp/debootstrap.log 2>&1 || { tail -20 /var/tmp/debootstrap.log; exit 1; }
  touch "$B/.rk-debootstrap-ok"
fi
chroot "$B" bash -c 'id rk >/dev/null 2>&1 || useradd -m -s /bin/bash rk; echo "rk ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/rk; chmod 0440 /etc/sudoers.d/rk
  systemctl enable systemd-networkd systemd-resolved ssh >/dev/null 2>&1; systemctl mask systemd-networkd-wait-online >/dev/null 2>&1 || true
  rm -f /etc/ssh/ssh_host_*'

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
mkdir -p /etc/systemd/system/systemd-nspawn@.service.d
printf '[Service]\nDelegate=yes\nCPUWeight=100\nEnvironment=SYSTEMD_NSPAWN_API_VFS_WRITABLE=yes\n' \
  > /etc/systemd/system/systemd-nspawn@.service.d/10-rk-venue.conf
systemctl daemon-reload
n=10
for M in $NODES; do
  n=$((n + 1)); R=/var/lib/machines/$M; IP=$NET.$n
  machinectl terminate "$M" 2>/dev/null || true
  rm -rf "$R"; cp -a "$B" "$R"
  echo "$M" > "$R/etc/hostname"; printf '127.0.0.1 localhost\n127.0.1.1 %s\n' "$M" > "$R/etc/hosts"
  mkdir -p "$R/etc/systemd/network"
  mkdir -p "$R/etc/systemd/system/system.slice.d"
  printf '[Slice]\nCPUWeight=100\n' > "$R/etc/systemd/system/system.slice.d/10-rk-cpu.conf"
  printf '[Match]\nName=host0\n\n[Network]\nAddress=%s/24\nGateway=%s.1\nDNS=%s\n' "$IP" "$NET" "$DNS" > "$R/etc/systemd/network/10-host0.network"
  ssh-keygen -q -t ed25519 -N '' -f "$R/etc/ssh/ssh_host_ed25519_key" -C "$M"
  RKH=$(chroot "$R" getent passwd rk | cut -d: -f6)/.ssh   # the node user's ssh dir, inside the node root
  install -d -m 0700 "$R$RKH"; cp "$S/id_ed25519.pub" "$R$RKH/authorized_keys"
  chroot "$R" chown -R rk:rk "$RKH"
  echo "$IP $(cut -d' ' -f1,2 "$R/etc/ssh/ssh_host_ed25519_key.pub")" >> "$S/known_hosts_rk"
  echo "$M $(cut -d' ' -f1,2 "$R/etc/ssh/ssh_host_ed25519_key.pub")" >> "$S/known_hosts_rk"
  # SystemCallFilter=bpf: nspawn's default seccomp list blocks bpf(2); rustkube-rt attaches a
  # BPF_CGROUP_DEVICE program to every non-privileged container leaf (F-301). Without it containers still
  # run (nodev on every mount, no device program, node condition DeviceCgroupUnavailable) but hostPath
  # device binds are refused, so the venue would not match a real node.
  cat > "/etc/systemd/nspawn/$M.nspawn" <<EOF
[Exec]
Boot=yes
Capability=all
PrivateUsers=no
SystemCallFilter=bpf
[Network]
Bridge=br-rk
EOF
  grep -q "^$IP $M\$" /etc/hosts || echo "$IP $M" >> /etc/hosts
done
chown "$DRV:$DRV" "$S/known_hosts_rk"
{
  n=10
  for M in $NODES; do n=$((n + 1)); printf 'Host %s\n  HostName %s.%s\n' "$M" "$NET" "$n"; done
  cat <<EOF
Host $NODES
  User rk
  IdentityFile $S/id_ed25519
  UserKnownHostsFile $S/known_hosts_rk
  StrictHostKeyChecking yes
  CheckHostIP no
EOF
} > "$S/config"
chown "$DRV:$DRV" "$S/config"; chmod 0600 "$S/config"
for M in $NODES; do machinectl start "$M"; done
for M in $NODES; do
  for i in $(seq 1 60); do sudo -u "$DRV" ssh -o BatchMode=yes -o ConnectTimeout=3 "$M" true 2>/dev/null && break; sleep 2; done
  # Fail closed: a venue without these turns ~20 conformance specs into venue failures.
  sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control && sudo -n test -w /proc/sys/kernel/shm_rmid_forced' || {
    echo "VENUE_BROKEN $M: cpu not in container root subtree_control or /proc/sys read-only"
    sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'cat /sys/fs/cgroup/cgroup.controllers /sys/fs/cgroup/cgroup.subtree_control; grep " /proc/sys " /proc/self/mounts' || true
    cat /sys/fs/cgroup/cgroup.subtree_control /sys/fs/cgroup/machine.slice/cgroup.subtree_control 2>&1 || true
    exit 1; }
  sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'echo "$(hostname) up: $(sudo -n id -u) $(stat -fc %T /sys/fs/cgroup) $(systemctl is-system-running)"; ip -4 -o addr show host0 | awk "{print \$4}"; curl -sS -o /dev/null -w "egress %{http_code}\n" https://dl.k8s.io/; ls /usr/lib/cni | tr "\n" " "; echo'
done
echo SETUP_NSPAWN_OK

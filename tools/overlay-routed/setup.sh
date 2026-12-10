#!/usr/bin/env bash
# Root, on a GitHub-hosted ubuntu runner or a throwaway privileged VM: two booted systemd-nspawn "nodes" on
# two DIFFERENT routed subnets for the F-209 proof (proof.sh): the HA voter rkV on br-rkv ($NET.1.0/24, .11)
# and the worker rkW on br-rkw ($NET.2.0/24, .11). The host routes between the bridges like an L3 router
# (no NAT between them, so the two are never on-link) and, like a cloud source/destination check, DROPS
# every forwarded packet with a pod-range source or destination (10.244.0.0/16): pod traffic between the
# subnets only passes inside VXLAN. Egress to the internet (image pulls) is masqueraded. A fork of
# tools/multinode-quickstart/setup-nodes.sh (the venue there stays one bridge).
# RK_OVR_LAYOUT=onlink (overlay r3, proof-r3.sh MODE=onlink) puts rkW on br-rkv too ($NET.1.12): one L2
# segment, so `auto` picks host-gw between them.
# Usage: setup.sh <driver-user>
# Env: RK_NSPAWN_MIRROR, RK_NSPAWN_DNS as in setup-nodes.sh; RK_OVR_NET (first two octets, default 10.78);
# RK_OVR_LAYOUT (routed, the default, or onlink).
set -euo pipefail
exec 9>/var/tmp/setup-nspawn.lock; flock -n 9 || { echo "another nspawn setup is running"; exit 75; }
DRV=${1:?driver user}
DH=$(getent passwd "$DRV" | cut -d: -f6)
S=$DH/.ssh
export DEBIAN_FRONTEND=noninteractive
systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
systemctl mask apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service >/dev/null 2>&1 || true
MIRROR=${RK_NSPAWN_MIRROR:-http://archive.ubuntu.com/ubuntu/}
DNS=${RK_NSPAWN_DNS:-169.254.169.254}
[[ "$DNS" =~ ^[0-9a-fA-F:.\ ]+$ ]] || { echo "bad RK_NSPAWN_DNS '$DNS'"; exit 2; }
NET=${RK_OVR_NET:-10.78}
[[ "$NET" =~ ^[0-9]{1,3}\.[0-9]{1,3}$ ]] || { echo "bad RK_OVR_NET '$NET'"; exit 2; }
PODS=10.244.0.0/16
LAYOUT=${RK_OVR_LAYOUT:-routed}
case "$LAYOUT" in
  routed) WSPEC=rkW:2:11:br-rkw ;;
  onlink) WSPEC=rkW:1:12:br-rkv ;;
  *) echo "bad RK_OVR_LAYOUT '$LAYOUT'"; exit 2 ;;
esac
WIP=$NET.$(cut -d: -f2 <<<"$WSPEC").$(cut -d: -f3 <<<"$WSPEC")
apt-get update -q >/dev/null
apt-get install -y -q systemd-container debootstrap >/dev/null
# vxlan: the nodes share the host kernel and cannot load modules themselves.
modprobe -a vxlan overlay br_netfilter nf_tables nf_conntrack veth ip_tables iptable_nat iptable_filter \
  xt_MASQUERADE xt_conntrack xt_comment xt_mark nft_chain_nat nft_masq nft_ct nft_compat 2>/dev/null || true
lsmod | grep -qw vxlan || { echo "VENUE_BROKEN: no vxlan module on the host"; exit 1; }
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0 || true

B=/var/lib/machines/rkbase-ovr
if [ ! -x "$B/usr/bin/python3" ] || [ ! -e "$B/.rk-debootstrap-ok" ]; then
  rm -rf "$B"
  debootstrap --variant=minbase --components=main,universe \
    --include=systemd,systemd-sysv,systemd-resolved,dbus,openssh-server,sudo,python3,iptables,nftables,iproute2,curl,ca-certificates,kmod,procps,util-linux,conntrack,tar,xz-utils,less,iputils-ping,openssl,containernetworking-plugins,tcpdump \
    noble "$B" "$MIRROR" >/var/tmp/debootstrap.log 2>&1 || { tail -20 /var/tmp/debootstrap.log; exit 1; }
  touch "$B/.rk-debootstrap-ok"
fi
chroot "$B" bash -c 'id rk >/dev/null 2>&1 || useradd -m -s /bin/bash rk; echo "rk ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/rk; chmod 0440 /etc/sudoers.d/rk
  systemctl enable systemd-networkd systemd-resolved ssh >/dev/null 2>&1; systemctl mask systemd-networkd-wait-online >/dev/null 2>&1 || true
  rm -f /etc/ssh/ssh_host_*'

install -d -m 0700 -o "$DRV" -g "$DRV" "$S"
[ -s "$S/id_ed25519" ] || sudo -u "$DRV" ssh-keygen -q -t ed25519 -N '' -f "$S/id_ed25519"
: > "$S/known_hosts_rk"

printf '[Match]\nName=vb-rk* br-rkv br-rkw\n\n[Link]\nUnmanaged=yes\n' > /etc/systemd/network/05-rk-ovr-unmanaged.network
networkctl reload 2>/dev/null || true
for i in 1 2; do
  br=br-rkv; [ $i = 2 ] && br=br-rkw
  ip link show $br >/dev/null 2>&1 || { ip link add $br type bridge; ip addr add "$NET.$i.1/24" dev $br; }
  ip link set $br up
  iptables -C FORWARD -i $br -j ACCEPT 2>/dev/null || iptables -A FORWARD -i $br -j ACCEPT
  iptables -C FORWARD -o $br -j ACCEPT 2>/dev/null || iptables -A FORWARD -o $br -j ACCEPT
done
# The "cloud" check: no pod-range packet crosses the router outside VXLAN (inserted before the ACCEPTs).
for d in -s -d; do
  iptables -C FORWARD $d $PODS -j DROP 2>/dev/null || iptables -I FORWARD 1 $d $PODS -j DROP
done
iptables -t nat -C POSTROUTING -s "$NET.0.0/16" ! -d "$NET.0.0/16" -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s "$NET.0.0/16" ! -d "$NET.0.0/16" -j MASQUERADE

mkdir -p /etc/systemd/nspawn /etc/systemd/system/systemd-nspawn@.service.d
printf '[Service]\nDelegate=yes\nCPUWeight=100\nEnvironment=SYSTEMD_NSPAWN_API_VFS_WRITABLE=yes\n' \
  > /etc/systemd/system/systemd-nspawn@.service.d/10-rk-venue.conf
systemctl daemon-reload
for spec in rkV:1:11:br-rkv "$WSPEC"; do
  IFS=: read -r M sub host br <<<"$spec"
  R=/var/lib/machines/$M; IP=$NET.$sub.$host
  machinectl terminate "$M" 2>/dev/null || true
  rm -rf "$R"; cp -a "$B" "$R"
  echo "$M" > "$R/etc/hostname"; printf '127.0.0.1 localhost\n127.0.1.1 %s\n' "$M" > "$R/etc/hosts"
  mkdir -p "$R/etc/systemd/network" "$R/etc/systemd/system/system.slice.d"
  printf '[Slice]\nCPUWeight=100\n' > "$R/etc/systemd/system/system.slice.d/10-rk-cpu.conf"
  printf '[Match]\nName=host0\n\n[Network]\nAddress=%s/24\nGateway=%s.%s.1\nDNS=%s\n' "$IP" "$NET" "$sub" "$DNS" > "$R/etc/systemd/network/10-host0.network"
  ssh-keygen -q -t ed25519 -N '' -f "$R/etc/ssh/ssh_host_ed25519_key" -C "$M"
  RKH=$(chroot "$R" getent passwd rk | cut -d: -f6)/.ssh
  install -d -m 0700 "$R$RKH"; cp "$S/id_ed25519.pub" "$R$RKH/authorized_keys"
  chroot "$R" chown -R rk:rk "$RKH"
  echo "$IP $(cut -d' ' -f1,2 "$R/etc/ssh/ssh_host_ed25519_key.pub")" >> "$S/known_hosts_rk"
  echo "$M $(cut -d' ' -f1,2 "$R/etc/ssh/ssh_host_ed25519_key.pub")" >> "$S/known_hosts_rk"
  printf '[Exec]\nBoot=yes\nCapability=all\nPrivateUsers=no\n[Network]\nBridge=%s\n' "$br" > "/etc/systemd/nspawn/$M.nspawn"
  grep -q "^$IP $M\$" /etc/hosts || echo "$IP $M" >> /etc/hosts
done
chown "$DRV:$DRV" "$S/known_hosts_rk"
{
  printf 'Host rkV\n  HostName %s.1.11\nHost rkW\n  HostName %s\n' "$NET" "$WIP"
  printf 'Host rkV rkW\n  User rk\n  IdentityFile %s/id_ed25519\n  UserKnownHostsFile %s/known_hosts_rk\n  StrictHostKeyChecking yes\n  CheckHostIP no\n' "$S" "$S"
} > "$S/config"
chown "$DRV:$DRV" "$S/config"; chmod 0600 "$S/config"
for M in rkV rkW; do machinectl start "$M"; done
for M in rkV rkW; do
  for i in $(seq 1 60); do sudo -u "$DRV" ssh -o BatchMode=yes -o ConnectTimeout=3 "$M" true 2>/dev/null && break; sleep 2; done
  sudo -u "$DRV" ssh -o BatchMode=yes "$M" 'echo "$(hostname) up: $(systemctl is-system-running)"; ip -4 -o addr show host0 | awk "{print \$4}"; ip route'
done
if [ "$LAYOUT" = routed ]; then
  # Not on-link: each node reaches the other only through its gateway.
  sudo -u "$DRV" ssh -o BatchMode=yes rkW "ip route get $NET.1.11" | grep -q " via $NET.2.1 " || { echo "VENUE_BROKEN: rkV is on-link from rkW"; exit 1; }
else
  sudo -u "$DRV" ssh -o BatchMode=yes rkW "ip route get $NET.1.11" | grep -q " via " && { echo "VENUE_BROKEN: rkV is not on-link from rkW"; exit 1; }
fi
echo SETUP_OVERLAY_ROUTED_OK

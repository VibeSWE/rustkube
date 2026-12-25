#!/usr/bin/env bash
# iscsi-host.sh - makes this host an iSCSI initiator that can also run upstream's iSCSI server image
# (test/images/volume/iscsi: the kernel's LIO target, set up from a hostNetwork pod).
#
# The specs need a node in the host's own network namespace: the kernel's iSCSI netlink socket exists only
# there (NETLINK_ISCSI is made for init_net), so iscsid cannot log in from a kind or nspawn node.
# Usage: sudo iscsi-host.sh. Needs a fresh Ubuntu host. Exit 0 ready, 4 not possible here.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null
apt-get install -y -q open-iscsi xfsprogs multipath-tools- >/dev/null || { echo "no open-iscsi package"; exit 4; }
MODS="target_core_mod target_core_file iscsi_target_mod iscsi_tcp"
# shellcheck disable=SC2086
if ! modprobe -a $MODS 2>/dev/null; then
  apt-get install -y -q "linux-modules-extra-$(uname -r)" >/dev/null || { echo "no linux-modules-extra for $(uname -r)"; exit 4; }
  modprobe -a $MODS || { echo "this kernel has no iSCSI target or initiator"; exit 4; }
fi
mountpoint -q /sys/kernel/config || mount -t configfs configfs /sys/kernel/config
mkdir -p /srv/iscsi
systemctl restart iscsid
iscsiadm -m iface -I default -o show | grep "transport_name = tcp" || { echo "iscsid does not answer"; exit 4; }

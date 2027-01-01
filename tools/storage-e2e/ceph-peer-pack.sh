#!/usr/bin/env bash
# Run only with the disposable lab offline, before starting its local daemons.
# The output contains lab daemon credentials and must travel over private SSH.
set -euo pipefail
[[ $(hostname) == rkextlab && $EUID == 0 ]]
case ${1:-split} in
    0) id=0 mon=a mds=a ;;
    1) id=1 mon=b mds=b ;;
    2) id=2 mon=c mds=none ;;
    split) id=2 mon=c mds=b ;;
    *) exit 2 ;;
esac
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir"/{dev,proc,sys,bin,etc/ceph,run/ceph,var/log/ceph,tmp,var/lib/ceph/{osd/ceph-$id,mon}}
ln -s ../usr/lib/os-release "$dir/etc/os-release"
install -m755 "$(dirname "$0")/ceph-peer-init.sh" "$dir/init"
ip -4 -o addr show br-rk | awk '{print $4}' | grep '\.1/24$' | cut -d. -f1-3 >"$dir/etc/peer-net"
echo "$id $mon $mds" >"$dir/etc/peer-role"
cd /
files=(usr/bin/date usr/lib/os-release usr/bin/ceph-{osd,mon,mds} bin/busybox etc/ceph/ceph.conf etc/{passwd,group,hosts,nsswitch.conf})
if [[ $mds != none ]]; then files+=("var/lib/ceph/mds/ceph-$mds"); fi
cp -a --parents "${files[@]}" "$dir"
ldd /usr/bin/ceph-{osd,mon,mds} | awk '$2=="=>" && $3~/^\//{print $3} $1~/^\// && $1!~/:$/{print $1}' |
    sort -u | xargs cp -L --parents -t "$dir"
cp -a --parents usr/lib/x86_64-linux-gnu/{ceph,rados-classes} "$dir"
echo "$id $mon $mds" >"$dir/etc/peer-role"
cd "$dir"
find . -print0 | cpio -o -0 -H newc | gzip -1

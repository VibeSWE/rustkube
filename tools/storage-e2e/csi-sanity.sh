#!/usr/bin/env bash
# csi-sanity.sh - runs upstream csi-sanity (kubernetes-csi/csi-test, pinned by
# .github/workflows/storage-e2e.yml) against RustKube's built-in local.csi.rustkube.io driver, served
# standalone on a Unix socket by the rk-csi-local `csi-sanity-serve` example (the shipped LocalDriver,
# no kubelet). csi-sanity's mount and staging dirs sit beneath the driver's only allowed target root,
# fresh ones per test (--csi.createmountpathcmd / createstagingpathcmd), so a target one test leaves
# behind fails that test only instead of every later one ("mkdir ...: file exists").
#
# Usage: csi-sanity.sh --serve <csi-sanity-serve> --sanity <csi-sanity> --backend portable|btrfs
#                      --out <dir> [--publish bind|symlink|auto] [--skip <regex>]
# Run as root (bind publishing, btrfs loop mount). The btrfs backend gets a fresh loop-backed btrfs
# file system (needs mkfs.btrfs). Writes <out>/junit.xml, sanity.log, driver.log, summary.txt.
# Exit 0 once csi-sanity ran (the results are in the JUnit), 2 usage, 4 setup failure.
set -euo pipefail
SERVE=""; SANITY=""; BACKEND=""; OUT=""; PUBLISH=auto; SKIP=""
while [ $# -gt 0 ]; do
  case "$1" in
    --serve) SERVE=$2; shift 2 ;;
    --sanity) SANITY=$2; shift 2 ;;
    --backend) BACKEND=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --publish) PUBLISH=$2; shift 2 ;;
    --skip) SKIP=$2; shift 2 ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg $1"; exit 2 ;;
  esac
done
[ -x "$SERVE" ] && [ -x "$SANITY" ] && [ -n "$OUT" ] || { echo "need --serve, --sanity (executables) and --out"; exit 2; }
case "$BACKEND" in portable|btrfs) ;; *) echo "--backend must be portable or btrfs"; exit 2 ;; esac
case "$PUBLISH" in bind|symlink|auto) ;; *) echo "--publish must be bind, symlink or auto"; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
W=$(mktemp -d /var/tmp/rk-csi-sanity.XXXXXX)
STORE=$W/storage
TARGETS=$W/targets
SOCK=$W/csi.sock
mkdir -p "$STORE" "$TARGETS"
# csi-sanity runs these with the base path as $1 and uses their stdout as the test's dir. Removal is
# rmdir only: a dir still holding a published target is left for the cleanup below (never rm -rf
# across a mount). checkpath answers like csi-sanity's own os.Stat check (symlinks followed);
# without it "NodeUnpublishVolume should remove target path" is skipped.
printf '#!/bin/sh\nexec mktemp -d "$1.XXXXXX"\n' > "$W/mkpath"
printf '#!/bin/sh\nrmdir "$1" 2>/dev/null || true\n' > "$W/rmpath"
cat > "$W/checkpath" <<'EOF'
#!/bin/sh
if [ -d "$1" ]; then echo directory; elif [ -f "$1" ]; then echo file
elif [ -e "$1" ]; then echo other; else echo not_found; fi
EOF
chmod 0755 "$W/mkpath" "$W/rmpath" "$W/checkpath"
PID=""
cleanup() {
  [ -n "$PID" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null || true
  # csi-sanity unpublishes what it published; anything left is torn down beneath the work dir only.
  # Under pipefail a clean run (no mount left, grep exits 1) must not turn the exit status into 1.
  { grep -F " $W/" /proc/self/mountinfo || true; } | awk '{print $5}' | sort -r \
    | while read -r m; do umount -l "$m" || true; done
  if mountpoint -q "$STORE"; then umount -l "$STORE" || true; fi
  rm -rf "$W" || true
}
trap cleanup EXIT
say() { echo "[$(date +%FT%T)] $*"; }

if [ "$BACKEND" = btrfs ]; then
  command -v mkfs.btrfs >/dev/null || { echo "mkfs.btrfs missing"; exit 4; }
  truncate -s 4G "$W/btrfs.img"
  mkfs.btrfs -q "$W/btrfs.img" || { echo "mkfs.btrfs failed"; exit 4; }
  mount -o loop "$W/btrfs.img" "$STORE" || { echo "loop mount failed"; exit 4; }
fi

say "serving local.csi.rustkube.io ($BACKEND, publish $PUBLISH) on $SOCK"
"$SERVE" --endpoint "$SOCK" --storage "$STORE" --target-root "$TARGETS" \
  --backend "$BACKEND" --publish "$PUBLISH" > "$OUT/driver.log" 2>&1 &
PID=$!
for _ in $(seq 1 120); do
  grep -q '^READY ' "$OUT/driver.log" && break
  kill -0 "$PID" 2>/dev/null || { cat "$OUT/driver.log"; echo "driver exited before READY"; exit 4; }
  sleep 0.5
done
grep -q '^READY ' "$OUT/driver.log" || { cat "$OUT/driver.log"; echo "driver not READY after 60 s"; exit 4; }

# 64 MiB volumes expanded to 128 MiB: the runner's disk, not the driver, bounds the default 10 GiB.
args=(--csi.endpoint="unix://$SOCK" --csi.mountdir="$TARGETS/mount" --csi.stagingdir="$TARGETS/staging"
  --csi.createmountpathcmd="$W/mkpath" --csi.createstagingpathcmd="$W/mkpath"
  --csi.removemountpathcmd="$W/rmpath" --csi.removestagingpathcmd="$W/rmpath"
  --csi.checkpathcmd="$W/checkpath"
  --csi.testvolumesize=67108864 --csi.testvolumeexpandsize=134217728
  --ginkgo.junit-report="$OUT/junit.xml" --ginkgo.no-color --ginkgo.timeout=30m)
[ -n "$SKIP" ] && args+=(--ginkgo.skip="$SKIP")
rc=0
"$SANITY" "${args[@]}" > "$OUT/sanity.log" 2>&1 || rc=$?
echo "EXIT=$rc" >> "$OUT/sanity.log"
[ -s "$OUT/junit.xml" ] || { tail -40 "$OUT/sanity.log"; echo "no junit.xml (csi-sanity exit $rc)"; exit 4; }
python3 -I - "$OUT/junit.xml" "$BACKEND" > "$OUT/summary.txt" <<'PYEOF'
import sys
import xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
cases = root.iter("testcase")
counts = {"passed": 0, "failed": 0, "skipped": 0}
failed = []
for c in cases:
    if c.find("failure") is not None or c.find("error") is not None:
        counts["failed"] += 1
        failed.append(c.get("name", "?"))
    elif c.find("skipped") is not None:
        counts["skipped"] += 1
    else:
        counts["passed"] += 1
print(f"csi-sanity {sys.argv[2]}: " + " ".join(f"{k}={v}" for k, v in counts.items()))
for name in failed:
    print(f"FAIL {name}")
PYEOF
cat "$OUT/summary.txt"
exit 0

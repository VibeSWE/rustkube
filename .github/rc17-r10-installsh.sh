#!/usr/bin/env bash
# DO NOT LAND. install.sh / install-service r10 end to end, as root (R9-7):
# - proof hint: a lone server is installed; then /etc/rustkube/config.yaml
#   is a regular file bind-mounted from elsewhere; `install.sh --binary
#   <other bytes> --no-start` must refuse and leave the host byte-identical
#   (binary, wrapper, units, /etc/rustkube, data roots);
# - install-service --config itself refuses that mount, unread;
# - head only: --enable-agent-join on a fresh lone server writes the
#   default configuration plus `enable-agent-join: true` (0644) from the
#   binary, prints `agent join: enabled`, and a rerun with equal bytes
#   leaves the file untouched (same inode and mtime).
#   rc17-r10-installsh.sh BUILT_RUSTKUBE [--nc]
set -u
B1=$(realpath "$1")
NCMODE=${2:-}
W=/tmp/rk-r10
rm -rf "$W"
mkdir -p "$W"
B2=$W/rustkube-next
cp "$B1" "$B2"
printf '\0' >>"$B2" # the same program, other bytes: an "upgrade"
fail=0
snap() {
  for f in /usr/local/bin/rustkube /usr/local/bin/rustkube-uninstall.sh /etc/systemd/system/rustkube*.service; do
    [ -e "$f" ] && stat -c '%n %a %u %i %s %Y' "$f" && sha256sum "$f"
  done
  find /etc/rustkube /var/lib/rustkube /var/lib/rustkube-agent 2>/dev/null | sort | while read -r f; do
    stat -c '%n %a %u %F %i %s %Y' "$f"
    [ -f "$f" ] && sha256sum "$f"
  done
  true
}
clean() {
  umount /etc/rustkube/config.yaml 2>/dev/null
  for u in rustkube.service rustkube-agent.service rustkube-agent-rt.service; do
    systemctl disable --now "$u" >/dev/null 2>&1
    systemctl reset-failed "$u" >/dev/null 2>&1
  done
  rm -f /etc/systemd/system/rustkube*.service /usr/local/bin/rustkube /usr/local/bin/rustkube-uninstall.sh
  rm -rf /etc/rustkube /var/lib/rustkube /var/lib/rustkube-agent
  systemctl daemon-reload
}

# ---- R9-7 proof hint ---------------------------------------------------------
clean
if ! sh install/install.sh --binary "$B1" --no-start >"$W/lone.log" 2>&1; then
  echo "R9-7 setup: the lone server install failed"
  cat "$W/lone.log"
  exit 1
fi
printf '# elsewhere\ndisable-agent: true\n' >"$W/elsewhere.yaml"
mount --bind "$W/elsewhere.yaml" /etc/rustkube/config.yaml || { echo "R9-7 setup: bind mount failed"; exit 1; }
before=$(snap)
sleep 1 # an mtime rewrite is visible
if sh install/install.sh --binary "$B2" --no-start >"$W/r97.log" 2>&1; then
  echo "R9-7 DEFECT: install.sh accepted a bind-mounted /etc/rustkube/config.yaml (it was read by the shell, not refused by the binary's checked reader)"
  sed -n '1,12p' "$W/r97.log"
  fail=1
else
  sed -n '1,6p' "$W/r97.log"
fi
after=$(snap)
if [ "$before" = "$after" ]; then
  echo "R9-7: install.sh refused the bind-mounted config, nothing changed"
else
  echo "R9-7 DEFECT: install.sh changed the host although the configuration is a bind mount:"
  diff <(printf '%s\n' "$before") <(printf '%s\n' "$after")
  fail=1
fi
if [ "$NCMODE" != --nc ]; then
  out=$("$B1" install-service --config /etc/rustkube/config.yaml --check 2>&1)
  rc=$?
  if [ "$rc" -eq 0 ] || ! printf '%s\n' "$out" | grep -q 'mount point'; then
    echo "R9-7 DEFECT: install-service --config accepted the bind mount (rc $rc): $out"
    fail=1
  else
    echo "R9-7: install-service --config refused it (rc $rc): $(printf '%s' "$out" | tail -1 | cut -c1-200)"
  fi
fi
umount /etc/rustkube/config.yaml
clean
if [ "$NCMODE" = --nc ]; then
  echo "installsh r10 (NC): fail=$fail"
  exit "$fail"
fi

# ---- R9-7 positive: the binary writes the checked bytes -------------------------
if sh install/install.sh --binary "$B1" --enable-agent-join --no-start >"$W/join.log" 2>&1; then
  c=/etc/rustkube/config.yaml
  if [ "$(stat -c %a "$c")" = 644 ] && grep -qx 'enable-agent-join: true' "$c" &&
    grep -q '^# RustKube server configuration' "$c" && grep -qx 'agent join: enabled' "$W/join.log"; then
    echo "R9-7: --enable-agent-join wrote the default config with enable-agent-join: true (0644) and install-service printed 'agent join: enabled'"
  else
    echo "R9-7 DEFECT: the written configuration or the report is wrong:"
    stat -c '%a %s' "$c"
    cat "$c"
    grep 'agent join' "$W/join.log"
    fail=1
  fi
  id1=$(stat -c '%i %Y' "$c")
  sleep 1
  if sh install/install.sh --binary "$B1" --enable-agent-join --no-start >"$W/join2.log" 2>&1 &&
    [ "$(stat -c '%i %Y' "$c")" = "$id1" ]; then
    echo "R9-7: a rerun with equal bytes left the configuration untouched"
  else
    echo "R9-7 DEFECT: a rerun rewrote the configuration or failed ($id1 -> $(stat -c '%i %Y' "$c"))"
    tail -5 "$W/join2.log"
    fail=1
  fi
else
  echo "R9-7 DEFECT: the --enable-agent-join install failed:"
  cat "$W/join.log"
  fail=1
fi
clean
echo "installsh r10: fail=$fail"
exit "$fail"

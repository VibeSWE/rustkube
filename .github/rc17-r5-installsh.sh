#!/usr/bin/env bash
# DO NOT LAND. install.sh and install-service end to end, as root, with the
# real binary:
# - R3-10/R4-9: a refused install.sh changes nothing, in both orders: with
#   a new candidate, a reused 0750 installed binary, a non-executable
#   --binary and a missing --bin-dir (modes, hashes and mtimes compared);
# - R4-7: RUSTKUBE_JOIN_TOKEN with --token-file is refused (direct and
#   --check), nothing written;
# - R4-5: agent.env overriding --data-dir is refused on a single-role agent
#   install (direct and --check);
# - R4-8: a symlinked kubelet/pods is refused;
# - the documented rollback: a default dual-role host (both --no-start),
#   then `rustkube uninstall --role all --keep-data` runs unattended and
#   keeps both data roots and /etc/rustkube.
#   rc17-r5-installsh.sh BUILT_RUSTKUBE
set -u
B1=$(realpath "$1")
W=/tmp/rk-r5
rm -rf "$W"
mkdir -p "$W"
B2=$W/rustkube-next
cp "$B1" "$B2"
printf '\0' >>"$B2" # the same program, other bytes: an "upgrade"
B3=$W/rustkube-noexec
cp "$B2" "$B3"
chmod 0644 "$B3"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$W/ca.key" -out "$W/ca.crt" -subj /CN=rk-r5-ca -days 2 2>/dev/null
install -m 0600 /dev/null "$W/token"
printf 'abcdef.0123456789abcdef\n' >"$W/token"
NEWBIN=/opt/rk-r5-bin
fail=0
snap() {
  for f in /usr/local/bin/rustkube /usr/local/bin/rustkube-uninstall.sh /etc/systemd/system/rustkube*.service "$B3" "$NEWBIN"; do
    [ -e "$f" ] && stat -c '%n %a %u %s %Y' "$f" && { [ -d "$f" ] || sha256sum "$f"; }
  done
  find /etc/rustkube /var/lib/rustkube /var/lib/rustkube-agent 2>/dev/null | sort | while read -r f; do
    stat -c '%n %a %u %F %s %Y' "$f"
    [ -f "$f" ] && sha256sum "$f"
  done
  true
}
clean() {
  systemctl disable rustkube.service rustkube-agent.service rustkube-agent-rt.service >/dev/null 2>&1
  rm -f /etc/systemd/system/rustkube*.service /usr/local/bin/rustkube /usr/local/bin/rustkube-uninstall.sh
  rm -rf /etc/rustkube /var/lib/rustkube /var/lib/rustkube-agent "$NEWBIN"
  systemctl daemon-reload
}
first() {
  name=$1
  shift
  if ! sh install/install.sh "$@" >"$W/$name.log" 2>&1; then
    echo "$name: the install failed"
    cat "$W/$name.log"
    exit 1
  fi
  echo "$name: installed"
}
refused() {
  name=$1
  shift
  before=$(snap)
  sleep 1 # an mtime rewrite is visible
  if sh install/install.sh "$@" >"$W/$name.log" 2>&1; then
    echo "$name: NOT refused"
    cat "$W/$name.log"
    fail=1
    return
  fi
  sed -n '1,12p' "$W/$name.log"
  after=$(snap)
  if [ "$before" = "$after" ]; then
    echo "$name: refused, nothing changed"
  else
    echo "R4-9 DEFECT ($name): a refused install.sh changed the host:"
    diff <(printf '%s\n' "$before") <(printf '%s\n' "$after")
    fail=1
  fi
}
# Each refused variant: a new candidate, the reused installed binary made
# 0750, a non-executable --binary, a missing --bin-dir.
variants() {
  name=$1
  shift
  refused "$name-candidate" --binary "$B2" "$@"
  chmod 0750 /usr/local/bin/rustkube
  refused "$name-reused-0750" "$@"
  refused "$name-noexec-source" --binary "$B3" "$@"
  refused "$name-missing-bin-dir" --binary "$B2" --bin-dir "$NEWBIN" "$@"
}
JOIN=(--join https://10.0.0.5:6443 --ca-cert "$W/ca.crt" --token-file "$W/token" --no-start)
clean
# Order 1: a server that runs its own node, then a worker beside it.
first order1-server --binary "$B1" --no-start
variants order1-worker "${JOIN[@]}"
clean
# Order 2: a worker, then a node-running server with --enable-agent-join.
first order2-worker --binary "$B1" "${JOIN[@]}"
variants order2-server --enable-agent-join --no-start
clean

# Direct install-service refusals that must write nothing.
AGENT=(install-service --agent --server https://10.0.0.5:6443 --ca-cert "$W/ca.crt" --no-start)
expect_refused() {
  id=$1
  want=$2
  shift 2
  before=$(snap)
  out=$("$@" 2>&1)
  rc=$?
  after=$(snap)
  if [ "$rc" -eq 0 ]; then
    echo "$id DEFECT: accepted: $*"
    printf '%s\n' "$out" | tail -5
    fail=1
  elif ! printf '%s\n' "$out" | grep -q -- "$want"; then
    echo "$id: refused for another reason (rc $rc): $out"
    fail=1
  elif [ "$before" != "$after" ]; then
    echo "$id DEFECT: refused but changed the host"
    fail=1
  else
    echo "$id: refused (rc $rc), nothing changed: $(printf '%s' "$out" | tail -1 | cut -c1-160)"
  fi
}
for check in "" --check; do
  # R4-7: an inherited token plus --token-file, missing or present.
  for tf in "$W/absent" "$W/token"; do
    expect_refused R4-7 "RUSTKUBE_JOIN_TOKEN" env RUSTKUBE_JOIN_TOKEN=abcdef.0123456789abcdef \
      "$B1" "${AGENT[@]}" --token-file "$tf" $check
  done
  # R4-5: agent.env overrides --data-dir (one role only).
  mkdir -p /etc/rustkube/agent
  printf 'RUSTKUBE_AGENT_ARGS=--data-dir /srv/other\n' >/etc/rustkube/agent/agent.env
  expect_refused R4-5 "overrides the agent's --data-dir" "$B1" "${AGENT[@]}" --token-file "$W/token" $check
  clean
  # R4-8: a symlinked runtime volume root.
  mkdir -p /var/lib/rustkube-agent/kubelet "$W/elsewhere"
  ln -s "$W/elsewhere" /var/lib/rustkube-agent/kubelet/pods
  expect_refused R4-8 "pods is a symlink" "$B1" "${AGENT[@]}" --token-file "$W/token" $check
  clean
done

# The documented rollback on the default dual-role layout.
mkdir -p /etc/rustkube/agent /var/lib/rustkube/pki /var/lib/rustkube-agent/kubelet/pods
printf 'disable-agent: true\npod-network-backend: host-gw\n' >/etc/rustkube/config.yaml
printf 'RUSTKUBE_AGENT_ARGS=--pod-network-backend host-gw\n' >/etc/rustkube/agent/agent.env
echo voter-state >/var/lib/rustkube/pki/marker
echo worker-state >/var/lib/rustkube-agent/kubelet/pods/marker
first rollback-voter --binary "$B1" --enable-agent-join --no-start
first rollback-worker --binary "$B1" "${JOIN[@]}"
if /usr/local/bin/rustkube uninstall --role all --keep-data </dev/null >"$W/rollback.log" 2>&1; then
  ok=1
  for f in /var/lib/rustkube/pki/marker /var/lib/rustkube-agent/kubelet/pods/marker /etc/rustkube/config.yaml /etc/rustkube/agent/agent.env; do
    [ -f "$f" ] || { echo "rollback: $f is gone"; ok=0; }
  done
  for f in /etc/systemd/system/rustkube.service /etc/systemd/system/rustkube-agent.service /usr/local/bin/rustkube; do
    [ -e "$f" ] && { echo "rollback: $f is still there"; ok=0; }
  done
  [ "$ok" = 1 ] && echo "rollback: uninstall --role all --keep-data ran unattended, kept both data roots and /etc/rustkube" || fail=1
else
  echo "rollback: uninstall --role all --keep-data FAILED:"
  cat "$W/rollback.log"
  fail=1
fi
clean
echo "installsh: fail=$fail"
exit "$fail"

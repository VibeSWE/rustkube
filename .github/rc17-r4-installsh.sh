#!/usr/bin/env bash
# DO NOT LAND. R3-10: a refused install.sh changes nothing, in both install
# orders. Hashes, modes and mtimes of the binary, the uninstall wrapper,
# the units and every file under /etc/rustkube and the data roots are
# compared before and after the refused run. Run as root from the repo.
#   rc17-r4-installsh.sh BUILT_RUSTKUBE
set -u
B1=$(realpath "$1")
W=/tmp/rk-r4
rm -rf "$W"
mkdir -p "$W"
B2=$W/rustkube-next
cp "$B1" "$B2"
printf '\0' >>"$B2" # the same program, other bytes: an "upgrade"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$W/ca.key" -out "$W/ca.crt" -subj /CN=rk-r4-ca -days 2 2>/dev/null
install -m 0600 /dev/null "$W/token"
printf 'abcdef.0123456789abcdef\n' >"$W/token"
fail=0
snap() {
  for f in /usr/local/bin/rustkube /usr/local/bin/rustkube-uninstall.sh /etc/systemd/system/rustkube*.service; do
    [ -e "$f" ] && stat -c '%n %a %u %s %Y' "$f" && sha256sum "$f"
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
  rm -rf /etc/rustkube /var/lib/rustkube /var/lib/rustkube-agent
  systemctl daemon-reload
}
first() {
  name=$1
  shift
  if ! sh install/install.sh "$@" >"$W/$name.log" 2>&1; then
    echo "$name: the first install failed"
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
  sed -n '1,30p' "$W/$name.log"
  after=$(snap)
  if [ "$before" = "$after" ]; then
    echo "$name: refused, nothing changed"
  else
    echo "R3-10 DEFECT ($name): a refused install.sh changed the host:"
    diff <(printf '%s\n' "$before") <(printf '%s\n' "$after")
    fail=1
  fi
}
JOIN=(--join https://10.0.0.5:6443 --ca-cert "$W/ca.crt" --token-file "$W/token" --no-start)
clean
# Order 1: a server that runs its own node, then a worker beside it.
first order1-server --binary "$B1" --no-start
refused order1-worker --binary "$B2" "${JOIN[@]}"
clean
# Order 2: a worker, then a node-running server with --enable-agent-join.
first order2-worker --binary "$B1" "${JOIN[@]}"
refused order2-server --binary "$B2" --enable-agent-join --no-start
clean
echo "installsh: fail=$fail"
exit "$fail"

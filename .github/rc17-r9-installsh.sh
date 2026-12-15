#!/usr/bin/env bash
# DO NOT LAND. install.sh and install-service end to end, as root:
# - R4-9: a refused install.sh changes nothing, in both orders (kept from r5);
# - R4-7, R4-5, R4-8 direct refusals (kept); R5-4: a symlinked logs root;
# - S3: a role installed beside a RUNNING other role restarts that role from
#   its checked files (a stub --bin records each start and the backend it
#   read): both orders, live backend == disk; a failed restart is reported
#   with the unit name and exits nonzero; --no-start beside a running role
#   is refused;
# - S4: a --bin inside a role's tree is refused on a dual-role host;
# - S5 (R5-7): a 0644 destination is reinstalled 0755 (same path, equal
#   hash); without --binary it is refused, unchanged;
# - S6 (R5-9): the refusal for an rc16 worker and for a runtime-only host
#   names commands that, run as given, let `uninstall --keep-data` succeed
#   and keep the worker's data;
# - the documented rollback: `rustkube uninstall --role all --keep-data`.
# - r7: R6-1 (a running voter without a unit file is dual: no role scope,
#   no pin root from its configuration), R6-2 (a drifted running worker
#   runtime refuses), R6-5 (a peer that could not start again refuses, both
#   orders; an own exec failure is reported, Type=exec), R6-6 (a server
#   install beside the rc16 worker pair names a sequence that works);
# - r8: R7-4 (a legacy Type=simple voter unit whose binary no longer
#   executes: the worker install beside it rewrites it Type=exec, every
#   other line unchanged, and reports the failed restart);
#   rc17-r8-installsh.sh BUILT_RUSTKUBE
set -u
B1=$(realpath "$1")
W=/tmp/rk-r8
rm -rf "$W"
mkdir -p "$W"
B2=$W/rustkube-next
cp "$B1" "$B2"
printf '\0' >>"$B2" # the same program, other bytes: an "upgrade"
B3=$W/rustkube-noexec
cp "$B2" "$B3"
chmod 0644 "$B3"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$W/ca.key" -out "$W/ca.crt" -subj /CN=rk-r7-ca -days 2 2>/dev/null
install -m 0600 /dev/null "$W/token"
printf 'abcdef.0123456789abcdef\n' >"$W/token"
NEWBIN=/opt/rk-r7-bin
STUB=/opt/rk-stub/rustkube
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
  # One unit at a time: a missing unit file fails a combined call, and
  # the others would keep running.
  for u in rustkube.service rustkube-agent.service rustkube-agent-rt.service; do
    systemctl disable --now "$u" >/dev/null 2>&1
    systemctl stop "$u" >/dev/null 2>&1
    systemctl reset-failed "$u" >/dev/null 2>&1
  done
  rm -f /etc/systemd/system/rustkube*.service /usr/local/bin/rustkube /usr/local/bin/rustkube-uninstall.sh
  rm -rf /etc/rustkube /var/lib/rustkube /var/lib/rustkube-agent "$NEWBIN" /run/rk-stub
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
  local name=$1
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
  # R5-4 / S4: a symlinked runtime log root.
  mkdir -p /var/lib/rustkube-agent "$W/elsewhere"
  ln -s "$W/elsewhere" /var/lib/rustkube-agent/logs
  expect_refused R5-4 "logs is a symlink" "$B1" "${AGENT[@]}" --token-file "$W/token" $check
  clean
done

# ---- S3: installing a role beside a RUNNING other role restarts that role
# from the files this install checked. The stub --bin records each start
# (pid, and the backend the role would run with: config.yaml for the
# server, the expanded RUSTKUBE_AGENT_ARGS for the agent).
mkdir -p /opt/rk-stub
# A C stub: it never execs, so its command line stays exactly the
# ExecStart systemd ran (R6-2 compares the runtime's).
cat >"$W/stub.c" <<'STUBEOF'
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc, char **argv) {
  const char *role = "rt";
  char be[64] = "-", line[256], path[64];
  mkdir("/run/rk-stub", 0755);
  if (argc > 1 && strcmp(argv[1], "server") == 0) {
    FILE *f = fopen("/etc/rustkube/config.yaml", "r");
    role = "server";
    strcpy(be, "none");
    while (f && fgets(line, sizeof line, f)) {
      if (strncmp(line, "pod-network-backend:", 20) == 0) {
        char *v = line + 20;
        while (*v == ' ') v++;
        v[strcspn(v, "\r\n")] = 0;
        snprintf(be, sizeof be, "%s", v);
      }
    }
    if (f) fclose(f);
  } else if (argc > 1 && strcmp(argv[1], "agent") == 0) {
    role = "agent";
    strcpy(be, "none");
    for (int i = 2; i + 1 < argc; i++)
      if (strcmp(argv[i], "--pod-network-backend") == 0) snprintf(be, sizeof be, "%s", argv[i + 1]);
  }
  snprintf(path, sizeof path, "/run/rk-stub/%s.log", role);
  FILE *o = fopen(path, "a");
  if (o) {
    fprintf(o, "%d %s\n", (int)getpid(), be);
    fclose(o);
  }
  for (;;) pause();
}
STUBEOF
cc -O1 -o "$STUB" "$W/stub.c" || { echo "stub: cc failed"; exit 1; }
chmod 0755 "$STUB"
mainpid() { systemctl show -p MainPID --value "$1"; }
last_field() { tail -1 "/run/rk-stub/$1.log" 2>/dev/null | cut -d' ' -f"$2"; }
# Waits until unit $1 runs a process that recorded itself as role $2.
started() {
  for _ in $(seq 1 40); do
    p=$(mainpid "$1")
    [ "$p" != 0 ] && [ "$(last_field "$2" 1)" = "$p" ] && return 0
    sleep 0.25
  done
  return 1
}
# Rewrites file $1 with sed expression $2, keeping its mtime.
edit_keep_mtime() {
  cp -p "$1" "$W/mtime-ref"
  sed -i "$2" "$1"
  touch -r "$W/mtime-ref" "$1"
}
STUB_AGENT=(install-service --agent --server https://10.0.0.5:6443 --ca-cert "$W/ca.crt" --token-file "$W/token" --bin "$STUB")
STUB_VOTER=(install-service --bin "$STUB")
# s3_check NAME OUT RC OTHER_UNIT OTHER_ROLE OLD_PID: the install of the
# second role restarted the first one, which now runs host-gw from disk.
s3_check() {
  name=$1 out=$2 rc=$3 unit=$4 role=$5 old=$6
  if [ "$rc" -ne 0 ]; then
    echo "S3 DEFECT ($name): the install beside a running $unit failed (rc $rc):"
    printf '%s\n' "$out" | tail -5
    fail=1
    return
  fi
  if ! printf '%s\n' "$out" | grep -q "restarting $unit too"; then
    echo "S3 DEFECT ($name): no notice that $unit is restarted"
    fail=1
  fi
  if ! started "$unit" "$role" || [ "$(mainpid "$unit")" = "$old" ]; then
    echo "S3 DEFECT ($name): $unit was not restarted (pid $old -> $(mainpid "$unit"))"
    fail=1
  elif [ "$(last_field "$role" 2)" != host-gw ]; then
    echo "S3 DEFECT ($name): $unit runs backend $(last_field "$role" 2), its files say host-gw"
    fail=1
  else
    echo "S3 ($name): $unit restarted (pid $old -> $(mainpid "$unit")), live backend host-gw = disk"
  fi
}

# Order A: a running voter (vxlan), its config edited to host-gw (mtime
# kept), then the agent installed beside it.
clean
mkdir -p /etc/rustkube/agent
printf 'disable-agent: true\npod-network-backend: vxlan\n' >/etc/rustkube/config.yaml
if "$B1" "${STUB_VOTER[@]}" >"$W/s3a-voter.log" 2>&1 && started rustkube.service server; then
  old=$(mainpid rustkube.service)
  echo "S3 (voter first): voter running pid $old, backend $(last_field server 2)"
  edit_keep_mtime /etc/rustkube/config.yaml 's/^pod-network-backend: vxlan$/pod-network-backend: host-gw/'
  printf 'RUSTKUBE_AGENT_ARGS=--pod-network-backend host-gw\n' >/etc/rustkube/agent/agent.env
  out=$("$B1" "${STUB_AGENT[@]}" 2>&1)
  s3_check "voter first" "$out" $? rustkube.service server "$old"
  if started rustkube-agent.service agent && [ "$(last_field agent 2)" = host-gw ]; then
    echo "S3 (voter first): agent running host-gw"
  else
    echo "S3 DEFECT (voter first): the agent is not running host-gw"
    fail=1
  fi
  # --no-start beside the running voter: refused, nothing changed.
  expect_refused S3 "--no-start on a host with both roles" "$B1" "${STUB_AGENT[@]}" --no-start
  # A restart of the voter that fails: reported with the unit, nonzero.
  for _ in $(seq 1 12); do systemctl restart rustkube.service 2>/dev/null || break; done
  if [ "$(systemctl show -p Result --value rustkube.service)" != start-limit-hit ]; then
    echo "S3 setup: could not make rustkube.service refuse a start"
    fail=1
  else
    out=$("$B1" "${STUB_AGENT[@]}" 2>&1)
    rc=$?
    if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q "rustkube.service (the role already on this host) did not restart"; then
      echo "S3 (failed restart): rc $rc: $(printf '%s\n' "$out" | tail -1 | cut -c1-200)"
    else
      echo "S3 DEFECT (failed restart): rc $rc, not reported with the unit:"
      printf '%s\n' "$out" | tail -5
      fail=1
    fi
  fi
  systemctl reset-failed rustkube.service
else
  echo "S3 setup: the voter did not install or start"
  cat "$W/s3a-voter.log"
  fail=1
fi

# Order B: a running agent (vxlan), agent.env edited to host-gw (mtime
# kept), then the voter installed beside it.
clean
mkdir -p /etc/rustkube/agent
printf 'RUSTKUBE_AGENT_ARGS=--pod-network-backend vxlan\n' >/etc/rustkube/agent/agent.env
if "$B1" "${STUB_AGENT[@]}" >"$W/s3b-agent.log" 2>&1 && started rustkube-agent.service agent; then
  old=$(mainpid rustkube-agent.service)
  echo "S3 (agent first): agent running pid $old, backend $(last_field agent 2)"
  edit_keep_mtime /etc/rustkube/agent/agent.env 's/--pod-network-backend vxlan$/--pod-network-backend host-gw/'
  printf 'disable-agent: true\npod-network-backend: host-gw\n' >/etc/rustkube/config.yaml
  out=$("$B1" "${STUB_VOTER[@]}" 2>&1)
  s3_check "agent first" "$out" $? rustkube-agent.service agent "$old"
  # S4: a --bin inside a role's tree, on the dual-role host.
  mkdir -p /var/lib/rustkube
  cp "$STUB" /var/lib/rustkube/rk-bin
  expect_refused S4 "is, holds or lies in /var/lib/rustkube" "$B1" install-service --bin /var/lib/rustkube/rk-bin
  rm -f /var/lib/rustkube/rk-bin
else
  echo "S3 setup: the agent did not install or start"
  cat "$W/s3b-agent.log"
  fail=1
fi
clean

# ---- S5 (R5-7): after a passing preflight, a destination that is not
# executable is installed again with mode 0755.
s5_case() {
  name=$1
  shift
  if ! sh install/install.sh "$@" --no-start >"$W/s5-$name.log" 2>&1; then
    echo "S5 ($name): install.sh failed:"
    tail -5 "$W/s5-$name.log"
    fail=1
  elif [ "$(stat -c %a /usr/local/bin/rustkube)" != 755 ] || ! /usr/local/bin/rustkube --version >/dev/null 2>&1; then
    echo "R5-7 DEFECT ($name): install.sh succeeded but left /usr/local/bin/rustkube mode $(stat -c %a /usr/local/bin/rustkube)"
    fail=1
  else
    echo "S5 ($name): /usr/local/bin/rustkube is 0755 and runs: $(grep -m1 'rustkube' "$W/s5-$name.log" | cut -c1-120)"
  fi
  clean
}
# Without --binary a non-executable kept binary is no candidate: refused
# before any change, with how to name one.
clean
mkdir -p /usr/local/bin
cp "$B1" /usr/local/bin/rustkube
chmod 0644 /usr/local/bin/rustkube
before=$(snap)
if sh install/install.sh --no-start >"$W/s5-kept.log" 2>&1; then
  echo "S5 (kept): install.sh without --binary accepted a 0644 binary"
  fail=1
elif ! grep -q "pass --binary PATH" "$W/s5-kept.log" || [ "$before" != "$(snap)" ]; then
  echo "S5 (kept): refused for another reason or changed the host:"
  tail -3 "$W/s5-kept.log"
  fail=1
else
  echo "S5 (kept): refused, nothing changed: $(tail -1 "$W/s5-kept.log" | cut -c1-120)"
fi
clean
for name in same-path equal-hash; do
  clean
  mkdir -p /usr/local/bin
  cp "$B1" /usr/local/bin/rustkube
  chmod 0644 /usr/local/bin/rustkube
  case "$name" in
  same-path) s5_case "$name" --binary /usr/local/bin/rustkube ;;
  equal-hash) s5_case "$name" --binary "$B1" ;;
  esac
done

# ---- S6 (R5-9): an rc16 worker and a runtime-only host. The refusal of
# `uninstall --keep-data` names commands; run as given, they let the same
# uninstall succeed, and the worker's data stays.
RC16_AGENT="[Service]
EnvironmentFile=-/etc/rustkube/rustkube.env
ExecStart=/usr/local/bin/rustkube agent --join https://10.0.0.5:6443 --token-file /etc/rustkube/join-token --data-dir /var/lib/rustkube-agent \$RUSTKUBE_AGENT_ARGS
[Install]
WantedBy=multi-user.target"
RC16_RT="[Service]
ExecStart=/usr/local/bin/rustkube __anchor --socket rustkube-agent-rt -- /usr/local/bin/rustkube __rt --anchor rustkube-agent-rt --run-dir /run/rustkube --launch /usr/local/bin/rustkube --log-root /var/lib/rustkube-agent/logs --volume-root /var/lib/rustkube-agent/kubelet/pods --cgroup-parent /sys/fs/cgroup/rustkube-agent
[Install]
WantedBy=multi-user.target"
# s6_case NAME WITH_AGENT ID CMD...: CMD is refused with commands that,
# run as given, make the same CMD succeed with the worker's data kept.
s6_case() {
  name=$1 with_agent=$2 id=$3
  shift 3
  clean
  if [ "$id" = R6-6 ]; then
    mkdir -p /etc/rustkube
    printf 'disable-agent: true\npod-network-backend: host-gw\n' >/etc/rustkube/config.yaml
  fi
  mkdir -p /var/lib/rustkube-agent/kubelet/pods
  echo worker-state >/var/lib/rustkube-agent/kubelet/pods/marker
  printf '%s\n' "$RC16_RT" >/etc/systemd/system/rustkube-agent-rt.service
  [ "$with_agent" = 1 ] && printf '%s\n' "$RC16_AGENT" >/etc/systemd/system/rustkube-agent.service
  systemctl daemon-reload
  out=$("$@" </dev/null 2>&1)
  rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "$id DEFECT ($name): $* was not refused"
    fail=1
    return
  fi
  cmds=$(printf '%s\n' "$out" | grep -o '`[^`]*`' | tr -d '`' | grep -E '^(systemctl |rm -f )')
  if [ -z "$cmds" ]; then
    echo "$id DEFECT ($name): the refusal names no commands to run: $(printf '%s' "$out" | tail -2)"
    fail=1
    return
  fi
  echo "$id ($name): refused (rc $rc): $(printf '%s' "$out" | tail -1 | cut -c1-240)"
  while IFS= read -r c; do
    case "$c" in
    "rm -f "*)
      for f in ${c#rm -f }; do
        case "$f" in /etc/systemd/system/rustkube*.service) ;; *) echo "$id ($name): refusing to run '$c'"; fail=1; return ;; esac
      done ;;
    esac
    echo "$id ($name): + $c"
    eval "$c" || { echo "$id DEFECT ($name): '$c' failed"; fail=1; return; }
  done <<<"$cmds"
  if out=$("$@" </dev/null 2>&1) && [ -f /var/lib/rustkube-agent/kubelet/pods/marker ]; then
    echo "$id ($name): after the suggested commands '$*' succeeded; the worker's data stayed"
  else
    echo "$id DEFECT ($name): the suggested sequence did not work:"
    printf '%s\n' "$out" | tail -5
    fail=1
  fi
}
s6_case "rc16 worker" 1 S6 "$B1" uninstall --keep-data
s6_case "runtime only" 0 S6 "$B1" uninstall --keep-data
s6_case "server beside the rc16 worker" 1 R6-6 "$B1" install-service --bin "$STUB" --no-start
clean

# ==== r7 ====================================================================
JOIN_ARGS=(install-service --agent --server https://10.0.0.5:6443 --ca-cert "$W/ca.crt" --token-file "$W/token")
host_gw_files() {
  mkdir -p /etc/rustkube/agent
  printf 'disable-agent: true\npod-network-backend: host-gw\n' >/etc/rustkube/config.yaml
  printf 'RUSTKUBE_AGENT_ARGS=--pod-network-backend host-gw\n' >/etc/rustkube/agent/agent.env
}

# ---- R6-1: a running voter whose unit file is gone, beside a worker, is a
# dual host: a role scope is refused, and plain uninstall never plans the
# pin root its configuration names.
clean
host_gw_files
mkdir -p /srv/shared
echo keep >/srv/shared/marker
if "$B1" "${JOIN_ARGS[@]}" --bin "$STUB" --no-start >"$W/r61-agent.log" 2>&1 &&
  "$B1" install-service --bin "$STUB" --no-start >"$W/r61-voter.log" 2>&1 &&
  systemctl start rustkube.service && started rustkube.service server; then
  rm -f /etc/systemd/system/rustkube.service
  systemctl daemon-reload
  printf 'proxy-bpf-pin-root: /srv/shared\n' >>/etc/rustkube/config.yaml
  echo "R6-1 setup: rustkube.service $(systemctl show -p ActiveState,LoadState,FragmentPath rustkube.service | tr '\n' ' ')"
  out=$("$B1" uninstall --dry-run </dev/null 2>&1)
  if printf '%s\n' "$out" | grep -q /srv/shared; then
    echo "R6-1 DEFECT (no unit file): plain uninstall plans /srv/shared:"
    printf '%s\n' "$out" | grep /srv/shared | head -3
    fail=1
  else
    echo "R6-1 (no unit file): plain uninstall plans nothing from the configuration"
  fi
  out=$("$B1" uninstall --role agent --dry-run </dev/null 2>&1)
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q "dual-role host: run"; then
    echo "R6-1 (no unit file): --role agent refused (rc $rc)"
  else
    echo "R6-1 DEFECT (no unit file): --role agent was not refused as a dual host (rc $rc): $(printf '%s' "$out" | tail -1)"
    fail=1
  fi
  [ -f /srv/shared/marker ] || { echo "R6-1 DEFECT: /srv/shared/marker is gone"; fail=1; }
  systemctl stop rustkube.service
else
  echo "R6-1 setup failed"
  cat "$W/r61-agent.log" "$W/r61-voter.log"
  fail=1
fi
rm -rf /srv/shared
clean

# ---- R6-2: a worker runtime started for /srv/worker, its default unit
# files restored since without a restart: adding the voter is refused
# with the coordinated stop; after that stop it passes.
host_gw_files
if "$B1" "${JOIN_ARGS[@]}" --bin "$STUB" --data-dir /srv/worker >"$W/r62-agent.log" 2>&1 &&
  started rustkube-agent-rt.service rt; then
  "$B1" "${JOIN_ARGS[@]}" --bin "$STUB" --print >"$W/r62-default.units"
  awk -v d=/etc/systemd/system '/^# ==> / { f = ""; if ($3 ~ /\.service$/) f = d "/" $3; next } f { print > f }' "$W/r62-default.units"
  systemctl daemon-reload
  grep -q -- '--volume-root /var/lib/rustkube-agent/kubelet/pods' /etc/systemd/system/rustkube-agent-rt.service ||
    { echo "R6-2 setup: the default runtime unit was not restored"; fail=1; }
  expect_refused R6-2 "stop rustkube-agent and rustkube-agent-rt" "$B1" install-service --bin "$STUB" --check
  systemctl stop rustkube-agent.service rustkube-agent-rt.service
  if out=$("$B1" install-service --bin "$STUB" --check 2>&1); then
    echo "R6-2: after the stop the voter's --check passes"
  else
    echo "R6-2: after the stop the voter's --check still fails: $out"
    fail=1
  fi
else
  echo "R6-2 setup failed"
  cat "$W/r62-agent.log"
  fail=1
fi
rm -rf /srv/worker
clean

# ---- R6-5: a peer that could not start again (its executable lost its
# execute bit) refuses the install before any change, naming its unit,
# which keeps its pid. Both orders, the incoming binary elsewhere.
OLD=/opt/rk-old/rustkube
NEW=/opt/rk-new/rustkube
mkdir -p /opt/rk-old /opt/rk-new
cp "$STUB" "$OLD"
cp "$STUB" "$NEW"
chmod 0755 "$OLD" "$NEW"
r65() {
  name=$1 first_unit=$2 first_role=$3
  shift 3
  # "$@": the first role's install-service arguments; R65_SECOND: the second's.
  clean
  host_gw_files
  chmod 0755 "$OLD"
  if "$B1" "$@" --bin "$OLD" >"$W/r65.log" 2>&1 && started "$first_unit" "$first_role"; then
    old=$(mainpid "$first_unit")
    chmod 0644 "$OLD"
    expect_refused R6-5 "$first_unit runs $OLD" "$B1" "${R65_SECOND[@]}" --bin "$NEW"
    if [ "$(mainpid "$first_unit")" = "$old" ]; then
      echo "R6-5 ($name): $first_unit kept pid $old"
    else
      echo "R6-5 DEFECT ($name): $first_unit pid $old -> $(mainpid "$first_unit")"
      fail=1
    fi
  else
    echo "R6-5 setup ($name) failed"
    cat "$W/r65.log"
    fail=1
  fi
  chmod 0755 "$OLD"
}
R65_SECOND=("${JOIN_ARGS[@]}")
r65 "voter first" rustkube.service server install-service
R65_SECOND=(install-service)
r65 "agent first" rustkube-agent.service agent "${JOIN_ARGS[@]}"
clean
# An own unit whose binary cannot execute fails its start job (Type=exec):
# reported with the unit, nonzero.
host_gw_files
mkdir -p /opt/rk-noexec
cp "$STUB" /opt/rk-noexec/rustkube
chmod 0644 /opt/rk-noexec/rustkube
out=$("$B1" install-service --bin /opt/rk-noexec/rustkube 2>&1)
rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q "rustkube.service"; then
  echo "R6-5 (own exec failure): rc $rc: $(printf '%s\n' "$out" | grep -m1 rustkube.service | cut -c1-200)"
else
  echo "R6-5 DEFECT (own exec failure): rc $rc, not reported with the unit: $(printf '%s' "$out" | tail -2)"
  fail=1
fi
grep -q '^Type=exec$' /etc/systemd/system/rustkube.service || { echo "R6-5 DEFECT: the unit is not Type=exec"; fail=1; }
rm -rf /opt/rk-noexec /opt/rk-old /opt/rk-new
clean

# ==== r8 ====================================================================
# ---- R7-4: a voter installed by an earlier generator (Type=simple), its
# binary replaced by a 0755 file that cannot execute: the worker install
# beside it rewrites the voter's unit Type=exec before restarting it (every
# other line unchanged) and reports the failed restart, nonzero.
clean
host_gw_files
LEG=/opt/rk-legacy/rustkube
mkdir -p /opt/rk-legacy
cp "$STUB" "$LEG"
chmod 0755 "$LEG"
if "$B1" install-service --bin "$LEG" >"$W/r74-voter.log" 2>&1 && started rustkube.service server; then
  sed -i 's/^Type=exec$/Type=simple/' /etc/systemd/system/rustkube.service
  cp /etc/systemd/system/rustkube.service "$W/r74-legacy.unit"
  systemctl daemon-reload
  systemctl restart rustkube.service
  started rustkube.service server || echo "R7-4 setup: the legacy voter did not restart"
  # A new inode (the running one stays busy): 0755, not a program.
  rm -f "$LEG"
  printf 'not a program\n' >"$LEG"
  chmod 0755 "$LEG"
  out=$("$B1" "${JOIN_ARGS[@]}" --bin "$STUB" 2>&1)
  rc=$?
  echo "R7-4: worker install rc $rc: $(printf '%s\n' "$out" | grep -m1 -E 'rustkube.service' | cut -c1-240)"
  if [ "$rc" -eq 0 ]; then
    echo "R7-4 DEFECT: the install reported success although rustkube.service ($LEG) cannot execute"
    fail=1
  elif ! printf '%s\n' "$out" | grep -q "rustkube.service (the role already on this host) did not restart"; then
    echo "R7-4 DEFECT: the failure does not name the voter's restart: $(printf '%s' "$out" | tail -2)"
    fail=1
  fi
  if ! grep -qx 'Type=exec' /etc/systemd/system/rustkube.service; then
    echo "R7-4 DEFECT: rustkube.service is still $(grep '^Type=' /etc/systemd/system/rustkube.service)"
    fail=1
  elif ! diff <(sed 's/^Type=exec$/Type=simple/' /etc/systemd/system/rustkube.service) "$W/r74-legacy.unit" >/dev/null; then
    echo "R7-4 DEFECT: lines other than Type= changed:"
    diff <(sed 's/^Type=exec$/Type=simple/' /etc/systemd/system/rustkube.service) "$W/r74-legacy.unit" | head -5
    fail=1
  else
    echo "R7-4: rustkube.service rewritten Type=exec, every other line unchanged"
  fi
  systemctl stop rustkube.service rustkube-agent.service rustkube-agent-rt.service 2>/dev/null
else
  echo "R7-4 setup failed"
  cat "$W/r74-voter.log"
  fail=1
fi
rm -rf /opt/rk-legacy
clean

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

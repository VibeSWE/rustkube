#!/usr/bin/env bash
# One-command kill switch for the co-resident K3s -> RustKube shadow soak
# (Guardrail 3). Dependency-free twin of `shadow_soak.py kill-switch`.
#
# Usage (every host is a parameter; nothing host-specific lives here):
#   tools/shadow-soak/kill-switch.sh [--purge-data] [--host SSH_DEST]... [NODE...]
#
# Without --host it acts on THIS host; with --host (repeatable) it runs itself
# on each host through `ssh -o BatchMode=yes` as the same unprivileged user.
# On each host it stops and reset-faileds every loaded `rk-shadow-*` user unit
# (services and timers: the rk-shadow-<node> voters, rk-shadow-mirror and the
# health timer, the K3s watchdog) plus rk-shadow-<NODE>.service per NODE - NEVER
# any other unit: no sudo, no system manager, K3s / containerd untouched.
# --purge-data additionally deletes $HOME/rk-shadow/<NODE> for each NODE named,
# only once that node's unit is inactive (no NODE named = nothing deleted).
# Exit: 0 everything stopped (and purged), 1 something still active / failed,
# 2 usage or refusal.
set -euo pipefail

unit_re='^rk-shadow-[a-z0-9][a-z0-9.-]*\.(service|timer)$'
node_re='^[a-z0-9][a-z0-9.-]{0,62}$'

die() { echo "kill-switch: $*" >&2; exit 2; }

purge=0
hosts=()
nodes=()
while (($#)); do
  case "$1" in
    --purge-data) purge=1 ;;
    --host)
      (($# >= 2)) || die "--host needs a value"
      [[ $2 != -* && -n $2 ]] || die "invalid --host ${2@Q}"
      hosts+=("$2")
      shift
      ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    -*) die "unknown option ${1@Q}" ;;
    *)
      [[ $1 =~ $node_re && $1 != mirror* && $1 != soak* && $1 != watchdog* ]] || die "invalid node name ${1@Q}"
      nodes+=("$1")
      ;;
  esac
  shift
done

# Never as root, never through sudo: voters are the invoking user's units.
if ((EUID == 0)) || [[ -n ${SUDO_UID:-} || -n ${SUDO_USER:-} ]]; then
  die "refusing to run as root or in a privilege-escalation session (user units only)"
fi

if ((${#hosts[@]})); then
  args=()
  ((purge)) && args+=(--purge-data)
  args+=("${nodes[@]}")
  rc=0
  for h in "${hosts[@]}"; do
    echo "== ${h}" >&2
    # Node names match $node_re (no shell metacharacters): safe on the remote side.
    ssh -o BatchMode=yes -- "$h" bash -s -- "${args[@]}" < "$0" || rc=1
  done
  exit "$rc"
fi

units=()
for n in "${nodes[@]}"; do
  units+=("rk-shadow-${n}.service")
done
while read -r first second _rest; do
  [[ $first == "●" || $first == "*" ]] && first=$second
  [[ ${first:-} =~ $unit_re ]] && units+=("$first")
done < <(systemctl --user list-units --all --plain --no-legend --no-pager 'rk-shadow-*' 2>/dev/null || true)

rc=0
declare -A seen=()
for u in "${units[@]}"; do
  [[ -n ${seen[$u]:-} ]] && continue
  seen[$u]=1
  [[ $u =~ $unit_re ]] || die "refusing to touch unit ${u@Q} (only rk-shadow-* user units)"
  systemctl --user stop -- "$u" 2>/dev/null || true
  systemctl --user reset-failed -- "$u" 2>/dev/null || true
  if systemctl --user is-active --quiet -- "$u"; then
    echo "kill-switch: ${u} is STILL active" >&2
    rc=1
  else
    echo "stopped ${u}"
  fi
done

if ((purge)); then
  [[ ${HOME:-} == /* && ${HOME} != / ]] || die "refusing to purge: HOME=${HOME:-} is not an absolute non-root dir"
  root="${HOME:?}/rk-shadow"
  for n in "${nodes[@]}"; do
    if systemctl --user is-active --quiet -- "rk-shadow-${n}.service"; then
      echo "kill-switch: rk-shadow-${n}.service still active; keeping its data" >&2
      rc=1
      continue
    fi
    target="${root:?}/${n:?}"
    if [[ -L $target ]]; then
      echo "kill-switch: ${target} is a symlink; refusing to purge through it" >&2
      rc=1
      continue
    fi
    rm -rf --one-file-system -- "${target:?}"
    echo "purged ${target}"
  done
fi
exit "$rc"

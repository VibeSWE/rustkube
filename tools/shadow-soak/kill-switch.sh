#!/usr/bin/env bash
# One-command kill switch for the co-resident K3s -> RustKube shadow soak
# (Guardrail 3). Standalone twin of `shadow_soak.py kill-switch` (bash +
# systemctl; --purge-data also needs python3 for the shared dir_fd remover).
#
# Usage (every host is a parameter; nothing host-specific lives here):
#   tools/shadow-soak/kill-switch.sh [--purge-data] [--host SSH_DEST]... [NODE...]
#
# Without --host it acts on THIS host; with --host (repeatable) it runs itself
# on each host through `ssh -o BatchMode=yes` as the same unprivileged user.
# On each host it stops and reset-faileds every loaded `rk-shadow-*` user unit
# (services and timers, ANY valid unit name - an older renderer's
# rk-shadow-mirror-A_B too: the rk-shadow-<node> voters, rk-shadow-mirror*
# and the health timer, the K3s watchdog) plus rk-shadow-<NODE>.service per
# NODE - NEVER any other unit: no sudo, no system manager, K3s / containerd
# untouched.
# --purge-data additionally deletes $HOME/rk-shadow/<NODE> for each NODE named,
# only once unit discovery worked and EVERY unit is proven inactive, through
# the SAME O_NOFOLLOW dir_fd remover as shadow_soak.py (never a pathname
# rm, never through or into a symlink, never outside <realpath $HOME>/rk-shadow/;
# no NODE named = nothing deleted; any doubt = nothing deleted).
# Exit: 0 everything stopped (and purged), 1 something still active / failed,
# 2 usage or refusal.
set -euo pipefail

# THE shared stop rule (shadow_soak.KILL_SWITCH_UNIT_ERE: ANY valid rk-shadow-*
# unit name, so units an older renderer created are stopped too): a test proves
# this is byte-identical to the Python stop filter. It includes the backslash:
# systemd-escape names (rk-shadow-mirror-qa\x20soak.service) are valid units;
# they are only ever read with `IFS= read -r`, passed as ONE quoted word after
# `--` and printed with printf %s (never word-split, never backslash-
# interpreted). Node names stay strict.
unit_re='^rk-shadow-[A-Za-z0-9_.:@\\-]+\.(service|timer)$'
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
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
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

# systemctl --user is-active PROVES a unit stopped only with exit status 3 or 4
# (systemd >= 262 exits 4 for a unit that is not loaded at all) AND state
# inactive/failed, AND only while the user manager itself answers
# (show-environment exit 0). Exit 0 (active/reloading), activating/deactivating,
# unknown, any other exit, or an unreachable user manager / D-Bus (exit 1) is
# NOT proof: fail closed.
confirmed_inactive() {
  local out st=0
  out=$(systemctl --user is-active -- "$1") || st=$?
  [[ ( $st -eq 3 || $st -eq 4 ) && ( $out == inactive || $out == failed ) ]] || return 1
  systemctl --user show-environment >/dev/null
}

# THE shared voter-data remover: byte-identical to shadow_soak.PURGE_HELPER_PY
# (a test proves it), run with `python3 -I` only by --purge-data below.
IFS= read -r -d '' purge_py <<'PURGE_HELPER_PY' || true
import errno, os, stat, sys

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def purge_plan(live_home, home, target):
    # (canonical target, "") to delete; ("", why) nothing there; (None, why) refused
    if not isinstance(live_home, str) or not live_home.startswith("/") or live_home.rstrip("/") == "":
        return None, "$HOME %r is not an absolute non-root directory" % (live_home,)
    canon_home = os.path.realpath(live_home)
    if canon_home == "/" or not os.path.isdir(canon_home) or os.path.islink(canon_home):
        return None, "$HOME %r resolves to %r (not a real non-root directory)" % (live_home, canon_home)
    if not home.startswith("/") or os.path.realpath(home) != canon_home:
        return None, "configured home %r is not the $HOME of this host (%s)" % (home, canon_home)
    if not target.startswith(home.rstrip("/") + "/rk-shadow/"):
        return None, "target %r is not below %s/rk-shadow/" % (target, home)
    parts = target[len(home.rstrip("/")) + 1:].split("/")
    if len(parts) < 2 or any(p in ("", ".", "..") for p in parts):
        return None, "target %r is not a normalized path strictly below rk-shadow/" % (target,)
    root = os.path.join(canon_home, "rk-shadow")
    cur = canon_home
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return None, "%s is a symlink; refusing to purge through it" % cur
        if not os.path.lexists(cur):
            return "", "%s absent: nothing to purge" % cur
    real = os.path.realpath(cur)
    if real != cur or not real.startswith(root + "/") or real in (root, canon_home, "/"):
        return None, "%s resolves to %s, outside %s/" % (cur, real, root)
    return real, ""


def _open_dir_nofollow(name, dir_fd):
    return os.open(name, _DIR_FLAGS, dir_fd=dir_fd)


def _dir_fd_supported():
    return (os.open in os.supports_dir_fd and os.unlink in os.supports_dir_fd and os.rmdir in os.supports_dir_fd
            and os.stat in os.supports_dir_fd and os.scandir in os.supports_fd)


_FDINFO = "/proc/self/fdinfo/%d"
_MOUNTINFO = "/proc/self/mountinfo"


def _fd_mnt_id(fd):
    # the kernel's mount id of an OPEN fd (`mnt_id:` in /proc/self/fdinfo):
    # it differs across a bind mount even on the SAME filesystem (same
    # st_dev); unreadable = refuse (fail closed), never guessed
    try:
        with open(_FDINFO % fd, encoding="ascii") as fh:
            for line in fh:
                if line.startswith("mnt_id:"):
                    return int(line.split(":", 1)[1])
    except (OSError, ValueError):
        pass
    raise OSError(errno.EPERM, "cannot read the mount id of an open directory (%s); refusing" % (_FDINFO % fd))


def _unoctal(raw):
    # mountinfo path escapes: \040 space, \011 tab, \012 newline, \134 backslash
    out = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] == 92 and len(raw) >= i + 4 and all(48 <= c <= 55 for c in raw[i + 1:i + 4]):
            out.append(int(raw[i + 1:i + 4], 8) & 0xFF)
            i += 4
        else:
            out.append(raw[i])
            i += 1
    return os.fsdecode(bytes(out))


def _mount_points(data):
    # every mount point (field 5) of a /proc/self/mountinfo document (bytes)
    points = []
    for line in data.split(b"\n"):
        fields = line.split(b" ")
        if len(fields) >= 5:
            points.append(_unoctal(fields[4]))
    return points


def _read_mount_points():
    # every mount point of this mount namespace; unreadable mountinfo = refuse
    try:
        with open(_MOUNTINFO, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise OSError(errno.EPERM, "cannot read %s (%s); refusing" % (_MOUNTINFO, exc))
    return _mount_points(data)


def _mounts_at_or_below(path):
    # mount points AT or BELOW the canonical path; unreadable mountinfo = refuse
    return [m for m in _read_mount_points() if m == path or m.startswith(path.rstrip("/") + "/")]


def _mounts_between(home, target):
    # mount points ON the path strictly below home and above target
    # ($HOME/rk-shadow itself, every intermediate directory): a bind-mounted
    # $HOME/rk-shadow puts the target AND its parent on the same foreign mount
    home = home.rstrip("/")
    comps = target[len(home) + 1:].split("/")[:-1]
    between = set(home + "/" + "/".join(comps[:i + 1]) for i in range(len(comps)))
    return [m for m in _read_mount_points() if m.rstrip("/") in between]


def _below_home_refusal(fd, path, home_dev, home_mnt):
    # every component below the trusted $HOME fd (rk-shadow, every
    # intermediate, the target) must be on $HOME's OWN mount: same st_dev AND
    # same mnt_id as the $HOME fd opened first - never just its parent's
    if os.fstat(fd).st_dev != home_dev:
        return "refused: %s crosses a mount boundary below $HOME (st_dev differs from $HOME); nothing deleted" % path
    if _fd_mnt_id(fd) != home_mnt:
        return ("refused: %s crosses a mount boundary below $HOME (mnt_id differs from $HOME: bind mount); "
                "nothing deleted" % path)
    return ""


def _lstat_at(name, dfd):
    return os.stat(name, dir_fd=dfd, follow_symlinks=False)


def _enter_dir(name, dfd, st, dev, mnt):
    # open child directory `name` of dfd (O_NOFOLLOW) only when it is the very
    # directory just lstat'ed AND on the target's own mount: same st_dev AND
    # same mnt_id (a nested bind mount of the same filesystem is refused)
    if st.st_dev != dev:
        raise OSError(errno.EXDEV, "refusing to enter another filesystem", name)
    cfd = _open_dir_nofollow(name, dfd)  # ELOOP if swapped for a symlink since the stat
    try:
        cst = os.fstat(cfd)
        if (cst.st_dev, cst.st_ino) != (st.st_dev, st.st_ino):
            raise OSError(errno.ESTALE, "directory swapped during purge", name)
        if _fd_mnt_id(cfd) != mnt:
            raise OSError(errno.EXDEV, "refusing to enter a mount point / bind mount (mnt_id differs)", name)
    except BaseException:
        os.close(cfd)
        raise
    return cfd


def _scan_at(dfd, dev, mnt):
    # READ-ONLY pre-walk: proves every directory below dfd is on the target's
    # own mount BEFORE anything is unlinked (a nested mount = nothing deleted)
    with os.scandir(dfd) as it:
        names = [de.name for de in it]
    for name in names:
        st = _lstat_at(name, dfd)
        if stat.S_ISDIR(st.st_mode):
            cfd = _enter_dir(name, dfd, st, dev, mnt)
            try:
                _scan_at(cfd, dev, mnt)
            finally:
                os.close(cfd)


def _rmtree_at(dfd, dev, mnt):
    # every child of the OPEN directory dfd, by name relative to dfd only
    with os.scandir(dfd) as it:
        names = [de.name for de in it]
    for name in names:
        st = _lstat_at(name, dfd)
        if not stat.S_ISDIR(st.st_mode):
            os.unlink(name, dir_fd=dfd)  # files AND symlinks: a symlink is removed, never followed
            continue
        cfd = _enter_dir(name, dfd, st, dev, mnt)
        try:
            _rmtree_at(cfd, dev, mnt)
        finally:
            os.close(cfd)
        os.rmdir(name, dir_fd=dfd)


def purge_tree_nofollow(canon_home, rel):
    # delete <canon_home>/<rel...> (rel = ["rk-shadow", <dir>, ...]) through
    # O_NOFOLLOW directory fds walked from "/": (rc, detail)
    comps = [c for c in canon_home.split("/") if c] + list(rel)
    if (not canon_home.startswith("/") or canon_home.rstrip("/") == "" or len(rel) < 2 or rel[0] != "rk-shadow"
            or any(c in ("", ".", "..") or "/" in c for c in comps)):
        return 1, "refused: %r below %r is not strictly inside rk-shadow/" % (list(rel), canon_home)
    if not _dir_fd_supported():
        return 1, "refused: dir_fd / O_NOFOLLOW deletion is unsupported on this platform"
    fds = []
    walked = ""
    nhome = len(comps) - len(rel)  # components of canon_home: fds[nhome] is the trusted $HOME fd
    home_dev = home_mnt = None
    try:
        fds.append(os.open("/", _DIR_FLAGS))
        for depth, comp in enumerate(comps[:-1], 1):
            walked += "/" + comp
            try:
                fds.append(_open_dir_nofollow(comp, fds[-1]))
            except FileNotFoundError:
                return 0, "%s absent: nothing to purge" % walked
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    return 1, "refused: %s is a symlink or not a directory; refusing to purge through it" % walked
                raise
            if depth == nhome:
                home_dev, home_mnt = os.fstat(fds[-1]).st_dev, _fd_mnt_id(fds[-1])
            elif depth > nhome:
                why = _below_home_refusal(fds[-1], walked, home_dev, home_mnt)
                if why:
                    return 1, why
        leaf = comps[-1]
        target = walked + "/" + leaf
        try:
            st = os.stat(leaf, dir_fd=fds[-1], follow_symlinks=False)
        except FileNotFoundError:
            return 0, "%s absent: nothing to purge" % target
        if not stat.S_ISDIR(st.st_mode):
            return 1, "refused: %s is a symlink or not a directory; never followed" % target
        try:
            lfd = _open_dir_nofollow(leaf, fds[-1])
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                return 1, "refused: %s became a symlink; never followed" % target
            raise
        fds.append(lfd)
        lst = os.fstat(lfd)
        if (lst.st_dev, lst.st_ino) != (st.st_dev, st.st_ino):
            return 1, "refused: %s swapped during purge" % target
        # mount checks BEFORE anything is unlinked: the target must sit on its
        # parent's own mount (st_dev AND mnt_id: a bind-mounted target of the
        # same filesystem is refused), no mount point may lie at/below it
        # (/proc/self/mountinfo), and every subdirectory must be on that same
        # mount (read-only pre-walk; re-checked while deleting)
        if lst.st_dev != os.fstat(fds[-2]).st_dev:
            return 1, "refused: %s is a mount point (st_dev differs from its parent); nothing deleted" % target
        mnt = _fd_mnt_id(lfd)
        if mnt != _fd_mnt_id(fds[-2]):
            return 1, "refused: %s is a mount point / bind mount (mnt_id differs from its parent); nothing deleted" % target
        why = _below_home_refusal(lfd, target, home_dev, home_mnt)
        if why:
            return 1, why
        mounted = _mounts_between("/" + "/".join(comps[:nhome]), target)
        if mounted:
            return 1, "refused: mount point(s) between $HOME and %s: %r; nothing deleted" % (target, mounted[:4])
        mounted = _mounts_at_or_below(target)
        if mounted:
            return 1, "refused: mount point(s) at or below %s: %r; nothing deleted" % (target, mounted[:4])
        try:
            _scan_at(lfd, lst.st_dev, mnt)
        except OSError as exc:
            return 1, "refused: %s spans another mount (%s); nothing deleted" % (target, exc)
        _rmtree_at(lfd, lst.st_dev, mnt)
        os.rmdir(leaf, dir_fd=fds[-2])
    except OSError as exc:
        return 1, "purge of %s/%s failed part-way (nothing outside it touched): %s" % (
            canon_home.rstrip("/"), "/".join(rel), exc)
    finally:
        for fd in reversed(fds):
            os.close(fd)
    return 0, "removed " + target


def purge(live_home, home, target):
    real, why = purge_plan(live_home, home, target)
    if real is None:
        return 1, "refused: " + why
    if real == "":
        return 0, why
    canon_home = os.path.realpath(live_home).rstrip("/")
    if not real.startswith(canon_home + "/rk-shadow/"):
        return 1, "refused: %s is not below %s/rk-shadow/" % (real, canon_home)
    return purge_tree_nofollow(canon_home, real[len(canon_home) + 1:].split("/"))


def purge_main(argv):
    # kill-switch.sh entry: purge_main([HOME, TARGET]) with the live $HOME
    if len(argv) != 2:
        print("usage: purge HOME TARGET", file=sys.stderr)
        return 2
    rc, detail = purge(os.environ.get("HOME", ""), argv[0], argv[1])
    print(detail, file=sys.stdout if rc == 0 else sys.stderr)
    return rc
PURGE_HELPER_PY

# Every error below makes --purge-data refuse (safe=0): nothing is deleted
# unless unit discovery worked and every unit is proven stopped.
safe=1
rc=0
units=()
for n in "${nodes[@]}"; do
  units+=("rk-shadow-${n}.service")
done
list_st=0
listing=$(systemctl --user list-units --all --plain --no-legend --no-pager 'rk-shadow-*') || list_st=$?
if ((list_st != 0)); then
  echo "kill-switch: rk-shadow-* unit discovery failed (systemctl --user list-units exited ${list_st}); user manager unreachable?" >&2
  safe=0
  rc=1
fi
while IFS= read -r line; do
  # split on blanks only: unit names never contain whitespace (systemd escapes
  # it as \x20), and `read -r -a` keeps every backslash literally
  read -r -a words <<< "$line" || true
  first=${words[0]:-}
  [[ $first == "●" || $first == "*" ]] && first=${words[1]:-}
  [[ $first =~ $unit_re ]] && units+=("$first")
done <<< "$listing"

declare -A seen=()
for u in "${units[@]}"; do
  [[ -n ${seen[$u]:-} ]] && continue
  seen[$u]=1
  [[ $u =~ $unit_re ]] || die "refusing to touch unit ${u@Q} (only rk-shadow-* user units)"
  stop_st=0
  systemctl --user stop -- "$u" || stop_st=$?
  if ((stop_st != 0 && stop_st != 5)); then  # 5 = unit not loaded: nothing to stop
    printf 'kill-switch: systemctl --user stop %s exited %s\n' "$u" "$stop_st" >&2
    safe=0
    rc=1
  fi
  systemctl --user reset-failed -- "$u" 2>/dev/null || true  # best effort: never decides anything
  if confirmed_inactive "$u"; then
    printf 'stopped %s\n' "$u"
  else
    printf 'kill-switch: %s is STILL active (or its state is unprovable)\n' "$u" >&2
    safe=0
    rc=1
  fi
done

if ((purge)); then
  ((safe)) || { echo "kill-switch: refusing --purge-data: not every rk-shadow-* unit is proven stopped" >&2; exit 1; }
  [[ ${HOME:-} == /* && ${HOME} != / ]] || die "refusing to purge: HOME=${HOME:-} is not an absolute non-root dir"
  home_real=$(realpath -e -- "$HOME") || die "refusing to purge: cannot canonicalize HOME=${HOME}"
  [[ $home_real == /* && $home_real != / && -d $home_real ]] || die "refusing to purge: HOME resolves to ${home_real@Q}"
  root="${home_real:?}/rk-shadow"
  for n in "${nodes[@]}"; do
    if ! confirmed_inactive "rk-shadow-${n}.service"; then
      echo "kill-switch: rk-shadow-${n}.service not proven inactive; keeping its data" >&2
      rc=1
      continue
    fi
    target="${root:?}/${n:?}"
    # TOCTOU-free: the shared remover walks every component from / through
    # O_DIRECTORY|O_NOFOLLOW fds and unlinks by dir_fd (no pathname rm)
    p_st=0
    python3 -I -c "${purge_py}"$'\n''sys.exit(purge_main(sys.argv[1:]))' "$home_real" "$target" </dev/null || p_st=$?
    if ((p_st != 0)); then
      echo "kill-switch: purge of ${target} refused or failed (exit ${p_st}); data kept" >&2
      rc=1
    fi
  done
fi
exit "$rc"

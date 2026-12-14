#!/bin/sh
# RustKube installer for Linux: installs the `rustkube` binary, writes
# /etc/rustkube/config.yaml, and installs + starts the systemd unit that the
# binary itself generates (`rustkube install-service`). Re-running it
# upgrades the binary in place and restarts the service.
#
#   sudo sh install.sh --binary ./rustkube                       # server node
#   sudo sh install.sh --binary ./rustkube --enable-agent-join   # server that accepts workers
#   sudo install -d -m 0700 /etc/rustkube/agent
#   sudo sh -c 'umask 077; cat >/etc/rustkube/agent/join-token'  # paste ID.SECRET, then Ctrl-D
#   sudo sh install.sh --binary ./rustkube --join https://cp:6443 --ca-cert ./ca.crt \
#        --token-file /etc/rustkube/agent/join-token            # worker (agent)
#   curl -sfL "$URL/install.sh" | sudo RUSTKUBE_DOWNLOAD_URL=… RUSTKUBE_SHA256=… sh -
#
# Options (each also as an environment variable):
#   --binary PATH          RUSTKUBE_BINARY        install this local binary
#   --url URL              RUSTKUBE_DOWNLOAD_URL  download the binary (needs --sha256)
#   --sha256 HEX           RUSTKUBE_SHA256        expected sha256 (mandatory with --url)
#   --join URL             RUSTKUBE_JOIN_URL      agent mode: join this control plane (its
#                                                 https:// API URL; alias --server)
#   --token-file PATH      RUSTKUBE_TOKEN_FILE    agent mode: the bootstrap token in a 0600 root
#                                                 file (never on a command line: `sudo VAR=TOKEN …`
#                                                 would show it in sudo's argv)
#   --ca-cert PATH         RUSTKUBE_CA_CERT       agent mode: the server's cluster CA (a copy of
#                                                 /var/lib/rustkube/pki/ca.crt there)
#   --node-name NAME       RUSTKUBE_NODE_NAME     agent mode: Node name (default: hostname)
#   --enable-agent-join    RUSTKUBE_ENABLE_AGENT_JOIN=1  server in multi-node mode (new workers
#                                                 also need `bootstrap-token-file:` in config.yaml)
#
# Bootstrap tokens: there is no `rustkube token create`. On the server, put a
# token [a-z0-9]{6}.[a-z0-9]{16} in a 0600 file, add `bootstrap-token-file: PATH`
# to /etc/rustkube/config.yaml and restart rustkube; give a worker that token.
#   --bin-dir DIR          RUSTKUBE_BIN_DIR       default /usr/local/bin
#   --no-start             RUSTKUBE_NO_START=1    install and enable, do not (re)start
#   --wait SECS            RUSTKUBE_WAIT_SECS     wait for the API server's /readyz (default 180)
#
# Uninstall: sudo rustkube-uninstall.sh   (or: sudo rustkube uninstall [--keep-data])
set -eu

BINARY=${RUSTKUBE_BINARY:-}
URL=${RUSTKUBE_DOWNLOAD_URL:-}
SHA256=${RUSTKUBE_SHA256:-}
JOIN=${RUSTKUBE_JOIN_URL:-}
TOKEN_FILE=${RUSTKUBE_TOKEN_FILE:-}
CA_CERT=${RUSTKUBE_CA_CERT:-}
NODE_NAME=${RUSTKUBE_NODE_NAME:-}
ENABLE_JOIN=${RUSTKUBE_ENABLE_AGENT_JOIN:-0}
BIN_DIR=${RUSTKUBE_BIN_DIR:-/usr/local/bin}
NO_START=${RUSTKUBE_NO_START:-0}
WAIT_SECS=${RUSTKUBE_WAIT_SECS:-180}
CONFIG=/etc/rustkube/config.yaml

info() { echo "[rustkube] $*"; }
fatal() {
  echo "[rustkube] error: $*" >&2
  exit 1
}

usage() {
  cat <<'USAGE_EOF'
usage: sudo sh install.sh [--binary PATH | --url URL --sha256 HEX]
                          [--enable-agent-join |
                           --join URL --ca-cert PATH [--token-file PATH] [--node-name NAME]]
                          [--bin-dir DIR] [--no-start] [--wait SECS]

Installs rustkube to /usr/local/bin, writes /etc/rustkube/config.yaml and
installs + starts the systemd unit (`rustkube install-service`). Re-running
upgrades in place. Server mode by default; --join URL --ca-cert PATH installs
an agent (bootstrap token ID.SECRET in a 0600 root-owned --token-file, never
on a command line; the server must list it in its `bootstrap-token-file:`, and
--ca-cert is a copy of its /var/lib/rustkube/pki/ca.crt). There is no
`rustkube token create`. Every option also reads an environment variable:
RUSTKUBE_BINARY, RUSTKUBE_DOWNLOAD_URL, RUSTKUBE_SHA256, RUSTKUBE_JOIN_URL,
RUSTKUBE_TOKEN_FILE, RUSTKUBE_CA_CERT, RUSTKUBE_NODE_NAME,
RUSTKUBE_ENABLE_AGENT_JOIN=1, RUSTKUBE_BIN_DIR, RUSTKUBE_NO_START=1,
RUSTKUBE_WAIT_SECS.

A worker may share a host with an HA voter only in the default layout: the
voter with `disable-agent: true` and `pod-network-backend: host-gw` in
/etc/rustkube/config.yaml, the worker with
RUSTKUBE_AGENT_ARGS=--pod-network-backend host-gw in
/etc/rustkube/agent/agent.env, both binaries outside /var/lib/rustkube*,
/run/rustkube* and /etc/rustkube. Installing either role on such a host
restarts BOTH roles (announced before it happens): do one voter host at a
time, with the other voters healthy, and wait until the cluster has
recovered before the next host. Uninstall there removes both roles; to go
back: sudo rustkube uninstall --role all --keep-data, reboot, then install
the role(s) to keep again.
Uninstall: sudo rustkube-uninstall.sh [--keep-data]
USAGE_EOF
  exit 0
}

need_value() {
  [ $# -ge 2 ] && [ -n "$2" ] || fatal "$1 needs a value"
}

while [ $# -gt 0 ]; do
  case $1 in
    --binary) need_value "$@"; BINARY=$2; shift 2 ;;
    --binary=*) BINARY=${1#*=}; shift ;;
    --url) need_value "$@"; URL=$2; shift 2 ;;
    --url=*) URL=${1#*=}; shift ;;
    --sha256) need_value "$@"; SHA256=$2; shift 2 ;;
    --sha256=*) SHA256=${1#*=}; shift ;;
    --join | --server) need_value "$@"; JOIN=$2; shift 2 ;;
    --join=* | --server=*) JOIN=${1#*=}; shift ;;
    --ca-cert) need_value "$@"; CA_CERT=$2; shift 2 ;;
    --ca-cert=*) CA_CERT=${1#*=}; shift ;;
    --node-name) need_value "$@"; NODE_NAME=$2; shift 2 ;;
    --node-name=*) NODE_NAME=${1#*=}; shift ;;
    --token-file) need_value "$@"; TOKEN_FILE=$2; shift 2 ;;
    --token-file=*) TOKEN_FILE=${1#*=}; shift ;;
    --enable-agent-join | --multi-node) ENABLE_JOIN=1; shift ;;
    --bin-dir) need_value "$@"; BIN_DIR=$2; shift 2 ;;
    --bin-dir=*) BIN_DIR=${1#*=}; shift ;;
    --no-start) NO_START=1; shift ;;
    --wait) need_value "$@"; WAIT_SECS=$2; shift 2 ;;
    --wait=*) WAIT_SECS=${1#*=}; shift ;;
    -h | --help) usage ;;
    *) fatal "unknown option $1 (see --help)" ;;
  esac
done

# --- host checks -------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || fatal "run as root: sudo sh $0 … (the installer writes $BIN_DIR, /etc and systemd units)"

case $(uname -s) in
  Linux) ;;
  Darwin) fatal "macOS hosts are not supported yet (RustKube nodes need Linux; a VM-based host CLI is planned)" ;;
  *) fatal "$(uname -s) is not supported: RustKube nodes need Linux" ;;
esac

case $(uname -m) in
  x86_64 | amd64) ARCH=amd64 ;;
  aarch64 | arm64)
    ARCH=arm64
    if [ -z "$BINARY" ]; then
      fatal "no arm64 build is published yet: build one (cargo build --release -p rustkube --bin rustkube on an aarch64 Linux host) and pass --binary PATH"
    fi
    ;;
  *) fatal "unsupported architecture $(uname -m) (x86_64 is published, arm64 builds from source)" ;;
esac

if [ -d /run/systemd/system ]; then
  INIT=systemd
elif command -v openrc >/dev/null 2>&1 || [ -d /run/openrc ]; then
  fatal "OpenRC is not supported yet: install the binary, then adapt \`rustkube install-service --print\`"
else
  fatal "no supported init system found (systemd is required)"
fi

[ -f /sys/fs/cgroup/cgroup.controllers ] ||
  fatal "cgroup v2 (unified hierarchy) is required: boot with systemd.unified_cgroup_hierarchy=1"

case $BIN_DIR in
  /*) ;;
  *) fatal "--bin-dir must be absolute" ;;
esac
case $WAIT_SECS in
  '' | *[!0-9]*) fatal "--wait takes whole seconds" ;;
esac
BIN=$BIN_DIR/rustkube

if [ -n "$JOIN" ]; then
  MODE=agent
  case $JOIN in
    https://?*) ;;
    *) fatal "--join must be the control plane's https://HOST:PORT API URL" ;;
  esac
  [ "$ENABLE_JOIN" = 1 ] && fatal "--enable-agent-join is a server option; it does not combine with --join"
  [ -n "$CA_CERT" ] || fatal "agent mode needs --ca-cert PATH: a copy of the server's /var/lib/rustkube/pki/ca.crt"
  [ -f "$CA_CERT" ] || fatal "--ca-cert $CA_CERT: no such file"
else
  MODE=server
  [ -n "$TOKEN_FILE" ] && fatal "--token-file needs --join URL (agent mode)"
  [ -n "$CA_CERT" ] && fatal "--ca-cert needs --join URL (agent mode)"
  [ -n "$NODE_NAME" ] && fatal "--node-name needs --join URL (agent mode)"
fi

# R8-3: an existing configuration or environment file this run reads or
# writes must be a regular file: a symlink, FIFO or other special file is
# refused here, before anything is staged or written (`cat` would follow
# a symlink, and a FIFO would block or be taken for absent).
for f in "$CONFIG" /etc/rustkube/rustkube.env /etc/rustkube/agent/agent.env; do
  if [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; }; then
    fatal "$f is not a regular file (a symlink, FIFO or other special file): refused before any change (nothing was installed or modified)"
  fi
done

# --- binary --------------------------------------------------------------------
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    fatal "neither sha256sum nor shasum is installed"
  fi
}

TMP=
PKI=
# Never a failing last command: under `set -e` a false test here would turn
# the installer's exit status into 1.
cleanup() { [ -z "$TMP" ] || rm -rf "$TMP"; [ -z "$PKI" ] || rm -rf "$PKI"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

# The binary is staged in a PRIVATE temporary directory: nothing on this
# host (not --bin-dir, not the installed binary's mode) changes before the
# staged binary's `install-service --check` has passed (R4-9).
TMP=$(mktemp -d "${TMPDIR:-/tmp}/rustkube-stage.XXXXXX") || fatal "cannot create a staging directory under ${TMPDIR:-/tmp}"
STAGED=$TMP/rustkube
if [ -n "$URL" ]; then
  [ -z "$BINARY" ] || fatal "pass either --binary or --url, not both"
  case $SHA256 in
    '') fatal "--url needs --sha256 (RUSTKUBE_SHA256): downloads are always verified" ;;
  esac
  printf '%s' "$SHA256" | grep -Eq '^[0-9a-fA-F]{64}$' || fatal "--sha256 must be 64 hex digits"
  info "downloading $URL ($ARCH)"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$STAGED" "$URL" || fatal "download failed: $URL"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only -O "$STAGED" "$URL" || fatal "download failed: $URL"
  else
    fatal "curl or wget is required to download"
  fi
  SRC=$URL
elif [ -n "$BINARY" ]; then
  [ -f "$BINARY" ] || fatal "--binary $BINARY: no such file"
  cp "$BINARY" "$STAGED" || fatal "cannot copy --binary $BINARY"
  SRC=$BINARY
elif [ -x "$BIN" ]; then
  info "no --binary/--url given: keeping $BIN"
  cp "$BIN" "$STAGED" || fatal "cannot copy $BIN"
  SRC=$BIN
else
  fatal "pass --binary PATH (a rustkube build) or --url URL --sha256 HEX; no release download host is published yet"
fi

GOT=$(sha256_of "$STAGED")
[ -n "$GOT" ] || fatal "cannot hash $SRC"
if [ -n "$SHA256" ]; then
  WANT=$(printf '%s' "$SHA256" | tr 'A-F' 'a-f')
  [ "$GOT" = "$WANT" ] || fatal "sha256 mismatch for $SRC: got $GOT, want $WANT"
fi
# Only the private staged copy is made executable (never $SRC itself).
chmod 0700 "$STAGED"
VERSION=$("$STAGED" --version 2>/dev/null) || fatal "$SRC does not run here (wrong architecture, not a rustkube binary, or ${TMPDIR:-/tmp} is mounted noexec: set TMPDIR to a directory that allows executables)"
case $VERSION in
  rustkube\ *) ;;
  *) fatal "$SRC is not a rustkube binary (--version printed: $VERSION)" ;;
esac

# The default server configuration (written when there is none).
default_config() {
  cat <<'CONFIG_EOF'
# RustKube server configuration: every key is a `rustkube server` flag
# without the leading `--` (see `rustkube server --help`); a list repeats the
# flag. Apply changes with `systemctl restart rustkube`.
#
# node-name: my-node
# pod-cidr: 10.244.0.0/16
# disable: [metrics-api]
# insecure-registry:
#   - 10.0.0.5:5000
CONFIG_EOF
}

# Sets `enable-agent-join: true` in the configuration file $1.
enable_join() {
  if grep -Eq '^enable-agent-join:[[:space:]]*true[[:space:]]*$' "$1"; then
    :
  elif grep -Eq '^enable-agent-join:' "$1"; then
    sed 's/^enable-agent-join:.*/enable-agent-join: true/' "$1" >"$1.new"
    mv -f "$1.new" "$1"
  else
    printf '%s\n' '# Multi-node: rustkube agent workers (new ones also need bootstrap-token-file: PATH).' \
      'enable-agent-join: true' >>"$1"
  fi
}

# --- preflight -----------------------------------------------------------------
# Every check `install-service` makes before it writes, run by the STAGED
# binary (`--check`) against the configuration this run will leave, before
# the binary, the uninstall wrapper or the configuration is replaced: a
# refused install (e.g. a worker beside a voter outside the default layout)
# changes nothing on this host.
set -- install-service --bin "$BIN"
if [ "$MODE" = agent ]; then
  set -- "$@" --agent --server "$JOIN" --ca-cert "$CA_CERT"
  [ -n "$NODE_NAME" ] && set -- "$@" --node-name "$NODE_NAME"
  if [ -n "$TOKEN_FILE" ]; then
    [ -f "$TOKEN_FILE" ] || fatal "--token-file $TOKEN_FILE: no such file"
    set -- "$@" --token-file "$TOKEN_FILE"
  elif [ -z "${RUSTKUBE_JOIN_TOKEN:-}" ] && [ ! -s /etc/rustkube/agent/join-token ]; then
    fatal "agent mode needs the bootstrap token in a 0600 --token-file PATH (a token listed in the server's \`bootstrap-token-file:\`): sudo install -d -m 0700 /etc/rustkube/agent; sudo sh -c 'umask 077; cat >/etc/rustkube/agent/join-token'; then pass --token-file /etc/rustkube/agent/join-token"
  fi
fi
[ "$NO_START" = 1 ] && set -- "$@" --no-start
if [ "$MODE" = server ]; then
  CHECK_CFG=$TMP/config.yaml
  if [ -f "$CONFIG" ]; then
    cat "$CONFIG" >"$CHECK_CFG"
  else
    default_config >"$CHECK_CFG"
  fi
  if [ "$ENABLE_JOIN" = 1 ]; then
    enable_join "$CHECK_CFG"
  fi
  "$STAGED" "$@" --check --check-config "$CHECK_CFG" ||
    fatal "refused before any change (nothing was installed or modified): see above"
else
  "$STAGED" "$@" --check ||
    fatal "refused before any change (nothing was installed or modified): see above"
fi

# The checks passed: from here on this host changes. The installed binary
# is reused only when it is executable and holds the checked bytes (R5-7);
# otherwise (a 0644 copy, given in place or with equal bytes from elsewhere)
# the staged copy replaces it atomically with mode 0755.
mkdir -p "$BIN_DIR"
if [ -f "$BIN" ] && [ -x "$BIN" ] && [ "$(sha256_of "$BIN")" = "$GOT" ]; then
  info "$BIN is already $VERSION ($GOT)"
else
  if [ -f "$BIN" ] && [ "$(sha256_of "$BIN")" = "$GOT" ]; then
    info "$BIN is $VERSION but not executable: installing it with mode 0755"
  elif [ -f "$BIN" ]; then
    info "upgrading $BIN: $("$BIN" --version 2>/dev/null || echo unknown) -> $VERSION"
  else
    info "installing $VERSION to $BIN"
  fi
  NEW=$(mktemp "$BIN_DIR/.rustkube.new.XXXXXX")
  cp "$STAGED" "$NEW"
  chmod 0755 "$NEW"
  # Atomic: a running server keeps its old inode until the restart below.
  mv -f "$NEW" "$BIN"
fi

# The uninstall wrapper (`rustkube uninstall` recognises it by its marker line).
cat >"$BIN_DIR/.rustkube-uninstall.sh.new" <<'UNINSTALL_EOF'
#!/bin/sh
# rustkube-uninstall.sh: installed by RustKube
# Removes RustKube from this host. The work is done by `rustkube uninstall`
# (the same command on every platform); this wrapper only finds the binary.
#   sudo rustkube-uninstall.sh [--dry-run] [--keep-data] [-o json]
# RUSTKUBE_BIN overrides the binary (default: `rustkube` next to this script).
set -eu
BIN=${RUSTKUBE_BIN:-$(cd "$(dirname "$0")" && pwd)/rustkube}
if [ "$(id -u)" -ne 0 ]; then
  echo "rustkube-uninstall.sh: run as root: sudo $0 $*" >&2
  exit 4
fi
if [ ! -x "$BIN" ]; then
  echo "rustkube-uninstall.sh: $BIN not found (set RUSTKUBE_BIN=/path/to/rustkube)" >&2
  exit 1
fi
exec "$BIN" uninstall --bin "$BIN" "$@"
UNINSTALL_EOF
chmod 0755 "$BIN_DIR/.rustkube-uninstall.sh.new"
mv -f "$BIN_DIR/.rustkube-uninstall.sh.new" "$BIN_DIR/rustkube-uninstall.sh"

# --- configuration -------------------------------------------------------------
mkdir -p /etc/rustkube
chmod 0755 /etc/rustkube
if [ "$MODE" = server ]; then
  if [ ! -f "$CONFIG" ]; then
    info "writing $CONFIG"
    default_config >"$CONFIG"
    chmod 0644 "$CONFIG"
  fi
  if [ "$ENABLE_JOIN" = 1 ]; then
    enable_join "$CONFIG"
    info "agent join enabled in $CONFIG"
  fi
fi

# --- service -------------------------------------------------------------------
# A host with both roles: the role already here restarts too (S3).
if [ "$NO_START" != 1 ]; then
  if [ "$MODE" = agent ]; then OTHER=rustkube.service; else OTHER=rustkube-agent.service; fi
  if [ -f "/etc/systemd/system/$OTHER" ]; then
    info "both roles on this host: $OTHER restarts too, from the files just checked (one voter host at a time; wait for the cluster to recover before the next)"
  fi
fi
# The arguments the preflight checked (set above). Its output is shown as
# it runs (its restart notices come before the restarts).
{
  "$BIN" "$@"
  echo $? >"$TMP/install-service.rc"
} | tee "$TMP/install-service.out"
[ "$(cat "$TMP/install-service.rc" 2>/dev/null)" = 0 ] || fatal "\`$BIN $*\` failed"
OUT=$(cat "$TMP/install-service.out")

if [ "$MODE" = server ]; then
  for d in /opt/cni/bin /usr/libexec/cni /usr/lib/cni; do
    [ -x "$d/ptp" ] && CNI_OK=1
  done
  [ "${CNI_OK:-0}" = 1 ] || info "warning: the CNI plugins (ptp, host-local, portmap) are not installed: Debian/Ubuntu/Fedora \`containernetworking-plugins\`, Arch \`cni-plugins\`"
fi

[ "$NO_START" = 1 ] && exit 0
[ "$INIT" = systemd ] || exit 0

if [ "$MODE" = agent ]; then
  info "agent started; it joins $JOIN (journalctl -u rustkube-agent -f)"
  exit 0
fi

KUBECONFIG_PATH=$(printf '%s\n' "$OUT" | sed -n 's/^kubeconfig: \([^ ]*\).*/\1/p' | head -n 1)
[ -n "$KUBECONFIG_PATH" ] || KUBECONFIG_PATH=/var/lib/rustkube/admin.kubeconfig

# /readyz of the API server the kubeconfig names, authenticated with its CA
# and client certificate (re-read every time: a fresh install writes it
# during startup). 0 ready, 1 not yet, 2 no kubectl / curl to probe with.
# A kubeconfig left by an earlier run (upgrade, --keep-data) is not proof:
# the restarted server answers /readyz only once it is up again.
readyz() {
  [ -s "$KUBECONFIG_PATH" ] || return 1
  if command -v kubectl >/dev/null 2>&1; then
    kubectl --kubeconfig "$KUBECONFIG_PATH" --request-timeout=5s get --raw=/readyz >/dev/null 2>&1
    return
  fi
  command -v curl >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1 || return 2
  server=$(sed -n 's/^ *server: *//p' "$KUBECONFIG_PATH" | head -n 1)
  [ -n "$server" ] || return 1
  [ -n "$PKI" ] || PKI=$(mktemp -d)
  for kv in certificate-authority-data:ca client-certificate-data:crt client-key-data:key; do
    sed -n "s/^ *${kv%%:*}: *//p" "$KUBECONFIG_PATH" | head -n 1 | base64 -d >"$PKI/${kv#*:}" 2>/dev/null || return 1
  done
  curl -fsS --max-time 5 --cacert "$PKI/ca" --cert "$PKI/crt" --key "$PKI/key" "$server/readyz" >/dev/null 2>&1
}

info "waiting up to ${WAIT_SECS}s for the API server (journalctl -u rustkube -f)"
i=0
active_for=0
while :; do
  state=$(systemctl is-active rustkube.service 2>/dev/null || true)
  case $state in
    inactive | failed)
      journalctl -u rustkube -n 30 --no-pager >&2 2>/dev/null || true
      fatal "rustkube.service is $state right after its start: see \`journalctl -u rustkube\` (startup errors print a code, cause and fix)"
      ;;
    active) active_for=$((active_for + 2)) ;;
    *) active_for=0 ;;
  esac
  rc=0
  readyz || rc=$?
  [ "$rc" = 0 ] && break
  if [ "$rc" = 2 ] && [ -s "$KUBECONFIG_PATH" ] && [ "$active_for" -ge 20 ]; then
    info "note: no kubectl or curl to probe /readyz: the unit has been active for ${active_for}s"
    break
  fi
  if [ "$i" -ge "$WAIT_SECS" ]; then
    journalctl -u rustkube -n 30 --no-pager >&2 2>/dev/null || true
    fatal "the API server was not ready within ${WAIT_SECS}s: see \`journalctl -u rustkube\` (startup errors print a code, cause and fix)"
  fi
  sleep 2
  i=$((i + 2))
done

info "RustKube server is up"
echo "  kubeconfig: $KUBECONFIG_PATH"
echo "  next: export KUBECONFIG=$KUBECONFIG_PATH && kubectl get nodes"
command -v kubectl >/dev/null 2>&1 ||
  echo "  (kubectl is not installed: https://kubernetes.io/docs/tasks/tools/)"
if grep -Eq '^enable-agent-join:[[:space:]]*true' "$CONFIG"; then
  echo "  add a worker: put a token [a-z0-9]{6}.[a-z0-9]{16} in a 0600 file, add \`bootstrap-token-file: FILE\` to $CONFIG,"
  echo "    \`systemctl restart rustkube\`, then on the worker put the token in a 0600 file (never on a command line):"
  echo "    sudo install -d -m 0700 /etc/rustkube/agent; sudo sh -c 'umask 077; cat >/etc/rustkube/agent/join-token'"
  echo "    sudo sh install.sh --binary ./rustkube --join https://THIS-HOST:6443 \\"
  echo "      --ca-cert <copy of /var/lib/rustkube/pki/ca.crt> --token-file /etc/rustkube/agent/join-token"
else
  if "$BIN" features 2>/dev/null | grep -qx 'runtime-detach-adopt=true'; then
    KEEP="running pods are kept"
  else
    KEEP="this restarts the node's pods"
  fi
  echo "  workers: add \`enable-agent-join: true\` and \`bootstrap-token-file: FILE\` (0600, one ID.SECRET token) to $CONFIG"
  echo "    and \`systemctl restart rustkube\` ($KEEP); then install.sh --join on the worker"
fi
echo "  uninstall: sudo $BIN_DIR/rustkube-uninstall.sh   (--keep-data keeps the cluster state)"

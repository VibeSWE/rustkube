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

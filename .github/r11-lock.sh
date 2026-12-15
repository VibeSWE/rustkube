#!/usr/bin/env bash
# DO NOT LAND. Throwaway GitHub-hosted VM. Only the installer under test.
set -euo pipefail
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir "$W/bin"
cp "$1" "$W/bin/rustkube"
cp "$1" "$W/upgrade"
printf '\0' >>"$W/upgrade"
printf '#!/bin/sh\nexit 2\n' >"$W/bin/rustkube-uninstall.sh"
chmod 755 "$W/bin/rustkube-uninstall.sh"
snap() { stat -c '%n %a %u %i %s' "$W"/bin/*; sha256sum "$W"/bin/*; }
before=$(snap)
# The old shell admits a competitor after --check. For the single-command
# version contend immediately before invocation. Same real host lock.
python3 - "$W/script" <<'PY'
from pathlib import Path
import sys
s=Path('install/install.sh').read_text()
anchor='# The checks passed:' if '"$STAGED" "$@" --check ||' in s else '# --- service '
assert s.count(anchor)==1
Path(sys.argv[1]).write_text(s.replace(anchor,'''exec 8<>/run/rustkube-host.lock
flock -n 8 || exit 80
echo "fixture acquired host lock" >&2
'''+anchor))
PY
if sh "$W/script" --binary "$W/upgrade" --bin-dir "$W/bin" --no-start >"$W/log" 2>&1; then
  echo "unexpected installer success"; exit 1
fi
cat "$W/log"
grep -q 'fixture acquired host lock' "$W/log"
grep -q 'it holds /run/rustkube-host.lock' "$W/log"
if [ "$before" != "$(snap)" ]; then
  echo "R10-3 DEFECT: real lock refusal after binary and wrapper changed"
  exit 3
fi
echo "R10-3 PASS: lock refused before binary and wrapper placement"

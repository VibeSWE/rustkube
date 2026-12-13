"""Preserve Cargo freshness across clean checkouts on the hosted test runners.

Cargo compares source mtimes with build timestamps. A fresh checkout makes even
unchanged inputs newer than restored artifacts. Only reuse a timestamp for the
same tracked path, file mode and bytes. Cargo still checks all dependencies,
compiler options and fingerprints, and runs the tests on every invocation.
"""

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


def main(cache_dir: Path) -> None:
    cache_dir.mkdir(exist_ok=True)
    snapshot = cache_dir / "inputs.json"
    previous = json.loads(snapshot.read_bytes()) if snapshot.exists() else {}
    current = {}
    restored = 0
    # Include non-Rust fixtures embedded by include_bytes! and include_str!.
    # Only the checkout supplies paths. Never follow a symlink from the index.
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "Cargo.toml", "Cargo.lock", "crates", "tools", "apigen"]
    )
    for name in files.split(b"\0"):
        if not name or name.endswith(b".md"):
            continue
        path = Path(os.fsdecode(name))
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        mtime = info.st_mtime_ns
        old = previous.get(str(path))
        if old and old[:2] == [digest, info.st_mode] and 0 < old[2] < mtime:
            mtime = old[2]
            os.utime(path, ns=(info.st_atime_ns, mtime), follow_symlinks=False)
            restored += 1
        current[str(path)] = [digest, info.st_mode, mtime]
    snapshot.write_text(json.dumps(current, sort_keys=True))
    print(f"Restored timestamps for {restored} of {len(current)} Cargo inputs")


if __name__ == "__main__":
    main(Path(sys.argv[1]))

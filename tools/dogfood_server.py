"""Server argv shared by the two private dogfood sandboxes."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path


class ProbeError(Exception):
    """The selected server did not supply usable help."""


def server_command(binary: Path) -> list[str]:
    """Keep the sandbox away from K3s's kubelet socket, including on mixed releases."""
    cmd = [str(binary), "server"]
    try:
        result = subprocess.run([*cmd, "--help"], stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=30, check=True)
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise ProbeError(f"{binary} server --help failed: {exc}") from exc
    flags = set(re.findall(r"^  (?:-h, +)?(--[a-z0-9-]+)(?=\s|$)", result.stdout, re.MULTILINE))
    # The shipped --help entry comes after the runtime flags, so truncated
    # output cannot silently select the legacy argv.
    missing = {"--single-node", "--fake-runtime", "--no-proxy", "--help"} - flags
    if missing:
        raise ProbeError(f"{binary} server --help missing {sorted(missing)}")
    if "--device-plugin-dir" in flags:
        cmd.extend(["--device-plugin-dir", ""])
    return cmd


def check_server_command(build, binary: Path) -> None:
    """Exercise the harness's argv builder without starting a process."""
    from unittest.mock import patch

    help_text = "  --single-node\n  --fake-runtime\n  --no-proxy\n  -h, --help\n"
    with patch("subprocess.run") as probe:
        for supported in (True, False):
            option = "--device-plugin-dir" if supported else "--device-plugin-dir-other"
            probe.return_value.stdout = f"  {option} <PATH>\n" + help_text
            argv = build()
            if probe.call_args.args[0] != [str(binary), "server", "--help"] or argv[:2] != [str(binary), "server"]:
                raise AssertionError("must probe the server being launched")
            if argv.count("--device-plugin-dir") != int(supported) or (
                    supported and argv[argv.index("--device-plugin-dir") + 1] != ""):
                raise AssertionError(argv)
        probe.return_value.stdout = ""
        for error in (None, subprocess.CalledProcessError(1, "server"), subprocess.TimeoutExpired("server", 30)):
            probe.side_effect = error
            try:
                build()
            except ProbeError:
                continue
            raise AssertionError("failed server probe accepted")

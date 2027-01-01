"""Host memory guard for the HA disk soak. Pure logic plus two `/proc` readers.

Memory PSI alone is not proof of a shortage here. On Btrfs, fsync commits the log and
waits for superblock folios that are never marked up to date, and the kernel can count
that wait as a memory stall (`folio_wait_bit_common`). A WAL benchmark therefore raises
memory PSI on an idle host with free memory.

`/proc/vmstat` needs care too: `pgscan_direct` and `workingset_refault_*` include reclaim
forced by a container's own memory limit. `allocstall_*` counts host-wide direct reclaim
only. Refaults count here only in seconds when kswapd, the host-wide reclaimer, also scans.
"""

from __future__ import annotations

import collections
from pathlib import Path
from typing import Mapping

GIB_KIB = 1024**2
COUNTERS = (
    "allocstall",
    "pgscan_direct",
    "pgscan_kswapd",
    "pswpin",
    "pswpout",
    "workingset_refault_file",
    "workingset_refault_anon",
)


class PressureGuard:
    """Call `check` once per second. It returns why to stop, or None."""

    PSI_PCT = 8.0  # stop here only with evidence of a host-wide shortage
    HARD_PSI_PCT = 40.0  # always stop here
    WINDOW = 20  # samples of evidence to keep
    MAX_VOTERS_KIB = 2 * GIB_KIB
    MIN_AVAILABLE_KIB = 2 * GIB_KIB
    LIMITS = {
        "host_direct_reclaim": 200,  # allocation stalls
        "swap": 5120,  # pages in plus out
        "host_thrash": 51200,  # pages
    }

    def __init__(self) -> None:
        self._last: dict[str, int] | None = None
        self._past: collections.deque[dict[str, int]] = collections.deque(maxlen=self.WINDOW)

    def evidence(self, counters: Mapping[str, int]) -> dict[str, int]:
        """Records one sample and returns the signals at or over their window limit."""
        if self._last is not None:
            delta = {k: counters[k] - self._last[k] for k in COUNTERS}
            refaults = delta["workingset_refault_file"] + delta["workingset_refault_anon"]
            self._past.append(
                {
                    "host_direct_reclaim": delta["allocstall"],
                    "swap": delta["pswpin"] + delta["pswpout"],
                    "host_thrash": min(delta["pgscan_kswapd"], refaults),
                }
            )
        self._last = {k: counters[k] for k in COUNTERS}
        seen = {k: sum(sample[k] for sample in self._past) for k in self.LIMITS}
        return {k: v for k, v in seen.items() if v >= self.LIMITS[k]}

    def check(
        self, psi_pct: float, counters: Mapping[str, int], voters_kib: int, available_kib: int
    ) -> tuple[str | None, dict[str, int]]:
        found = self.evidence(counters)
        reason = None
        if voters_kib >= self.MAX_VOTERS_KIB:
            reason = f"voters use {voters_kib} KiB"
        elif available_kib <= self.MIN_AVAILABLE_KIB:
            reason = f"only {available_kib} KiB available"
        elif psi_pct >= self.HARD_PSI_PCT:
            reason = f"memory pressure {psi_pct}% is over the hard limit"
        elif psi_pct >= self.PSI_PCT and found:
            reason = f"memory pressure {psi_pct}% with {found}"
        return reason, found


def parse_vmstat(text: str) -> dict[str, int]:
    """Returns `COUNTERS`, with the per-zone `allocstall_*` rows summed."""
    rows = {k: int(v) for k, v in (line.split() for line in text.splitlines())}
    rows["allocstall"] = sum(v for k, v in rows.items() if k.startswith("allocstall_"))
    return {k: rows[k] for k in COUNTERS}


def parse_full_psi(text: str) -> float:
    """Returns the `full avg10` percentage from `/proc/pressure/memory`."""
    full = next(line for line in text.splitlines() if line.startswith("full "))
    return float(dict(f.split("=") for f in full.split()[1:])["avg10"])


def read_host() -> tuple[float, dict[str, int]]:
    return (
        parse_full_psi(Path("/proc/pressure/memory").read_text()),
        parse_vmstat(Path("/proc/vmstat").read_text()),
    )

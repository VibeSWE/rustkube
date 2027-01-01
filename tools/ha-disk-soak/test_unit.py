"""Offline tests for `tools/ha-disk-soak`. No RustKube binary, sandbox or network."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import guard  # noqa: E402
import soak  # noqa: E402

FREE_KIB = 6 * guard.GIB_KIB

# Recorded per-second deltas of (pgscan_direct, pgscan_kswapd, file refaults) while one
# container ran into its own memory limit and the host had over 5 GiB available.
CONTAINER_SCANS = [
    (62620, 45601, 5138),
    (80709, 0, 3021),
    (66598, 0, 651),
    (68403, 0, 3501),
]
CONTAINER_REFAULTS = [
    (9964, 0, 4694),
    (74306, 0, 30287),
    (63354, 0, 22143),
    (81817, 0, 33848),
    (76858, 0, 27767),
    (70156, 0, 33048),
    (4258, 0, 893),
]


def replay(
    psi: float,
    deltas: list[dict[str, int]],
    voters_kib: int = 400_000,
    available_kib: int = FREE_KIB,
) -> int | None:
    """Returns the index of the sample that stopped the run."""
    g = guard.PressureGuard()
    now = dict.fromkeys(guard.COUNTERS, 10**9)
    for t, delta in enumerate([{}, *deltas]):
        now = {k: v + delta.get(k, 0) for k, v in now.items()}
        if g.check(psi, now, voters_kib, available_kib)[0]:
            return t
    return None


def recorded(rows: list[tuple[int, int, int]]) -> list[dict[str, int]]:
    names = ("pgscan_direct", "pgscan_kswapd", "workingset_refault_file")
    return [dict(zip(names, row, strict=True)) for row in rows]


class TestGuard(unittest.TestCase):
    def test_pressure_without_reclaim_continues(self) -> None:
        for psi in (8.68, 39.9):
            self.assertIsNone(replay(psi, [{}] * 60))

    def test_container_limit_reclaim_continues(self) -> None:
        for rows in (CONTAINER_SCANS, CONTAINER_REFAULTS):
            self.assertIsNone(replay(39, recorded(rows)))

    def test_recordings_would_trip_naive_counters(self) -> None:
        self.assertGreater(sum(r[0] for r in CONTAINER_SCANS), 51200)
        self.assertGreater(sum(r[2] for r in CONTAINER_REFAULTS), guard.PressureGuard.LIMITS["host_thrash"])

    def test_kswapd_alone_continues(self) -> None:
        self.assertIsNone(replay(39, [{"pgscan_kswapd": 50_000}] * 60))

    def test_each_shortage_signal_stops_only_with_pressure(self) -> None:
        for delta in (
            {"allocstall": 15},
            {"pswpin": 600},
            {"pswpout": 600},
            {"pgscan_kswapd": 9000, "workingset_refault_file": 6000},
            {"pgscan_kswapd": 9000, "workingset_refault_anon": 6000},
        ):
            with self.subTest(delta=delta):
                self.assertIsNotNone(replay(8, [delta] * 60))
                self.assertIsNone(replay(7.9, [delta] * 60))

    def test_absolute_limits_need_no_evidence(self) -> None:
        self.assertEqual(replay(40, []), 0)
        self.assertEqual(replay(0, [], voters_kib=guard.PressureGuard.MAX_VOTERS_KIB), 0)
        self.assertEqual(replay(0, [], available_kib=guard.PressureGuard.MIN_AVAILABLE_KIB), 0)

    def test_evidence_expires(self) -> None:
        g = guard.PressureGuard()
        zero = dict.fromkeys(guard.COUNTERS, 0)
        found = [bool(g.evidence({**zero, "allocstall": 1000 if t >= 5 else 0})) for t in range(60)]
        self.assertEqual([t for t, hit in enumerate(found) if hit], list(range(5, 5 + g.WINDOW)))

    def test_parsers(self) -> None:
        names = [n for n in guard.COUNTERS if n != "allocstall"]
        text = "".join(f"{n} 7\n" for n in names) + "allocstall_normal 2\nallocstall_movable 3\nnr_free_pages 9\n"
        self.assertEqual(guard.parse_vmstat(text), {"allocstall": 5, **dict.fromkeys(names, 7)})
        psi = "some avg10=9.00 avg60=1.00 avg300=0.00 total=5\nfull avg10=8.34 avg60=1.00 avg300=0.00 total=4\n"
        self.assertEqual(guard.parse_full_psi(psi), 8.34)


class TestSoakHelpers(unittest.TestCase):
    def test_writers_cover_all_keys_and_share_none(self) -> None:
        owned = [{soak.writer_key(w, n) for n in range(50)} for w in range(soak.WRITERS)]
        self.assertEqual(sum(map(len, owned)), soak.KEYS)
        self.assertEqual(set().union(*owned), set(range(soak.KEYS)))

    def test_values_are_unique_and_2_kib(self) -> None:
        blobs = {soak.key_data(k, s)["blob"] for k in range(soak.KEYS) for s in range(20)}
        self.assertEqual(len(blobs), soak.KEYS * 20)
        self.assertEqual({len(b) for b in blobs}, {2048})

    def test_percentile_is_nearest_rank(self) -> None:
        values = [float(v) for v in range(100, 0, -1)]
        self.assertEqual([soak.percentile(values, p) for p in (50, 99, 100)], [50, 99, 100])
        self.assertIsNone(soak.percentile([], 99))

    def test_raft_ok(self) -> None:
        def status(**change: object) -> list[dict[str, object]]:
            rows: list[dict[str, object]] = [
                {"id": i, "role": "leader" if i == 2 else "follower", "term": 4, "leader": 2, "poisoned": False}
                for i in soak.VOTERS
            ]
            rows[2].update(change)
            return rows

        self.assertTrue(soak.raft_ok(status()))
        for change in ({"term": 5}, {"leader": 3}, {"role": "leader"}, {"poisoned": True}, {"id": 1}):
            with self.subTest(change=change):
                self.assertFalse(soak.raft_ok(status(**change)))

    def test_slow_wal(self) -> None:
        log = "event=wal_slow_persist a=1 fsync_ms=120\nother\nevent=wal_slow_persist a=1 fsync_ms=468\n"
        self.assertEqual(soak.slow_wal(log), {"count": 2, "max_ms": 468})
        self.assertEqual(soak.slow_wal(""), {"count": 0, "max_ms": None})

    def test_sandbox_has_no_network_and_binds_only_what_it_needs(self) -> None:
        argv = soak.sandbox_argv(Path("/b/rustkube"), Path("/d/work"), "preflight", root=Path("/nonexistent"))
        self.assertIn("--unshare-all", argv)
        self.assertNotIn("--share-net", argv)
        writable = [argv[i + 1] for i, a in enumerate(argv) if a == "--bind"]
        self.assertEqual(writable, ["/d/work"])

    def test_launch_refuses_existing_or_volatile_work_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "rustkube"
            binary.write_text("")
            binary.chmod(0o700)
            which, fs = soak.shutil.which, soak.filesystem
            soak.shutil.which, soak.filesystem = lambda _: "/found", lambda _: "tmpfs"
            try:
                with self.assertRaisesRegex(soak.SoakError, "already exists"):
                    soak.launch(tmp, tmp, "preflight")
                with self.assertRaisesRegex(soak.SoakError, "must be on a disk"):
                    soak.launch(tmp, f"{tmp}/new", "preflight")
                self.assertFalse(Path(tmp, "new").exists())
            finally:
                soak.shutil.which, soak.filesystem = which, fs


if __name__ == "__main__":
    unittest.main()

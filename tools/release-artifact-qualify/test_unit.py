#!/usr/bin/env python3
"""Unit tests for tools/release-artifact-qualify (run at -O0, -O1 and -O2).

No live hosts, no real artifacts, no Rust builds: synthetic ELF images,
a stubbed `--version` runner and a loopback HTTPS fake server
(fake_server_single.py) exercise every qualification gate.
"""

from __future__ import annotations

import ast
import base64
import errno
import fcntl
import hashlib
import importlib.util
import io
import json
import math
import os
import pathlib
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
# Mutant copies run outside the repo; mutation_check.py points them back at it.
REPO = pathlib.Path(os.environ.get("RK_QUALIFY_REPO_ROOT") or HERE.parent.parent)


def server_single_entry_source() -> str:
    """rustkube-server-single's command-line source: `src/entry.rs` since the single
    `rustkube` executable (main.rs is a thin wrapper), `src/main.rs` before."""
    src = REPO / "crates" / "rustkube-server-single" / "src"
    entry = src / "entry.rs"
    return (entry if entry.exists() else src / "main.rs").read_text()
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import qualify_artifact as qa  # noqa: E402

FAKE_SERVER = HERE / "fake_server_single.py"
READELF = shutil.which("readelf")
OPENSSL = shutil.which("openssl")
SHA256SUM = shutil.which("sha256sum")

# ---------------------------------------------------------------------------
# Synthetic ELF builder
# ---------------------------------------------------------------------------

SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_DYNAMIC = 1, 2, 3, 6


def build_elf(
    *,
    elf64: bool = True,
    little: bool = True,
    e_type: int = qa.ET_DYN,
    machine: int = 62,
    interp: bool = True,
    gnu_stack: bool = True,
    stack_flags: int = 6,  # PF_R | PF_W
    relro: bool = True,
    relro_filesz: int | None = None,
    relro_memsz: int | None = None,
    bind_now: str | None = "flags_1",  # "dt" | "flags" | "flags_1" | None
    pie_flag: bool = True,
    needed: tuple[str, ...] = ("libgcc_s.so.1", "libm.so.6", "libc.so.6", "ld-linux-x86-64.so.2"),
    runpath: str | None = None,
    textrel: bool = False,
    symtab: bool = False,
    debug: bool = False,
    dynamic: bool = True,
    entry: int | None = None,  # default: just past the ELF header, inside the R+X PT_LOAD
    load_flags: int = 5,  # PF_R | PF_X
    load_memsz_extra: int = 0,  # zero-filled p_memsz tail beyond p_filesz of the R+X PT_LOAD
) -> bytes:
    e = "<" if little else ">"
    ehsize, phentsize, shentsize = (64, 56, 64) if elf64 else (52, 32, 40)
    dyn_fmt = e + ("qQ" if elf64 else "iI")
    dyn_ent = struct.calcsize(dyn_fmt)

    phdr_types = [qa.PT_LOAD]
    if interp:
        phdr_types.append(qa.PT_INTERP)
    if dynamic:
        phdr_types.append(qa.PT_DYNAMIC)
    if gnu_stack:
        phdr_types.append(qa.PT_GNU_STACK)
    if relro:
        phdr_types.append(qa.PT_GNU_RELRO)
    off = ehsize + phentsize * len(phdr_types)

    interp_str = b"/lib64/ld-linux-x86-64.so.2\x00"
    interp_off = off
    off += len(interp_str) if interp else 0

    dynstr = bytearray(b"\x00")
    str_offs: dict[str, int] = {}
    for s in list(needed) + ([runpath] if runpath else []):
        str_offs[s] = len(dynstr)
        dynstr += s.encode() + b"\x00"
    dynstr_off = off
    off += len(dynstr)
    off = (off + 7) & ~7

    entries: list[tuple[int, int]] = [(qa.DT_NEEDED, str_offs[n]) for n in needed]
    if runpath:
        entries.append((qa.DT_RUNPATH, str_offs[runpath]))
    entries += [(qa.DT_STRTAB, dynstr_off), (qa.DT_STRSZ, len(dynstr))]
    flags = (qa.DF_BIND_NOW if bind_now == "flags" else 0) | (qa.DF_TEXTREL if textrel else 0)
    if flags:
        entries.append((qa.DT_FLAGS, flags))
    if bind_now == "dt":
        entries.append((qa.DT_BIND_NOW, 0))
    flags1 = (qa.DF_1_NOW if bind_now == "flags_1" else 0) | (qa.DF_1_PIE if pie_flag else 0)
    if flags1:
        entries.append((qa.DT_FLAGS_1, flags1))
    entries.append((qa.DT_NULL, 0))
    dyn_blob = b"".join(struct.pack(dyn_fmt, t, v) for t, v in entries) if dynamic else b""
    dyn_off = off
    off += len(dyn_blob)

    sec_names = [".interp"] if interp else []
    sec_names += [".dynstr"] + ([".dynamic"] if dynamic else [])
    if symtab:
        sec_names.append(".symtab")
    if debug:
        sec_names.append(".debug_info")
    sec_names.append(".shstrtab")
    shstr = bytearray(b"\x00")
    name_offs = {}
    for n in sec_names:
        name_offs[n] = len(shstr)
        shstr += n.encode() + b"\x00"
    shstr_off = off
    off += len(shstr)
    off = (off + 7) & ~7
    load_size = off
    sh_off = off
    total = sh_off + shentsize * (len(sec_names) + 1)

    out = bytearray(total)
    ident = b"\x7fELF" + bytes([2 if elf64 else 1, 1 if little else 2, 1, 0]) + b"\x00" * 8
    out[0:16] = ident
    hdr_fmt = e + ("HHIQQQIHHHHHH" if elf64 else "HHIIIIIHHHHHH")
    e_entry = ehsize if entry is None else entry
    struct.pack_into(
        hdr_fmt, out, 16, e_type, machine, 1, e_entry, ehsize, sh_off, 0, ehsize, phentsize,
        len(phdr_types), shentsize, len(sec_names) + 1, len(sec_names),
    )

    def ph(i: int, p_type: int, p_flags: int, p_off: int, filesz: int, align: int, memsz: int | None = None) -> None:
        msz = filesz if memsz is None else memsz
        if elf64:
            struct.pack_into(e + "IIQQQQQQ", out, ehsize + i * phentsize, p_type, p_flags, p_off, p_off, p_off, filesz, msz, align)
        else:
            struct.pack_into(e + "IIIIIIII", out, ehsize + i * phentsize, p_type, p_off, p_off, p_off, filesz, msz, p_flags, align)

    for i, t in enumerate(phdr_types):
        if t == qa.PT_LOAD:
            ph(i, t, load_flags, 0, load_size, 0x1000, memsz=load_size + load_memsz_extra)
        elif t == qa.PT_INTERP:
            ph(i, t, 4, interp_off, len(interp_str), 1)
        elif t == qa.PT_DYNAMIC:
            ph(i, t, 6, dyn_off, len(dyn_blob), 8)
        elif t == qa.PT_GNU_STACK:
            ph(i, t, stack_flags, 0, 0, 16)
        elif t == qa.PT_GNU_RELRO:
            rfsz = len(dyn_blob) if relro_filesz is None else relro_filesz
            rmsz = len(dyn_blob) if relro_memsz is None else relro_memsz
            ph(i, t, 4, dyn_off, rfsz, 1, memsz=rmsz)
    if interp:
        out[interp_off:interp_off + len(interp_str)] = interp_str
    out[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    out[dyn_off:dyn_off + len(dyn_blob)] = dyn_blob
    out[shstr_off:shstr_off + len(shstr)] = shstr

    sh_fmt = e + ("IIQQQQIIQQ" if elf64 else "IIIIIIIIII")
    idx = {n: i + 1 for i, n in enumerate(sec_names)}
    for n in sec_names:
        if n == ".interp":
            vals = (SHT_PROGBITS, 2, interp_off, interp_off, len(interp_str), 0, 0, 1, 0)
        elif n == ".dynstr":
            vals = (SHT_STRTAB, 2, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0)
        elif n == ".dynamic":
            vals = (SHT_DYNAMIC, 3, dyn_off, dyn_off, len(dyn_blob), idx[".dynstr"], 0, 8, dyn_ent)
        elif n == ".symtab":
            vals = (SHT_SYMTAB, 0, 0, shstr_off, 0, idx[".shstrtab"], 0, 8, 24 if elf64 else 16)
        elif n == ".debug_info":
            vals = (SHT_PROGBITS, 0, 0, shstr_off, 0, 0, 0, 1, 0)
        else:  # .shstrtab
            vals = (SHT_STRTAB, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
        struct.pack_into(sh_fmt, out, sh_off + idx[n] * shentsize, name_offs[n], *vals)
    return bytes(out)


def codes(fails) -> set[str]:
    return {c for c, *_ in fails}


def report_codes(report: dict) -> set[str]:
    return {f["code"] for f in report["failures"]}


def make_artifact(root: pathlib.Path, *, overrides: dict[str, bytes] | None = None, skip: tuple[str, ...] = ()) -> pathlib.Path:
    bin_dir = root / "bin"
    bin_dir.mkdir()
    for spec in qa.REQUIRED_BINARIES:
        if spec.name in skip:
            continue
        p = bin_dir / spec.name
        p.write_bytes((overrides or {}).get(spec.name) or build_elf() + spec.name.encode())
        p.chmod(0o755)
    return bin_dir


def version_runner(lines: dict[str, str] | None = None, rc: int = 0):
    defaults = {
        "rustkube": "rustkube 0.0.1\n",
        "rustkube-server-single": f"rustkube-server-single 0.0.1 (kubernetes {qa.EXPECTED_KUBE_VERSION})\n",
    }
    defaults.update(lines or {})
    calls: list[list[str]] = []

    def run(cmd: list[str], timeout: float):
        calls.append(cmd)
        return rc, defaults[pathlib.Path(cmd[0]).name], ""

    run.calls = calls  # type: ignore[attr-defined]
    return run


def opts(bin_dir: pathlib.Path, **kw) -> qa.Options:
    kw.setdefault("smoke", False)
    kw.setdefault("expect_version", "0.0.1")
    return qa.Options(bin_dir=bin_dir, **kw)


def artifact_digest_of(bin_dir: pathlib.Path) -> str:
    digs = {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}
    return hashlib.sha256(qa.render_manifest(digs).encode()).hexdigest()


BPF_METHOD = "bpftool v7.8.1 (static-github): bytes_memlock ..., cross-checked by /proc fdinfo memlock"


def three_node(pss: float = 28.0, wk: float = 2.5, k3s_wk: float = 200.0, **over) -> dict:
    """One three-node-efficiency evidence node (F-095: RustKube + same-venue K3s idle wakeups)."""
    return {"pss_mib": pss, "bpf_maps_mib": 1.5, "bpf_method": BPF_METHOD, "idle_wakeups_per_s": wk,
            "k3s_idle_wakeups_per_s": k3s_wk, "sched_yield": 0, **over}


def evidence_doc(kind: str, digest: str, **over) -> dict:
    doc: dict = {"schema": qa.EVIDENCE_SCHEMA, "kind": kind, "artifact_digest": digest}
    if kind == "pgo-provenance":
        doc.update(pgo="use", profile="release-pgo", profdata_sha256="ab" * 32)
    elif kind in ("conformance", "chaos"):
        doc.update(result="pass", passed=12, failed=0)
    else:
        # 3 x 28 MiB = 84 MiB <= the 96 MiB ceiling for the SUM of the three nodes.
        doc.update(nodes=[three_node(28.0)] * 3)
    doc.update(over)
    return doc


def spdx_sbom(digests: dict[str, str]) -> dict:
    return {
        "spdxVersion": "SPDX-2.3",
        "files": [
            {"fileName": f"./rustkube-0.0.1/{n}", "checksums": [{"algorithm": "SHA256", "checksumValue": d}]}
            for n, d in sorted(digests.items())
        ],
    }


def tar_member(name: str, *, data: bytes = b"", type: bytes = tarfile.REGTYPE, mode: int = 0o755,
               linkname: str = "") -> tuple[tarfile.TarInfo, bytes]:
    ti = tarfile.TarInfo(name)
    ti.type = type
    ti.mode = mode
    ti.linkname = linkname
    ti.size = len(data) if type in (tarfile.REGTYPE, tarfile.AREGTYPE) else 0
    return ti, data


def tar_bytes(members: list[tuple[tarfile.TarInfo, bytes]], compression: str = "gz") -> bytes:
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode=f"w:{compression}" if compression else "w", format=tarfile.PAX_FORMAT) as tf:
        for ti, data in members:
            tf.addfile(ti, io.BytesIO(data) if ti.size else None)
    return bio.getvalue()


def release_args(root: pathlib.Path, bin_dir: pathlib.Path, *, skip: tuple[str, ...] = (), **evidence_over) -> list[str]:
    """CLI args for a FULL digest-bound qualification: --tarball, --sbom and all graph evidence."""
    top = "rustkube-0.0.1"
    members = [tar_member(top, type=tarfile.DIRTYPE)]
    for p in sorted(bin_dir.iterdir()):
        members.append(tar_member(f"{top}/{p.name}", data=p.read_bytes(), mode=stat.S_IMODE(p.stat().st_mode)))
    tarball = root / "rustkube-0.0.1-x86_64.tar.gz"
    tarball.write_bytes(tar_bytes(members))
    digs = {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}
    digest = artifact_digest_of(bin_dir)
    sbom = root / "sbom.spdx.json"
    sbom.write_text(json.dumps(spdx_sbom(digs)))
    args = ["--tarball", str(tarball), "--sbom", str(sbom)]
    for kind, flag in (("pgo-provenance", "--pgo-provenance"), ("conformance", "--conformance-evidence"),
                       ("chaos", "--chaos-evidence"), ("three-node-efficiency", "--three-node-evidence")):
        if kind in skip:
            continue
        ev = root / f"{kind}.json"
        ev.write_text(json.dumps(evidence_doc(kind, digest, **evidence_over.get(kind.replace("-", "_"), {}))))
        args += [flag, str(ev)]
    return args


class TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="rk-qualify-test-")
        self.tmp = pathlib.Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()


# ---------------------------------------------------------------------------
# Repo drift guards: budgets, names, pinned versions
# ---------------------------------------------------------------------------


class RepoContractTests(unittest.TestCase):
    def test_size_budgets_match_ci_tier1(self) -> None:
        text = (REPO / "scripts" / "ci-tier1.sh").read_text()
        full = re.search(r"full_limit=\$\(\((\d+) \* 1024 \* 1024\)\)", text)
        agent = re.search(r"agent_limit=\$\(\((\d+) \* 1024 \* 1024\)\)", text)
        self.assertIsNotNone(full)
        self.assertIsNotNone(agent)
        self.assertEqual(int(full.group(1)) * qa.MIB, qa.CI_TIER1_FULL_LIMIT_BYTES)
        self.assertEqual(int(agent.group(1)) * qa.MIB, qa.CI_TIER1_AGENT_LIMIT_BYTES)
        self.assertIn('RUSTKUBE_FULL_BIN:-target/release/rustkube-server-single', text)
        self.assertIn('RUSTKUBE_AGENT_BIN:-target/release/rustkube', text)
        self.assertIn("rustkube-agent", [s.name for s in qa.OPTIONAL_BINARIES])

    def test_budget_tiers(self) -> None:
        tiers = {s.name: s.budget_bytes for s in qa.REQUIRED_BINARIES}
        self.assertEqual(tiers["rustkube-server-single"], 48 * qa.MIB)
        for n in ("rustkube", "rustkube-rt", "rustkube-launch", "rustkube-anchor"):
            self.assertEqual(tiers[n], 25 * qa.MIB)

    def test_required_binaries_are_shipped_cargo_bins(self) -> None:
        declared: set[str] = set()
        for cargo in (REPO / "crates").glob("*/Cargo.toml"):
            if cargo.parent.name.endswith("-spike"):
                continue  # build-release.sh excludes rk-*-spike crates
            declared |= set(re.findall(r'\[\[bin\]\]\s*\nname\s*=\s*"([^"]+)"', cargo.read_text()))
        for spec in qa.REQUIRED_BINARIES:
            self.assertIn(spec.name, declared)
        self.assertEqual(
            [s.name for s in qa.REQUIRED_BINARIES],
            ["rustkube", "rustkube-server-single", "rustkube-rt", "rustkube-launch", "rustkube-anchor"],
        )

    def test_kube_version_matches_apiserver(self) -> None:
        src = (REPO / "crates" / "rk-apiserver" / "src" / "discovery.rs").read_text()
        m = re.search(r'pub const KUBE_VERSION: &str = "([^"]+)";', src)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), qa.EXPECTED_KUBE_VERSION)
        self.assertIn(f'"gitCommit": "{qa.EXPECTED_VERSION_GIT_COMMIT}"', src)
        self.assertIn(f'"compiler": "{qa.EXPECTED_VERSION_COMPILER}"', src)

    def test_version_output_formats_match_sources(self) -> None:
        main_rs = server_single_entry_source()
        self.assertIn('"rustkube-server-single {} (kubernetes {})\\n"', main_rs)
        lib_rs = (REPO / "crates" / "rustkube" / "src" / "lib.rs").read_text()
        self.assertIn('concat!("rustkube ", env!("CARGO_PKG_VERSION"), "\\n")', lib_rs)

    def test_server_smoke_flags_exist(self) -> None:
        cli = (REPO / "crates" / "rustkube-server-single" / "src" / "cli.rs").read_text()
        for flag in ("--fake-runtime", "--ephemeral", "--data-dir", "--bind-addr", "--metrics-bind-addr", "--kubeconfig"):
            self.assertIn(f'"{flag}"', cli)

    def test_workspace_version(self) -> None:
        v = qa.workspace_version(REPO)
        self.assertIsNotNone(v)
        self.assertRegex(v, r"^\d+\.\d+\.\d+")

    def test_harness_has_no_assert_statements(self) -> None:
        tree = ast.parse((HERE / "qualify_artifact.py").read_text())
        self.assertEqual([n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)], [])

    def test_harness_never_uses_rmtree_ignore_errors(self) -> None:
        tree = ast.parse((HERE / "qualify_artifact.py").read_text())
        bad = [
            n.lineno
            for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "rmtree"
            and any(kw.arg == "ignore_errors" for kw in n.keywords)
        ]
        self.assertEqual(bad, [])

    def test_harness_never_uses_path_based_rmtree_or_raw_popen(self) -> None:
        tree = ast.parse((HERE / "qualify_artifact.py").read_text())
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
        self.assertEqual([n.lineno for n in calls if n.func.attr == "rmtree"], [])
        # Exactly one spawn site (_spawn), always reached inside cancellation_scope().
        self.assertEqual(len([n for n in calls if n.func.attr == "Popen"]), 1)

    def test_gate_evidence_matches_graph_exit_criteria(self) -> None:
        text = (REPO / "docs" / "build-graph" / "graph.yaml").read_text()
        start = text.index("- id: test-release-artifact-qualify")
        node = text[start:text.index("\n- id: ", start + 1)]
        for crit in ("PGO", "3-node PSS <= 384 MiB", "BPF maps <= 2 MiB/node", "idle wakeups < 6/s, sched_yield == 0",
                     "same artifact hash used for conformance and chaos runs"):
            self.assertIn(crit, node)
        self.assertEqual(
            (qa.THREE_NODE_COUNT, qa.MAX_CLUSTER_PSS_MIB, qa.MAX_BPF_MAPS_MIB_PER_NODE, qa.MAX_IDLE_WAKEUPS_PER_S,
             qa.MAX_SCHED_YIELD),
            (3, 384.0, 2.0, 6.0, 0),
        )

    def test_graceful_shutdown_line_matches_server_source(self) -> None:
        main_rs = server_single_entry_source()
        self.assertIn(f'write_stdout("{qa.GRACEFUL_SHUTDOWN_LINE}\\n");', main_rs)
        self.assertIn(f'GRACEFUL_SHUTDOWN_LINE = "{qa.GRACEFUL_SHUTDOWN_LINE}"', FAKE_SERVER.read_text())
        # PGO is optional (supervisor ruling 2026-12-08): never part of the required set.
        self.assertEqual(qa.REQUIRED_GATE_EVIDENCE, ("tarball", "sbom", "conformance", "chaos", "three-node-efficiency"))
        self.assertEqual(qa.OPTIONAL_EVIDENCE, ("pgo-provenance",))


# ---------------------------------------------------------------------------
# ELF hardening
# ---------------------------------------------------------------------------


class ElfTests(TmpCase):
    def check(self, **kw) -> set[str]:
        return codes(qa.check_elf_hardening(qa.parse_elf(build_elf(**kw))))

    def test_good_elf_passes(self) -> None:
        info = qa.parse_elf(build_elf())
        self.assertEqual(qa.check_elf_hardening(info), [])
        self.assertTrue(info.is_pie)
        self.assertIs(info.gnu_stack_exec, False)
        self.assertTrue(info.has_relro and info.bind_now and info.stripped)
        self.assertEqual(info.needed, ["libgcc_s.so.1", "libm.so.6", "libc.so.6", "ld-linux-x86-64.so.2"])

    def test_bind_now_variants_accepted(self) -> None:
        for variant in ("dt", "flags", "flags_1"):
            with self.subTest(variant=variant):
                self.assertEqual(self.check(bind_now=variant), set())

    def test_static_pie_without_interp_accepted(self) -> None:
        self.assertEqual(self.check(interp=False, needed=()), set())

    def test_non_pie_rejected(self) -> None:
        self.assertIn("not-pie", self.check(e_type=qa.ET_EXEC, pie_flag=False))

    def test_shared_object_not_pie_rejected(self) -> None:
        self.assertIn("not-pie", self.check(interp=False, pie_flag=False))

    def test_executable_stack_rejected(self) -> None:
        self.assertEqual(self.check(stack_flags=7), {"exec-stack"})

    def test_missing_gnu_stack_rejected(self) -> None:
        self.assertEqual(self.check(gnu_stack=False), {"no-gnu-stack"})

    def test_missing_relro_rejected(self) -> None:
        self.assertEqual(self.check(relro=False), {"no-relro"})

    def test_partial_relro_rejected(self) -> None:
        self.assertEqual(self.check(bind_now=None), {"no-bind-now"})

    def test_textrel_rejected(self) -> None:
        self.assertIn("textrel", self.check(textrel=True))

    def test_runpath_rejected(self) -> None:
        self.assertIn("rpath", self.check(runpath="$ORIGIN/../lib"))

    def test_forbidden_dynamic_library_rejected(self) -> None:
        for lib in ("libssl.so.3", "libcrypto.so.3", "libstdc++.so.6", "libz.so.1", "libsystemd.so.0"):
            with self.subTest(lib=lib):
                fails = qa.check_elf_hardening(qa.parse_elf(build_elf(needed=("libc.so.6", lib))))
                self.assertEqual(codes(fails), {"forbidden-needed"})
                self.assertIn(lib, fails[0][1])

    def test_full_allowlist_accepted(self) -> None:
        libs = tuple(sorted(qa.ALLOWED_NEEDED))
        self.assertEqual(self.check(needed=libs), set())
        self.assertEqual(
            qa.ALLOWED_NEEDED,
            {"libc.so.6", "libm.so.6", "libgcc_s.so.1", "libdl.so.2", "librt.so.1", "libpthread.so.0",
             "ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1"},
        )

    def test_unstripped_rejected(self) -> None:
        self.assertEqual(self.check(symtab=True), {"not-stripped"})
        self.assertEqual(self.check(debug=True), {"not-stripped"})

    def test_unexpected_machine_rejected(self) -> None:
        self.assertEqual(self.check(machine=40), {"unexpected-machine"})  # EM_ARM
        self.assertEqual(self.check(machine=183), set())

    def test_elf32_big_endian_parses(self) -> None:
        info = qa.parse_elf(build_elf(elf64=False, little=False, stack_flags=7, needed=("libfoo.so",)))
        self.assertEqual(info.elf_class, 1)
        self.assertEqual(info.needed, ["libfoo.so"])
        self.assertIn("exec-stack", codes(qa.check_elf_hardening(info)))

    def test_malformed_rejected(self) -> None:
        good = build_elf()
        for bad in (b"", b"MZ\x90\x00" + b"\x00" * 60, good[:40], good[:70]):
            with self.subTest(n=len(bad)):
                with self.assertRaises(qa.ElfError):
                    qa.parse_elf(bad)
        broken = bytearray(good)
        broken[4] = 9
        with self.assertRaises(qa.ElfError):
            qa.parse_elf(bytes(broken))

    def test_parse_readelf_canned(self) -> None:
        canned = """
ELF Header:
  Class:                             ELF64
  Data:                              2's complement, little endian
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           Advanced Micro Devices X86-64
  Entry point address:               0x1040
Program Headers:
  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align
  LOAD           0x000000 0x0000000000000000 0x0000000000000000 0x002000 0x002000 R E 0x1000
  GNU_STACK      0x000000 0x0000000000000000 0x0000000000000000 0x000000 0x000000 RW  0x10
  GNU_RELRO      0x002000 0x0000000000002000 0x0000000000002000 0x000100 0x000100 R   0x1
Dynamic section at offset 0x2000 contains 4 entries:
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
 0x000000006ffffffb (FLAGS_1)            Flags: NOW PIE
"""
        facts = qa.parse_readelf(canned, 0x3000)
        self.assertEqual(
            facts,
            {
                "elf_class": 2,
                "elf_data": 1,
                "machine": 62,
                "e_type_dyn": True,
                "entry": 0x1040,
                "entry_in_exec_load": True,
                "gnu_stack_exec": False,
                "relro": True,
                "bind_now": True,
                "needed": ["libc.so.6"],
            },
        )
        self.assertIsNone(qa.parse_readelf(canned)["entry_in_exec_load"])  # file size unknown
        self.assertFalse(qa.parse_readelf(canned, 0x1000)["entry_in_exec_load"])  # file offset past EOF
        tail = canned.replace("0x002000 0x002000 R E", "0x001000 0x002000 R E")  # entry only in p_memsz tail
        self.assertFalse(qa.parse_readelf(tail, 0x3000)["entry_in_exec_load"])
        facts = qa.parse_readelf(canned.replace("RW  0x10", "RWE 0x10").replace("NOW PIE", "PIE"))
        self.assertTrue(facts["gnu_stack_exec"])
        self.assertFalse(facts["bind_now"])
        facts_zero_relro = qa.parse_readelf(canned.replace("0x000100 0x000100 R", "0x000000 0x000000 R"))
        self.assertFalse(facts_zero_relro["relro"])

    def test_zero_length_relro_rejected(self) -> None:
        for rfsz, rmsz in ((0, 0), (0, 0x100), (0x100, 0)):
            with self.subTest(filesz=rfsz, memsz=rmsz):
                raw = build_elf(relro=True, relro_filesz=rfsz, relro_memsz=rmsz)
                info = qa.parse_elf(raw)
                self.assertFalse(info.has_relro)
                self.assertIn("no-relro", codes(qa.check_elf_hardening(info)))
                if READELF:
                    p = self.tmp / f"zero_relro_{rfsz}_{rmsz}"
                    p.write_bytes(raw)
                    self.assertEqual(qa.readelf_crosscheck(p, info, READELF), [])
                    r = subprocess.run([READELF, "-W", "-h", "-l", "-d", str(p)], capture_output=True, text=True, check=True)
                    self.assertFalse(qa.parse_readelf(r.stdout)["relro"])

    def test_elf32_be_and_elf64_le_same_machine_rejected(self) -> None:
        elf32_be = build_elf(elf64=False, little=False, machine=62)
        bin_dir = make_artifact(self.tmp, overrides={"rustkube-rt": elf32_be})
        rep = qa.qualify(opts(bin_dir, readelf="off"), runner=version_runner())
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn("mixed-machine", report_codes(rep))
        self.assertIn("unexpected-machine", report_codes(rep))
        if READELF:
            p = self.tmp / "elf32_be_x64"
            p.write_bytes(elf32_be)
            info_be = qa.parse_elf(elf32_be)
            self.assertEqual(info_be.arch_tuple, (1, 2, 62))
            self.assertEqual(qa.readelf_crosscheck(p, info_be, READELF), [])
            info_le = qa.parse_elf(build_elf(elf64=True, little=True, machine=62))
            self.assertEqual(codes(qa.readelf_crosscheck(p, info_le, READELF)), {"readelf-mismatch"})
            # Also verify endian-only mismatch (ELF64 BE vs ELF64 LE, same machine=62).
            p64be = self.tmp / "elf64_be_x64"
            p64be.write_bytes(build_elf(elf64=True, little=False, machine=62))
            self.assertEqual(codes(qa.readelf_crosscheck(p64be, info_le, READELF)), {"readelf-mismatch"})

    @unittest.skipUnless(READELF, "readelf not installed")
    def test_readelf_agrees_on_synthetic_elves(self) -> None:
        variants = [
            {}, {"stack_flags": 7}, {"bind_now": None}, {"bind_now": "dt"}, {"bind_now": "flags"},
            {"relro": False}, {"relro_filesz": 0, "relro_memsz": 0},
            {"e_type": qa.ET_EXEC, "pie_flag": False}, {"needed": ("libssl.so.3",)},
            {"machine": 183}, {"elf64": False, "little": False, "machine": 62},
        ]
        for i, kw in enumerate(variants):
            with self.subTest(kw=kw):
                p = self.tmp / f"elf{i}"
                p.write_bytes(build_elf(**kw))
                info = qa.parse_elf(p.read_bytes())
                self.assertEqual(qa.readelf_crosscheck(p, info, READELF), [])

    @unittest.skipUnless(READELF, "readelf not installed")
    def test_readelf_agrees_on_real_host_binaries(self) -> None:
        for cand in (sys.executable, "/bin/sh", "/usr/bin/env"):
            real = pathlib.Path(os.path.realpath(cand))
            if not real.is_file():
                continue
            with self.subTest(binary=str(real)):
                info = qa.parse_elf(real.read_bytes())
                self.assertEqual(qa.readelf_crosscheck(real, info, READELF), [])

    @unittest.skipUnless(READELF, "readelf not installed")
    def test_readelf_mismatch_detected(self) -> None:
        p = self.tmp / "elf"
        p.write_bytes(build_elf())
        info = qa.parse_elf(build_elf(stack_flags=7, needed=("libc.so.6",)))
        self.assertEqual(codes(qa.readelf_crosscheck(p, info, READELF)), {"readelf-mismatch"})


# ---------------------------------------------------------------------------
# SHA256SUMS
# ---------------------------------------------------------------------------


class ManifestTests(TmpCase):
    def test_render_is_deterministic_and_sorted(self) -> None:
        d = {"b": "1" * 64, "a": "2" * 64, "rustkube-rt": "3" * 64}
        text = qa.render_manifest(d)
        self.assertEqual(text, qa.render_manifest(dict(reversed(list(d.items())))))
        self.assertEqual([ln.split("  ")[1] for ln in text.splitlines()], ["a", "b", "rustkube-rt"])
        self.assertEqual(qa.parse_manifest(text), d)

    @unittest.skipUnless(SHA256SUM, "sha256sum not installed")
    def test_manifest_is_sha256sum_compatible(self) -> None:
        bin_dir = make_artifact(self.tmp)
        rep = qa.qualify(opts(bin_dir, write_sha256sums=bin_dir / "SHA256SUMS"), runner=version_runner())
        self.assertEqual(rep["verdict"], "PARTIAL-PASS", rep["failures"])
        self.assertFalse(rep["counts_for_gate"])
        r = subprocess.run([SHA256SUM, "--strict", "-c", "SHA256SUMS"], cwd=bin_dir, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(rep["artifact_digest"], hashlib.sha256((bin_dir / "SHA256SUMS").read_bytes()).hexdigest())

    def test_parse_rejects_bad_lines(self) -> None:
        h = "a" * 64
        for bad in (f"{h} x\n", f"{h}  ../etc/passwd\n", f"{h}  dir/x\n", f"{h}  .\n",
                    f"{h[:-1]}  x\n", f"{h.upper()}  x\n", f"{h}  x\n{h}  x\n"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    qa.parse_manifest(bad)
        self.assertEqual(qa.parse_manifest(f"{h} *x\n"), {"x": h})

    def test_verify_detects_mismatch_missing_entry_and_missing_file(self) -> None:
        (self.tmp / "extra").write_bytes(b"x")
        actual = {"rustkube": "1" * 64, "rustkube-rt": "2" * 64}
        manifest = {"rustkube": "f" * 64, "gone": "3" * 64, "extra": "4" * 64}
        got = {(c, n) for c, _, n in qa.verify_manifest(manifest, actual, self.tmp)}
        self.assertEqual(got, {("manifest-mismatch", "rustkube"), ("manifest-missing-entry", "rustkube-rt"),
                               ("manifest-missing-file", "gone"), ("manifest-mismatch", "extra")})
        ok = {"rustkube": "1" * 64, "rustkube-rt": "2" * 64,
              "extra": hashlib.sha256(b"x").hexdigest()}
        self.assertEqual(qa.verify_manifest(ok, actual, self.tmp), [])


# ---------------------------------------------------------------------------
# Full pipeline (smoke disabled): inventory / manifest / elf / version
# ---------------------------------------------------------------------------


class PipelineTests(TmpCase):
    def run_q(self, bin_dir: pathlib.Path, runner=None, **kw) -> dict:
        return qa.qualify(opts(bin_dir, **kw), runner=runner or version_runner())

    def test_clean_artifact_passes(self) -> None:
        bin_dir = make_artifact(self.tmp)
        run = version_runner()
        rep = self.run_q(bin_dir, runner=run)
        self.assertEqual(rep["verdict"], "PARTIAL-PASS", rep["failures"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["partial_reasons"], ["smoke-skipped"])
        self.assertEqual(rep["failures"], [])
        self.assertEqual(set(rep["gates"]["inventory"]["binaries"]), {s.name for s in qa.REQUIRED_BINARIES})
        for g in ("inventory", "manifest", "elf", "version"):
            self.assertEqual(rep["gates"][g]["status"], "pass", g)
        self.assertEqual(rep["gates"]["smoke"], {"status": "skipped"})
        self.assertRegex(rep["artifact_digest"], r"^[0-9a-f]{64}$")
        # Only binaries with a --version contract are ever executed.
        self.assertEqual(sorted(pathlib.Path(c[0]).name for c in run.calls), ["rustkube", "rustkube-server-single"])
        json.dumps(rep)

    def test_artifact_digest_is_content_addressed(self) -> None:
        (self.tmp / "a").mkdir()
        (self.tmp / "b").mkdir()
        a, b = make_artifact(self.tmp / "a"), make_artifact(self.tmp / "b")
        self.assertEqual(self.run_q(a)["artifact_digest"], self.run_q(b)["artifact_digest"])
        (b / "rustkube-rt").write_bytes(build_elf() + b"other")
        self.assertNotEqual(self.run_q(a)["artifact_digest"], self.run_q(b)["artifact_digest"])

    def test_missing_binary_refused(self) -> None:
        for name in [s.name for s in qa.REQUIRED_BINARIES]:
            with self.subTest(name=name):
                root = self.tmp / name
                root.mkdir()
                rep = self.run_q(make_artifact(root, skip=(name,)))
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertIn(("missing-binary", name), {(f["code"], f["binary"]) for f in rep["failures"]})

    def test_over_budget_binary_refused(self) -> None:
        for spec in qa.REQUIRED_BINARIES:
            with self.subTest(name=spec.name):
                root = self.tmp / spec.name
                root.mkdir()
                bin_dir = make_artifact(root)
                with open(bin_dir / spec.name, "r+b") as f:
                    f.truncate(spec.budget_bytes + 1)
                rep = self.run_q(bin_dir)
                self.assertIn(("over-budget", spec.name), {(f["code"], f["binary"]) for f in rep["failures"]})

    def test_exactly_at_budget_accepted(self) -> None:
        bin_dir = make_artifact(self.tmp)
        with open(bin_dir / "rustkube-anchor", "r+b") as f:
            f.truncate(qa.CI_TIER1_AGENT_LIMIT_BYTES)
        rep = self.run_q(bin_dir)
        self.assertEqual(rep["verdict"], "PARTIAL-PASS", rep["failures"])
        self.assertEqual(rep["failures"], [])

    def test_optional_agent_binary_budget_enforced_when_shipped(self) -> None:
        bin_dir = make_artifact(self.tmp)
        agent = bin_dir / "rustkube-agent"
        agent.write_bytes(build_elf())
        agent.chmod(0o755)
        rep_ok = self.run_q(bin_dir)
        self.assertEqual(rep_ok["verdict"], "PARTIAL-PASS")
        self.assertEqual(rep_ok["failures"], [])
        with open(agent, "r+b") as f:
            f.truncate(qa.CI_TIER1_AGENT_LIMIT_BYTES + 1)
        rep = self.run_q(bin_dir)
        self.assertIn(("over-budget", "rustkube-agent"), {(f["code"], f["binary"]) for f in rep["failures"]})

    def test_non_executable_symlink_and_empty_refused(self) -> None:
        bin_dir = make_artifact(self.tmp)
        (bin_dir / "rustkube-rt").chmod(0o644)
        real = bin_dir / "rustkube-launch.real"
        (bin_dir / "rustkube-launch").rename(real)
        (bin_dir / "rustkube-launch").symlink_to(real.name)
        (bin_dir / "rustkube-anchor").write_bytes(b"")
        got = {(f["code"], f["binary"]) for f in self.run_q(bin_dir)["failures"]}
        self.assertIn(("not-executable", "rustkube-rt"), got)
        self.assertIn(("symlink", "rustkube-launch"), got)
        self.assertIn(("empty-binary", "rustkube-anchor"), got)

    def test_non_elf_refused(self) -> None:
        bin_dir = make_artifact(self.tmp, overrides={"rustkube-rt": b"#!/bin/sh\nexit 0\n"})
        self.assertIn("elf-parse", report_codes(self.run_q(bin_dir)))

    def test_hardening_failures_surface_per_binary(self) -> None:
        cases = {
            "rustkube": (build_elf(e_type=qa.ET_EXEC, pie_flag=False), "not-pie"),
            "rustkube-server-single": (build_elf(stack_flags=7), "exec-stack"),
            "rustkube-rt": (build_elf(relro=False), "no-relro"),
            "rustkube-launch": (build_elf(bind_now=None), "no-bind-now"),
            "rustkube-anchor": (build_elf(needed=("libc.so.6", "libssl.so.3")), "forbidden-needed"),
        }
        bin_dir = make_artifact(self.tmp, overrides={k: v[0] for k, v in cases.items()})
        rep = self.run_q(bin_dir, readelf="off")
        got = {(f["code"], f["binary"]) for f in rep["failures"]}
        for name, (_, code) in cases.items():
            self.assertIn((code, name), got)
        self.assertEqual(rep["gates"]["elf"]["status"], "fail")

    def test_unstripped_binary_fails_inventory(self) -> None:
        bin_dir = make_artifact(self.tmp, overrides={"rustkube": build_elf(symtab=True)})
        rep = self.run_q(bin_dir)
        self.assertIn(("inventory", "not-stripped"), {(f["gate"], f["code"]) for f in rep["failures"]})
        self.assertEqual(rep["gates"]["inventory"]["status"], "fail")

    def test_mixed_machine_refused(self) -> None:
        bin_dir = make_artifact(self.tmp, overrides={"rustkube-rt": build_elf(machine=183)})
        self.assertIn("mixed-machine", report_codes(self.run_q(bin_dir)))

    def test_manifest_mismatch_refused(self) -> None:
        bin_dir = make_artifact(self.tmp)
        self.assertEqual(self.run_q(bin_dir, write_sha256sums=bin_dir / "SHA256SUMS")["verdict"], "PARTIAL-PASS")
        self.assertEqual(self.run_q(bin_dir)["gates"]["manifest"]["verified_against"], str(bin_dir / "SHA256SUMS"))
        with open(bin_dir / "rustkube-rt", "ab") as f:
            f.write(b"\x00tampered")
        rep = self.run_q(bin_dir)
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn(("manifest-mismatch", "rustkube-rt"), {(f["code"], f["binary"]) for f in rep["failures"]})

    def test_manifest_missing_entry_and_invalid(self) -> None:
        bin_dir = make_artifact(self.tmp)
        m = self.tmp / "sums"
        m.write_text("".join(ln + "\n" for ln in qa.render_manifest(
            {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}).splitlines()
            if not ln.endswith("rustkube-anchor")))
        self.assertIn("manifest-missing-entry", report_codes(self.run_q(bin_dir, sha256sums=m)))
        m.write_text("not a manifest\n")
        self.assertIn("manifest-invalid", report_codes(self.run_q(bin_dir, sha256sums=m)))

    def test_required_manifest_absent(self) -> None:
        bin_dir = make_artifact(self.tmp)
        self.assertIn("manifest-absent", report_codes(self.run_q(bin_dir, require_sha256sums=True)))

    def test_manifest_not_written_for_failing_inventory(self) -> None:
        bin_dir = make_artifact(self.tmp, skip=("rustkube-rt",))
        out = self.tmp / "SUMS"
        self.run_q(bin_dir, write_sha256sums=out)
        self.assertFalse(out.exists())

    def test_expected_artifact_digest(self) -> None:
        bin_dir = make_artifact(self.tmp)
        digest = self.run_q(bin_dir)["artifact_digest"]
        self.assertEqual(self.run_q(bin_dir, expect_artifact_digest=digest)["verdict"], "PARTIAL-PASS")
        rep = self.run_q(bin_dir, expect_artifact_digest="0" * 64)
        self.assertIn("artifact-digest-mismatch", report_codes(rep))

    def test_artifact_digest_includes_verified_companion_files(self) -> None:
        bin_dir = make_artifact(self.tmp)
        comp = bin_dir / "companion.txt"
        comp.write_bytes(b"companion-v1\n")
        digs = {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}
        digs["companion.txt"] = qa.sha256_file(comp)
        (bin_dir / "SHA256SUMS").write_text(qa.render_manifest(digs))
        rep1 = self.run_q(bin_dir)
        self.assertEqual(rep1["gates"]["manifest"]["status"], "pass", rep1["failures"])
        expected_d1 = hashlib.sha256(qa.render_manifest(digs).encode()).hexdigest()
        self.assertEqual(rep1["artifact_digest"], expected_d1)
        # Mutating the companion file and updating SHA256SUMS MUST change artifact_digest.
        comp.write_bytes(b"companion-v2\n")
        digs["companion.txt"] = qa.sha256_file(comp)
        (bin_dir / "SHA256SUMS").write_text(qa.render_manifest(digs))
        rep2 = self.run_q(bin_dir)
        self.assertEqual(rep2["gates"]["manifest"]["status"], "pass", rep2["failures"])
        self.assertNotEqual(rep1["artifact_digest"], rep2["artifact_digest"])

    def test_default_manifest_rejects_dir_and_symlink(self) -> None:
        # Directory named SHA256SUMS must be rejected, never silently ignored.
        r1 = self.tmp / "dir_case"
        r1.mkdir()
        b1 = make_artifact(r1)
        (b1 / "SHA256SUMS").mkdir()
        rep1 = self.run_q(b1)
        self.assertEqual(rep1["verdict"], "FAIL")
        self.assertIn("manifest-invalid", report_codes(rep1))
        # Symlink named SHA256SUMS pointing to a valid manifest must be rejected.
        r2 = self.tmp / "sym_case"
        r2.mkdir()
        b2 = make_artifact(r2)
        ext = r2 / "real_sums"
        ext.write_text(qa.render_manifest({s.name: qa.sha256_file(b2 / s.name) for s in qa.REQUIRED_BINARIES}))
        (b2 / "SHA256SUMS").symlink_to(ext)
        rep2 = self.run_q(b2)
        self.assertEqual(rep2["verdict"], "FAIL")
        self.assertIn("manifest-invalid", report_codes(rep2))
        # Dangling symlink named SHA256SUMS must also be rejected.
        r3 = self.tmp / "dangle_case"
        r3.mkdir()
        b3 = make_artifact(r3)
        (b3 / "SHA256SUMS").symlink_to(r3 / "does_not_exist")
        rep3 = self.run_q(b3)
        self.assertEqual(rep3["verdict"], "FAIL")
        self.assertIn("manifest-invalid", report_codes(rep3))

    def test_version_rejections(self) -> None:
        k = qa.EXPECTED_KUBE_VERSION
        cases = [
            ({"rustkube": ""}, 0, "version-empty"),
            ({"rustkube": "rustkube 0.0.1-debug\n"}, 0, "version-debug"),
            ({"rustkube": "rustkube 0.0.1+dirty\n"}, 0, "version-debug"),
            ({"rustkube": "rustkube\n"}, 0, "version-format"),
            ({"rustkube": "rustkube 0.0.1\nextra\n"}, 0, "version-format"),
            ({"rustkube": "rustkube 0.0.2\n"}, 0, "version-skew"),
            ({"rustkube": "rustkube 0.0.2\n",
              "rustkube-server-single": f"rustkube-server-single 0.0.2 (kubernetes {k})\n"}, 0, "version-mismatch"),
            ({"rustkube-server-single": "rustkube-server-single 0.0.1 (kubernetes v1.36.0)\n"}, 0, "version-kube"),
            ({}, 1, "version-rc"),
        ]
        bin_dir = make_artifact(self.tmp)
        for lines, rc, code in cases:
            with self.subTest(code=code, lines=lines):
                rep = self.run_q(bin_dir, runner=version_runner(lines, rc))
                self.assertIn(code, report_codes(rep))
                self.assertEqual(rep["gates"]["version"]["status"], "fail")

    def test_version_exec_error(self) -> None:
        def boom(cmd, timeout):
            raise subprocess.TimeoutExpired(cmd, timeout)

        self.assertIn("version-exec", report_codes(self.run_q(make_artifact(self.tmp), runner=boom)))

    def test_any_version_accepted_when_unpinned(self) -> None:
        k = qa.EXPECTED_KUBE_VERSION
        run = version_runner({"rustkube": "rustkube 9.9.9\n",
                              "rustkube-server-single": f"rustkube-server-single 9.9.9 (kubernetes {k})\n"})
        rep = qa.qualify(opts(make_artifact(self.tmp), expect_version=None), runner=run)
        self.assertEqual(rep["verdict"], "PARTIAL-PASS", rep["failures"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn("version-unpinned", rep["partial_reasons"])

    def test_smoke_refused_when_server_missing(self) -> None:
        rep = self.run_q(make_artifact(self.tmp, skip=("rustkube-server-single",)), smoke=True)
        self.assertIn("smoke-not-runnable", report_codes(rep))

    def test_prior_failures_abort_version_and_smoke(self) -> None:
        def ok_smoke(server_bin, budgets, work_root, **kw):
            smoke_calls.append(server_bin)
            return {"status": "pass"}, []

        # 1. Inventory failure (over budget)
        r1 = self.tmp / "inv"
        r1.mkdir()
        b1 = make_artifact(r1)
        with open(b1 / "rustkube-rt", "r+b") as f:
            f.truncate(qa.CI_TIER1_AGENT_LIMIT_BYTES + 1)
        run1 = version_runner()
        smoke_calls: list[pathlib.Path] = []
        rep1 = qa.qualify(opts(b1, smoke=True), runner=run1, smoke_runner=ok_smoke)
        self.assertEqual(run1.calls, [], "must not execute --version after inventory failure")
        self.assertEqual(smoke_calls, [], "must not start smoke after inventory failure")
        self.assertIn("version-aborted", report_codes(rep1))
        self.assertIn("smoke-aborted", report_codes(rep1))

        # 2. Manifest failure (tampered manifest)
        r2 = self.tmp / "man"
        r2.mkdir()
        b2 = make_artifact(r2)
        (b2 / "SHA256SUMS").write_text(
            qa.render_manifest({s.name: "0" * 64 for s in qa.REQUIRED_BINARIES})
        )
        run2 = version_runner()
        smoke_calls.clear()
        rep2 = qa.qualify(opts(b2, smoke=True), runner=run2, smoke_runner=ok_smoke)
        self.assertEqual(run2.calls, [], "must not execute --version after manifest failure")
        self.assertEqual(smoke_calls, [], "must not start smoke after manifest failure")
        self.assertIn("version-aborted", report_codes(rep2))
        self.assertIn("smoke-aborted", report_codes(rep2))

        # 3. ELF failure (exec stack on another binary)
        r3 = self.tmp / "elf"
        r3.mkdir()
        b3 = make_artifact(r3, overrides={"rustkube-rt": build_elf(stack_flags=7)})
        run3 = version_runner()
        smoke_calls.clear()
        rep3 = qa.qualify(opts(b3, smoke=True, readelf="off"), runner=run3, smoke_runner=ok_smoke)
        self.assertEqual(run3.calls, [], "must not execute --version after ELF failure")
        self.assertEqual(smoke_calls, [], "must not start smoke after ELF failure")
        self.assertIn("version-aborted", report_codes(rep3))
        self.assertIn("smoke-aborted", report_codes(rep3))

    def test_binary_swap_between_inventory_and_exec_caught(self) -> None:
        # Case A: swap rustkube-server-single between first --version call and second --version call.
        r1 = self.tmp / "swap_ver"
        r1.mkdir()
        b1 = make_artifact(r1)
        orig_rk_hash = qa.sha256_file(b1 / "rustkube")
        seen_paths: list[pathlib.Path] = []

        def swap_during_ver(cmd: list[str], timeout: float, exec_fd: int | None = None):
            p = pathlib.Path(cmd[0])
            seen_paths.append(p)
            # Executed bytes MUST be the kernel-sealed memfd staged copy, never a bin_dir path.
            self.assertIsNotNone(exec_fd)
            self.assertEqual(str(p), p.name, "argv[0] is only the logical basename")
            self.assertEqual(fcntl.fcntl(exec_fd, qa.F_GET_SEALS) & qa._MEMFD_SEALS, qa._MEMFD_SEALS)
            if p.name == "rustkube":
                self.assertEqual(hashlib.sha256(_read_fd(exec_fd)).hexdigest(), orig_rk_hash)
                # Swap rustkube-server-single via atomic rename (new inode + new bytes).
                evil = b1 / "evil.tmp"
                evil.write_bytes(build_elf() + b"EVIL-SWAP")
                evil.chmod(0o755)
                os.replace(evil, b1 / "rustkube-server-single")
                return 0, "rustkube 0.0.1\n", ""
            return 0, f"rustkube-server-single 0.0.1 (kubernetes {qa.EXPECTED_KUBE_VERSION})\n", ""

        smoke_called: list[pathlib.Path] = []
        rep1 = qa.qualify(
            opts(b1, smoke=True),
            runner=swap_during_ver,
            smoke_runner=lambda sb, *a, **k: (smoke_called.append(sb) or ({"status": "pass"}, [])),
        )
        self.assertEqual(rep1["verdict"], "FAIL")
        self.assertFalse(rep1["counts_for_gate"])
        self.assertIn("artifact-changed", report_codes(rep1))
        # Second binary was swapped before execution, so neither version nor smoke executed it.
        self.assertEqual([p.name for p in seen_paths], ["rustkube"])
        self.assertEqual(smoke_called, [])

        # Case B: swap rustkube-server-single in-place during smoke execution.
        r2 = self.tmp / "swap_smoke"
        r2.mkdir()
        b2 = make_artifact(r2)
        orig_srv_hash = qa.sha256_file(b2 / "rustkube-server-single")

        def swap_during_smoke(server_bin: pathlib.Path, budgets, work_root, exec_fd=None, **kw):
            # Smoke must run the exact immutable staged bytes, even if bin_dir is modified now.
            self.assertIsNotNone(exec_fd)
            self.assertEqual(hashlib.sha256(_read_fd(exec_fd)).hexdigest(), orig_srv_hash)
            with open(b2 / "rustkube-server-single", "r+b") as f:
                f.seek(0, os.SEEK_END)
                f.write(b"INPLACE-TAMPER")
            # Staged binary is unaffected by in-place mutation of bin_dir!
            self.assertEqual(hashlib.sha256(_read_fd(exec_fd)).hexdigest(), orig_srv_hash)
            return {"status": "pass"}, []

        rep2 = qa.qualify(opts(b2, smoke=True), runner=version_runner(), smoke_runner=swap_during_smoke)
        self.assertEqual(rep2["verdict"], "FAIL")
        self.assertFalse(rep2["counts_for_gate"])
        self.assertIn("artifact-changed", report_codes(rep2))
        # The smoke gate itself (not only the final integrity sweep) attributes the post-run drift.
        self.assertIn(("smoke", "artifact-changed"), {(f["gate"], f["code"]) for f in rep2["failures"]})

        # Case C: FIFO at binary path must not hang (O_NONBLOCK) and fails as not-regular-file.
        r3 = self.tmp / "fifo_case"
        r3.mkdir()
        b3 = make_artifact(r3, skip=("rustkube-rt",))
        os.mkfifo(b3 / "rustkube-rt")
        rep3 = self.run_q(b3)
        self.assertIn(("not-regular-file", "rustkube-rt"), {(f["code"], f["binary"]) for f in rep3["failures"]})

    def test_default_runner_cleans_up_spawned_children(self) -> None:
        pid_file = self.tmp / "ver_orphan.pid"
        # Script spawns a detached child in a new session, records its PID, and exits 0.
        code = (
            "import subprocess, pathlib, sys; "
            "p = subprocess.Popen(['sleep', '60'], start_new_session=True, "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
            f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid)); "
            "print('rustkube 0.0.1')"
        )
        rc, out, _err = qa.default_runner([sys.executable, "-c", code], timeout=5.0)
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "rustkube 0.0.1")
        orphan_pid = int(pid_file.read_text().strip())
        self.assertFalse(_pid_alive(orphan_pid), f"detached --version child {orphan_pid} survived")

        # Also test timeout cleanup of a detached child.
        pid_file2 = self.tmp / "ver_timeout.pid"
        code2 = (
            "import subprocess, pathlib, time; "
            "p = subprocess.Popen(['sleep', '60'], start_new_session=True, "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
            f"pathlib.Path({str(pid_file2)!r}).write_text(str(p.pid)); "
            "time.sleep(60)"
        )
        with self.assertRaises(subprocess.TimeoutExpired):
            qa.default_runner([sys.executable, "-c", code2], timeout=0.4)
        orphan_pid2 = int(pid_file2.read_text().strip())
        self.assertFalse(_pid_alive(orphan_pid2), f"detached timed-out --version child {orphan_pid2} survived")


def _read_fd(fd: int) -> bytes:
    with open(f"/proc/self/fd/{fd}", "rb") as f:
        return f.read()


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    st = qa._read_proc_stat_entry(pathlib.Path("/proc") / str(pid))
    return st is not None and st[0] != "Z"


class CliTests(TmpCase):
    def test_usage_errors_exit_2(self) -> None:
        self.assertEqual(qa.main(["--bin-dir", str(self.tmp / "nope"), "--no-smoke"]), 2)
        bin_dir = make_artifact(self.tmp)
        self.assertEqual(qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--expect-version", "x"]), 2)
        self.assertEqual(qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--expect-artifact-digest", "zz"]), 2)
        self.assertEqual(qa.main(["--bin-dir", str(bin_dir), "--max-idle-rss-kib", "0"]), 2)

    def test_rk_corpus_guard(self) -> None:
        self.assertTrue(qa._forbidden_path(pathlib.Path.home() / "rk-corpus" / "x"))
        self.assertTrue(qa._forbidden_path(pathlib.Path.home() / "rk-corpus"))
        self.assertFalse(qa._forbidden_path(self.tmp))

    def test_report_out_and_exit_codes(self) -> None:
        bin_dir = make_artifact(self.tmp)
        out = self.tmp / "report.json"

        def pass_smoke(server_bin, budgets, work_root, **kw):
            return {"status": "pass", "server_bin": str(server_bin)}, []

        # A directory-only run (smoke + pinned version) is a smoke run: PARTIAL-PASS with an explicit
        # missing-evidence list, counts_for_gate=False, rc=1.
        rc = qa.main(
            ["--bin-dir", str(bin_dir), "--report-out", str(out)],
            runner=version_runner(),
            smoke_runner=pass_smoke,
        )
        self.assertEqual(rc, 1)
        rep_dir = json.loads(out.read_text())
        self.assertEqual((rep_dir["verdict"], rep_dir["counts_for_gate"]), ("PARTIAL-PASS", False))
        self.assertEqual(rep_dir["missing_evidence"], list(qa.REQUIRED_GATE_EVIDENCE))
        self.assertEqual(rep_dir["partial_reasons"], [])

        # Full digest-bound evidence (tarball + SBOM + PGO + conformance + chaos + 3-node) earns PASS.
        rc = qa.main(
            release_args(self.tmp, bin_dir) + ["--report-out", str(out)],
            runner=version_runner(),
            smoke_runner=pass_smoke,
        )
        rep = json.loads(out.read_text())
        self.assertEqual(rc, 0, rep["failures"])
        self.assertEqual(
            (rep["schema"], rep["graph_node"], rep["verdict"], rep["counts_for_gate"]),
            (qa.SCHEMA, "test-release-artifact-qualify", "PASS", True),
        )
        self.assertEqual(rep["missing_evidence"], [])

        # Partial run (--no-smoke) MUST NOT earn PASS or counts_for_gate=True or rc=0.
        rc = qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--report-out", str(out)], runner=version_runner())
        self.assertEqual(rc, 1)
        rep_partial = json.loads(out.read_text())
        self.assertEqual(rep_partial["verdict"], "PARTIAL-PASS")
        self.assertFalse(rep_partial["counts_for_gate"])
        self.assertEqual(rep_partial["partial_reasons"], ["smoke-skipped"])

        # Partial run (--expect-version any even with smoke) MUST NOT earn PASS or counts_for_gate=True.
        rc = qa.main(
            ["--bin-dir", str(bin_dir), "--expect-version", "any", "--report-out", str(out)],
            runner=version_runner(),
            smoke_runner=pass_smoke,
        )
        self.assertEqual(rc, 1)
        rep_any = json.loads(out.read_text())
        self.assertEqual(rep_any["verdict"], "PARTIAL-PASS")
        self.assertFalse(rep_any["counts_for_gate"])
        self.assertEqual(rep_any["partial_reasons"], ["version-unpinned"])

        # Failing run returns FAIL, counts_for_gate=False, rc=1.
        (bin_dir / "rustkube").unlink()
        rc = qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--report-out", str(out)], runner=version_runner())
        self.assertEqual(rc, 1)
        rep_fail = json.loads(out.read_text())
        self.assertEqual(rep_fail["verdict"], "FAIL")
        self.assertFalse(rep_fail["counts_for_gate"])

    def test_any_smoke_exception_overwrites_stale_pass_with_fail(self) -> None:
        bin_dir = make_artifact(self.tmp)
        out = self.tmp / "report.json"
        for exc in (AttributeError("'NoneType' object has no attribute 'get'"), TypeError("boom"), KeyError("x")):
            with self.subTest(exc=type(exc).__name__):
                out.write_text(json.dumps({"verdict": "PASS", "counts_for_gate": True}))

                def raising_smoke(*_a, _exc=exc, **_k):
                    raise _exc

                rc = qa.main(["--bin-dir", str(bin_dir), "--report-out", str(out)],
                             runner=version_runner(), smoke_runner=raising_smoke)
                rep = json.loads(out.read_text())
                self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))
                self.assertIn("internal-error", report_codes(rep))
                # qualify() itself routes the exception into a FAIL report (main's catch is only a backstop).
                rep_lib = qa.qualify(opts(bin_dir, smoke=True), runner=version_runner(), smoke_runner=raising_smoke)
                self.assertEqual((rep_lib["verdict"], rep_lib["counts_for_gate"]), ("FAIL", False))
                self.assertIn("internal-error", report_codes(rep_lib))

    def test_usage_error_overwrites_stale_pass_with_fail(self) -> None:
        bin_dir = make_artifact(self.tmp)
        out = self.tmp / "report.json"
        out.write_text(json.dumps({"verdict": "PASS", "counts_for_gate": True}))
        self.assertEqual(qa.main(["--bin-dir", str(bin_dir), "--expect-version", "x", "--report-out", str(out)]), 2)
        rep = json.loads(out.read_text())
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
        self.assertIn("usage-error", report_codes(rep))

    def test_crud_watch_smoke_type_checks_every_api_item(self) -> None:
        class Resp:
            status = 200

            def __init__(self, lines: list[bytes]) -> None:
                self.lines = lines

            def readline(self) -> bytes:
                return self.lines.pop(0) if self.lines else b""

        class Conn:
            def __init__(self, lines: list[bytes]) -> None:
                self.lines = lines

            def request(self, *a, **k) -> None:
                pass

            def getresponse(self) -> Resp:
                return Resp(self.lines)

            def close(self) -> None:
                pass

        class Client:
            def __init__(self, list_body, watch_lines):
                self.list_body, self.watch_lines = list_body, watch_lines

            def headers(self, body: bool) -> dict:
                return {}

            def connect(self, timeout: float) -> Conn:
                return Conn(list(self.watch_lines))

            def request(self, method, path, body=None, timeout=10.0):
                if method == "POST":
                    return 201, {"metadata": {"resourceVersion": "5"}}
                if method == "GET" and path.endswith("/configmaps"):
                    return 200, self.list_body
                if method == "PUT":
                    return 200, {"metadata": None}
                if method == "DELETE":
                    return 200, None
                return 404, [None]

        for list_body in ({"items": [None]}, {"items": None}, {"items": [{"metadata": None}]}, [None], None):
            with self.subTest(list_body=list_body):
                _rec, fails = qa.crud_watch_smoke(Client(list_body, [b"null\n"]), 1.0)
                self.assertIn("crud-list", codes(fails))
                self.assertIn("watch-decode", codes(fails))
        _rec, fails = qa.crud_watch_smoke(Client({"items": []}, [b'{"type": "ADDED", "object": null}\n']), 1.0)
        self.assertIn("watch-decode", codes(fails))

    def test_report_out_never_overwrites_checksum_mismatching_companion(self) -> None:
        bin_dir = make_artifact(self.tmp)
        comp = bin_dir / "companion.txt"
        comp.write_bytes(b"ORIGINAL\n")
        digs = {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}
        digs["companion.txt"] = "0" * 64  # declared, but its checksum fails verification
        (bin_dir / "SHA256SUMS").write_text(qa.render_manifest(digs))
        self.assertEqual(
            qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--report-out", str(comp)], runner=version_runner()), 2
        )
        self.assertEqual(comp.read_bytes(), b"ORIGINAL\n")
        # Same via an external, partially malformed --sha256sums and via a hard-link alias.
        ext = self.tmp / "ext.sums"
        ext.write_text(qa.render_manifest(digs) + "not a manifest line\n")
        (bin_dir / "SHA256SUMS").unlink()
        alias = self.tmp / "alias.json"
        os.link(comp, alias)
        for dest in (comp, alias):
            with self.subTest(dest=dest.name):
                rc = qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--sha256sums", str(ext),
                              "--report-out", str(dest)], runner=version_runner())
                self.assertEqual(rc, 2)
                self.assertEqual(comp.read_bytes(), b"ORIGINAL\n")
        # The final publication guard also covers names only known after qualification.
        prot = qa.report_out_protected_paths(qa.Options(bin_dir=bin_dir), ["late-companion.bin"])
        self.assertIsNotNone(qa._find_aliased_path(bin_dir / "late-companion.bin", prot))
        # Tarball / SBOM / evidence inputs are protected too.
        for flag in ("--sbom", "--pgo-provenance", "--conformance-evidence", "--chaos-evidence", "--three-node-evidence"):
            with self.subTest(flag=flag):
                inp = self.tmp / f"input{flag}.json"
                inp.write_text("{}")
                rc = qa.main(["--bin-dir", str(bin_dir), "--no-smoke", flag, str(inp), "--report-out", str(inp)],
                             runner=version_runner())
                self.assertEqual(rc, 2)
                self.assertEqual(inp.read_text(), "{}")
        tb = self.tmp / "release.tar"
        tb.write_bytes(b"tar")
        self.assertEqual(qa.main(["--tarball", str(tb), "--no-smoke", "--report-out", str(tb)]), 2)
        self.assertEqual(tb.read_bytes(), b"tar")

    def test_non_finite_and_non_positive_thresholds_exit_2(self) -> None:
        bin_dir = make_artifact(self.tmp)
        bad_flags = [
            ("--max-cold-start-ms", "nan"),
            ("--max-cold-start-ms", "inf"),
            ("--max-cold-start-ms", "-inf"),
            ("--max-cold-start-ms", "0"),
            ("--max-cold-start-ms", "-5"),
            ("--idle-settle-s", "nan"),
            ("--idle-settle-s", "inf"),
            ("--ready-timeout-s", "nan"),
            ("--ready-timeout-s", "inf"),
            ("--shutdown-timeout-s", "nan"),
            ("--shutdown-timeout-s", "inf"),
            ("--max-idle-wakeups-per-s", "nan"),
            ("--max-idle-wakeups-per-s", "inf"),
            ("--max-idle-wakeups-per-s", "0"),
            ("--max-idle-rss-kib", "0"),
            ("--max-idle-rss-kib", "-1"),
        ]
        for flag, val in bad_flags:
            with self.subTest(flag=flag, val=val):
                self.assertEqual(qa.main(["--bin-dir", str(bin_dir), "--no-smoke", f"{flag}={val}"]), 2)
        with self.assertRaises(ValueError):
            qa.SmokeBudgets(max_cold_start_ms=float("nan"))
        with self.assertRaises(ValueError):
            qa.SmokeBudgets(max_cold_start_ms=float("inf"))

    def test_expect_version_auto_fails_closed_without_cargo_toml(self) -> None:
        bin_dir = make_artifact(self.tmp)
        empty_repo = self.tmp / "no_cargo"
        empty_repo.mkdir()
        rc = qa.main(["--bin-dir", str(bin_dir), "--no-smoke"], runner=version_runner(), repo_root=empty_repo)
        self.assertEqual(rc, 2)

    def test_writers_use_private_temp_and_reject_symlinks_and_aliases(self) -> None:
        bin_dir = make_artifact(self.tmp)
        # 1. Pre-planted predictable ".tmp" symlink must NEVER be followed.
        canary = self.tmp / "canary.txt"
        canary.write_text("UNTOUCHED")
        out = self.tmp / "report.json"
        out.with_name(out.name + ".tmp").symlink_to(canary)
        sums = self.tmp / "OUTSUMS"
        sums.with_name(sums.name + ".tmp").symlink_to(canary)
        qa.main(
            ["--bin-dir", str(bin_dir), "--no-smoke", "--write-sha256sums", str(sums), "--report-out", str(out)],
            runner=version_runner(),
        )
        self.assertEqual(canary.read_text(), "UNTOUCHED")
        self.assertTrue(out.is_file() and not out.is_symlink())
        self.assertTrue(sums.is_file() and not sums.is_symlink())

        # 2. Symlink at --report-out or --write-sha256sums must be refused (exit 2).
        sym_rep = self.tmp / "sym_report.json"
        sym_rep.symlink_to(canary)
        self.assertEqual(qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--report-out", str(sym_rep)]), 2)
        self.assertEqual(canary.read_text(), "UNTOUCHED")
        sym_sums = self.tmp / "sym_sums"
        sym_sums.symlink_to(canary)
        self.assertEqual(qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--write-sha256sums", str(sym_sums)]), 2)
        self.assertEqual(canary.read_text(), "UNTOUCHED")

        # 3. --report-out aliasing an inventoried binary, SHA256SUMS, hardlink, or symlinked dir must be refused.
        rk_orig = (bin_dir / "rustkube").read_bytes()
        self.assertEqual(qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--report-out", str(bin_dir / "rustkube")]), 2)
        self.assertEqual((bin_dir / "rustkube").read_bytes(), rk_orig)

        self.assertEqual(qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--report-out", str(bin_dir / "SHA256SUMS")]), 2)

        hardlink = self.tmp / "hardlink_report.json"
        os.link(bin_dir / "rustkube", hardlink)
        self.assertEqual(qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--report-out", str(hardlink)]), 2)
        self.assertEqual((bin_dir / "rustkube").read_bytes(), rk_orig)

        dir_link = self.tmp / "bin_alias"
        dir_link.symlink_to(bin_dir)
        self.assertEqual(qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--report-out", str(dir_link / "rustkube")]), 2)
        self.assertEqual((bin_dir / "rustkube").read_bytes(), rk_orig)

        # 4. --write-sha256sums aliasing an inventoried binary must also be refused.
        self.assertEqual(
            qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--write-sha256sums", str(bin_dir / "rustkube")]), 2
        )
        self.assertEqual((bin_dir / "rustkube").read_bytes(), rk_orig)


# ---------------------------------------------------------------------------
# Live smoke against the loopback fake server
# ---------------------------------------------------------------------------


def _openssl(*args: str, cwd: pathlib.Path) -> None:
    subprocess.run([OPENSSL, *args], cwd=cwd, check=True, capture_output=True)


def make_tls(d: pathlib.Path) -> None:
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    _openssl("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.crt", "-days", "2", "-subj", "/CN=rk-qualify-test-ca",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
    for name, subj, ext in (
        ("server", "/CN=127.0.0.1", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"),
        ("client", "/O=system:masters/CN=admin", "extendedKeyUsage=clientAuth\n"),
    ):
        (d / f"{name}.ext").write_text("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                       "authorityKeyIdentifier=keyid,issuer\n" + ext)
        _openssl("req", *ec, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", subj, cwd=d)
        _openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
                 "-out", f"{name}.crt", "-days", "2", "-extfile", f"{name}.ext", cwd=d)


@unittest.skipUnless(OPENSSL, "openssl not installed")
class SmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory(prefix="rk-qualify-smoke-")
        root = pathlib.Path(cls._td.name)
        cls.tls = root / "tls"
        cls.tls.mkdir()
        make_tls(cls.tls)
        cls.bin_dir = root / "bin"
        cls.bin_dir.mkdir()
        cls.server = cls.bin_dir / "rustkube-server-single"
        cls.server.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{FAKE_SERVER}" "$@"\n')
        cls.server.chmod(0o755)
        cls.work = root / "work"
        cls.global_tmp = root / "global-tmp"
        cls.global_tmp.mkdir()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    @staticmethod
    def budgets(**budget_kw) -> qa.SmokeBudgets:
        budget_kw.setdefault("idle_settle_s", 0.2)
        budget_kw.setdefault("ready_timeout_s", 20.0)
        budget_kw.setdefault("shutdown_timeout_s", 5.0)
        budget_kw.setdefault("watch_timeout_s", 5.0)
        return qa.SmokeBudgets(**budget_kw)

    def smoke_raw(self, env: dict[str, str] | None = None, **budget_kw):
        full_env = {"FAKE_TLS_DIR": str(self.tls)}
        full_env.update(env or {})
        return qa.run_smoke(self.server, self.budgets(**budget_kw), self.work,
                            extra_env=full_env, global_tmp_roots=[self.global_tmp])

    def smoke(self, env: dict[str, str] | None = None, **budget_kw):
        rec, fails = self.smoke_raw(env, **budget_kw)
        self.assertEqual(list(self.work.iterdir()), [], "run dir must be cleaned up")
        return rec, {f.code for f in fails}

    def purge_work(self) -> None:
        for p in self.work.iterdir():
            for d, _dirs, _files in os.walk(p):
                os.chmod(d, 0o700)
            shutil.rmtree(p)

    def test_clean_server_passes(self) -> None:
        rec, got = self.smoke()
        self.assertEqual(got, set(), rec.get("server_log_tail"))
        self.assertEqual(rec["status"], "pass")
        self.assertGreater(rec["cold_start_ms"], 0)
        self.assertGreater(rec["idle"]["vm_rss_kib"], 0)
        self.assertEqual(rec["exit_code"], 0)
        self.assertEqual(rec["crud_watch"]["watch_events"], ["MODIFIED", "DELETED"])
        self.assertEqual(rec["crud_watch"]["get_after_delete_status"], 404)
        self.assertEqual(rec["version"]["compiler"], "rustc")
        self.assertEqual(rec["leaked_temp_files"], [])
        cmd = rec["cmd"]
        self.assertEqual(cmd[1:5], ["server", "--single-node", "--fake-runtime", "--ephemeral"])
        self.assertTrue(all(a.startswith("127.0.0.1:") for a in (cmd[cmd.index("--bind-addr") + 1],
                                                                  cmd[cmd.index("--metrics-bind-addr") + 1])))

    def test_cold_start_budget_enforced(self) -> None:
        rec, got = self.smoke({"FAKE_START_DELAY_S": "0.4"}, max_cold_start_ms=150.0)
        self.assertIn("cold-start-budget", got)
        self.assertGreater(rec["cold_start_ms"], 150.0)

    def test_idle_rss_budget_enforced(self) -> None:
        rec, got = self.smoke({"FAKE_RSS_PAD_MIB": "48"}, max_idle_rss_kib=40 * 1024)
        self.assertIn("idle-rss-budget", got)
        self.assertGreater(rec["idle"]["vm_rss_kib"], 48 * 1024)

    def test_idle_wakeup_budget_enforced_when_set(self) -> None:
        _, got = self.smoke(max_idle_wakeups_per_s=0.001)
        self.assertIn("idle-wakeups-budget", got)

    def test_nonzero_shutdown_rejected(self) -> None:
        rec, got = self.smoke({"FAKE_EXIT_CODE": "3"})
        self.assertEqual(got, {"unclean-shutdown"})
        self.assertEqual(rec["exit_code"], 3)

    def test_ignored_sigterm_rejected(self) -> None:
        _, got = self.smoke({"FAKE_IGNORE_SIGTERM": "1"}, shutdown_timeout_s=1.0)
        self.assertIn("shutdown-timeout", got)

    def test_crash_on_start_rejected(self) -> None:
        _, got = self.smoke({"FAKE_CRASH_ON_START": "1"})
        self.assertEqual(got, {"server-exited-early"})

    def test_leaked_temp_files_rejected(self) -> None:
        rec, got = self.smoke({"FAKE_LEAK_TMP": "1"})
        self.assertEqual(got, {"leaked-temp-files"})
        self.assertEqual(rec["leaked_temp_files"], ["rk-leaked.tmp"])

    def test_global_tmp_scan(self) -> None:
        before = qa.scan_global_tmp([self.global_tmp])
        (self.global_tmp / "rustkube-sock-1").write_text("")
        (self.global_tmp / "rk-qualify-own").mkdir()
        (self.global_tmp / "unrelated").write_text("")
        try:
            self.assertEqual(qa.scan_global_tmp([self.global_tmp]) - before, {str(self.global_tmp / "rustkube-sock-1")})
        finally:
            (self.global_tmp / "rustkube-sock-1").unlink()
            (self.global_tmp / "rk-qualify-own").rmdir()
            (self.global_tmp / "unrelated").unlink()

    def test_orphaned_children_rejected(self) -> None:
        _, got = self.smoke({"FAKE_SPAWN_ORPHAN": "1"})
        self.assertEqual(got, {"leaked-child-processes"})

    def test_version_endpoint_checked(self) -> None:
        _, got = self.smoke({"FAKE_COMPILER": "gc"})
        self.assertEqual(got, {"version-endpoint"})
        _, got = self.smoke({"FAKE_GIT_COMMIT": "deadbeef"})
        self.assertEqual(got, {"version-endpoint"})
        _, got = self.smoke({"FAKE_KUBE_VERSION": "v1.36.0"})
        self.assertEqual(got, {"version-endpoint"})

    def test_missing_watch_delete_rejected(self) -> None:
        rec, got = self.smoke({"FAKE_WATCH_SKIP_DELETE": "1"}, watch_timeout_s=1.5)
        self.assertEqual(got, {"watch-deleted"})
        self.assertEqual(rec["crud_watch"]["watch_events"], ["MODIFIED"])

    def test_kubeconfig_refuses_non_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            kc = pathlib.Path(d) / "kc"
            kc.write_text("    server: https://10.0.0.5:6443\n    certificate-authority-data: AA==\n    token: t\n")
            with self.assertRaises(ValueError):
                qa.extract_kubeconfig_tls(kc, pathlib.Path(d) / "tls")

    def test_kubeconfig_must_match_assigned_host_and_port(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            kc = pathlib.Path(d) / "kc"
            tls = pathlib.Path(d) / "tls"
            kc.write_text("    server: https://localhost:12345\n    certificate-authority-data: AA==\n    token: t\n")
            with self.assertRaises(qa.KubeconfigUrlMismatchError):
                qa.extract_kubeconfig_tls(kc, tls, expected_host="127.0.0.1", expected_port=12345)
            kc.write_text("    server: https://127.0.0.1:9999\n    certificate-authority-data: AA==\n    token: t\n")
            with self.assertRaises(qa.KubeconfigUrlMismatchError):
                qa.extract_kubeconfig_tls(kc, tls, expected_host="127.0.0.1", expected_port=12345)
            kc.write_text("    server: https://127.0.0.1:12345\n    certificate-authority-data: AA==\n    token: t\n")
            out = qa.extract_kubeconfig_tls(kc, tls, expected_host="127.0.0.1", expected_port=12345)
            self.assertEqual((out["host"], out["port"]), ("127.0.0.1", 12345))

        # End-to-end: server advertises wrong port on loopback -> refused before first HTTP request.
        with mock.patch.object(qa.ApiClient, "request", wraps=qa.ApiClient.request) as req_spy:
            rec, got = self.smoke({"FAKE_KUBECONFIG_SERVER": "https://127.0.0.1:1"}, ready_timeout_s=3.0)
            self.assertEqual(got, {"kubeconfig-url-mismatch"})
            self.assertEqual(rec["status"], "fail")
            self.assertEqual(req_spy.call_count, 0)

    def test_get_after_update_verifies_value_and_rv(self) -> None:
        rec1, got1 = self.smoke({"FAKE_STALE_GET_AFTER_PUT": "1"})
        self.assertEqual(got1, {"crud-get-after-update"})
        self.assertEqual(rec1["status"], "fail")

        rec2, got2 = self.smoke({"FAKE_WRONG_RV_AFTER_PUT": "1"})
        self.assertEqual(got2, {"crud-get-after-update"})
        self.assertEqual(rec2["status"], "fail")

    def test_detached_orphan_in_separate_session_detected_and_killed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pid_file = pathlib.Path(td) / "detached.pid"
            rec, got = self.smoke({"FAKE_SPAWN_DETACHED_ORPHAN": "1", "FAKE_ORPHAN_PID_FILE": str(pid_file)})
            self.assertEqual(got, {"leaked-child-processes"})
            self.assertEqual(rec["status"], "fail")
            orphan_pid = int(pid_file.read_text().strip())
            self.assertFalse(_pid_alive(orphan_pid), f"detached orphan {orphan_pid} survived cleanup")

    def test_early_exit_still_cleans_up_children(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pid_file = pathlib.Path(td) / "early_orphan.pid"
            rec, got = self.smoke(
                {
                    "FAKE_EARLY_EXIT_WITH_ORPHAN": "1",
                    "FAKE_ORPHAN_DETACHED": "1",
                    "FAKE_ORPHAN_PID_FILE": str(pid_file),
                }
            )
            self.assertEqual(got, {"server-exited-early"})
            self.assertEqual(rec["status"], "fail")
            orphan_pid = int(pid_file.read_text().strip())
            self.assertFalse(_pid_alive(orphan_pid), f"orphan {orphan_pid} survived early server exit")

    def test_spontaneous_zero_exit_before_sigterm_rejected(self) -> None:
        # Deterministic under any host load: the fake exits rc=0 only when told to, strictly AFTER
        # every API call, and the harness proceeds only once the server is provably a zombie.
        real_crud = qa.crud_watch_smoke
        with tempfile.TemporaryDirectory(prefix="rk-qualify-test-") as td:
            exit_file = pathlib.Path(td) / "exit-now"
            pid_file = pathlib.Path(td) / "server.pid"

            def crud_then_exit(*args, **kwargs):
                res = real_crud(*args, **kwargs)
                pid = int(pid_file.read_text())
                exit_file.write_text("")
                deadline = time.monotonic() + 60
                while (qa._read_proc_stat_entry(pathlib.Path("/proc") / str(pid)) or ("Z",))[0] != "Z":
                    if time.monotonic() > deadline:
                        raise AssertionError(f"fake server {pid} never exited")
                    time.sleep(0.01)
                return res

            with mock.patch.object(qa, "crud_watch_smoke", side_effect=crud_then_exit):
                rec, got = self.smoke({"FAKE_EXIT_ZERO_ON_FILE": str(exit_file), "FAKE_PID_FILE": str(pid_file)})
        self.assertEqual(got, {"server-exited-before-sigterm"}, rec.get("server_log_tail"))
        self.assertEqual(rec["exit_code"], 0)
        self.assertEqual(rec["status"], "fail")

    def test_clean_exit_without_sigterm_handling_is_not_attributed(self) -> None:
        """R3 P1-13: a server that ignores SIGTERM and exits rc=0 on its own never passes."""
        rec, got = self.smoke({"FAKE_IGNORE_SIGTERM_EXIT_ON_CONT": "1"})
        self.assertEqual(got, {"shutdown-unattributed"}, rec.get("server_log_tail"))
        self.assertEqual(rec["exit_code"], 0)
        self.assertFalse(rec["shutdown_attributed"])
        # A graceful line printed BEFORE the SIGTERM was delivered is not attribution either.
        rec, got = self.smoke({"FAKE_IGNORE_SIGTERM_EXIT_ON_CONT": "1", "FAKE_PRINT_STOPPED_EARLY": "1"})
        self.assertEqual(got, {"shutdown-unattributed"}, rec.get("server_log_tail"))
        # The real graceful path is attributed.
        rec, got = self.smoke()
        self.assertEqual(got, set(), rec.get("server_log_tail"))
        self.assertTrue(rec["shutdown_attributed"])

    def test_direct_smoke_executes_a_sealed_memfd_copy(self) -> None:
        """R3 P1-9: even without a caller-staged FD the server bytes run from a sealed memfd."""
        with mock.patch.object(qa, "stage_sealed_memfd", wraps=qa.stage_sealed_memfd) as staged, \
                mock.patch.object(qa, "_spawn", wraps=qa._spawn) as spawn:
            rec, got = self.smoke()
        self.assertEqual(got, set(), rec.get("server_log_tail"))
        self.assertEqual(staged.call_count, 1)
        self.assertEqual(staged.call_args.args[1], self.server.read_bytes())
        self.assertIsNotNone(spawn.call_args.kwargs["exec_fd"])

    def test_malformed_mountinfo_never_reaches_deletion(self) -> None:
        """R3 P0-2: ANY malformed / truncated mountinfo record fails closed with zero unlinks."""
        with tempfile.TemporaryDirectory(prefix="rk-qualify-test-") as td:
            bad = pathlib.Path(td) / "mountinfo"
            good = pathlib.Path("/proc/self/mountinfo").read_bytes()
            for label, data in (("truncated", good[:-1]), ("garbage", good + b"36 25 0:32 / relative rw - tmpfs t rw\n")):
                with self.subTest(label=label):
                    bad.write_bytes(data)
                    try:
                        with mock.patch.object(qa, "MOUNTINFO_PATH", bad), \
                                mock.patch.object(qa, "safe_remove_tree", wraps=qa.safe_remove_tree) as remover:
                            rec, fails = self.smoke_raw()
                        self.assertEqual({f.code for f in fails}, {"mount-inspection-failed", "cleanup-refused"})
                        remover.assert_not_called()
                        preserved = list(self.work.iterdir())
                        self.assertEqual([str(p) for p in preserved], [rec["run_dir"]])
                        self.assertTrue((preserved[0] / "server.log").exists())
                    finally:
                        self.purge_work()

    def test_cleanup_failure_turns_smoke_into_fail(self) -> None:
        real_remove = qa.safe_remove_tree

        def failing_remove(pinned):
            if pinned.path.parent == self.work and pinned.name.startswith(qa.RUN_DIR_PREFIX):
                return ["simulated: Device or resource busy"]
            return real_remove(pinned)

        try:
            with mock.patch.object(qa, "safe_remove_tree", side_effect=failing_remove):
                rec, fails = self.smoke_raw()
            self.assertEqual({f.code for f in fails}, {"cleanup-failed"})
            self.assertEqual(rec["status"], "fail")
            # Propagating through qualify() MUST yield verdict=FAIL and counts_for_gate=False.
            with tempfile.TemporaryDirectory() as td:
                bdir = make_artifact(pathlib.Path(td))
                rep = qa.qualify(
                    opts(bdir, smoke=True),
                    runner=version_runner(),
                    smoke_runner=lambda *a, **k: (rec, fails),
                )
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertFalse(rep["counts_for_gate"])
        finally:
            self.purge_work()

    def test_tls_dir_pinned_private_before_server_launch(self) -> None:
        real_spawn = qa._spawn
        seen: list[tuple[bool, int]] = []

        def spy(cmd, **kw):
            run_dir = pathlib.Path(cmd[cmd.index("--kubeconfig") + 1]).parent
            st = os.lstat(run_dir / "tls")
            seen.append((stat.S_ISDIR(st.st_mode), stat.S_IMODE(st.st_mode)))
            return real_spawn(cmd, **kw)

        with mock.patch.object(qa, "_spawn", side_effect=spy):
            rec, got = self.smoke()
        self.assertEqual(got, set(), rec.get("server_log_tail"))
        self.assertEqual(seen, [(True, 0o700)])

    def test_smoke_teardown_never_signals_unrelated_process_in_run_dir(self) -> None:
        real_pin = qa._pin_new_dir
        unrelated: list[subprocess.Popen] = []

        def pin(parent, prefix):
            pd = real_pin(parent, prefix)
            if prefix == qa.RUN_DIR_PREFIX:
                unrelated.append(subprocess.Popen(
                    ["sleep", "30"], cwd=pd.path, start_new_session=True, env={"PATH": "/usr/bin:/bin"},
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                ))
            return pd

        try:
            with mock.patch.object(qa, "_pin_new_dir", side_effect=pin):
                _, got = self.smoke({"FAKE_SPAWN_ORPHAN": "1"})
            self.assertEqual(got, {"leaked-child-processes"})
            self.assertEqual(len(unrelated), 1)
            self.assertTrue(_pid_alive(unrelated[0].pid), "teardown killed an unrelated process by cwd match")
        finally:
            for p in unrelated:
                p.kill()
                p.wait()

    def test_requested_wakeup_limit_fails_closed_without_valid_samples(self) -> None:
        # [{1: 5, 2: 3}, {1: 9}]: R3 P1-12 -- thread 2 exited inside the window.
        for samples in ([None, {1: 5}], [{1: 5}, None], [{1: 9}, {1: 5}], [{1: 5, 2: 3}, {1: 9}]):
            with self.subTest(samples=samples):
                it = iter(samples)
                with mock.patch.object(qa, "sample_ctxt_switches", side_effect=lambda *_a, **_k: next(it)):
                    rec, got = self.smoke(max_idle_wakeups_per_s=1000.0)
                self.assertEqual(got, {"idle-wakeups-unmeasurable"})
                self.assertNotIn("wakeups_per_s", rec["idle"])
        with mock.patch.object(qa, "sample_ctxt_switches", return_value=None):
            rec, got = self.smoke()
        self.assertEqual(got, set())
        self.assertIn("wakeups_unmeasurable", rec["idle"])

    def test_null_list_item_fails_and_overwrites_stale_pass_report(self) -> None:
        rec, got = self.smoke({"FAKE_LIST_NULL_ITEM": "1"})
        self.assertEqual(got, {"crud-list"})
        self.assertEqual(rec["status"], "fail")
        with tempfile.TemporaryDirectory(prefix="rk-qualify-test-") as td:
            root = pathlib.Path(td)
            bin_dir = make_artifact(root)
            out = root / "report.json"
            out.write_text(json.dumps({"verdict": "PASS", "counts_for_gate": True}))

            def live_smoke(server_bin, budgets, work_root, **kw):
                return qa.run_smoke(self.server, self.budgets(), work_root,
                                    extra_env={"FAKE_TLS_DIR": str(self.tls), "FAKE_LIST_NULL_ITEM": "1"},
                                    global_tmp_roots=[self.global_tmp])

            rc = qa.main(["--bin-dir", str(bin_dir), "--work-dir", str(root / "work"), "--report-out", str(out)],
                         runner=version_runner(), smoke_runner=live_smoke)
            rep = json.loads(out.read_text())
            self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))
            self.assertIn("crud-list", report_codes(rep))

    def test_sigint_during_teardown_is_deferred_until_cleanup_completes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-qualify-test-") as td:
            pid_file = pathlib.Path(td) / "server.pid"
            real_inspect = qa._inspect_mounts

            def signal_then_inspect(pinned):
                os.kill(os.getpid(), signal.SIGINT)
                time.sleep(0.05)
                return real_inspect(pinned)

            with mock.patch.object(qa, "_inspect_mounts", side_effect=signal_then_inspect):
                with self.assertRaises(KeyboardInterrupt):
                    self.smoke_raw({"FAKE_PID_FILE": str(pid_file)})
            self.assertEqual(list(self.work.iterdir()), [], "teardown must finish before the signal is honoured")
            self.assertFalse(_pid_alive(int(pid_file.read_text())))

    def test_cancellation_signals_never_orphan_server_or_version_probe(self) -> None:
        for mode in ("smoke", "version"):
            for sig in (signal.SIGTERM, signal.SIGINT):
                with self.subTest(mode=mode, sig=sig), tempfile.TemporaryDirectory(prefix="rk-qualify-test-") as td:
                    root = pathlib.Path(td)
                    driver = root / "driver.py"
                    driver.write_text(_CANCEL_DRIVER)
                    work, priv_tmp = root / "work", root / "tmp"
                    priv_tmp.mkdir()
                    pid_file = root / "target.pid"
                    proc = subprocess.Popen(
                        [sys.executable, str(driver), str(HERE), mode, str(self.server), str(work), str(self.tls),
                         str(pid_file), str(self.global_tmp)],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                        env={**os.environ, "TMPDIR": str(priv_tmp), "PYTHONDONTWRITEBYTECODE": "1"},
                    )
                    try:
                        _wait_for_file(pid_file)
                        target = int(pid_file.read_text())
                        time.sleep(0.2)
                        proc.send_signal(sig)
                        out, err = proc.communicate(timeout=60)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                            proc.communicate()
                    self.assertEqual(proc.returncode, 3, out + err)
                    self.assertEqual(json.loads(out.strip().splitlines()[-1]), {"cancelled": int(sig)})
                    self.assertFalse(_pid_alive(target), f"{mode} target {target} orphaned by {sig!r}")
                    self.assertEqual(list(priv_tmp.iterdir()), [])
                    if work.exists():
                        self.assertEqual(list(work.iterdir()), [])

    def test_find_submounts_parses_raw_bytes_and_octal_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "rk-qualify-run"
            root.mkdir()
            real_root = os.path.realpath(root)
            mounts_file = pathlib.Path(td) / "mounts"
            # Include non-UTF-8 bytes in an unrelated line and octal \040 space escape under run_dir.
            mounts_file.write_bytes(
                b"36 25 0:32 / /unrelated/\xff\xfe rw,relatime shared:5 - tmpfs tmpfs rw\n"
                + b"1430 28 0:5 net:[4026531833] /run/netns/x rw shared:939 - nsfs nsfs rw\n"
                + b"37 36 0:33 / " + os.fsencode(real_root) + b"/pod\\040vol rw master:2 - tmpfs tmpfs rw,size=4k\n"
            )
            hits = qa._find_submounts(root, mounts_path=mounts_file)
            self.assertEqual(hits, [f"{real_root}/pod vol"])

    def test_leaked_mount_or_unreadable_mount_table_never_reaches_deletion(self) -> None:
        for patch_kw, code in (
            ({"return_value": ["/var/tmp/rk-qualify-fake/pod"]}, "leaked-mounts"),
            ({"side_effect": qa.MountInspectionError(errno.EIO, "simulated unreadable /proc/self/mounts")},
             "mount-inspection-failed"),
        ):
            with self.subTest(code=code):
                try:
                    with mock.patch.object(qa, "_find_submounts", **patch_kw), \
                            mock.patch.object(qa, "safe_remove_tree", wraps=qa.safe_remove_tree) as remover:
                        rec, fails = self.smoke_raw()
                    got = {f.code for f in fails}
                    self.assertEqual(got, {code, "cleanup-refused"})
                    self.assertEqual(rec["status"], "fail")
                    remover.assert_not_called()
                    preserved = list(self.work.iterdir())
                    self.assertEqual([str(p) for p in preserved], [rec["run_dir"]])
                    self.assertTrue((preserved[0] / "server.log").exists(), "run dir must be preserved intact")
                finally:
                    self.purge_work()


# ---------------------------------------------------------------------------
# Astra R2 regressions (P0-1 .. P1-12)
# ---------------------------------------------------------------------------


class R2ElfEntryTests(TmpCase):
    """P1-8: e_entry must fall inside an executable, file-backed PT_LOAD."""

    def test_entry_outside_executable_load_rejected(self) -> None:
        self.assertEqual(codes(qa.check_elf_hardening(qa.parse_elf(build_elf(entry=0x10_0000)))), {"bad-entry"})
        # Entry inside a PT_LOAD that lacks PF_X.
        self.assertEqual(codes(qa.check_elf_hardening(qa.parse_elf(build_elf(load_flags=4)))), {"bad-entry"})

    def test_entry_bounds_and_filesz(self) -> None:
        def info(entry: int, flags: int = qa.PF_X | 4, filesz: int = 0x100, memsz: int = 0x200,
                 offset: int = 0, file_size: int = 0x4000) -> qa.ElfInfo:
            return qa.ElfInfo(elf_class=2, elf_data=1, e_type=qa.ET_DYN, machine=62, entry=entry, file_size=file_size,
                              segments=[(qa.PT_LOAD, flags, offset, 0x1000, filesz, memsz)])
        self.assertTrue(info(0x1000).entry_in_exec_load)
        self.assertTrue(info(0x10FF).entry_in_exec_load)  # last file-backed byte
        # R3 P1-11: the zero-filled p_memsz tail [p_vaddr + p_filesz, p_vaddr + p_memsz) has no instruction byte.
        self.assertFalse(info(0x1100).entry_in_exec_load)
        self.assertFalse(info(0x11FF).entry_in_exec_load)
        self.assertFalse(info(0x1200).entry_in_exec_load)  # == p_vaddr + p_memsz
        self.assertFalse(info(0x0FFF).entry_in_exec_load)
        self.assertFalse(info(0x1000, filesz=0).entry_in_exec_load)
        self.assertFalse(info(0x1000, flags=4).entry_in_exec_load)
        # R3 P1-11: the entry's file offset must be a real byte of the file.
        self.assertTrue(info(0x1010, offset=0x3000, file_size=0x3011).entry_in_exec_load)
        self.assertFalse(info(0x1010, offset=0x3000, file_size=0x3010).entry_in_exec_load)
        self.assertFalse(info(0x1000, offset=0x8000).entry_in_exec_load)

    def test_unloadable_runtime_helper_fails_qualification(self) -> None:
        bin_dir = make_artifact(self.tmp, overrides={"rustkube-anchor": build_elf(entry=0x10_0000)})
        rep = qa.qualify(opts(bin_dir, readelf="off"), runner=version_runner())
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn(("bad-entry", "rustkube-anchor"), {(f["code"], f["binary"]) for f in rep["failures"]})

    @unittest.skipUnless(READELF, "readelf not installed")
    def test_readelf_agrees_on_entry(self) -> None:
        p = self.tmp / "bad_entry"
        p.write_bytes(build_elf(entry=0x10_0000))
        info = qa.parse_elf(p.read_bytes())
        self.assertEqual(info.entry, 0x10_0000)
        self.assertEqual(qa.readelf_crosscheck(p, info, READELF), [])
        for cand in (sys.executable, "/bin/sh", "/usr/bin/env"):
            real = pathlib.Path(os.path.realpath(cand))
            if real.is_file():
                self.assertTrue(qa.parse_elf(real.read_bytes()).entry_in_exec_load, str(real))


class R2WakeupTests(TmpCase):
    """P1-9: a requested wakeup limit needs valid, readable, non-negative samples."""

    OK = "voluntary_ctxt_switches:\t5\nnonvoluntary_ctxt_switches:\t2\n"

    def task(self, root: pathlib.Path, pid: int, tid: int, text: str | None) -> None:
        d = root / str(pid) / "task" / str(tid)
        d.mkdir(parents=True)
        if text is None:
            (d / "status").mkdir()  # unreadable as a file
        else:
            (d / "status").write_text(text)

    def test_samples_fail_closed(self) -> None:
        root = self.tmp / "proc"
        self.task(root, 10, 10, self.OK)
        self.task(root, 10, 11, self.OK)
        self.assertEqual(qa.sample_ctxt_switches(10, root), {10: 7, 11: 7})
        self.assertIsNone(qa.sample_ctxt_switches(99, root))  # missing task dir
        self.task(root, 20, 20, "voluntary_ctxt_switches:\t5\n")  # counter missing -> not 0
        self.assertIsNone(qa.sample_ctxt_switches(20, root))
        (root / "30" / "task").mkdir(parents=True)  # empty
        self.assertIsNone(qa.sample_ctxt_switches(30, root))
        self.task(root, 40, 40, None)  # unreadable status
        self.assertIsNone(qa.sample_ctxt_switches(40, root))

    def test_delta_requires_valid_non_negative_samples(self) -> None:
        self.assertEqual(qa.wakeup_delta({1: 5}, {1: 9, 2: 3}), (7, None))
        for a, b in ((None, {1: 1}), ({1: 1}, None), ({}, {1: 1}), ({1: 1}, {})):
            d, why = qa.wakeup_delta(a, b)
            self.assertIsNone(d)
            self.assertTrue(why)
        d, why = qa.wakeup_delta({1: 9}, {1: 5})
        self.assertIsNone(d)
        self.assertIn("negative", why)
        # R3 P1-12: a thread that exited inside the window took its switches with it.
        d, why = qa.wakeup_delta({1: 5, 2: 3}, {1: 9})
        self.assertIsNone(d)
        self.assertIn("exited", why)


class R2OwnershipTests(TmpCase):
    """P0-2: teardown never signals processes it does not provably own."""

    def test_unrelated_process_with_cwd_in_run_dir_is_never_signaled(self) -> None:
        run_dir = self.tmp / "run"
        run_dir.mkdir()
        env = {"PATH": "/usr/bin:/bin"}
        unrelated = subprocess.Popen(["sleep", "30"], cwd=run_dir, start_new_session=True, env=env)
        token = "f" * 24
        leader = subprocess.Popen(["sleep", "30"], cwd=run_dir, start_new_session=True,
                                  env={**env, "RK_QUALIFY_RUN_ID": token})
        try:
            owned = qa._find_owned(leader.pid, run_token=token)
            self.assertIn(leader.pid, owned)
            self.assertNotIn(unrelated.pid, owned)
            with mock.patch.object(qa.os, "killpg", wraps=os.killpg) as killpg, \
                    mock.patch.object(qa, "_send_signal", wraps=qa._send_signal) as send:
                left = qa._kill_owned(leader, pidfd=qa._pidfd_open(leader.pid), run_token=token, tracked=None)
            self.assertEqual(left, {})
            self.assertTrue(_pid_alive(unrelated.pid), "unrelated process was killed")
            self.assertNotIn(unrelated.pid, [c.args[0] for c in killpg.call_args_list])
            self.assertNotIn(unrelated.pid, [c.args[0] for c in send.call_args_list])
            self.assertFalse(_pid_alive(leader.pid))
        finally:
            unrelated.kill()
            unrelated.wait()
            leader.kill()
            leader.wait()


class R2CleanupTests(TmpCase):
    """P0-1: fail closed on mount inspection; FD-relative, mount-aware, symlink-safe removal."""

    def test_unreadable_or_malformed_mount_table_raises(self) -> None:
        with self.assertRaises(qa.MountInspectionError):
            qa._find_submounts(self.tmp, mounts_path=self.tmp / "nope")
        empty = self.tmp / "empty"
        empty.write_bytes(b"")
        with self.assertRaises(qa.MountInspectionError):
            qa._find_submounts(self.tmp, mounts_path=empty)
        bad = self.tmp / "bad"
        bad.write_bytes(b"garbage\n")
        with self.assertRaises(qa.MountInspectionError):
            qa._find_submounts(self.tmp, mounts_path=bad)

    def test_cleanup_refuses_on_mount_or_inspection_failure(self) -> None:
        for patch_kw, want in (
            ({"return_value": ["/x/pod"]}, "leaked-mounts"),
            ({"side_effect": qa.MountInspectionError(errno.EIO, "boom")}, "mount-inspection-failed"),
        ):
            with self.subTest(want=want):
                pinned = qa._pin_new_dir(self.tmp, qa.RUN_DIR_PREFIX)
                (pinned.path / "canary").write_text("keep")
                with mock.patch.object(qa, "_find_submounts", **patch_kw), \
                        mock.patch.object(qa, "safe_remove_tree") as remover:
                    code, _details = qa.cleanup_pinned_dir(pinned)
                remover.assert_not_called()
                self.assertEqual(code, want)
                self.assertEqual((pinned.path / "canary").read_text(), "keep")
                pinned.close()

    def test_safe_remove_tree_never_follows_symlinks_or_crosses_mounts(self) -> None:
        victim = self.tmp / "victim"
        victim.mkdir()
        (victim / "canary").write_text("keep")
        pinned = qa._pin_new_dir(self.tmp, qa.RUN_DIR_PREFIX)
        (pinned.path / "link").symlink_to(victim)
        (pinned.path / "filelink").symlink_to(victim / "canary")
        (pinned.path / "sub").mkdir()
        (pinned.path / "sub" / "f").write_text("x")
        (pinned.path / "mnt").mkdir()
        (pinned.path / "mnt" / "data").write_text("on another mount")
        real = qa._fd_mnt_id

        def fake_mnt(fd: int):
            try:
                target = os.readlink(f"/proc/self/fd/{fd}")
            except OSError:
                return real(fd)
            return 999_999 if target.endswith("/mnt") else real(fd)

        with mock.patch.object(qa, "_fd_mnt_id", side_effect=fake_mnt):
            errs = qa.safe_remove_tree(pinned)
        self.assertTrue(any("mount" in e for e in errs), errs)
        self.assertEqual((victim / "canary").read_text(), "keep")
        self.assertTrue((pinned.path / "mnt" / "data").exists(), "must not descend into another mount")
        self.assertFalse((pinned.path / "sub").exists())
        self.assertFalse(os.path.lexists(pinned.path / "link"))
        self.assertTrue(pinned.path.exists())
        pinned.close()

    def test_safe_remove_tree_refuses_swapped_run_dir(self) -> None:
        pinned = qa._pin_new_dir(self.tmp, qa.RUN_DIR_PREFIX)
        (pinned.path / "f").write_text("x")
        moved = self.tmp / "moved"
        os.rename(pinned.path, moved)
        victim = self.tmp / "victim2"
        victim.mkdir()
        (victim / "canary").write_text("keep")
        pinned.path.symlink_to(victim)
        errs = qa.safe_remove_tree(pinned)
        self.assertTrue(errs)
        self.assertEqual((victim / "canary").read_text(), "keep")
        self.assertTrue(pinned.path.is_symlink())
        self.assertFalse((moved / "f").exists(), "contents are removed only through the pinned FD")
        pinned.close()


class R2TlsTests(TmpCase):
    """P1-4: TLS credentials never escape the private, pinned directory."""

    def kubeconfig(self) -> pathlib.Path:
        def b64(b: bytes) -> str:
            return base64.b64encode(b).decode()

        kc = self.tmp / "kc"
        kc.write_text(
            "    server: https://127.0.0.1:12345\n"
            f"    certificate-authority-data: {b64(b'CA')}\n"
            f"    client-certificate-data: {b64(b'CRT')}\n"
            f"    client-key-data: {b64(b'KEY')}\n"
        )
        return kc

    def test_symlinked_or_non_private_tls_dir_refused(self) -> None:
        outside = self.tmp / "outside"
        outside.mkdir()
        tls = self.tmp / "tls"
        tls.symlink_to(outside)
        with self.assertRaises(OSError):
            qa.extract_kubeconfig_tls(self.kubeconfig(), tls)
        self.assertEqual(list(outside.iterdir()), [])
        open_tls = self.tmp / "tls-open"
        open_tls.mkdir()
        os.chmod(open_tls, 0o755)
        with self.assertRaises(OSError):
            qa.extract_kubeconfig_tls(self.kubeconfig(), open_tls)
        self.assertEqual(list(open_tls.iterdir()), [])

    def test_hardlink_and_symlink_leaves_never_written_through(self) -> None:
        victim = self.tmp / "victim.txt"
        victim.write_text("VICTIM")
        tls = self.tmp / "tls"
        tls.mkdir()
        os.chmod(tls, 0o700)
        os.link(victim, tls / "ca.crt")
        (tls / "client.key").symlink_to(victim)
        qa.extract_kubeconfig_tls(self.kubeconfig(), tls)
        self.assertEqual(victim.read_text(), "VICTIM")
        self.assertEqual((tls / "ca.crt").read_bytes(), b"CA")
        self.assertNotEqual(os.stat(tls / "ca.crt").st_ino, os.stat(victim).st_ino)
        self.assertFalse((tls / "client.key").is_symlink())
        self.assertEqual((tls / "client.key").read_bytes(), b"KEY")
        self.assertEqual(stat.S_IMODE(os.stat(tls / "client.key").st_mode), 0o600)

    def test_pinned_tls_fd_survives_path_swap(self) -> None:
        pinned = qa._pin_new_dir(self.tmp, qa.RUN_DIR_PREFIX)
        tls_fd = qa._make_private_subdir(pinned.fd, "tls")
        try:
            outside = self.tmp / "outside"
            outside.mkdir()
            os.rename(pinned.path / "tls", pinned.path / "tls.moved")
            (pinned.path / "tls").symlink_to(outside)
            out = qa.extract_kubeconfig_tls(self.kubeconfig(), pinned.path / "tls", tls_fd=tls_fd)
            self.assertEqual(list(outside.iterdir()), [])
            self.assertEqual((pinned.path / "tls.moved" / "ca.crt").read_bytes(), b"CA")
            self.assertEqual(pathlib.Path(out["ca.crt"]).read_bytes(), b"CA")
        finally:
            os.close(tls_fd)
            qa.safe_remove_tree(pinned)
            pinned.close()


class R2StagedIntegrityTests(TmpCase):
    """P1-5: the digest identifies the exact executed bytes (server, helpers, companions)."""

    def test_staged_binary_tampering_detected(self) -> None:
        bin_dir = make_artifact(self.tmp)
        ran: list[str] = []
        staged: dict[str, qa.StagedFile] = {}
        real_stage = qa._stage_sealed_copy

        def spy(name: str, data: bytes) -> qa.StagedFile:
            staged[name] = real_stage(name, data)
            return staged[name]

        def hijack(name: str) -> None:
            # The sealed bytes cannot be changed, so swap the pinned FD itself to a different inode.
            evil_fd, _ = qa.stage_sealed_memfd("evil", build_elf() + b"EVIL")
            os.dup2(evil_fd, staged[name].fd)
            os.close(evil_fd)

        def runner(cmd: list[str], timeout: float, exec_fd: int | None = None):
            p = pathlib.Path(cmd[0])
            ran.append(p.name)
            if p.name == "rustkube":
                # R3 P1-9: kernel-enforced immutability -- even a fresh O_RDWR handle cannot write.
                wfd = os.open(f"/proc/self/fd/{exec_fd}", os.O_RDWR)
                try:
                    with self.assertRaises(PermissionError):
                        os.pwrite(wfd, b"EVIL", 0)
                    with self.assertRaises(PermissionError):
                        os.ftruncate(wfd, 1)
                finally:
                    os.close(wfd)
                hijack("rustkube-server-single")  # executed later
                hijack("rustkube-rt")  # runtime helper, never executed
                return 0, "rustkube 0.0.1\n", ""
            return 0, f"rustkube-server-single 0.0.1 (kubernetes {qa.EXPECTED_KUBE_VERSION})\n", ""

        smoke_calls: list[object] = []
        with mock.patch.object(qa, "_stage_sealed_copy", side_effect=spy):
            rep = qa.qualify(opts(bin_dir, smoke=True), runner=runner,
                             smoke_runner=lambda *a, **k: (smoke_calls.append(a) or ({"status": "pass"}, [])))
        self.assertEqual(rep["verdict"], "FAIL")
        got = {(f["gate"], f["code"], f["binary"]) for f in rep["failures"]}
        self.assertIn(("version", "staged-artifact-changed", "rustkube-server-single"), got)
        self.assertIn(("integrity", "staged-artifact-changed", "rustkube-rt"), got)
        self.assertEqual(ran, ["rustkube"], "tampered server bytes must never be executed")
        self.assertEqual(smoke_calls, [])

    def test_companion_and_helper_source_drift_detected(self) -> None:
        bin_dir = make_artifact(self.tmp)
        comp = bin_dir / "companion.txt"
        comp.write_bytes(b"companion-v1\n")
        digs = {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}
        digs["companion.txt"] = qa.sha256_file(comp)
        (bin_dir / "SHA256SUMS").write_text(qa.render_manifest(digs))
        base = version_runner()

        def runner(cmd: list[str], timeout: float):
            if pathlib.Path(cmd[0]).name == "rustkube":
                with open(comp, "ab") as f:
                    f.write(b"tampered\n")
                with open(bin_dir / "rustkube-launch", "ab") as f:
                    f.write(b"tampered")
            return base(cmd, timeout)

        rep = qa.qualify(opts(bin_dir), runner=runner)
        got = {(f["gate"], f["code"], f["binary"]) for f in rep["failures"]}
        self.assertIn(("integrity", "artifact-changed", "companion.txt"), got)
        self.assertIn(("integrity", "artifact-changed", "rustkube-launch"), got)
        self.assertEqual(rep["verdict"], "FAIL")

    def test_default_runner_executes_the_pinned_fd_not_the_path(self) -> None:
        script = self.tmp / "probe"
        script.write_text("#!/bin/sh\necho pinned-bytes\n")
        script.chmod(0o755)
        fd = os.open(script, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            evil = self.tmp / "probe.evil"
            evil.write_text("#!/bin/sh\necho swapped-bytes\n")
            evil.chmod(0o755)
            os.replace(evil, script)
            rc, out, _err = qa.default_runner([str(script)], 10.0, exec_fd=fd)
        finally:
            os.close(fd)
        self.assertEqual((rc, out.strip()), (0, "pinned-bytes"))


class R2TarballTests(TmpCase):
    """P1-6: strict tarball extraction."""

    def extract(self, data: bytes) -> tuple[qa.PinnedDir, tuple[str, list[str]]]:
        pinned = qa._pin_new_dir(self.tmp, "rk-qualify-tar-")
        self.addCleanup(pinned.close)
        return pinned, qa.extract_tarball_safely(data, pinned)

    def test_valid_layouts_extract(self) -> None:
        flat = tar_bytes([tar_member("a", data=b"A"), tar_member("b", data=b"B", mode=0o644)], compression="")
        pinned, (root, names) = self.extract(flat)
        self.assertEqual((root, names), ("", ["a", "b"]))
        self.assertEqual(stat.S_IMODE(os.stat(pinned.path / "a").st_mode), 0o500)
        self.assertEqual(stat.S_IMODE(os.stat(pinned.path / "b").st_mode), 0o400)
        nested = tar_bytes([tar_member("./top", type=tarfile.DIRTYPE), tar_member("./top/a", data=b"A")])
        pinned2, (root2, names2) = self.extract(nested)
        self.assertEqual((root2, names2), ("top", ["a"]))
        self.assertEqual((pinned2.path / "top" / "a").read_bytes(), b"A")

    def test_unsafe_members_rejected_before_anything_is_written(self) -> None:
        cases = {
            "tarball-path-traversal": [tar_member("../evil", data=b"x")],
            "tarball-absolute-path": [tar_member("/tmp/rk-qualify-evil", data=b"x")],
            "tarball-link": [tar_member("a", data=b"x"), tar_member("ln", type=tarfile.SYMTYPE, linkname="/etc/passwd")],
            "tarball-special-file": [tar_member("dev", type=tarfile.CHRTYPE)],
            "tarball-duplicate-entry": [tar_member("a", data=b"1"), tar_member("./a", data=b"2")],
            "tarball-layout": [tar_member("top/sub/x", data=b"x")],
        }
        cases_extra = [
            ("tarball-path-traversal", [tar_member("top/../../evil", data=b"x")]),
            ("tarball-link", [tar_member("a", data=b"x"), tar_member("hl", type=tarfile.LNKTYPE, linkname="a")]),
            ("tarball-special-file", [tar_member("fifo", type=tarfile.FIFOTYPE)]),
            ("tarball-layout", [tar_member("t1/a", data=b"x"), tar_member("t2/b", data=b"y")]),
        ]
        for code, members in list(cases.items()) + cases_extra:
            with self.subTest(code=code, names=[m.name for m, _ in members]):
                pinned = qa._pin_new_dir(self.tmp, "rk-qualify-tar-")
                try:
                    with self.assertRaises(qa.TarballError) as cm:
                        qa.extract_tarball_safely(tar_bytes(members), pinned)
                    self.assertEqual(cm.exception.code, code)
                    self.assertEqual(os.listdir(pinned.path), [])
                finally:
                    pinned.close()
        self.assertFalse((self.tmp.parent / "evil").exists())
        with self.assertRaises(qa.TarballError) as cm:
            self.extract(b"definitely not a tarball")
        self.assertEqual(cm.exception.code, "tarball-invalid")

    def test_tar_slip_tarball_fails_qualification_without_execution(self) -> None:
        bin_dir = make_artifact(self.tmp)
        members = [tar_member(p.name, data=p.read_bytes()) for p in sorted(bin_dir.iterdir())]
        members.append(tar_member("../../rk-qualify-slip", data=b"x"))
        tb = self.tmp / "evil.tar.gz"
        tb.write_bytes(tar_bytes(members))
        run = version_runner()
        rep = qa.qualify(qa.Options(tarball=tb, smoke=False, expect_version="0.0.1"), runner=run)
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn("tarball-path-traversal", report_codes(rep))
        self.assertEqual(run.calls, [])
        self.assertFalse((self.tmp.parent / "rk-qualify-slip").exists())


class R2SbomTests(TmpCase):
    """P1-6: the SBOM must declare the exact SHA-256 of every qualified binary."""

    DIGS = {"rustkube": "a" * 64, "rustkube-rt": "b" * 64}

    def test_spdx_and_cyclonedx_accepted(self) -> None:
        self.assertEqual(qa.verify_sbom(spdx_sbom(self.DIGS), self.DIGS), ("spdx", []))
        cdx = {
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"name": "rustkube", "hashes": [{"alg": "SHA-256", "content": "A" * 64}]}},
            "components": [{"name": "bundle", "components": [
                {"name": "rustkube-rt", "hashes": [{"alg": "SHA-256", "content": "b" * 64}]}]}],
        }
        self.assertEqual(qa.verify_sbom(cdx, self.DIGS), ("cyclonedx", []))

    def test_mismatch_missing_and_malformed_rejected(self) -> None:
        bad = spdx_sbom({**self.DIGS, "rustkube": "c" * 64})
        self.assertEqual(codes([(c, d) for c, d, _ in qa.verify_sbom(bad, self.DIGS)[1]]), {"sbom-digest-mismatch"})
        missing = spdx_sbom({"rustkube": "a" * 64})
        self.assertEqual(codes([(c, d) for c, d, _ in qa.verify_sbom(missing, self.DIGS)[1]]), {"sbom-missing-binary"})
        doubled = spdx_sbom(self.DIGS)
        doubled["files"].append({"fileName": "rustkube", "checksums": [{"algorithm": "SHA256", "checksumValue": "d" * 64}]})
        self.assertEqual(codes([(c, d) for c, d, _ in qa.verify_sbom(doubled, self.DIGS)[1]]), {"sbom-digest-mismatch"})
        for junk in ([], {"spdxVersion": "SPDX-2.3", "files": {}}, {"spdxVersion": "SPDX-2.3", "files": [None]},
                     {"bomFormat": "CycloneDX", "components": [None]}, {"something": "else"}):
            with self.subTest(junk=junk):
                with self.assertRaises(ValueError):
                    qa.verify_sbom(junk, self.DIGS)

    def test_sbom_mismatch_fails_pipeline_and_aborts_execution(self) -> None:
        bin_dir = make_artifact(self.tmp)
        digs = {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}
        sb = self.tmp / "sbom.json"
        sb.write_text(json.dumps(spdx_sbom({**digs, "rustkube-server-single": "0" * 64})))
        run = version_runner()
        rep = qa.qualify(opts(bin_dir, sbom=sb), runner=run)
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn(("sbom-digest-mismatch", "rustkube-server-single"), {(f["code"], f["binary"]) for f in rep["failures"]})
        self.assertEqual(run.calls, [])


class SbomCommitBindingTests(TmpCase):
    """F-086: with --rc the SBOM must declare exactly the RC commit (rustkube:commit)."""

    COMMIT = "c" * 40

    def cdx(self, digs: dict[str, str], commits: list[str]) -> dict:
        return {"bomFormat": "CycloneDX",
                "metadata": {"properties": [{"name": qa.SBOM_COMMIT_PROPERTY, "value": c} for c in commits]},
                "components": [{"name": n, "hashes": [{"alg": "SHA-256", "content": d}]} for n, d in digs.items()]}

    def run_rc(self, commits: list[str] | None, spdx_comment: str | None = None) -> dict:
        bin_dir = make_artifact(pathlib.Path(tempfile.mkdtemp(dir=self.tmp)))
        digs = {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}
        doc = self.cdx(digs, commits or []) if spdx_comment is None else {
            **spdx_sbom(digs), "creationInfo": {"comment": spdx_comment}}
        sb = bin_dir.parent / "sbom.json"
        sb.write_text(json.dumps(doc))
        hook = types.SimpleNamespace(verify_rc=lambda *_a: {
            "rc_id": "rc9", "commit": self.COMMIT, "branch": "t3/x", "profile": "release",
            "manifest_sha256": "e" * 64, "verified_binaries": sorted(digs)})
        (bin_dir.parent / "manifest.json").write_text("{}")  # split RC: no multicall_aliases
        with mock.patch.object(qa, "_load_rc_hook", return_value=hook):
            return qa.qualify(opts(bin_dir, sbom=sb, rc=bin_dir.parent / "manifest.json"), runner=version_runner())

    def test_declared_commits_parsed_from_both_formats(self) -> None:
        self.assertEqual(qa.sbom_declared_commits(self.cdx({}, ["b" * 40, "a" * 40, "a" * 40])), ["a" * 40, "b" * 40])
        self.assertEqual(qa.sbom_declared_commits({"spdxVersion": "SPDX-2.3",
                                                   "creationInfo": {"comment": f"x rustkube:commit={'d' * 40} y"}}),
                         ["d" * 40])
        for junk in (None, [], {"metadata": {"properties": "x"}}, {"metadata": {"properties": [{"name": 1}]}}):
            self.assertEqual(qa.sbom_declared_commits(junk), [])

    def test_matching_commit_passes(self) -> None:
        rep = self.run_rc([self.COMMIT])
        self.assertEqual(rep["gates"]["sbom"]["status"], "pass", rep["failures"])
        self.assertEqual(rep["gates"]["sbom"]["commits"], [self.COMMIT])
        rep = self.run_rc(None, spdx_comment=f"rustkube:commit={self.COMMIT}")
        self.assertEqual(rep["gates"]["sbom"]["status"], "pass", rep["failures"])

    def test_missing_wrong_or_extra_commit_fails_with_rc(self) -> None:
        for commits in ([], ["d" * 40], [self.COMMIT, "d" * 40]):
            with self.subTest(commits=commits):
                rep = self.run_rc(commits)
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertIn("sbom-commit-mismatch", report_codes(rep))

    def test_without_rc_commit_is_reported_not_enforced(self) -> None:
        bin_dir = make_artifact(self.tmp)
        digs = {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}
        sb = self.tmp / "sbom.json"
        sb.write_text(json.dumps(self.cdx(digs, [])))
        rep = qa.qualify(opts(bin_dir, sbom=sb), runner=version_runner())
        self.assertEqual((rep["gates"]["sbom"]["status"], rep["gates"]["sbom"]["commits"]), ("pass", []))


class R2GateEvidenceTests(TmpCase):
    """P1-6/P1-7: counts_for_gate=True only with ALL digest-bound graph evidence."""

    def pass_smoke(self, server_bin, budgets, work_root, **kw):
        return {"status": "pass"}, []

    def cli(self, args: list[str]) -> tuple[int, dict]:
        out = self.tmp / "report.json"
        rc = qa.main(args + ["--report-out", str(out)], runner=version_runner(), smoke_runner=self.pass_smoke)
        return rc, json.loads(out.read_text())

    def test_directory_only_smoke_never_counts_for_gate(self) -> None:
        bin_dir = make_artifact(self.tmp)
        rc, rep = self.cli(["--bin-dir", str(bin_dir)])
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "PARTIAL-PASS", False))
        self.assertEqual(rep["missing_evidence"], list(qa.REQUIRED_GATE_EVIDENCE))
        self.assertEqual(rep["failures"], [])

    def test_full_digest_bound_evidence_counts_for_gate(self) -> None:
        bin_dir = make_artifact(self.tmp)
        rc, rep = self.cli(release_args(self.tmp, bin_dir))
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (0, "PASS", True), rep["failures"])
        self.assertEqual(rep["artifact_digest"], artifact_digest_of(bin_dir))
        self.assertEqual(rep["gates"]["tarball"]["status"], "pass")
        self.assertEqual(rep["gates"]["sbom"]["status"], "pass")
        self.assertEqual({k: v["status"] for k, v in rep["gates"]["evidence"]["items"].items()},
                         {k: "pass" for k in qa.EVIDENCE_KINDS})

    def test_any_missing_evidence_is_partial(self) -> None:
        bin_dir = make_artifact(self.tmp)
        for kind in qa.EVIDENCE_KINDS:
            if kind in qa.OPTIONAL_EVIDENCE:
                continue
            with self.subTest(kind=kind):
                rc, rep = self.cli(release_args(self.tmp, bin_dir, skip=(kind,)))
                self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "PARTIAL-PASS", False))
                self.assertEqual(rep["missing_evidence"], [kind])

    def test_missing_pgo_still_counts_and_reports_none(self) -> None:
        bin_dir = make_artifact(self.tmp)
        rc, rep = self.cli(release_args(self.tmp, bin_dir, skip=("pgo-provenance",)))
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (0, "PASS", True), rep["failures"])
        self.assertEqual(rep["missing_evidence"], [])
        self.assertEqual(rep["pgo"], "none")
        self.assertNotIn("pgo-provenance", rep["gates"]["evidence"]["items"])
        rc, rep = self.cli(release_args(self.tmp, bin_dir))
        self.assertEqual((rc, rep["verdict"], rep["pgo"]), (0, "PASS", "use"), rep["failures"])

    def test_supplied_invalid_pgo_still_fails(self) -> None:
        bin_dir = make_artifact(self.tmp)
        for over in ({"pgo": "none"}, {"artifact_digest": "0" * 64}, {"profdata_sha256": "xyz"}, {"schema": "v0"}):
            with self.subTest(over=over):
                rc, rep = self.cli(release_args(self.tmp, bin_dir, pgo_provenance=over))
                self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))
                self.assertEqual(rep["pgo"], "unverified")
                self.assertEqual(rep["gates"]["evidence"]["items"]["pgo-provenance"]["status"], "fail")
        junk = self.tmp / "pgo-junk.json"
        junk.write_text("not json")
        args = release_args(self.tmp, bin_dir, skip=("pgo-provenance",)) + ["--pgo-provenance", str(junk)]
        rc, rep = self.cli(args)
        self.assertEqual((rc, rep["verdict"], rep["pgo"]), (1, "FAIL", "unverified"))
        self.assertIn("evidence-invalid", report_codes(rep))

    def test_partial_run_with_full_evidence_is_still_partial(self) -> None:
        bin_dir = make_artifact(self.tmp)
        rc, rep = self.cli(release_args(self.tmp, bin_dir) + ["--no-smoke"])
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "PARTIAL-PASS", False))
        self.assertEqual(rep["missing_evidence"], [])

    def test_unbound_or_failing_evidence_fails(self) -> None:
        bin_dir = make_artifact(self.tmp)
        bad_node = three_node(129.0, wk=6.0, k3s_wk=5.0, bpf_maps_mib=2.5, sched_yield=1)
        cases = [
            ({"chaos": {"artifact_digest": "0" * 64}}, "evidence-digest-mismatch"),
            ({"conformance": {"result": "fail", "failed": 3}}, "evidence-failed"),
            ({"pgo_provenance": {"pgo": "generate"}}, "evidence-invalid"),
            ({"three_node_efficiency": {"nodes": [bad_node] * 3}}, "evidence-budget"),
            ({"three_node_efficiency": {"nodes": [bad_node] * 2}}, "evidence-invalid"),
        ]
        for over, code in cases:
            with self.subTest(code=code, over=over):
                rc, rep = self.cli(release_args(self.tmp, bin_dir, **over))
                self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))
                self.assertIn(code, report_codes(rep))
        budget = qa.verify_evidence("three-node-efficiency", evidence_doc("three-node-efficiency", "d" * 64,
                                    nodes=[bad_node] * 3), "d" * 64)
        # 3 x (BPF, wakeups RK > K3s, sched_yield) per node + ONE cluster-wide PSS-sum violation.
        self.assertEqual(len([c for c, _ in budget if c == "evidence-budget"]), 10)


class R2SigtermAttributionTests(TmpCase):
    """P1-10: a spontaneous exit can never earn the SIGTERM-handling check."""

    def zombie(self) -> subprocess.Popen:
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        deadline = time.monotonic() + 10
        while qa._exit_status_nowait(p) is None and time.monotonic() < deadline:
            time.sleep(0.01)
        return p

    def test_server_exited_before_sigterm_is_not_credited(self) -> None:
        p = self.zombie()
        try:
            os.kill(p.pid, 0)  # kill(2) on the unreaped zombie succeeds: a successful send proves nothing
            ok, why = qa.deliver_sigterm_attributed(p, qa._pidfd_open(p.pid))
            self.assertFalse(ok)
            self.assertIn("exited", why)
        finally:
            p.wait()

    def test_exit_racing_the_liveness_check_is_not_credited(self) -> None:
        p = self.zombie()
        try:
            # Simulate the server exiting right AFTER the liveness check: the stop handshake still catches it.
            pidfd = qa._pidfd_open(p.pid)
            self.addCleanup(os.close, pidfd)
            with mock.patch.object(qa, "_exit_status_nowait", return_value=None):
                ok, why = qa.deliver_sigterm_attributed(p, pidfd)
            self.assertFalse(ok)
            self.assertIn("exited", why)
        finally:
            p.wait()

    def test_esrch_means_already_exited(self) -> None:
        p = subprocess.Popen(["sleep", "30"])
        pidfd = qa._pidfd_open(p.pid)
        self.addCleanup(os.close, pidfd)
        real_send = qa._send_signal

        def esrch_on(target: int):
            def send(pid, pidfd, sig):
                if sig == target:
                    raise ProcessLookupError
                return real_send(pid, pidfd, sig)
            return send

        try:
            # R3 P1-13: ESRCH on the resuming SIGCONT is NOT swallowed (resume unconfirmed).
            for target in (signal.SIGSTOP, signal.SIGTERM, signal.SIGCONT):
                with self.subTest(esrch_on=target):
                    with mock.patch.object(qa, "_send_signal", side_effect=esrch_on(target)):
                        ok, why = qa.deliver_sigterm_attributed(p, pidfd)
                    self.assertFalse(ok)
                    self.assertIn("ESRCH", why)
                    if target == signal.SIGCONT:
                        self.assertIn("SIGCONT", why)
        finally:
            p.kill()
            p.wait()

    def test_running_server_receives_attributed_sigterm(self) -> None:
        code = ("import signal, sys, time\nsignal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\n"
                "print('ready', flush=True)\nwhile True:\n    time.sleep(0.05)\n")
        p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, start_new_session=True)
        pidfd = qa._pidfd_open(p.pid)
        try:
            self.assertEqual(p.stdout.readline().strip(), b"ready")
            ok, why = qa.deliver_sigterm_attributed(p, pidfd)
            self.assertTrue(ok, why)
            self.assertEqual(qa._wait_exit_nowait(p, 10.0), 0)
        finally:
            if pidfd is not None:
                os.close(pidfd)
            p.kill()
            p.wait()
            p.stdout.close()


class R2CancellationTests(TmpCase):
    """P1-3: signals are deferred across spawn + handle registration and teardown."""

    def spawn_then_signal(self, sig: int, children: list[int]):
        real_popen = subprocess.Popen

        def popen(*a, **k):
            p = real_popen(*a, **k)
            children.append(p.pid)
            os.kill(os.getpid(), sig)  # lands inside the spawn -> registration window
            time.sleep(0.05)
            return p

        return popen

    def test_sigterm_between_spawn_and_registration_cannot_orphan_probe(self) -> None:
        children: list[int] = []
        with qa.cancellation_scope(redeliver=False):
            with mock.patch.object(qa.subprocess, "Popen", side_effect=self.spawn_then_signal(signal.SIGTERM, children)):
                with self.assertRaises(qa.QualifyCancelled) as cm:
                    qa.default_runner(["sleep", "30"], 30.0)
            self.assertEqual(cm.exception.signum, signal.SIGTERM)
            self.assertEqual(qa.cancel_pending(), signal.SIGTERM)
        self.assertEqual(len(children), 1)
        self.assertFalse(_pid_alive(children[0]), "probe orphaned by SIGTERM")
        self.assertIs(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)

    def test_library_mode_sigint_is_deferred_and_redelivered_after_teardown(self) -> None:
        children: list[int] = []
        before = signal.getsignal(signal.SIGINT)
        with mock.patch.object(qa.subprocess, "Popen", side_effect=self.spawn_then_signal(signal.SIGINT, children)):
            with self.assertRaises(KeyboardInterrupt):
                qa.default_runner(["sleep", "30"], 30.0)
        self.assertFalse(_pid_alive(children[0]), "probe orphaned by SIGINT")
        self.assertIs(signal.getsignal(signal.SIGINT), before)

    def test_qualify_records_cancellation_as_fail(self) -> None:
        bin_dir = make_artifact(self.tmp)

        def runner(cmd, timeout):
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(0.05)
            return version_runner()(cmd, timeout)

        with qa.cancellation_scope(redeliver=False):
            rep = qa.qualify(opts(bin_dir, smoke=True), runner=runner, smoke_runner=lambda *a, **k: ({}, []))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn("cancelled", report_codes(rep))
        self.assertEqual(rep["cancelled_by_signal"], signal.SIGTERM)


# ---------------------------------------------------------------------------
# Astra R3 regressions (P0-1 .. P1-16)
# ---------------------------------------------------------------------------


def _fake_proc(root: pathlib.Path, pid: int, *, ppid: int, pgrp: int, sid: int, starttime: int = 777,
               state: str = "S", environ: bytes = b"PATH=/usr/bin\x00") -> None:
    d = root / str(pid)
    d.mkdir(parents=True)
    fields = [state, str(ppid), str(pgrp), str(sid)] + ["0"] * 15 + [str(starttime)]
    (d / "stat").write_text(f"{pid} (fake) " + " ".join(fields) + "\n")
    (d / "environ").write_bytes(environ)


class R3TeardownTests(TmpCase):
    """P0-1 / P1-4: pidfd-only signalling, SIGCHLD reset, reaped-leader ids, unknown /proc state."""

    def test_unsignalable_process_is_never_killed_by_numeric_pid(self) -> None:
        token = "a" * 24
        victim = subprocess.Popen(["sleep", "30"], start_new_session=True,
                                  env={"PATH": "/usr/bin:/bin", "RK_QUALIFY_RUN_ID": token})
        try:
            with mock.patch.object(qa.os, "kill", wraps=os.kill) as kill:
                with self.assertRaises(qa.UnsignalableError):
                    qa._send_signal(victim.pid, None, signal.SIGKILL)
                with mock.patch.object(qa, "_pidfd_open", return_value=None):
                    st = qa._read_proc_stat_entry(pathlib.Path("/proc") / str(victim.pid))
                    self.assertFalse(qa._signal_identity(victim.pid, st[4], signal.SIGKILL))
                    left = qa._kill_owned(victim, pidfd=None, run_token=token, tracked=None, rounds=3)
            self.assertIn(victim.pid, left, "an unsignalable owned process is a survivor, never 'cleaned'")
            self.assertEqual([c for c in kill.call_args_list if c.args[0] == victim.pid], [])
            self.assertTrue(_pid_alive(victim.pid), "process was signalled without a verified pidfd")
        finally:
            victim.kill()
            victim.wait()

    def test_inherited_sigchld_ignore_is_reset(self) -> None:
        old = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        try:
            rc, out, _err = qa.default_runner([sys.executable, "-c", "print('ok')"], 10.0)
            self.assertEqual((rc, out.strip()), (0, "ok"))
            self.assertEqual(signal.getsignal(signal.SIGCHLD), signal.SIG_DFL)
            signal.signal(signal.SIGCHLD, signal.SIG_IGN)
            bin_dir = make_artifact(self.tmp)
            qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--expect-version", "0.0.1"], runner=version_runner())
            self.assertEqual(signal.getsignal(signal.SIGCHLD), signal.SIG_DFL, "main() must reset SIGCHLD first")
        finally:
            signal.signal(signal.SIGCHLD, old)

    def test_reaped_leader_ids_are_never_matched_numerically(self) -> None:
        root = self.tmp / "proc"
        _fake_proc(root, 500, ppid=1, pgrp=100, sid=100)  # recycled into the dead leader's pgid/sid
        _fake_proc(root, 501, ppid=500, pgrp=100, sid=100)
        self.assertEqual(qa._find_owned(100, leader_reserved=False, proc_root=root), {})
        self.assertEqual(qa._find_owned(100, leader_reserved=True, proc_root=root), {500: 777, 501: 777})
        # A leader reaped behind Popen's back (auto-reap) is not "unreaped", and killpg is never used.
        p = subprocess.Popen(["sleep", "30"], start_new_session=True)
        pidfd = qa._pidfd_open(p.pid)
        try:
            self.assertTrue(qa._leader_unreaped(p, pidfd))
            os.kill(p.pid, signal.SIGKILL)
            os.waitpid(p.pid, 0)  # reaped elsewhere; p.returncode stays None
            self.assertIsNone(p.returncode)
            self.assertFalse(qa._leader_unreaped(p, pidfd))
            self.assertEqual(qa._exit_status_nowait(p), qa.LOST_CHILD_RC)
            with mock.patch.object(qa.os, "killpg") as killpg:
                qa._kill_owned(p, pidfd=pidfd, run_token=None, tracked=None, rounds=2)
            killpg.assert_not_called()
        finally:
            os.close(pidfd)
            p.returncode = -9

    def test_unknown_proc_state_is_never_a_clean_teardown(self) -> None:
        with self.assertRaises(qa.ProcessStateUnknown):
            qa._find_owned(1, proc_root=self.tmp / "no-such-proc")
        root = self.tmp / "proc"
        (root / "600").mkdir(parents=True)  # vanished between listing and read: confirmed exit
        self.assertEqual(qa._find_owned(1, proc_root=root), {})
        (root / "601" / "stat").mkdir(parents=True)  # unreadable stat: unknown, not "exited"
        with self.assertRaises(qa.ProcessStateUnknown):
            qa._find_owned(1, proc_root=root)
        p = subprocess.Popen(["sleep", "30"], start_new_session=True)
        pidfd = qa._pidfd_open(p.pid)
        try:
            with mock.patch.object(qa, "_find_owned", side_effect=qa.ProcessStateUnknown(errno.EIO, "boom")):
                with self.assertRaises(qa.ProcessStateUnknown):
                    qa._kill_owned(p, pidfd=pidfd, run_token=None, tracked=None, rounds=2)
                with self.assertRaises(OSError) as cm:
                    qa.default_runner([sys.executable, "-c", "pass"], 10.0)
                self.assertIn("state unknown", str(cm.exception))
        finally:
            os.close(pidfd)
            p.kill()
            p.wait()

    def test_reap_timeout_fails_teardown(self) -> None:
        procs: list[subprocess.Popen] = []
        real_spawn = qa._spawn

        def spawn(cmd, **kw):
            proc, pidfd = real_spawn(cmd, **kw)
            procs.append(proc)
            return proc, pidfd

        try:
            with mock.patch.object(qa, "_spawn", side_effect=spawn), \
                    mock.patch.object(qa.subprocess.Popen, "wait",
                                      side_effect=subprocess.TimeoutExpired("probe", 5.0)):
                with self.assertRaises(OSError) as cm:
                    qa.default_runner([sys.executable, "-c", "pass"], 10.0)
            self.assertIn("not reaped", str(cm.exception))
        finally:
            for proc in procs:
                if proc.returncode is None:
                    try:
                        os.waitpid(proc.pid, 0)
                    except ChildProcessError:
                        pass
                    proc.returncode = 0


class R3MountinfoTests(TmpCase):
    """P0-2: every /proc/self/mountinfo record is validated before any unlink."""

    OK = b"36 25 0:32 / /srv rw,relatime shared:5 - tmpfs tmpfs rw\n"

    def table(self, *records: bytes, newline: bool = True) -> pathlib.Path:
        p = self.tmp / "mountinfo"
        data = self.OK + b"".join(records)
        p.write_bytes(data if newline else data.rstrip(b"\n"))
        return p

    def test_valid_tables_parse(self) -> None:
        self.assertEqual(qa._find_submounts(self.tmp), [])  # the host's real table validates
        t = self.table(b"1430 28 0:5 net:[4026531833] /run/netns/x rw shared:939 master:2 - nsfs nsfs rw\n",
                       b"40 36 0:33 / /srv/a\\040b rw - tmpfs tmpfs rw\n")
        self.assertEqual(qa._find_submounts(pathlib.Path("/srv"), mounts_path=t), ["/srv", "/srv/a b"])

    def test_every_malformed_record_fails_closed(self) -> None:
        cases = {
            "too-few-fields": b"36 25 0:32 / /x\n",
            "non-numeric-id": b"x 25 0:32 / /x rw - tmpfs tmpfs rw\n",
            "non-numeric-parent": b"36 y 0:32 / /x rw - tmpfs tmpfs rw\n",
            "bad-major-minor": b"36 25 0-32 / /x rw - tmpfs tmpfs rw\n",
            "relative-mount-point": b"36 25 0:32 / x rw - tmpfs tmpfs rw\n",
            "relative-root": b"36 25 0:32 x /x rw - tmpfs tmpfs rw\n",
            "empty-options": b"36 25 0:32 / /x  - tmpfs tmpfs rw\n",
            "no-separator": b"36 25 0:32 / /x rw shared:1 tmpfs tmpfs rw\n",
            "bad-optional-field": b"36 25 0:32 / /x rw BOGUS! - tmpfs tmpfs rw\n",
            "short-tail": b"36 25 0:32 / /x rw shared:1 - tmpfs tmpfs\n",
            "long-tail": b"36 25 0:32 / /x rw - tmpfs tmpfs rw extra\n",
            "empty-fstype": b"36 25 0:32 / /x rw shared:1 -  tmpfs rw\n",
            "blank-line": b"\n",
        }
        for label, rec in cases.items():
            with self.subTest(label=label):
                with self.assertRaises(qa.MountInspectionError):
                    qa._find_submounts(self.tmp, mounts_path=self.table(rec))
        with self.assertRaises(qa.MountInspectionError):
            qa._find_submounts(self.tmp, mounts_path=self.table(newline=False))  # truncated final record

    def test_malformed_table_means_zero_unlinks(self) -> None:
        pinned = qa._pin_new_dir(self.tmp, qa.RUN_DIR_PREFIX)
        (pinned.path / "canary").write_text("keep")
        try:
            with mock.patch.object(qa, "MOUNTINFO_PATH", self.table(b"36 25 0:32 / x rw - tmpfs tmpfs rw\n")), \
                    mock.patch.object(qa.os, "unlink", wraps=os.unlink) as unlink, \
                    mock.patch.object(qa.os, "rmdir", wraps=os.rmdir) as rmdir:
                code, _details = qa.cleanup_pinned_dir(pinned)
            self.assertEqual(code, "mount-inspection-failed")
            unlink.assert_not_called()
            rmdir.assert_not_called()
            self.assertEqual((pinned.path / "canary").read_text(), "keep")
        finally:
            qa.safe_remove_tree(pinned)
            pinned.close()


class R3RemovalTests(TmpCase):
    """P1-3: removal is reported only when OUR pinned inode was unlinked (st_nlink == 0)."""

    def swapping_rmdir(self, victim_name: str):
        real_rmdir = os.rmdir

        def rmdir(name, *, dir_fd=None):
            if name == victim_name:
                # Swap the pinned directory away and put an empty decoy under the same name.
                os.rename(name, name + ".moved", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                os.mkdir(name, 0o700, dir_fd=dir_fd)
            return real_rmdir(name, dir_fd=dir_fd)

        return rmdir

    def test_root_swapped_during_rmdir_is_not_reported_removed(self) -> None:
        pinned = qa._pin_new_dir(self.tmp, qa.RUN_DIR_PREFIX)
        try:
            with mock.patch.object(qa.os, "rmdir", side_effect=self.swapping_rmdir(pinned.name)):
                errs = qa.safe_remove_tree(pinned)
            self.assertTrue(any("different directory" in e for e in errs), errs)
            self.assertTrue((self.tmp / (pinned.name + ".moved")).is_dir())
        finally:
            pinned.close()

    def test_child_swapped_during_rmdir_is_not_reported_removed(self) -> None:
        pinned = qa._pin_new_dir(self.tmp, qa.RUN_DIR_PREFIX)
        (pinned.path / "sub").mkdir()
        (pinned.path / "sub" / "f").write_text("x")
        try:
            with mock.patch.object(qa.os, "rmdir", side_effect=self.swapping_rmdir("sub")):
                errs = qa.safe_remove_tree(pinned)
            self.assertTrue(any(e.startswith("sub: rmdir removed a different directory") for e in errs), errs)
            self.assertTrue((pinned.path / "sub.moved").is_dir())
            self.assertTrue(pinned.path.is_dir(), "the root must not be removed after a child failure")
        finally:
            pinned.close()


class R3CommitTests(TmpCase):
    """P1-5 / P1-6: one atomic, durable commit point shared by report and exit status."""

    def pass_smoke(self, server_bin, budgets, work_root, **kw):
        return {"status": "pass"}, []

    def run_main(self, args: list[str]) -> tuple[int, dict]:
        out = self.tmp / "report.json"
        out.write_text(json.dumps({"verdict": "PASS", "counts_for_gate": True}))
        with qa.cancellation_scope(redeliver=False):
            rc = qa.main(args + ["--report-out", str(out)], runner=version_runner(), smoke_runner=self.pass_smoke)
        return rc, json.loads(out.read_text())

    def release(self) -> list[str]:
        return release_args(self.tmp, make_artifact(self.tmp))

    def fsync_hook(self, on_call, *, want_dir: bool):
        real = os.fsync
        n = [0]

        def fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode) == want_dir:
                n[0] += 1
                on_call(n[0])
            return real(fd)

        return fsync

    def test_baseline_release_passes(self) -> None:
        rc, rep = self.run_main(self.release())
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (0, "PASS", True), rep["failures"])

    def test_signal_after_qualify_before_commit_never_publishes_pass(self) -> None:
        real_qualify = qa.qualify

        def qualify_then_signal(*a, **k):
            rep = real_qualify(*a, **k)
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(0.05)
            return rep

        args = self.release()
        with mock.patch.object(qa, "qualify", side_effect=qualify_then_signal):
            rc, rep = self.run_main(list(args))
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (128 + signal.SIGTERM, "FAIL", False))
        self.assertIn("cancelled", report_codes(rep))
        # Same on stdout (no --report-out): the printed verdict and the exit status agree.
        buf = io.StringIO()
        with mock.patch.object(qa, "qualify", side_effect=qualify_then_signal), mock.patch.object(qa.sys, "stdout", buf):
            with qa.cancellation_scope(redeliver=False):
                rc = qa.main(list(args), runner=version_runner(), smoke_runner=self.pass_smoke)
        printed = json.loads(buf.getvalue())
        self.assertEqual((rc, printed["verdict"]), (128 + signal.SIGTERM, "FAIL"))

    def test_signal_during_report_write_before_replace_never_publishes_pass(self) -> None:
        def on_file_fsync(n: int) -> None:
            if n == 2:  # the FINAL report's temp file (n == 1 is the up-front invalidation)
                os.kill(os.getpid(), signal.SIGTERM)

        args = self.release()
        with mock.patch.object(qa.os, "fsync", side_effect=self.fsync_hook(on_file_fsync, want_dir=False)):
            rc, rep = self.run_main(args)
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (128 + signal.SIGTERM, "FAIL", False))
        self.assertEqual(rep["cancelled_by_signal"], signal.SIGTERM)

    def test_post_commit_signal_is_absorbed_consistently(self) -> None:
        def on_dir_fsync(n: int) -> None:
            if n == 2:  # after the FINAL os.replace: the PASS is already committed
                os.kill(os.getpid(), signal.SIGTERM)

        args = self.release()
        with mock.patch.object(qa.os, "fsync", side_effect=self.fsync_hook(on_dir_fsync, want_dir=True)):
            rc, rep = self.run_main(args)
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (0, "PASS", True), rep["failures"])

    def test_directory_fsynced_after_every_replace(self) -> None:
        events: list[str] = []
        real_fsync, real_replace = os.fsync, os.replace

        def fsync(fd):
            events.append("dir-fsync" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file-fsync")
            return real_fsync(fd)

        def replace(*a, **k):
            events.append("replace")
            return real_replace(*a, **k)

        args = self.release()
        with mock.patch.object(qa.os, "fsync", side_effect=fsync), mock.patch.object(qa.os, "replace", side_effect=replace):
            rc, rep = self.run_main(args)
        self.assertEqual(rc, 0, rep["failures"])
        self.assertEqual(events, ["file-fsync", "replace", "dir-fsync"] * 2)

    def test_directory_fsync_failure_after_final_rename_retracts_pass(self) -> None:
        def on_dir_fsync(n: int) -> None:
            if n == 2:
                raise OSError(errno.EIO, "simulated directory fsync failure")

        args = self.release()
        with mock.patch.object(qa.os, "fsync", side_effect=self.fsync_hook(on_dir_fsync, want_dir=True)):
            rc, rep = self.run_main(args)
        self.assertEqual(rc, 2)
        self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
        self.assertIn("report-not-durable", report_codes(rep))

        # A failing directory fsync on the up-front invalidation aborts the run (exit 2).
        def always_fail(n: int) -> None:
            raise OSError(errno.EIO, "simulated directory fsync failure")

        with mock.patch.object(qa.os, "fsync", side_effect=self.fsync_hook(always_fail, want_dir=True)):
            rc, rep = self.run_main(args)
        self.assertEqual((rc, rep["verdict"]), (2, "FAIL"))


def make_multicall(root: pathlib.Path, *, aliases: tuple[str, ...] = qa.MULTICALL_ALIASES,
                   exe: bytes | None = None) -> pathlib.Path:
    """A multicall bin dir: ONE rustkube ELF + `<alias> -> rustkube` symlinks."""
    bin_dir = root / "bin"
    bin_dir.mkdir()
    p = bin_dir / qa.MULTICALL_EXE
    p.write_bytes(exe if exe is not None else build_elf() + b"multicall")
    p.chmod(0o755)
    for a in aliases:
        os.symlink(qa.MULTICALL_EXE, bin_dir / a)
    return bin_dir


def multicall_tar(exe: bytes, links: dict[str, str] | None = None, extra: list | None = None,
                  top: str = "rustkube-rc9") -> bytes:
    links = {a: qa.MULTICALL_EXE for a in qa.MULTICALL_ALIASES} if links is None else links
    sums = qa.render_manifest({qa.MULTICALL_EXE: hashlib.sha256(exe).hexdigest()})
    members = [tar_member(top, type=tarfile.DIRTYPE), tar_member(f"{top}/{qa.MULTICALL_EXE}", data=exe),
               tar_member(f"{top}/{qa.MANIFEST_NAME}", data=sums.encode(), mode=0o644)]
    members += [tar_member(f"{top}/{n}", type=tarfile.SYMTYPE, linkname=t) for n, t in sorted(links.items())]
    return tar_bytes(members + list(extra or []))


class MulticallArtifactTests(TmpCase):
    """Single executable (t3/rc-single-binary): one rustkube ELF + argv[0] aliases, rc1-style layout unchanged."""

    def sub(self, name: str) -> pathlib.Path:
        d = self.tmp / name
        d.mkdir()
        return d

    def test_aliases_match_rc_py(self) -> None:
        spec = importlib.util.spec_from_file_location("rk_rc_drift", REPO / "tools" / "release-candidate" / "rc.py")
        rc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rc)  # type: ignore[union-attr]
        self.assertEqual((qa.MULTICALL_EXE, qa.MULTICALL_ALIASES), (rc.MULTICALL_EXE, rc.MULTICALL_ALIASES))
        self.assertEqual(qa.MULTICALL_SPEC.budget_bytes, qa.CI_TIER1_FULL_LIMIT_BYTES)

    def test_layout_resolution(self) -> None:
        split = make_artifact(self.sub("s"))
        multi = make_multicall(self.sub("m"))
        self.assertEqual(qa.resolve_layout(split, None, False), "split")
        self.assertEqual(qa.resolve_layout(multi, None, False), "multicall")
        (self.tmp / "e").mkdir()
        self.assertEqual(qa.resolve_layout(self.tmp / "e", None, False), "split")  # missing server stays split
        self.assertEqual(qa.resolve_layout(split, ["rustkube-rt"], True), "multicall")  # the RC manifest decides
        self.assertEqual(qa.resolve_layout(multi, None, True), "split")

    def test_bin_dir_qualifies_as_one_exe_with_full_budget(self) -> None:
        bin_dir = make_multicall(self.tmp)
        run = version_runner()
        rep = qa.qualify(opts(bin_dir), runner=run)
        self.assertEqual((rep["verdict"], rep["failures"]), ("PARTIAL-PASS", []))
        inv = rep["gates"]["inventory"]
        self.assertEqual((rep["layout"], sorted(inv["binaries"]), inv["binaries"]["rustkube"]["tier"]),
                         ("multicall", ["rustkube"], "full"))
        self.assertEqual(inv["binaries"]["rustkube"]["budget_bytes"], qa.CI_TIER1_FULL_LIMIT_BYTES)
        self.assertEqual(inv["budgets"]["full"]["applies_to"], ["rustkube"])
        self.assertEqual((inv["budgets"]["agent"]["status"], inv["budgets"]["agent"]["reason"]),
                         ("not-applicable", qa.AGENT_BUDGET_NA_REASON))
        self.assertEqual(inv["aliases"], {a: "rustkube" for a in qa.MULTICALL_ALIASES})
        self.assertEqual(sorted(rep["gates"]["version"]["binaries"]), ["rustkube", "rustkube-server-single"])
        self.assertEqual(sorted(c[0] for c in run.calls), ["rustkube", "rustkube-server-single"])
        self.assertEqual(rep["gates"]["elf"]["binaries"]["rustkube"]["pie"], True)
        self.assertEqual(rep["gates"]["integrity"]["aliases"], sorted(qa.MULTICALL_ALIASES))
        # The split layout keeps the agent budget (rc1-style artifacts unchanged).
        split = qa.qualify(opts(make_artifact(self.sub("x"))),
                           runner=version_runner())
        self.assertEqual((split["layout"], split["gates"]["inventory"]["budgets"]["agent"]["status"]), ("split", "applies"))

    def test_single_exe_is_held_to_the_full_not_the_agent_budget(self) -> None:
        # Measured against the FULL reference (informational since the 2026-12-08 size-cap removal), never the agent one.
        bin_dir = make_multicall(self.tmp)
        with open(bin_dir / "rustkube", "r+b") as f:
            f.truncate(qa.CI_TIER1_AGENT_LIMIT_BYTES + 1)
        rep = qa.qualify(opts(bin_dir), runner=version_runner())
        self.assertEqual((rep["verdict"], rep["failures"]), ("PARTIAL-PASS", []))
        entry = rep["gates"]["inventory"]["binaries"]["rustkube"]
        self.assertEqual((entry["size_status"], entry["over_reference_budget"]), ("informational", False))
        self.assertIs(rep["gates"]["inventory"]["budgets"]["full"]["over_reference_budget"], False)
        with open(bin_dir / "rustkube", "r+b") as f:
            f.truncate(qa.CI_TIER1_FULL_LIMIT_BYTES + 1)
        rep = qa.qualify(opts(bin_dir), runner=version_runner())
        self.assertNotIn("over-budget", report_codes(rep))
        self.assertIs(rep["gates"]["inventory"]["binaries"]["rustkube"]["over_reference_budget"], True)

    def test_multicall_size_is_informational_but_still_fully_elf_checked(self) -> None:
        # rc2: rustkube 52386496 B (49.96 MiB) > 48 MiB. Past the old budget+1MiB hash-and-skip threshold the exe
        # must STILL be read, staged and ELF-checked; its size is reported, never a failure.
        self.assertEqual((qa.MULTICALL_SPEC.size_gate, qa.MAX_INFORMATIONAL_READ_BYTES), (False, 256 * qa.MIB))
        size = qa.CI_TIER1_FULL_LIMIT_BYTES + 2 * qa.MIB
        bin_dir = make_multicall(self.sub("ok"))
        with open(bin_dir / "rustkube", "r+b") as f:
            f.truncate(size)
        rep = qa.qualify(opts(bin_dir), runner=version_runner())
        self.assertEqual((rep["verdict"], rep["failures"]), ("PARTIAL-PASS", []))
        inv = rep["gates"]["inventory"]
        self.assertEqual(inv["status"], "pass")
        entry = inv["binaries"]["rustkube"]
        self.assertEqual((entry["size_bytes"], entry["size_status"], entry["size_reason"], entry["over_reference_budget"]),
                         (size, "informational", qa.SIZE_INFORMATIONAL_REASON, True))
        self.assertEqual(inv["budgets"]["full"],
                         {"limit_bytes": qa.CI_TIER1_FULL_LIMIT_BYTES, "status": "informational",
                          "reason": qa.SIZE_INFORMATIONAL_REASON, "applies_to": ["rustkube"],
                          "size_bytes": {"rustkube": size}, "over_reference_budget": True})
        self.assertEqual((rep["budgets"]["full_status"], rep["budgets"]["full_reason"]),
                         ("informational", qa.SIZE_INFORMATIONAL_REASON))
        self.assertEqual(rep["gates"]["elf"]["binaries"]["rustkube"]["pie"], True)
        # Not skipped: a non-ELF file of the same size still fails elf-parse (and nothing size-related).
        bad = make_multicall(self.sub("bad"), exe=b"\x7fNOTANELF")
        with open(bad / "rustkube", "r+b") as f:
            f.truncate(size)
        rep = qa.qualify(opts(bad), runner=version_runner())
        codes = {(f["code"], f["binary"]) for f in rep["failures"]}
        self.assertIn(("elf-parse", "rustkube"), codes)
        self.assertFalse({"over-budget", "too-large-to-qualify"} & report_codes(rep), codes)
        self.assertEqual(rep["gates"]["inventory"]["binaries"]["rustkube"]["sha256"],
                         hashlib.sha256((b"\x7fNOTANELF").ljust(size, b"\0")).hexdigest())

    def test_multicall_above_the_sanity_read_cap_is_too_large_to_qualify(self) -> None:
        bin_dir = make_multicall(self.tmp)
        with open(bin_dir / "rustkube", "r+b") as f:
            f.truncate(2 * qa.MIB + 1)
        with mock.patch.object(qa, "MAX_INFORMATIONAL_READ_BYTES", 2 * qa.MIB):
            rep = qa.qualify(opts(bin_dir), runner=version_runner())
        self.assertEqual(rep["verdict"], "FAIL")
        codes = report_codes(rep)
        self.assertIn(("too-large-to-qualify", "rustkube"), {(f["code"], f["binary"]) for f in rep["failures"]})
        self.assertNotIn("over-budget", codes)
        self.assertEqual(rep["gates"]["inventory"]["status"], "fail")
        # Refused BEFORE reading it into memory: hashed only, never staged or ELF-parsed.
        self.assertIn("sha256", rep["gates"]["inventory"]["binaries"]["rustkube"])
        self.assertNotIn("rustkube", rep["gates"]["elf"].get("binaries", {}))
        with mock.patch.object(qa, "MAX_INFORMATIONAL_READ_BYTES", 2 * qa.MIB + 1):  # at the cap: read + checked
            rep = qa.qualify(opts(bin_dir), runner=version_runner())
        self.assertEqual((rep["verdict"], rep["failures"]), ("PARTIAL-PASS", []))

    def test_growth_between_fstat_and_read_is_rechecked(self) -> None:
        real = qa._read_all_fd

        def grow(target: str, by: int):  # type: ignore[no-untyped-def]
            def read(fd: int) -> bytes:
                data = real(fd)
                return data + b"\0" * by if os.readlink(f"/proc/self/fd/{fd}").endswith("/" + target) else data
            return read

        split = make_artifact(self.sub("split"))
        with open(split / "rustkube-anchor", "r+b") as f:
            f.truncate(qa.CI_TIER1_AGENT_LIMIT_BYTES)
        with mock.patch.object(qa, "_read_all_fd", grow("rustkube-anchor", 1)):
            rep = qa.qualify(opts(split), runner=version_runner())
        self.assertIn(("over-budget", "rustkube-anchor"), {(f["code"], f["binary"]) for f in rep["failures"]})
        multi = make_multicall(self.sub("multi"))
        with open(multi / "rustkube", "r+b") as f:
            f.truncate(qa.MIB)
        with mock.patch.object(qa, "MAX_INFORMATIONAL_READ_BYTES", qa.MIB), \
                mock.patch.object(qa, "_read_all_fd", grow("rustkube", 1)):
            rep = qa.qualify(opts(multi), runner=version_runner())
        self.assertEqual({(f["code"], f["binary"]) for f in rep["failures"] if f["gate"] == "inventory"},
                         {("too-large-to-qualify", "rustkube")})
        entry = rep["gates"]["inventory"]["binaries"]["rustkube"]
        self.assertEqual((entry["size_bytes"], entry["over_reference_budget"]), (qa.MIB + 1, False))

    def test_split_layout_size_is_still_a_gate(self) -> None:
        # The rc1-style 5-binary layout is unchanged: over budget fails, and past budget+1MiB it is hashed, not read.
        for spec in qa.REQUIRED_BINARIES:
            self.assertTrue(spec.size_gate, spec.name)
        bin_dir = make_artifact(self.tmp)
        with open(bin_dir / qa.SERVER_BINARY, "r+b") as f:
            f.truncate(qa.CI_TIER1_FULL_LIMIT_BYTES + 2 * qa.MIB)
        rep = qa.qualify(opts(bin_dir), runner=version_runner())
        self.assertEqual(rep["layout"], "split")
        self.assertIn(("over-budget", qa.SERVER_BINARY), {(f["code"], f["binary"]) for f in rep["failures"]})
        self.assertNotIn("too-large-to-qualify", report_codes(rep))
        inv = rep["gates"]["inventory"]
        self.assertEqual((inv["status"], inv["binaries"][qa.SERVER_BINARY]["size_status"]), ("fail", "gate"))
        self.assertNotIn("over_reference_budget", inv["binaries"][qa.SERVER_BINARY])
        self.assertEqual((inv["budgets"]["full"]["status"], rep["budgets"]["full_status"]), ("applies", "applies"))
        self.assertNotIn(qa.SERVER_BINARY, rep["gates"]["elf"].get("binaries", {}))

    def test_server_version_is_checked_through_the_alias_role(self) -> None:
        bin_dir = make_multicall(self.tmp)
        rep = qa.qualify(opts(bin_dir), runner=version_runner({"rustkube-server-single": "rustkube 0.0.1\n"}))
        self.assertIn("rustkube-server-single", {f["binary"] for f in rep["failures"] if f["gate"] == "version"})

    def test_smoke_runs_the_single_exe_as_server_and_reports_role_memory(self) -> None:
        exe = build_elf() + b"multicall"
        bin_dir = make_multicall(self.tmp, exe=exe)
        seen: dict = {}

        def smoke(server_bin, budgets, work_root, *, exec_fd=None, **kw):  # type: ignore[no-untyped-def]
            seen["argv0"] = server_bin.name
            seen["bytes"] = os.pread(exec_fd, len(exe) + 1, 0)
            return {"status": "pass", "idle": {"pss_kib": 30000, "vm_rss_kib": 41000, "vm_hwm_kib": 42000}}, []
        rep = qa.qualify(opts(bin_dir, smoke=True), runner=version_runner(), smoke_runner=smoke)
        self.assertEqual((seen["argv0"], seen["bytes"]), ("rustkube-server-single", exe))
        mem = rep["gates"]["smoke"]["role_memory"]
        self.assertEqual((mem["server"]["measured"], mem["server"]["exe"], mem["server"]["pss_kib"]), (True, "rustkube", 30000))
        for role in ("anchor", "rt", "launch"):
            self.assertEqual((mem[role]["measured"], mem[role]["reason"]), (False, qa.ROLES_NOT_STARTED_REASON))

    def test_alias_retargeted_during_the_run_fails_integrity(self) -> None:
        bin_dir = make_multicall(self.tmp)

        def smoke(server_bin, budgets, work_root, **kw):  # type: ignore[no-untyped-def]
            os.unlink(bin_dir / "rustkube-rt")
            os.symlink("SHA256SUMS", bin_dir / "rustkube-rt")
            return {"status": "pass"}, []
        rep = qa.qualify(opts(bin_dir, smoke=True), runner=version_runner(), smoke_runner=smoke)
        self.assertIn(("integrity", "artifact-changed", "rustkube-rt"),
                      {(f["gate"], f["code"], f["binary"]) for f in rep["failures"]})

    def test_bad_aliases_in_a_bin_dir_fail(self) -> None:
        cases = {
            "alias-invalid": lambda d: (os.unlink(d / "rustkube-rt"), os.symlink("rk-shadow-mirror", d / "rustkube-rt")),
            "alias-invalid ": lambda d: (os.unlink(d / "rustkube-rt"), os.symlink("../bin/rustkube", d / "rustkube-rt")),
            "alias-invalid  ": lambda d: (os.unlink(d / "rustkube-rt"), shutil.copy2(d / "rustkube", d / "rustkube-rt")),
            "extra-link": lambda d: os.symlink("rustkube", d / "rustkube-agentd"),
            "missing-binary": lambda d: os.unlink(d / "rustkube"),
        }
        for i, (code, mutate) in enumerate(cases.items()):
            with self.subTest(code=code):
                root = self.tmp / f"c{i}"
                root.mkdir()
                bin_dir = make_multicall(root)
                mutate(bin_dir)
                rep = qa.qualify(opts(bin_dir), runner=version_runner())
                self.assertEqual(rep["verdict"], "FAIL")
                self.assertIn(code.strip(), report_codes(rep))
        # check_aliases directly: an alias that is not declared (e.g. by the RC manifest) is refused.
        bin_dir = make_multicall(self.sub("u"))
        ok, problems = qa.check_aliases(bin_dir, frozenset({"rustkube-server-single"}))
        self.assertEqual(sorted(ok), ["rustkube-server-single"])
        self.assertEqual({(c, n) for c, _d, n in problems},
                         {("alias-undeclared", a) for a in qa.MULTICALL_ALIASES if a != "rustkube-server-single"})

    def test_tarball_with_alias_symlinks_qualifies(self) -> None:
        exe = build_elf() + b"multicall"
        tb = self.tmp / "rustkube-rc9.tar.gz"
        tb.write_bytes(multicall_tar(exe))
        digest = hashlib.sha256(qa.render_manifest({"rustkube": hashlib.sha256(exe).hexdigest()}).encode()).hexdigest()
        sbom = self.tmp / "sbom.json"
        sbom.write_text(json.dumps(spdx_sbom({"rustkube": hashlib.sha256(exe).hexdigest()})))
        args = ["--tarball", str(tb), "--sbom", str(sbom)]
        for kind, flag in (("conformance", "--conformance-evidence"), ("chaos", "--chaos-evidence"),
                           ("three-node-efficiency", "--three-node-evidence")):
            ev = self.tmp / f"{kind}.json"
            ev.write_text(json.dumps(evidence_doc(kind, digest)))
            args += [flag, str(ev)]
        out = self.tmp / "report.json"
        rc = qa.main(args + ["--report-out", str(out)], runner=version_runner(),
                     smoke_runner=lambda *a, **k: ({"status": "pass"}, []))
        rep = json.loads(out.read_text())
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"], rep["layout"]), (0, "PASS", True, "multicall"),
                         rep["failures"])
        self.assertEqual(rep["artifact_digest"], digest)  # aliases are not in SHA256SUMS
        self.assertEqual(rep["gates"]["tarball"]["entries"], sorted(["SHA256SUMS", "rustkube", *qa.MULTICALL_ALIASES]))

    def test_tarball_link_negatives_fail(self) -> None:
        exe = build_elf() + b"multicall"
        good = {a: "rustkube" for a in qa.MULTICALL_ALIASES}
        cases = [
            ("alias -> elsewhere", dict(good, **{"rustkube-rt": "SHA256SUMS"}), [], "tarball-link"),
            ("alias -> traversal", dict(good, **{"rustkube-rt": "../rustkube-rc9/rustkube"}), [], "tarball-link"),
            ("alias -> absolute", dict(good, **{"rustkube-rt": "/usr/bin/rustkube"}), [], "tarball-link"),
            ("undeclared alias", dict(good, **{"rustkube-agent": "rustkube"}), [], "tarball-link"),
            ("extra link", good, [tar_member("rustkube-rc9/README", type=tarfile.SYMTYPE, linkname="rustkube")],
             "tarball-link"),
            ("hardlink alias", {}, [tar_member("rustkube-rc9/rustkube-rt", type=tarfile.LNKTYPE,
                                               linkname="rustkube-rc9/rustkube")], "tarball-link"),
            ("alias in a subdir", good, [tar_member("rustkube-rc9/sub/rustkube-launch", type=tarfile.SYMTYPE,
                                                    linkname="rustkube")], "tarball-layout"),
        ]
        for label, links, extra, code in cases:
            with self.subTest(label=label):
                pinned = qa._pin_new_dir(self.tmp, "rk-qualify-tar-")
                try:
                    with self.assertRaises(qa.TarballError) as cm:
                        qa.extract_tarball_safely(multicall_tar(exe, links, extra), pinned)
                    self.assertEqual(cm.exception.code, code)
                    self.assertEqual(os.listdir(pinned.path), [])
                finally:
                    pinned.close()
        # An alias without the rustkube file it names.
        no_exe = tar_bytes([tar_member("t", type=tarfile.DIRTYPE), tar_member("t/rk-shadow-mirror", data=b"x"),
                            tar_member("t/rustkube-rt", type=tarfile.SYMTYPE, linkname="rustkube")])
        pinned = qa._pin_new_dir(self.tmp, "rk-qualify-tar-")
        self.addCleanup(pinned.close)
        with self.assertRaises(qa.TarballError) as cm:
            qa.extract_tarball_safely(no_exe, pinned)
        self.assertEqual(cm.exception.code, "tarball-link")
        # End to end: the qualifier FAILs (no execution) on an alias pointing elsewhere.
        tb = self.tmp / "bad.tar.gz"
        tb.write_bytes(multicall_tar(exe, dict(good, **{"rustkube-server-single": "SHA256SUMS"})))
        run = version_runner()
        rep = qa.qualify(qa.Options(tarball=tb, smoke=False, expect_version="0.0.1"), runner=run)
        self.assertEqual((rep["verdict"], report_codes(rep)), ("FAIL", {"tarball-link"}))
        self.assertEqual(run.calls, [])


class F095IdleGateTests(TmpCase):
    """F-095 ruling 2026-12-09: rc2 hard gate RK <= K3s same-scope per node; < 6/s is reported, not enforced;
    BPF maps "not measured" is never valid evidence."""

    D = "d" * 64

    def verify(self, nodes: list[dict]) -> list[tuple[str, str]]:
        return qa.verify_evidence("three-node-efficiency", evidence_doc("three-node-efficiency", self.D, nodes=nodes), self.D)

    def test_rustkube_must_not_exceed_k3s_on_any_node(self) -> None:
        self.assertEqual(self.verify([three_node(wk=7.0, k3s_wk=7.0)] * 3), [])  # equal is allowed
        got = self.verify([three_node(wk=7.0, k3s_wk=7.0), three_node(wk=7.001, k3s_wk=7.0), three_node()])
        self.assertEqual(codes(got), {"evidence-budget"})
        self.assertEqual(len(got), 1)
        self.assertIn("node 1 idle wakeups 7.001/s > same-venue K3s 7.0/s", got[0][1])

    def test_adr_goal_is_reported_not_blocking(self) -> None:
        hot = [three_node(wk=177.0, k3s_wk=240.0)] * 3  # smoke-like numbers: above 6/s, below K3s
        self.assertEqual(self.verify(hot), [])
        self.assertIs(qa.idle_adr_goal_met(evidence_doc("three-node-efficiency", self.D, nodes=hot)), False)
        self.assertIs(qa.idle_adr_goal_met(evidence_doc("three-node-efficiency", self.D)), True)
        self.assertIs(qa.idle_adr_goal_met(evidence_doc("three-node-efficiency", self.D,
                                                        nodes=[three_node(wk=5.999), three_node(wk=6.0), three_node()])), False)
        for bad in ({"nodes": None}, {"nodes": [{"idle_wakeups_per_s": "x"}]}, {"nodes": []}):
            self.assertIsNone(qa.idle_adr_goal_met(bad))
        self.assertIn("RK<=K3s same-scope; <6/s ADR goal tracked post-rc2", qa.IDLE_WAKEUPS_RULING)

    def test_missing_or_invalid_k3s_baseline_is_invalid(self) -> None:
        drop = three_node()
        drop.pop("k3s_idle_wakeups_per_s")
        for node in (drop, three_node(k3s_wk=-1.0), three_node(k3s_wk=math.nan), three_node(k3s_wk=True)):  # type: ignore[arg-type]
            with self.subTest(node=node):
                self.assertEqual(codes(self.verify([node, three_node(), three_node()])), {"evidence-invalid"})

    def test_not_measured_bpf_is_invalid(self) -> None:
        drop = three_node()
        drop.pop("bpf_method")
        for node in (drop, three_node(bpf_method=""), three_node(bpf_maps_mib=0.0,
                     bpf_method="bpftool unavailable on the VM: bpf_maps_mib reported as 0 (NOT measured)")):
            with self.subTest(node=node):
                self.assertEqual(codes(self.verify([three_node(), node, three_node()])), {"evidence-invalid"})

    def test_report_carries_the_adr_goal(self) -> None:
        bin_dir = make_artifact(self.tmp)
        out = self.tmp / "report.json"
        args = release_args(self.tmp, bin_dir, three_node_efficiency={"nodes": [three_node(wk=177.0, k3s_wk=240.0)] * 3})
        rc = qa.main(args + ["--report-out", str(out)], runner=version_runner(),
                     smoke_runner=lambda *a, **k: ({"status": "pass"}, []))
        rep = json.loads(out.read_text())
        item = rep["gates"]["evidence"]["items"]["three-node-efficiency"]
        self.assertEqual((rc, rep["verdict"], item["status"], item["adr_goal_6_per_s_met"]), (0, "PASS", "pass", False))
        self.assertEqual(item["idle_wakeups_gate"], qa.IDLE_WAKEUPS_RULING)


class R3EvidenceTests(TmpCase):
    """P1-7 / P1-8: cluster-wide PSS ceiling; evidence binds to EVERY shipped file."""

    def node(self, pss: float) -> dict:
        return three_node(pss, wk=1.0, bpf_maps_mib=1.0)

    def test_pss_ceiling_is_the_three_node_sum(self) -> None:
        d = "d" * 64
        for pss, ok in ((28.0, True), (128.0, True), (128.5, False), (200.0, False)):
            with self.subTest(pss=pss):
                got = qa.verify_evidence("three-node-efficiency",
                                         evidence_doc("three-node-efficiency", d, nodes=[self.node(pss)] * 3), d)
                if ok:
                    self.assertEqual(got, [])
                else:
                    self.assertEqual(codes(got), {"evidence-budget"})
                    self.assertIn("sum", got[0][1])
        mixed = [self.node(50.0), self.node(50.0), self.node(300.0)]  # 400 MiB total, every node < 384
        self.assertEqual(codes(qa.verify_evidence("three-node-efficiency",
                                                  evidence_doc("three-node-efficiency", d, nodes=mixed), d)),
                         {"evidence-budget"})

    def cli(self, args: list[str], run=None) -> tuple[int, dict]:
        out = self.tmp / "report.json"
        rc = qa.main(args + ["--report-out", str(out)], runner=run or version_runner(),
                     smoke_runner=lambda *a, **k: ({"status": "pass"}, []))
        return rc, json.loads(out.read_text())

    def test_unaccounted_tarball_file_fails_before_execution(self) -> None:
        bin_dir = make_artifact(self.tmp)
        (bin_dir / "libevil.so").write_bytes(b"payload not covered by artifact_digest")
        run = version_runner()
        rc, rep = self.cli(release_args(self.tmp, bin_dir), run)
        self.assertEqual((rc, rep["verdict"], rep["counts_for_gate"]), (1, "FAIL", False))
        self.assertIn(("tarball", "tarball-unaccounted-file"), {(f["gate"], f["code"]) for f in rep["failures"]})
        self.assertEqual(run.calls, [])

    def test_declared_companion_changes_the_binding_digest(self) -> None:
        bin_dir = make_artifact(self.tmp)
        bins_only = artifact_digest_of(bin_dir)
        (bin_dir / "README.txt").write_bytes(b"companion\n")
        digs = {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}
        digs["README.txt"] = qa.sha256_file(bin_dir / "README.txt")
        (bin_dir / "SHA256SUMS").write_text(qa.render_manifest(digs))
        rc, rep = self.cli(release_args(self.tmp, bin_dir))
        # The companion is covered, so evidence produced for the binaries-only payload cannot be reused.
        self.assertNotEqual(rep["artifact_digest"], bins_only)
        self.assertEqual(rep["artifact_digest"], hashlib.sha256(qa.render_manifest(digs).encode()).hexdigest())
        self.assertNotIn("tarball-unaccounted-file", report_codes(rep))
        self.assertIn("evidence-digest-mismatch", report_codes(rep))
        self.assertEqual(rc, 1)

    def test_noncanonical_shipped_manifest_fails(self) -> None:
        bin_dir = make_artifact(self.tmp)
        digs = {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}
        lines = qa.render_manifest(digs).splitlines()
        (bin_dir / "SHA256SUMS").write_text("\n".join(reversed(lines)) + "\n")  # valid, but not canonical
        rc, rep = self.cli(release_args(self.tmp, bin_dir))
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertIn("tarball-manifest-noncanonical", report_codes(rep))


class R3StagingTests(TmpCase):
    """P1-9: executables are staged in kernel-sealed memfds; no unsealed fallback."""

    def test_sealed_memfd_is_immutable(self) -> None:
        fd, digest = qa.stage_sealed_memfd("x", b"\x7fELF-bytes")
        try:
            self.assertEqual(digest, hashlib.sha256(b"\x7fELF-bytes").hexdigest())
            self.assertEqual(fcntl.fcntl(fd, qa.F_GET_SEALS) & qa._MEMFD_SEALS, qa._MEMFD_SEALS)
            self.assertEqual(os.fstat(fd).st_nlink, 0, "anonymous: no path can be swapped")
            wfd = os.open(f"/proc/self/fd/{fd}", os.O_RDWR)
            try:
                for op in (lambda: os.pwrite(wfd, b"E", 0), lambda: os.ftruncate(wfd, 0),
                           lambda: os.ftruncate(wfd, 1 << 20)):
                    with self.assertRaises(PermissionError):
                        op()
            finally:
                os.close(wfd)
            self.assertEqual(_read_fd(fd), b"\x7fELF-bytes")
        finally:
            os.close(fd)

    def test_staging_fails_closed_when_sealing_does_not_take(self) -> None:
        real_fcntl = fcntl.fcntl

        def no_seal(fd, cmd, *a):
            if cmd == qa.F_ADD_SEALS:
                return 0  # silently ineffective
            return real_fcntl(fd, cmd, *a)

        bin_dir = make_artifact(self.tmp)
        run = version_runner()
        with mock.patch.object(qa.fcntl, "fcntl", side_effect=no_seal):
            with self.assertRaises(qa.StagingError):
                qa.stage_sealed_memfd("x", b"data")
            rep = qa.qualify(opts(bin_dir), runner=run)
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn("staging-failed", report_codes(rep))
        self.assertEqual(run.calls, [])


_SEAL_ABI = {
    "F_ADD_SEALS": 1033,
    "F_GET_SEALS": 1034,
    "F_SEAL_SEAL": 0x0001,
    "F_SEAL_SHRINK": 0x0002,
    "F_SEAL_GROW": 0x0004,
    "F_SEAL_WRITE": 0x0008,
    "F_SEAL_FUTURE_WRITE": 0x0010,
}


class R4SealAbiFallbackTests(TmpCase):
    """R4 P1-1: sealing works on interpreters whose `fcntl` lacks F_ADD_SEALS/F_GET_SEALS/F_SEAL_*
    (python-build-standalone 3.12): the Linux ABI values are used instead."""

    def load_without_seal_constants(self):
        """A private copy of qualify_artifact imported against an `fcntl` WITHOUT any seal attribute."""
        stub = types.ModuleType("fcntl")
        for k, v in vars(fcntl).items():
            if k not in _SEAL_ABI:
                setattr(stub, k, v)
        for k in ("MFD_CLOEXEC", "MFD_ALLOW_SEALING"):
            self.assertTrue(hasattr(os, k))
        spec = importlib.util.spec_from_file_location("qa_no_seal_attrs", HERE / "qualify_artifact.py")
        mod = importlib.util.module_from_spec(spec)
        with mock.patch.dict(sys.modules, {"fcntl": stub, "qa_no_seal_attrs": mod}):
            spec.loader.exec_module(mod)
        self.assertIs(mod.fcntl, stub)
        self.assertEqual([k for k in _SEAL_ABI if hasattr(mod.fcntl, k)], [])
        return mod

    def test_constants_match_the_linux_abi(self) -> None:
        for k, v in _SEAL_ABI.items():
            with self.subTest(k=k):
                self.assertEqual(getattr(qa, k), v)
                if hasattr(fcntl, k):  # whenever the interpreter exports it, it must agree
                    self.assertEqual(getattr(fcntl, k), v)
        self.assertEqual(qa._MEMFD_SEALS, 0x0001 | 0x0002 | 0x0004 | 0x0008)

    def test_staging_without_fcntl_seal_attributes(self) -> None:
        mod = self.load_without_seal_constants()
        for k, v in _SEAL_ABI.items():
            with self.subTest(k=k):
                self.assertEqual(getattr(mod, k), v)
        self.assertEqual(mod._MEMFD_SEALS, 0x000F)
        fd, digest = mod.stage_sealed_memfd("x", b"\x7fELF-bytes")
        try:
            self.assertEqual(digest, hashlib.sha256(b"\x7fELF-bytes").hexdigest())
            # Seals verified with the RAW ABI numbers, independent of any fcntl attribute.
            self.assertEqual(fcntl.fcntl(fd, 1034) & 0x000F, 0x000F)
            sf = mod.StagedFile("x", pathlib.Path("x"), fd, os.fstat(fd).st_dev, os.fstat(fd).st_ino, digest)
            self.assertIsNone(mod.verify_staged(sf))
            wfd = os.open(f"/proc/self/fd/{fd}", os.O_RDWR)
            try:
                with self.assertRaises(PermissionError):
                    os.pwrite(wfd, b"E", 0)
            finally:
                os.close(wfd)
        finally:
            os.close(fd)
        # The whole pipeline stages, verifies and runs (version probe) through the fallback values.
        bin_dir = make_artifact(self.tmp)
        run = version_runner()
        rep = mod.qualify(mod.Options(bin_dir=bin_dir, smoke=False, expect_version="0.0.1"), runner=run)
        self.assertEqual(rep["verdict"], "PARTIAL-PASS", rep["failures"])
        self.assertNotIn("staging-failed", {f["code"] for f in rep["failures"]})
        self.assertEqual(len(run.calls), 2)


class R3TarballLimitTests(TmpCase):
    """P1-10: member-count and unpacked-size limits apply incrementally, member by member."""

    def counting_next(self, data: bytes):
        real_next = tarfile.TarFile.next
        calls = [0]

        def nxt(tf_self):
            calls[0] += 1
            return real_next(tf_self)

        # tarfile.open(mode="r:*") probes each decompressor and reads the first header itself; that
        # fixed overhead is independent of the member count, so measure it and count only the rest.
        with mock.patch.object(tarfile.TarFile, "next", autospec=True, side_effect=nxt):
            tarfile.open(fileobj=io.BytesIO(data), mode="r:*").close()
        overhead = calls[0]
        calls[0] = 0
        return nxt, calls, overhead

    def test_member_limit_enforced_before_reading_further_members(self) -> None:
        data = tar_bytes([tar_member(f"f{i}", data=b"x") for i in range(200)], compression="")
        nxt, calls, overhead = self.counting_next(data)
        pinned = qa._pin_new_dir(self.tmp, "rk-qualify-tar-")
        self.addCleanup(pinned.close)
        with mock.patch.object(qa, "TARBALL_MAX_MEMBERS", 3), \
                mock.patch.object(tarfile.TarFile, "next", autospec=True, side_effect=nxt):
            with self.assertRaises(qa.TarballError) as cm:
                qa.extract_tarball_safely(data, pinned)
        self.assertEqual(cm.exception.code, "tarball-too-large")
        self.assertLessEqual(calls[0] - overhead, 3 + 1)  # 3 allowed + the one that trips
        self.assertEqual(os.listdir(pinned.path), [])

    def test_unpacked_size_limit_enforced_per_member(self) -> None:
        data = tar_bytes([tar_member(f"f{i}", data=b"y" * 8) for i in range(200)], compression="")
        nxt, calls, overhead = self.counting_next(data)
        pinned = qa._pin_new_dir(self.tmp, "rk-qualify-tar-")
        self.addCleanup(pinned.close)
        with mock.patch.object(qa, "TARBALL_MAX_UNPACKED_BYTES", 10), \
                mock.patch.object(tarfile.TarFile, "next", autospec=True, side_effect=nxt):
            with self.assertRaises(qa.TarballError) as cm:
                qa.extract_tarball_safely(data, pinned)
        self.assertEqual(cm.exception.code, "tarball-too-large")
        self.assertLessEqual(calls[0] - overhead, 2)  # 8 B fits, the 2nd (16 B > 10) trips
        self.assertEqual(os.listdir(pinned.path), [])


class R3ElfEntryTests(TmpCase):
    """P1-11: e_entry must hit a FILE-backed byte, in Python and in the readelf cross-check."""

    def test_entry_in_zero_filled_memsz_tail_rejected(self) -> None:
        good = build_elf()
        load_size = qa.parse_elf(good).segments[0][4]
        raw = build_elf(load_memsz_extra=0x1000, entry=load_size + 0x10)
        info = qa.parse_elf(raw)
        self.assertEqual(codes(qa.check_elf_hardening(info)), {"bad-entry"})
        self.assertTrue(qa.parse_elf(build_elf(load_memsz_extra=0x1000)).entry_in_exec_load)
        if READELF:
            p = self.tmp / "tail_entry"
            p.write_bytes(raw)
            self.assertEqual(qa.readelf_crosscheck(p, info, READELF), [])
            r = subprocess.run([READELF, "-W", "-h", "-l", "-d", str(p)], capture_output=True, text=True, check=True)
            self.assertIs(qa.parse_readelf(r.stdout, len(raw))["entry_in_exec_load"], False)

    @unittest.skipUnless(READELF, "readelf not installed")
    def test_readelf_independently_checks_entry_backing(self) -> None:
        p = self.tmp / "good"
        p.write_bytes(build_elf())
        info = qa.parse_elf(p.read_bytes())
        self.assertEqual(qa.readelf_crosscheck(p, info, READELF), [])
        info.file_size = 1  # the Python view now disagrees with readelf's own LOAD rows + file size
        got = qa.readelf_crosscheck(p, info, READELF)
        self.assertEqual(codes(got), {"readelf-mismatch"})
        self.assertIn("entry_in_exec_load", got[0][1])


class R3ApiValidationTests(TmpCase):
    """P1-14: every list item and every watch event is validated before name filtering."""

    def stub(self, list_items: list, watch_lines: list[bytes]):
        class Resp:
            status = 200

            def __init__(self, lines):
                self.lines = list(lines)

            def readline(self):
                return self.lines.pop(0) if self.lines else b""

        class Conn:
            def request(self, *a, **k):
                pass

            def getresponse(self):
                return Resp(watch_lines)

            def close(self):
                pass

        class Client:
            name = ""

            def headers(self, body):
                return {}

            def connect(self, timeout):
                return Conn()

            def request(self, method, path, body=None, timeout=10.0):
                if method == "POST":
                    Client.name = body["metadata"]["name"]
                    return 201, {"metadata": {"name": Client.name, "uid": "u", "resourceVersion": "5"}}
                if method == "GET" and path.endswith("/configmaps"):
                    return 200, {"items": list_items + [self.obj("6")]}
                if method == "PUT":
                    return 200, {"metadata": {"name": Client.name, "uid": "u", "resourceVersion": "7"}}
                if method == "DELETE":
                    return 200, None
                return 404, None

            @staticmethod
            def obj(rv):
                return {"metadata": {"name": Client.name, "uid": "u", "resourceVersion": rv}, "data": {"k": "v2"}}

        return Client()

    def test_every_list_item_validated(self) -> None:
        for bad in ({"metadata": {"name": "other", "resourceVersion": "1"}},  # no uid
                    {"metadata": {"name": 5, "uid": "u", "resourceVersion": "1"}},
                    {"metadata": {"name": "other", "uid": "u", "resourceVersion": 1}},
                    {"metadata": None}, None):
            with self.subTest(bad=bad):
                _rec, fails = qa.crud_watch_smoke(self.stub([bad], []), 0.5)
                self.assertIn("crud-list", codes(fails))

    def test_every_watch_event_validated_before_filtering(self) -> None:
        other = {"name": "someone-else", "uid": "u2", "resourceVersion": "9"}
        cases = {
            "non-string-type": {"type": 1, "object": {"metadata": other}},
            "list-type": {"type": ["MODIFIED"], "object": {"metadata": other}},
            "unknown-type": {"type": "RENAMED", "object": {"metadata": other}},
            "other-object-missing-uid": {"type": "ADDED", "object": {"metadata": {"name": "x", "resourceVersion": "9"}}},
            "other-object-bad-rv": {"type": "ADDED", "object": {"metadata": {**other, "resourceVersion": 9}}},
        }
        for label, ev in cases.items():
            with self.subTest(label=label):
                _rec, fails = qa.crud_watch_smoke(self.stub([], [json.dumps(ev).encode() + b"\n"]), 0.5)
                self.assertIn("watch-decode", codes(fails))
        _rec, fails = qa.crud_watch_smoke(
            self.stub([], [json.dumps({"type": "ERROR", "object": {"kind": "Status", "code": 410}}).encode() + b"\n"]),
            0.5)
        self.assertIn("watch-error", codes(fails))
        self.assertIsNone(qa.watch_event_problem({"type": "ADDED", "object": {"metadata": other}}))


class R3ReportOutProtectionTests(TmpCase):
    """P1-15 / P1-16: --report-out never overwrites an input; argparse errors invalidate stale PASS."""

    def test_exact_manifest_names_are_protected(self) -> None:
        bin_dir = make_artifact(self.tmp)
        digs = {s.name: qa.sha256_file(bin_dir / s.name) for s in qa.REQUIRED_BINARIES}
        body = qa.render_manifest(digs)
        for name in ("*star.json", "trail ", " lead"):
            (bin_dir / name).write_bytes(b"ORIGINAL\n")
        # sha256sum text-mode lines: the verifier reads exactly "*star.json", "trail " and " lead".
        body += f"{'1' * 64}  *star.json\n{'2' * 64}  trail \n{'3' * 64}   lead\n"
        (bin_dir / "SHA256SUMS").write_text(body)
        self.assertEqual(set(qa.parse_manifest(body)) - set(digs), {"*star.json", "trail ", " lead"})
        for name in ("*star.json", "trail ", " lead"):
            with self.subTest(name=name):
                rc = qa.main(["--bin-dir", str(bin_dir), "--no-smoke", "--expect-version", "0.0.1",
                              "--report-out", str(bin_dir / name)], runner=version_runner())
                self.assertEqual(rc, 2)
                self.assertEqual((bin_dir / name).read_bytes(), b"ORIGINAL\n")

    def test_implicit_cargo_toml_is_protected(self) -> None:
        repo = self.tmp / "repo"
        repo.mkdir()
        cargo = repo / "Cargo.toml"
        cargo.write_text('[workspace.package]\nversion = "0.0.1"\n')
        before = cargo.read_bytes()
        bin_dir = make_artifact(self.tmp)
        for extra in ([], ["--expect-version", "auto"]):
            with self.subTest(extra=extra):
                rc = qa.main(["--bin-dir", str(bin_dir), "--no-smoke", *extra, "--report-out", str(cargo)],
                             runner=version_runner(), repo_root=repo)
                self.assertEqual(rc, 2)
                self.assertEqual(cargo.read_bytes(), before)
                rc = qa.main(["--bin-dir", str(bin_dir), "--no-smoke", *extra, "--write-sha256sums", str(cargo)],
                             runner=version_runner(), repo_root=repo)
                self.assertEqual(rc, 2)
                self.assertEqual(cargo.read_bytes(), before)

    def test_argparse_errors_invalidate_stale_pass(self) -> None:
        bin_dir = make_artifact(self.tmp)
        out = self.tmp / "report.json"
        for argv in (["--bin-dir", str(bin_dir), "--bogus", "--report-out", str(out)],
                     [f"--report-out={out}"],  # neither --bin-dir nor --tarball
                     ["--bin-dir", str(bin_dir), "--max-cold-start-ms", "abc", "--report-o", str(out)],
                     ["--bin-dir", str(bin_dir), "--tarball", str(bin_dir), "--report-out", str(out)]):
            with self.subTest(argv=argv):
                out.write_text(json.dumps({"verdict": "PASS", "counts_for_gate": True}))
                self.assertEqual(qa.main(argv, runner=version_runner()), 2)
                rep = json.loads(out.read_text())
                self.assertEqual((rep["verdict"], rep["counts_for_gate"]), ("FAIL", False))
                self.assertIn("usage-error", report_codes(rep))

    def test_argparse_error_report_never_overwrites_an_input(self) -> None:
        bin_dir = make_artifact(self.tmp)
        sbom = self.tmp / "sbom.json"
        unknown = self.tmp / "unknown-input.json"
        for p in (sbom, unknown):
            p.write_text("{}")
        rk = (bin_dir / "rustkube").read_bytes()
        for argv, victim, want in (
            (["--bin-dir", str(bin_dir), "--sbom", str(sbom), "--bogus", "--report-out", str(sbom)], sbom, b"{}"),
            (["--bin-dir", str(bin_dir), "--bogus", "--report-out", str(bin_dir / "rustkube")], bin_dir / "rustkube", rk),
            (["--bin-dir", str(bin_dir), "--bogus-flag", str(unknown), "--report-out", str(unknown)], unknown, b"{}"),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(qa.main(argv, runner=version_runner()), 2)
                self.assertEqual(victim.read_bytes(), want)
        dest, ns, others = qa.prescan_argv(["--sbom=a", "--report-out", "r.json", "--bin-dir", "b"])
        self.assertEqual((dest, ns.sbom, ns.bin_dir), (pathlib.Path("r.json"), pathlib.Path("a"), pathlib.Path("b")))
        self.assertNotIn(pathlib.Path("r.json").absolute(), others)
        self.assertEqual(qa.prescan_argv(["--report-out", "--no-smoke"])[0], None)


_CANCEL_DRIVER = r'''
import json, pathlib, sys
sys.path.insert(0, sys.argv[1])
import qualify_artifact as qa
mode, server, work, tls, pid_file, gtmp = sys.argv[2:8]
with qa.cancellation_scope(redeliver=False):
    try:
        if mode == "smoke":
            qa.run_smoke(pathlib.Path(server),
                         qa.SmokeBudgets(idle_settle_s=60, ready_timeout_s=20, shutdown_timeout_s=5, watch_timeout_s=5),
                         pathlib.Path(work), extra_env={"FAKE_TLS_DIR": tls, "FAKE_PID_FILE": pid_file},
                         global_tmp_roots=[pathlib.Path(gtmp)])
        else:
            code = ("import os, pathlib, time; p = pathlib.Path(%r); t = p.with_name(p.name + '.tmp'); "
                    "t.write_text(str(os.getpid())); os.replace(t, p); time.sleep(60)") % pid_file
            qa.default_runner([sys.executable, "-c", code], 60.0)
    except qa.QualifyCancelled as e:
        print(json.dumps({"cancelled": e.signum}))
        sys.exit(3)
print(json.dumps({"cancelled": None}))
'''


def _wait_for_file(p: pathlib.Path, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while not p.exists():
        if time.monotonic() > deadline:
            raise AssertionError(f"{p} never appeared")
        time.sleep(0.02)


# ---------------------------------------------------------------------------
# Mutation checks (each seeded harness bug must be killed by the suite)
# ---------------------------------------------------------------------------


@unittest.skipIf(os.environ.get("RK_QUALIFY_MUTANT") or os.environ.get("RK_QUALIFY_SKIP_MUTATION"),
                 "running inside a mutant / mutation checks disabled")
class MutationTests(unittest.TestCase):
    def test_all_mutants_killed(self) -> None:
        # Mutants run at the same optimisation level as this suite (-O0/-O1/-O2).
        opt = ["-O"] * sys.flags.optimize
        r = subprocess.run([sys.executable, *opt, str(HERE / "mutation_check.py"), "--json", *opt],
                           capture_output=True, text=True, timeout=900)
        self.assertEqual(r.returncode, 0, r.stdout[-4000:] + r.stderr[-4000:])
        res = json.loads(r.stdout)
        self.assertGreaterEqual(len(res["mutants"]), 15)
        self.assertEqual([m["id"] for m in res["mutants"] if m["status"] != "killed"], [])


if __name__ == "__main__":
    unittest.main()

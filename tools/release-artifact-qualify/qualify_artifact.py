#!/usr/bin/env python3
"""Phase-3 test-gate `test-release-artifact-qualify`: qualify the exact release artifact.

Inspects ONE release artifact (`--tarball`, normally the deterministic tarball that
`package_rc.py package` builds from a cut release candidate's `bin/`, or a
smoke-only `--bin-dir`) and fails closed unless every gate passes:

  1. inventory  -- every shipped release binary (rustkube, rustkube-server-single,
                   rustkube-rt, rustkube-launch, rustkube-anchor) is present, a
                   regular non-symlink executable ELF, stripped, and within the
                   `scripts/ci-tier1.sh` size budget (48 MiB full server / 25 MiB agent; user decision 2026-12-08).
                   Multicall layout (RC manifest `multicall_aliases`, or without --rc a
                   rustkube-server-single symlink): ONE `rustkube` ELF whose size is
                   INFORMATIONAL against the 48 MiB full-server reference (user decision
                   2026-12-08: size cap removed for now; it is still fully read, staged and
                   ELF-checked up to a 256 MiB sanity cap, above which it fails
                   `too-large-to-qualify`); the agent budget is reported `not-applicable` (no
                   separate file). Every alias present must be declared and a symlink to
                   exactly `rustkube` (tarball: the only accepted link member); any other
                   link fails. Aliases are not in SHA256SUMS. `--version` runs for the
                   rustkube and rustkube-server-single roles via argv[0]; the smoke starts
                   the exe as argv[0] rustkube-server-single (the only role it starts:
                   anchor/rt/launch memory is reported as not measured). rc1-style 5-binary
                   artifacts are qualified exactly as before.
  2. manifest   -- a deterministic sha256sum(1)-compatible `SHA256SUMS` is
                   computed (optionally written) and, when present or required,
                   verified; its own SHA-256 is the `artifact_digest` that must be
                   identical across the conformance and chaos runs.
  3. elf        -- pure-Python ELF parse (optionally cross-checked against
                   `readelf -W -l -d`): ET_DYN PIE, non-executable PT_GNU_STACK,
                   PT_GNU_RELRO + BIND_NOW (full RELRO), no TEXTREL, no
                   RPATH/RUNPATH, single target machine, and DT_NEEDED limited to
                   the glibc/libgcc/libm/libdl/librt/libpthread runtime set.
  4. version    -- `--version` of the multicall binaries is non-empty, non-debug,
                   identical across binaries, matches the workspace version and
                   the pinned Kubernetes version.
  5. smoke      -- (default on, `--no-smoke` to skip) boots the exact
                   `rustkube-server-single server --single-node --fake-runtime
                   --ephemeral` on loopback, measures cold start to
                   `/readyz == 200` and idle `VmRSS`, checks `/version`, runs
                   ConfigMap CRUD + Watch, sends SIGTERM and requires rc == 0,
                   no surviving process-group members and zero leaked temp files.
  6. evidence   -- the SBOM (`--sbom`, exact SHA-256 of every binary; with `--rc` it must
                   also bind `rustkube:commit` to the RC commit) and the conformance, chaos and
                   three-node-efficiency `rustkube.release-evidence/v1` docs, all bound to
                   `artifact_digest`. Three-node idle wakeups (F-095 ruling 2026-12-09): the
                   hard rule is per node RustKube <= same-venue K3s (same scope, pods, window);
                   the ADR-024 `< 6/s` goal is reported as `adr_goal_6_per_s_met`, not enforced.
                   A node whose BPF maps were "not measured" is invalid evidence. PGO is NOT required (supervisor ruling 2026-12-08, homelab
                   cutover): `--pgo-provenance` is optional and informational; the report says
                   `"pgo": "none"` when it is absent, but a supplied doc must still be valid and
                   digest-bound or the run FAILs. `package_rc.py` produces all of these after the
                   cut from the RC's own binaries and gate outputs (no rebuild).

Writes a structured JSON report (`--report-out`). Exit codes: 0 PASS
(full qualification, `counts_for_gate: true`), 1 FAIL or PARTIAL-PASS
(does not satisfy the full gate), 2 usage/environment error. Talks only to
127.0.0.1; never contacts any remote host. Pure stdlib; no `assert`
statements (identical behaviour under -O/-OO).
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import errno
import fcntl
import hashlib
import http.client
import inspect
import io
import json
import math
import os
import pathlib
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

SCHEMA = "rustkube.release-artifact-qualify/v1"
GRAPH_NODE = "test-release-artifact-qualify"

MIB = 1024 * 1024
# Mirrors scripts/ci-tier1.sh `full_limit` / `agent_limit` (user decision 2026-12-08:
# full server <= 48 MiB, agent <= 25 MiB); test_unit.py fails if the two drift apart.
CI_TIER1_FULL_LIMIT_BYTES = 48 * MIB
CI_TIER1_AGENT_LIMIT_BYTES = 25 * MIB

# Pinned upstream version served by rk-apiserver (`KUBE_VERSION` in
# crates/rk-apiserver/src/discovery.rs); test_unit.py guards drift.
EXPECTED_KUBE_VERSION = "v1.37.3"
EXPECTED_VERSION_COMPILER = "rustc"
EXPECTED_VERSION_GIT_COMMIT = "rustkube"


@dataclass(frozen=True)
class BinarySpec:
    name: str
    budget_bytes: int
    tier: str
    # Regex for the single `--version` stdout line; group(1) = crate version.
    # None means the binary has no `--version` contract and is never executed.
    version_re: str | None = None
    # False: size is reported against budget_bytes but never fails the inventory gate (multicall exe, see
    # SIZE_INFORMATIONAL_REASON); the binary is still fully read, staged and ELF-checked up to
    # MAX_INFORMATIONAL_READ_BYTES.
    size_gate: bool = True


_SEMVER = r"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?(?:\+[0-9A-Za-z.]+)?)"

REQUIRED_BINARIES: tuple[BinarySpec, ...] = (
    BinarySpec("rustkube", CI_TIER1_AGENT_LIMIT_BYTES, "agent", rf"^rustkube {_SEMVER}$"),
    BinarySpec(
        "rustkube-server-single",
        CI_TIER1_FULL_LIMIT_BYTES,
        "full",
        rf"^rustkube-server-single {_SEMVER} \(kubernetes (v\d+\.\d+\.\d+)\)$",
    ),
    BinarySpec("rustkube-rt", CI_TIER1_AGENT_LIMIT_BYTES, "agent"),
    BinarySpec("rustkube-launch", CI_TIER1_AGENT_LIMIT_BYTES, "agent"),
    BinarySpec("rustkube-anchor", CI_TIER1_AGENT_LIMIT_BYTES, "agent"),
)
# ci-tier1.sh `RUSTKUBE_AGENT_BIN` default: budget-checked only when shipped.
OPTIONAL_BINARIES: tuple[BinarySpec, ...] = (
    BinarySpec("rustkube-agent", CI_TIER1_AGENT_LIMIT_BYTES, "agent"),
)
SERVER_BINARY = "rustkube-server-single"
# Single executable (tools/release-candidate/rc.py SHIPPED_BINARIES since t3/rc-single-binary): an RC whose manifest
# declares `multicall_aliases` ships ONE `rustkube` ELF whose role comes from argv[0]; the historical names are
# aliases (symlinks to exactly `rustkube`, never separate files). test_unit.py guards drift against rc.py.
MULTICALL_EXE = "rustkube"
MULTICALL_ALIASES: tuple[str, ...] = ("rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch")
# The multicall exe IS the server, so it is measured against the "full server <= 48 MiB" reference, but (user decision
# 2026-12-08, size cap removed for now) that is INFORMATIONAL, not a gate. The "agent <= 25 MiB" budget has no
# separate file to apply to: reported not-applicable with this reason, never silently passed.
MULTICALL_SPEC = BinarySpec(MULTICALL_EXE, CI_TIER1_FULL_LIMIT_BYTES, "full", rf"^rustkube {_SEMVER}$", size_gate=False)
SIZE_INFORMATIONAL_REASON = (
    "user decision 2026-12-08: binary size cap removed for now; multicall exe size reported informational "
    "against the 48 MiB reference (not a gate)"
)
# Sanity read cap for size_gate=False binaries: below it the file is fully read, staged and ELF-checked exactly like
# an in-budget binary; above it qualification refuses (`too-large-to-qualify`) instead of reading it into memory.
MAX_INFORMATIONAL_READ_BYTES = 256 * MIB
AGENT_BUDGET_NA_REASON = (
    "multicall artifact: the agent roles (agent, anchor, rt, launch) are argv[0] roles of the single rustkube exe, "
    "which is measured (informationally) against the full-server reference; there is no separate agent file"
)
SMOKE_ROLES = ("server", "anchor", "rt", "launch")
ROLES_NOT_STARTED_REASON = (
    "the loopback smoke runs `server --single-node --fake-runtime`: no anchor/rt/launch process is started"
)

# DT_NEEDED allowlist: glibc runtime + libgcc unwinder + program interpreters.
ALLOWED_NEEDED = frozenset(
    {
        "libc.so.6",
        "libm.so.6",
        "libgcc_s.so.1",
        "libdl.so.2",
        "librt.so.1",
        "libpthread.so.0",
        "ld-linux-x86-64.so.2",
        "ld-linux-aarch64.so.1",
    }
)
ALLOWED_MACHINES = {62: "x86_64", 183: "aarch64"}
# Full ELF identity tuple: (EI_CLASS, EI_DATA, e_machine).
# 2 = ELFCLASS64, 1 = ELFDATA2LSB (little-endian).
ALLOWED_ARCHS: dict[tuple[int, int, int], str] = {
    (2, 1, 62): "x86_64",
    (2, 1, 183): "aarch64",
}

_OPEN_RO_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
_OPEN_CREATE_EXCL_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_OPEN_PRIV_RW_FLAGS = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_OPEN_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_OPEN_EXEC_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)

VERSION_FORBIDDEN_MARKERS = ("debug", "dirty", "unknown")
MANIFEST_NAME = "SHA256SUMS"
RUN_DIR_PREFIX = "rk-qualify-"
GLOBAL_TMP_LEAK_RE = re.compile(r"^(rustkube|rk[-_.])")

# Input caps (zip-bomb / memory guards).
TARBALL_MAX_BYTES = 512 * MIB
TARBALL_MAX_MEMBERS = 4096
TARBALL_MAX_UNPACKED_BYTES = 1024 * MIB
SBOM_MAX_BYTES = 64 * MIB
EVIDENCE_MAX_BYTES = 16 * MIB

# Release-qualification evidence required by docs/build-graph/graph.yaml node
# `test-release-artifact-qualify` (exit_criteria; test_unit.py guards drift). A full
# `counts_for_gate: true` PASS needs ALL required evidence, verified and bound to `artifact_digest`.
# PGO is optional (supervisor ruling 2026-12-08): absent -> report `"pgo": "none"` and the gate can
# still count; supplied -> validated exactly like required evidence (an invalid doc FAILs the run).
EVIDENCE_SCHEMA = "rustkube.release-evidence/v1"
EVIDENCE_KINDS: tuple[str, ...] = ("pgo-provenance", "conformance", "chaos", "three-node-efficiency")
OPTIONAL_EVIDENCE: tuple[str, ...] = ("pgo-provenance",)
REQUIRED_GATE_EVIDENCE: tuple[str, ...] = ("tarball", "sbom") + tuple(
    k for k in EVIDENCE_KINDS if k not in OPTIONAL_EVIDENCE
)
# SBOM -> RC commit binding (CycloneDX metadata.properties / SPDX creationInfo.comment).
SBOM_COMMIT_PROPERTY = "rustkube:commit"
THREE_NODE_COUNT = 3
# "3-node PSS <= 384 MiB hard ceiling": the SUM of the three control-plane nodes' PSS, not per node.
MAX_CLUSTER_PSS_MIB = 384.0
MAX_BPF_MAPS_MIB_PER_NODE = 2.0  # "BPF maps <= 2 MiB/node"
# ADR-024 / graph.yaml "idle wakeups < 6/s" (strict). Since the F-095 ruling it is a REPORTED goal only
# (`adr_goal_6_per_s_met`), not a blocking budget. The rc2 hard gate is relative: per node, RustKube same-scope
# idle wakeups/s <= K3s same-scope idle wakeups/s from the same F-087 venue (`k3s_idle_wakeups_per_s`).
MAX_IDLE_WAKEUPS_PER_S = 6.0
IDLE_WAKEUPS_RULING = "F-095 ruling 2026-12-09: rc2 hard gate RK<=K3s same-scope; <6/s ADR goal tracked post-rc2"
MAX_SCHED_YIELD = 0  # "sched_yield == 0"

# ---------------------------------------------------------------------------
# Failure bookkeeping
# ---------------------------------------------------------------------------


@dataclass
class Failure:
    gate: str
    code: str
    detail: str
    binary: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {"gate": self.gate, "binary": self.binary, "code": self.code, "detail": self.detail}


class UsageError(Exception):
    """Bad CLI input or environment (exit code 2)."""


def log(msg: str) -> None:
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] [release-qualify] {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------------------
# ELF parsing (pure Python, ELF32/ELF64, LE/BE)
# ---------------------------------------------------------------------------

ELF_MAGIC = b"\x7fELF"
ET_EXEC = 2
ET_DYN = 3
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 1
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_RPATH = 15
DT_TEXTREL = 22
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_RUNPATH = 29
DT_FLAGS_1 = 0x6FFFFFFB
DF_TEXTREL = 0x4
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000
SHN_XINDEX = 0xFFFF


class ElfError(Exception):
    pass


@dataclass
class ElfInfo:
    elf_class: int
    elf_data: int
    e_type: int
    machine: int
    # e_entry: must fall inside an executable, file-backed PT_LOAD (see entry_in_exec_load).
    entry: int = 0
    # Size of the parsed ELF file: the entry's file offset must be a real byte of it.
    file_size: int = 0
    # (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)
    segments: list[tuple[int, int, int, int, int, int]] = field(default_factory=list)
    section_names: list[str] = field(default_factory=list)
    dynamic: list[tuple[int, int]] = field(default_factory=list)
    needed: list[str] = field(default_factory=list)
    rpaths: list[str] = field(default_factory=list)

    @property
    def arch_tuple(self) -> tuple[int, int, int]:
        return (self.elf_class, self.elf_data, self.machine)

    def seg_types(self) -> set[int]:
        return {s[0] for s in self.segments}

    def dyn_values(self, tag: int) -> list[int]:
        return [v for t, v in self.dynamic if t == tag]

    def dyn_flags(self, tag: int) -> int:
        out = 0
        for v in self.dyn_values(tag):
            out |= v
        return out

    @property
    def is_pie(self) -> bool:
        if self.e_type != ET_DYN:
            return False
        return PT_INTERP in self.seg_types() or bool(self.dyn_flags(DT_FLAGS_1) & DF_1_PIE)

    @property
    def gnu_stack_exec(self) -> bool | None:
        stacks = [s for s in self.segments if s[0] == PT_GNU_STACK]
        if not stacks:
            return None
        return any(s[1] & PF_X for s in stacks)

    @property
    def has_relro(self) -> bool:
        return any(s[0] == PT_GNU_RELRO and s[4] > 0 and s[5] > 0 for s in self.segments)

    @property
    def bind_now(self) -> bool:
        return (
            bool(self.dyn_values(DT_BIND_NOW))
            or bool(self.dyn_flags(DT_FLAGS) & DF_BIND_NOW)
            or bool(self.dyn_flags(DT_FLAGS_1) & DF_1_NOW)
        )

    @property
    def textrel(self) -> bool:
        return bool(self.dyn_values(DT_TEXTREL)) or bool(self.dyn_flags(DT_FLAGS) & DF_TEXTREL)

    @property
    def entry_in_exec_load(self) -> bool:
        """True iff e_entry is backed by a real instruction byte of an executable PT_LOAD (see _entry_file_backed)."""
        loads = [(fl, off, va, fsz, msz) for t, fl, off, va, fsz, msz in self.segments if t == PT_LOAD]
        return _entry_file_backed(self.entry, loads, self.file_size)

    @property
    def stripped(self) -> bool:
        return not any(n == ".symtab" or n.startswith(".debug") or n.startswith(".zdebug") for n in self.section_names)


def _entry_file_backed(entry: int, loads: list[tuple[int, int, int, int, int]], file_size: int) -> bool:
    """`loads` = (p_flags, p_offset, p_vaddr, p_filesz, p_memsz) of every PT_LOAD.

    True iff some PF_X PT_LOAD maps e_entry from the FILE: p_vaddr <= e_entry < p_vaddr + p_filesz
    (the zero-filled p_memsz tail has no instruction byte) AND the corresponding file offset
    p_offset + (e_entry - p_vaddr) lies strictly inside the actual file.
    """
    for p_flags, p_offset, p_vaddr, p_filesz, _p_memsz in loads:
        if not (p_flags & PF_X) or p_filesz <= 0:
            continue
        if p_vaddr <= entry < p_vaddr + p_filesz:
            if 0 <= p_offset + (entry - p_vaddr) < file_size:
                return True
    return False


def _unpack(fmt: str, data: bytes, off: int) -> tuple[Any, ...]:
    size = struct.calcsize(fmt)
    if off < 0 or off + size > len(data):
        raise ElfError(f"truncated ELF: need {size} bytes at offset {off}, file has {len(data)}")
    return struct.unpack_from(fmt, data, off)


def _cstr(data: bytes, off: int, limit: int | None = None) -> str:
    if off < 0 or off >= len(data):
        raise ElfError(f"string offset {off} outside file")
    end = data.find(b"\x00", off, limit if limit is not None else len(data))
    if end < 0:
        raise ElfError(f"unterminated string at offset {off}")
    return data[off:end].decode("utf-8", "replace")


def parse_elf(data: bytes) -> ElfInfo:
    if len(data) < 16 or data[:4] != ELF_MAGIC:
        raise ElfError("not an ELF file (bad magic)")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2):
        raise ElfError(f"unsupported EI_CLASS {ei_class}")
    if ei_data not in (1, 2):
        raise ElfError(f"unsupported EI_DATA {ei_data}")
    e = "<" if ei_data == 1 else ">"
    is64 = ei_class == 2
    if is64:
        (e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags, _ehsize, e_phentsize, e_phnum,
         e_shentsize, e_shnum, e_shstrndx) = _unpack(e + "HHIQQQIHHHHHH", data, 16)
        ph_fmt, sh_fmt, dyn_fmt = e + "IIQQQQQQ", e + "IIQQQQIIQQ", e + "qQ"
    else:
        (e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags, _ehsize, e_phentsize, e_phnum,
         e_shentsize, e_shnum, e_shstrndx) = _unpack(e + "HHIIIIIHHHHHH", data, 16)
        ph_fmt, sh_fmt, dyn_fmt = e + "IIIIIIII", e + "IIIIIIIIII", e + "iI"
    info = ElfInfo(
        elf_class=ei_class, elf_data=ei_data, e_type=e_type, machine=e_machine, entry=e_entry, file_size=len(data)
    )

    if e_phnum and e_phentsize < struct.calcsize(ph_fmt):
        raise ElfError(f"e_phentsize {e_phentsize} too small")
    for i in range(e_phnum):
        raw = _unpack(ph_fmt, data, e_phoff + i * e_phentsize)
        if is64:
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz = raw[:7]
        else:
            p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags = raw[:7]
        info.segments.append((p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz))

    # Section names (best effort: a fully section-stripped file has none).
    if e_shnum and e_shoff:
        if e_shentsize < struct.calcsize(sh_fmt):
            raise ElfError(f"e_shentsize {e_shentsize} too small")
        shdrs = [_unpack(sh_fmt, data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        strndx = shdrs[0][6] if e_shstrndx == SHN_XINDEX else e_shstrndx
        if 0 < strndx < len(shdrs):
            str_off, str_size = shdrs[strndx][4], shdrs[strndx][5]
            for sh in shdrs[1:]:
                if sh[0] >= str_size:
                    raise ElfError(f"section name offset {sh[0]} outside .shstrtab")
                info.section_names.append(_cstr(data, str_off + sh[0], str_off + str_size))

    dyn_segs = [s for s in info.segments if s[0] == PT_DYNAMIC]
    if dyn_segs:
        _, _, d_off, _, d_size, _ = dyn_segs[0]
        ent = struct.calcsize(dyn_fmt)
        for i in range(d_size // ent):
            tag, val = _unpack(dyn_fmt, data, d_off + i * ent)
            if tag == DT_NULL:
                break
            info.dynamic.append((tag, val))
        strtab = info.dyn_values(DT_STRTAB)
        strsz = info.dyn_values(DT_STRSZ)
        str_needing = [t for t, _ in info.dynamic if t in (DT_NEEDED, DT_RPATH, DT_RUNPATH)]
        if str_needing:
            if not strtab:
                raise ElfError("DT_NEEDED/DT_RUNPATH present but DT_STRTAB missing")
            str_off = _vaddr_to_offset(info, strtab[0])
            str_end = str_off + strsz[0] if strsz else None
            for tag, val in info.dynamic:
                if tag == DT_NEEDED:
                    info.needed.append(_cstr(data, str_off + val, str_end))
                elif tag in (DT_RPATH, DT_RUNPATH):
                    info.rpaths.append(_cstr(data, str_off + val, str_end))
    return info


def _vaddr_to_offset(info: ElfInfo, vaddr: int) -> int:
    for p_type, _flags, p_offset, p_vaddr, p_filesz, _memsz in info.segments:
        if p_type == PT_LOAD and p_vaddr <= vaddr < p_vaddr + p_filesz:
            return vaddr - p_vaddr + p_offset
    raise ElfError(f"vaddr {vaddr:#x} not covered by any PT_LOAD segment")


def check_elf_hardening(info: ElfInfo) -> list[tuple[str, str]]:
    """Returns (code, detail) for every hardening/linkage violation."""
    out: list[tuple[str, str]] = []
    if info.arch_tuple not in ALLOWED_ARCHS:
        out.append(
            (
                "unexpected-machine",
                f"ELF arch (class={info.elf_class}, data={info.elf_data}, e_machine={info.machine}) "
                f"not in {sorted(ALLOWED_ARCHS.values())}",
            )
        )
    if not info.entry_in_exec_load:
        out.append(
            (
                "bad-entry",
                f"e_entry {info.entry:#x} is not backed by a file byte of an executable (PF_X) PT_LOAD "
                "(p_vaddr <= e_entry < p_vaddr + p_filesz, file offset < file size)",
            )
        )
    if info.e_type != ET_DYN:
        out.append(("not-pie", f"e_type={info.e_type} (ET_EXEC={ET_EXEC}); release binaries must be ET_DYN PIE"))
    elif not info.is_pie:
        out.append(("not-pie", "ET_DYN without PT_INTERP or DF_1_PIE (shared object, not a PIE executable)"))
    stack_exec = info.gnu_stack_exec
    if stack_exec is None:
        out.append(("no-gnu-stack", "PT_GNU_STACK missing: kernel may default to an executable stack"))
    elif stack_exec:
        out.append(("exec-stack", "PT_GNU_STACK has PF_X (executable stack, NX disabled)"))
    if not info.has_relro:
        out.append(("no-relro", "PT_GNU_RELRO missing"))
    if not info.bind_now:
        out.append(("no-bind-now", "no DT_BIND_NOW / DF_BIND_NOW / DF_1_NOW: partial RELRO only"))
    if info.textrel:
        out.append(("textrel", "DT_TEXTREL / DF_TEXTREL present (writable text relocations)"))
    if info.rpaths:
        out.append(("rpath", f"DT_RPATH/DT_RUNPATH present: {info.rpaths}"))
    for lib in info.needed:
        if lib not in ALLOWED_NEEDED:
            out.append(("forbidden-needed", f"unexpected DT_NEEDED {lib!r} (allowed: {sorted(ALLOWED_NEEDED)})"))
    if not info.stripped:
        names = [n for n in info.section_names if n == ".symtab" or n.startswith((".debug", ".zdebug"))]
        out.append(("not-stripped", f"symbol/debug sections present: {names[:6]}"))
    return out


# ---------------------------------------------------------------------------
# readelf cross-check (independent second parser)
# ---------------------------------------------------------------------------


_READELF_MACHINE_MAP: dict[str, int] = {
    "advanced micro devices x86-64": 62,
    "amd x86-64": 62,
    "aarch64": 183,
    "arm": 40,
    "intel 80386": 3,
    "risc-v": 243,
}


def parse_readelf(text: str, file_size: int | None = None) -> dict[str, Any]:
    """Extracts the hardening and architecture facts from `readelf -W -h -l -d` output.

    `entry_in_exec_load` is derived independently from readelf's own executable LOAD rows and
    `file_size` (None when the size is unknown or readelf printed no entry point).
    """
    loads: list[tuple[int, int, int, int, int]] = []
    facts: dict[str, Any] = {
        "elf_class": None,
        "elf_data": None,
        "machine": None,
        "e_type_dyn": None,
        "entry": None,
        "gnu_stack_exec": None,
        "relro": False,
        "bind_now": False,
        "needed": [],
    }
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"^Class:\s+(\S+)", s)
        if m:
            cls = m.group(1)
            facts["elf_class"] = 2 if cls == "ELF64" else (1 if cls == "ELF32" else cls)
            continue
        m = re.match(r"^Data:\s+(.+)$", s)
        if m:
            dval = m.group(1).lower()
            if "little endian" in dval:
                facts["elf_data"] = 1
            elif "big endian" in dval:
                facts["elf_data"] = 2
            else:
                facts["elf_data"] = m.group(1).strip()
            continue
        m = re.match(r"^Machine:\s+(.+)$", s)
        if m:
            mval = m.group(1).strip()
            low = mval.lower()
            if low in _READELF_MACHINE_MAP:
                facts["machine"] = _READELF_MACHINE_MAP[low]
            else:
                unk = re.search(r"<unknown>:\s*(0x[0-9a-fA-F]+|\d+)", mval)
                facts["machine"] = int(unk.group(1), 0) if unk else mval
            continue
        m = re.match(r"^Entry point address:\s+(0x[0-9a-fA-F]+|\d+)\s*$", s)
        if m:
            facts["entry"] = int(m.group(1), 0)
            continue
        m = re.match(r"^Type:\s+(\S+)", s)
        if m:
            facts["e_type_dyn"] = m.group(1) == "DYN"
            continue
        m = re.match(r"^Elf file type is (\S+)", s)
        if m:
            facts["e_type_dyn"] = m.group(1) == "DYN"
            continue
        tokens = s.split()
        if tokens and tokens[0] == "LOAD" and len(tokens) >= 8:
            try:
                off, vaddr, filesz, memsz = (int(tokens[i], 16) for i in (1, 2, 4, 5))
            except ValueError:
                continue
            loads.append((PF_X if "E" in "".join(tokens[6:-1]) else 0, off, vaddr, filesz, memsz))
            continue
        if tokens and tokens[0] == "GNU_STACK" and len(tokens) >= 8:
            flags = "".join(tokens[6:-1])
            facts["gnu_stack_exec"] = bool(facts["gnu_stack_exec"]) or "E" in flags
            continue
        if tokens and tokens[0] == "GNU_RELRO" and len(tokens) >= 6:
            try:
                filesz = int(tokens[4], 0)
                memsz = int(tokens[5], 0)
            except ValueError:
                filesz, memsz = 0, 0
            if filesz > 0 and memsz > 0:
                facts["relro"] = True
            continue
        m = re.search(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", s)
        if m:
            facts["needed"].append(m.group(1))
            continue
        if re.search(r"\(BIND_NOW\)", s):
            facts["bind_now"] = True
        elif re.search(r"\(FLAGS\)\s+.*\bBIND_NOW\b", s):
            facts["bind_now"] = True
        elif re.search(r"\(FLAGS_1\)\s+Flags:.*\bNOW\b", s):
            facts["bind_now"] = True
    facts["entry_in_exec_load"] = (
        None
        if file_size is None or not isinstance(facts["entry"], int)
        else _entry_file_backed(facts["entry"], loads, file_size)
    )
    return facts


def readelf_crosscheck(
    path: pathlib.Path, info: ElfInfo, readelf: str, *, fd: int | None = None
) -> list[tuple[str, str]]:
    """Cross-checks `info` against readelf; with `fd`, readelf reads the pinned file via /proc/self/fd."""
    target = f"/proc/self/fd/{fd}" if fd is not None else str(path)
    try:
        proc = subprocess.run(
            [readelf, "-W", "-h", "-l", "-d", target],
            capture_output=True,
            text=True,
            timeout=30,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            check=False,
            pass_fds=(fd,) if fd is not None else (),
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return [("readelf-failed", f"{readelf}: {e}")]
    if proc.returncode != 0:
        return [("readelf-failed", f"rc={proc.returncode}: {proc.stderr.strip()[:300]}")]
    try:
        file_size = os.fstat(fd).st_size if fd is not None else os.stat(path).st_size
    except OSError as e:
        return [("readelf-failed", f"cannot size {target}: {e}")]
    facts = parse_readelf(proc.stdout, file_size)
    ours = {
        "elf_class": info.elf_class,
        "elf_data": info.elf_data,
        "machine": info.machine,
        "e_type_dyn": info.e_type == ET_DYN,
        "entry": info.entry,
        "entry_in_exec_load": info.entry_in_exec_load,
        "gnu_stack_exec": info.gnu_stack_exec,
        "relro": info.has_relro,
        "bind_now": info.bind_now,
        "needed": list(info.needed),
    }
    diffs = [f"{k}: python={ours[k]!r} readelf={facts[k]!r}" for k in ours if ours[k] != facts[k]]
    return [("readelf-mismatch", "; ".join(diffs))] if diffs else []


# ---------------------------------------------------------------------------
# SHA256SUMS manifest
# ---------------------------------------------------------------------------

_MANIFEST_LINE = re.compile(r"^([0-9a-f]{64}) [ *](.+)$")


def render_manifest(digests: dict[str, str]) -> str:
    """Deterministic sha256sum(1)-compatible manifest, sorted by byte order of name."""
    return "".join(f"{digests[n]}  {n}\n" for n in sorted(digests, key=lambda n: n.encode()))


def _safe_basename(name: str) -> bool:
    return bool(name) and name not in (".", "..") and "/" not in name and "\\" not in name and "\x00" not in name


def parse_manifest(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = _MANIFEST_LINE.match(line)
        if not m:
            raise ValueError(f"line {lineno}: malformed SHA256SUMS entry {line!r}")
        digest, name = m.group(1), m.group(2)
        if not _safe_basename(name):
            raise ValueError(f"line {lineno}: unsafe file name {name!r} (must be a bare basename)")
        if name in out:
            raise ValueError(f"line {lineno}: duplicate entry for {name!r}")
        out[name] = digest
    return out


_LENIENT_MANIFEST_LINE = re.compile(r"^\s*[0-9A-Fa-f]{1,128}[ \t]+(.*)$")


def declared_manifest_names(text: str) -> list[str]:
    """Every file name a manifest *declares*, even on malformed/mismatching lines (report-out protection).

    A superset by construction: for every line it yields the name EXACTLY as parse_manifest() /
    _MANIFEST_LINE would read it (leading/trailing spaces and a leading `*` preserved), plus every
    lenient variant (marker stripped, whitespace trimmed, `./` dropped) so entries that later fail
    verification, or that another sha256sum dialect reads differently, are still protected.
    """
    out: list[str] = []

    def add(name: str) -> None:
        if _safe_basename(name) and name not in out:
            out.append(name)

    lines = text.splitlines() + [ln.rstrip("\r") for ln in text.split("\n")]
    for line in lines:
        exact = _MANIFEST_LINE.match(line)
        if exact:
            add(exact.group(2))
        m = _LENIENT_MANIFEST_LINE.match(line)
        if not m:
            continue
        raw = m.group(1)
        for cand in (raw, raw.lstrip("*"), raw.strip(), raw.lstrip(" \t*").rstrip(), raw.strip().lstrip("*")):
            add(cand)
            if cand.startswith("./"):
                add(cand[2:])
    return out


def _safe_open_reg(path: pathlib.Path | str, *, dir_fd: int | None = None) -> tuple[int, os.stat_result]:
    """Opens a regular non-symlink file safely (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)."""
    fd = os.open(path, _OPEN_RO_FLAGS, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"{path} is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def _read_all_fd(fd: int) -> bytes:
    chunks: list[bytes] = []
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def _sha256_fd(fd: int) -> str:
    h = hashlib.sha256()
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        h.update(chunk)
    return h.hexdigest()


def _sha256_pread(fd: int) -> str:
    """SHA-256 of the whole file behind `fd` from offset 0 (does not move the file offset)."""
    h = hashlib.sha256()
    off = 0
    while True:
        chunk = os.pread(fd, 1 << 20, off)
        if not chunk:
            break
        h.update(chunk)
        off += len(chunk)
    return h.hexdigest()


def _is_executable_stat(st: os.stat_result) -> bool:
    if not (st.st_mode & 0o111):
        return False
    euid = os.geteuid()
    if euid == 0:
        return True
    if st.st_uid == euid:
        return bool(st.st_mode & stat.S_IXUSR)
    egid = os.getegid()
    if st.st_gid == egid or st.st_gid in os.getgroups():
        return bool(st.st_mode & stat.S_IXGRP)
    return bool(st.st_mode & stat.S_IXOTH)


def _verify_source_unchanged(
    path: pathlib.Path, expected_id: tuple[int, int], expected_digest: str
) -> str | None:
    """Returns a failure detail if path changed type, (st_dev, st_ino), or content digest."""
    try:
        fd, st = _safe_open_reg(path)
    except OSError as e:
        return f"{path} changed or became inaccessible ({e})"
    try:
        got_id = (st.st_dev, st.st_ino)
        if got_id != expected_id:
            return f"{path} inode changed ({expected_id} -> {got_id})"
        got_digest = _sha256_fd(fd)
        if got_digest != expected_digest:
            return f"{path} digest changed ({expected_digest} -> {got_digest})"
    finally:
        os.close(fd)
    return None


def _resolve_no_final_symlink(p: pathlib.Path) -> pathlib.Path:
    return p.parent.resolve() / p.name


def _check_output_dest_safe(dest: pathlib.Path, label: str) -> None:
    try:
        st = os.lstat(dest)
    except FileNotFoundError:
        return
    except OSError as e:
        raise UsageError(f"{label} {dest}: {e}") from e
    if stat.S_ISLNK(st.st_mode):
        raise UsageError(f"{label} {dest} is a symlink; refusing to write")
    if stat.S_ISDIR(st.st_mode):
        raise UsageError(f"{label} {dest} is a directory; refusing to write")


def _find_aliased_path(
    dest: pathlib.Path,
    protected_paths: list[pathlib.Path],
    protected_ids: set[tuple[int, int]] | None = None,
) -> pathlib.Path | None:
    """Returns the conflicting path if `dest` aliases any protected path (realpath or dev/ino)."""
    dest_cands: set[pathlib.Path] = {_resolve_no_final_symlink(dest)}
    try:
        dest_cands.add(dest.resolve())
    except OSError:
        pass
    dest_ids: set[tuple[int, int]] = set()
    for stat_fn in (os.lstat, os.stat):
        try:
            st = stat_fn(dest)
            dest_ids.add((st.st_dev, st.st_ino))
        except OSError:
            pass
    if protected_ids and (dest_ids & protected_ids):
        return dest
    for prot in protected_paths:
        prot_cands: set[pathlib.Path] = {_resolve_no_final_symlink(prot)}
        try:
            prot_cands.add(prot.resolve())
        except OSError:
            pass
        if dest_cands & prot_cands:
            return prot
        for stat_fn in (os.lstat, os.stat):
            try:
                pst = stat_fn(prot)
                if (pst.st_dev, pst.st_ino) in dest_ids:
                    return prot
            except OSError:
                pass
    return None


class DirSyncError(OSError):
    """os.replace() already committed the new file, but fsync of its directory failed (not durable)."""


def _atomic_write_text(
    dest: pathlib.Path, text: str, *, commit_guard: Callable[[], bool] | None = None
) -> bool:
    """Atomically and DURABLY writes UTF-8 text at `dest`.

    Exclusive 0600 private temp file in dest's directory (pinned by FD) -> write -> fsync(file)
    -> `commit_guard()` checked immediately before the rename (True aborts: the temp file is
    removed, nothing is committed, returns False) -> os.replace -> fsync(directory), so the
    rename itself survives a crash. A failing directory fsync raises DirSyncError (the rename
    already happened; the caller must treat the new content as not durable).
    """
    _check_output_dest_safe(dest, "output path")
    parent = dest.parent
    pfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    try:
        data = text.encode("utf-8")
        tmp_name: str | None = None
        fd = -1
        for _ in range(32):
            cand = f".{dest.name}.{secrets.token_hex(12)}.tmp"
            try:
                fd = os.open(cand, _OPEN_CREATE_EXCL_FLAGS, 0o600, dir_fd=pfd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_name is None:
            raise OSError(f"could not create exclusive temp file in {parent}")
        try:
            view = memoryview(data)
            written = 0
            while written < len(data):
                written += os.write(fd, view[written:])
            os.fsync(fd)
            os.close(fd)
            fd = -1
            _check_output_dest_safe(dest, "output path")
            if commit_guard is not None and commit_guard():
                return False
            os.replace(tmp_name, dest.name, src_dir_fd=pfd, dst_dir_fd=pfd)
            tmp_name = None
        finally:
            if fd >= 0:
                os.close(fd)
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=pfd)
                except OSError:
                    pass
        try:
            os.fsync(pfd)
        except OSError as e:
            raise DirSyncError(e.errno or errno.EIO, f"fsync of directory {parent} failed after rename: {e}") from e
        return True
    finally:
        os.close(pfd)


def sha256_file(path: pathlib.Path) -> str:
    fd, _st = _safe_open_reg(path)
    try:
        return _sha256_fd(fd)
    finally:
        os.close(fd)


def verify_manifest(
    manifest: dict[str, str],
    actual: dict[str, str],
    bin_dir: pathlib.Path,
    *,
    verified_extra: dict[str, str] | None = None,
    verified_ids: dict[str, tuple[int, int]] | None = None,
) -> list[tuple[str, str, str | None]]:
    """(code, detail, binary) for every mismatch between manifest and the files on disk."""
    out: list[tuple[str, str, str | None]] = []
    for name, actual_hex in sorted(actual.items()):
        expected = manifest.get(name)
        if expected is None:
            out.append(("manifest-missing-entry", f"{name} not listed in {MANIFEST_NAME}", name))
            continue
        if expected != actual_hex:
            out.append(("manifest-mismatch", f"{name}: manifest {expected} != actual {actual_hex}", name))
    for name, expected in sorted(manifest.items()):
        if name in actual:
            continue
        p = bin_dir / name
        try:
            fd, cst = _safe_open_reg(p)
        except OSError:
            out.append(("manifest-missing-file", f"{name} listed but not a regular file in bin-dir", name))
            continue
        try:
            got = _sha256_fd(fd)
        finally:
            os.close(fd)
        if got != expected:
            out.append(("manifest-mismatch", f"{name}: manifest {expected} != actual {got}", name))
        else:
            if verified_extra is not None:
                verified_extra[name] = got
            if verified_ids is not None:
                verified_ids[name] = (cst.st_dev, cst.st_ino)
    return out


# ---------------------------------------------------------------------------
# Cancellation: record-only SIGINT/SIGTERM handlers + explicit checkpoints
# ---------------------------------------------------------------------------

_CANCEL_SIGNALS = (signal.SIGINT, signal.SIGTERM)


class QualifyCancelled(KeyboardInterrupt):
    """Raised at an explicit cancellation checkpoint after SIGINT/SIGTERM was recorded."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"cancelled by signal {signum}")
        self.signum = signum


class _CancelState:
    def __init__(self) -> None:
        self.depth = 0
        self.pending: int | None = None


_CANCEL = _CancelState()


def _record_cancel_signal(signum: int, _frame: Any) -> None:
    # Never raises: a signal can therefore never interrupt spawn -> handle registration or
    # teardown/reap. It is acted on only at explicit _cancel_checkpoint() calls.
    if _CANCEL.pending is None:
        _CANCEL.pending = signum


def _cancel_checkpoint() -> None:
    if _CANCEL.pending is not None:
        raise QualifyCancelled(_CANCEL.pending)


def cancel_pending() -> int | None:
    return _CANCEL.pending


def _pending_cancel_signal() -> int | None:
    """A cancellation signal that has ARRIVED: recorded by the handler, or still held pending by
    the kernel because it is blocked (see _cancel_signals_blocked). None if neither."""
    if _CANCEL.pending is not None:
        return _CANCEL.pending
    sigpending = getattr(signal, "sigpending", None)
    if sigpending is not None:
        held = sorted(int(s) for s in sigpending() if s in _CANCEL_SIGNALS)
        if held:
            return held[0]
    return None


@contextlib.contextmanager
def _cancel_signals_blocked() -> Iterator[None]:
    """Blocks SIGINT/SIGTERM in this thread for a commit section; arrivals stay kernel-pending
    (visible to _pending_cancel_signal) and are delivered to the record-only handler on exit."""
    mask = getattr(signal, "pthread_sigmask", None)
    if mask is None:
        yield
        return
    old = mask(signal.SIG_BLOCK, set(_CANCEL_SIGNALS))
    try:
        yield
    finally:
        mask(signal.SIG_SETMASK, old)


def _ensure_sigchld_default() -> None:
    """An inherited SIGCHLD=SIG_IGN (or SA_NOCLDWAIT) makes the kernel auto-reap our children,
    freeing their pid/pgid/sid for reuse while Popen still believes them unreaped. Reset it to
    SIG_DFL (main thread only); fail closed if that is impossible."""
    cur = signal.getsignal(signal.SIGCHLD)
    if callable(cur) or cur == signal.SIG_DFL:
        return
    if threading.current_thread() is not threading.main_thread():
        raise OSError(errno.EINVAL, "SIGCHLD is ignored and cannot be reset outside the main thread")
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)


@contextlib.contextmanager
def cancellation_scope(*, redeliver: bool = True) -> Iterator[None]:
    """Installs record-only SIGINT/SIGTERM handlers for the outermost scope (main thread only).

    Inside the scope signals only set a flag, so spawning a child and registering its handle,
    and the whole teardown/reap, are never interrupted. On exit of the outermost scope the
    original handlers are restored and, if `redeliver`, a recorded signal is re-raised to them
    only AFTER all cleanup ran (KeyboardInterrupt for SIGINT, default termination for SIGTERM).
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    if _CANCEL.depth > 0:
        _CANCEL.depth += 1
        try:
            yield
        finally:
            _CANCEL.depth -= 1
        return
    old: dict[int, Any] = {}
    for sig in _CANCEL_SIGNALS:
        old[sig] = signal.getsignal(sig)
        signal.signal(sig, _record_cancel_signal)
    _CANCEL.depth = 1
    _CANCEL.pending = None
    try:
        yield
    finally:
        _CANCEL.depth = 0
        for sig, handler in old.items():
            signal.signal(sig, handler if handler is not None else signal.SIG_DFL)
        pending, _CANCEL.pending = _CANCEL.pending, None
        if pending is not None and redeliver:
            signal.raise_signal(pending)


def _interruptible_sleep(seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while True:
        _cancel_checkpoint()
        left = deadline - time.monotonic()
        if left <= 0:
            return
        time.sleep(min(0.05, left))


# ---------------------------------------------------------------------------
# Owned-process tracking (pidfd, unreaped leader, run token) -- never by pathname
# ---------------------------------------------------------------------------


class UnsignalableError(OSError):
    """No verified pidfd for the target: it is NEVER signalled by a (recyclable) numeric pid."""


class ProcessStateUnknown(OSError):
    """/proc could not be listed/read: owned-process state is unknown (teardown must fail)."""


def _pidfd_open(pid: int) -> int | None:
    """pidfd for `pid` (raises ProcessLookupError if gone); None where pidfds are unavailable."""
    fn = getattr(os, "pidfd_open", None)
    if fn is None:
        return None
    try:
        return fn(pid)
    except ProcessLookupError:
        raise
    except OSError:
        return None


def _send_signal(pid: int, pidfd: int | None, sig: int) -> None:
    """Signals ONLY through a pidfd (immune to pid reuse); raises ProcessLookupError if gone and
    UnsignalableError when no pidfd exists. There is deliberately no numeric kill() fallback."""
    send = getattr(signal, "pidfd_send_signal", None)
    if pidfd is None or send is None:
        raise UnsignalableError(errno.ENOSYS, f"no verified pidfd for pid {pid}; refusing numeric kill()")
    send(pidfd, sig)


# Exit status reported when our child was reaped by someone else (auto-reap): never "clean".
LOST_CHILD_RC = -65536


def _status_from_waitid(r: Any) -> int | None:
    if r is None:
        return None
    if r.si_code == os.CLD_EXITED:
        return int(r.si_status)
    if r.si_code in (os.CLD_KILLED, os.CLD_DUMPED):
        return -int(r.si_status)
    return None


def _exit_status_nowait(proc: subprocess.Popen[Any]) -> int | None:
    """Exit status of an exited child WITHOUT reaping it (the zombie keeps its pid/pgid/sid reserved).

    ECHILD means the child was reaped behind our back (its status is lost): LOST_CHILD_RC.
    """
    if proc.returncode is not None:
        return proc.returncode
    try:
        r = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return proc.returncode if proc.returncode is not None else LOST_CHILD_RC
    return _status_from_waitid(r)


def _leader_unreaped(proc: subprocess.Popen[Any], pidfd: int | None) -> bool:
    """True iff the leader is provably still OUR unreaped child (running or zombie), verified via
    waitid(P_PIDFD, WNOWAIT): only then are its pid/pgid/sid reserved against reuse."""
    if proc.returncode is not None or pidfd is None or not hasattr(os, "P_PIDFD"):
        return False
    try:
        os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except OSError:
        return False
    return True


def _wait_exit_nowait(proc: subprocess.Popen[Any], timeout: float) -> int | None:
    """Waits (cancellable) for the child to exit without reaping it; None on timeout."""
    deadline = time.monotonic() + timeout
    while True:
        rc = _exit_status_nowait(proc)
        if rc is not None:
            return rc
        if time.monotonic() >= deadline:
            return None
        _cancel_checkpoint()
        time.sleep(0.01)


def _reap(proc: subprocess.Popen[Any], timeout: float) -> bool:
    """Reaps the leader; False when it could not be reaped within `timeout` (a teardown failure)."""
    if proc.returncode is not None:
        return True
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        return False
    return True


def _spawn(cmd: list[str], *, exec_fd: int | None, **kw: Any) -> tuple[subprocess.Popen[Any], int | None]:
    """Spawns `cmd` in a new session; with `exec_fd`, execs the pinned file via /proc/self/fd.

    Callers run inside cancellation_scope(), so SIGINT/SIGTERM cannot fire between the fork and
    the caller storing the returned handle (which is then always torn down).
    """
    _ensure_sigchld_default()
    popen_kw = dict(kw)
    if exec_fd is not None:
        popen_kw["executable"] = f"/proc/self/fd/{exec_fd}"
        popen_kw["pass_fds"] = (exec_fd,)
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, start_new_session=True, **popen_kw)
    try:
        pidfd = _pidfd_open(proc.pid)
    except ProcessLookupError:
        pidfd = None
    return proc, pidfd


def _read_proc_stat_entry(pid_dir: pathlib.Path) -> tuple[str, int, int, int, int] | None:
    """Returns (state, ppid, pgrp, sid, starttime) from /proc/<pid>/stat; None if unreadable."""
    try:
        return _read_proc_stat_strict(pid_dir)
    except OSError:
        return None


def _read_proc_stat_strict(pid_dir: pathlib.Path) -> tuple[str, int, int, int, int] | None:
    """Like _read_proc_stat_entry but fail-closed: None ONLY for a confirmed exit (ENOENT/ESRCH);
    any other read error or an unparsable record raises ProcessStateUnknown."""
    try:
        text = (pid_dir / "stat").read_text(encoding="utf-8", errors="replace")
    except (FileNotFoundError, ProcessLookupError):
        return None
    except OSError as e:
        raise ProcessStateUnknown(e.errno or errno.EIO, f"cannot read {pid_dir}/stat: {e}") from e
    rparen = text.rfind(")")
    fields = text[rparen + 2 :].split() if rparen >= 0 else []
    if len(fields) <= 19:
        raise ProcessStateUnknown(errno.EIO, f"malformed {pid_dir}/stat: {text[:120]!r}")
    try:
        return (fields[0], int(fields[1]), int(fields[2]), int(fields[3]), int(fields[19]))
    except ValueError as e:
        raise ProcessStateUnknown(errno.EIO, f"malformed {pid_dir}/stat: {text[:120]!r}") from e


def _find_owned(
    leader_pid: int,
    *,
    run_token: str | None = None,
    tracked: dict[int, int] | None = None,
    exclude_leader: bool = False,
    leader_reserved: bool = False,
    proc_root: pathlib.Path = pathlib.Path("/proc"),
) -> dict[int, int]:
    """Live (non-zombie) processes provably owned by ONE qualifier launch: pid -> starttime.

    Ownership is proven only by: the secret per-launch RK_QUALIFY_RUN_ID token in the
    environment; a (pid, starttime) identity tracked while it was owned; being forked by a LIVE
    owned process (verified parent chain within one /proc snapshot); and -- ONLY while
    `leader_reserved` (the caller verified via waitid(P_PIDFD, WNOWAIT) that the leader is still
    our unreaped child, so its ids cannot be recycled) -- being the leader or a member of its
    session / process group. Once the leader is reaped, numeric pid/pgid/sid matching is off.
    NEVER by cwd or any other mutable pathname.

    Raises ProcessStateUnknown when /proc cannot be listed or an entry cannot be read; an
    entry that vanished (ENOENT/ESRCH) is a confirmed exit. A process whose environ is not
    readable (non-dumpable) carries no token evidence; it can still match by the other rules.
    """
    my_uid = os.getuid()
    my_pid = os.getpid()
    token_needle = f"RK_QUALIFY_RUN_ID={run_token}".encode() if run_token else None
    procs: dict[int, tuple[str, int, int, int, int]] = {}
    try:
        entries = sorted(os.listdir(proc_root))
    except OSError as e:
        raise ProcessStateUnknown(e.errno or errno.EIO, f"cannot list {proc_root}: {e}") from e
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == my_pid:
            continue
        try:
            if os.stat(proc_root / name).st_uid != my_uid:
                continue
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError as e:
            raise ProcessStateUnknown(e.errno or errno.EIO, f"cannot stat {proc_root / name}: {e}") from e
        parsed = _read_proc_stat_strict(proc_root / name)
        if parsed is not None:
            procs[pid] = parsed

    matched: set[int] = set()
    for pid, (_state, _ppid, pgrp, sid, starttime) in procs.items():
        if leader_reserved and (pid == leader_pid or pgrp == leader_pid or sid == leader_pid):
            matched.add(pid)
            continue
        if tracked and tracked.get(pid) == starttime:
            matched.add(pid)
            continue
        if token_needle is not None:
            try:
                env_bytes = (proc_root / str(pid) / "environ").read_bytes()
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                env_bytes = b""
            except OSError as e:
                raise ProcessStateUnknown(e.errno or errno.EIO, f"cannot read {proc_root}/{pid}/environ: {e}") from e
            if token_needle in env_bytes.split(b"\x00"):
                matched.add(pid)
    changed = True
    while changed:
        changed = False
        for pid, (_state, ppid, _pgrp, _sid, _starttime) in procs.items():
            if pid not in matched and ppid in matched and procs[ppid][0] != "Z":
                matched.add(pid)
                changed = True
    out: dict[int, int] = {}
    for pid in matched:
        if exclude_leader and pid == leader_pid:
            continue
        entry = procs[pid]
        if entry[0] != "Z":
            out[pid] = entry[4]
    return out


def _signal_identity(pid: int, starttime: int, sig: int, proc_root: pathlib.Path = pathlib.Path("/proc")) -> bool:
    """Signals (pid, starttime) only: open a pidfd FIRST, then re-verify starttime, then signal the pidfd.

    Returns False when the process exists but cannot be signalled through a verified pidfd
    (it is then a survivor; never signalled by numeric pid). True when signalled or gone.
    """
    try:
        pidfd = _pidfd_open(pid)
    except ProcessLookupError:
        return True
    if pidfd is None:
        return False
    try:
        cur = _read_proc_stat_entry(proc_root / str(pid))
        if cur is None or cur[4] != starttime or cur[0] == "Z":
            return True
        _send_signal(pid, pidfd, sig)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    finally:
        os.close(pidfd)
    return True


def _kill_owned(
    proc: subprocess.Popen[Any],
    *,
    pidfd: int | None,
    run_token: str | None,
    tracked: dict[int, int] | None,
    proc_root: pathlib.Path = pathlib.Path("/proc"),
    rounds: int = 50,
) -> dict[int, int]:
    """SIGKILLs every process owned by this launch; returns survivors (empty on success).

    killpg() targets only the leader's own group, and only while waitid(P_PIDFD, WNOWAIT) proves
    the leader is still our unreaped child (so the pgid cannot have been recycled). Every other
    process -- and the leader itself -- is signalled only through a verified pidfd. Processes that
    cannot be signalled that way stay survivors. Raises ProcessStateUnknown if /proc stays
    unreadable (unknown state is never reported as a clean teardown).
    """
    leader = proc.pid
    my_pgid = os.getpgrp()
    survivors: dict[int, int] = {}
    unknown: ProcessStateUnknown | None = None
    for _ in range(rounds):
        reserved = _leader_unreaped(proc, pidfd)
        if reserved:
            if leader not in (my_pgid, os.getpid()):
                try:
                    os.killpg(leader, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            try:
                _send_signal(leader, pidfd, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            survivors = _find_owned(
                leader, run_token=run_token, tracked=tracked, leader_reserved=reserved, proc_root=proc_root
            )
        except ProcessStateUnknown as e:
            unknown = e
            time.sleep(0.02)
            continue
        unknown = None
        if not survivors:
            return {}
        unsignalable: set[int] = set()
        for pid, starttime in survivors.items():
            if pid == leader and reserved:
                continue  # already SIGKILLed through its own pidfd above
            if not _signal_identity(pid, starttime, signal.SIGKILL, proc_root):
                unsignalable.add(pid)
        if unsignalable and unsignalable == set(survivors):
            return survivors  # nothing left that can be signalled safely: fail closed now
        time.sleep(0.02)
    if unknown is not None:
        raise unknown
    return survivors


def deliver_sigterm_attributed(
    proc: subprocess.Popen[Any], pidfd: int | None, *, stop_timeout_s: float = 5.0
) -> tuple[bool, str]:
    """Delivers SIGTERM such that the server's subsequent exit is provably AFTER our signal.

    kill(2) / pidfd_send_signal(2) on an exited-but-unreaped child (zombie) succeed silently, so
    a successful send proves nothing. Protocol: (1) WNOWAIT check it has not exited; (2) SIGSTOP
    (uncatchable) and wait (WNOWAIT) for the group-stop report -- an exited process can never
    report stopped; (3) queue SIGTERM while it is frozen; (4) SIGCONT. An exit observed before the
    stop report, or ESRCH from any send, means the server exited spontaneously (returns False).
    """
    pid = proc.pid
    rc = _exit_status_nowait(proc)
    if rc is not None:
        return False, f"server already exited rc={rc} before SIGTERM"
    try:
        _send_signal(pid, pidfd, signal.SIGSTOP)
    except ProcessLookupError:
        return False, "ESRCH on SIGSTOP: server already exited before SIGTERM"
    except UnsignalableError as e:
        return False, f"SIGTERM not attributable: {e}"
    deadline = time.monotonic() + stop_timeout_s
    while True:
        try:
            r = os.waitid(os.P_PID, pid, os.WEXITED | os.WSTOPPED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            return False, "server was reaped before SIGTERM"
        if r is not None:
            if r.si_code == os.CLD_STOPPED:
                break
            if r.si_code in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED):
                return False, f"server exited rc={_status_from_waitid(r)} before SIGTERM could be delivered"
        if time.monotonic() >= deadline:
            try:
                _send_signal(pid, pidfd, signal.SIGCONT)
            except ProcessLookupError:
                pass
            return False, f"server did not stop within {stop_timeout_s}s; SIGTERM delivery not attributable"
        time.sleep(0.002)
    term_err: str | None = None
    try:
        _send_signal(pid, pidfd, signal.SIGTERM)
    except ProcessLookupError:
        term_err = "ESRCH on SIGTERM: server already exited"
    try:
        _send_signal(pid, pidfd, signal.SIGCONT)
    except ProcessLookupError:
        # The stopped server vanished before it could be resumed: the resume (and with it any
        # SIGTERM handling) is unconfirmed -- never credited.
        return False, term_err or "ESRCH on SIGCONT: server vanished before resume; SIGTERM handling unconfirmed"
    if term_err is not None:
        return False, term_err
    return True, ""


# ---------------------------------------------------------------------------
# Pinned private directories + mount-aware FD-relative removal
# ---------------------------------------------------------------------------


@dataclass
class PinnedDir:
    """A private 0700 directory pinned by FD; `(dev, ino)` is its identity."""

    path: pathlib.Path
    parent_fd: int
    name: str
    fd: int
    dev: int
    ino: int

    def close(self) -> None:
        for attr in ("fd", "parent_fd"):
            v = getattr(self, attr)
            if v >= 0:
                try:
                    os.close(v)
                except OSError:
                    pass
                setattr(self, attr, -1)


def _pin_new_dir(parent: pathlib.Path, prefix: str) -> PinnedDir:
    parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    try:
        name = ""
        for _ in range(64):
            cand = prefix + secrets.token_hex(8)
            try:
                os.mkdir(cand, 0o700, dir_fd=parent_fd)
            except FileExistsError:
                continue
            name = cand
            break
        if not name:
            raise OSError(errno.EEXIST, f"could not create a private directory in {parent}")
        fd = os.open(name, _OPEN_DIR_FLAGS, dir_fd=parent_fd)
        try:
            os.fchmod(fd, 0o700)
            st = os.fstat(fd)
        except BaseException:
            os.close(fd)
            raise
    except BaseException:
        os.close(parent_fd)
        raise
    return PinnedDir(pathlib.Path(os.path.realpath(parent)) / name, parent_fd, name, fd, st.st_dev, st.st_ino)


def _open_private_dir(path: pathlib.Path | str, *, dir_fd: int | None = None) -> int:
    """Opens a directory O_DIRECTORY|O_NOFOLLOW and requires it to be ours with mode 0700 (no group/other)."""
    fd = os.open(path, _OPEN_DIR_FLAGS, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(errno.ENOTDIR, f"{path} is not a directory")
        if st.st_uid != os.geteuid():
            raise OSError(errno.EPERM, f"{path} is not owned by uid {os.geteuid()}")
        if st.st_mode & 0o077:
            raise OSError(errno.EPERM, f"{path} is not private (mode {stat.filemode(st.st_mode)})")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _make_private_subdir(parent_fd: int, name: str) -> int:
    os.mkdir(name, 0o700, dir_fd=parent_fd)
    return _open_private_dir(name, dir_fd=parent_fd)


def _write_exclusive_at(dir_fd: int, name: str, data: bytes, mode: int = 0o600) -> None:
    """Creates `name` in the pinned dir exclusively (O_CREAT|O_EXCL|O_NOFOLLOW).

    A pre-existing entry (symlink, hard link to a foreign file, stale copy) is unlinked first --
    unlinkat only drops OUR directory entry, never touching the file it pointed at.
    """
    try:
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    fd = os.open(name, _OPEN_CREATE_EXCL_FLAGS, mode, dir_fd=dir_fd)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)


def _pread_all(fd: int) -> bytes:
    chunks: list[bytes] = []
    off = 0
    while True:
        chunk = os.pread(fd, 1 << 20, off)
        if not chunk:
            break
        chunks.append(chunk)
        off += len(chunk)
    return b"".join(chunks)


class MountInspectionError(OSError):
    """The mount table could not be read/parsed: callers must fail closed (never delete)."""


def _unescape_mount_field(raw: bytes) -> bytes:
    return re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m.group(1), 8)]), raw)


MOUNTINFO_PATH = pathlib.Path("/proc/self/mountinfo")
_MI_NUM = re.compile(rb"[0-9]+")
_MI_DEV = re.compile(rb"[0-9]+:[0-9]+")
_MI_OPTIONAL = re.compile(rb"[a-z_]+(?::[0-9]+)?")
# A mount root is an absolute path, or the d_dname() form of a bind-mounted nsfs file ("net:[4026531833]").
_MI_PSEUDO_ROOT = re.compile(rb"[a-z_]+:\[[0-9]+\]")


def _parse_mountinfo_record(line: bytes) -> bytes:
    """Strictly validates ONE /proc/self/mountinfo record; returns its (unescaped) mount point.

    Format (proc(5)): mount-ID parent-ID major:minor root mount-point options [optional...] -
    fstype source super-options. Any deviation raises MountInspectionError (fail closed).
    """
    f = line.split(b" ")
    if len(f) < 10:
        raise MountInspectionError(errno.EIO, f"mountinfo record has {len(f)} fields (< 10): {line[:160]!r}")
    if not (_MI_NUM.fullmatch(f[0]) and _MI_NUM.fullmatch(f[1])):
        raise MountInspectionError(errno.EIO, f"mountinfo record has a non-numeric mount/parent id: {line[:160]!r}")
    if not _MI_DEV.fullmatch(f[2]):
        raise MountInspectionError(errno.EIO, f"mountinfo record has a malformed major:minor: {line[:160]!r}")
    if not (f[3].startswith(b"/") or _MI_PSEUDO_ROOT.fullmatch(f[3])) or not f[4].startswith(b"/"):
        raise MountInspectionError(errno.EIO, f"mountinfo record has a non-absolute root/mount point: {line[:160]!r}")
    if not f[5]:
        raise MountInspectionError(errno.EIO, f"mountinfo record has empty mount options: {line[:160]!r}")
    try:
        sep = f.index(b"-", 6)
    except ValueError:
        raise MountInspectionError(errno.EIO, f"mountinfo record lacks the '-' separator: {line[:160]!r}") from None
    if not all(_MI_OPTIONAL.fullmatch(o) for o in f[6:sep]):
        raise MountInspectionError(errno.EIO, f"mountinfo record has malformed optional fields: {line[:160]!r}")
    if len(f) - sep - 1 != 3 or not f[sep + 1] or not f[sep + 3]:
        raise MountInspectionError(errno.EIO, f"mountinfo record has a malformed fstype/source/options tail: {line[:160]!r}")
    return _unescape_mount_field(f[4])


def _find_submounts(root: pathlib.Path, mounts_path: pathlib.Path | None = None) -> list[str]:
    """Scans /proc/self/mountinfo (raw bytes) for any mount at or beneath `root`.

    EVERY record is validated (_parse_mountinfo_record) before any result is returned, and the
    table must end with a newline (a truncated final record fails). Raises MountInspectionError
    when the table is unreadable, empty, truncated, or contains ANY malformed record.
    """
    path = MOUNTINFO_PATH if mounts_path is None else mounts_path
    try:
        data = path.read_bytes()
    except OSError as e:
        raise MountInspectionError(errno.EIO, f"cannot read mount table {path}: {e}") from e
    if not data.strip():
        raise MountInspectionError(errno.EIO, f"mount table {path} is empty")
    if not data.endswith(b"\n"):
        raise MountInspectionError(errno.EIO, f"mount table {path} is truncated (no final newline)")
    root_bytes = os.fsencode(os.path.realpath(root))
    prefix = root_bytes.rstrip(b"/") + b"/"
    mount_points = [_parse_mountinfo_record(line) for line in data[:-1].split(b"\n")]
    hits = [os.fsdecode(mp) for mp in mount_points if mp == root_bytes or mp.startswith(prefix)]
    return sorted(set(hits))


def _inspect_mounts(pinned: PinnedDir) -> list[str]:
    """Mounts under the pinned dir (by its original AND current path); raises MountInspectionError."""
    try:
        cur = os.readlink(f"/proc/self/fd/{pinned.fd}")
    except OSError as e:
        raise MountInspectionError(errno.EIO, f"cannot resolve pinned dir fd: {e}") from e
    hits = set(_find_submounts(pinned.path))
    if cur != str(pinned.path):
        hits |= set(_find_submounts(pathlib.Path(cur)))
    return sorted(hits)


def _fd_mnt_id(fd: int) -> int | None:
    try:
        text = pathlib.Path(f"/proc/self/fdinfo/{fd}").read_text()
    except OSError:
        return None
    m = re.search(r"^mnt_id:\s*(\d+)\s*$", text, re.M)
    return int(m.group(1)) if m else None


_MAX_TREE_DEPTH = 64


def _list_dir_fresh(dfd: int) -> list[str]:
    """Lists the pinned dir via a FRESH open of "." relative to it.

    Some filesystems (btrfs) snapshot the readdir range when a directory is opened, so a long-lived
    pinned FD would not list entries created after it was opened.
    """
    lfd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0), dir_fd=dfd)
    try:
        a, b = os.fstat(lfd), os.fstat(dfd)
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
            raise OSError(errno.EXDEV, "directory identity changed while listing")
        with os.scandir(lfd) as it:
            return [e.name for e in it]
    finally:
        os.close(lfd)


def _remove_dir_contents(dfd: int, root_dev: int, root_mnt: int, errs: list[str], rel: str, depth: int) -> None:
    if depth > _MAX_TREE_DEPTH:
        errs.append(f"{rel}: tree deeper than {_MAX_TREE_DEPTH}; refusing")
        return
    for _pass in range(8):
        try:
            names = _list_dir_fresh(dfd)
        except OSError as e:
            errs.append(f"{rel or '.'}: {e}")
            return
        if not names:
            return
        before = len(errs)
        _remove_entries(dfd, names, root_dev, root_mnt, errs, rel, depth)
        if len(errs) != before:
            return
    errs.append(f"{rel or '.'}: entries keep reappearing; refusing")


def _remove_entries(
    dfd: int, names: list[str], root_dev: int, root_mnt: int, errs: list[str], rel: str, depth: int
) -> None:
    for name in names:
        child = f"{rel}/{name}" if rel else name
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        except OSError as e:
            errs.append(f"{child}: {e}")
            continue
        if not stat.S_ISDIR(st.st_mode):
            try:
                os.unlink(name, dir_fd=dfd)
            except FileNotFoundError:
                pass
            except OSError as e:
                errs.append(f"{child}: {e}")
            continue
        if st.st_dev != root_dev:
            errs.append(f"{child}: different st_dev (mount boundary); refusing to descend")
            continue
        try:
            cfd = os.open(name, _OPEN_DIR_FLAGS, dir_fd=dfd)
        except OSError as e:
            errs.append(f"{child}: {e}")
            continue
        try:
            cst = os.fstat(cfd)
            if (cst.st_dev, cst.st_ino) != (st.st_dev, st.st_ino):
                errs.append(f"{child}: replaced while removing; refusing")
                continue
            if _fd_mnt_id(cfd) != root_mnt:
                errs.append(f"{child}: different mount id (mount boundary); refusing to descend")
                continue
            try:
                os.fchmod(cfd, 0o700)
            except OSError:
                pass
            before = len(errs)
            _remove_dir_contents(cfd, root_dev, root_mnt, errs, child, depth + 1)
            if len(errs) != before:
                continue
            # The child FD stays open across rmdir: only st_nlink == 0 on OUR pinned inode proves
            # the entry removed was this directory (not one swapped in under the same name).
            try:
                os.rmdir(name, dir_fd=dfd)
            except OSError as e:
                errs.append(f"{child}: {e}")
                continue
            if os.fstat(cfd).st_nlink != 0:
                errs.append(f"{child}: rmdir removed a different directory (pinned inode still linked)")
        finally:
            os.close(cfd)


def safe_remove_tree(pinned: PinnedDir) -> list[str]:
    """Removes a pinned private directory through its directory FD.

    Only unlinkat()/openat(O_NOFOLLOW) relative to pinned FDs are used, symlinks are never
    followed, and no directory on a different device or mount id is ever entered. The final
    rmdir happens only if the parent's entry still names the pinned (st_dev, st_ino).
    Returns the list of problems (empty on success).
    """
    root_mnt = _fd_mnt_id(pinned.fd)
    if root_mnt is None:
        return [f"{pinned.path}: cannot determine mount id; refusing removal"]
    errs: list[str] = []
    _remove_dir_contents(pinned.fd, pinned.dev, root_mnt, errs, "", 0)
    if errs:
        return errs
    try:
        st = os.stat(pinned.name, dir_fd=pinned.parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return [f"{pinned.path}: directory entry vanished (renamed away); pinned directory not removed"]
    except OSError as e:
        return [f"{pinned.path}: {e}"]
    if (st.st_dev, st.st_ino) != (pinned.dev, pinned.ino):
        return [f"{pinned.path}: entry now names a different inode; refusing rmdir"]
    try:
        os.rmdir(pinned.name, dir_fd=pinned.parent_fd)
    except OSError as e:
        return [f"{pinned.path}: {e}"]
    # pinned.fd (root) stays open across the rmdir: success is reported only when OUR pinned
    # inode is now unlinked, never merely because some entry with that name was removed.
    try:
        nlink = os.fstat(pinned.fd).st_nlink
    except OSError as e:
        return [f"{pinned.path}: cannot verify removal: {e}"]
    if nlink != 0:
        return [f"{pinned.path}: rmdir removed a different directory (pinned inode still has {nlink} links)"]
    return []


def cleanup_pinned_dir(pinned: PinnedDir) -> tuple[str | None, list[str]]:
    """(refusal_code, details): never deletes when the mount table is unreadable or any mount is inside."""
    try:
        mounts = _inspect_mounts(pinned)
    except MountInspectionError as e:
        return "mount-inspection-failed", [str(e)]
    if mounts:
        return "leaked-mounts", mounts
    errs = safe_remove_tree(pinned)
    if errs:
        return "cleanup-failed", errs
    return None, []


# ---------------------------------------------------------------------------
# Version / provenance
# ---------------------------------------------------------------------------

Runner = Callable[..., tuple[int, str, str]]


def default_runner(cmd: list[str], timeout: float, *, exec_fd: int | None = None) -> tuple[int, str, str]:
    """Runs a probe (`--version`) in a private pinned cwd; owned processes never outlive it.

    With `exec_fd` the exact pinned staged file is executed via /proc/self/fd (argv[0] = cmd[0]).
    Raises OSError if teardown could not prove every owned process dead or the cwd removed.
    """
    with cancellation_scope():
        run_token = secrets.token_hex(12)
        pinned = _pin_new_dir(pathlib.Path(tempfile.gettempdir()), RUN_DIR_PREFIX + "ver-")
        proc: subprocess.Popen[Any] | None = None
        pidfd: int | None = None
        out_fd = err_fd = -1
        completed = False
        try:
            out_fd = os.open("stdout", _OPEN_PRIV_RW_FLAGS, 0o600, dir_fd=pinned.fd)
            err_fd = os.open("stderr", _OPEN_PRIV_RW_FLAGS, 0o600, dir_fd=pinned.fd)
            env = {
                "PATH": "/usr/bin:/bin",
                "LC_ALL": "C",
                "HOME": str(pinned.path),
                "TMPDIR": str(pinned.path),
                "RK_QUALIFY_RUN_ID": run_token,
            }
            proc, pidfd = _spawn(cmd, exec_fd=exec_fd, stdout=out_fd, stderr=err_fd, cwd=str(pinned.path), env=env)
            rc = _wait_exit_nowait(proc, timeout)
            if rc is None:
                raise subprocess.TimeoutExpired(cmd, timeout)
            out = _pread_all(out_fd).decode("utf-8", "replace")
            err = _pread_all(err_fd).decode("utf-8", "replace")
            completed = True
        finally:
            survivors: dict[int, int] = {}
            teardown_errs: list[str] = []
            if proc is not None:
                try:
                    survivors = _kill_owned(proc, pidfd=pidfd, run_token=run_token, tracked=None)
                except ProcessStateUnknown as e:
                    teardown_errs.append(f"owned-process state unknown: {e}")
                if not _reap(proc, 5.0):
                    teardown_errs.append(f"probe leader {proc.pid} not reaped within 5s")
            for fd in (pidfd, out_fd, err_fd):
                if fd is not None and fd >= 0:
                    os.close(fd)
            refusal, details = cleanup_pinned_dir(pinned)
            pinned.close()
        if survivors:
            raise OSError(errno.EBUSY, f"probe processes survived SIGKILL: {sorted(survivors)}")
        if teardown_errs:
            raise OSError(errno.EBUSY, f"probe teardown unconfirmed: {teardown_errs}")
        if refusal is not None:
            raise OSError(errno.EBUSY, f"probe cwd {pinned.path} not removed ({refusal}): {details[:4]}")
        if not completed:  # pragma: no cover - the try block either returned values or raised
            raise OSError(errno.EIO, "probe did not complete")
        return rc, out, err


def check_version_output(spec: BinarySpec, rc: int, stdout: str) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    fails: list[tuple[str, str]] = []
    rec: dict[str, Any] = {"rc": rc, "stdout": stdout.strip()[:200]}
    if rc != 0:
        fails.append(("version-rc", f"--version exited rc={rc}"))
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        fails.append(("version-empty", "--version printed nothing"))
        return rec, fails
    if len(lines) != 1:
        fails.append(("version-format", f"expected exactly one line, got {len(lines)}"))
    lowered = stdout.lower()
    for marker in VERSION_FORBIDDEN_MARKERS:
        if marker in lowered:
            fails.append(("version-debug", f"--version contains {marker!r}: {lines[0]!r}"))
    m = re.match(spec.version_re or "$^", lines[0].strip())
    if not m:
        fails.append(("version-format", f"{lines[0]!r} does not match {spec.version_re}"))
        return rec, fails
    rec["version"] = m.group(1)
    if m.lastindex and m.lastindex >= 2:
        rec["kubernetes"] = m.group(2)
        if m.group(2) != EXPECTED_KUBE_VERSION:
            fails.append(("version-kube", f"kubernetes {m.group(2)} != pinned {EXPECTED_KUBE_VERSION}"))
    return rec, fails


def workspace_version(repo_root: pathlib.Path) -> str | None:
    cargo = repo_root / "Cargo.toml"
    try:
        text = cargo.read_text()
    except OSError:
        return None
    m = re.search(r"^\[workspace\.package\]\s*$(.*?)^\[", text + "\n[", re.M | re.S)
    if not m:
        return None
    v = re.search(r'^version\s*=\s*"([^"]+)"', m.group(1), re.M)
    return v.group(1) if v else None


# ---------------------------------------------------------------------------
# Live smoke: exact rustkube-server-single on loopback
# ---------------------------------------------------------------------------


@dataclass
class SmokeBudgets:
    max_cold_start_ms: float = 5000.0
    max_idle_rss_kib: int = 96 * 1024
    idle_settle_s: float = 2.0
    ready_timeout_s: float = 60.0
    shutdown_timeout_s: float = 30.0
    watch_timeout_s: float = 15.0
    max_idle_wakeups_per_s: float | None = None

    def __post_init__(self) -> None:
        for fname in (
            "max_cold_start_ms",
            "idle_settle_s",
            "ready_timeout_s",
            "shutdown_timeout_s",
            "watch_timeout_s",
        ):
            val = getattr(self, fname)
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val <= 0:
                raise ValueError(f"{fname} must be a finite number > 0 (got {val!r})")
        if isinstance(self.max_idle_rss_kib, bool) or not isinstance(self.max_idle_rss_kib, int) or self.max_idle_rss_kib <= 0:
            raise ValueError(f"max_idle_rss_kib must be an integer > 0 (got {self.max_idle_rss_kib!r})")
        if self.max_idle_wakeups_per_s is not None:
            val = self.max_idle_wakeups_per_s
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val <= 0:
                raise ValueError(f"max_idle_wakeups_per_s must be a finite number > 0 (got {val!r})")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def read_proc_status(pid: int, proc_root: pathlib.Path = pathlib.Path("/proc")) -> dict[str, int]:
    out: dict[str, int] = {}
    text = (proc_root / str(pid) / "status").read_text()
    for line in text.splitlines():
        k, _, v = line.partition(":")
        parts = v.split()
        if k in ("VmRSS", "VmHWM", "Threads", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches") and parts:
            try:
                out[k] = int(parts[0])
            except ValueError:
                pass
    return out


def read_pss_kib(pid: int, proc_root: pathlib.Path = pathlib.Path("/proc")) -> int | None:
    try:
        text = (proc_root / str(pid) / "smaps_rollup").read_text()
    except OSError:
        return None
    m = re.search(r"^Pss:\s+(\d+)\s+kB", text, re.M)
    return int(m.group(1)) if m else None


def read_proc_status_path(path: pathlib.Path) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in path.read_text().splitlines():
        k, _, v = line.partition(":")
        parts = v.split()
        if parts and parts[0].isdigit():
            out[k] = int(parts[0])
    return out


def scan_global_tmp(roots: list[pathlib.Path]) -> set[str]:
    uid = os.getuid()
    out: set[str] = set()
    for root in roots:
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for e in entries:
            if not GLOBAL_TMP_LEAK_RE.match(e.name) or e.name.startswith(RUN_DIR_PREFIX):
                continue
            try:
                if e.lstat().st_uid != uid:
                    continue
            except OSError:
                continue
            out.add(str(e))
    return out


def list_tree(root: pathlib.Path) -> list[str]:
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        for n in dirnames + filenames:
            out.append(os.path.relpath(os.path.join(dirpath, n), root))
    return sorted(out)


class KubeconfigUrlMismatchError(ValueError):
    """Kubeconfig server URL does not match the assigned loopback host/port."""


class ApiClient:
    def __init__(self, tls: dict[str, Any]) -> None:
        self.host = str(tls["host"])
        self.port = int(tls["port"])
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(tls["ca.crt"]))
        if "client.crt" in tls and "client.key" in tls:
            ctx.load_cert_chain(certfile=str(tls["client.crt"]), keyfile=str(tls["client.key"]))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        self.ctx = ctx
        self.token = tls.get("token")

    def headers(self, body: bool) -> dict[str, str]:
        h = {"Accept": "application/json"}
        if body:
            h["Content-Type"] = "application/json"
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    def connect(self, timeout: float) -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)

    def request(self, method: str, path: str, body: Any = None, timeout: float = 10.0) -> tuple[int, Any]:
        conn = self.connect(timeout)
        try:
            payload = None if body is None else json.dumps(body, separators=(",", ":")).encode()
            conn.request(method, path, body=payload, headers=self.headers(body is not None))
            resp = conn.getresponse()
            raw = resp.read()
        finally:
            conn.close()
        if not raw:
            return resp.status, None
        try:
            return resp.status, json.loads(raw)
        except ValueError:
            return resp.status, raw.decode("utf-8", "replace")


def _cm(name: str, data: dict[str, str], rv: str | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name, "namespace": "default", "labels": {"app": "rk-release-qualify"}}
    if rv is not None:
        meta["resourceVersion"] = rv
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta, "data": data}


def sample_ctxt_switches(pid: int, proc_root: pathlib.Path = pathlib.Path("/proc")) -> dict[int, int] | None:
    """Per-thread (voluntary + nonvoluntary) context switches: tid -> count.

    None when the sample is missing or not fully readable (no task dir, empty task list, an
    unreadable status, or a status lacking either counter). A thread that exited between the
    listing and the read is skipped (it no longer exists), never counted as 0.
    """
    task_dir = proc_root / str(pid) / "task"
    try:
        names = os.listdir(task_dir)
    except OSError:
        return None
    out: dict[int, int] = {}
    for n in names:
        if not n.isdigit():
            return None
        try:
            st = read_proc_status_path(task_dir / n / "status")
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            return None
        vol = st.get("voluntary_ctxt_switches")
        nonvol = st.get("nonvoluntary_ctxt_switches")
        if vol is None or nonvol is None:
            return None
        out[int(n)] = vol + nonvol
    return out or None


def wakeup_delta(start: dict[int, int] | None, end: dict[int, int] | None) -> tuple[int | None, str | None]:
    """(delta, None) for valid samples, else (None, reason).

    Per-thread deltas must be >= 0, and every thread of the start sample must still exist at the
    end (an exited thread's switches are lost, so dropping it could turn a busy window into a pass).
    """
    if not start:
        return None, "start context-switch sample missing, empty, or unreadable"
    if not end:
        return None, "end context-switch sample missing, empty, or unreadable"
    exited = sorted(set(start) - set(end))
    if exited:
        # A thread that exited inside the window took its context switches with it.
        return None, f"thread(s) {exited[:8]} exited during the measurement window; wakeups unmeasurable"
    total = 0
    for tid, cnt in sorted(end.items()):
        base = start.get(tid, 0)
        if cnt < base:
            return None, f"negative context-switch delta for tid {tid} ({base} -> {cnt})"
        total += cnt - base
    return total, None


def extract_kubeconfig_tls(
    kubeconfig: pathlib.Path,
    tls_dir: pathlib.Path,
    *,
    expected_host: str | None = None,
    expected_port: int | None = None,
    tls_fd: int | None = None,
    kubeconfig_dir_fd: int | None = None,
) -> dict[str, Any]:
    """Validates the kubeconfig server URL and writes its TLS material into a PRIVATE pinned dir.

    With `tls_fd` (a pinned 0700 dir created before the server started) every credential file is
    created exclusively via openat(dir_fd) and returned as /proc/self/fd/<tls_fd>/<name> paths.
    Without it, `tls_dir` must be (or is created as) a real 0700 directory owned by us -- a
    symlink, foreign or group/other-accessible directory is refused.
    """
    if kubeconfig_dir_fd is not None:
        fd, _st = _safe_open_reg(kubeconfig.name, dir_fd=kubeconfig_dir_fd)
    else:
        fd, _st = _safe_open_reg(kubeconfig)
    try:
        text = _read_all_fd(fd).decode("utf-8")
    finally:
        os.close(fd)

    def field_of(key: str) -> str | None:
        m = re.search(r"^\s*" + re.escape(key) + r":\s*(\S+)\s*$", text, re.M)
        return m.group(1).strip().strip("\"'") if m else None

    server = field_of("server")
    if not server:
        raise ValueError("server URL missing from kubeconfig")
    u = urllib.parse.urlsplit(server)
    if (
        u.scheme != "https"
        or u.hostname is None
        or u.port is None
        or u.username is not None
        or u.password is not None
        or u.path not in ("", "/")
        or u.query
        or u.fragment
    ):
        raise ValueError(f"unsupported server URL {server!r}")
    if u.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"refusing non-loopback server URL {server!r}")
    if expected_host is not None and u.hostname != expected_host:
        raise KubeconfigUrlMismatchError(
            f"kubeconfig server host {u.hostname!r} != assigned {expected_host!r} ({server!r})"
        )
    if expected_port is not None and u.port != expected_port:
        raise KubeconfigUrlMismatchError(
            f"kubeconfig server port {u.port} != assigned {expected_port} ({server!r})"
        )
    own_fd = -1
    if tls_fd is None:
        try:
            os.mkdir(tls_dir, 0o700)
        except FileExistsError:
            pass
        own_fd = _open_private_dir(tls_dir)
        dir_fd = own_fd
    else:
        dir_fd = tls_fd
    out: dict[str, Any] = {"host": u.hostname, "port": u.port, "token": field_of("token")}
    try:
        for key, fname in (
            ("certificate-authority-data", "ca.crt"),
            ("client-certificate-data", "client.crt"),
            ("client-key-data", "client.key"),
        ):
            val = field_of(key)
            if val is None:
                if key == "certificate-authority-data":
                    raise ValueError("certificate-authority-data missing from kubeconfig")
                continue
            _write_exclusive_at(dir_fd, fname, base64.b64decode(val, validate=True))
            out[fname] = pathlib.Path(f"/proc/self/fd/{tls_fd}") / fname if tls_fd is not None else tls_dir / fname
    finally:
        if own_fd >= 0:
            os.close(own_fd)
    if "client.crt" not in out and not out["token"]:
        raise ValueError("kubeconfig has neither client certificate nor token")
    return out


def _as_dict(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


_WATCH_OBJECT_EVENTS = ("ADDED", "MODIFIED", "DELETED")


def object_meta_problem(obj: Any) -> str | None:
    """None iff `obj` is an API object with a metadata dict carrying non-empty string name, uid
    and resourceVersion (no coercion: a non-string is malformed)."""
    if not isinstance(obj, dict):
        return f"object is {type(obj).__name__}, not a JSON object"
    meta = obj.get("metadata")
    if not isinstance(meta, dict):
        return f"metadata is {type(meta).__name__}, not a JSON object"
    for key in ("name", "uid", "resourceVersion"):
        v = meta.get(key)
        if not isinstance(v, str) or not v:
            return f"metadata.{key} {v!r} is not a non-empty string"
    return None


def watch_event_problem(ev: Any) -> str | None:
    """None iff `ev` is a well-formed object watch event (validated BEFORE any name filtering)."""
    if not isinstance(ev, dict):
        return f"event is {type(ev).__name__}, not a JSON object"
    etype = ev.get("type")
    if not isinstance(etype, str):
        return f"event type {etype!r} is not a string"
    if etype not in _WATCH_OBJECT_EVENTS:
        return f"unexpected event type {etype!r}"
    why = object_meta_problem(ev.get("object"))
    return f"{etype} object: {why}" if why else None


def crud_watch_smoke(client: ApiClient, watch_timeout_s: float) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    """ConfigMap create/get/list/update/delete with a live watch observing MODIFIED then DELETED.

    Every decoded API value is type-checked; malformed responses become failures, never exceptions.
    """
    fails: list[tuple[str, str]] = []
    rec: dict[str, Any] = {}
    name = f"rk-qualify-{secrets.token_hex(4)}"
    base = "/api/v1/namespaces/default/configmaps"
    st, obj = client.request("POST", base, _cm(name, {"k": "v1"}))
    rec["create_status"] = st
    if st != 201 or not isinstance(obj, dict):
        fails.append(("crud-create", f"POST {base} HTTP {st}"))
        return rec, fails
    rv1 = str(_as_dict(obj.get("metadata")).get("resourceVersion") or "")
    if not rv1:
        fails.append(("crud-create", "created object has no resourceVersion"))
        return rec, fails
    st, got = client.request("GET", f"{base}/{name}")
    if st != 200 or not isinstance(got, dict) or got.get("data") != {"k": "v1"}:
        fails.append(("crud-get", f"GET HTTP {st} data={got.get('data') if isinstance(got, dict) else got!r}"))
    st, lst = client.request("GET", base)
    items = lst.get("items") if isinstance(lst, dict) else None
    if not isinstance(items, list):
        fails.append(("crud-list", f"LIST HTTP {st}: malformed items {str(items)[:120]}"))
    else:
        # EVERY item is validated before filtering by name: one malformed item fails the list.
        item_problems = [f"item {i}: {why}" for i, why in enumerate(map(object_meta_problem, items)) if why]
        if item_problems:
            fails.append(("crud-list", f"LIST HTTP {st}: malformed items: {item_problems[:4]}"))
        else:
            names = [i["metadata"]["name"] for i in items]
            if st != 200 or name not in names:
                fails.append(("crud-list", f"LIST HTTP {st}; {name} present={name in names}"))

    q = urllib.parse.urlencode({"watch": "true", "resourceVersion": rv1, "timeoutSeconds": str(int(watch_timeout_s) + 5)})
    wconn = client.connect(watch_timeout_s)
    events: list[tuple[str, dict[str, Any]]] = []
    try:
        wconn.request("GET", f"{base}?{q}", headers=client.headers(False))
        wresp = wconn.getresponse()
        rec["watch_status"] = wresp.status
        if wresp.status != 200:
            fails.append(("watch-open", f"watch HTTP {wresp.status}"))
            return rec, fails
        st, upd = client.request("PUT", f"{base}/{name}", _cm(name, {"k": "v2"}, rv=rv1))
        rec["update_status"] = st
        rv2 = str(_as_dict(_as_dict(upd).get("metadata")).get("resourceVersion") or "")
        if st != 200 or not rv2 or rv2 == rv1:
            fails.append(("crud-update", f"PUT HTTP {st} rv {rv1!r}->{rv2!r}"))
        st, got2 = client.request("GET", f"{base}/{name}")
        rec["get_after_update_status"] = st
        got2_rv = str(_as_dict(_as_dict(got2).get("metadata")).get("resourceVersion") or "")
        got2_data = got2.get("data") if isinstance(got2, dict) else None
        if st != 200 or got2_data != {"k": "v2"} or not got2_rv or got2_rv != rv2:
            fails.append(
                (
                    "crud-get-after-update",
                    f"GET after PUT HTTP {st} data={got2_data!r} rv={got2_rv!r} (want data={{'k': 'v2'}}, rv={rv2!r})",
                )
            )
        st, _ = client.request("DELETE", f"{base}/{name}")
        rec["delete_status"] = st
        if st not in (200, 202):
            fails.append(("crud-delete", f"DELETE HTTP {st}"))
        st, _ = client.request("GET", f"{base}/{name}")
        rec["get_after_delete_status"] = st
        if st != 404:
            fails.append(("crud-delete", f"GET after DELETE HTTP {st} (want 404)"))
        deadline = time.monotonic() + watch_timeout_s
        seen = set()
        while time.monotonic() < deadline and not {"MODIFIED", "DELETED"} <= seen:
            _cancel_checkpoint()
            try:
                line = wresp.readline()
            except (TimeoutError, socket.timeout, OSError):
                break
            if not line:
                break
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                fails.append(("watch-decode", f"undecodable watch line {line[:120]!r}"))
                break
            if isinstance(ev, dict) and ev.get("type") == "ERROR":
                fails.append(("watch-error", f"watch ERROR event {line[:160]!r}"))
                break
            why = watch_event_problem(ev)
            if why is not None:
                fails.append(("watch-decode", f"malformed watch event ({why}): {line[:120]!r}"))
                break
            obj = ev["object"]
            if obj["metadata"]["name"] != name:
                continue
            etype = ev["type"]
            events.append((etype, obj))
            seen.add(etype)
    finally:
        wconn.close()
    rec["watch_events"] = [t for t, _ in events]
    types = [t for t, _ in events]
    if "MODIFIED" not in types:
        fails.append(("watch-modified", f"watch never delivered MODIFIED (got {types})"))
    elif (dict(events).get("MODIFIED") or {}).get("data") != {"k": "v2"}:
        fails.append(("watch-modified", "MODIFIED event carries stale data"))
    if "DELETED" not in types:
        fails.append(("watch-deleted", f"watch never delivered DELETED (got {types})"))
    elif "MODIFIED" in types and types.index("DELETED") < types.index("MODIFIED"):
        fails.append(("watch-order", f"DELETED delivered before MODIFIED: {types}"))
    return rec, fails


# rustkube-server-single main.rs prints this ONLY on its graceful path, after its SIGINT/SIGTERM
# handler cancelled the run (test_unit.py guards drift against the Rust source).
GRACEFUL_SHUTDOWN_LINE = "rustkube-server-single stopped"


def graceful_shutdown_logged(log_text: str) -> bool:
    return any(ln.strip() == GRACEFUL_SHUTDOWN_LINE for ln in log_text.splitlines())


def _read_log_from(dir_fd: int, name: str, offset: int) -> str:
    try:
        fd, _st = _safe_open_reg(name, dir_fd=dir_fd)
    except OSError:
        return ""
    try:
        data = _read_all_fd(fd)
    except OSError:
        return ""
    finally:
        os.close(fd)
    return data[offset:].decode("utf-8", "replace")


def _tail_at(dir_fd: int, name: str, n: int = 600) -> str:
    try:
        fd, _st = _safe_open_reg(name, dir_fd=dir_fd)
    except OSError:
        return ""
    try:
        data = _read_all_fd(fd)
    except OSError:
        return ""
    finally:
        os.close(fd)
    return data[-n:].decode("utf-8", "replace")


def run_smoke(
    server_bin: pathlib.Path,
    budgets: SmokeBudgets,
    work_root: pathlib.Path,
    *,
    extra_env: dict[str, str] | None = None,
    keep_run_dir: bool = False,
    global_tmp_roots: list[pathlib.Path] | None = None,
    exec_fd: int | None = None,
) -> tuple[dict[str, Any], list[Failure]]:
    """Boots the exact server binary on loopback and tears down everything it owns.

    With `exec_fd`, the pinned (already digest-verified, sealed) file is executed via
    /proc/self/fd; otherwise `server_bin` is opened O_NOFOLLOW, read ONCE into a kernel-sealed
    memfd (stage_sealed_memfd) and that immutable copy is executed.
    """
    with cancellation_scope():
        return _run_smoke(
            server_bin,
            budgets,
            work_root,
            extra_env=extra_env,
            keep_run_dir=keep_run_dir,
            global_tmp_roots=global_tmp_roots,
            exec_fd=exec_fd,
        )


def _run_smoke(
    server_bin: pathlib.Path,
    budgets: SmokeBudgets,
    work_root: pathlib.Path,
    *,
    extra_env: dict[str, str] | None,
    keep_run_dir: bool,
    global_tmp_roots: list[pathlib.Path] | None,
    exec_fd: int | None,
) -> tuple[dict[str, Any], list[Failure]]:
    fails: list[Failure] = []
    rec: dict[str, Any] = {"status": "fail", "server_bin": str(server_bin)}

    def fail(code: str, detail: str) -> None:
        fails.append(Failure("smoke", code, detail, SERVER_BINARY))

    roots = global_tmp_roots
    if roots is None:
        roots = sorted({pathlib.Path("/tmp"), pathlib.Path("/dev/shm"), pathlib.Path(tempfile.gettempdir())})
    work_root.mkdir(parents=True, exist_ok=True)
    # P0-1/P0-2: run_dir identity (st_dev, st_ino) is pinned by FD before anything is launched.
    run = _pin_new_dir(work_root, RUN_DIR_PREFIX)
    run_dir = run.path
    data_dir, priv_tmp, home = run_dir / "data", run_dir / "tmp", run_dir / "home"
    kubeconfig = run_dir / "admin.kubeconfig"
    tls_dir = run_dir / "tls"
    run_token = secrets.token_hex(12)
    proc: subprocess.Popen[Any] | None = None
    pidfd: int | None = None
    tls_fd = -1
    own_exec_fd = -1
    tracked: dict[int, int] = {}
    try:
        for d in ("data", "tmp", "home"):
            os.mkdir(d, 0o700, dir_fd=run.fd)
        # P1-4: the private TLS dir exists (0700, pinned O_DIRECTORY|O_NOFOLLOW FD) BEFORE the server starts.
        tls_fd = _make_private_subdir(run.fd, "tls")
        if exec_fd is None:
            src_fd = os.open(server_bin, _OPEN_RO_FLAGS)
            try:
                src_bytes = _read_all_fd(src_fd)
            finally:
                os.close(src_fd)
            own_exec_fd, _digest = stage_sealed_memfd(server_bin.name, src_bytes)
            del src_bytes
            exec_fd = own_exec_fd
        api_port, metrics_port = free_port(), free_port()
        cmd = [
            str(server_bin), "server", "--single-node", "--fake-runtime", "--ephemeral",
            "--data-dir", str(data_dir),
            "--bind-addr", f"127.0.0.1:{api_port}",
            "--metrics-bind-addr", f"127.0.0.1:{metrics_port}",
            "--kubeconfig", str(kubeconfig),
        ]
        env = {
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "HOME": str(home),
            "TMPDIR": str(priv_tmp),
            "RK_QUALIFY_RUN_ID": run_token,
        }
        env.update(extra_env or {})
        rec["cmd"] = cmd
        before_global = scan_global_tmp(roots)
        log_fd = os.open("server.log", _OPEN_CREATE_EXCL_FLAGS, 0o600, dir_fd=run.fd)
        try:
            t0 = time.monotonic()
            proc, pidfd = _spawn(
                cmd, exec_fd=exec_fd, stdout=log_fd, stderr=subprocess.STDOUT, env=env, cwd=str(run_dir)
            )
        finally:
            os.close(log_fd)
        rec["pid"] = proc.pid
        client: ApiClient | None = None
        last = "not started"
        cold_ms: float | None = None
        url_mismatch_err: str | None = None
        mismatch_since: float | None = None
        ready_aborted = False
        while time.monotonic() - t0 < budgets.ready_timeout_s:
            _cancel_checkpoint()
            early = _exit_status_nowait(proc)
            if early is not None:
                fail("server-exited-early", f"exited rc={early} before /readyz; log tail: {_tail_at(run.fd, 'server.log')}")
                ready_aborted = True
                break
            if client is None:
                try:
                    kc_st = os.stat(kubeconfig.name, dir_fd=run.fd, follow_symlinks=False)
                    kc_nonempty = stat.S_ISREG(kc_st.st_mode) and kc_st.st_size > 0
                except OSError:
                    kc_nonempty = False
                if kc_nonempty:
                    try:
                        client = ApiClient(
                            extract_kubeconfig_tls(
                                kubeconfig,
                                tls_dir,
                                expected_host="127.0.0.1",
                                expected_port=api_port,
                                tls_fd=tls_fd,
                                kubeconfig_dir_fd=run.fd,
                            )
                        )
                        url_mismatch_err = None
                        mismatch_since = None
                    except KubeconfigUrlMismatchError as e:
                        last = f"kubeconfig: {e}"
                        url_mismatch_err = str(e)
                        client = None
                        now = time.monotonic()
                        if mismatch_since is None:
                            mismatch_since = now
                        elif now - mismatch_since >= 0.5:
                            fail("kubeconfig-url-mismatch", str(e))
                            ready_aborted = True
                            break
                    except (ValueError, OSError, ssl.SSLError) as e:
                        last = f"kubeconfig: {e}"
                        client = None
            if client is not None:
                try:
                    st, _ = client.request("GET", "/readyz", timeout=2.0)
                    if st == 200:
                        cold_ms = (time.monotonic() - t0) * 1000.0
                        break
                    last = f"/readyz HTTP {st}"
                except (OSError, http.client.HTTPException, ssl.SSLError) as e:
                    last = f"/readyz: {e}"
            time.sleep(0.02)

        if not ready_aborted and (cold_ms is None or client is None):
            if url_mismatch_err is not None:
                fail("kubeconfig-url-mismatch", url_mismatch_err)
            else:
                fail("ready-timeout", f"/readyz not 200 within {budgets.ready_timeout_s}s (last: {last})")
            ready_aborted = True

        if not ready_aborted and cold_ms is not None and client is not None:
            rec["cold_start_ms"] = round(cold_ms, 1)
            if cold_ms > budgets.max_cold_start_ms:
                fail("cold-start-budget", f"cold start {cold_ms:.0f} ms > budget {budgets.max_cold_start_ms:.0f} ms")

            cs0 = sample_ctxt_switches(proc.pid)
            ts0 = time.monotonic()
            _interruptible_sleep(budgets.idle_settle_s)
            cs1 = sample_ctxt_switches(proc.pid)
            window = time.monotonic() - ts0
            try:
                status = read_proc_status(proc.pid)
            except OSError:
                status = {}
            rss = status.get("VmRSS")
            rec["idle"] = {
                "vm_rss_kib": rss,
                "vm_hwm_kib": status.get("VmHWM"),
                "threads": status.get("Threads"),
                "pss_kib": read_pss_kib(proc.pid),
                "settle_s": budgets.idle_settle_s,
            }
            delta, why_unmeasurable = wakeup_delta(cs0, cs1)
            if why_unmeasurable is None and window <= 0:
                why_unmeasurable = f"non-positive measurement window {window}"
            wps: float | None = None
            if why_unmeasurable is None and delta is not None:
                wps = delta / window
                rec["idle"]["wakeups_per_s"] = round(wps, 2)
            else:
                rec["idle"]["wakeups_unmeasurable"] = why_unmeasurable
            if rss is None:
                fail("rss-unreadable", f"/proc/{proc.pid}/status has no VmRSS")
            elif rss > budgets.max_idle_rss_kib:
                fail("idle-rss-budget", f"idle VmRSS {rss} KiB > budget {budgets.max_idle_rss_kib} KiB")
            # P1-9: an explicitly requested wakeup limit fails closed without a valid measurement.
            if budgets.max_idle_wakeups_per_s is not None:
                if wps is None:
                    fail("idle-wakeups-unmeasurable", f"wakeup limit requested but {why_unmeasurable}")
                elif wps >= budgets.max_idle_wakeups_per_s:
                    fail("idle-wakeups-budget", f"idle wakeups {wps:.2f}/s >= budget {budgets.max_idle_wakeups_per_s}/s")

            try:
                st, ver = client.request("GET", "/version")
                rec["version"] = ver
                if st != 200 or not isinstance(ver, dict):
                    fail("version-endpoint", f"/version HTTP {st}")
                else:
                    if ver.get("compiler") != EXPECTED_VERSION_COMPILER:
                        fail("version-endpoint", f"/version compiler={ver.get('compiler')!r} != {EXPECTED_VERSION_COMPILER!r}")
                    if ver.get("gitCommit") != EXPECTED_VERSION_GIT_COMMIT:
                        fail("version-endpoint", f"/version gitCommit={ver.get('gitCommit')!r} != {EXPECTED_VERSION_GIT_COMMIT!r}")
                    if ver.get("gitVersion") != EXPECTED_KUBE_VERSION:
                        fail("version-endpoint", f"/version gitVersion={ver.get('gitVersion')!r} != {EXPECTED_KUBE_VERSION!r}")
                crud, crud_fails = crud_watch_smoke(client, budgets.watch_timeout_s)
                rec["crud_watch"] = crud
                for code, detail in crud_fails:
                    fail(code, detail)
            except QualifyCancelled:
                raise
            except Exception as e:  # P1-11: any malformed response is a FAIL, never an escaping exception.
                fail("api-error", f"{type(e).__name__}: {e}")

            # Snapshot owned processes before SIGTERM so even env-clearing setsid() children stay tracked.
            try:
                tracked.update(
                    _find_owned(
                        proc.pid, run_token=run_token, tracked=tracked, leader_reserved=_leader_unreaped(proc, pidfd)
                    )
                )
            except ProcessStateUnknown as e:
                fail("process-state-unknown", f"cannot snapshot owned processes before SIGTERM: {e}")
            _cancel_checkpoint()
            # Everything the server logged BEFORE our SIGTERM is excluded from attribution.
            try:
                log_mark = os.stat("server.log", dir_fd=run.fd, follow_symlinks=False).st_size
            except OSError:
                log_mark = None
            delivered, why = deliver_sigterm_attributed(proc, pidfd)
            if not delivered:
                rec["exit_code"] = _exit_status_nowait(proc)
                fail("server-exited-before-sigterm", f"{why}; log tail: {_tail_at(run.fd, 'server.log')}")
            else:
                ts = time.monotonic()
                rc = _wait_exit_nowait(proc, budgets.shutdown_timeout_s)
                if rc is None:
                    fail("shutdown-timeout", f"no exit within {budgets.shutdown_timeout_s}s of SIGTERM; SIGKILLed")
                    try:
                        _kill_owned(proc, pidfd=pidfd, run_token=run_token, tracked=tracked)
                    except ProcessStateUnknown as e:
                        fail("process-state-unknown", f"cannot confirm SIGKILL after shutdown timeout: {e}")
                    _wait_exit_nowait(proc, 10.0)
                rec["shutdown_ms"] = round((time.monotonic() - ts) * 1000.0, 1)
                rec["exit_code"] = rc
                if rc is not None and rc != 0:
                    fail("unclean-shutdown", f"SIGTERM exit rc={rc} (want 0); log tail: {_tail_at(run.fd, 'server.log')}")
                elif rc == 0:
                    # rc == 0 alone does not prove the SIGTERM handler ran (the server may have
                    # ignored it and exited on its own): require the graceful-shutdown line that
                    # rustkube-server-single prints only after its SIGINT/SIGTERM handler fired.
                    attributed = log_mark is not None and graceful_shutdown_logged(
                        _read_log_from(run.fd, "server.log", log_mark)
                    )
                    rec["shutdown_attributed"] = attributed
                    if not attributed:
                        fail(
                            "shutdown-unattributed",
                            f"exit rc=0 after SIGTERM but no {GRACEFUL_SHUTDOWN_LINE!r} line logged after delivery; "
                            f"log tail: {_tail_at(run.fd, 'server.log')}",
                        )

            try:
                survivors = _find_owned(
                    proc.pid,
                    run_token=run_token,
                    tracked=tracked,
                    exclude_leader=True,
                    leader_reserved=_leader_unreaped(proc, pidfd),
                )
            except ProcessStateUnknown as e:
                fail("process-state-unknown", f"cannot enumerate owned processes after server exit: {e}")
                survivors = {}
            if survivors:
                fail("leaked-child-processes", f"owned processes survived server exit: pids={sorted(survivors)}")
                try:
                    _kill_owned(proc, pidfd=pidfd, run_token=run_token, tracked=tracked)
                except ProcessStateUnknown as e:
                    fail("process-state-unknown", f"cannot confirm SIGKILL of leaked children: {e}")

            leaked = list_tree(priv_tmp)
            rec["leaked_temp_files"] = leaked
            if leaked:
                fail("leaked-temp-files", f"server left {len(leaked)} entries in TMPDIR: {leaked[:8]}")
            new_global = sorted(scan_global_tmp(roots) - before_global)
            rec["leaked_global_temp"] = new_global
            if new_global:
                fail("leaked-temp-files", f"new rustkube/rk-* entries in shared tmp: {new_global[:8]}")
    finally:
        # Runs inside cancellation_scope(): SIGINT/SIGTERM cannot interrupt teardown or reap.
        if proc is not None:
            try:
                left = _kill_owned(proc, pidfd=pidfd, run_token=run_token, tracked=tracked)
            except ProcessStateUnknown as e:
                fail("process-state-unknown", f"owned-process state unknown after SIGKILL: {e}")
                left = {}
            if left:
                fail("leaked-child-processes", f"owned processes survived SIGKILL: pids={sorted(left)}")
            if not _reap(proc, 10.0):
                fail("leader-not-reaped", f"server pid {proc.pid} could not be reaped within 10s")
        for fd in (pidfd, tls_fd, own_exec_fd):
            if fd is not None and fd >= 0:
                os.close(fd)
        # P0-1: never recursively delete while a mount exists under run_dir or the table is unreadable.
        preserve = False
        try:
            leaked_mounts = _inspect_mounts(run)
        except MountInspectionError as e:
            fail("mount-inspection-failed", str(e))
            preserve = True
        else:
            if leaked_mounts:
                rec["leaked_mounts"] = leaked_mounts
                fail("leaked-mounts", f"mounts remain under run_dir: {leaked_mounts[:8]}")
                preserve = True
        if fails:
            rec["server_log_tail"] = _tail_at(run.fd, "server.log", 4000)
        if keep_run_dir:
            rec["run_dir"] = str(run_dir)
        elif preserve:
            rec["run_dir"] = str(run_dir)
            fail("cleanup-refused", f"run_dir {run_dir} preserved: recursive removal refused (mounts present or mount table unreadable)")
        else:
            errs = safe_remove_tree(run)
            if errs:
                rec["run_dir"] = str(run_dir)
                fail("cleanup-failed", f"failed to remove run_dir {run_dir}: {errs[:4]}")
        run.close()

    # Finalize smoke status strictly AFTER cleanup completes.
    rec["status"] = "pass" if not fails else "fail"
    return rec, fails


# ---------------------------------------------------------------------------
# Release tarball: strict, regular-files-only extraction
# ---------------------------------------------------------------------------


class TarballError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _normalize_tar_name(raw: str) -> str:
    if not raw or "\x00" in raw or "\\" in raw:
        raise TarballError("tarball-unsafe-path", f"unsafe member name {raw!r}")
    if raw.startswith("/"):
        raise TarballError("tarball-absolute-path", f"absolute member path {raw!r}")
    parts = [p for p in raw.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise TarballError("tarball-path-traversal", f"member path escapes the archive root: {raw!r}")
    return "/".join(parts)


def extract_tarball_safely(
    data: bytes, dest: PinnedDir, *, alias_links: frozenset[str] = frozenset(MULTICALL_ALIASES)
) -> tuple[str, list[str]]:
    """Extracts a release tarball into the pinned private dir; returns (root_subdir, entry names).

    Only regular files, directories and multicall alias symlinks are accepted. An alias symlink is
    accepted only when its name is one of `alias_links` (the declared multicall aliases), its target
    is exactly `rustkube` (same directory: no path, no traversal), it sits next to the files, and the
    archive ships a regular `rustkube` file. Rejected (nothing is extracted): absolute paths, `..`
    traversal, NUL/backslash names, any other symlink, hard links, devices, FIFOs, sparse or other
    special members, duplicate (normalized) entries, and any layout other than flat files or files
    directly inside ONE top-level directory. Files are created exclusively via openat(dir_fd) with
    O_NOFOLLOW, mode 0500 (owner-exec in the archive) or 0400; aliases via symlinkat(dir_fd).
    """
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except Exception as e:  # tarfile raises a zoo of decompressor/format errors
        raise TarballError("tarball-invalid", f"{type(e).__name__}: {e}") from e
    with tf:
        seen: set[str] = set()
        dirs: set[str] = set()
        files: list[tuple[str, tarfile.TarInfo]] = []
        links: list[str] = []
        total = 0
        count = 0
        # Incremental: limits apply to EACH member as it is read (never after a full getmembers()
        # scan), so a hostile archive cannot make us parse/hold an unbounded member list first.
        while True:
            try:
                m = tf.next()
            except Exception as e:
                raise TarballError("tarball-invalid", f"{type(e).__name__}: {e}") from e
            if m is None:
                break
            count += 1
            if count > TARBALL_MAX_MEMBERS:
                raise TarballError("tarball-too-large", f"more than {TARBALL_MAX_MEMBERS} members")
            norm = _normalize_tar_name(m.name)
            is_link = False
            if m.issym() and norm.rsplit("/", 1)[-1] in alias_links and m.linkname == MULTICALL_EXE:
                is_link, is_dir = True, False  # a declared multicall alias -> rustkube (same dir)
            elif m.issym() or m.islnk():
                kind = "symlink" if m.issym() else "hardlink"
                raise TarballError("tarball-link", f"{m.name!r} is a {kind} -> {m.linkname!r}")
            elif m.isdir():
                is_dir = True
            elif m.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not m.issparse():
                is_dir = False
            else:
                raise TarballError("tarball-special-file", f"{m.name!r} has unsupported member type {m.type!r}")
            if norm == "":
                if is_dir:
                    continue  # the archive root ("./") itself
                raise TarballError("tarball-unsafe-path", f"empty member name {m.name!r}")
            if norm in seen:
                raise TarballError("tarball-duplicate-entry", f"duplicate entry {norm!r} ({m.name!r})")
            seen.add(norm)
            if is_dir:
                dirs.add(norm)
                continue
            if is_link:
                links.append(norm)
                continue
            total += m.size
            if total > TARBALL_MAX_UNPACKED_BYTES:
                raise TarballError("tarball-too-large", f"unpacked size > {TARBALL_MAX_UNPACKED_BYTES} bytes at {m.name!r}")
            files.append((norm, m))
        if not files:
            raise TarballError("tarball-empty", "archive contains no regular files")
        entries = [n for n, _ in files] + links
        if all("/" not in n for n in entries):
            root = ""
        else:
            tops = {n.split("/", 1)[0] for n in entries}
            if len(tops) != 1 or not all(n.count("/") == 1 for n in entries):
                raise TarballError(
                    "tarball-layout", "files must be flat or directly inside exactly one top-level directory"
                )
            root = tops.pop()
        for d in sorted(dirs):
            if d != root:
                raise TarballError("tarball-layout", f"unexpected directory {d!r}")
        if links and not any(n.rsplit("/", 1)[-1] == MULTICALL_EXE for n, _ in files):
            raise TarballError("tarball-link", f"alias symlinks {sorted(links)} but no regular {MULTICALL_EXE!r} file")
        target_fd = dest.fd
        if root:
            target_fd = _make_private_subdir(dest.fd, root)
        names: list[str] = []
        try:
            for norm, m in files:
                base = norm.rsplit("/", 1)[-1]
                fobj = tf.extractfile(m)
                if fobj is None:
                    raise TarballError("tarball-invalid", f"cannot read member {m.name!r}")
                payload = fobj.read()
                if len(payload) != m.size:
                    raise TarballError("tarball-invalid", f"short member {m.name!r}")
                mode = 0o500 if (m.mode & 0o100) else 0o400
                wfd = os.open(base, _OPEN_CREATE_EXCL_FLAGS, mode, dir_fd=target_fd)
                try:
                    view = memoryview(payload)
                    written = 0
                    while written < len(payload):
                        written += os.write(wfd, view[written:])
                finally:
                    os.close(wfd)
                names.append(base)
            for norm in links:
                base = norm.rsplit("/", 1)[-1]
                os.symlink(MULTICALL_EXE, base, dir_fd=target_fd)
                names.append(base)
        finally:
            if target_fd != dest.fd:
                os.close(target_fd)
    return root, sorted(names)


def _read_input_file(path: pathlib.Path, cap: int) -> bytes:
    fd, st = _safe_open_reg(path)
    try:
        if st.st_size > cap:
            raise OSError(errno.EFBIG, f"{path} is {st.st_size} bytes > cap {cap}")
        data = _read_all_fd(fd)
    finally:
        os.close(fd)
    if len(data) > cap:
        raise OSError(errno.EFBIG, f"{path} grew beyond cap {cap}")
    return data


# ---------------------------------------------------------------------------
# SBOM (SPDX 2.x JSON / CycloneDX JSON) digest binding
# ---------------------------------------------------------------------------


def sbom_declared_digests(doc: Any) -> tuple[str, dict[str, set[str]]]:
    """Returns (format, basename -> declared SHA-256 set). Raises ValueError on malformed input."""
    if not isinstance(doc, dict):
        raise ValueError("SBOM is not a JSON object")
    declared: dict[str, set[str]] = {}

    def add(name: Any, algo: Any, value: Any) -> None:
        if not isinstance(name, str) or not isinstance(algo, str) or not isinstance(value, str):
            return
        if algo.upper().replace("-", "").replace("_", "") != "SHA256":
            return
        base = name.rstrip("/").rsplit("/", 1)[-1]
        if base:
            declared.setdefault(base, set()).add(value.strip().lower())

    def as_list(v: Any, what: str) -> list[Any]:
        if v is None:
            return []
        if not isinstance(v, list):
            raise ValueError(f"{what} is not a list")
        return v

    if isinstance(doc.get("spdxVersion"), str):
        fmt = "spdx"
        for key, name_keys in (("files", ("fileName",)), ("packages", ("packageFileName", "name"))):
            for ent in as_list(doc.get(key), f"SPDX {key}"):
                if not isinstance(ent, dict):
                    raise ValueError(f"SPDX {key} entry is not an object")
                for ck in as_list(ent.get("checksums"), f"SPDX {key} checksums"):
                    if not isinstance(ck, dict):
                        raise ValueError(f"SPDX {key} checksum is not an object")
                    for nk in name_keys:
                        add(ent.get(nk), ck.get("algorithm"), ck.get("checksumValue"))
    elif doc.get("bomFormat") == "CycloneDX":
        fmt = "cyclonedx"
        stack: list[Any] = list(as_list(doc.get("components"), "CycloneDX components"))
        meta = doc.get("metadata")
        if isinstance(meta, dict) and meta.get("component") is not None:
            stack.append(meta["component"])
        while stack:
            comp = stack.pop()
            if not isinstance(comp, dict):
                raise ValueError("CycloneDX component is not an object")
            for h in as_list(comp.get("hashes"), "CycloneDX hashes"):
                if not isinstance(h, dict):
                    raise ValueError("CycloneDX hash is not an object")
                add(comp.get("name"), h.get("alg"), h.get("content"))
            stack.extend(as_list(comp.get("components"), "CycloneDX nested components"))
    else:
        raise ValueError("neither SPDX JSON (spdxVersion) nor CycloneDX JSON (bomFormat)")
    return fmt, declared


def sbom_declared_commits(doc: Any) -> list[str]:
    """Every source commit the SBOM declares via `rustkube:commit` (sorted, de-duplicated)."""
    out: set[str] = set()
    if not isinstance(doc, dict):
        return []
    meta = doc.get("metadata")
    props = meta.get("properties") if isinstance(meta, dict) else None
    for p in props if isinstance(props, list) else []:
        if isinstance(p, dict) and p.get("name") == SBOM_COMMIT_PROPERTY and isinstance(p.get("value"), str):
            out.add(p["value"])
    ci = doc.get("creationInfo")
    if isinstance(ci, dict) and isinstance(ci.get("comment"), str):
        out.update(re.findall(re.escape(SBOM_COMMIT_PROPERTY) + r"=(\S+)", ci["comment"]))
    return sorted(out)


def verify_sbom(doc: Any, digests: dict[str, str]) -> tuple[str, list[tuple[str, str, str | None]]]:
    """Every qualified binary must be declared with EXACTLY its SHA-256 (and no other digest)."""
    fmt, declared = sbom_declared_digests(doc)
    out: list[tuple[str, str, str | None]] = []
    for name, digest in sorted(digests.items()):
        got = declared.get(name)
        if not got:
            out.append(("sbom-missing-binary", f"SBOM declares no SHA-256 for {name}", name))
        elif got != {digest}:
            out.append(("sbom-digest-mismatch", f"SBOM SHA-256 for {name} {sorted(got)} != qualified {digest}", name))
    return fmt, out


# ---------------------------------------------------------------------------
# Digest-bound release evidence (graph.yaml exit criteria)
# ---------------------------------------------------------------------------


def _finite_number(v: Any) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return None
    return float(v)


def _nonneg_int(v: Any) -> int | None:
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        return None
    return v


def verify_evidence(kind: str, doc: Any, artifact_digest: str | None) -> list[tuple[str, str]]:
    """(code, detail) problems with one evidence document; [] when valid and bound to artifact_digest."""
    if kind not in EVIDENCE_KINDS:
        return [("evidence-invalid", f"unknown evidence kind {kind!r}")]
    if not isinstance(doc, dict):
        return [("evidence-invalid", f"{kind}: not a JSON object")]
    out: list[tuple[str, str]] = []
    if doc.get("schema") != EVIDENCE_SCHEMA:
        out.append(("evidence-invalid", f"{kind}: schema {doc.get('schema')!r} != {EVIDENCE_SCHEMA!r}"))
    if doc.get("kind") != kind:
        out.append(("evidence-invalid", f"{kind}: kind {doc.get('kind')!r} != {kind!r}"))
    if artifact_digest is None or doc.get("artifact_digest") != artifact_digest:
        out.append(
            (
                "evidence-digest-mismatch",
                f"{kind}: artifact_digest {doc.get('artifact_digest')!r} != qualified {artifact_digest!r}",
            )
        )
    if kind == "pgo-provenance":
        if doc.get("pgo") != "use":
            out.append(("evidence-invalid", f"pgo-provenance: pgo {doc.get('pgo')!r} != 'use'"))
        if not isinstance(doc.get("profile"), str) or not doc.get("profile"):
            out.append(("evidence-invalid", "pgo-provenance: profile missing"))
        pd = doc.get("profdata_sha256")
        if not isinstance(pd, str) or not re.fullmatch(r"[0-9a-f]{64}", pd):
            out.append(("evidence-invalid", f"pgo-provenance: profdata_sha256 {pd!r} is not 64 lowercase hex"))
    elif kind in ("conformance", "chaos"):
        passed, failed = _nonneg_int(doc.get("passed")), _nonneg_int(doc.get("failed"))
        if passed is None or passed == 0 or failed is None:
            out.append(("evidence-invalid", f"{kind}: passed/failed must be integers with passed > 0"))
        if doc.get("result") != "pass" or (failed is not None and failed != 0):
            out.append(("evidence-failed", f"{kind}: result={doc.get('result')!r} failed={doc.get('failed')!r}"))
    else:  # three-node-efficiency
        nodes = doc.get("nodes")
        if not isinstance(nodes, list) or len(nodes) != THREE_NODE_COUNT or not all(isinstance(n, dict) for n in nodes):
            out.append(("evidence-invalid", f"three-node-efficiency: nodes must be {THREE_NODE_COUNT} objects"))
        else:
            pss_values: list[float] = []
            for i, node in enumerate(nodes):
                pss = _finite_number(node.get("pss_mib"))
                bpf = _finite_number(node.get("bpf_maps_mib"))
                wk = _finite_number(node.get("idle_wakeups_per_s"))
                k3s_wk = _finite_number(node.get("k3s_idle_wakeups_per_s"))
                sy = _nonneg_int(node.get("sched_yield"))
                if pss is None or bpf is None or wk is None or sy is None or min(pss, bpf, wk) < 0:
                    out.append(("evidence-invalid", f"three-node-efficiency: node {i} has missing/invalid measurements"))
                    continue
                if k3s_wk is None or k3s_wk < 0:
                    out.append(("evidence-invalid", f"three-node-efficiency: node {i} has no same-venue K3s idle "
                                                    "wakeups baseline (k3s_idle_wakeups_per_s)"))
                    continue
                method = node.get("bpf_method")
                if not isinstance(method, str) or not method.strip() or "not measured" in method.lower():
                    out.append(("evidence-invalid", f"three-node-efficiency: node {i} BPF maps were not measured "
                                                    f"(bpf_method {method!r})"))
                    continue
                pss_values.append(pss)
                if bpf > MAX_BPF_MAPS_MIB_PER_NODE:
                    out.append(("evidence-budget", f"node {i} BPF maps {bpf} MiB > {MAX_BPF_MAPS_MIB_PER_NODE} MiB"))
                # F-095 rc2 hard gate: same-scope RustKube <= K3s; the absolute < 6/s goal is reported only.
                if wk > k3s_wk:
                    out.append(("evidence-budget", f"node {i} idle wakeups {wk}/s > same-venue K3s {k3s_wk}/s "
                                                   "(F-095 rc2 gate RK<=K3s same-scope)"))
                if sy > MAX_SCHED_YIELD:
                    out.append(("evidence-budget", f"node {i} sched_yield {sy} != {MAX_SCHED_YIELD}"))
            # The 384 MiB ceiling is for the whole 3-node control plane: SUM of the per-node PSS.
            if len(pss_values) == THREE_NODE_COUNT:
                cluster_pss = math.fsum(pss_values)
                if cluster_pss > MAX_CLUSTER_PSS_MIB:
                    out.append(
                        (
                            "evidence-budget",
                            f"3-node PSS sum {cluster_pss} MiB ({pss_values}) > {MAX_CLUSTER_PSS_MIB} MiB ceiling",
                        )
                    )
    return out


def idle_adr_goal_met(doc: Any) -> bool | None:
    """Informational ADR-024 goal (every node's idle wakeups < MAX_IDLE_WAKEUPS_PER_S); None when unreadable."""
    nodes = doc.get("nodes") if isinstance(doc, dict) else None
    if not isinstance(nodes, list) or not nodes or not all(isinstance(n, dict) for n in nodes):
        return None
    vals = [_finite_number(n.get("idle_wakeups_per_s")) for n in nodes]
    if any(v is None for v in vals):
        return None
    return all(v < MAX_IDLE_WAKEUPS_PER_S for v in vals if v is not None)


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def smoke_role_memory(srec: dict[str, Any], exe: str) -> dict[str, Any]:
    """Per-role idle memory from the smoke. Only the server role runs (as argv[0] rustkube-server-single of `exe`);
    its PSS comes from smaps_rollup, so file pages shared with other processes of the same exe count once in total."""
    idle = srec.get("idle") if isinstance(srec.get("idle"), dict) else {}
    out: dict[str, Any] = {"server": {"measured": bool(idle), "exe": exe, "argv0": SERVER_BINARY,
                                      "pss_kib": idle.get("pss_kib"), "vm_rss_kib": idle.get("vm_rss_kib"),
                                      "vm_hwm_kib": idle.get("vm_hwm_kib")}}
    for role in SMOKE_ROLES[1:]:
        out[role] = {"measured": False, "reason": ROLES_NOT_STARTED_REASON}
    return out


def resolve_layout(bin_dir: pathlib.Path, rc_aliases: list[str] | None, rc_given: bool) -> str:
    """"multicall" (one rustkube ELF + argv[0] aliases) or "split" (rc1-style separate binaries). With --rc the
    manifest decides (`multicall_aliases`). Without it only a rustkube-server-single SYMLINK selects multicall (the
    alias is then verified to point at exactly `rustkube`); a missing server stays split, i.e. missing-binary."""
    if rc_given:
        return "multicall" if rc_aliases else "split"
    return "multicall" if (bin_dir / SERVER_BINARY).is_symlink() else "split"


def check_aliases(bin_dir: pathlib.Path, declared: frozenset[str]) -> tuple[dict[str, str], list[tuple[str, str, str]]]:
    """({alias: link target}, [(code, detail, name)]) for a multicall bin dir: every alias present must be
    declared and a symlink to exactly `rustkube`; any other symlink in the dir is an extra link (refused)."""
    ok: dict[str, str] = {}
    problems: list[tuple[str, str, str]] = []
    for entry in sorted(os.scandir(bin_dir), key=lambda e: e.name):
        if entry.name not in MULTICALL_ALIASES:
            if entry.is_symlink():
                problems.append(("extra-link", f"{entry.path} is a symlink but not a multicall alias", entry.name))
            continue
        if entry.name not in declared:
            problems.append(("alias-undeclared", f"{entry.name} is present but not a declared multicall alias "
                                                 f"(declared: {sorted(declared)})", entry.name))
            continue
        if not entry.is_symlink():
            problems.append(("alias-invalid", f"{entry.path} must be a symlink to exactly {MULTICALL_EXE!r}, "
                                              "not a separate file", entry.name))
            continue
        target = os.readlink(entry.path)
        if target != MULTICALL_EXE:
            problems.append(("alias-invalid", f"{entry.path} -> {target!r}: must be exactly {MULTICALL_EXE!r}",
                             entry.name))
            continue
        ok[entry.name] = target
    return ok, problems


@dataclass
class Options:
    bin_dir: pathlib.Path | None = None
    tarball: pathlib.Path | None = None
    sbom: pathlib.Path | None = None
    pgo_provenance: pathlib.Path | None = None
    conformance_evidence: pathlib.Path | None = None
    chaos_evidence: pathlib.Path | None = None
    three_node_evidence: pathlib.Path | None = None
    sha256sums: pathlib.Path | None = None
    require_sha256sums: bool = False
    write_sha256sums: pathlib.Path | None = None
    expect_artifact_digest: str | None = None
    expect_version: str | None = None
    smoke: bool = True
    budgets: SmokeBudgets = field(default_factory=SmokeBudgets)
    readelf: str = "auto"
    work_dir: pathlib.Path | None = None
    keep_run_dir: bool = False
    smoke_env: dict[str, str] | None = None
    rc: pathlib.Path | None = None
    # Files read implicitly (e.g. the workspace Cargo.toml for --expect-version=auto): protected
    # from --report-out / --write-sha256sums exactly like explicit inputs.
    implicit_inputs: list[pathlib.Path] = field(default_factory=list)

    def evidence_paths(self) -> dict[str, pathlib.Path | None]:
        return {
            "pgo-provenance": self.pgo_provenance,
            "conformance": self.conformance_evidence,
            "chaos": self.chaos_evidence,
            "three-node-efficiency": self.three_node_evidence,
        }

    def missing_evidence(self) -> list[str]:
        present = {"tarball": self.tarball, "sbom": self.sbom, **self.evidence_paths()}
        return [k for k in REQUIRED_GATE_EVIDENCE if present[k] is None]


def _gate(status_fails: list[Failure], gate: str) -> str:
    return "fail" if any(f.gate == gate for f in status_fails) else "pass"


SmokeRunner = Callable[..., tuple[dict[str, Any], list[Failure]]]


# memfd sealing commands and flags with Linux ABI fallbacks (include/uapi/linux/fcntl.h:
# F_LINUX_SPECIFIC_BASE 1024 + 9 / + 10). Some CPython builds (e.g. python-build-standalone 3.12)
# do not export them from `fcntl` although the running kernel supports sealing; staging must not
# depend on how the interpreter was built.
F_ADD_SEALS: int = getattr(fcntl, "F_ADD_SEALS", 1033)
F_GET_SEALS: int = getattr(fcntl, "F_GET_SEALS", 1034)
F_SEAL_SEAL: int = getattr(fcntl, "F_SEAL_SEAL", 0x0001)
F_SEAL_SHRINK: int = getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
F_SEAL_GROW: int = getattr(fcntl, "F_SEAL_GROW", 0x0004)
F_SEAL_WRITE: int = getattr(fcntl, "F_SEAL_WRITE", 0x0008)
F_SEAL_FUTURE_WRITE: int = getattr(fcntl, "F_SEAL_FUTURE_WRITE", 0x0010)
MFD_CLOEXEC: int = getattr(os, "MFD_CLOEXEC", 0x0001)
MFD_ALLOW_SEALING: int = getattr(os, "MFD_ALLOW_SEALING", 0x0002)

_MEMFD_SEALS = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL


class StagingError(OSError):
    """A verified executable could not be staged into a kernel-sealed memfd (fail closed)."""


def stage_sealed_memfd(name: str, data: bytes) -> tuple[int, str]:
    """Stages `data` into an anonymous memfd sealed WRITE|SHRINK|GROW|SEAL; returns (ro_fd, sha256).

    The bytes are written once, read back through the memfd and digest-checked against `data`,
    then sealed (kernel-enforced immutability: no writer -- not even a re-opened O_RDWR handle --
    can change them) and the seals are verified. Only a read-only re-open is kept (the writable
    descriptor is closed); it is executed via /proc/self/fd/<fd> (pass_fds). Raises StagingError
    if memfd/sealing is unavailable or any step fails: there is no unsealed fallback.
    """
    create = getattr(os, "memfd_create", None)
    if create is None:
        raise StagingError(errno.ENOSYS, "memfd_create unavailable: cannot stage immutable executables")
    want = hashlib.sha256(data).hexdigest()
    try:
        wfd = create(f"rk-qualify:{name}", MFD_CLOEXEC | MFD_ALLOW_SEALING)
    except OSError as e:
        raise StagingError(e.errno or errno.EIO, f"memfd_create for {name}: {e}") from e
    rfd = -1
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(wfd, view[written:])
        got = _sha256_pread(wfd)
        if got != want:
            raise StagingError(errno.EIO, f"staged {name} differs from the inventoried bytes ({got} != {want})")
        fcntl.fcntl(wfd, F_ADD_SEALS, _MEMFD_SEALS)
        rfd = os.open(f"/proc/self/fd/{wfd}", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        seals = fcntl.fcntl(rfd, F_GET_SEALS)
        if seals & _MEMFD_SEALS != _MEMFD_SEALS:
            raise StagingError(errno.EPERM, f"staged {name}: seals {seals:#x} missing required {_MEMFD_SEALS:#x}")
        if _sha256_pread(rfd) != want:
            raise StagingError(errno.EIO, f"staged {name}: read-only view differs from the inventoried bytes")
    except StagingError:
        if rfd >= 0:
            os.close(rfd)
        raise
    except OSError as e:
        if rfd >= 0:
            os.close(rfd)
        raise StagingError(e.errno or errno.EIO, f"sealing staged {name} failed: {e}") from e
    except BaseException:
        if rfd >= 0:
            os.close(rfd)
        raise
    finally:
        os.close(wfd)
    return rfd, want


@dataclass
class StagedFile:
    """A verified executable staged in a kernel-sealed memfd, pinned by a read-only FD.

    `path` is only the logical argv[0] (the shipped basename, so multicall dispatch is
    unchanged); execution always goes through /proc/self/fd/<fd>.
    """

    name: str
    path: pathlib.Path
    fd: int
    dev: int
    ino: int
    sha256: str


def _stage_sealed_copy(name: str, data: bytes) -> StagedFile:
    fd, digest = stage_sealed_memfd(name, data)
    st = os.fstat(fd)
    return StagedFile(name, pathlib.Path(name), fd, st.st_dev, st.st_ino, digest)


def verify_staged(sf: StagedFile) -> str | None:
    """None iff the staged memfd is still the pinned, fully sealed inode with its SHA-256."""
    try:
        st = os.fstat(sf.fd)
        if (st.st_dev, st.st_ino) != (sf.dev, sf.ino) or not stat.S_ISREG(st.st_mode):
            return f"staged {sf.name}: pinned FD no longer refers to the staged inode"
        seals = fcntl.fcntl(sf.fd, F_GET_SEALS)
        if seals & _MEMFD_SEALS != _MEMFD_SEALS:
            return f"staged {sf.name}: seals {seals:#x} no longer include {_MEMFD_SEALS:#x}"
        got = _sha256_pread(sf.fd)
    except OSError as e:
        return f"staged {sf.name}: unverifiable ({e})"
    if got != sf.sha256:
        return f"staged {sf.name}: digest changed ({sf.sha256} -> {got})"
    return None


def src_text_for_tar(bin_dir: pathlib.Path) -> str | None:
    """The shipped SHA256SUMS text in an extracted tarball dir (None if unreadable)."""
    try:
        return _read_input_file(bin_dir / MANIFEST_NAME, EVIDENCE_MAX_BYTES).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _accepts_kw(fn: Callable[..., Any], name: str) -> bool:
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        p.kind == p.VAR_KEYWORD or (p.name == name and p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY))
        for p in params
    )


def _protected_artifact_paths(
    bin_dir: pathlib.Path | None,
    *,
    sha256sums: pathlib.Path | None = None,
    write_sha256sums: pathlib.Path | None = None,
    include_manifests: bool = True,
    extra_names: list[str] | None = None,
    inputs: list[pathlib.Path | None] | None = None,
) -> list[pathlib.Path]:
    out: list[pathlib.Path] = []
    if bin_dir is not None:
        out.extend(bin_dir / s.name for s in REQUIRED_BINARIES + OPTIONAL_BINARIES)
        for name in extra_names or []:
            out.append(bin_dir / name)
        if include_manifests:
            out.append(bin_dir / MANIFEST_NAME)
    if include_manifests:
        if sha256sums is not None:
            out.append(sha256sums)
        if write_sha256sums is not None:
            out.append(write_sha256sums)
    out.extend(p for p in (inputs or []) if p is not None)
    return out


def _declared_names_in_file(path: pathlib.Path | None) -> list[str]:
    if path is None:
        return []
    try:
        data = _read_input_file(path, EVIDENCE_MAX_BYTES)
    except OSError:
        return []
    return declared_manifest_names(data.decode("utf-8", "replace"))


def report_out_protected_paths(opts: Options, extra_declared: list[str] | None = None) -> list[pathlib.Path]:
    """Every input path, and EVERY entry declared by the input manifest(s) -- including entries
    whose checksum fails verification -- that --report-out must never overwrite."""
    declared: list[str] = list(extra_declared or [])
    if opts.bin_dir is not None:
        for m in (opts.sha256sums, opts.bin_dir / MANIFEST_NAME):
            for n in _declared_names_in_file(m):
                if n not in declared:
                    declared.append(n)
    paths = _protected_artifact_paths(
        opts.bin_dir,
        sha256sums=opts.sha256sums,
        write_sha256sums=opts.write_sha256sums,
        include_manifests=True,
        extra_names=declared,
        inputs=[opts.tarball, opts.sbom, *opts.evidence_paths().values(), *opts.implicit_inputs],
    )
    if opts.rc is not None:
        paths.extend([opts.rc, opts.rc.parent / "results.jsonl"])
    return paths


def _load_rc_hook() -> Any:
    import importlib.util
    hp = pathlib.Path(__file__).resolve().parents[1] / "release-candidate" / "hook.py"
    spec = importlib.util.spec_from_file_location("rk_rc_hook", hp)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load RC hook at {hp}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Abort(Exception):
    """Stops the gate sequence after a failure that makes later gates meaningless."""


def qualify(
    opts: Options,
    *,
    runner: Runner = default_runner,
    smoke_runner: SmokeRunner = run_smoke,
) -> dict[str, Any]:
    with cancellation_scope():
        return _qualify(opts, runner=runner, smoke_runner=smoke_runner)


def _qualify(opts: Options, *, runner: Runner, smoke_runner: SmokeRunner) -> dict[str, Any]:
    t_start = time.monotonic()
    fails: list[Failure] = []
    work_root = opts.work_dir or pathlib.Path(tempfile.gettempdir())
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "graph_node": GRAPH_NODE,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "bin_dir": str(opts.bin_dir) if opts.bin_dir is not None else None,
        "tarball": str(opts.tarball) if opts.tarball is not None else None,
        "artifact_digest": None,
        "budgets": {
            "full_bytes": CI_TIER1_FULL_LIMIT_BYTES,
            "agent_bytes": CI_TIER1_AGENT_LIMIT_BYTES,
            "max_cold_start_ms": opts.budgets.max_cold_start_ms,
            "max_idle_rss_kib": opts.budgets.max_idle_rss_kib,
            "max_idle_wakeups_per_s": opts.budgets.max_idle_wakeups_per_s,
        },
        "gates": {},
    }
    tar_dir: PinnedDir | None = None
    tar_entries: list[str] | None = None
    staged: dict[str, StagedFile] = {}
    identities: dict[str, tuple[int, int]] = {}
    digests: dict[str, str] = {}
    verified_extra: dict[str, str] = {}
    companion_ids: dict[str, tuple[int, int]] = {}
    bin_dir: pathlib.Path | None = opts.bin_dir
    cancelled: int | None = None
    aliases_ok: dict[str, str] = {}
    try:
        work_root.mkdir(parents=True, exist_ok=True)

        # Gate 0: release tarball (strict extraction into a pinned private dir).
        if opts.tarball is not None:
            tgate: dict[str, Any] = {"path": str(opts.tarball), "status": "fail"}
            report["gates"]["tarball"] = tgate
            try:
                tdata = _read_input_file(opts.tarball, TARBALL_MAX_BYTES)
            except OSError as e:
                fails.append(Failure("tarball", "tarball-unreadable", f"{opts.tarball}: {e}"))
                raise _Abort from e
            tgate["sha256"] = hashlib.sha256(tdata).hexdigest()
            tar_dir = _pin_new_dir(work_root, RUN_DIR_PREFIX + "tar-")
            try:
                root, names = extract_tarball_safely(tdata, tar_dir)
            except TarballError as e:
                fails.append(Failure("tarball", e.code, e.detail))
                raise _Abort from e
            del tdata
            tar_entries = list(names)
            tgate.update({"status": "pass", "root": root, "entries": names})
            bin_dir = tar_dir.path / root if root else tar_dir.path
            report["bin_dir"] = str(bin_dir)
        if bin_dir is None:
            fails.append(Failure("inventory", "no-artifact", "neither --bin-dir nor --tarball given"))
            raise _Abort

        # Gate 0.5: Policy-18 RC manifest verification (refuse mismatched digests / non-release manifests).
        if opts.rc is not None:
            try:
                rc_info = _load_rc_hook().verify_rc(opts.rc, bin_dir, None)
            except Exception as e:
                fails.append(Failure("rc", "rc-mismatch", str(e)))
                raise _Abort from e
            report["rc"] = {
                k: rc_info[k]
                for k in ("rc_id", "commit", "branch", "profile", "manifest_sha256", "verified_binaries")
            }
            try:  # verify_rc validated this manifest; only its declared multicall aliases are read here
                rc_doc = json.loads(_read_input_file(opts.rc, EVIDENCE_MAX_BYTES).decode("utf-8"))
                rc_aliases = rc_doc.get("multicall_aliases") if isinstance(rc_doc, dict) else None
            except (OSError, ValueError, UnicodeDecodeError) as e:
                fails.append(Failure("rc", "rc-mismatch", f"cannot read multicall_aliases from {opts.rc}: {e}"))
                raise _Abort from e
            if rc_aliases is not None and (not isinstance(rc_aliases, list)
                                           or not set(rc_aliases) <= set(MULTICALL_ALIASES)):
                fails.append(Failure("rc", "rc-mismatch", f"invalid multicall_aliases {rc_aliases!r}"))
                raise _Abort
            report["rc"]["multicall_aliases"] = rc_aliases

        # Layout: one multicall rustkube ELF (+ argv[0] aliases) or rc1-style separate binaries.
        rc_aliases_decl = (report.get("rc") or {}).get("multicall_aliases")
        layout = resolve_layout(bin_dir, rc_aliases_decl, opts.rc is not None)
        declared_aliases = frozenset(rc_aliases_decl if opts.rc is not None else MULTICALL_ALIASES) \
            if layout == "multicall" else frozenset()
        report["layout"] = layout
        server_src = MULTICALL_EXE if layout == "multicall" else SERVER_BINARY

        # Gate 1: inventory + size + safe O_NOFOLLOW open + immutable pinned staging + ELF parse.
        inventory: dict[str, Any] = {}
        elf_infos: dict[str, ElfInfo] = {}
        base_specs = [MULTICALL_SPEC] if layout == "multicall" else list(REQUIRED_BINARIES)
        specs = base_specs + [s for s in OPTIONAL_BINARIES if os.path.lexists(bin_dir / s.name)]
        for spec in specs:
            _cancel_checkpoint()
            p = bin_dir / spec.name
            entry: dict[str, Any] = {"tier": spec.tier, "budget_bytes": spec.budget_bytes}
            inventory[spec.name] = entry

            def inv_fail(code: str, detail: str, _n: str = spec.name) -> None:
                fails.append(Failure("inventory", code, detail, _n))

            try:
                fd = os.open(p, _OPEN_RO_FLAGS)
            except FileNotFoundError:
                entry["present"] = False
                inv_fail("missing-binary", f"{p} not found")
                continue
            except OSError as e:
                entry["present"] = True
                if e.errno == errno.ELOOP:
                    inv_fail("symlink", f"{p} is a symlink; qualify the real artifact file")
                elif e.errno == errno.EISDIR:
                    inv_fail("not-regular-file", f"{p} is not a regular file")
                else:
                    inv_fail("unreadable-binary", f"{p}: {e}")
                continue

            try:
                st = os.fstat(fd)
                entry["present"] = True
                if not stat.S_ISREG(st.st_mode):
                    inv_fail("not-regular-file", f"{p} is not a regular file")
                    continue
                identities[spec.name] = (st.st_dev, st.st_ino)
                size = st.st_size
                entry["size_bytes"] = size
                if not _is_executable_stat(st):
                    inv_fail("not-executable", f"{p} mode {stat.filemode(st.st_mode)} is not executable")
                if size == 0:
                    inv_fail("empty-binary", f"{p} is empty")
                    continue
                if spec.size_gate:
                    entry["size_status"] = "gate"
                    if size > spec.budget_bytes:
                        inv_fail("over-budget", f"{spec.name} {size} bytes > {spec.tier} budget {spec.budget_bytes} bytes")
                    read_cap = spec.budget_bytes + MIB
                else:
                    entry.update(size_status="informational", size_reason=SIZE_INFORMATIONAL_REASON,
                                 over_reference_budget=size > spec.budget_bytes)
                    read_cap = MAX_INFORMATIONAL_READ_BYTES
                if size > read_cap:
                    if not spec.size_gate:
                        inv_fail("too-large-to-qualify",
                                 f"{spec.name} {size} bytes > sanity read cap {MAX_INFORMATIONAL_READ_BYTES} bytes")
                    digests[spec.name] = _sha256_fd(fd)
                    entry["sha256"] = digests[spec.name]
                    continue
                data = _read_all_fd(fd)
            finally:
                os.close(fd)

            actual_size = len(data)
            entry["size_bytes"] = actual_size
            if actual_size == 0:
                inv_fail("empty-binary", f"{p} is empty")
                continue
            if spec.size_gate:
                if actual_size > spec.budget_bytes and size <= spec.budget_bytes:
                    inv_fail("over-budget", f"{spec.name} {actual_size} bytes > {spec.tier} budget {spec.budget_bytes} bytes")
            else:
                entry["over_reference_budget"] = actual_size > spec.budget_bytes
                if actual_size > MAX_INFORMATIONAL_READ_BYTES:  # grew past the sanity cap after fstat
                    inv_fail("too-large-to-qualify",
                             f"{spec.name} {actual_size} bytes > sanity read cap {MAX_INFORMATIONAL_READ_BYTES} bytes")
            digests[spec.name] = hashlib.sha256(data).hexdigest()
            entry["sha256"] = digests[spec.name]
            try:
                staged[spec.name] = _stage_sealed_copy(spec.name, data)
            except StagingError as e:
                inv_fail("staging-failed", f"{spec.name}: {e}")
            try:
                elf_infos[spec.name] = parse_elf(data)
            except ElfError as e:
                fails.append(Failure("elf", "elf-parse", str(e), spec.name))
        budgets_rec: dict[str, Any] = {
            "full": {"limit_bytes": CI_TIER1_FULL_LIMIT_BYTES, "status": "applies",
                     "applies_to": [s.name for s in specs if s.tier == "full"]},
            "agent": {"limit_bytes": CI_TIER1_AGENT_LIMIT_BYTES, "status": "applies",
                      "applies_to": [s.name for s in specs if s.tier == "agent"]},
        }
        info_full = [s for s in specs if s.tier == "full" and not s.size_gate]
        if info_full:
            sizes = {s.name: inventory[s.name].get("size_bytes") for s in info_full}
            budgets_rec["full"] = {
                "limit_bytes": CI_TIER1_FULL_LIMIT_BYTES, "status": "informational",
                "reason": SIZE_INFORMATIONAL_REASON, "applies_to": [s.name for s in info_full],
                "size_bytes": sizes,
                "over_reference_budget": any(isinstance(v, int) and v > CI_TIER1_FULL_LIMIT_BYTES
                                             for v in sizes.values()),
            }
        report["budgets"]["full_status"] = budgets_rec["full"]["status"]
        if info_full:
            report["budgets"]["full_reason"] = SIZE_INFORMATIONAL_REASON
        if layout == "multicall":
            aliases_ok, alias_problems = check_aliases(bin_dir, declared_aliases)
            for code, detail, name in alias_problems:
                fails.append(Failure("inventory", code, detail, name))
            if not budgets_rec["agent"]["applies_to"]:
                budgets_rec["agent"] = {"limit_bytes": CI_TIER1_AGENT_LIMIT_BYTES, "status": "not-applicable",
                                        "reason": AGENT_BUDGET_NA_REASON}
        report["gates"]["inventory"] = {"status": _gate(fails, "inventory"), "binaries": inventory,
                                        "layout": layout, "aliases": aliases_ok, "budgets": budgets_rec}

        # Gate 2: manifest.
        mgate: dict[str, Any] = {}
        src = opts.sha256sums
        default_manifest = bin_dir / MANIFEST_NAME
        if src is None and os.path.lexists(default_manifest):
            src = default_manifest
        if src is not None:
            mgate["verified_against"] = str(src)
            try:
                mfd, _mst = _safe_open_reg(src)
            except OSError as e:
                if e.errno == errno.ELOOP:
                    fails.append(Failure("manifest", "manifest-invalid", f"{src}: symlink refused"))
                else:
                    fails.append(Failure("manifest", "manifest-invalid", f"{src}: {e}"))
            else:
                try:
                    src_text = _read_all_fd(mfd).decode("utf-8")
                except (OSError, UnicodeDecodeError) as e:
                    fails.append(Failure("manifest", "manifest-invalid", f"{src}: {e}"))
                    src_text = None
                finally:
                    os.close(mfd)
                if src_text is not None:
                    mgate["declared_entries"] = declared_manifest_names(src_text)
                    try:
                        parsed = parse_manifest(src_text)
                    except ValueError as e:
                        fails.append(Failure("manifest", "manifest-invalid", f"{src}: {e}"))
                    else:
                        for code, detail, name in verify_manifest(
                            parsed, digests, bin_dir, verified_extra=verified_extra, verified_ids=companion_ids
                        ):
                            fails.append(Failure("manifest", code, detail, name))
        elif opts.require_sha256sums:
            fails.append(Failure("manifest", "manifest-absent", f"no {MANIFEST_NAME} in {bin_dir} and none given"))

        canonical_digests = dict(digests)
        canonical_digests.update(verified_extra)
        manifest_text = render_manifest(canonical_digests)
        artifact_digest = hashlib.sha256(manifest_text.encode()).hexdigest()
        if tar_entries is not None:
            # Evidence binds to artifact_digest, so EVERY shipped file must be covered by it:
            # a tarball file that is neither a qualified binary nor a verified manifest companion
            # (or a SHA256SUMS that is not the canonical rendering) would let evidence be reused
            # for a different release payload.
            for entry_name in tar_entries:
                if entry_name in aliases_ok:
                    continue  # a verified `<alias> -> rustkube` link: no bytes of its own (not in SHA256SUMS)
                if entry_name == MANIFEST_NAME:
                    if src_text_for_tar(bin_dir) != manifest_text:
                        fails.append(Failure("tarball", "tarball-manifest-noncanonical",
                                             f"shipped {MANIFEST_NAME} is not the canonical manifest of the payload"))
                elif entry_name not in canonical_digests:
                    fails.append(Failure("tarball", "tarball-unaccounted-file",
                                         f"{entry_name!r} is shipped but not covered by artifact_digest "
                                         f"(not a qualified binary nor a verified {MANIFEST_NAME} entry)"))
        mgate["computed"] = manifest_text
        mgate["artifact_digest"] = artifact_digest
        if opts.expect_artifact_digest is not None and opts.expect_artifact_digest != artifact_digest:
            fails.append(Failure("manifest", "artifact-digest-mismatch",
                                 f"artifact digest {artifact_digest} != expected {opts.expect_artifact_digest}"))
        if opts.write_sha256sums is not None and not any(f.gate in ("inventory", "manifest") for f in fails):
            prot_bins = _protected_artifact_paths(
                bin_dir,
                include_manifests=False,
                extra_names=list(verified_extra) + list(mgate.get("declared_entries", [])),
                inputs=[opts.tarball, opts.sbom, opts.sha256sums, *opts.evidence_paths().values(),
                        *opts.implicit_inputs],
            )
            try:
                _check_output_dest_safe(opts.write_sha256sums, "--write-sha256sums")
                aliased = _find_aliased_path(opts.write_sha256sums, prot_bins, set(identities.values()))
                if aliased is not None:
                    raise UsageError(f"--write-sha256sums {opts.write_sha256sums} aliases artifact file {aliased}")
                _atomic_write_text(opts.write_sha256sums, manifest_text)
                mgate["written_to"] = str(opts.write_sha256sums)
            except (UsageError, OSError) as e:
                fails.append(Failure("manifest", "manifest-write-failed", str(e)))
        mgate["status"] = _gate(fails, "manifest")
        report["artifact_digest"] = artifact_digest
        report["gates"]["manifest"] = mgate

        # Gate 2b: SBOM declares the exact SHA-256 of every qualified binary.
        if opts.sbom is not None:
            sgate: dict[str, Any] = {"path": str(opts.sbom)}
            try:
                sraw = _read_input_file(opts.sbom, SBOM_MAX_BYTES)
                sgate["sha256"] = hashlib.sha256(sraw).hexdigest()
                sdoc = json.loads(sraw.decode("utf-8"))
                fmt, sproblems = verify_sbom(sdoc, digests)
            except (OSError, ValueError, UnicodeDecodeError) as e:
                fails.append(Failure("sbom", "sbom-invalid", f"{opts.sbom}: {type(e).__name__}: {e}"))
            else:
                sgate["format"] = fmt
                for code, detail, name in sproblems:
                    fails.append(Failure("sbom", code, detail, name))
                # With --rc the SBOM must be generated from THIS RC's commit (and no other).
                sgate["commits"] = sbom_declared_commits(sdoc)
                rc_commit = (report.get("rc") or {}).get("commit")
                if rc_commit is not None and sgate["commits"] != [rc_commit]:
                    fails.append(Failure("sbom", "sbom-commit-mismatch",
                                         f"SBOM {SBOM_COMMIT_PROPERTY} {sgate['commits']} != RC commit {rc_commit}"))
            sgate["status"] = _gate(fails, "sbom")
            report["gates"]["sbom"] = sgate

        # Gate 3: ELF hardening + linkage (readelf reads the pinned staged FDs).
        readelf = None
        if opts.readelf != "off":
            readelf = shutil.which("readelf", path="/usr/bin:/bin:/usr/local/bin")
            if readelf is None and opts.readelf == "require":
                fails.append(Failure("elf", "readelf-missing", "--readelf=require but readelf not found"))
        egate: dict[str, Any] = {"readelf": readelf, "binaries": {}}
        for name, info in sorted(elf_infos.items()):
            egate["binaries"][name] = {
                "class": "ELF64" if info.elf_class == 2 else "ELF32",
                "data": "LE" if info.elf_data == 1 else "BE",
                "machine": ALLOWED_MACHINES.get(info.machine, str(info.machine)),
                "pie": info.is_pie,
                "entry": info.entry,
                "entry_in_exec_load": info.entry_in_exec_load,
                "nx_stack": info.gnu_stack_exec is False,
                "relro": info.has_relro,
                "bind_now": info.bind_now,
                "stripped": info.stripped,
                "needed": info.needed,
            }
            for code, detail in check_elf_hardening(info):
                gate = "inventory" if code == "not-stripped" else "elf"
                fails.append(Failure(gate, code, detail, name))
            if readelf is not None and name in staged:
                sf = staged[name]
                for code, detail in readelf_crosscheck(sf.path, info, readelf, fd=sf.fd):
                    fails.append(Failure("elf", code, detail, name))
        arches = {i.arch_tuple for i in elf_infos.values()}
        if len(arches) > 1:
            fails.append(
                Failure(
                    "elf",
                    "mixed-machine",
                    f"binaries target different ELF architectures (class, data, machine): {sorted(arches)}",
                )
            )
        egate["status"] = _gate(fails, "elf")
        report["gates"]["elf"] = egate
        report["gates"]["inventory"]["status"] = _gate(fails, "inventory")

        # Gate 3b: digest-bound release evidence (conformance, chaos, 3-node; optional PGO provenance).
        evgate: dict[str, Any] = {"items": {}}
        for kind, path in opts.evidence_paths().items():
            if path is None:
                continue
            item: dict[str, Any] = {"path": str(path)}
            evgate["items"][kind] = item
            try:
                raw = _read_input_file(path, EVIDENCE_MAX_BYTES)
                item["sha256"] = hashlib.sha256(raw).hexdigest()
                doc = json.loads(raw.decode("utf-8"))
            except (OSError, ValueError, UnicodeDecodeError) as e:
                fails.append(Failure("evidence", "evidence-invalid", f"{kind}: {path}: {type(e).__name__}: {e}"))
                item["status"] = "fail"
                continue
            problems = verify_evidence(kind, doc, artifact_digest)
            for code, detail in problems:
                fails.append(Failure("evidence", code, detail))
            item["status"] = "fail" if problems else "pass"
            if kind == "three-node-efficiency":  # reported, never blocking (F-095 ruling)
                item["adr_goal_6_per_s_met"] = idle_adr_goal_met(doc)
                item["idle_wakeups_gate"] = IDLE_WAKEUPS_RULING
        evgate["status"] = _gate(fails, "evidence")
        report["gates"]["evidence"] = evgate

        prior_failed = any(f.gate in ("tarball", "inventory", "manifest", "sbom", "elf") for f in fails)

        # Gate 4: version / provenance (aborted if inventory, manifest, or ELF already failed).
        vgate: dict[str, Any] = {"binaries": {}}
        want_version = opts.expect_version
        vgate["expected_version"] = want_version
        versions: dict[str, str] = {}
        pass_exec_fd = _accepts_kw(runner, "exec_fd")
        if prior_failed:
            vgate["aborted"] = True
            fails.append(Failure("version", "version-aborted", "aborted: prior inventory/manifest/elf gate failed"))
        else:
            # (role spec, staged source file): in a multicall artifact every role is the ONE rustkube exe,
            # executed with the role's name as argv[0] (multicall dispatch), e.g. the server's kube version.
            version_roles = [(spec, MULTICALL_EXE if layout == "multicall" else spec.name)
                             for spec in REQUIRED_BINARIES if layout == "split" or spec.name in (MULTICALL_EXE, SERVER_BINARY)]
            if layout == "multicall":
                vgate["via"] = MULTICALL_EXE
            for spec, src_name in version_roles:
                if spec.version_re is None or src_name not in staged:
                    continue
                _cancel_checkpoint()
                sf = staged[src_name]
                drift = _verify_source_unchanged(bin_dir / src_name, identities[src_name], digests[src_name])
                if drift is not None:
                    fails.append(Failure("version", "artifact-changed", drift, spec.name))
                    continue
                sdrift = verify_staged(sf)
                if sdrift is not None:
                    fails.append(Failure("version", "staged-artifact-changed", sdrift, spec.name))
                    continue
                vcmd = [spec.name, "--version"]
                try:
                    if pass_exec_fd:
                        rc, out, _err = runner(vcmd, 10.0, exec_fd=sf.fd)
                    else:
                        rc, out, _err = runner(vcmd, 10.0)
                except (OSError, subprocess.TimeoutExpired) as e:
                    fails.append(Failure("version", "version-exec", f"{type(e).__name__}: {e}", spec.name))
                    continue
                drift_after = _verify_source_unchanged(bin_dir / src_name, identities[src_name], digests[src_name])
                if drift_after is not None:
                    fails.append(Failure("version", "artifact-changed", drift_after, spec.name))
                sdrift_after = verify_staged(sf)
                if sdrift_after is not None:
                    fails.append(Failure("version", "staged-artifact-changed", sdrift_after, spec.name))
                rec, vfails = check_version_output(spec, rc, out)
                vgate["binaries"][spec.name] = rec
                for code, detail in vfails:
                    fails.append(Failure("version", code, detail, spec.name))
                if "version" in rec:
                    versions[spec.name] = rec["version"]
                    if want_version is not None and rec["version"] != want_version:
                        fails.append(Failure("version", "version-mismatch",
                                             f"{rec['version']} != expected {want_version}", spec.name))
            if len(set(versions.values())) > 1:
                fails.append(Failure("version", "version-skew", f"binaries report different versions: {versions}"))
        vgate["status"] = _gate(fails, "version")
        report["gates"]["version"] = vgate

        # Gate 5: live smoke on the exact pinned staged server bytes (aborted on prior gate failures).
        if not opts.smoke:
            report["gates"]["smoke"] = {"status": "skipped"}
        elif prior_failed:
            code = (
                "smoke-not-runnable"
                if server_src not in digests
                or any(f.binary == server_src and f.code in ("not-executable", "elf-parse") for f in fails)
                else "smoke-aborted"
            )
            fails.append(Failure("smoke", code, "aborted: prior inventory/manifest/elf gate failed", SERVER_BINARY))
            report["gates"]["smoke"] = {"status": "fail", "aborted": True}
        elif server_src not in staged:
            fails.append(Failure("smoke", "smoke-not-runnable", f"{server_src} missing or not staged", SERVER_BINARY))
            report["gates"]["smoke"] = {"status": "fail"}
        else:
            _cancel_checkpoint()
            sf = staged[server_src]
            drift_before = _verify_source_unchanged(
                bin_dir / server_src, identities[server_src], digests[server_src]
            ) or verify_staged(sf)
            if drift_before is not None:
                fails.append(Failure("smoke", "artifact-changed", drift_before, SERVER_BINARY))
                report["gates"]["smoke"] = {"status": "fail"}
            else:
                smoke_kw: dict[str, Any] = {"extra_env": opts.smoke_env, "keep_run_dir": opts.keep_run_dir}
                if _accepts_kw(smoke_runner, "exec_fd"):
                    smoke_kw["exec_fd"] = sf.fd
                # argv[0] is always the server role name: the multicall exe dispatches on it (same as today).
                srec, sfails = smoke_runner(pathlib.Path(SERVER_BINARY), opts.budgets, work_root, **smoke_kw)
                drift_after = _verify_source_unchanged(
                    bin_dir / server_src, identities[server_src], digests[server_src]
                )
                if drift_after is not None:
                    sfails.append(Failure("smoke", "artifact-changed", drift_after, SERVER_BINARY))
                    srec["status"] = "fail"
                sdrift_after = verify_staged(sf)
                if sdrift_after is not None:
                    sfails.append(Failure("smoke", "staged-artifact-changed", sdrift_after, SERVER_BINARY))
                    srec["status"] = "fail"
                fails.extend(sfails)
                srec["role_memory"] = smoke_role_memory(srec, server_src)
                report["gates"]["smoke"] = srec

        # Gate 6: final integrity -- every digested byte (server, all runtime helpers, every
        # manifest companion; source AND staged copies) is re-verified after all execution.
        igate: dict[str, Any] = {
            "staged": sorted(staged),
            "sources": sorted(identities),
            "companions": sorted(companion_ids),
        }
        for name, sf in sorted(staged.items()):
            problem = verify_staged(sf)
            if problem is not None:
                fails.append(Failure("integrity", "staged-artifact-changed", problem, name))
        for name, ident in sorted(identities.items()):
            if name in digests:
                problem = _verify_source_unchanged(bin_dir / name, ident, digests[name])
                if problem is not None:
                    fails.append(Failure("integrity", "artifact-changed", problem, name))
        for name, ident in sorted(companion_ids.items()):
            problem = _verify_source_unchanged(bin_dir / name, ident, verified_extra[name])
            if problem is not None:
                fails.append(Failure("integrity", "artifact-changed", problem, name))
        for name, target in sorted(aliases_ok.items()):
            try:
                now = os.readlink(bin_dir / name)
            except OSError as e:
                now = f"<{e}>"
            if now != target:
                fails.append(Failure("integrity", "artifact-changed", f"alias {name} -> {now!r} (was {target!r})", name))
        igate["aliases"] = sorted(aliases_ok)
        igate["status"] = _gate(fails, "integrity")
        report["gates"]["integrity"] = igate
    except _Abort:
        pass
    except QualifyCancelled as e:
        cancelled = e.signum
        fails.append(Failure("harness", "cancelled", f"cancelled by signal {e.signum}; all owned processes torn down"))
    except KeyboardInterrupt:
        cancelled = int(signal.SIGINT)
        fails.append(Failure("harness", "cancelled", "cancelled by KeyboardInterrupt"))
    except Exception as e:  # P1-11: every unexpected error is routed into a FAIL report.
        fails.append(Failure("harness", "internal-error", f"{type(e).__name__}: {e}"))
    finally:
        for sf in staged.values():
            try:
                os.close(sf.fd)
            except OSError:
                pass
        for label, pinned in (("tarball extraction", tar_dir),):
            if pinned is None:
                continue
            refusal, details = cleanup_pinned_dir(pinned)
            if refusal is not None:
                fails.append(
                    Failure("inventory", "cleanup-failed", f"{label} dir {pinned.path} not removed ({refusal}): {details[:4]}")
                )
            pinned.close()

    partial_reasons: list[str] = []
    if not opts.smoke:
        partial_reasons.append("smoke-skipped")
    if opts.expect_version is None:
        partial_reasons.append("version-unpinned")
    missing_evidence = opts.missing_evidence()
    # PGO is informational (never blocks counts_for_gate when absent); a supplied doc is validated above.
    pgo_item = ((report["gates"].get("evidence") or {}).get("items") or {}).get("pgo-provenance") or {}
    if opts.pgo_provenance is None:
        report["pgo"] = "none"
    else:
        report["pgo"] = "use" if pgo_item.get("status") == "pass" else "unverified"

    report["failures"] = [f.to_json() for f in fails]
    report["partial_reasons"] = partial_reasons
    report["missing_evidence"] = missing_evidence
    if cancelled is not None:
        report["cancelled_by_signal"] = cancelled
    if fails:
        report["verdict"] = "FAIL"
        report["counts_for_gate"] = False
    elif partial_reasons or missing_evidence:
        report["verdict"] = "PARTIAL-PASS"
        report["counts_for_gate"] = False
    else:
        report["verdict"] = "PASS"
        report["counts_for_gate"] = True
    report["duration_s"] = round(time.monotonic() - t_start, 3)
    return report


def _repo_root(repo_root: pathlib.Path | None) -> pathlib.Path:
    if repo_root is not None:
        return repo_root
    return pathlib.Path(os.environ.get("RK_QUALIFY_REPO_ROOT") or pathlib.Path(__file__).resolve().parent.parent.parent)


def _forbidden_path(p: pathlib.Path) -> bool:
    """Never qualify (or read) anything under the private ~/rk-corpus tree."""
    try:
        corpus = (pathlib.Path.home() / "rk-corpus").resolve()
        rp = p.resolve()
    except (OSError, RuntimeError):
        return False
    return rp == corpus or corpus in rp.parents


class ArgParseFailure(UsageError):
    """argparse rejected the command line (raised instead of argparse's sys.exit(2))."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:  # type: ignore[override]
        raise ArgParseFailure(message)


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(
        prog="qualify_artifact.py",
        description="Qualify the exact RustKube release artifact (graph node test-release-artifact-qualify).",
    )
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--bin-dir", type=pathlib.Path,
                     help="release artifact directory (smoke-only: counts_for_gate stays false)")
    src.add_argument("--tarball", type=pathlib.Path,
                     help="release tarball; extracted strictly (no traversal/links/special files/duplicates)")
    ap.add_argument("--sbom", type=pathlib.Path,
                    help="SPDX or CycloneDX JSON declaring every binary's SHA-256 (+ rustkube:commit with --rc)")
    ap.add_argument("--pgo-provenance", type=pathlib.Path,
                    help=f"optional {EVIDENCE_SCHEMA} pgo-provenance JSON (absent: report pgo=none; invalid: FAIL)")
    ap.add_argument("--conformance-evidence", type=pathlib.Path, help=f"{EVIDENCE_SCHEMA} conformance JSON")
    ap.add_argument("--chaos-evidence", type=pathlib.Path, help=f"{EVIDENCE_SCHEMA} chaos JSON")
    ap.add_argument("--three-node-evidence", type=pathlib.Path, help=f"{EVIDENCE_SCHEMA} three-node-efficiency JSON")
    ap.add_argument("--report-out", type=pathlib.Path, help="write the JSON qualification report here")
    ap.add_argument("--sha256sums", type=pathlib.Path, help=f"manifest to verify (default: <bin-dir>/{MANIFEST_NAME} if present)")
    ap.add_argument("--require-sha256sums", action="store_true", help="fail when no manifest is available")
    ap.add_argument("--write-sha256sums", type=pathlib.Path, help="write the deterministic manifest here")
    ap.add_argument("--expect-artifact-digest", help="sha256 of the manifest that conformance/chaos runs used")
    ap.add_argument("--expect-version", default="auto",
                    help="crate version the binaries must report: 'auto' (workspace Cargo.toml), 'any', or X.Y.Z")
    ap.add_argument("--smoke", action=argparse.BooleanOptionalAction, default=True, help="live server smoke (default on)")
    ap.add_argument("--max-cold-start-ms", type=float, default=SmokeBudgets.max_cold_start_ms)
    ap.add_argument("--max-idle-rss-kib", type=int, default=SmokeBudgets.max_idle_rss_kib)
    ap.add_argument("--max-idle-wakeups-per-s", type=float, default=None,
                    help="optional idle wakeup budget (report-only when unset; fails closed when unmeasurable)")
    ap.add_argument("--idle-settle-s", type=float, default=SmokeBudgets.idle_settle_s)
    ap.add_argument("--ready-timeout-s", type=float, default=SmokeBudgets.ready_timeout_s)
    ap.add_argument("--shutdown-timeout-s", type=float, default=SmokeBudgets.shutdown_timeout_s)
    ap.add_argument("--readelf", choices=("auto", "require", "off"), default="auto")
    ap.add_argument("--work-dir", type=pathlib.Path, help="parent dir for the smoke run dir (default: system tmp)")
    ap.add_argument("--keep-run-dir", action="store_true")
    ap.add_argument("--rc", type=pathlib.Path, help="Policy-18 RC manifest.json: verify binaries and record result")
    return ap


def _validate_positive_finite(name: str, val: float) -> None:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val <= 0:
        raise UsageError(f"--{name.replace('_', '-')} must be a finite number > 0 (got {val!r})")


_INPUT_FLAGS = ("tarball", "sbom", "pgo_provenance", "conformance_evidence", "chaos_evidence", "three_node_evidence")


def options_from_args(ns: argparse.Namespace, *, repo_root: pathlib.Path | None = None) -> Options:
    bin_dir = ns.bin_dir.absolute() if getattr(ns, "bin_dir", None) is not None else None
    rc_path = ns.rc.absolute() if getattr(ns, "rc", None) is not None else None
    inputs = {k: (getattr(ns, k, None).absolute() if getattr(ns, k, None) is not None else None) for k in _INPUT_FLAGS}
    if bin_dir is None and inputs["tarball"] is None:
        raise UsageError("one of --bin-dir or --tarball is required")
    for label, p in [("--bin-dir", bin_dir), ("--rc", rc_path)] + [(f"--{k.replace('_', '-')}", v) for k, v in inputs.items()]:
        if p is not None and _forbidden_path(p):
            raise UsageError(f"refusing to qualify a path under ~/rk-corpus ({label}): {p}")
    if bin_dir is not None and not bin_dir.is_dir():
        raise UsageError(f"--bin-dir {bin_dir} is not a directory")
    implicit: list[pathlib.Path] = []
    if ns.expect_version == "any":
        expect = None
    elif ns.expect_version == "auto":
        root = _repo_root(repo_root)
        implicit.append((root / "Cargo.toml").absolute())
        expect = workspace_version(root)
        if expect is None:
            raise UsageError(
                f"--expect-version=auto could not read workspace version from {root / 'Cargo.toml'}; "
                "pass an explicit semver or 'any'"
            )
    else:
        if not re.fullmatch(_SEMVER, ns.expect_version):
            raise UsageError(f"--expect-version {ns.expect_version!r} is not a semver")
        expect = ns.expect_version
    if ns.expect_artifact_digest is not None and not re.fullmatch(r"[0-9a-f]{64}", ns.expect_artifact_digest):
        raise UsageError("--expect-artifact-digest must be 64 lowercase hex chars")
    for name in ("max_cold_start_ms", "idle_settle_s", "ready_timeout_s", "shutdown_timeout_s"):
        _validate_positive_finite(name, getattr(ns, name))
    if ns.max_idle_wakeups_per_s is not None:
        _validate_positive_finite("max_idle_wakeups_per_s", ns.max_idle_wakeups_per_s)
    if ns.max_idle_rss_kib <= 0:
        raise UsageError("--max-idle-rss-kib must be > 0")
    opts = Options(
        bin_dir=bin_dir,
        tarball=inputs["tarball"],
        sbom=inputs["sbom"],
        pgo_provenance=inputs["pgo_provenance"],
        conformance_evidence=inputs["conformance_evidence"],
        chaos_evidence=inputs["chaos_evidence"],
        three_node_evidence=inputs["three_node_evidence"],
        sha256sums=ns.sha256sums,
        require_sha256sums=ns.require_sha256sums,
        write_sha256sums=ns.write_sha256sums,
        expect_artifact_digest=ns.expect_artifact_digest,
        expect_version=expect,
        smoke=ns.smoke,
        budgets=SmokeBudgets(
            max_cold_start_ms=ns.max_cold_start_ms,
            max_idle_rss_kib=ns.max_idle_rss_kib,
            idle_settle_s=ns.idle_settle_s,
            ready_timeout_s=ns.ready_timeout_s,
            shutdown_timeout_s=ns.shutdown_timeout_s,
            max_idle_wakeups_per_s=ns.max_idle_wakeups_per_s,
        ),
        readelf=ns.readelf,
        work_dir=ns.work_dir,
        keep_run_dir=ns.keep_run_dir,
        rc=rc_path,
        implicit_inputs=implicit,
    )
    if ns.write_sha256sums is not None:
        _check_output_dest_safe(ns.write_sha256sums, "--write-sha256sums")
        aliased = _find_aliased_path(
            ns.write_sha256sums,
            _protected_artifact_paths(
                bin_dir,
                include_manifests=False,
                inputs=[ns.sha256sums, *(inputs[k] for k in _INPUT_FLAGS), *implicit],
            ),
        )
        if aliased is not None:
            raise UsageError(f"--write-sha256sums {ns.write_sha256sums} aliases artifact file {aliased}")
    if getattr(ns, "report_out", None) is not None:
        _check_report_out(ns.report_out, report_out_protected_paths(opts))
    return opts


def _check_report_out(dest: pathlib.Path, protected: list[pathlib.Path]) -> None:
    _check_output_dest_safe(dest, "--report-out")
    aliased = _find_aliased_path(dest, protected)
    if aliased is not None:
        raise UsageError(f"--report-out {dest} aliases protected artifact/manifest/input file {aliased}")


def _publish_report(
    dest: pathlib.Path,
    report: dict[str, Any],
    protected: list[pathlib.Path],
    *,
    commit_guard: Callable[[], bool] | None = None,
) -> bool:
    """Atomically and durably publishes `report` at `dest` after re-checking it aliases no
    protected input. False iff `commit_guard()` aborted the commit right before os.replace."""
    text = json.dumps(report, indent=2, sort_keys=True, default=str) + "\n"
    _check_report_out(dest, protected)
    return _atomic_write_text(dest, text, commit_guard=commit_guard)


def failure_report(code: str, detail: str, *, gate: str = "harness", status: str = "complete") -> dict[str, Any]:
    """A minimal FAIL report (never counts for the gate)."""
    return {
        "schema": SCHEMA,
        "graph_node": GRAPH_NODE,
        "status": status,
        "verdict": "FAIL",
        "counts_for_gate": False,
        "artifact_digest": None,
        "gates": {},
        "partial_reasons": [],
        "missing_evidence": list(REQUIRED_GATE_EVIDENCE),
        "failures": [Failure(gate, code, detail).to_json()],
    }


def cancelled_report(report: dict[str, Any], sig: int) -> dict[str, Any]:
    """`report` turned into a cancelled FAIL (a cancellation observed before commit never PASSes)."""
    out = dict(report)
    failures = [f for f in (out.get("failures") or []) if isinstance(f, dict)]
    if not any(f.get("code") == "cancelled" for f in failures):
        failures.append(
            Failure("harness", "cancelled", f"cancelled by signal {sig} before the report was committed").to_json()
        )
    out.update(failures=failures, verdict="FAIL", counts_for_gate=False, cancelled_by_signal=int(sig))
    return out


def _usage_failure_protected(ns: Any, repo_root: pathlib.Path | None = None) -> list[pathlib.Path] | None:
    """Best-effort protection set for a usage-error report; None when it cannot be computed safely."""
    try:
        bin_dir = getattr(ns, "bin_dir", None)
        bin_dir = bin_dir.absolute() if bin_dir is not None else None
        tmp = Options(
            bin_dir=bin_dir if bin_dir is not None and bin_dir.is_dir() else None,
            sha256sums=getattr(ns, "sha256sums", None),
            write_sha256sums=getattr(ns, "write_sha256sums", None),
            rc=getattr(ns, "rc", None),
            implicit_inputs=[(_repo_root(repo_root) / "Cargo.toml").absolute()],
            **{k: getattr(ns, k, None) for k in _INPUT_FLAGS},
        )
        prot = report_out_protected_paths(tmp)
        if bin_dir is not None and tmp.bin_dir is None:
            prot.extend(bin_dir / s.name for s in REQUIRED_BINARIES + OPTIONAL_BINARIES)
            prot.append(bin_dir / MANIFEST_NAME)
        return prot
    except Exception:
        return None


def prescan_argv(argv: list[str]) -> tuple[pathlib.Path | None, argparse.Namespace, list[pathlib.Path]]:
    """Safe, parse-free scan of an argv that argparse REJECTED.

    Returns (report_out, namespace of recognised path flags, every OTHER token as a path).
    `--report-out` is honoured only as a non-flag value (`--report-out X` / `--report-out=X` /
    an unambiguous abbreviation); the last occurrence wins, as in argparse. Every other token
    -- including values of unknown or misspelled flags -- is returned as a potential input path,
    so a failure report can never overwrite something the user passed in.
    """
    parser = build_parser()
    actions = parser._option_string_actions  # noqa: SLF001 - stdlib, read-only use
    longs = [o for o in actions if o.startswith("--")]
    values: dict[str, Any] = {}
    others: list[pathlib.Path] = []
    report: tuple[int, pathlib.Path] | None = None
    i = 0
    while i < len(argv):
        tok = argv[i]
        flag, eq, val = tok.partition("=")
        exact = [o for o in longs if o == flag]
        cands = exact or [o for o in longs if flag.startswith("--") and len(flag) > 2 and o.startswith(flag)]
        action = actions[cands[0]] if len(cands) == 1 else None
        consumed = i
        value: str | None = None
        if action is not None and action.nargs != 0:
            if eq:
                value = val
            elif i + 1 < len(argv):
                value = argv[i + 1]
                consumed = i + 1
        if action is not None and action.dest == "report_out" and value and not value.startswith("-"):
            report = (consumed, pathlib.Path(value))
        elif action is not None and value is not None and action.type is pathlib.Path:
            values[action.dest] = pathlib.Path(value)
        for j in range(i, consumed + 1):
            for raw in {argv[j], argv[j].partition("=")[2]}:
                if raw and not (report is not None and report[0] == j and pathlib.Path(raw) == report[1]):
                    others.append(pathlib.Path(raw).absolute())
        i = consumed + 1
    return (report[1] if report else None), argparse.Namespace(**values), others


def _argparse_failure(argv: list[str], message: str, repo_root: pathlib.Path | None) -> int:
    """argparse rejected argv: invalidate any stale report at a safely pre-scanned --report-out."""
    log(f"error: {message}")
    try:
        dest, ns, others = prescan_argv(argv)
    except Exception as e:  # never let the safety net itself crash
        log(f"error: cannot pre-scan arguments for --report-out: {type(e).__name__}: {e}")
        return 2
    if dest is not None:
        protected = _usage_failure_protected(ns, repo_root)
        if protected is None:
            log(f"error: cannot compute protected inputs; not writing --report-out {dest}")
        else:
            try:
                _publish_report(dest, failure_report("usage-error", message, gate="usage"), protected + others)
            except (UsageError, OSError) as e:
                log(f"error: refusing/failed to write --report-out {dest}: {e}")
    sig = _pending_cancel_signal()
    return 128 + sig if sig is not None else 2


def main(
    argv: list[str] | None = None,
    *,
    runner: Runner = default_runner,
    smoke_runner: SmokeRunner = run_smoke,
    repo_root: pathlib.Path | None = None,
) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    # P0-1: an inherited SIGCHLD=SIG_IGN would let the kernel auto-reap our children and recycle
    # their pid/pgid/sid while we still match on them: reset it before anything is spawned.
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    else:
        _ensure_sigchld_default()
    # SIGINT/SIGTERM are recorded for the whole run and acted on only at safe checkpoints, so
    # neither the --version probe nor the smoke server can be orphaned by cancellation.
    with cancellation_scope(redeliver=False):
        try:
            ns = build_parser().parse_args(args)
        except ArgParseFailure as e:
            return _argparse_failure(args, str(e), repo_root)
        return _main(ns, runner=runner, smoke_runner=smoke_runner, repo_root=repo_root)


def _early_rc() -> int:
    sig = _pending_cancel_signal()
    return 128 + sig if sig is not None else 2


def _main(
    ns: argparse.Namespace,
    *,
    runner: Runner,
    smoke_runner: SmokeRunner,
    repo_root: pathlib.Path | None,
) -> int:
    try:
        opts = options_from_args(ns, repo_root=repo_root)
    except UsageError as e:
        log(f"error: {e}")
        # A stale PASS at --report-out must never survive a run that did not qualify anything.
        if ns.report_out is not None:
            protected = _usage_failure_protected(ns, repo_root)
            if protected is not None:
                try:
                    _publish_report(ns.report_out, failure_report("usage-error", str(e), gate="usage"), protected)
                except (UsageError, OSError):
                    pass
        return _early_rc()
    protected = report_out_protected_paths(opts)
    if ns.report_out is not None:
        # Invalidate any stale report up front (durably): a crash or SIGKILL mid-run can never leave a PASS.
        try:
            _publish_report(
                ns.report_out,
                failure_report("qualification-incomplete", "run in progress or aborted before completion",
                               status="in-progress"),
                protected,
            )
        except (UsageError, OSError) as e:
            log(f"error: failed writing --report-out: {e}")
            return _early_rc()
    try:
        report = qualify(opts, runner=runner, smoke_runner=smoke_runner)
    except Exception as e:  # defensive: qualify() already routes every gate error into a FAIL report
        report = failure_report("internal-error", f"{type(e).__name__}: {e}")
    return _commit_final(ns.report_out, report, opts)


def _commit_final(dest: pathlib.Path | None, report: dict[str, Any], opts: Options) -> int:
    """THE single commit point: report publication and exit status are decided together.

    SIGINT/SIGTERM stay blocked from the pending-signal check through write + fsync + os.replace
    + directory fsync. A signal that arrived before os.replace (recorded, or kernel-pending while
    blocked) turns the report into a cancelled FAIL and the exit status into 128+signum; one that
    arrives after the commit is absorbed (the published verdict decides the exit status).
    """
    sig: int | None = None
    rc_override: int | None = None
    with _cancel_signals_blocked():
        sig = _pending_cancel_signal()
        if sig is not None:
            report = cancelled_report(report, sig)
        if dest is not None:
            mgate = (report.get("gates", {}) or {}).get("manifest", {}) or {}
            declared = list(mgate.get("declared_entries", []) or [])
            comp = mgate.get("computed")
            if isinstance(comp, str):
                try:
                    declared += list(parse_manifest(comp).keys())
                except ValueError:
                    pass
            protected = report_out_protected_paths(opts, declared)
            try:
                guard = None if sig is not None else (lambda: _pending_cancel_signal() is not None)
                if not _publish_report(dest, report, protected, commit_guard=guard):
                    # A signal arrived after the first check but before os.replace: never PASS.
                    sig = _pending_cancel_signal() or int(signal.SIGTERM)
                    report = cancelled_report(report, sig)
                    _publish_report(dest, report, protected)
            except DirSyncError as e:
                log(f"error: --report-out not durable: {e}")
                rc_override = 2
                if report.get("verdict") != "FAIL":
                    # Never leave a non-durable PASS/PARTIAL-PASS behind: retract it.
                    try:
                        _publish_report(dest, failure_report("report-not-durable", str(e)), protected)
                    except (UsageError, OSError) as e2:
                        log(f"error: retracting non-durable --report-out failed: {e2}")
            except (UsageError, OSError) as e:
                log(f"error: failed writing --report-out: {e}")
                rc_override = 2
        else:
            sys.stdout.write(json.dumps(report, indent=2, sort_keys=True, default=str) + "\n")
            sys.stdout.flush()
    # Post-commit: signals delivered from here on are absorbed.
    for f in report.get("failures", []):
        log(f"FAIL [{f['gate']}] {f['binary'] or '-'}: {f['code']}: {f['detail']}")
    if report.get("missing_evidence"):
        log(f"missing release evidence (counts_for_gate=false): {report['missing_evidence']}")
    log(
        f"verdict {report.get('verdict')} counts_for_gate={report.get('counts_for_gate')} "
        f"artifact_digest={report.get('artifact_digest')} in {report.get('duration_s')}s"
    )
    if opts.rc is not None and report.get("rc"):
        verdict = report.get("verdict")
        rc_verdict = "PASS" if verdict == "PASS" else ("INCOMPLETE" if verdict == "PARTIAL-PASS" else "FAIL")
        try:
            _load_rc_hook().record_rc(
                opts.rc,
                GRAPH_NODE,
                rc_verdict,
                str(dest or "stdout"),
                counts_for_gate=bool(report.get("counts_for_gate")),
                verified_binaries=report["rc"].get("verified_binaries"),
            )
        except Exception as e:
            log(f"error: failed recording RC result: {type(e).__name__}: {e}")
            rc_override = 2
    if sig is not None:
        return 128 + int(sig)
    if rc_override is not None:
        return rc_override
    return 0 if report.get("verdict") == "PASS" and report.get("counts_for_gate") is True else 1


if __name__ == "__main__":
    sys.exit(main())

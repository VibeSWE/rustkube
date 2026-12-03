"""Download and verify the pinned binaries listed in versions.json.

Every artifact is fetched to a temporary file, its SHA256 is checked against
the pin, and only then is it (or the named tarball member) moved into the cache:

    <cache>/<tool>/<version>/<binary>

A binary that is already present is re-hashed against a `.sha256` sidecar
written at install time, so a cache that was tampered with or half-written is
re-downloaded rather than trusted.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
VERSIONS_FILE = HERE / "versions.json"


def default_cache_dir() -> Path:
    env = os.environ.get("SKEW_HARNESS_CACHE")
    if env:
        return Path(env)
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "rustkube" / "kubectl-skew-harness"


def host_platform() -> str:
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)
    return f"{platform.system().lower()}/{arch}"


def load_versions(path: Path = VERSIONS_FILE) -> dict:
    with open(path) as f:
        return json.load(f)


@dataclass(frozen=True)
class Pin:
    tool: str  # kubectl | helm | kustomize | kube-apiserver | ...
    slot: str  # "1.37", "3", or the version for control-plane tools
    version: str
    url: str
    sha256: str
    member: str | None  # tarball member to extract, None for raw binaries
    binary: str  # file name inside the cache dir


def _pins_for(section: dict, tool: str, plat: str) -> list[Pin]:
    out = []
    for slot, spec in section.items():
        if not isinstance(spec, dict) or "artifacts" not in spec:
            continue
        art = spec["artifacts"].get(plat)
        if art is None:
            continue
        out.append(Pin(tool, slot, spec["version"], art["url"], art["sha256"], art.get("member"), tool))
    return out


def all_pins(versions: dict, plat: str | None = None, control_plane: bool = False, k3s: bool = False) -> list[Pin]:
    plat = plat or host_platform()
    pins = []
    for tool in ("kubectl", "helm", "kustomize"):
        pins += _pins_for(versions[tool], tool, plat)
    if control_plane or k3s:
        cp = versions["control_plane"]
        for tool, spec in cp.items():
            if not isinstance(spec, dict) or "artifacts" not in spec:
                continue
            if not (k3s if tool == "k3s" else control_plane):
                continue
            art = spec["artifacts"].get(plat)
            if art is None:
                raise SystemExit(f"no pinned {tool} artifact for {plat}")
            pins.append(Pin(tool, spec["version"], spec["version"], art["url"], art["sha256"], art.get("member"), tool))
    return pins


def pin_path(cache: Path, pin: Pin) -> Path:
    return cache / pin.tool / pin.version / pin.binary


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _cached_ok(dest: Path) -> bool:
    side = dest.with_name(dest.name + ".sha256")
    if not dest.exists() or not side.exists():
        return False
    return sha256_file(dest) == side.read_text().strip()


def install_pin(cache: Path, pin: Pin, log=print) -> Path:
    dest = pin_path(cache, pin)
    if _cached_ok(dest):
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="skew-dl-", dir=dest.parent) as td:
        tmp = Path(td) / "artifact"
        log(f"  downloading {pin.tool} {pin.version} <- {pin.url}")
        req = urllib.request.Request(pin.url, headers={"User-Agent": "rustkube-kubectl-skew-harness"})
        with urllib.request.urlopen(req, timeout=300) as resp, open(tmp, "wb") as out:
            shutil.copyfileobj(resp, out, 1 << 20)
        got = sha256_file(tmp)
        if got != pin.sha256:
            raise SystemExit(f"SHA256 mismatch for {pin.url}: expected {pin.sha256}, got {got}")
        if pin.member:
            extracted = Path(td) / "bin"
            with tarfile.open(tmp, "r:*") as tf:
                member = tf.getmember(pin.member)
                if not member.isfile():
                    raise SystemExit(f"{pin.member} in {pin.url} is not a regular file")
                src = tf.extractfile(member)
                assert src is not None
                with open(extracted, "wb") as out:
                    shutil.copyfileobj(src, out, 1 << 20)
            tmp = extracted
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
    dest.with_name(dest.name + ".sha256").write_text(sha256_file(dest) + "\n")
    log(f"  verified {pin.tool} {pin.version} sha256={pin.sha256}")
    return dest


def install(cache: Path, control_plane: bool = False, k3s: bool = False, log=print) -> dict[str, Path]:
    versions = load_versions()
    out = {}
    for pin in all_pins(versions, control_plane=control_plane, k3s=k3s):
        out[f"{pin.tool}@{pin.slot}"] = install_pin(cache, pin, log=log)
    return out


def resolve(cache: Path, tool: str, slot: str, auto_install: bool = True) -> Path:
    versions = load_versions()
    if tool in ("kubectl", "helm", "kustomize"):
        spec = versions[tool][slot]
        version = spec["version"]
    else:
        spec = versions["control_plane"][tool]
        version = spec["version"]
    art = spec["artifacts"].get(host_platform())
    if art is None:
        raise SystemExit(f"no pinned {tool} {slot} for {host_platform()}")
    pin = Pin(tool, slot, version, art["url"], art["sha256"], art.get("member"), tool)
    dest = pin_path(cache, pin)
    if _cached_ok(dest):
        return dest
    if not auto_install:
        raise SystemExit(f"{tool} {version} not installed; run `run.py install`")
    return install_pin(cache, pin, log=lambda m: print(m, file=sys.stderr))

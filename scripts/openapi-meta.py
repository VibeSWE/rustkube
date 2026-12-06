#!/usr/bin/env python3
"""Regenerates (or, with --check, verifies) the built-in OpenAPI schema
metadata embedded by rk-apiserver:

    crates/rk-apiserver/src/openapi/builtin_meta.json.gz

The upstream Kubernetes OpenAPI v3 documents (api/openapi-spec/v3 of the
pinned release) are the single source of truth for what the generated
built-in schemas cannot derive from the apigen tables: every definition's
explicit `required` list, its `description`, and every property's
`description` and `default`.

    scripts/openapi-meta.py <openapi-spec/v3 dir> [--check]

Every input file is verified against the SHA-256 pins below (the same pins
as apigen/ir/<tag>/index.json) before it is read. The output is
deterministic: sorted, compact JSON, gzip with mtime 0; --check compares
the decompressed JSON, so zlib version differences never fail it.
"""

import gzip
import hashlib
import json
import os
import sys

KUBERNETES = "v1.37.3"

# upstream file -> sha256 (kubernetes v1.37.3 api/openapi-spec/v3).
SOURCES = {
    "api__v1_openapi.json": "d09ab224a98fb9c0e7fd128b6f395f66b23d43b6635272109dcaaafc4a3dd9c9",
    "apis__admissionregistration.k8s.io__v1_openapi.json": "4a54b50b7562d3b220cd2e7fd9547bac9585982968f692bc96e99fdcca42dbc3",
    "apis__apps__v1_openapi.json": "e1326db2904fd6356d2f16e6179f8ad8e4800c0112cb74ab3b21da7286df4dbe",
    "apis__autoscaling__v1_openapi.json": "424e756aa03460e09e39ead79c767dcb0450d0647dd1a4302598d3961c159898",
    "apis__autoscaling__v2_openapi.json": "9c0e4bd6cb82e135feddc7c36459d6bebcdd166409e1df64782582420d2db062",
    "apis__batch__v1_openapi.json": "39e41a47689d58ed0ba29c7e576fd88a47917b5c00dd2efaab71c9cf90a6b5f7",
    "apis__certificates.k8s.io__v1_openapi.json": "ec9984a600f4e8116faa04e64980bfda39ae4ec30333324900c59e0a8b43b4f8",
    "apis__coordination.k8s.io__v1_openapi.json": "7799819c8dcc9d851cf8ba6150a8e5d4769299391bf7c04b61fe434533b0a2b3",
    "apis__discovery.k8s.io__v1_openapi.json": "ec495888f7179b410d365dca5491d3d928028330ace1337c507c29e800303155",
    "apis__events.k8s.io__v1_openapi.json": "d987e47b95996c84d6bd05a30e7064e377793641a442d28f884324d6e2e71693",
    "apis__networking.k8s.io__v1_openapi.json": "253b343c3cae24b9c42df30842b55f54d0aed3b30d91c35aa25bf0511f6c7848",
    "apis__policy__v1_openapi.json": "21d1bc36490cee723d1785f265de69d98228f1c51522b10f5c6e4c7d213ebb0b",
    "apis__rbac.authorization.k8s.io__v1_openapi.json": "58efa60097c0c4bfbde12e27bc14c00bbfd86e927feea109e5e368baee5c6fc0",
    "apis__scheduling.k8s.io__v1_openapi.json": "c95d06aaea2dbf186b67bd7d1854ee7d06b0be37a8441eb264c6d5db05c33259",
    "apis__storage.k8s.io__v1_openapi.json": "96c4f09112d51adc3d64c73f782927e88956ba6db4fa74b12fff2cf23ea7e5fe",
}

# Definition-name prefixes of the packages rk-apiserver generates schemas for
# (openapi/tables.rs GROUPS).
PACKAGES = (
    "io.k8s.apimachinery.pkg.apis.meta.v1.",
    "io.k8s.api.core.v1.",
    "io.k8s.api.apps.v1.",
    "io.k8s.api.autoscaling.v1.",
    "io.k8s.api.autoscaling.v2.",
    "io.k8s.api.batch.v1.",
    "io.k8s.api.certificates.v1.",
    "io.k8s.api.storage.v1.",
    "io.k8s.api.admissionregistration.v1.",
    "io.k8s.api.coordination.v1.",
    "io.k8s.api.discovery.v1.",
    "io.k8s.api.events.v1.",
    "io.k8s.api.networking.v1.",
    "io.k8s.api.policy.v1.",
    "io.k8s.api.rbac.v1.",
    "io.k8s.api.scheduling.v1.",
)

OUT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..",
    "crates",
    "rk-apiserver",
    "src",
    "openapi",
    "builtin_meta.json.gz",
)


def die(msg):
    sys.stderr.write("openapi-meta: " + msg + "\n")
    sys.exit(1)


def load(spec_dir):
    schemas = {}
    for name, want in sorted(SOURCES.items()):
        path = os.path.join(spec_dir, name)
        with open(path, "rb") as f:
            raw = f.read()
        got = hashlib.sha256(raw).hexdigest()
        if got != want:
            die(f"{name}: sha256 {got} does not match the pin {want}")
        doc = json.loads(raw)
        for k, v in doc["components"]["schemas"].items():
            if k.startswith(PACKAGES):
                # Shared meta definitions differ only in their GVK lists.
                schemas.setdefault(k, v)
    return schemas


def extract(schemas):
    defs = {}
    for name, s in sorted(schemas.items()):
        d = {}
        if "description" in s:
            d["d"] = s["description"]
        if "required" in s:
            d["r"] = list(s["required"])
        props = {}
        for p, ps in sorted((s.get("properties") or {}).items()):
            e = {}
            if "description" in ps:
                e["d"] = ps["description"]
            if "default" in ps:
                e["v"] = ps["default"]
            if e:
                props[p] = e
        if props:
            d["p"] = props
        defs[name] = d
    return {"kubernetes": KUBERNETES, "sources": SOURCES, "definitions": defs}


def main(argv):
    args = [a for a in argv if a != "--check"]
    check = len(args) != len(argv)
    if len(args) != 1:
        die("usage: scripts/openapi-meta.py <openapi-spec/v3 dir> [--check]")
    meta = extract(load(args[0]))
    data = json.dumps(meta, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    if check:
        with open(OUT, "rb") as f:
            have = gzip.decompress(f.read())
        if have != data:
            die(f"{OUT} is stale; rerun without --check")
        return
    with open(OUT, "wb") as f:
        f.write(gzip.compress(data, compresslevel=9, mtime=0))


if __name__ == "__main__":
    main(sys.argv[1:])

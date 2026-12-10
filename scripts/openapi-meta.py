#!/usr/bin/env python3
"""Regenerates (or, with --check, verifies) the built-in OpenAPI schema
metadata embedded by rk-apiserver:

    crates/rk-apiserver/src/openapi/builtin_meta.json.gz

The upstream Kubernetes OpenAPI v3 documents (api/openapi-spec/v3 of the
pinned release) are the single source of truth for what the generated
built-in schemas cannot derive from the apigen tables: every definition's
explicit `required` list, its `description`, and every property's
`description` and `default`.

Those checked-in documents are generated with `OpenAPIEnums=false`
(hack/update-openapi-spec.sh:73-85), which strips every `enum` and the
"Possible enum values:" section of the description
(staging/src/k8s.io/apiserver/pkg/util/openapi/enablement.go:57-73). A
running v1.37.3 kube-apiserver serves them (the gate is on by default), so
the `+enum` values and the full descriptions of those properties come from
the openapi-gen output itself (ENUM_SOURCES, `zz_generated.openapi.go`):
per property `"e"` (enum), `"ie"` (enum of the array items) and `"ae"`
(enum of the map values), with `"d"` replaced by the full description.

    scripts/openapi-meta.py <kubernetes v1.37.3 source root> [--check]

Every input file is verified against the SHA-256 pins below (the v3 pins
are the same as apigen/ir/<tag>/index.json) before it is read. The output
is deterministic: sorted, compact JSON, gzip with mtime 0; --check compares
the decompressed JSON, so zlib version differences never fail it.
"""

import gzip
import hashlib
import json
import os
import re
import sys

KUBERNETES = "v1.37.3"

# upstream file -> sha256 (kubernetes v1.37.3 api/openapi-spec/v3; the two
# root discovery documents carry the meta/v1 APIVersions / APIGroupList).
SOURCES = {
    "api_openapi.json": "c8b5ff931e265a81bce87df0e27a8d512fa056623b99b7a7d307b6ad9f9c0f8e",
    "apis_openapi.json": "b3cc654411b42803e5f8b6f7299ec0f96bf19a0c21133640d4c270be6ee98792",
    "api__v1_openapi.json": "d09ab224a98fb9c0e7fd128b6f395f66b23d43b6635272109dcaaafc4a3dd9c9",
    "apis__apiextensions.k8s.io__v1_openapi.json": "41d85b9f6f2757d35b6645086d5bcadf4904a8f0133b00d77e2576b3feb47d56",
    "apis__apiregistration.k8s.io__v1_openapi.json": "a8e1310237c1b7a484ab98cd594f1d98e46e6d4c6ae7d7c9fd2c86f4cd91a19c",
    "apis__apps__v1_openapi.json": "e1326db2904fd6356d2f16e6179f8ad8e4800c0112cb74ab3b21da7286df4dbe",
    "apis__authentication.k8s.io__v1_openapi.json": "443427d822f77db77202c96df06d453845abc5cc67390180129a67e6c74d421e",
    "apis__authorization.k8s.io__v1_openapi.json": "520953628cb42765e372fe5d616421e3743f42bd236bf0b12cfd37781aa37b0f",
    "apis__autoscaling__v1_openapi.json": "424e756aa03460e09e39ead79c767dcb0450d0647dd1a4302598d3961c159898",
    "apis__autoscaling__v2_openapi.json": "9c0e4bd6cb82e135feddc7c36459d6bebcdd166409e1df64782582420d2db062",
    "apis__batch__v1_openapi.json": "39e41a47689d58ed0ba29c7e576fd88a47917b5c00dd2efaab71c9cf90a6b5f7",
    "apis__certificates.k8s.io__v1_openapi.json": "ec9984a600f4e8116faa04e64980bfda39ae4ec30333324900c59e0a8b43b4f8",
    "apis__coordination.k8s.io__v1_openapi.json": "7799819c8dcc9d851cf8ba6150a8e5d4769299391bf7c04b61fe434533b0a2b3",
    "apis__discovery.k8s.io__v1_openapi.json": "ec495888f7179b410d365dca5491d3d928028330ace1337c507c29e800303155",
    "apis__events.k8s.io__v1_openapi.json": "d987e47b95996c84d6bd05a30e7064e377793641a442d28f884324d6e2e71693",
    "apis__flowcontrol.apiserver.k8s.io__v1_openapi.json": "39016db91b91e617f59cd40e8e8c96b657b583e142c92843f0b603fc99661e27",
    "apis__networking.k8s.io__v1_openapi.json": "253b343c3cae24b9c42df30842b55f54d0aed3b30d91c35aa25bf0511f6c7848",
    "apis__node.k8s.io__v1_openapi.json": "d36da40a20d350140016227fe371b3b87dcb8493cd0e56ee3b6e5c14680f0d24",
    "apis__policy__v1_openapi.json": "21d1bc36490cee723d1785f265de69d98228f1c51522b10f5c6e4c7d213ebb0b",
    "apis__rbac.authorization.k8s.io__v1_openapi.json": "58efa60097c0c4bfbde12e27bc14c00bbfd86e927feea109e5e368baee5c6fc0",
    "apis__scheduling.k8s.io__v1_openapi.json": "c95d06aaea2dbf186b67bd7d1854ee7d06b0be37a8441eb264c6d5db05c33259",
    "apis__storage.k8s.io__v1_openapi.json": "96c4f09112d51adc3d64c73f782927e88956ba6db4fa74b12fff2cf23ea7e5fe",
}

# openapi-gen output (source-root relative) -> sha256 (kubernetes v1.37.3):
# the `+enum` values and full enum descriptions a live server publishes.
ENUM_SOURCES = {
    "pkg/generated/openapi/zz_generated.openapi.go": "4d061e7f069da328bbd292c36fc6c33a4c08b54aa0865a120dd1c743d203ec7f",
    "staging/src/k8s.io/apiextensions-apiserver/pkg/generated/openapi/zz_generated.openapi.go": "583e61bf710a3f96137eb2fec6824d8f2c52d4644c5e6c65a841185bb3ea4ec9",
    "staging/src/k8s.io/kube-aggregator/pkg/generated/openapi/zz_generated.openapi.go": "5033a89eeb8ebf228895cd423a0d25474ede027251c3177a2a7fd3f2128161ec",
}

# kube-apiserver's enum-section header
# (staging/src/k8s.io/apiserver/pkg/util/openapi/enablement.go:30).
ENUM_HEADER = "Possible enum values:"

# Definition-name prefixes of the packages rk-apiserver generates schemas for
# (openapi/tables.rs GROUPS).
PACKAGES = (
    "io.k8s.apimachinery.pkg.apis.meta.v1.",
    "io.k8s.api.core.v1.",
    "io.k8s.api.apps.v1.",
    "io.k8s.api.autoscaling.v1.",
    "io.k8s.api.autoscaling.v2.",
    "io.k8s.api.flowcontrol.v1.",
    "io.k8s.api.coordination.v1.",
    "io.k8s.api.discovery.v1.",
    "io.k8s.api.events.v1.",
    "io.k8s.api.networking.v1.",
    "io.k8s.api.policy.v1.",
    "io.k8s.api.rbac.v1.",
    "io.k8s.api.scheduling.v1.",
    "io.k8s.api.batch.v1.",
    "io.k8s.api.storage.v1.",
    "io.k8s.api.node.v1.",
    "io.k8s.api.authentication.v1.",
    "io.k8s.api.authorization.v1.",
    "io.k8s.api.certificates.v1.",
    "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1.",
    "io.k8s.kube-aggregator.pkg.apis.apiregistration.v1.",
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


def read_pinned(path, name, want):
    with open(path, "rb") as f:
        raw = f.read()
    got = hashlib.sha256(raw).hexdigest()
    if got != want:
        die(f"{name}: sha256 {got} does not match the pin {want}")
    return raw


def load(root):
    schemas = {}
    for name, want in sorted(SOURCES.items()):
        path = os.path.join(root, "api", "openapi-spec", "v3", name)
        doc = json.loads(read_pinned(path, name, want))
        for k, v in doc["components"]["schemas"].items():
            if k.startswith(PACKAGES):
                # Shared meta definitions differ only in their GVK lists.
                schemas.setdefault(k, v)
    return schemas


# ---------------------------------------------------------------- Go source
# A minimal tokenizer / composite-literal parser for openapi-gen output
# (gofmt'd Go: string literals, identifiers, punctuation, braces).

_TOKEN = re.compile(
    r'\s+|//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"|`[^`]*`|[A-Za-z_][A-Za-z0-9_]*|[0-9]+|\S',
    re.S,
)


def _go_string(tok):
    if tok.startswith("`"):
        return tok[1:-1]
    # Go interpreted string literals use JSON-compatible escapes in
    # openapi-gen output (\", \\, \n, \t, \uXXXX).
    return json.loads(tok)


def _tokens(src):
    out = []
    for m in _TOKEN.finditer(src):
        t = m.group(0)
        if t[0].isspace() or t.startswith("//") or t.startswith("/*"):
            continue
        out.append(t)
    return out


class _Node:
    """A `{...}` composite: `elems` is a list of (key tokens, value items)."""

    def __init__(self):
        self.elems = []

    def get(self, key):
        for k, v in self.elems:
            if k == [key] or k == ['"' + key + '"']:
                return v
        return None


def _parse_block(toks, i):
    """Parses after a `{` at toks[i-1]; returns (_Node, index after `}`)."""
    node = _Node()
    key, cur = None, []
    while True:
        t = toks[i]
        if t == "{":
            sub, i = _parse_block(toks, i + 1)
            cur.append(sub)
            continue
        if t in "([":
            depth, j = 1, i + 1
            while depth:
                depth += toks[j] in "([{"
                depth -= toks[j] in ")]}"
                j += 1
            cur.extend(toks[i:j])
            i = j
            continue
        if t == ":" and key is None:
            key, cur = cur, []
        elif t in (",", "}"):
            if cur or key is not None:
                node.elems.append((key or [], cur))
            key, cur = None, []
            if t == "}":
                return node, i + 1
        else:
            cur.append(t)
        i += 1


def _composite(v):
    """The `_Node` of a value (`&spec.Schema{...}` / `spec.Schema{...}`)."""
    if v:
        for item in v:
            if isinstance(item, _Node):
                return item
    return None


def _strings(v):
    """The string elements of `[]interface{}{"a", "b"}` (the last composite;
    the first is `interface{}`)."""
    nodes = [x for x in v if isinstance(x, _Node)]
    node = nodes[-1] if nodes else None
    if node is None:
        die(f"enum literal is not a composite: {v!r}")
    out = []
    for k, e in node.elems:
        if k or len(e) != 1 or not isinstance(e[0], str) or e[0][0] not in '"`':
            die(f"non-string enum value: {e!r}")
        out.append(_go_string(e[0]))
    return out


def _schema_info(schema):
    """`(description, enum, items schema, additionalProperties schema,
    properties node)` of a `spec.Schema` composite."""
    props = _composite(schema.get("SchemaProps"))
    if props is None:
        return None, None, None, None, None
    desc = props.get("Description")
    desc = _go_string(desc[0]) if desc else None
    enum = props.get("Enum")
    enum = _strings(enum) if enum else None
    items = _composite(props.get("Items"))
    items = _composite(items.get("Schema")) if items else None
    addl = _composite(props.get("AdditionalProperties"))
    addl = _composite(addl.get("Schema")) if addl else None
    return desc, enum, items, addl, _composite(props.get("Properties"))


def _definition_name(go_package, typ):
    """`k8s.io/api/core/v1`, `Pod` -> `io.k8s.api.core.v1.Pod`
    (kube-openapi's DefinitionNamer / OpenAPIModelName)."""
    host, _, rest = go_package.partition("/")
    rev = ".".join(reversed(host.split(".")))
    return ".".join([rev] + rest.split("/") + [typ])


def go_enums(src):
    """{definition: {property: {"d", "e", "ie", "ae"}}} of every `+enum`
    property in one openapi-gen file."""
    toks = _tokens(src)
    imports = {}
    for m in re.finditer(r'^\s*([A-Za-z0-9_]+)\s+"([^"]+)"\s*$', src, re.M):
        imports[m.group(1)] = m.group(2)
    # `alias.Type{}.OpenAPIModelName(): schema_fn(ref),` or
    # `"pkg.Type": schema_fn(ref),` -> function name -> definition name.
    fn_def = {}
    for m in re.finditer(
        r'^\s*([A-Za-z0-9_]+)\.([A-Za-z0-9_]+)\{\}\.OpenAPIModelName\(\):\s+(schema_[A-Za-z0-9_]+)\(ref\),',
        src,
        re.M,
    ):
        alias, typ, fn = m.groups()
        if alias not in imports:
            die(f"unknown import alias {alias}")
        fn_def[fn] = _definition_name(imports[alias], typ)
    for m in re.finditer(r'^\s*"([^"]+)\.([A-Za-z0-9_]+)":\s+(schema_[A-Za-z0-9_]+)\(ref\),', src, re.M):
        pkg, typ, fn = m.groups()
        fn_def[fn] = _definition_name(pkg, typ)
    out = {}
    i = 0
    n = len(toks)
    while i < n:
        if toks[i] == "func" and i + 1 < n and toks[i + 1].startswith("schema_"):
            fn = toks[i + 1]
            # `return common.OpenAPIDefinition{` opens the definition.
            j = i + 2
            while toks[j] != "return":
                j += 1
            while toks[j] != "{":
                j += 1
            node, i = _parse_block(toks, j + 1)
            if fn not in fn_def:
                continue
            schema = _composite(node.get("Schema"))
            if schema is None:
                continue
            _, _, _, _, props = _schema_info(schema)
            for k, v in (props.elems if props else []):
                if len(k) != 1 or not k[0].startswith('"'):
                    die(f"{fn}: unexpected property key {k!r}")
                name = _go_string(k[0])
                ps = _composite(v)
                desc, enum, items, addl, _ = _schema_info(ps)
                e = {}
                if enum:
                    e["e"] = enum
                for key, sub in (("ie", items), ("ae", addl)):
                    if sub is None:
                        continue
                    sd, se, _, _, _ = _schema_info(sub)
                    if sd and ENUM_HEADER in sd:
                        die(f"{fn}.{name}: enum description below the property")
                    if se:
                        e[key] = se
                if desc and ENUM_HEADER in desc:
                    if not e:
                        die(f"{fn}.{name}: enum description without enum")
                    e["d"] = desc
                if e:
                    out.setdefault(fn_def[fn], {})[name] = e
            continue
        i += 1
    return out


def load_enums(root):
    enums = {}
    for name, want in sorted(ENUM_SOURCES.items()):
        src = read_pinned(os.path.join(root, name), name, want).decode()
        for d, props in go_enums(src).items():
            if d.startswith(PACKAGES):
                enums.setdefault(d, props)
    return enums


def strip_enum_section(desc):
    """enablement.go pruneEnums: the description a gate-off server keeps."""
    i = desc.find(ENUM_HEADER)
    return desc if i < 0 else desc[:i].strip()


def extract(schemas, enums):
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
        for p, e in sorted(enums.get(name, {}).items()):
            if p not in (s.get("properties") or {}):
                die(f"{name}.{p}: enum on a property upstream's v3 lacks")
            have = props.setdefault(p, {})
            if "d" in e:
                # The gate-off text must be the enum description minus its
                # enum section, or the two sources disagree.
                if have.get("d") != strip_enum_section(e["d"]):
                    die(f"{name}.{p}: description does not match the enum source")
            have.update(e)
        if props:
            d["p"] = props
        defs[name] = d
    # openapi-gen also emits types no served document references
    # (`EphemeralContainerCommon`, autoscaling/v1 `MetricSpec`); only the
    # published definitions above matter.
    return {
        "kubernetes": KUBERNETES,
        "sources": SOURCES,
        "enum_sources": ENUM_SOURCES,
        "definitions": defs,
    }


def main(argv):
    args = [a for a in argv if a != "--check"]
    check = len(args) != len(argv)
    if len(args) != 1:
        die("usage: scripts/openapi-meta.py <kubernetes source root> [--check]")
    meta = extract(load(args[0]), load_enums(args[0]))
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

#!/usr/bin/env python3
"""Regenerates (or, with --check, verifies) the built-in OpenAPI schema
metadata embedded by rk-apiserver:

    crates/rk-apiserver-openapi/src/builtin_meta.json.gz

The upstream Kubernetes OpenAPI v3 documents (api/openapi-spec/v3 of the
pinned release) are the single source of truth for what the generated
built-in schemas cannot derive from the apigen tables: every definition's
explicit `required` list, its `description`, and every property's
`description` and `default`.

Those checked-in documents are generated with `OpenAPIEnums=false`
(hack/update-openapi-spec.sh:73-85), which strips every `enum` and the
"Possible enum values:" section of the description
(staging/src/k8s.io/apiserver/pkg/util/openapi/enablement.go:57-73). A
running v1.38.0 kube-apiserver serves them (the gate is on by default), so
the `+enum` values and the full descriptions of those properties come from
the openapi-gen output itself (ENUM_SOURCES, `zz_generated.openapi.go`):
per property `"e"` (enum), `"ie"` (enum of the array items) and `"ae"`
(enum of the map values), with `"d"` replaced by the full description.

    scripts/openapi-meta.py <kubernetes v1.38.0 source root> [--check]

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

KUBERNETES = "v1.38.0"

# upstream file -> sha256 (kubernetes v1.38.0 api/openapi-spec/v3; the two
# root discovery documents carry the meta/v1 APIVersions / APIGroupList).
SOURCES = {
    "api_openapi.json": "c8b5ff931e265a81bce87df0e27a8d512fa056623b99b7a7d307b6ad9f9c0f8e",
    "apis_openapi.json": "b3cc654411b42803e5f8b6f7299ec0f96bf19a0c21133640d4c270be6ee98792",
    "api__v1_openapi.json": "ce6d013164ff142312b1bb1117d4671c18ce66b87be7940abcd636f4a165603c",
    "apis__apiextensions.k8s.io__v1_openapi.json": "d12a971f7d1da940f80b21e1450d610189c3888ec3f1bb39a3e50d54920e62d2",
    "apis__apiregistration.k8s.io__v1_openapi.json": "d1ef47f663c699b5ce974746737741168e674008e41e30f5c46559b6e1da1e0a",
    "apis__apps__v1_openapi.json": "5eee593af88e1a712290902258432861e27d009a7f36fc3033ac5b121d3ec55f",
    "apis__authentication.k8s.io__v1_openapi.json": "443427d822f77db77202c96df06d453845abc5cc67390180129a67e6c74d421e",
    "apis__authorization.k8s.io__v1_openapi.json": "4af5e18876ba51d4dffbc4bd020237c4e9d07a1a1059a16f1d2fd43ef4f8bd13",
    "apis__autoscaling__v1_openapi.json": "2963eb89763887b131ebc53072f5dcaae6bb0b8495be9b2af0d876292305bcad",
    "apis__autoscaling__v2_openapi.json": "7ceb86ecf5b070634996f39f9870c1cc4e4aa3eb9cbc85be8e509a498a7fb53d",
    "apis__batch__v1_openapi.json": "718989488dda4f4cf0c7bbe9e7357eec5667f97e9a10e004f0e49b13d5205467",
    "apis__certificates.k8s.io__v1_openapi.json": "dd837a5ee218827bda06f351d4a656dd504575992955277370bcfa149d1b8131",
    "apis__coordination.k8s.io__v1_openapi.json": "f3b59bb548c4a8bc2170c1f3380713aefec173758369492df24c978d34ddbe8b",
    "apis__discovery.k8s.io__v1_openapi.json": "5d39fbf2d8c3994f8f76b304326258050171833e2df9fa6cfaf9c97837e7090b",
    "apis__events.k8s.io__v1_openapi.json": "81200d3afcd34b28bcfc65d853f2aab1530b04af29a0ed93b4e5d6aa1ef1cb37",
    "apis__flowcontrol.apiserver.k8s.io__v1_openapi.json": "6593ab7e97e88c5d57c39a469fd4db8df708cb3316e01654b86e44d0ba8c14eb",
    "apis__networking.k8s.io__v1_openapi.json": "82d5bfec502e731609fc00439124ac952870efd578b08224b7d4d2c7491799e9",
    "apis__node.k8s.io__v1_openapi.json": "fba690a3f84da0f0cef31985ea392dc3c6709b96e46897e3c0e05c0363d3adbd",
    "apis__policy__v1_openapi.json": "6b67440bb23a9f2bf41dcef1f2ea6aebd44e3a079b9e8dc9ea7269bf2a0695f7",
    "apis__rbac.authorization.k8s.io__v1_openapi.json": "8610bf4724fed5077f7915c6e90b684da7d00eb987813ee1402ed660b98330d7",
    "apis__scheduling.k8s.io__v1_openapi.json": "b38cd29fcb1209e23deed993f97c61709bd76744fb3b542dd948789a659008fa",
    "apis__storage.k8s.io__v1_openapi.json": "0d0a46d415289a22dee155fc8dc4190c20a17e3234a0ed2c99f2f0ecb307bad8",
}

# openapi-gen output (source-root relative) -> sha256 (kubernetes v1.38.0):
# the `+enum` values and full enum descriptions a live server publishes.
ENUM_SOURCES = {
    "pkg/generated/openapi/zz_generated.openapi.go": "b49fcc17d92a1f5e2397e6686a640f4182fa0fe60fed0a46b92275695ff81fbf",
    "staging/src/k8s.io/apiextensions-apiserver/pkg/generated/openapi/zz_generated.openapi.go": "ee38eeb252330c0c1f7227b08353271c3f1a3ca890310214af06fc49d350e0c0",
    "staging/src/k8s.io/kube-aggregator/pkg/generated/openapi/zz_generated.openapi.go": "569362a2958cdba92b0fa68d4fdd51fb75a238c0c8fd3875fb10d9295876d28c",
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
    "rk-apiserver-openapi",
    "src",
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

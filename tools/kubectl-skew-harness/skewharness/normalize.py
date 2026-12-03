"""Deterministic normalisation of kubectl/helm/HTTP output.

Two runs of the same capability group must produce byte-identical transcripts
after normalisation, whether they ran against upstream kube-apiserver, K3s or
RustKube, and whatever scratch namespace or server address they used. Only
values that are *legitimately* nondeterministic are rewritten:

* identity: ``uid`` -> ``<uid:N>`` (N = order of first appearance in the
  transcript, so an ``ownerReferences[].uid`` still matches its owner's uid);
* ``resourceVersion`` -> ``<rv>`` (opaque), or ``RV#k`` (rank among the RVs of
  one document) for steps whose output order matters, e.g. watch streams. Only
  object/list metadata and object references are touched: a ConfigMap
  ``data.resourceVersion`` key is user data and is kept. The WatchList
  ``initial-events-end`` bookmark carries a snapshot RV that may legitimately
  be ahead of the last initial event (an unrelated write in between), so it
  becomes ``<initial-events-end>`` once it is checked to be ``>=`` every
  initial ``ADDED`` RV (``<initial-events-end:stale>`` otherwise);
* time: RFC 3339 strings (``creationTimestamp``, ``managedFields[].time``,
  conditions, ``restartedAt``), RFC 1123Z (``describe``), Go ``time.String()``
  (helm), and AGE-style duration cells in printed tables;
* server-generated values: cluster/pod/host IPs, node ports, node names,
  container/image IDs, tokens (JWTs), list ``continue`` tokens,
  ``pod-template-hash`` / ``controller-revision-hash`` and generateName
  suffixes;
* environment: the scratch namespace, the API server URL and temp paths
  (registered as exact-string replacements by the runner).

Deterministic server defaults (``dnsPolicy``, ``terminationMessagePath``, Table
columns, Status reasons, ...) are deliberately *kept*: they are part of the
compatibility contract that RustKube has to reproduce.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
from collections.abc import Callable, Iterable
from typing import Any

TS_RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})")
TS_RFC1123Z = re.compile(r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} [+-]\d{4}")
TS_ANSIC = re.compile(r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d \d{2}:\d{2}:\d{2} \d{4}")
# Go time.String() (helm) and `diff -u` headers (no zone abbreviation).
TS_GO = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? [+-]\d{4}(?: [A-Z]{2,5})?(?: m=[+-]\d+\.\d+)?")
UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
RV_TEXT = re.compile(r'''(?P<k>["']?resourceVersion["']?\s*[:=]\s*)(?P<q>["']?)\d+(?P=q)''')
B64_JWT = re.compile(r"\bZXlK[A-Za-z0-9+/]{30,}={0,2}")  # base64("eyJ...") e.g. Secret data.token
LOOPBACK_PORT = re.compile(r"(\b127\.0\.0\.1|\blocalhost|\[::1\]):\d{2,5}\b")
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
# IPv6 candidates (validated with ipaddress); brackets are kept around the placeholder.
IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?![\w:.])")
# Directory names kubectl diff and friends create under $TMPDIR.
TMP_DIRS = re.compile(r"(?:/[\w.+-]+)*/(LIVE|MERGED)-\d+")
# Projected SA token volume names carry a random suffix.
SA_VOLUME = re.compile(r"\bkube-api-access-[a-z0-9]{5}\b")
EDIT_TMP = re.compile(r"kubectl-edit-\d+\.(json|yaml)")
# Name suffix alphabet used by generateName and ReplicaSet hashes (k8s.io/apimachinery rand.SafeEncodeString).
_SAFE = "bcdfghjklmnpqrstvwxz2456789"
POD_FROM_RS = re.compile(rf"\b([a-z0-9]([a-z0-9-]*[a-z0-9])?)-(?:[{_SAFE}]{{6,10}}|<hash>)-[{_SAFE}]{{5}}\b")
RS_NAME = re.compile(rf"\b([a-z0-9]([a-z0-9-]*[a-z0-9])?)-(?=[{_SAFE}]*\d)[{_SAFE}]{{6,10}}\b")
DURATION_TOKEN = re.compile(r"(?<![\w.<])\d+(?:\.\d+)?(?:ms|s|m|h|d|y)(?:\d+(?:\.\d+)?(?:ms|s|m|h))*(?![\w.>])")
DASH_RULE = re.compile(r"^\s*-+(?: +-+)+\s*$")
TITLE_HEADER = re.compile(r"^(?P<indent>\s*)[A-Z][A-Za-z0-9_()/.%-]*(?: [A-Z][A-Za-z0-9_()/.%-]*)*(?:\s{2,}[A-Z][A-Za-z0-9_()/.%-]*(?: [A-Z][A-Za-z0-9_()/.%-]*)*)+\s*$")
TABLE_HEADER = re.compile(r"^(?P<indent>\s*)[A-Z][A-Z0-9_()/.%-]*(?: [A-Z][A-Z0-9_()/.%-]*)*(?:\s{2,}[A-Z][A-Z0-9_()/.%-]*(?: [A-Z][A-Z0-9_()/.%-]*)*)+\s*$")
DURATION_COLUMNS = {"AGE", "LAST SEEN", "FIRST SEEN", "DURATION", "SINCE", "LAST SCHEDULE", "CREATED", "UPDATED", "LAST UPDATE"}
DESCRIBE_EVENT_COLUMNS = {"Age"}

IP_KEYS = {"clusterIP", "clusterIPs", "podIP", "podIPs", "hostIP", "hostIPs", "ip", "externalIPs", "loadBalancerIP", "address"}
PORT_KEYS = {"nodePort", "healthCheckNodePort"}
OPAQUE_KEYS = {
    "containerID": "<container-id>",
    "imageID": "<image-id>",
    "nodeName": "<node>",
    "holderIdentity": "<holder>",
    "reportingInstance": "<instance>",
}
# Keys rewritten only under a known parent (never e.g. a ConfigMap `data.token`):
# TokenRequest `status.token`, kubeconfig `user.token`, ListMeta `metadata.continue`.
SCOPED_OPAQUE_KEYS = {
    "token": ({"status", "user"}, "<token>"),
    "continue": ({"metadata"}, "<continue>"),
}
# Parents whose `resourceVersion` is server-issued: ObjectMeta / ListMeta, object
# references (core/v1 + events.k8s.io Events) and DeleteOptions preconditions.
RV_PARENTS = {"metadata", "involvedObject", "regarding", "related", "preconditions"}
INITIAL_EVENTS_END = "k8s.io/initial-events-end"

HASH_LABELS = {"pod-template-hash", "controller-revision-hash"}
LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _v6(m: re.Match) -> str:
    s = m.group(0)
    if s.count(":") < 2:
        return s
    try:
        ip = ipaddress.IPv6Address(s)
    except ValueError:
        return s
    return s if ip.is_loopback or ip.is_unspecified else "<ip>"


def _v4(m: re.Match) -> str:
    s = m.group(0)
    return s if s.startswith("127.") or not _is_ip(s) else "<ip>"


class Normalizer:
    """Stateful per-transcript normaliser.

    State (uid numbering, learned replacements) is shared by every step of one
    (group, client-version) transcript so cross-step identity is preserved.
    """

    def __init__(self, replacements: Iterable[tuple[str, str]] = ()):
        self._static: list[tuple[str, str]] = [(a, b) for a, b in replacements if a]
        self._learned: dict[str, str] = {}
        self.uids: dict[str, str] = {}
        self.collisions: list[str] = []  # dict keys that normalised to an existing key

    # ---- replacements -------------------------------------------------
    def add_replacement(self, literal: str, placeholder: str) -> None:
        if literal and literal != placeholder:
            self._learned[literal] = placeholder

    def _replace_literals(self, s: str) -> str:
        pairs = self._static + list(self._learned.items())
        for lit, ph in sorted(pairs, key=lambda p: -len(p[0])):
            if lit in s:
                s = s.replace(lit, ph)
        return s

    def uid(self, value: str) -> str:
        if value not in self.uids:
            self.uids[value] = f"<uid:{len(self.uids) + 1}>"
        return self.uids[value]

    # ---- strings ------------------------------------------------------
    def scalar(self, s: str) -> str:
        """Normalise a string that appears inside structured output."""
        s = self._replace_literals(s)
        s = TS_RFC3339.sub("<timestamp>", s)
        s = TS_RFC1123Z.sub("<timestamp>", s)
        s = TS_GO.sub("<timestamp>", s)
        s = TS_ANSIC.sub("<timestamp>", s)
        s = JWT.sub("<jwt>", s)
        s = B64_JWT.sub("<b64-jwt>", s)
        s = UUID.sub(lambda m: self.uid(m.group(0)), s)
        s = SA_VOLUME.sub("kube-api-access-<rand>", s)
        return s

    def key(self, k: str) -> str:
        """Object keys: managedFields set keys embed values, e.g. ``k:{"ip":"10.42.0.5"}``."""
        k = self.scalar(k)
        if k.startswith("k:{"):
            k = IPV4.sub(lambda m: "<ip>" if _is_ip(m.group(0)) else m.group(0), k)
            k = IPV6.sub(_v6, k)
        return k

    def text(self, s: str, tables: bool = True) -> str:
        """Normalise free-form CLI output (tables, YAML, describe, errors).

        Tables are located and sliced into cells on the *raw* text (while the
        columns are still aligned), each cell is normalised, then the table is
        re-rendered; every other line is normalised as-is."""
        s = s.replace("\r\n", "\n")
        s = scope_rv_text(s)
        if not tables:
            return self._line(s)
        return normalize_tables(s, cell=self._line)

    def _line(self, s: str) -> str:
        s = self._replace_literals(s)
        s = TMP_DIRS.sub(lambda m: f"<tmp>/{m.group(1)}", s)
        s = EDIT_TMP.sub(lambda m: f"kubectl-edit-<n>.{m.group(1)}", s)
        s = TS_RFC3339.sub("<timestamp>", s)
        s = TS_RFC1123Z.sub("<timestamp>", s)
        s = TS_GO.sub("<timestamp>", s)
        s = TS_ANSIC.sub("<timestamp>", s)
        s = JWT.sub("<jwt>", s)
        s = B64_JWT.sub("<b64-jwt>", s)
        s = UUID.sub(lambda m: self.uid(m.group(0)), s)
        s = LOOPBACK_PORT.sub(lambda m: f"{m.group(1)}:<port>", s)
        s = IPV4.sub(_v4, s)
        s = IPV6.sub(_v6, s)
        s = POD_FROM_RS.sub(lambda m: f"{m.group(1)}-<hash>-<rand>", s)
        s = RS_NAME.sub(lambda m: f"{m.group(1)}-<hash>", s)
        s = SA_VOLUME.sub("kube-api-access-<rand>", s)
        return s

    # ---- structured ---------------------------------------------------
    def json(self, obj: Any, rv_mode: str = "opaque", drop: Iterable[str] = ()) -> Any:
        obj = copy.deepcopy(obj)
        drop = list(drop)
        if drop:
            _drop_paths(obj, drop)
        self._learn(obj)
        ranks = _rv_ranks(obj) if rv_mode == "rank" else None
        out = self._walk(obj, None, ranks)
        _table_ages(out)
        return out

    def docs(self, docs: list[Any], rv_mode: str = "rank", drop: Iterable[str] = ()) -> list[Any]:
        """Normalise a document stream (watch events); ``rank`` RVs across the whole stream."""
        docs = copy.deepcopy(docs)
        for d in docs:
            _drop_paths(d, list(drop))
        pin_initial_events_end(docs)
        return self.json({"stream": docs}, rv_mode=rv_mode)["stream"]

    def json_stream(self, text: str, rv_mode: str = "rank", drop: Iterable[str] = ()) -> list[Any]:
        return self.docs(parse_json_stream(text), rv_mode=rv_mode, drop=drop)

    def _learn(self, node: Any) -> None:
        """Learn generated names / hashes so later *text* output maps consistently."""
        if isinstance(node, dict):
            meta = node.get("metadata")
            if isinstance(meta, dict):
                labels = meta.get("labels") or {}
                for key in HASH_LABELS:
                    h = labels.get(key) if isinstance(labels, dict) else None
                    if isinstance(h, str) and h:
                        self.add_replacement(f"-{h}-", "-<hash>-")
                        name = meta.get("name")
                        if isinstance(name, str) and name.endswith(f"-{h}"):
                            self.add_replacement(name, name[: -len(h)] + "<hash>")
                gen, name = meta.get("generateName"), meta.get("name")
                if isinstance(gen, str) and gen and isinstance(name, str) and name.startswith(gen) and name != gen:
                    base = self._replace_literals(gen)
                    self.add_replacement(name, f"{base}<rand>")
            for v in node.values():
                self._learn(v)
        elif isinstance(node, list):
            for v in node:
                self._learn(v)

    def _walk(self, node: Any, key: str | None, ranks: dict[str, str] | None) -> Any:
        if isinstance(node, dict):
            out = {}
            for k, v in node.items():
                nk = self.key(k) if isinstance(k, str) else k
                if nk in out:
                    # Two distinct keys normalised to the same one (e.g. two pod IPs in a
                    # managedFields set key): keep both, visibly, instead of overwriting.
                    n = 2
                    while f"{nk}<collision:{n}>" in out:
                        n += 1
                    self.collisions.append(str(nk))
                    nk = f"{nk}<collision:{n}>"
                out[nk] = self._field(k, v, ranks, key)
            return out
        if isinstance(node, list):
            return [self._walk(v, key, ranks) for v in node]
        if isinstance(node, str):
            return self.scalar(node)
        return node

    def _field(self, key: str, v: Any, ranks: dict[str, str] | None, parent: str | None = None) -> Any:
        if key == "uid" and isinstance(v, str) and v:
            return self.uid(v)
        if key == "resourceVersion" and isinstance(v, str) and v and parent in RV_PARENTS:
            if v.startswith("<"):
                return v  # already a placeholder (initial-events-end bookmark)
            return ranks.get(v, "<rv>") if ranks is not None else "<rv>"
        if key in SCOPED_OPAQUE_KEYS and isinstance(v, str) and v and parent in SCOPED_OPAQUE_KEYS[key][0]:
            return SCOPED_OPAQUE_KEYS[key][1]
        if key in OPAQUE_KEYS and isinstance(v, str) and v:
            return OPAQUE_KEYS[key]
        if key in HASH_LABELS and isinstance(v, str) and v:
            return "<hash>"
        if key in PORT_KEYS and isinstance(v, int) and v:
            return "<port>"
        if key in IP_KEYS:
            return self._ips(v)
        if key == LAST_APPLIED and isinstance(v, str):
            try:
                inner = json.loads(v)
            except ValueError:
                return self.scalar(v)
            return json.dumps(self._walk(inner, None, None), sort_keys=True, separators=(",", ":"))
        return self._walk(v, key, ranks)

    def _ips(self, v: Any) -> Any:
        if isinstance(v, str):
            return "<ip>" if _is_ip(v) else self.scalar(v)
        if isinstance(v, list):
            return [self._ips(x) for x in v]
        if isinstance(v, dict):
            return {k: (self._ips(x) if k == "ip" else self._walk(x, k, None)) for k, x in v.items()}
        return v


def _rv_ranks(obj: Any) -> dict[str, str]:
    seen: set[str] = set()

    def visit(n: Any, parent: str | None) -> None:
        if isinstance(n, dict):
            for k, v in n.items():
                if k == "resourceVersion" and isinstance(v, str) and v and parent in RV_PARENTS:
                    if not v.startswith("<"):
                        seen.add(v)
                else:
                    visit(v, k)
        elif isinstance(n, list):
            for v in n:
                visit(v, parent)

    visit(obj, None)
    ordered = sorted(seen, key=lambda r: (0, int(r)) if r.isdigit() else (1, r))
    return {rv: f"RV#{i + 1}" for i, rv in enumerate(ordered)}


def _is_initial_events_end(ev: Any) -> bool:
    if not isinstance(ev, dict) or ev.get("type") != "BOOKMARK" or not isinstance(ev.get("object"), dict):
        return False
    ann = (ev["object"].get("metadata") or {}).get("annotations") or {}
    return ann.get(INITIAL_EVENTS_END) == "true"


def pin_initial_events_end(events: list[Any]) -> None:
    """WatchList: the initial-events-end bookmark's RV is the snapshot RV, which
    may be ahead of the last initial ADDED event when an unrelated object changed
    in between. Replace it with a fixed placeholder when it is ``>=`` every
    preceding ADDED RV (``<initial-events-end:stale>`` when it is not, which is a
    real ordering bug), so the rank of ordinary events stays strict and
    deterministic."""
    max_added: int | None = None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        obj = ev.get("object") if isinstance(ev.get("object"), dict) else {}
        rv = (obj.get("metadata") or {}).get("resourceVersion")
        if ev.get("type") == "ADDED" and isinstance(rv, str) and rv.isdigit():
            max_added = int(rv) if max_added is None else max(max_added, int(rv))
        elif _is_initial_events_end(ev) and isinstance(rv, str):
            ok = rv.isdigit() and (max_added is None or int(rv) >= max_added)
            obj["metadata"]["resourceVersion"] = "<initial-events-end>" if ok else "<initial-events-end:stale>"


_YAML_KEY = re.compile(r'^(?P<ind>\s*)(?:- )?(?P<q>"?)(?P<k>[^":{}\[\]]+?)(?P=q)\s*:\s*(?P<v>.*)$')


def _line_parent(prefix: str) -> str | None:
    """Innermost ``"key": {`` enclosing the end of `prefix` (single-line JSON)."""
    depth = 0
    for m in reversed(list(re.finditer(r'"([^"]+)"\s*:\s*\{|[{}]', prefix))):
        tok = m.group(0)
        if tok == "}":
            depth += 1
        elif depth:
            depth -= 1
        elif m.group(1):
            return m.group(1)
        else:
            return None
    return None


# `continue:` / `token:` with a string value, in YAML (``key: value``) or JSON
# (``"key": "value"``) text. Non-string scalars (true/false/null/numbers) never match.
OPAQUE_TEXT = re.compile(r'''(?P<k>(?P<kq>["']?)(?P<key>continue|token)(?P=kq)\s*:[ \t]*)'''
                         r'''(?P<v>"(?:[^"\\]|\\.)+"|'(?:[^']|'')+'|(?![\[{|>&*!"'])[^\s,}\]#][^,}\]#\n]*?)'''
                         r'''(?P<end>\s*(?:[,}\]]|\s#|$))''')
_YAML_NON_STRINGS = {"null", "~", "true", "false", "True", "False", "TRUE", "FALSE", "Null", "NULL"}


def _opaque_sub(mm: re.Match, parent: str | None) -> str:
    key, v = mm.group("key"), mm.group("v")
    parents, placeholder = SCOPED_OPAQUE_KEYS[key]
    raw = v.strip()
    if parent not in parents or raw in _YAML_NON_STRINGS or re.fullmatch(r"-?\d+(?:\.\d+)?", raw):
        return mm.group(0)
    q = raw[0] if raw[0] in "\"'" else ""
    return f"{mm.group('k')}{q}{placeholder}{q}{mm.group('end')}"


def scope_rv_text(text: str) -> str:
    """Rewrite server-issued opaque values in YAML / JSON *text* only where their
    parent says they are server-issued, found by indentation for multi-line
    output or by brace nesting within a single line:

    * ``resourceVersion: "123"`` under object metadata or an object reference;
    * ``continue: <token>`` under ``metadata`` (ListMeta) -> ``<continue>``;
    * ``token: <jwt>`` under ``status`` (TokenRequest) or ``user`` (kubeconfig)
      -> ``<token>``.

    A user key that happens to be called ``resourceVersion``, ``continue`` or
    ``token`` (ConfigMap ``data``, annotations, labels) is kept."""
    if "esourceVersion" not in text and "continue" not in text and "token" not in text:
        return text
    lines = text.split("\n")
    stack: list[tuple[int, str]] = []  # (indent, key) of container-opening lines
    out = []
    for line in lines:
        m = _YAML_KEY.match(line)
        ind = len(line) - len(line.lstrip(" "))
        if m:
            ind = len(m.group("ind")) + (2 if line.lstrip().startswith("- ") else 0)
        while stack and stack[-1][0] >= ind and line.strip():
            stack.pop()
        block_parent = stack[-1][1] if stack else None

        def parent_at(pos: int, line=line, block_parent=block_parent) -> str | None:
            inline = _line_parent(line[:pos])
            return inline if inline is not None else block_parent
        if RV_TEXT.search(line):
            line = RV_TEXT.sub(lambda mm: (f"{mm.group('k')}{mm.group('q')}<rv>{mm.group('q')}"
                                           if parent_at(mm.start()) in RV_PARENTS else mm.group(0)), line)
        if "continue" in line or "token" in line:
            line = OPAQUE_TEXT.sub(lambda mm: _opaque_sub(mm, parent_at(mm.start())), line)
        if m:
            v = m.group("v").strip()
            if v in ("", "{", "[") or v.endswith("{") or v.endswith("["):
                stack.append((ind, m.group("k").strip()))
        out.append(line)
    return "\n".join(out)


def _drop_paths(obj: Any, paths: list[str]) -> None:
    """Remove dotted paths (``status``, ``metadata.annotations.x``) from an
    object and, for lists / streams, from each item. ``\\.`` escapes a dot."""
    targets = [obj]
    if isinstance(obj, dict):
        if isinstance(obj.get("items"), list):
            targets += obj["items"]
        if isinstance(obj.get("object"), dict):  # watch event
            targets.append(obj["object"])
    for t in targets:
        for p in paths:
            parts = [x.replace("\x00", ".") for x in p.replace("\\.", "\x00").split(".")]
            cur = t
            for part in parts[:-1]:
                cur = cur.get(part) if isinstance(cur, dict) else None
                if cur is None:
                    break
            if isinstance(cur, dict):
                cur.pop(parts[-1], None)


def parse_json_stream(text: str) -> list[Any]:
    """Parse concatenated JSON documents (``kubectl get -w -o json`` and raw watch streams)."""
    dec = json.JSONDecoder()
    out, i, n = [], 0, len(text)
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            break
        obj, end = dec.raw_decode(text, i)
        out.append(obj)
        i = end
    return out


# ---- tables -------------------------------------------------------------

def _table_ages(node: Any) -> None:
    """meta.k8s.io Table responses: normalise the cells of duration columns."""
    if isinstance(node, dict):
        if node.get("kind") == "Table" and isinstance(node.get("columnDefinitions"), list):
            idx = [i for i, c in enumerate(node["columnDefinitions"]) if str(c.get("name", "")).upper() in DURATION_COLUMNS]
            for row in node.get("rows") or []:
                cells = row.get("cells") if isinstance(row, dict) else None
                for i in idx:
                    if cells and i < len(cells) and isinstance(cells[i], str):
                        cells[i] = _norm_duration_cell(cells[i])
        for v in node.values():
            _table_ages(v)
    elif isinstance(node, list):
        for v in node:
            _table_ages(v)


def headless_table(text: str) -> str:
    """Step filter for ``--no-headers`` output: split rows on 2+ spaces,
    normalise duration-only cells and join with a fixed separator."""
    out = []
    for line in text.split("\n"):
        cells = re.split(r" {2,}", line.strip())
        out.append("   ".join(_norm_duration_cell(c) if DURATION_TOKEN.fullmatch(c) else c for c in cells) if line.strip() else line)
    return "\n".join(out)


def normalize_tables(text: str, cell: Callable[[str], str] = lambda c: c) -> str:
    """Find kubectl-printed tables, slice them into cells while still aligned,
    apply `cell` to every cell (and to every non-table line), normalise
    duration columns and re-render with kubectl's tabwriter settings
    (minwidth 6, padding 3), so a changed cell width does not shift the table."""
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    while i < len(lines):
        m = TABLE_HEADER.match(lines[i])
        if not m and i + 1 < len(lines) and DASH_RULE.match(lines[i + 1]):
            m = TITLE_HEADER.match(lines[i])  # `describe` tables: Title-case header over a dash rule
        if not m:
            out.append(cell(lines[i]))
            i += 1
            continue
        j = i + 1
        while j < len(lines) and lines[j].strip():
            j += 1
        block = lines[i:j]
        rendered = _render_table(block, m.group("indent"), cell)
        out.extend(rendered if rendered is not None else [cell(b) for b in block])
        i = j
    return "\n".join(out)


def _render_table(block: list[str], indent: str, cell: Callable[[str], str] = lambda c: c) -> list[str] | None:
    header = block[0].rstrip()
    # Columns begin at the indent and after every run of >= 2 spaces.
    starts = [len(indent)] + [len(indent) + mm.end() for mm in re.finditer(r" {2,}", header[len(indent):])]
    names = [header[s:e].strip() for s, e in zip(starts, starts[1:] + [len(header)])]
    if len(names) < 2:
        return None
    rows = []
    for line in block:
        if len(line) - len(line.lstrip()) < len(indent) and line.strip():
            return None
        cells = []
        for idx, s in enumerate(starts):
            e = starts[idx + 1] if idx + 1 < len(starts) else None
            if s > 0 and len(line) > s and line[s - 1] != " ":
                return None  # misaligned: not a tabwriter table
            cells.append((line[s:e] if e is not None else line[s:]).strip())
        rows.append(cells)
    rows = [[cell(c) for c in r] for r in rows]
    for r in rows[1:]:
        for idx, name in enumerate(names):
            if name in DURATION_COLUMNS or name in DESCRIBE_EVENT_COLUMNS:
                r[idx] = _norm_duration_cell(r[idx])
    # kubectl get uses tabwriter padding 3; describe uses 2. Keep whichever the header shows.
    pad = 3 if all(starts[i + 1] - starts[i] - len(names[i]) >= 3 for i in range(len(names) - 1)) else 2
    widths = [max(6 if pad == 3 else 0, max(len(r[c]) for r in rows) + pad) for c in range(len(names))]
    out = []
    for r in rows:
        parts = [r[c].ljust(widths[c]) for c in range(len(names) - 1)] + [r[-1]]
        out.append((indent + "".join(parts)).rstrip())
    return out


def _norm_duration_cell(cell: str) -> str:
    if cell in ("<unknown>", "<invalid>", "<none>", "", "-", "----", "---"):
        return cell
    if cell == "<timestamp>":
        return cell
    return DURATION_TOKEN.sub("<age>", cell)

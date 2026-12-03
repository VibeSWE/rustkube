#!/usr/bin/env python3
"""Sync the RustKube build graph with its Mayfly wiki.

  pull   Merge status fields (status, owner, evidence, blocked_reason) from the wiki's
         Agent spec page into docs/build-graph/graph.yaml. Structural differences are
         reported, never applied.
  push   Publish target/build-graph/ (run generate.py first) to the wiki pages and the
         interactive artifact. Refuses if the Agent spec page changed on the wiki since the
         revision recorded in mayfly.json (agent_spec_revision), i.e. edits not yet pulled.
  check  Report status differences between the wiki and graph.yaml without writing.

The wiki URL (including its #key) is a credential: pass it in MAYFLY_WIKI_URL or as a path
in MAYFLY_WIKI_URL_FILE. It is never written to disk by this script. Auth derivation matches
the official client served at <origin>/static/wiki.mjs.
"""
import base64, hashlib, hmac, json, os, pathlib, sys, urllib.error, urllib.request

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/build-graph"
OUT = ROOT / "target/build-graph"
STATUS_FIELDS = ("status", "owner", "evidence", "blocked_reason")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def hkdf_sha256(ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(b"\x00" * 32, ikm, hashlib.sha256).digest()  # empty salt = HashLen zeros (RFC 5869)
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:length]


class Wiki:
    def __init__(self, url: str):
        origin, _, rest = url.partition("/w/")
        wiki_id, _, key = rest.partition("#")
        key_bytes = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
        derived_id = b64u(hkdf_sha256(key_bytes, b"mayfly wiki id", 16))
        if derived_id != wiki_id.strip("/"):
            sys.exit("wiki URL key does not match its ID")
        self.base = f"{origin}/w/{derived_id}"
        self.auth = "Bearer " + b64u(hkdf_sha256(key_bytes, b"mayfly wiki auth", 32))

    def req(self, method, path, body=None, headers=None, ok=(200, 201)):
        h = {"Authorization": self.auth, **(headers or {})}
        data = None
        if body is not None:
            data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
        r = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                raw = resp.read().decode()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            try: payload = json.loads(raw)
            except ValueError: payload = {"error": raw[:300]}
            if e.code in ok: return e.code, payload
            sys.exit(f"{method} {path}: HTTP {e.code} {payload}")


def wiki_from_env() -> Wiki:
    url = os.environ.get("MAYFLY_WIKI_URL")
    if not url and os.environ.get("MAYFLY_WIKI_URL_FILE"):
        url = pathlib.Path(os.environ["MAYFLY_WIKI_URL_FILE"]).read_text().strip()
    if not url:
        sys.exit("set MAYFLY_WIKI_URL or MAYFLY_WIKI_URL_FILE (the full /w/ID#key URL)")
    return Wiki(url)


def meta():
    return json.loads((DOC / "mayfly.json").read_text())


def save_meta(m):
    (DOC / "mayfly.json").write_text(json.dumps(m, indent=2) + "\n")


def spec_revision(w: Wiki) -> int:
    _, page = w.req("GET", f"/pages/{meta()['pages']['agent-spec']}")
    return page["revision"]


def wiki_nodes(w: Wiki):
    _, page = w.req("GET", f"/pages/{meta()['pages']['agent-spec']}")
    block = page["markdown"].split("```yaml\n", 1)[1].rsplit("```", 1)[0]
    return {n["id"]: n for n in yaml.safe_load(block)["nodes"]}


def diff(w: Wiki):
    repo = yaml.safe_load((DOC / "graph.yaml").read_text())
    remote = wiki_nodes(w)
    changes, structural = [], []
    for n in repo:
        r = remote.get(n["id"])
        if r is None:
            structural.append(f"{n['id']}: in repo, not on wiki (push will add it)"); continue
        for f in STATUS_FIELDS:
            if r.get(f) != n.get(f):
                changes.append((n, f, n.get(f), r.get(f)))
    for i in sorted(set(remote) - {n["id"] for n in repo}):
        structural.append(f"{i}: on wiki only; add it to graph.yaml through review if intended")
    return repo, changes, structural


def cmd_check(w):
    _, changes, structural = diff(w)
    for n, f, a, b in changes: print(f"{n['id']}.{f}: repo={a!r} wiki={b!r}")
    for s in structural: print("structure:", s)
    print(f"{len(changes)} status difference(s)")
    return changes


def cmd_pull(w):
    repo, changes, structural = diff(w)
    for n, f, a, b in changes:
        if b is None: n.pop(f, None)
        else: n[f] = b
        print(f"pulled {n['id']}.{f}: {a!r} -> {b!r}")
    for s in structural: print("structure (not applied):", s)
    if changes:
        (DOC / "graph.yaml").write_text(yaml.safe_dump(repo, sort_keys=False, width=140, allow_unicode=True))
    m = meta(); m["agent_spec_revision"] = spec_revision(w); save_meta(m)
    print(f"{len(changes)} field(s) pulled into docs/build-graph/graph.yaml; synced to Agent spec rev {m['agent_spec_revision']}")


def cmd_push(w, force=False):
    if not (OUT / "pages/manifest.json").exists():
        sys.exit("run scripts/build-graph/generate.py first")
    m = meta(); rev = spec_revision(w)
    if rev != m.get("agent_spec_revision") and not force:
        sys.exit(f"Agent spec is at rev {rev} on the wiki but rev {m.get('agent_spec_revision')} was last synced: "
                 "run `pull`, commit, regenerate, then push (or --force to discard wiki edits)")
    manifest = json.loads((OUT / "pages/manifest.json").read_text())
    for key in ["home"] + [k for k in manifest if k != "home"]:
        p = manifest[key]
        body = {"title": p["title"], "path": p["path"], "parent_id": p["parent"], "tags": ["rustkube", "build-order"],
                "markdown": pathlib.Path(p["file"]).read_text(), "author": "build-graph"}
        code, cur = w.req("GET", f"/pages/{p['id']}", ok=(200, 404))
        if code == 404:
            _, res = w.req("POST", "/pages", {"id": p["id"], **body})
        else:
            if cur.get("markdown") == body["markdown"] and cur.get("title") == body["title"]:
                print(f"{key}: unchanged (rev {cur['revision']})"); continue
            _, res = w.req("PUT", f"/pages/{p['id']}", body, {"If-Match": f'"{cur["revision"]}"'})
        print(f"{key}: rev {res['revision']}")
        if key == "agent-spec":
            m["agent_spec_revision"] = res["revision"]; save_meta(m)
    art = meta()["artifact_id"]
    _, cur = w.req("GET", f"/artifacts/{art}")
    html = (OUT / "graph.html").read_text()
    if cur.get("content") == html:
        print(f"artifact: unchanged (v{cur['version']})")
    else:
        _, res = w.req("PUT", f"/artifacts/{art}", {"content": html, "author": "build-graph"}, {"If-Match": f'"{cur["version"]}"'})
        print(f"artifact: v{res['version']}")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd not in ("pull", "push", "check"):
        sys.exit(__doc__)
    w = wiki_from_env()
    {"pull": cmd_pull, "check": cmd_check, "push": lambda w: cmd_push(w, "--force" in sys.argv)}[cmd](w)

"""DO-NOT-LAND: ROLLBACK-RBAC-RESIDUE diagnostic. Compares RBAC dumps."""
import json, sys, os
d = sys.argv[1]; mode = sys.argv[2]
VOLATILE = {"kubectl.kubernetes.io/last-applied-configuration"}
def load(tag):
    out = {}
    for o in json.load(open(os.path.join(d, f"{mode}-{tag}.json")))["items"]:
        m = o["metadata"]
        k = (o["kind"], m.get("namespace", ""), m["name"])
        out[k] = o
    return out
def content(o):
    m = o["metadata"]
    return {
        "rules": o.get("rules"), "aggregationRule": o.get("aggregationRule"),
        "roleRef": o.get("roleRef"), "subjects": o.get("subjects"),
        "labels": m.get("labels") or {},
        "annotations": {k: v for k, v in (m.get("annotations") or {}).items() if k not in VOLATILE},
    }
def show(k): return f"{k[0]} {k[1] + '/' if k[1] else ''}{k[2]}"
def rulekey(r): return json.dumps(r, sort_keys=True)
pre, rk, win, post = load("1-k3s-pre"), load("2-rk-booted"), load("3-rk-window"), load("4-k3s-post")
added = sorted(set(post) - set(pre)); removed = sorted(set(pre) - set(post))
print(f"== pre={len(pre)} rk-booted={len(rk)} rk-window={len(win)} post={len(post)}")
print(f"== ADDED on K3s after rollback: {len(added)}")
for k in added:
    src = "rustkube-boot" if k in rk else ("user-window" if k in win else "k3s-restart")
    m = post[k]["metadata"]
    mgr = sorted({f.get("manager", "?") for f in (m.get("managedFields") or [])})
    print(f"  [{src}] {show(k)} labels={m.get('labels') or {}} ann={ {a:v for a,v in (m.get('annotations') or {}).items() if a not in VOLATILE} } managers={mgr}")
print(f"== REMOVED after rollback: {len(removed)}")
for k in removed: print(f"  {show(k)}")
print("== CHANGED (present before and after, content differs)")
for k in sorted(set(pre) & set(post)):
    a, b = content(pre[k]), content(post[k])
    if a == b: continue
    print(f"  {show(k)}  (rustkube-boot content {'==' if k in rk and content(rk[k]) == b else '!='} post)")
    for f in a:
        if a[f] == b[f]: continue
        if f == "rules":
            ra = {rulekey(r) for r in a[f] or []}; rb = {rulekey(r) for r in b[f] or []}
            for r in sorted(rb - ra): print(f"      + rule {r}")
            for r in sorted(ra - rb): print(f"      - rule {r}")
        elif isinstance(a[f], dict) and isinstance(b[f], dict):
            for x in sorted(set(a[f]) | set(b[f])):
                if a[f].get(x) != b[f].get(x): print(f"      {f}[{x}]: {a[f].get(x)!r} -> {b[f].get(x)!r}")
        else:
            print(f"      {f}: {json.dumps(a[f])[:300]} -> {json.dumps(b[f])[:300]}")
print("== RustKube-boot objects not in K3s pre (what RustKube added), with labels/annotations")
for k in sorted(set(rk) - set(pre)):
    m = rk[k]["metadata"]
    print(f"  {show(k)} labels={m.get('labels') or {}} ann={ {a:v for a,v in (m.get('annotations') or {}).items() if a not in VOLATILE} } in_post={k in post}")

# ROLLBACK-RBAC-RESIDUE check: nothing RustKube's boot added survives, nothing
# present before changed, and the trust ConfigMap is K3s's own again.
boot_added = [k for k in added if k in rk and k not in win]
changed = [k for k in sorted(set(pre) & set(post)) if content(pre[k]) != content(post[k])]
def cm(tag):
    try:
        return json.load(open(os.path.join(d, f"{mode}-{tag}-authcm.json"))).get("data")
    except Exception as e:
        return f"unreadable: {e}"
cm_pre, cm_post = cm("1-k3s-pre"), cm("4-k3s-post")
print(f"RBAC-RESIDUE-CHECK boot_added={len(boot_added)} changed={len(changed)} authcm_equal={cm_pre == cm_post}")
if cm_pre != cm_post:
    for x in sorted(set(cm_pre or {}) | set(cm_post or {})) if isinstance(cm_pre, dict) and isinstance(cm_post, dict) else []:
        if cm_pre.get(x) != cm_post.get(x): print(f"  authcm[{x}] differs ({len(cm_pre.get(x) or '')} -> {len(cm_post.get(x) or '')} bytes)")
sys.exit(1 if boot_added or changed or cm_pre != cm_post else 0)

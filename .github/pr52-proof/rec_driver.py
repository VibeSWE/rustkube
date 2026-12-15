#!/usr/bin/env python3
"""rec_driver.py <driver-name> <node-id> <registration-socket> <csi-socket> <log-file> <private-dir>

A recording external CSI node plugin (kubelet plugin registration + CSI Identity/Node over unix sockets, grpcio generic
handlers, protobuf encoded by hand; derived from .github/csi-proof/fake_plugin.py) for the PR #52 proof.

No STAGE_UNSTAGE capability (publish only). Behaviour per request, chosen by the volume attribute `rkp52.mode`:
  ok    (default) NodePublishVolume mounts a 1 MiB tmpfs at target_path and succeeds
  echo  NodePublishVolume fails with UNAVAILABLE and a message that echoes the delivered service-account token
        ("driver rejected jwt <token> for audience <aud>") -- PR52-A2-01
NodeUnpublishVolume unmounts target_path (when mounted), removes it and succeeds.

Every RPC is logged as "<epoch> <method> key=value ..." WITHOUT token or secret values: only which keys arrived and
where the token was carried (tok=context | secrets | none). Each delivered token is written to <private-dir> (never
uploaded) so the harness can search the collected artifacts for it, then scrub them.
"""
import hashlib, json, os, subprocess, sys, time
from concurrent import futures
import grpc

name, node_id, reg_sock, csi_sock, logf, private = sys.argv[1:7]
TOKENS_KEY = "csi.storage.k8s.io/serviceAccount.tokens"
POD_UID_KEY = "csi.storage.k8s.io/pod.uid"
os.makedirs(private, mode=0o700, exist_ok=True)


def log(*a):
    with open(logf, "a") as f:
        f.write("%.3f %s\n" % (time.time(), " ".join(str(x) for x in a)))


def varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def fstr(num, s):
    b = s.encode()
    return varint(num << 3 | 2) + varint(len(b)) + b


def parse(b):
    """field number -> list of raw values (varints as int, length-delimited as bytes)"""
    out, i = {}, 0
    while i < len(b):
        tag, shift = 0, 0
        while True:
            c = b[i]; i += 1; tag |= (c & 0x7F) << shift; shift += 7
            if not c & 0x80:
                break
        num, wt = tag >> 3, tag & 7
        if wt == 0:
            v, shift = 0, 0
            while True:
                c = b[i]; i += 1; v |= (c & 0x7F) << shift; shift += 7
                if not c & 0x80:
                    break
        elif wt == 2:
            n, shift = 0, 0
            while True:
                c = b[i]; i += 1; n |= (c & 0x7F) << shift; shift += 7
                if not c & 0x80:
                    break
            v = b[i:i + n]; i += n
        elif wt == 1:
            v = b[i:i + 8]; i += 8
        elif wt == 5:
            v = b[i:i + 4]; i += 4
        else:
            raise ValueError("wire type %d" % wt)
        out.setdefault(num, []).append(v)
    return out


def text(f, num):
    v = f.get(num)
    return v[0].decode(errors="replace") if v else ""


def smap(f, num):
    m = {}
    for e in f.get(num, []):
        kv = parse(e)
        m[text(kv, 1)] = text(kv, 2)
    return m


def mounted(path):
    try:
        with open("/proc/self/mountinfo") as fh:
            return any(line.split()[4] == path for line in fh)
    except OSError:
        return False


def tokens_of(value):
    """[(audience, token)] from the serviceAccount.tokens JSON; [] if absent or malformed"""
    try:
        d = json.loads(value)
        return [(aud, (ent or {}).get("token", "")) for aud, ent in sorted(d.items()) if (ent or {}).get("token")]
    except (ValueError, AttributeError):
        return []


def keep_tokens(vol, toks):
    tag = hashlib.sha256(vol.encode()).hexdigest()[:16]
    for _aud, tok in toks:
        p = os.path.join(private, "%s-%s.tok" % (tag, hashlib.sha256(tok.encode()).hexdigest()[:16]))
        if not os.path.exists(p):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(vol + "\n" + tok + "\n")


def node_publish(req, ctx):
    f = parse(req)
    vol, target = text(f, 1), text(f, 4)
    secrets, vctx = smap(f, 7), smap(f, 8)
    mode = vctx.get("rkp52.mode", "ok")
    toks, where = [], "none"
    if TOKENS_KEY in vctx:
        toks, where = tokens_of(vctx[TOKENS_KEY]), "context"
    if TOKENS_KEY in secrets:
        toks, where = tokens_of(secrets[TOKENS_KEY]), ("secrets" if where == "none" else "context+secrets")
    keep_tokens(vol, toks)
    log("NodePublishVolume", "vol=%s" % vol, "target=%s" % target, "mode=%s" % mode, "tok=%s" % where,
        "ntok=%d" % len(toks), "pod=%s" % vctx.get(POD_UID_KEY, "-"),
        "ctxkeys=%s" % ",".join(sorted(vctx)), "seckeys=%s" % ",".join(sorted(secrets)))
    if mode == "echo":
        aud, tok = toks[0] if toks else ("-", "<no-token-delivered>")
        log("NodePublishVolume", "vol=%s" % vol, "ECHO-FAIL")
        ctx.abort(grpc.StatusCode.UNAVAILABLE, "driver rejected jwt %s for audience %s" % (tok, aud))
    try:
        os.makedirs(target, exist_ok=True)
        if not mounted(target):
            subprocess.run(["mount", "-t", "tmpfs", "-o", "size=1m", "rkp52", target], check=True,
                           capture_output=True, timeout=20)
        with open(os.path.join(target, "published-by"), "w") as fh:
            fh.write("%s %s\n" % (name, vol))
    except (OSError, subprocess.SubprocessError) as e:
        log("NodePublishVolume", "vol=%s" % vol, "MOUNT-FAILED", repr(e)[:200])
        ctx.abort(grpc.StatusCode.INTERNAL, "rkp52: mount failed")
    return b""


def node_unpublish(req, ctx):
    f = parse(req)
    vol, target = text(f, 1), text(f, 2)
    was = mounted(target)
    log("NodeUnpublishVolume", "vol=%s" % vol, "target=%s" % target, "mounted=%s" % was)
    if was:
        subprocess.run(["umount", target], capture_output=True, timeout=20)
    try:
        os.rmdir(target)
    except OSError:
        pass
    return b""


def get_info(req, ctx):
    log("GetInfo")
    return fstr(1, "CSIPlugin") + fstr(2, name) + fstr(3, csi_sock) + fstr(4, "1.0.0")


def notify(req, ctx):
    f = parse(req)
    reg = bool((f.get(1) or [0])[0])
    log("NotifyRegistrationStatus", "registered=%s" % reg, "error=%r" % text(f, 2)[:200])
    return b""


def node_get_info(req, ctx):
    log("NodeGetInfo")
    return fstr(1, node_id)


def empty(method):
    def h(req, ctx):
        log(method)
        return b""
    return h


def plugin_info(req, ctx):
    log("GetPluginInfo")
    return fstr(1, name) + fstr(2, "0.0.1")


HANDLERS = {
    "/pluginregistration.Registration/GetInfo": get_info,
    "/pluginregistration.Registration/NotifyRegistrationStatus": notify,
    "/csi.v1.Node/NodeGetInfo": node_get_info,
    "/csi.v1.Node/NodeGetCapabilities": empty("NodeGetCapabilities"),
    "/csi.v1.Node/NodePublishVolume": node_publish,
    "/csi.v1.Node/NodeUnpublishVolume": node_unpublish,
    "/csi.v1.Identity/GetPluginInfo": plugin_info,
    "/csi.v1.Identity/GetPluginCapabilities": empty("GetPluginCapabilities"),
    "/csi.v1.Identity/Probe": empty("Probe"),
}


class Generic(grpc.GenericRpcHandler):
    def service(self, hcd):
        fn = HANDLERS.get(hcd.method)
        if fn is None:
            log("UNIMPLEMENTED", hcd.method)
            return None
        return grpc.unary_unary_rpc_method_handler(fn, request_deserializer=lambda b: b, response_serializer=lambda b: b)


def serve(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.unlink(path)
    s = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    s.add_generic_rpc_handlers((Generic(),))
    s.add_insecure_port("unix:" + path)
    s.start()
    return s


servers = [serve(csi_sock), serve(reg_sock)]   # the CSI endpoint listens before the registration socket appears
log("serving", name, node_id, reg_sock, csi_sock)
try:
    while True:
        time.sleep(3600)
except KeyboardInterrupt:
    pass

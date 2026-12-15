#!/usr/bin/env python3
"""fake_plugin.py <mode> <driver-name> <node-id> <registration-socket> <csi-socket> <log-file>

A minimal kubelet-registration + CSI node plugin over unix sockets (grpcio generic handlers, protobuf encoded by hand),
for staging F-321 registration timing the unmodified hostpath driver cannot produce:
  ok      GetInfo / NodeGetInfo answer at once, NotifyRegistrationStatus is accepted
  refuse  as ok, but NotifyRegistrationStatus(registered=true) fails with UNAVAILABLE (the registration is refused
          after the kubelet side published it)
  hold    NodeGetInfo sleeps HOLD_S seconds (env, default 100) before answering, holding a sequential initial scan
  fail    NodeGetInfo fails with INTERNAL (r10: a registration that fails once it started, or a lower-version duplicate
          that must be refused at validation before any CSI call)
Env (r10): VERSIONS="1.1.0[,..]" GetInfo supported_versions (default 1.0.0); REG_ATOMIC=1 binds the registration socket
at <dir>/.tmp-<name> and renames it over <registration-socket> (a same-path replacement with no unlink in between).
Every RPC is logged as "<epoch> <method> <detail>".
"""
import os, sys, time
from concurrent import futures
import grpc

mode, name, node_id, reg_sock, csi_sock, logf = sys.argv[1:7]
HOLD = float(os.environ.get("HOLD_S", "100"))
# TOPO="k=v,k2=v2": NodeGetInfo accessible_topology segments (r9: a NodeRestriction-protected key for F-321 R8-1 / R8-2)
TOPO = [kv.split("=", 1) for kv in os.environ.get("TOPO", "").split(",") if "=" in kv]
VERSIONS = [v for v in os.environ.get("VERSIONS", "1.0.0").split(",") if v] or ["1.0.0"]
ATOMIC = os.environ.get("REG_ATOMIC", "") == "1"

def log(*a):
    with open(logf, "a") as f:
        f.write("%.3f %s\n" % (time.time(), " ".join(str(x) for x in a)))

def varint(n):
    out = b""
    while True:
        b = n & 0x7F; n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])

def fstr(num, s):
    b = s.encode()
    return varint(num << 3 | 2) + varint(len(b)) + b

def fbytes(num, b):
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

def get_info(req, ctx):
    log("GetInfo")
    return fstr(1, "CSIPlugin") + fstr(2, name) + fstr(3, csi_sock) + b"".join(fstr(4, v) for v in VERSIONS)

def notify(req, ctx):
    f = parse(req)
    reg = bool((f.get(1) or [0])[0]); err = (f.get(2) or [b""])[0].decode(errors="replace")
    log("NotifyRegistrationStatus", "registered=%s" % reg, "error=%r" % err[:200])
    if mode == "refuse" and reg:
        log("NotifyRegistrationStatus", "REFUSED")
        ctx.abort(grpc.StatusCode.UNAVAILABLE, "rkf: refusing the registration acknowledgement")
    return b""

def node_get_info(req, ctx):
    if mode == "hold":
        log("NodeGetInfo", "hold-start", HOLD)
        time.sleep(HOLD)
        log("NodeGetInfo", "hold-end")
    elif mode == "fail":
        log("NodeGetInfo", "FAILED")
        ctx.abort(grpc.StatusCode.INTERNAL, "rkf: NodeGetInfo failure")
    else:
        log("NodeGetInfo")
    resp = fstr(1, node_id)
    if TOPO:
        seg = b"".join(fbytes(1, fstr(1, k) + fstr(2, v)) for k, v in TOPO)   # map<string,string> segments = 1
        resp += fbytes(3, seg)                                                 # Topology accessible_topology = 3
    return resp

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

def serve(path, atomic=False):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    bind = os.path.join(os.path.dirname(path), ".tmp-" + os.path.basename(path)) if atomic else path
    if os.path.exists(bind):
        os.unlink(bind)
    s = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    s.add_generic_rpc_handlers((Generic(),))
    s.add_insecure_port("unix:" + bind)
    s.start()
    if atomic:
        os.replace(bind, path)   # rename(2): the old socket file is replaced in one step (IN_MOVED_TO, no IN_DELETE)
        log("renamed", bind, "->", path)
    return s

servers = [serve(csi_sock), serve(reg_sock, ATOMIC)]   # the CSI endpoint listens before the registration socket appears
log("serving", mode, name, node_id, reg_sock, csi_sock)
try:
    while True:
        time.sleep(3600)
except KeyboardInterrupt:
    pass

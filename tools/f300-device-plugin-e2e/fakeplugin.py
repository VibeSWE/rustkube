#!/usr/bin/env python3
"""F-300 S6: a fake device plugin in the shape of the upstream Intel GPU plugin (v1beta1, grpcio).

Resource gpu.intel.com/i915, endpoint gpu.intel.com-i915.sock, options PreStartRequired=false and
GetPreferredAllocationAvailable=true, N shared devices card0-0..card0-<N-1> all backed by ONE host
node (--node, container path = host path). Allocate answers each container request with
  devices      [{--node, --node, "rw"}]
  mounts       [{--by-path, --by-path, read_only}]   (a by-path symlink to --node on the host)
  cdi_devices  [{"gpu.intel.com/i915=card0"}]
  envs         {"FOO": "plugin"}                     (a test env; the pod's own FOO must win)
or, while --mode-file reads "cdi-only", ONLY cdi_devices (no devices, mounts or envs).

Like a real plugin it (re)registers on <dir>/kubelet.sock whenever that socket appears or is
recreated, and it recreates its own socket when the kubelet removes it. Every Allocate is appended
to --calls (one JSON line: time, mode, device ids). SIGTERM stops the server and removes the socket.
"""

import argparse
import json
import os
import signal
import sys
import tempfile
import threading
import time
from concurrent import futures

import grpc

RESOURCE = "gpu.intel.com/i915"
ENDPOINT = "gpu.intel.com-i915.sock"
CDI_NAME = "gpu.intel.com/i915=card0"


def load_stubs():
    """Compile the vendored v1beta1 api.proto into a private temp dir and import it."""
    from grpc_tools import protoc  # pinned with grpcio in the workflow

    here = os.path.dirname(os.path.abspath(__file__))
    out = tempfile.mkdtemp(prefix="f300-stubs-")
    rc = protoc.main(["protoc", f"-I{here}", f"--python_out={out}", f"--grpc_python_out={out}",
                      os.path.join(here, "api.proto")])
    if rc != 0:
        raise SystemExit(f"protoc failed rc={rc}")
    sys.path.insert(0, out)
    import api_pb2  # noqa: E402 (generated above)
    import api_pb2_grpc  # noqa: E402

    return api_pb2, api_pb2_grpc


pb, pbg = load_stubs()


def log(msg):
    print(f"[fakeplugin {time.strftime('%H:%M:%S')}] {msg}", flush=True)


class Plugin(pbg.DevicePluginServicer):
    def __init__(self, a):
        self.a = a
        self.stop = threading.Event()
        self.ids = [f"card0-{i}" for i in range(a.devices)]
        self.lock = threading.Lock()

    def mode(self):
        try:
            with open(self.a.mode_file) as f:
                return f.read().strip() or "normal"
        except OSError:
            return "normal"

    def GetDevicePluginOptions(self, request, context):
        return pb.DevicePluginOptions(pre_start_required=False,
                                      get_preferred_allocation_available=True)

    def ListAndWatch(self, request, context):
        log(f"ListAndWatch: {len(self.ids)} healthy devices")
        yield pb.ListAndWatchResponse(devices=[pb.Device(ID=i, health="Healthy")
                                               for i in self.ids])
        while not self.stop.is_set() and context.is_active():
            self.stop.wait(1.0)
        log("ListAndWatch: stream ends")

    def GetPreferredAllocation(self, request, context):
        out = []
        for r in request.container_requests:
            pick = list(r.must_include_deviceIDs)
            for d in r.available_deviceIDs:
                if len(pick) >= r.allocation_size:
                    break
                if d not in pick:
                    pick.append(d)
            out.append(pb.ContainerPreferredAllocationResponse(deviceIDs=pick[:r.allocation_size]))
        return pb.PreferredAllocationResponse(container_responses=out)

    def Allocate(self, request, context):
        mode = self.mode()
        resps, ids = [], []
        for r in request.container_requests:
            ids.append(list(r.devices_ids))
            cdi = [pb.CDIDevice(name=CDI_NAME)]
            if mode == "cdi-only":
                resps.append(pb.ContainerAllocateResponse(cdi_devices=cdi))
                continue
            resps.append(pb.ContainerAllocateResponse(
                envs={"FOO": "plugin"},
                devices=[pb.DeviceSpec(container_path=self.a.node, host_path=self.a.node,
                                       permissions="rw")],
                mounts=[pb.Mount(container_path=self.a.by_path, host_path=self.a.by_path,
                                 read_only=True)],
                cdi_devices=cdi))
        with self.lock, open(self.a.calls, "a") as f:
            f.write(json.dumps({"t": time.time(), "mode": mode, "ids": ids}) + "\n")
        log(f"Allocate mode={mode} ids={ids}")
        return pb.AllocateResponse(container_responses=resps)

    def PreStartContainer(self, request, context):
        return pb.PreStartContainerResponse()


def sock_id(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino, st.st_ctime_ns)


def register(a):
    kubelet = os.path.join(a.dir, "kubelet.sock")
    # Match grpc-go's unix resolver OverrideAuthority. The transport is still the same UDS.
    with grpc.insecure_channel(f"unix://{kubelet}",
                               options=(("grpc.default_authority", "localhost"),)) as ch:
        pbg.RegistrationStub(ch).Register(pb.RegisterRequest(
            version="v1beta1", endpoint=ENDPOINT, resource_name=RESOURCE,
            options=pb.DevicePluginOptions(pre_start_required=False,
                                           get_preferred_allocation_available=True)),
            timeout=10)


def serve(plugin, path):
    if os.path.lexists(path):
        os.unlink(path)
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pbg.add_DevicePluginServicer_to_server(plugin, server)
    server.add_insecure_port(f"unix://{path}")
    server.start()
    log(f"serving {path}")
    return server


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="/var/lib/kubelet/device-plugins")
    ap.add_argument("--node", required=True, help="host device node (container path = host path)")
    ap.add_argument("--by-path", required=True, help="host by-path symlink to --node")
    ap.add_argument("--devices", type=int, default=3)
    ap.add_argument("--mode-file", required=True)
    ap.add_argument("--calls", required=True)
    a = ap.parse_args()
    os.makedirs(a.dir, exist_ok=True)
    own = os.path.join(a.dir, ENDPOINT)
    kubelet = os.path.join(a.dir, "kubelet.sock")
    plugin = Plugin(a)
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    signal.signal(signal.SIGINT, lambda *_: done.set())
    server = serve(plugin, own)
    registered = None  # identity of the kubelet.sock we registered with
    while not done.is_set():
        if not os.path.exists(own):  # the kubelet cleared the directory (a restart)
            log("own socket removed: restarting the plugin server")
            plugin.stop.set()
            server.stop(grace=1).wait()
            plugin.stop = threading.Event()
            server = serve(plugin, own)
            registered = None
        cur = sock_id(kubelet)
        if cur is not None and cur != registered:
            try:
                register(a)
                registered = cur
                log(f"registered {RESOURCE} on {kubelet}")
            except grpc.RpcError as e:
                log(f"register failed ({e.code()}: {e.details()}); retrying")
        done.wait(0.5)
    plugin.stop.set()
    server.stop(grace=1).wait()
    if os.path.lexists(own):
        os.unlink(own)
    log("stopped, socket removed")


if __name__ == "__main__":
    main()

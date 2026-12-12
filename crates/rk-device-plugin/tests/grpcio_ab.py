"""Isolated diagnostic, no host devices or live kubelet."""
from types import SimpleNamespace
import os
import sys
import grpc
import fakeplugin as f

class Count(f.Plugin):
    options = 0
    watches = 0

    def GetDevicePluginOptions(self, request, context):
        self.options += 1
        print("GetDevicePluginOptions", self.options, flush=True)
        return super().GetDevicePluginOptions(request, context)

    def ListAndWatch(self, request, context):
        self.watches += 1
        print("ListAndWatch", self.watches, flush=True)
        yield from super().ListAndWatch(request, context)

a = SimpleNamespace(dir=sys.argv[1], devices=3)
p = Count(a)
server = f.serve(p, os.path.join(a.dir, f.ENDPOINT))
req = f.pb.RegisterRequest(version="v1beta1", endpoint=f.ENDPOINT, resource_name=f.RESOURCE,
    options=f.pb.DevicePluginOptions(get_preferred_allocation_available=True))
print("grpcio", grpc.__version__, "RegisterRequest", req.SerializeToString().hex(), flush=True)
try:
    for authority in [None, "localhost"]:
        options = [] if authority is None else [("grpc.default_authority", authority)]
        with grpc.insecure_channel(f"unix://{a.dir}/kubelet.sock", options=options) as ch:
            try:
                f.pbg.RegistrationStub(ch).Register(req, timeout=10)
            except grpc.RpcError as e:
                print("authority", authority, e.code(), e.details(), "options", p.options, "watches", p.watches, flush=True)
                assert authority is None and e.code() == grpc.StatusCode.INTERNAL
                assert "RST_STREAM with error code 1" in e.details()
                assert (p.options, p.watches) == (0, 0)
            else:
                print("authority", authority, "OK", "options", p.options, flush=True)
                assert authority == "localhost" and p.options == 1
    sys.stdin.read()
    assert (p.options, p.watches) == (1, 1)
finally:
    p.stop.set()
    server.stop(0).wait()

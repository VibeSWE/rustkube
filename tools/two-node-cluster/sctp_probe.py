#!/usr/bin/env python3
"""Supplement the disabled upstream DialFromNode SCTP cases in rkextlab.

Run on the disposable driver with the k wrapper and rid file. Use a random
response so an unrelated endpoint cannot satisfy either check. No host
namespaces, privileges or ports are needed by the server.
"""
import ipaddress
import json
import re
import secrets
import socket
import subprocess
from pathlib import Path

SERVER = """
import socket,sys
with socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132) as listener:
    listener.bind(('0.0.0.0', 9090))
    listener.listen(4)
    while True:
        conn, _ = listener.accept()
        with conn:
            conn.sendall(sys.argv[1].encode())
"""
CLIENT = """
import socket,sys
with socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132) as client:
    client.settimeout(10)
    client.connect((sys.argv[1], int(sys.argv[2])))
    print(client.recv(128).decode())
"""


def resources(name, node, token):
    labels = {"app": name}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "labels": labels},
           "spec": {"nodeName": node, "automountServiceAccountToken": False,
                    "containers": [{"name": "echo", "image": "docker.io/library/python:3.12-alpine",
                                    "command": ["python3", "-I", "-c", SERVER, token],
                                    "ports": [{"protocol": "SCTP", "containerPort": 9090}]}]}}
    svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name},
           "spec": {"selector": labels, "ports": [{"protocol": "SCTP", "port": 8080, "targetPort": 9090}]}}
    return pod, svc


def probe(addr, port, token):
    address = ipaddress.IPv4Address(addr)
    cmd = ["ssh", "rkA", "python3", "-I", "-", str(address), str(port)]
    for attempt in range(3):
        result = subprocess.run(cmd, input=CLIENT, text=True, capture_output=True, timeout=25)
        if result.returncode == 0:
            if result.stdout.strip() != token:
                raise ValueError("SCTP response from an unexpected endpoint")
            print(f"SCTP node to {address}:{port} passed")
            return
        if attempt == 2:
            raise RuntimeError(result.stderr)


def main():
    rid = Path("rid").read_text().strip()
    if socket.gethostname() != "rkextlab" or not re.fullmatch("[a-z0-9]{8}", rid):
        raise SystemExit("expected a disposable lab run")
    ns = "rk2n-" + rid
    name = "sctp-" + secrets.token_hex(4)
    token = secrets.token_hex(16)

    def k(*args, data=None):
        return subprocess.check_output(["./k", "-n", ns, *args], input=data, text=True, timeout=180)

    pod, svc = resources(name, ns + "-wk", token)
    k("create", "-f", "-", data=json.dumps(pod))
    try:
        service = json.loads(k("create", "-f", "-", "-o", "json", data=json.dumps(svc)))
        try:
            k("wait", "--for=condition=Ready", "pod/" + name, "--timeout=150s")
            addr = json.loads(k("get", "pod", name, "-o", "json"))["status"]["podIP"]
            selector = "kubernetes.io/service-name=" + name
            k("wait", "--for=create", "endpointslices", "-l", selector, "--timeout=60s")
            k("wait", "--for=jsonpath={.endpoints[0].addresses[0]}=" + addr,
              "endpointslices", "-l", selector, "--timeout=60s")
            probe(addr, 9090, token)
            probe(service["spec"]["clusterIP"], 8080, token)
        finally:
            k("delete", "service", name)
    finally:
        k("delete", "pod", name, "--grace-period=1")


if __name__ == "__main__":
    main()

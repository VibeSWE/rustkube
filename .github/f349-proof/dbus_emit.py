#!/usr/bin/env python3
"""dbus_emit.py <bus-socket> <true|false> <hold-seconds>

Emits org.freedesktop.login1.Manager.PrepareForShutdown(b) on /org/freedesktop/login1 from a raw D-Bus connection and
keeps that connection open for <hold-seconds>, so a listener that checks the sender (GetConnectionUnixUser) can still
resolve it. busctl emit disconnects at once, so that lookup fails and the signal is dropped. Prints the unique name.
"""
import os, socket, struct, sys, time

def pad(b, n):
    return b + b"\0" * ((-len(b)) % n)

class M:
    def __init__(self):
        self.b = b""
    def align(self, n):
        self.b = pad(self.b, n)
    def y(self, v):
        self.b += struct.pack("<B", v)
    def u(self, v):
        self.align(4); self.b += struct.pack("<I", v)
    def s(self, v):
        e = v.encode(); self.u(len(e)); self.b += e + b"\0"
    def g(self, v):
        e = v.encode(); self.y(len(e)); self.b += e + b"\0"

def message(mtype, serial, fields, sig, body):
    # fields: list of (code, typechar, value)
    f = M(); f.b = b"\0" * 16   # offsets as in the full header (fields array starts at 16)
    for code, t, v in fields:
        f.align(8); f.y(code); f.g(t)
        if t in "so":
            f.s(v)
        elif t == "g":
            f.g(v)
        elif t == "u":
            f.u(v)
    farr = f.b[16:]
    head = struct.pack("<cBBBIII", b"l", mtype, 0, 1, len(body), serial, len(farr)) + farr
    return pad(head, 8) + body

def fields_for(path, iface, member, dest=None, sig=None):
    out = [(1, "o", path)]
    if iface:
        out.append((2, "s", iface))
    out.append((3, "s", member))
    if dest:
        out.append((6, "s", dest))
    if sig:
        out.append((8, "g", sig))
    return out

def read_msg(sock):
    buf = b""
    while len(buf) < 16:
        c = sock.recv(4096)
        if not c:
            raise EOFError("bus closed")
        buf += c
    blen, _serial, flen = struct.unpack("<III", buf[4:16])
    total = 16 + flen + ((-(16 + flen)) % 8) + blen
    while len(buf) < total:
        c = sock.recv(4096)
        if not c:
            raise EOFError("bus closed")
        buf += c
    return buf[:total], buf[total:]

def main():
    path, val, hold = sys.argv[1], sys.argv[2] == "true", float(sys.argv[3])
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(path)
    sock.sendall(b"\0" + b"AUTH EXTERNAL " + str(os.getuid()).encode().hex().encode() + b"\r\n")
    line = sock.recv(4096)
    if not line.startswith(b"OK"):
        sys.exit("auth failed: %r" % line)
    sock.sendall(b"BEGIN\r\n")
    sock.sendall(message(1, 1, fields_for("/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "org.freedesktop.DBus"), "", b""))
    rest = b""
    name = "?"
    for _ in range(8):
        m, rest = read_msg(sock)
        if m[1] == 2:   # METHOD_RETURN: body is the unique name (string)
            blen, _s, flen = struct.unpack("<III", m[4:16])
            boff = 16 + flen + ((-(16 + flen)) % 8)
            n = struct.unpack("<I", m[boff:boff + 4])[0]
            name = m[boff + 4:boff + 4 + n].decode()
            break
    body = struct.pack("<I", 1 if val else 0)
    sock.sendall(message(4, 2, fields_for("/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PrepareForShutdown", None, "b"), "b", body))
    print("emitted PrepareForShutdown(%s) from %s uid %d; holding %.0f s" % ("true" if val else "false", name, os.getuid(), hold), flush=True)
    time.sleep(hold)
    sock.close()

if __name__ == "__main__":
    main()

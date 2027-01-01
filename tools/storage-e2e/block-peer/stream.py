"""Serve one isolated guest. SSH stdio carries NBD, stderr carries guest status."""
import os
from pathlib import Path
import re
import selectors
import socket
import subprocess
import sys


def relay(conn):
    with selectors.DefaultSelector() as events:
        events.register(0, selectors.EVENT_READ, conn.fileno())
        events.register(conn, selectors.EVENT_READ, 1)
        while True:
            for key, _ in events.select():
                data = os.read(key.fd, 65536)
                if not data:
                    return
                while data:
                    data = data[os.write(key.data, data):]


def main(epoch, floor):
    os.umask(0o077)
    if not re.fullmatch("[0-9a-f]{32}", epoch) or not floor.isdecimal():
        raise ValueError("invalid epoch")
    path = Path(epoch + ".nbd")
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(path))
        try:
            server.listen(1)
            server.settimeout(15)
            guest = subprocess.Popen(["bash", "guest.sh", epoch, floor], stdin=subprocess.DEVNULL,
                                     stdout=sys.stderr)
            try:
                conn, _ = server.accept()
                with conn:
                    relay(conn)
            finally:
                if guest.poll() is None:
                    guest.kill()
                guest.wait()
        finally:
            path.unlink(missing_ok=True)
            Path(epoch + ".qmp").unlink(missing_ok=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

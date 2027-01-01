"""A test page that never ends: one line per second over one connection.

For the port forward test (#300, #67): does closing the forward cut a
connection that is already open?

    python3 -I trickle_server.py [PORT]      (default 8000; Ctrl-C to stop)

Each client gets an HTML page that grows by one timestamped line per second
on the same TCP connection. The terminal shows each line as it is sent, and
the error when sending fails. Serves nothing else and reads no files.
"""

from __future__ import annotations

import socket
import sys
import threading
import time
from datetime import datetime, timezone

PADDING = "<!--" + " " * 4096 + "-->\n"  # so browsers start showing at once


def now() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%SZ")


def serve(conn: socket.socket, peer: tuple[str, int]) -> None:
    label = f"client port {peer[1]}"
    try:
        conn.recv(4096)  # the request; its content doesn't matter
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
            b"Cache-Control: no-store\r\nConnection: close\r\n\r\n"
            + f"<!doctype html><meta name=viewport content='width=device-width'>"
              f"<title>Trickle</title>{PADDING}<pre>".encode()
        )
        print(f"{now()} {label}: connected", flush=True)
        n = 0
        while True:
            n += 1
            conn.sendall(f"{now()}  line {n}\n".encode())
            print(f"{now()} {label}: sent line {n}", flush=True)
            time.sleep(1)
    except OSError as err:
        print(f"{now()} {label}: sending failed: {err}", flush=True)
    finally:
        conn.close()


def main() -> int:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    server = socket.create_server(("", port), reuse_port=False)
    print(f"{now()} listening on port {port}", flush=True)
    try:
        while True:
            conn, peer = server.accept()
            threading.Thread(target=serve, args=(conn, peer), daemon=True).start()
    except KeyboardInterrupt:
        return 0
    finally:
        server.close()


if __name__ == "__main__":
    sys.exit(main())

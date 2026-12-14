"""The lab's out-of-band listener, as it runs inside its own container.

A blind SSRF, a blind XXE or an injection whose only observable effect is an
outbound request cannot be proved without something on the network that
records the callback. Burp Collaborator does this for public targets; a
private lab needs its own, because the lab network reaches nothing outside.

This file is mounted read-only into a stock python image on the lab network
and runs with the standard library alone -- nothing to build, nothing to pull
from an index. It listens for:

- HTTP on 80 and 8080, logging every request whatever the path;
- DNS on 53 (optional, used only when the operator points the app's resolver
  here), logging names under the lab suffix and answering them with its own
  address; everything else is passed to Docker's resolver so the app's own
  name resolution keeps working.

Hits are appended as JSON lines to /hits/hits.jsonl, which the server reads
from the host, and are served on 9001 so the agents can read their own
callbacks from inside the network. Requests to 9001 are not logged, or
reading the log would fill it.
"""

# ruff: noqa: N815, T201, PTH103, PTH105, PTH120, PTH110, PTH123, PTH202 - a standalone script in a container:
# it logs to stdout for `docker logs`, and os.path keeps it dependency-free and small.
from __future__ import annotations

import json
import os
import socket
import socketserver
import struct
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


HITS = os.environ.get("OOB_HITS", "/hits/hits.jsonl")
SUFFIX = os.environ.get("OOB_SUFFIX", "lab").lstrip(".").lower()
UPSTREAM = os.environ.get("OOB_UPSTREAM", "127.0.0.11")
MAX_BODY = 4096
MAX_HITS_BYTES = 4 << 20
_lock = threading.Lock()


def record(kind: str, **fields: object) -> None:
    entry = {"at": datetime.now(UTC).isoformat(timespec="seconds"), "kind": kind, **fields}
    line = json.dumps(entry, default=str)[: MAX_BODY * 2]
    with _lock:
        try:
            if os.path.exists(HITS) and os.path.getsize(HITS) > MAX_HITS_BYTES:
                os.replace(HITS, HITS + ".1")
            with open(HITS, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError as exc:
            print(f"oob: could not write a hit: {exc}", file=sys.stderr, flush=True)
    print(f"oob {kind}: {line}", flush=True)


class Catcher(BaseHTTPRequestHandler):
    """Answers anything, records everything."""

    protocol_version = "HTTP/1.1"
    server_version = "oob"

    def log_message(self, *_args: object) -> None:  # the record() call is the log
        return

    def _handle(self) -> None:
        length = 0
        with_length = self.headers.get("Content-Length")
        if with_length and with_length.isdigit():
            length = min(int(with_length), MAX_BODY)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        record(
            "http",
            method=self.command,
            path=self.path,
            host=self.headers.get("Host", ""),
            source=self.client_address[0],
            user_agent=self.headers.get("User-Agent", ""),
            body=body,
        )
        payload = b'{"oob":"recorded"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = do_PATCH = do_OPTIONS = _handle


class Reader(BaseHTTPRequestHandler):
    """Serves the log back, so agents can read their own callbacks."""

    protocol_version = "HTTP/1.1"
    server_version = "oob-reader"

    def log_message(self, *_args: object) -> None:
        return

    def do_GET(self) -> None:

        try:
            with open(HITS, encoding="utf-8") as handle:
                body = handle.read().encode("utf-8")
        except OSError:
            body = b""
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _name_of(query: bytes) -> tuple[str, int]:
    """The queried name and where it ends, from a DNS question section."""
    labels, at = [], 12
    while at < len(query):
        size = query[at]
        if size == 0:
            at += 1
            break
        if size & 0xC0:  # a pointer has no place in a question
            raise ValueError("compressed question")
        labels.append(query[at + 1 : at + 1 + size].decode("ascii", "replace"))
        at += 1 + size
    return ".".join(labels), at


class Dns(socketserver.BaseRequestHandler):
    """Answers names under the lab suffix; passes everything else upstream."""

    def handle(self) -> None:
        query, sock = self.request[0], self.request[1]
        try:
            name, end = _name_of(query)
        except (ValueError, IndexError):
            return
        if not name.lower().endswith("." + SUFFIX) and name.lower() != SUFFIX:
            sock.sendto(self._upstream(query), self.client_address)
            return
        record("dns", name=name, source=self.client_address[0])
        own = socket.gethostbyname(socket.gethostname())
        answer = bytearray(query[:2])
        answer += struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
        answer += query[12:end] + query[end : end + 4]
        answer += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4)
        answer += socket.inet_aton(own)
        sock.sendto(bytes(answer), self.client_address)

    @staticmethod
    def _upstream(query: bytes) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as out:
            out.settimeout(3)
            out.sendto(query, (UPSTREAM, 53))
            try:
                return out.recv(4096)
            except OSError:
                return query[:2] + b"\x81\x82" + query[4:12]


def serve(port: int, handler: type[BaseHTTPRequestHandler]) -> None:
    ThreadingHTTPServer(("0.0.0.0", port), handler).serve_forever()


def main() -> None:
    os.makedirs(os.path.dirname(HITS) or ".", exist_ok=True)
    for port, handler in ((80, Catcher), (8080, Catcher), (9001, Reader)):
        threading.Thread(target=serve, args=(port, handler), daemon=True).start()
    try:
        socketserver.ThreadingUDPServer(("0.0.0.0", 53), Dns).serve_forever()
    except PermissionError:
        print("oob: no permission for port 53; HTTP only", file=sys.stderr, flush=True)
        threading.Event().wait()


if __name__ == "__main__":
    main()

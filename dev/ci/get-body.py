#!/usr/bin/env python3
"""A GET that carries a body, then a second GET on the same connection, sent
together. Each must get its own answer, quickly, and the body must never be
answered as a request of its own (it is one: a GET for /get-body-smuggled,
which would come back as a 404). Once with Content-Length, once chunked.

    get-body.py <host:port> <Host field> [--tls] [--forwarded]

SITE_SOURCE, as for site.py, is the loopback address to connect from: one
that is not the trusted front end's, since a request whose only hops are
trusted has no client and is refused.

Exits non-zero, saying why, when anything is off.
"""
import os
import re
import socket
import ssl
import sys
import time

WAIT = 5.0


def answers(addr, use_tls, host, payload):
    name, port = addr.rsplit(":", 1)
    source = os.environ.get("SITE_SOURCE")
    s = socket.create_connection((name, int(port)), timeout=WAIT, source_address=(source, 0) if source else None)
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname=host)
    s.sendall(payload)
    got = b""
    t0 = time.monotonic()
    try:
        while time.monotonic() - t0 < WAIT:
            b = s.recv(65536)
            if not b:
                break
            got += b
            if len(statuses(got)) >= 2 and complete(got):
                break
    except (socket.timeout, TimeoutError):
        pass
    finally:
        s.close()
    return statuses(got), time.monotonic() - t0, got


def statuses(got):
    return [int(m) for m in re.findall(rb"HTTP/1\.[01] (\d{3})", got)]


def complete(got):
    # The second answer's head is in and, if it names a length, all of it.
    heads = [m.start() for m in re.finditer(rb"HTTP/1\.[01] \d{3}", got)]
    tail = got[heads[-1]:]
    end = tail.find(b"\r\n\r\n")
    if end < 0:
        return False
    m = re.search(rb"(?im)^content-length:\s*(\d+)", tail[:end])
    return m is None or len(tail) >= end + 4 + int(m.group(1))


def main():
    addr, host = sys.argv[1], sys.argv[2]
    use_tls = "--tls" in sys.argv
    extra = "X-Forwarded-For: 192.0.2.9\r\nX-Forwarded-Proto: https\r\n" if "--forwarded" in sys.argv else ""
    inner = f"GET /get-body-smuggled HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n".encode()
    second = f"GET /health HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n".encode()
    head = f"GET /health HTTP/1.1\r\nHost: {host}\r\n{extra}Content-Type: text/plain\r\n"
    cases = {
        "Content-Length": (head + f"Content-Length: {len(inner)}\r\n\r\n").encode() + inner,
        "chunked": (head + "Transfer-Encoding: chunked\r\n\r\n").encode()
        + f"{len(inner):x}\r\n".encode() + inner + b"\r\n0\r\n\r\n",
    }
    failed = False
    for name, first in cases.items():
        got, took, raw = answers(addr, use_tls, host, first + second)
        ok = len(got) == 2 and all(c < 500 for c in got) and 404 not in got and took < WAIT
        print(f"{'ok' if ok else 'FAILED'}: GET with a {name} body, then GET: {got} in {took:.2f}s")
        if not ok:
            failed = True
            print(raw[:400].decode(errors="replace"))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

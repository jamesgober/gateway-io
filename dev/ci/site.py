#!/usr/bin/env python3
"""A small client for the deploy rehearsal: reads a page, signs in, opens the
chat socket. Standard library only.

    site.py TARGET get PATH [--jar FILE] [--source ADDR] [--header 'Name: value']
        prints the status
    site.py TARGET sign-in EMAIL --jar FILE
        the password from SITE_PASSWORD; exit 0 once signed in
    site.py TARGET ws PATH --jar FILE
        exit 0 once the socket opens and the first frame arrives
    site.py TARGET save-page SLUG TITLE BODY --jar FILE
        saves a page through the editor, signed in; exit 0 on 303

TARGET is https://HOST (127.0.0.1:443, the certificate not checked),
http://HOST[:PORT] (127.0.0.1), or unix:PATH@HOST (a Unix socket). The jar is
a JSON file of cookies, read and written back.
"""
import base64
import json
import os
import socket
import ssl
import sys
import urllib.parse


def connect(target, source=None):
    if target.startswith("unix:"):
        path, host = target[5:].rsplit("@", 1)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(15)
        s.connect(path)
        return s, host, "https"
    scheme, rest = target.split("://", 1)
    host, _, port = rest.partition(":")
    port = int(port) if port else (443 if scheme == "https" else 80)
    # A real front end always names a client, never loopback (wasp refuses
    # a request whose only hops are trusted ones), so a run can set
    # SITE_SOURCE to connect from another loopback address by default.
    source = source or os.environ.get("SITE_SOURCE")
    bind = (source, 0) if source else None
    s = socket.create_connection(("127.0.0.1", port), timeout=15, source_address=bind)
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname=host)
    return s, host, scheme


def load(jar):
    if jar and os.path.exists(jar):
        with open(jar) as f:
            return json.load(f)
    return {}


def save(jar, cookies):
    if jar:
        with open(jar, "w") as f:
            json.dump(cookies, f)


def dechunk(body):
    out = b""
    while body:
        line, _, body = body.partition(b"\r\n")
        size = int(line.split(b";")[0] or b"0", 16)
        if size == 0:
            break
        out += body[:size]
        body = body[size + 2:]
    return out


def request(target, method, path, jar=None, form=None, source=None, extra=()):
    s, host, scheme = connect(target, source)
    cookies = load(jar)
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", "User-Agent: rehearsal", "Connection: close"]
    if cookies:
        lines.append("Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items()))
    body = b""
    if form is not None:
        body = urllib.parse.urlencode(form).encode()
        lines += [
            "Content-Type: application/x-www-form-urlencoded",
            f"Content-Length: {len(body)}",
            f"Origin: {os.environ.get('SITE_SCHEME', scheme)}://{host}",
            "Sec-Fetch-Site: same-origin",
        ]
    lines += list(extra)
    s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
    data = b""
    while True:
        try:
            chunk = s.recv(65536)
        except (socket.timeout, ssl.SSLError):
            break
        if not chunk:
            break
        data += chunk
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    head = head.decode("latin-1").split("\r\n")
    status = int(head[0].split(" ")[1])
    headers = [tuple(x.strip() for x in h.split(":", 1)) for h in head[1:] if ":" in h]
    if any(k.lower() == "transfer-encoding" and "chunked" in v.lower() for k, v in headers):
        body = dechunk(body)
    for k, v in headers:
        if k.lower() == "set-cookie":
            name, _, value = v.split(";", 1)[0].partition("=")
            if value:
                cookies[name] = value
            else:
                cookies.pop(name, None)
    save(jar, cookies)
    return status, headers, body.decode("utf-8", "replace")


def csrf(body):
    key = 'name="csrf_token" value="'
    at = body.find(key)
    if at < 0:
        return None
    rest = body[at + len(key):]
    return rest[: rest.find('"')]


def sign_in(target, email, jar, extra=()):
    password = os.environ["SITE_PASSWORD"]
    request(target, "GET", "/sign-in", jar, extra=extra)
    status, _, page = request(target, "GET", "/sign-in", jar, extra=extra)
    token = csrf(page)
    if not token:
        sys.exit(f"no sign-in form ({status})")
    status, _, _ = request(
        target, "POST", "/sign-in", jar, {"email": email, "password": password, "csrf_token": token},
        extra=extra,
    )
    if status != 303 or "__Host-nex" not in load(jar):
        sys.exit(f"sign-in answered {status}")
    print("signed in")


def save_page(target, slug, title, body, jar, extra=()):
    status, _, page = request(target, "GET", "/admin/edit/" + slug, jar, extra=extra)
    token = csrf(page)
    if not token:
        sys.exit(f"no editor for {slug} ({status})")
    form = {"csrf_token": token, "kind": "page", "slug": slug, "was": slug, "title": title,
            "summary": "", "date": "", "body": body}
    status, _, _ = request(target, "POST", "/admin/save", jar, form, extra=extra)
    if status != 303:
        sys.exit(f"save answered {status}")
    print("saved")


def read_exact(s, n, buf):
    while len(buf) < n:
        chunk = s.recv(65536)
        if not chunk:
            raise OSError("closed")
        buf += chunk
    return buf[:n], buf[n:]


def ws(target, path, jar, extra=()):
    s, host, scheme = connect(target)
    cookies = load(jar)
    key = base64.b64encode(os.urandom(16)).decode()
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
        f"Origin: {os.environ.get('SITE_SCHEME', scheme)}://{host}",
        "Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items()),
    ] + list(extra)
    s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            sys.exit("the socket closed before an answer")
        buf += chunk
    head, _, buf = buf.partition(b"\r\n\r\n")
    status = head.split(b"\r\n")[0].decode()
    if " 101 " not in status + " ":
        sys.exit(f"no upgrade: {status}")
    (b0, b1), buf = read_exact(s, 2, buf)
    n = b1 & 0x7F
    if n == 126:
        raw, buf = read_exact(s, 2, buf)
        n = int.from_bytes(raw, "big")
    elif n == 127:
        raw, buf = read_exact(s, 8, buf)
        n = int.from_bytes(raw, "big")
    payload, buf = read_exact(s, n, buf)
    text = payload.decode("utf-8", "replace")
    # A close frame, masked as a client's must be: code 1000.
    mask = os.urandom(4)
    code = (1000).to_bytes(2, "big")
    s.sendall(bytes([0x88, 0x82]) + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(code)))
    s.close()
    print(text[:120])
    if b0 & 0x0F != 1 or '"op"' not in text:
        sys.exit("the first frame was not the socket's hello")


def main():
    args = sys.argv[1:]
    target, command, rest = args[0], args[1], args[2:]
    opts = {"--jar": None, "--source": None}
    extra = []
    positional = []
    i = 0
    while i < len(rest):
        if rest[i] == "--header":
            extra.append(rest[i + 1])
            i += 2
        elif rest[i] in opts:
            opts[rest[i]] = rest[i + 1]
            i += 2
        else:
            positional.append(rest[i])
            i += 1
    if command == "get":
        status, _, _ = request(target, "GET", positional[0], opts["--jar"], None, opts["--source"], extra)
        print(status)
    elif command == "sign-in":
        sign_in(target, positional[0], opts["--jar"], extra)
    elif command == "ws":
        ws(target, positional[0], opts["--jar"], extra)
    elif command == "save-page":
        save_page(target, positional[0], positional[1], positional[2], opts["--jar"], extra)
    else:
        sys.exit(f"unknown command {command}")


if __name__ == "__main__":
    main()

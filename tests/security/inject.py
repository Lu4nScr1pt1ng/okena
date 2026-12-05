#!/usr/bin/env python3
"""Injection through what okena writes from a request, on one engine
(argument): values a client controls (a query parameter, the path, the
target, a cookie, a field) carrying CR, LF, NUL, other control bytes,
quotes, backslashes and bytes past ASCII, percent-encoded where the request
line takes no raw byte, copied by `header set` towards the backend, by
`response header set` towards the client, into a redirect's Location and
into the JSON access log.

The oracles: the backend's head and the client's head parse strictly (no
line but the ones okena meant, no field named after the payload); every
access log line is valid JSON with no raw control byte; okena stays up."""
import json
import pathlib
import socket
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # (python -I leaves it out)
import lib  # noqa: E402
from lib import check  # noqa: E402

lib.SLOT = 4
BACK = lib.base_port(4)
FRONT = BACK + 1
TOKEN = b"injected"

CONF = f"""
http 127.0.0.1:{FRONT} {{
    access_log {{alog}}
    route /h/* {{
        header set x-q "${{query.a}}"
        header set x-p "${{path}}"
        header set x-t "${{target}}"
        header set x-c "${{cookie.c}}"
        header set x-f "${{header.x-src}}"
        header set x-h "${{host}}"
        response header set x-rq "${{query.a}}"
        response header set x-rt "${{target}}"
        response header set x-rp "${{path}}"
        to 127.0.0.1:{BACK}
    }}
    route /r/* {{ redirect 302 https://example.test{{path}} }}
    route /self/* {{ respond 200 "x" ; response header set x-s "${{query.a}}" }}
}}
"""

heads = []
lock = threading.Lock()


def backend(sock):
    sock.settimeout(10)
    data = b""
    while True:
        while b"\r\n\r\n" not in data:
            x = sock.recv(65536)
            if not x:
                return
            data += x
        head, data = data.split(b"\r\n\r\n", 1)
        with lock:
            heads.append(head)
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


def head_problems(head, who):
    """what is wrong with a head, parsed strictly: [] when nothing"""
    out = []
    lines = head.split(b"\r\n")
    for l in lines[1:]:
        if b":" not in l or l[:1] in (b" ", b"\t"):
            out.append(f"{who}: a line that is not a field: {l[:80]!r}")
            continue
        name, value = l.split(b":", 1)
        if TOKEN in name.lower():
            out.append(f"{who}: a field named by the client: {l[:80]!r}")
        if any(c in value for c in (b"\r", b"\n", b"\x00")) or any(b < 0x20 and b != 9 for b in value):
            out.append(f"{who}: a control byte in {name[:30]!r}: {value[:80]!r}")
    return out


def exchange(raw):
    """the client's view: its head (b"" when none came), or None on a reset"""
    s = socket.create_connection(("127.0.0.1", FRONT), timeout=5)
    try:
        s.sendall(raw)
        data = b""
        while b"\r\n\r\n" not in data:
            x = s.recv(65536)
            if not x:
                break
            data += x
        return data.split(b"\r\n\r\n", 1)[0]
    except ConnectionResetError:
        return None
    finally:
        s.close()


# percent-encoded where the request line takes no raw byte
PCT = {
    "CRLF": "%0d%0ax-" + TOKEN.decode() + ":%201",
    "LF": "%0ax-" + TOKEN.decode() + ":%201",
    "CR": "%0dx-" + TOKEN.decode() + ":%201",
    "NUL": "%00x",
    "a control byte": "%01%1b[31m",
    "quote and backslash": "%22%5c%22%7d,%22x%22:%22",
    "bytes past ASCII": "%ff%fe%c3%a9",
    "a doubled encoding": "%250d%250a" + TOKEN.decode(),
}
# raw in a field value (HTTP/1.1 takes these there)
RAW = {
    "quote and backslash": b'"\\"},"x":"',
    "bytes past ASCII": b"\xff\xfe\xc3\xa9",
    "a tab": b"a\tb",
}


def main():
    lib.serve(BACK, backend)
    o = lib.Okena(CONF)
    alog = o.dir / "access.log"
    o.conf.write_text(o.conf.read_text().replace("{alog}", str(alog)))
    with o:
        base = o.settled()
        n_req = 0
        for what, enc in PCT.items():
            for path in (f"/h/x?a={enc}", f"/h/{enc}", f"/r/{enc}", f"/self/x?a={enc}"):
                raw = f"GET {path} HTTP/1.1\r\nHost: a.test\r\nCookie: c={enc}\r\nX-Src: {enc}\r\n\r\n".encode()
                with lock:
                    n0 = len(heads)
                resp = exchange(raw)
                n_req += 1
                time.sleep(0.02)
                with lock:
                    got = heads[n0:]
                status = resp.split(b" ")[1].decode() if resp else str(resp)
                probs = head_problems(resp or b"", "client") + sum((head_problems(h, "backend") for h in got), [])
                check(f"{what} in {path.split('?')[0].split('/')[1]}: okena {status}, heads clean", not probs, probs[:2])
        for what, val in RAW.items():
            raw = b"GET /h/x HTTP/1.1\r\nHost: a.test\r\nCookie: c=" + val + b"\r\nX-Src: " + val + b"\r\n\r\n"
            with lock:
                n0 = len(heads)
            resp = exchange(raw)
            n_req += 1
            time.sleep(0.02)
            with lock:
                got = heads[n0:]
            probs = head_problems(resp or b"", "client") + sum((head_problems(h, "backend") for h in got), [])
            check(f"{what}, raw in a field: heads clean", not probs, probs[:2])
        # a Host okena would echo
        resp = exchange(b"GET /h/x HTTP/1.1\r\nHost: a.test%0d%0ax-" + TOKEN + b": 1\r\n\r\n")
        check("a Host with an encoded line break: refused or clean", not head_problems(resp or b"", "client"))
        check("okena alive", o.alive(), o.logged()[-1500:])
        # the access log: one valid JSON object a line, no raw control byte
        time.sleep(1.5)                     # (lines go out once a tick at the latest)
        text = alog.read_bytes() if alog.exists() else b""
        lines = [l for l in text.split(b"\n") if l.strip()]
        bad = []
        for l in lines:
            if any(b < 0x20 for b in l):
                bad.append(("control byte", l[:120]))
                continue
            try:
                json.loads(l)
            except ValueError as e:
                bad.append((str(e), l[:120]))
        check(f"access log: {len(lines)} lines, each valid JSON", lines and not bad, bad[:2])
        o.back_to(base, "the injections")
        check("no worker died", "died" not in o.logged() and "killed" not in o.logged(), o.logged()[-1500:])
    lib.done("inject " + lib.engine_arg())


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Cache poisoning through what is not in the key, on one engine (argument).

An attacker's request carries something the cache key does not hold but the
backend reads (a forwarding field, a URL override, a method override, a body
on a GET, an absolute target naming another host, a Host with a port or in
another case) and the backend reflects it in a cacheable answer. Then a
plain request for the same URL: it must not get the attacker's input, from
the cache or otherwise. The backend here reflects every field and the body
it got, as careless applications do."""
import pathlib
import socket
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # (python -I leaves it out)
import lib  # noqa: E402
from lib import check  # noqa: E402

lib.SLOT = 5
BACK = lib.base_port(5)
FRONT = BACK + 1
TRUSTED = BACK + 2
EVIL = b"evil-c4che"

CONF = f"""
http 127.0.0.1:{FRONT} {{
    route /p/* {{
        cache 60s
        to 127.0.0.1:{BACK}
    }}
}}
http 127.0.0.1:{TRUSTED} {{
    trusted_proxies 127.0.0.0/8
    route /* {{ to 127.0.0.1:{BACK} }}
}}
"""

hits = {}
lock = threading.Lock()


def reflector(sock):
    """answers 200, cacheable, with every field and the body it got"""
    sock.settimeout(10)
    data = b""
    while True:
        head, data = lib.read_head(sock, data)
        if head is None:
            return
        line, h = lib.headers(head)
        n = int(h.get("content-length", 0))
        while len(data) < n:
            x = sock.recv(65536)
            if not x:
                return
            data += x
        body, data = data[:n], data[n:]
        path = line.split(" ")[1]
        with lock:
            hits[path.split("?")[0]] = hits.get(path.split("?")[0], 0) + 1
        out = head + b"\n--body--\n" + body
        sock.sendall(b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Type: text/plain\r\n"
                     b"Content-Length: %d\r\n\r\n%s" % (len(out), out))


def get(raw):
    s = socket.create_connection(("127.0.0.1", FRONT), timeout=5)
    try:
        s.sendall(raw)
        head, rest = lib.read_head(s)
        if head is None:
            return 0, b"", b""
        line, h = lib.headers(head)
        n = int(h.get("content-length", 0))
        while len(rest) < n:
            x = s.recv(65536)
            if not x:
                break
            rest += x
        return int(line.split(" ")[1]), head, rest
    finally:
        s.close()


def plain(path):
    return get(f"GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n".encode())


POISON_FIELDS = ["X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Scheme", "X-Forwarded-Port",
                 "X-Forwarded-Server", "X-Forwarded-Prefix", "X-Forwarded-For", "Forwarded", "X-Host",
                 "X-Original-URL", "X-Rewrite-URL", "X-HTTP-Method-Override", "X-Method-Override",
                 "X-Real-IP", "True-Client-IP", "CF-Connecting-IP", "X-Original-Host"]


def main():
    lib.serve(BACK, reflector)
    with lib.Okena(CONF) as o:
        base = o.settled()
        # the cache works at all, or none of the rest means anything
        plain("/p/warm")
        st, head, body = plain("/p/warm")
        check("a plain answer is a hit the second time", st == 200 and hits.get("/p/warm") == 1, (st, hits))
        for f in POISON_FIELDS:
            path = f"/p/{f.lower()}"
            get(f"GET {path} HTTP/1.1\r\nHost: a.test\r\n{f}: {EVIL.decode()}\r\n\r\n".encode())
            st, _, body = plain(path)
            check(f"{f}: the next client gets none of it", EVIL not in body, body[:200])
        # a body on a GET
        get(b"GET /p/fat HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\n" + EVIL)
        st, _, body = plain("/p/fat")
        check("a GET with a body: the next client gets none of it", EVIL not in body, body[:200])
        # an absolute target naming another host than Host
        get(b"GET http://" + EVIL + b".test/p/abs HTTP/1.1\r\nHost: a.test\r\n\r\n")
        st, _, body = plain("/p/abs")
        check("an absolute target with another host: none of it for the next client", EVIL not in body, body[:200])
        # Host spelled otherwise: its own entry, or the same answer, never one
        # made for another name
        get(b"GET /p/hostport HTTP/1.1\r\nHost: " + EVIL + b".test:80\r\n\r\n")
        st, _, body = plain("/p/hostport")
        check("a Host of another name with a port: not served to a.test", EVIL not in body, body[:200])
        get(b"GET /p/hostcase HTTP/1.1\r\nHost: A.TEST\r\nX-Forwarded-Host: " + EVIL + b"\r\n\r\n")
        st, _, body = plain("/p/hostcase")
        check("Host in upper case with a forwarding field: none of it", EVIL not in body, body[:200])
        # a fragment, encodings of the path: one entry each, or refused
        for target in (b"/p/frag#" + EVIL, b"/p/%65vil", b"/p/enc?x=" + EVIL):
            get(b"GET " + target + b" HTTP/1.1\r\nHost: a.test\r\n\r\n")
        st, _, body = plain("/p/frag")
        check("a fragment in the target: not a way into /p/frag's entry", EVIL not in body, body[:200])
        st, _, body = plain("/p/enc")
        check("a query is in the key: /p/enc without it gets none of it", EVIL not in body, body[:200])
        # from a trusted proxy the forwarding family still goes through
        s = socket.create_connection(("127.0.0.1", TRUSTED), timeout=5)
        s.sendall(b"GET /t HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-Prefix: /app\r\nX-Forwarded-Port: 8443\r\n"
                  b"X-Host: b.test\r\nConnection: close\r\n\r\n")
        got = b""
        while True:
            x = s.recv(65536)
            if not x:
                break
            got += x
        s.close()
        check("from a trusted proxy: X-Forwarded-Prefix, -Port and X-Host still reach the backend",
              b"X-Forwarded-Prefix: /app" in got and b"X-Forwarded-Port: 8443" in got and b"X-Host: b.test" in got, got[:300])
        check("okena alive", o.alive(), o.logged()[-1500:])
        o.back_to(base, "the poisoning tries")
    lib.done("cachepoison " + lib.engine_arg())


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""`match` conditions of phase 18, on one engine (argument): ! negates any
condition (a header absent, a method other than, a client outside a range);
tls.sni= picks by the name the TLS client asked for (HTTP/1.1 and HTTP/2);
jwt.CLAIM= by a bearer token's claim, as `require` reads one (a scope's
words, an array's elements, a number), the variant's `auth jwt` refusing a
token that is not genuine before it goes anywhere; the checker refuses a
jwt.CLAIM= on a route without `auth jwt` and a ! alone."""
import base64
import hashlib
import hmac
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

import http.server

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 18200 + os.getpid() % 40 * 10 + (5 if ENGINE == "epoll" else 0)
A, B, L, S = BASE, BASE + 1, BASE + 2, BASE + 3
SECRET = b"phase-18-match-secret-32-bytes!!"
fails = 0


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {detail}"), flush=True)
    fails += 0 if ok else 1


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def token(claims, key=SECRET):
    h = b64(json.dumps({"alg": "HS256", "kid": "k1", "typ": "JWT"}).encode())
    c = dict({"exp": int(time.time()) + 600, "sub": "u1"}, **claims)
    p = b64(json.dumps(c).encode())
    s = b64(hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{s}"


def backend(port, name):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            b = name.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        do_POST = do_GET

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()


def get(path, extra="", method="GET", port=None):
    c = socket.create_connection(("127.0.0.1", port or L), timeout=5)
    body = "Content-Length: 0\r\n" if method == "POST" else ""
    c.sendall(f"{method} {path} HTTP/1.1\r\nHost: m.test\r\n{extra}{body}Connection: close\r\n\r\n".encode())
    r = b""
    try:
        while (d := c.recv(65536)):
            r += d
    except OSError:
        pass
    c.close()
    head, _, b = r.partition(b"\r\n\r\n")
    return int(head[9:12] or 0), b.decode(errors="replace")


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-matchx-"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", tmp / "k.pem", "-out", tmp / "c.pem", "-subj", "/CN=a.test",
                    "-addext", "subjectAltName=DNS:a.test,DNS:b.test", "-days", "2"], check=True, capture_output=True)
    (tmp / "jwks.json").write_text(json.dumps({"keys": [{"kty": "oct", "kid": "k1", "alg": "HS256", "k": b64(SECRET)}]}))
    backend(A, "A")
    backend(B, "B")
    text = f"""okena {{ overload off; workers 1; io_engine {ENGINE}; drain delay=0s timeout=1s }}
pool a {{ server 127.0.0.1:{A} }}
pool b {{ server 127.0.0.1:{B} }}
http 127.0.0.1:{L} {{
    route /neg/* {{
        match !header:x-key {{ respond 401 "no key" }}
        match !method=GET,HEAD {{ respond 405 "read only" }}
        to pool a
    }}
    route /ip/* {{
        match !client.ip=10.0.0.0/8 {{ to pool b }}
        to pool a
    }}
    route /val/* {{
        match !header:x-tier=gold {{ to pool b }}
        to pool a
    }}
    route /jwt/* {{
        auth jwt {{ jwks {tmp}/jwks.json }}
        match jwt.scope=admin {{ to pool b }}
        match jwt.groups=ops,dev {{ respond 200 "ops" }}
        match jwt.level=3 {{ respond 200 "three" }}
        match !jwt.plan=pro {{ respond 200 "free" }}
        to pool a
    }}
}}
http 127.0.0.1:{S} {{
    http2 on
    tls {{ cert {tmp}/c.pem; key {tmp}/k.pem }}
    route /* {{
        match tls.sni=b.test {{ to pool b }}
        to pool a
    }}
}}
"""
    conf = tmp / "okena.conf"
    conf.write_text(text)
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(tmp / "log", "w"))
    try:
        for port in (L, S):
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    time.sleep(0.05)
        check("!header:x-key: without it, the block", get("/neg/x") == (401, "no key"), str(get("/neg/x")))
        check("  with it, the route", get("/neg/x", "X-Key: 1\r\n") == (200, "A"), str(get("/neg/x", "X-Key: 1\r\n")))
        check("!method=GET,HEAD: a POST, the block", get("/neg/x", "X-Key: 1\r\n", "POST") == (405, "read only"))
        r = get("/neg/x", "X-Key: 1\r\n", "HEAD")
        check("  a HEAD is one of the list: on to the backend", r[0] not in (0, 405), str(r))
        check("!client.ip=10.0.0.0/8: 127.0.0.1 is outside", get("/ip/x") == (200, "B"), str(get("/ip/x")))
        check("!header:x-tier=gold: another value, or none", get("/val/x", "X-Tier: silver\r\n")[1] == "B"
              and get("/val/x")[1] == "B" and get("/val/x", "X-Tier: gold\r\n")[1] == "A")
        bearer = lambda c, **k: f"Authorization: Bearer {token(c, **k)}\r\n"
        check("jwt.scope=admin: one of the scope's words", get("/jwt/x", bearer({"scope": "read admin", "plan": "pro"})) == (200, "B"))
        check("jwt.groups=ops,dev: an element of the array", get("/jwt/x", bearer({"groups": ["x", "dev"], "plan": "pro"})) == (200, "ops"))
        check("jwt.level=3: a number as written", get("/jwt/x", bearer({"level": 3, "plan": "pro"})) == (200, "three"))
        check("!jwt.plan=pro: a claim not there", get("/jwt/x", bearer({})) == (200, "free"))
        check("no claim matches: the route", get("/jwt/x", bearer({"scope": "read", "plan": "pro"})) == (200, "A"))
        r = get("/jwt/x", bearer({"scope": "admin", "plan": "pro"}, key=b"x" * 32))
        check("a forged token claiming admin: 401, not the admin's pool", r[0] == 401, str(r))
        r = get("/jwt/x", "Authorization: Bearer not.a.token\r\n")
        check("a token that is not one: 401", r[0] == 401, str(r))
        check("no token: 401", get("/jwt/x")[0] == 401)
        for sni, want in (("b.test", "B"), ("a.test", "A")):
            for v in ("--http1.1", "--http2"):
                r = subprocess.run(["curl", "-q", "-sk", v, "--resolve", f"{sni}:{S}:127.0.0.1", f"https://{sni}:{S}/x"],
                                   capture_output=True, text=True, timeout=10)
                check(f"tls.sni ({sni}, {v[2:]})", r.stdout == want, r.stdout)
        r = subprocess.run(["curl", "-q", "-sk", "-H", "Host: b.test", f"https://127.0.0.1:{S}/x"], capture_output=True, text=True, timeout=10)
        check("tls.sni: a Host of b.test without SNI is not b.test's", r.stdout == "A", r.stdout)
        for bad, why in (("match jwt.scope=admin {{ to pool b }}", "auth jwt"),
                         ("match ! {{ to pool b }}", "match needs"),
                         ("match jwt.scope=adm* {{ to pool b }}", "match needs")):
            c = tmp / "bad.conf"
            c.write_text(text.replace("match !client.ip=10.0.0.0/8 { to pool b }", bad.replace("{{", "{").replace("}}", "}"), 1))
            q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True, timeout=8)
            check(f"refused: {bad[:40]}", q.returncode not in (0, 124) and why in q.stderr, q.stderr[-300:])
    finally:
        p.terminate()
        p.wait()
        if fails:
            print((tmp / "log").read_text()[-2000:])
    sys.exit(1 if fails else 0)


main()

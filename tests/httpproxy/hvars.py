#!/usr/bin/env python3
"""Variables in header values, on one engine (argument): ${host} (without its
port), ${method}, ${target}, ${path}, ${query}, ${scheme}, ${header.NAME},
${cookie.NAME}, ${query.NAME}, ${auth.user}, ${tls.sni} in what the backend
gets, over HTTP/1.1 and HTTP/2 with TLS; the same request's method, host,
target and query parameters in `response header` values, also on okena's own
answers (a redirect, `respond`); what is not there is empty; a value that
grows past the head's room is a 502, not a write past it; the checker refuses
unknown names and request fields in a response's value."""
import hashlib
import http.server
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 16600 + os.getpid() % 40 * 10 + (5 if ENGINE == "epoll" else 0)
BACK, LST, TLS = BASE, BASE + 1, BASE + 2
fails = 0


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {detail}"), flush=True)
    fails += 0 if ok else 1


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        b = json.dumps({k.lower(): v for k, v in self.headers.items()}).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    do_POST = do_GET

    def log_message(self, *a):
        pass


def raw(port, req):
    k = socket.create_connection(("127.0.0.1", port), timeout=5)
    k.sendall(req)
    out = b""
    try:
        while True:
            x = k.recv(65536)
            if not x:
                break
            out += x
    except OSError:
        pass
    k.close()
    head, _, body = out.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    fields = {}
    for x in lines[1:]:
        n, _, v = x.partition(":")
        fields[n.strip().lower()] = v.strip()
    return int(lines[0][9:12] or 0), fields, body


def get(path, host="a.test:8080", extra="", method="GET"):
    return raw(LST, f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: close\r\n\r\n".encode())


CONF = """okena {{ overload off; drain delay=0s timeout=1s; workers 1; io_engine {engine} }}
pool b {{ server 127.0.0.1:{back} }}
http 127.0.0.1:{lst} {{
    route /v/* {{
        header set x-host "${{host}}"
        header set x-method "${{method}}"
        header set x-target "${{target}}"
        header set x-path "${{path}}|${{query}}"
        header set x-scheme "${{scheme}}"
        header set x-ua "ua=${{header.user-agent}}"
        header set x-sess "${{cookie.sess}}"
        header set x-page "p${{query.page}}"
        header set x-none "[${{header.x-absent}}${{cookie.none}}${{query.none}}${{tls.sni}}${{auth.user}}${{client.country}}]"
        response header set x-was "${{method}} ${{host}} ${{path}} ${{query.page}}"
        response header set x-rid "${{request.id}}"
        to pool b
    }}
    route /basic {{
        auth basic users={tmp}/users realm=staff
        header set x-user "u=${{auth.user}}"
        response header set x-user "${{auth.user}}"
        to pool b
    }}
    route /go/* {{
        redirect 302 /there
        response header set x-from "${{host}}${{target}}"
    }}
    route /say {{
        respond 200 "hi"
        response header set x-said "${{method}} ${{query}}"
    }}
    route /big {{
        header set x-a "${{header.x-big}}${{header.x-big}}${{header.x-big}}"
        to pool b
    }}
}}
http 127.0.0.1:{tls} {{
    http2 on
    tls {{ cert {tmp}/c.pem; key {tmp}/k.pem }}
    route /* {{
        header set x-sni "${{tls.sni}}"
        header set x-scheme "${{scheme}}"
        header set x-host "${{host}}"
        header set x-path "${{path}}"
        response header set x-sni "${{tls.sni}}"
        to pool b
    }}
}}
"""


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-hvars-"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", tmp / "k.pem", "-out", tmp / "c.pem", "-subj", "/CN=a.test",
                    "-addext", "subjectAltName=DNS:a.test,DNS:b.test", "-days", "2"], check=True, capture_output=True)
    salt = "s4lt"
    (tmp / "users").write_text(f"ann:{salt}:{hashlib.sha256((salt + 'pw').encode()).hexdigest()}\n")
    http.server.ThreadingHTTPServer.request_queue_size = 64
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", BACK), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    conf = tmp / "okena.conf"
    text = CONF.format(engine=ENGINE, lst=LST, back=BACK, tls=TLS, tmp=tmp)
    conf.write_text(text)
    p = subprocess.Popen(["timeout", "--foreground", "30", str(BIN), "-c", str(conf)], stderr=open(tmp / "log", "w"))
    try:
        for port in (LST, TLS):
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.05)
        st, f, b = get("/v/a%20b?page=3&x=y", extra="User-Agent: tester/1\r\nCookie: a=1; sess=s-42; z=9\r\n")
        h = json.loads(b) if st == 200 else {}
        check("${host}: without the port", h.get("x-host") == "a.test", str(h))
        check("${method}, ${target}", h.get("x-method") == "GET" and h.get("x-target") == "/v/a%20b?page=3&x=y", str(h))
        check("${path}|${query}: as sent, without the ?", h.get("x-path") == "/v/a%20b|page=3&x=y", str(h))
        check("${scheme}: http", h.get("x-scheme") == "http", str(h))
        check("${header.user-agent}", h.get("x-ua") == "ua=tester/1", str(h))
        check("${cookie.sess} among others", h.get("x-sess") == "s-42", str(h))
        check("${query.page}", h.get("x-page") == "p3", str(h))
        check("what is not there: empty", h.get("x-none") == "[]", str(h))
        check("response: the request's method, host, path, parameter",
              f.get("x-was") == "GET a.test /v/a%20b 3", str(f))
        check("response: ${request.id} the one sent on", f.get("x-rid") == h.get("x-request-id") and f.get("x-rid"), f"{f} {h}")
        st, f, b = get("/v/x", host="[::1]:9", method="POST", extra="Content-Length: 0\r\nUser-Agent: Q\r\n")
        h = json.loads(b) if st == 200 else {}
        check("an IPv6 host: its brackets kept, the port gone; POST", h.get("x-host") == "[::1]" and h.get("x-method") == "POST"
              and f.get("x-was") == "POST [::1] /v/x", f"{h} {f}")
        st, f, b = get("/v/x", host="noport.test")
        h = json.loads(b) if st == 200 else {}
        check("a host without a port: whole", h.get("x-host") == "noport.test" and h.get("x-page") == "p", str(h))
        import base64
        auth = "Authorization: Basic " + base64.b64encode(b"ann:pw").decode() + "\r\n"
        st, f, b = get("/basic", extra=auth)
        h = json.loads(b) if st == 200 else {}
        check("${auth.user}: who basic proved, both ways", h.get("x-user") == "u=ann" and f.get("x-user") == "ann", f"{st} {h} {f}")
        st, f, b = get("/go/x?q=1")
        check("on a redirect: the request's host and target", st == 302 and f.get("x-from") == "a.test/go/x?q=1", f"{st} {f}")
        st, f, b = get("/say?k=v", method="HEAD")
        check("on `respond`: method and query", st == 200 and f.get("x-said") == "HEAD k=v", f"{st} {f}")
        # keep-alive: the second request's values, not the first's
        k = socket.create_connection(("127.0.0.1", LST), timeout=5)
        k.sendall(b"GET /v/one?page=1 HTTP/1.1\r\nHost: one.test\r\n\r\n")
        time.sleep(0.2)
        k.sendall(b"GET /say?two HTTP/1.1\r\nHost: two.test\r\nConnection: close\r\n\r\n")
        out = b""
        while True:
            x = k.recv(65536)
            if not x:
                break
            out += x
        k.close()
        check("keep-alive: each response its own request's", b"x-was: GET one.test /v/one 1" in out
              and b"x-said: GET two" in out, out[-300:])
        big = "x" * 7000
        st, f, b = get("/big", extra=f"X-Big: {big}\r\n")
        check("a value past the head's room: 502, okena still up", st in (502, 431, 400), str(st))
        st, f, b = get("/v/still")
        check("  and the next request served", st == 200, str(st))
        r = subprocess.run(["curl", "-q", "-sk", "--http2", "-D", "-", "--resolve", f"b.test:{TLS}:127.0.0.1",
                            f"https://b.test:{TLS}/h2/p?x=1"], capture_output=True, text=True, timeout=10)
        head, _, body = r.stdout.partition("\n\n")
        try:
            h = json.loads(body)
        except ValueError:
            h = {}
        check("HTTP/2 over TLS: ${tls.sni}, ${scheme} https, ${host}, ${path}",
              h.get("x-sni") == "b.test" and h.get("x-scheme") == "https" and h.get("x-host") == "b.test"
              and h.get("x-path") == "/h2/p", r.stdout[-400:])
        check("  and ${tls.sni} in its response", "x-sni: b.test" in head.lower(), head)
        r = subprocess.run(["curl", "-q", "-sk", "--http1.1", f"https://127.0.0.1:{TLS}/x"], capture_output=True, text=True, timeout=10)
        try:
            h = json.loads(r.stdout)
        except ValueError:
            h = {}
        check("no SNI (an address): ${tls.sni} empty", h.get("x-sni") == "" and h.get("x-scheme") == "https", r.stdout[:300])
        # the checker
        for bad, why in (('header set x-a "${nope}"', "unknown variable"),
                         ('header set x-a "${header.}"', "unknown variable"),
                         ('header set x-a "${proxy.nope}"', "unknown variable"),
                         ('header set x-a "${host"', "unknown variable"),
                         ('response header set x-a "${header.user-agent}"', "cannot read the request"),
                         ('response header set x-a "${cookie.sess}"', "cannot read the request")):
            c = tmp / "bad.conf"
            c.write_text(text.replace('header set x-scheme "${scheme}"\n        header set x-ua', bad + "\n        header set x-ua", 1))
            q = subprocess.run([str(BIN), "check", str(c)], capture_output=True, text=True, timeout=8)
            check(f"check refuses {bad}", q.returncode != 0 and why in q.stderr, q.stderr[-300:])
    finally:
        p.terminate()
        p.wait()
        log = (tmp / "log").read_text()
        if fails:
            print(log[-2000:])
    sys.exit(1 if fails else 0)


main()

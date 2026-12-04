#!/usr/bin/env python3
"""Access logs of one's choosing, on one engine (argument): `fields=` adds
request and response fields, cookies, query parameters, the user, the
protocol, SNI and the cache's verdict to the JSON line (null for what is not
there, over HTTP/1.1 and HTTP/2); `format=combined` and `format=common` write
NCSA lines (escaped as Apache does, the client trusted_proxies say, "-" for
what is missing); the checker refuses a bad list, a format on otlp:// and
fields on a tcp listener."""
import base64
import hashlib
import http.server
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 17400 + os.getpid() % 40 * 10 + (5 if ENGINE == "epoll" else 0)
BACK, J, C, M, T = BASE, BASE + 1, BASE + 2, BASE + 3, BASE + 4
fails = 0


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {detail}"), flush=True)
    fails += 0 if ok else 1


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        b = b"hello"
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Content-Type", "text/x-test")
        self.send_header("Cache-Control", "max-age=60")
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def raw(port, data):
    c = socket.create_connection(("127.0.0.1", port), timeout=5)
    c.sendall(data)
    r = b""
    try:
        while (d := c.recv(4096)):
            r += d
    except OSError:
        pass
    c.close()
    return r


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-alogfmt-"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", tmp / "k.pem", "-out", tmp / "c.pem", "-subj", "/CN=log.test",
                    "-addext", "subjectAltName=DNS:log.test", "-days", "2"], check=True, capture_output=True)
    salt = "s4lt"
    (tmp / "users").write_text(f"ann:{salt}:{hashlib.sha256((salt + 'pw').encode()).hexdigest()}\n")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", BACK), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    jlog, clog, mlog = tmp / "j.log", tmp / "c.log", tmp / "m.log"
    fields = "header:x-user,response_header:content-type,cookie:sess,query:page,user,protocol,sni,cache,header:x-absent"
    text = f"""okena {{ overload off; workers 1; io_engine {ENGINE}; drain delay=0s timeout=1s }}
http 127.0.0.1:{J} {{
    http2 on
    tls {{ cert {tmp}/c.pem; key {tmp}/k.pem }}
    access_log {jlog} fields={fields}
    route /cached {{ cache 1m; to 127.0.0.1:{BACK} }}
    route /* {{ to 127.0.0.1:{BACK} }}
}}
http 127.0.0.1:{C} {{
    trusted_proxies 127.0.0.0/8
    access_log {clog} format=combined
    route /basic {{ auth basic users={tmp}/users realm=x; to 127.0.0.1:{BACK} }}
    route /self {{ respond 204 }}
    route /* {{ to 127.0.0.1:{BACK} }}
}}
http 127.0.0.1:{M} {{
    access_log {mlog} format=common
    route /* {{ to 127.0.0.1:{BACK} }}
}}
"""
    conf = tmp / "okena.conf"
    conf.write_text(text)
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(tmp / "log", "w"))

    def lines(path, pred, n=1, wait=3.0):
        end = time.time() + wait
        while True:
            got = []
            if path.exists():
                for x in path.read_text().splitlines():
                    if pred(x):
                        got.append(x)
            if len(got) >= n or time.time() > end:
                return got
            time.sleep(0.05)

    def jline(target):
        got = lines(jlog, lambda x: f'"target":"{target}"' in x)
        try:
            return json.loads(got[0])
        except (IndexError, ValueError):
            return {}
    try:
        for port in (J, C, M):
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    time.sleep(0.05)
        r = subprocess.run(["curl", "-q", "-sk", "--http1.1", "--resolve", f"log.test:{J}:127.0.0.1",
                            "-H", "X-User: u-7", "-b", "a=1; sess=s\"9", f"https://log.test:{J}/a?x=1&page=4"],
                           capture_output=True, text=True, timeout=10)
        j = jline("/a?x=1&page=4")
        check("fields: a request field, the backend's content-type, a cookie (escaped), a parameter",
              j.get("header.x-user") == "u-7" and j.get("response_header.content-type") == "text/x-test"
              and j.get("cookie.sess") == 's"9' and j.get("query.page") == "4", str(j))
        check("  protocol, sni; user, cache, an absent field: null",
              j.get("protocol") == "HTTP/1.1" and j.get("sni") == "log.test" and j.get("user", 0) is None
              and j.get("cache", 0) is None and j.get("header.x-absent", 0) is None, str(j))
        check("  the usual fields still there, request_id among them", j.get("status") == 200 and j.get("request_id"), str(j))
        r = subprocess.run(["curl", "-q", "-sk", "--http2", "--resolve", f"log.test:{J}:127.0.0.1",
                            f"https://log.test:{J}/two"], capture_output=True, text=True, timeout=10)
        j = jline("/two")
        check("HTTP/2: protocol, the connection's SNI, nothing left from before",
              j.get("protocol") == "HTTP/2" and j.get("sni") == "log.test" and j.get("header.x-user", 0) is None
              and j.get("cookie.sess", 0) is None, str(j))
        for i in range(2):
            subprocess.run(["curl", "-q", "-sk", "--http1.1", "--resolve", f"log.test:{J}:127.0.0.1",
                            f"https://log.test:{J}/cached"], capture_output=True, timeout=10)
        got = [json.loads(x) for x in lines(jlog, lambda x: '"target":"/cached"' in x, 2)]
        check("cache: stored, then hit", [g.get("cache") for g in got] == ["stored", "hit"], str(got))
        # combined
        auth = "Authorization: Basic " + base64.b64encode(b"ann:pw").decode() + "\r\n"
        raw(C, b"GET /basic?q=1 HTTP/1.1\r\nHost: c.test\r\nX-Forwarded-For: 203.0.113.9\r\n" + auth.encode()
            + b"Referer: https://r.test/\r\nUser-Agent: tester \"x\"\r\nConnection: close\r\n\r\n")
        got = lines(clog, lambda x: "/basic" in x)
        rx = re.compile(r'^203\.0\.113\.9 - ann \[(\d\d)/(\w\w\w)/(\d{4}):(\d\d:\d\d:\d\d) \+0000\] '
                        r'"GET /basic\?q=1 HTTP/1\.1" 200 \d+ "https://r\.test/" "tester \\x22x\\x22"$')
        m = rx.match(got[0]) if got else None
        now = time.gmtime()
        check("combined: client, user, time, request (escaped), status, bytes, referer, agent",
              m is not None and m.group(2) == time.strftime("%b", now) and m.group(3) == str(now.tm_year), got)
        raw(C, b"HEAD /self HTTP/1.0\r\n\r\n")
        got = lines(clog, lambda x: "/self" in x)
        check("combined: okena's own answer, HTTP/1.0, no referer or agent: \"-\"",
              bool(got) and re.match(r'^127\.0\.0\.1 - - \[.*\] "HEAD /self HTTP/1\.0" 204 \d+ "-" "-"$', got[0]) is not None, got)
        raw(M, b"GET /m HTTP/1.1\r\nHost: m.test\r\nUser-Agent: z\r\nConnection: close\r\n\r\n")
        got = lines(mlog, lambda x: "/m" in x)
        check("common: without referer and agent",
              bool(got) and re.match(r'^127\.0\.0\.1 - - \[.*\] "GET /m HTTP/1\.1" 200 \d+$', got[0]) is not None, got)
        # the checker
        for bad, why in ((f"access_log {jlog} fields=header", "fields="),
                         (f"access_log {jlog} fields=header:X-User", "fields="),
                         (f"access_log {jlog} fields=user,", "fields="),
                         (f"access_log {jlog} fields=nope", "fields="),
                         (f"access_log {jlog} fields={','.join(['user'] * 17)}", "fields="),
                         ("access_log otlp://127.0.0.1:1 format=combined", "otlp"),
                         (f"access_log {jlog} format=xml", "format")):
            c = tmp / "bad.conf"
            c.write_text(text.replace(f"access_log {jlog} fields={fields}", bad, 1))
            q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True, timeout=8)
            check(f"refused: {bad.replace(str(jlog), 'FILE')[:60]}", q.returncode not in (0, 124) and why in q.stderr,
                  q.stderr[-300:])
        c = tmp / "bad.conf"
        c.write_text(text + f"tcp 127.0.0.1:{T} {{ access_log {jlog} fields=user; to 127.0.0.1:{BACK} }}\n")
        q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True, timeout=8)
        check("refused: fields= on a tcp listener", q.returncode not in (0, 124) and "http listeners" in q.stderr, q.stderr[-300:])
    finally:
        p.terminate()
        p.wait()
        if fails:
            print((tmp / "log").read_text()[-2000:])
    sys.exit(1 if fails else 0)


main()

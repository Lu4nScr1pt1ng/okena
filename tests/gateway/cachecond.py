#!/usr/bin/env python3
"""`cache ... key= bypass= no_store=`, on one engine (argument): values in the
key keep answers apart, a bypass goes to the backend and its answer replaces
what was kept, a no_store goes to the backend and changes nothing kept."""
import http.client
import http.server
import itertools
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
BIN = HERE.parents[1] / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 17300 + os.getpid() % 50 * 6 + (3 if ENGINE == "epoll" else 0)
BACK, FRONT = BASE, BASE + 1
fails = 0
count = itertools.count(1)


def check(name, ok, more=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {more}"), flush=True)
    fails += 0 if ok else 1


class Back(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        b = f"{next(count)} {self.headers.get('cookie', '')} {self.headers.get('x-tenant', '')}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "max-age=60")
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def get(path, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", FRONT, timeout=5)
    c.request("GET", path, headers=headers or {})
    r = c.getresponse()
    d = r.read().decode()
    c.close()
    return int(d.split()[0]), r.getheader("Cache-Status", "")


CONF = """okena {{ overload off; drain delay=0s timeout=1s; workers 1; io_engine {engine} }}
pool b {{ server 127.0.0.1:{back} }}
http 127.0.0.1:{front} {{
    route /k/* {{ cache 1m shared=on key=cookie:lang,header:x-tenant; to pool b }}
    route /c/* {{ cache 1m bypass=header:x-preview,query:fresh no_store=header:x-debug query=none; to pool b }}
}}
"""


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-cachecond."))
    s = http.server.ThreadingHTTPServer(("127.0.0.1", BACK), Back)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    conf = tmp / "okena.conf"
    conf.write_text(CONF.format(engine=ENGINE, back=BACK, front=FRONT))
    log = tmp / "log"
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(log, "w"))
    try:
        for i in range(50):
            try:
                socket.create_connection(("127.0.0.1", FRONT), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        en1, _ = get("/k/a", {"cookie": "lang=en; sid=1"})
        pt1, _ = get("/k/a", {"cookie": "lang=pt; sid=1"})
        en2, st = get("/k/a", {"cookie": "sid=2; lang=en"})
        check("key=cookie:lang: one answer a language", en1 != pt1 and en2 == en1 and "hit" in st, (en1, pt1, en2, st))
        t1, _ = get("/k/a", {"cookie": "lang=en", "x-tenant": "acme"})
        t2, st2 = get("/k/a", {"cookie": "lang=en", "x-tenant": "acme"})
        check("  key=header:x-tenant too", t1 not in (en1, pt1) and t2 == t1 and "hit" in st2, (t1, t2))

        a, _ = get("/c/x")
        b, st = get("/c/x")
        check("(kept)", a == b and "hit" in st, (a, b, st))
        c, st = get("/c/x", {"x-preview": "1"})
        check("bypass=: to the backend", c > b and "hit" not in st, (c, st))
        d, st = get("/c/x")
        check("  and its answer kept in place of the old one", d == c and "hit" in st, (d, st))
        e, st = get("/c/x?fresh=1")
        f, _ = get("/c/x")
        check("bypass=query:fresh", e > d and f == e, (e, f))
        g, st = get("/c/x", {"x-debug": "1"})
        h, st2 = get("/c/x")
        check("no_store=: to the backend, nothing kept changed", g > f and "bypass" in st and h == f and "hit" in st2,
              (g, st, h, st2))
        i, st = get("/c/x", {"x-preview": ""})
        check("an empty field is not one", i == f and "hit" in st, (i, st))
    finally:
        p.terminate()
        p.wait(10)
    check("no worker died", "killed" not in log.read_text(), log.read_text()[-300:])
    c = tmp / "bad.conf"
    for bad in ("bypass=nothing", "key=header:", "bypass=a:b", "key=cookie:a,cookie:b,cookie:c,cookie:d,cookie:e"):
        c.write_text(CONF.format(engine=ENGINE, back=BACK, front=FRONT).replace("bypass=header:x-preview,query:fresh", bad))
        q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True)
        check(f"`{bad}`: refused", q.returncode != 0 and q.stderr != "", q.stderr[-200:])
    print(f"cachecond {ENGINE}: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


main()

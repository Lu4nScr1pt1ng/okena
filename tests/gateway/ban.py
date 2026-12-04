#!/usr/bin/env python3
"""`ban`, on one engine (argument): a client whose answers there were N of
the statuses named within the window is refused there for a while (403 and
Retry-After, or status=), another client is not, the ban ends by itself,
`okena bans` lists it and `okena unban` lifts it; a listener's ban covers
its routes, a route's only itself; key= and except=; refusals count for
nothing; the reason in the metrics and the ban in the log."""
import http.client
import http.server
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
BIN = HERE.parents[1] / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 16600 + os.getpid() % 50 * 8 + (4 if ENGINE == "epoll" else 0)
BACK, FRONT, ROUTE, MET = (BASE + i for i in range(4))
fails = 0


def check(name, ok, more=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {more}"), flush=True)
    fails += 0 if ok else 1


class Back(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        code = 200
        for c in (401, 403, 404, 500):
            if f"/{c}" in self.path:
                code = c
        self.send_response(code)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


def get(port, path, who="10.0.0.1", headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"X-Forwarded-For": who}
    h.update(headers or {})
    c.request("GET", path, headers=h)
    r = c.getresponse()
    r.read()
    c.close()
    return r.status, r.getheader("Retry-After")


CONF = """okena {{ overload off; drain delay=0s timeout=1s; workers 2; io_engine {engine}; admin unix:{tmp}/a.sock; metrics 127.0.0.1:{met} }}
pool b {{ server 127.0.0.1:{back} }}
http 127.0.0.1:{front} {{
    trusted_proxies 127.0.0.1
    ban 3 in 5s for 1500ms on=401,403 except=10.9.0.0/16
    route /hdr/* {{ ban 2 in 5s for 1h on=4xx key=header:x-user status=429; to pool b }}
    route /* {{ to pool b }}
}}
http 127.0.0.1:{route} {{
    trusted_proxies 127.0.0.1
    route /login/* {{ ban 2 in 5s for 1h on=401; to pool b }}
    route /* {{ to pool b }}
}}
"""


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-ban."))
    http.server.ThreadingHTTPServer.request_queue_size = 1024
    s = http.server.ThreadingHTTPServer(("127.0.0.1", BACK), Back)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    conf = tmp / "okena.conf"
    conf.write_text(CONF.format(engine=ENGINE, tmp=tmp, back=BACK, front=FRONT, route=ROUTE, met=MET))
    log = tmp / "log"
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(log, "w"))
    cli = lambda *a: subprocess.run([str(BIN), *a, "-c", str(conf)], capture_output=True, text=True, timeout=10)
    try:
        for i in range(50):
            try:
                socket.create_connection(("127.0.0.1", FRONT), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        a = [get(FRONT, "/x/401", "10.0.0.1")[0] for i in range(3)]
        r = get(FRONT, "/ok", "10.0.0.1")
        check("three 401s in the window: banned (403, Retry-After)", a == [401] * 3 and r == (403, "2"), (a, r))
        check("  another client is not", get(FRONT, "/ok", "10.0.0.2")[0] == 200)
        check("  404s are not what it counts", [get(FRONT, "/x/404", "10.0.0.3")[0] for i in range(5)] == [404] * 5
              and get(FRONT, "/ok", "10.0.0.3")[0] == 200)
        q = cli("bans")
        check("okena bans: who, for how long, which line", q.returncode == 0 and "10.0.0.1 2s line 5" in q.stdout, (q.stdout, q.stderr))
        for i in range(3):
            get(FRONT, "/ok", "10.0.0.1")
        time.sleep(1.6)
        check("the ban ends by itself (its refusals did not lengthen it)", get(FRONT, "/ok", "10.0.0.1")[0] == 200)
        check("  and its count starts again", [get(FRONT, "/x/403", "10.0.0.1")[0] for i in range(2)] == [403, 403] and
              get(FRONT, "/ok", "10.0.0.1")[0] == 200)
        for i in range(3):
            get(FRONT, "/x/401", "10.0.0.5")
        check("  (10.0.0.5 banned)", get(FRONT, "/ok", "10.0.0.5")[0] == 403)
        q = cli("unban", "10.0.0.5")
        check("okena unban ADDRESS: lifted", q.stdout == "1 lifted\n" and get(FRONT, "/ok", "10.0.0.5")[0] == 200, q.stdout + q.stderr)
        for w in ("10.0.0.6", "10.0.0.7"):
            for i in range(3):
                get(FRONT, "/x/401", w)
        q = cli("unban", "all")
        check("okena unban all", q.stdout == "2 lifted\n" and get(FRONT, "/ok", "10.0.0.6")[0] == 200, q.stdout)
        check("except=: never banned", [get(FRONT, "/x/401", "10.9.1.1")[0] for i in range(6)] == [401] * 6 and
              get(FRONT, "/ok", "10.9.1.1")[0] == 200)
        a = [get(FRONT, "/hdr/404", "10.0.1.1", {"x-user": "ann"})[0] for i in range(2)]
        r = get(FRONT, "/hdr/ok", "10.0.1.2", {"x-user": "ann"})
        check("key=header:x-user, status=429: by the header, whoever sends it", a == [404, 404] and r[0] == 429, (a, r))
        check("  another user is not", get(FRONT, "/hdr/ok", "10.0.1.1", {"x-user": "bob"})[0] == 200)
        a = [get(ROUTE, "/login/401", "10.0.2.1")[0] for i in range(2)]
        check("a route's ban: refused there", a == [401, 401] and get(ROUTE, "/login/x", "10.0.2.1")[0] == 403)
        check("  and only there", get(ROUTE, "/else", "10.0.2.1")[0] == 200)
        res = []
        lock = threading.Lock()

        def many(i):
            r = get(FRONT, "/x/401", f"10.0.3.{i}")[0]
            with lock:
                res.append(r)
        ts = [threading.Thread(target=many, args=(i,)) for i in range(100) for j in range(3)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        banned = sum(get(FRONT, "/ok", f"10.0.3.{i}")[0] == 403 for i in range(100))
        check("100 clients, 3 each at once over two workers: each banned", banned == 100, banned)
        text = ""
        for i in range(30):
            text = urllib.request.urlopen(f"http://127.0.0.1:{MET}/metrics", timeout=5).read().decode()
            if 'reason="banned"' in text:
                break
            time.sleep(0.1)
        line = [l for l in text.splitlines() if 'okena_http_refused_total' in l and 'reason="banned"' in l]
        check("okena_http_refused_total{reason=\"banned\"}", line and int(float(line[0].split()[-1])) > 0, line)
    finally:
        p.terminate()
        p.wait(10)
    lg = log.read_text()
    check("the ban said in the log", "banned 10.0.0.1 for 1 s (the ban on line 5)" in lg, lg[-400:])
    check("no worker died", "killed" not in lg, lg[-300:])
    c = tmp / "bad.conf"
    for bad in ("ban 3 in 5s for 1s on=999", "ban 3 per 5s for 1s", "ban 0 in 5s for 1s", "ban 3 in 5s for 1s key=nothing",
                "ban 3 in 5s for 1s status=200", "ban 3 in 5s"):
        c.write_text(CONF.format(engine=ENGINE, tmp=tmp, back=BACK, front=FRONT, route=ROUTE, met=MET)
                     .replace("ban 3 in 5s for 1500ms on=401,403 except=10.9.0.0/16", bad))
        q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True)
        check(f"`{bad}`: refused", q.returncode != 0 and q.stderr != "", q.stderr[-200:])
    print(f"ban {ENGINE}: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


main()

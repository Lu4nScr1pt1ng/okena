#!/usr/bin/env python3
"""`map`, on one engine (argument): ${map.NAME} in header values from a file
and from KEY=VALUE, exact keys (thousands: one table), *.suffix and prefix*,
CIDRs by their longest range, the default, case aside; `match map.NAME=`;
a reload with other maps."""
import http.client
import http.server
import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
BIN = HERE.parents[1] / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 17600 + os.getpid() % 50 * 6 + (3 if ENGINE == "epoll" else 0)
BACK, FRONT = BASE, BASE + 1
fails = 0


def check(name, ok, more=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {more}"), flush=True)
    fails += 0 if ok else 1


class Back(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        b = json.dumps({k: self.headers.get(k, "") for k in ("x-tenant", "x-office", "x-beta", "x-ua")}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def get(path="/", host="x", headers=None, who="10.0.0.1"):
    c = http.client.HTTPConnection("127.0.0.1", FRONT, timeout=5)
    h = {"Host": host, "X-Forwarded-For": who}
    h.update(headers or {})
    c.request("GET", path, headers=h)
    r = c.getresponse()
    d = r.read()
    c.close()
    try:
        return json.loads(d)
    except ValueError:
        return d.decode()


CONF = """okena {{ overload off; drain delay=0s timeout=1s; workers 2; io_engine {engine} }}
map tenant ${{host}} file={tmp}/tenants.map default=public
map office ${{client.ip}} 10.0.0.0/8=corp 10.1.0.0/16=lab 2001:db8::/32=v6 default=remote
map beta ${{cookie.beta}} on=beta yes=beta
map ua ${{header.user-agent}} curl*=tool *.bot=bot
pool b {{ server 127.0.0.1:{back} }}
http 127.0.0.1:{front} {{
    trusted_proxies 127.0.0.1
    route /m/* {{
        match map.beta=beta {{ respond 200 "beta" }}
        respond 200 "stable"
    }}
    route /* {{
        header set x-tenant ${{map.tenant}}
        header set x-office ${{map.office}}
        header set x-beta "[${{map.beta}}]"
        header set x-ua ${{map.ua}}
        to pool b
    }}
}}
"""


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-map."))
    lines = ["# tenants", "acme.example.com   acme", "Beta.Example.com\tbeta  ", "*.shop.example acme-shop",
             "default ignored-by-the-option"]
    lines += [f"t{i}.example.com tenant-{i}" for i in range(5000)]
    (tmp / "tenants.map").write_text("\n".join(lines) + "\n")
    s = http.server.ThreadingHTTPServer(("127.0.0.1", BACK), Back)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    conf = tmp / "okena.conf"
    conf.write_text(CONF.format(engine=ENGINE, back=BACK, front=FRONT, tmp=tmp))
    log = tmp / "log"
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(log, "w"))
    try:
        for i in range(50):
            try:
                socket.create_connection(("127.0.0.1", FRONT), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        check("an exact key from the file", get(host="acme.example.com")["x-tenant"] == "acme")
        check("  without case, its port aside", get(host="BETA.example.com:8080")["x-tenant"] == "beta")
        check("  one of 5000", get(host="t4321.example.com")["x-tenant"] == "tenant-4321")
        check("*.suffix", get(host="eu.shop.example")["x-tenant"] == "acme-shop" and get(host="shop.example")["x-tenant"] == "acme-shop")
        check("  not a name that only ends the same", get(host="myshop.example")["x-tenant"] == "public")
        check("the default (default= over the file's line)", get(host="nobody.example")["x-tenant"] == "public")
        check("CIDRs: the longest range that holds", get(who="10.1.2.3")["x-office"] == "lab" and
              get(who="10.9.9.9")["x-office"] == "corp" and get(who="192.0.2.1")["x-office"] == "remote", get(who="10.1.2.3"))
        check("  IPv6", get(who="2001:db8::5")["x-office"] == "v6")
        check("a cookie's value; no default: empty", get(headers={"cookie": "beta=on"})["x-beta"] == "[beta]" and
              get()["x-beta"] == "[]")
        check("prefix* and *.suffix on a header", get(headers={"user-agent": "curl/8.5"})["x-ua"] == "tool" and
              get(headers={"user-agent": "crawler.bot"})["x-ua"] == "bot")
        check("match map.beta=beta", get("/m/x", headers={"cookie": "beta=yes"}) == "beta" and get("/m/x") == "stable")
        conf.write_text(CONF.format(engine=ENGINE, back=BACK, front=FRONT, tmp=tmp)
                        .replace("acme-shop", "other").replace("default=public", "default=none"))
        p.send_signal(signal.SIGHUP)
        ok = False
        for i in range(60):
            time.sleep(0.1)
            r = get(host="nobody.example")
            if isinstance(r, dict) and r["x-tenant"] == "none":
                ok = True
                break
        check("a reload: the new maps", ok and get(host="a.shop.example")["x-tenant"] == "acme-shop" and
              get(host="t1.example.com")["x-tenant"] == "tenant-1", get(host="a.shop.example"))
    finally:
        p.terminate()
        p.wait(10)
    check("no worker died", "killed" not in log.read_text(), log.read_text()[-300:])
    c = tmp / "bad.conf"
    good = CONF.format(engine=ENGINE, back=BACK, front=FRONT, tmp=tmp)
    for what, bad in (("an unknown map", good.replace("${map.ua}", "${map.nosuch}")),
                      ("match on an unknown map", good.replace("map.beta=beta", "map.nosuch=beta")),
                      ("a source that is not a variable", good.replace("${cookie.beta}", "beta")),
                      ("a map of a map", good.replace("${cookie.beta}", "${map.tenant}")),
                      ("a bad CIDR", good.replace("10.1.0.0/16", "10.1.0.0/99")),
                      ("a file that is not there", good.replace(f"{tmp}/tenants.map", "/nosuch"))):
        c.write_text(bad)
        q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True)
        check(f"{what}: refused", q.returncode != 0 and q.stderr != "", q.stderr[-200:])
    print(f"map {ENGINE}: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


main()

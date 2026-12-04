#!/usr/bin/env python3
"""`challenge` (a proof of work), on one engine (argument): a client without a
pass gets the 403 page and a seed cookie, the backend never asked; the work
shown (SHA-256 of SEED.NONCE with N leading zero bits) gets a 204 with the
pass, and the pass lets it through; a nonce short of the bits, a seed or pass
altered, one of another client, or of another kind, gets the page again; the
page's own script, run by node, earns a pass end to end; in a `match` block it
asks only the requests the block picks; the checker refuses a difficulty out
of range."""
import hashlib
import http.server
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 18600 + os.getpid() % 40 * 10 + (5 if ENGINE == "epoll" else 0)
BACK, L, T = BASE, BASE + 1, BASE + 2
DIFF = 12
fails = 0
seen = []


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {detail}"), flush=True)
    fails += 0 if ok else 1


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        seen.append(self.path)
        b = b"backend"
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def get(path, cookies=None, xff=None, port=L):
    c = socket.create_connection(("127.0.0.1", port), timeout=5)
    h = f"GET {path} HTTP/1.1\r\nHost: c.test\r\n"
    if cookies:
        h += "Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items()) + "\r\n"
    if xff:
        h += f"X-Forwarded-For: {xff}\r\n"
    c.sendall((h + "Connection: close\r\n\r\n").encode())
    r = b""
    try:
        while (d := c.recv(65536)):
            r += d
    except OSError:
        pass
    c.close()
    head, _, body = r.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    fields = {}
    for x in lines[1:]:
        k, _, v = x.partition(":")
        fields.setdefault(k.strip().lower(), []).append(v.strip())
    return int(lines[0][9:12] or 0), fields, body


def cookie_of(fields, name):
    for v in fields.get("set-cookie", []):
        if v.startswith(name + "="):
            return v.split(";")[0].split("=", 1)[1], v
    return None, None


def solve(seed, bits):
    n = 0
    while True:
        d = hashlib.sha256(f"{seed}.{n}".encode()).digest()
        z = len(d) * 8 - int.from_bytes(d, "big").bit_length()
        if z >= bits:
            return n
        n += 1


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-pow-"))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", BACK), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    text = f"""okena {{ overload off; workers 2; io_engine {ENGINE}; drain delay=0s timeout=1s }}
pool b {{ server 127.0.0.1:{BACK} }}
http 127.0.0.1:{L} {{
    trusted_proxies 127.0.0.0/8
    route /open {{ to pool b }}
    route /some/* {{
        match !header:x-human {{ challenge difficulty={DIFF} }}
        to pool b
    }}
    route /* {{ challenge difficulty={DIFF} ttl=2h; to pool b }}
}}
"""
    conf = tmp / "okena.conf"
    conf.write_text(text)
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(tmp / "log", "w"))
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", L), 1).close()
                break
            except OSError:
                time.sleep(0.05)
        st, f, body = get("/page?a=1")
        seed, line = cookie_of(f, "okena_pow_seed")
        check("no pass: the 403 page, HTML, not to be kept, the backend not asked",
              st == 403 and f.get("content-type") == ["text/html; charset=utf-8"] and f.get("cache-control") == ["no-store"]
              and b"<script>" in body and not seen, f"{st} {f} {seen}")
        check("  a seed cookie: EXPIRY.MAC, five minutes, readable by the page",
              seed and re.fullmatch(r"\d{10}\.[0-9a-f]{32}", seed) and "Max-Age=300" in line and "HttpOnly" not in line, line)
        n = solve(seed, DIFF)
        st, f, _ = get(f"/page?a=1&__okena_pow={seed}.{n}", {"okena_pow_seed": seed})
        pas, pline = cookie_of(f, "okena_pow")
        check("the work shown: 204 and a pass, its ttl, HttpOnly", st == 204 and pas and "Max-Age=7200" in pline
              and "HttpOnly" in pline and "SameSite=Lax" in pline and not seen, f"{st} {f}")
        st, _, body = get("/page?a=1", {"okena_pow": pas})
        check("the pass: through to the backend", st == 200 and body == b"backend" and seen[-1:] == ["/page?a=1"], f"{st} {body}")
        st, _, _ = get("/other", {"okena_pow": pas})
        check("  on another path of the route too", st == 200)
        bad = n + 1
        while True:
            d = hashlib.sha256(f"{seed}.{bad}".encode()).digest()
            if len(d) * 8 - int.from_bytes(d, "big").bit_length() < DIFF:
                break
            bad += 1
        check("a nonce short of the bits: the page", get(f"/x?__okena_pow={seed}.{bad}")[0] == 403)
        alt = seed[:-1] + ("0" if seed[-1] != "0" else "1")
        check("a seed altered: the page", get(f"/x?__okena_pow={alt}.{solve(alt, DIFF)}")[0] == 403)
        check("a pass altered: the page", get("/x", {"okena_pow": pas[:-1] + ("0" if pas[-1] != "0" else "1")})[0] == 403)
        check("a seed as the pass (another kind): the page", get("/x", {"okena_pow": seed})[0] == 403)
        check("garbage: the page", get("/x", {"okena_pow": "999999999999.zz"})[0] == 403
              and get("/x?__okena_pow=a.b.c")[0] == 403)
        # bound to the client: earned as 203.0.113.5 (a trusted proxy says), shown as .6
        _, f, _ = get("/x", xff="203.0.113.5")
        s5, _ = cookie_of(f, "okena_pow_seed")
        _, f, _ = get(f"/x?__okena_pow={s5}.{solve(s5, DIFF)}", xff="203.0.113.5")
        p5, _ = cookie_of(f, "okena_pow")
        check("a pass where it was earned: through", get("/x", {"okena_pow": p5}, "203.0.113.5")[0] == 200)
        check("  from another client: the page", get("/x", {"okena_pow": p5}, "203.0.113.6")[0] == 403)
        check("  its seed from another client: no pass", get(f"/x?__okena_pow={s5}.{solve(s5, DIFF)}", xff="203.0.113.6")[0] == 403)
        check("a route without it: untouched", get("/open")[0] == 200)
        check("a match block: only the requests it picks", get("/some/x")[0] == 403
              and get("/some/x", None, None) and http_get_with("/some/x", "X-Human: 1")[0] == 200)
        # the page's own script, in node: it reads the seed, works, asks, reloads
        if shutil.which("node"):
            st, f, body = get("/node")
            seed, _ = cookie_of(f, "okena_pow_seed")
            js = re.search(rb"<script>(.*)</script>", body, re.S).group(1).decode()
            harness = f"""
const out={{}};globalThis.document={{cookie:"okena_pow_seed={seed}",getElementById:()=>out}};
globalThis.location={{href:"http://127.0.0.1:{L}/node?q=1",reload(){{console.log("RELOAD "+globalThis.pass);process.exit(0)}}}};
const realFetch=fetch;globalThis.fetch=(u,o)=>realFetch(u,{{headers:{{cookie:"okena_pow_seed={seed}"}}}}).then(r=>{{
  globalThis.pass=(r.headers.get("set-cookie")||"").split(";")[0];return r}});
setTimeout(()=>{{console.log("TIMEOUT "+out.textContent);process.exit(1)}},20000);
{js}
"""
            (tmp / "page.js").write_text(harness)
            r = subprocess.run(["node", str(tmp / "page.js")], capture_output=True, text=True, timeout=30)
            got = r.stdout.strip()
            check("the page's script (node): the work found, the pass given, a reload",
                  got.startswith("RELOAD okena_pow="), (got, r.stderr[-300:]))
            if got.startswith("RELOAD okena_pow="):
                check("  and that pass lets it through", get("/node?q=1", {"okena_pow": got.split("=", 1)[1]})[0] == 200)
        else:
            print("skip: node not here (the page's script)")
        for bad, why in (("challenge difficulty=40", "difficulty"), ("challenge ttl=10s", "ttl")):
            c = tmp / "bad.conf"
            c.write_text(text.replace(f"challenge difficulty={DIFF} ttl=2h", bad, 1))
            q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True, timeout=8)
            check(f"refused: {bad}", q.returncode not in (0, 124) and why in q.stderr, q.stderr[-300:])
    finally:
        p.terminate()
        p.wait()
        if fails:
            print((tmp / "log").read_text()[-2000:])
    sys.exit(1 if fails else 0)


def http_get_with(path, header):
    c = socket.create_connection(("127.0.0.1", L), timeout=5)
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: c.test\r\n{header}\r\nConnection: close\r\n\r\n".encode())
    r = b""
    try:
        while (d := c.recv(65536)):
            r += d
    except OSError:
        pass
    c.close()
    return int(r[9:12] or 0), r


main()

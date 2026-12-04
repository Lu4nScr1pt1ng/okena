#!/usr/bin/env python3
"""An addon's `log_body`, on one engine (argument): its log calls carry the
response's body as the client got it, decoded: whole when it fits, else its
first half and its last half with okena-body-head and okena-body-total
saying which (flagged truncated); a chunked stream sent in drips reaches the
client drip by drip all the same (nothing held back); a large sized body is
kept too (not relayed past the copy); HTTP/2 clients the same; a route
whose addons have no log_body keeps nothing; the checker refuses log_body
without the log phase."""
import hashlib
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
BASE = 19000 + os.getpid() % 40 * 10 + (5 if ENGINE == "epoll" else 0)
BACK, L, TLS = BASE, BASE + 1, BASE + 2
fails = 0
BIG = bytes((i * 7) % 251 for i in range(3_000_000))

ADDON = r'''
import json, os, sys
sys.path.insert(0, sys.argv[1])
import okena_addon as oa
out = sys.argv[2]
def on_request(req):
    if req.phase == oa.PHASE_LOG:
        rec = {"target": req.target, "head": req.header("okena-body-head"), "total": req.header("okena-body-total"),
               "trunc": req.body_truncated, "body": req.body.decode("latin-1")}
        with open(out, "a") as f:
            f.write(json.dumps(rec) + "\n")
    return None
oa.run(on_request)
'''


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {str(detail)[:400]}"), flush=True)
    fails += 0 if ok else 1


def backend():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", BACK))
    s.listen(64)

    def one(c):
        try:
            d = b""
            while b"\r\n\r\n" not in d:
                x = c.recv(65536)
                if not x:
                    return
                d += x
            path = d.split(b" ")[1].decode()
            if path.startswith("/small"):
                b = b'{"id":"x","usage":{"total_tokens":42}}'
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
            elif path.startswith("/sse"):
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                for i in range(6):
                    ev = b"data: {\"n\":%d,\"pad\":\"%s\"}\n\n" % (i, b"y" * 3000)
                    c.sendall(b"%x\r\n%s\r\n" % (len(ev), ev))
                    time.sleep(0.15)
                ev = b'data: {"usage":{"prompt_tokens":5,"completion_tokens":7}}\n\ndata: [DONE]\n\n'
                c.sendall(b"%x\r\n%s\r\n0\r\n\r\n" % (len(ev), ev))
            elif path.startswith("/big"):
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(BIG) + BIG)
            else:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nplain")
        except OSError:
            pass
        finally:
            c.close()
    while True:
        c, _ = s.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


def main():
    threading.Thread(target=backend, daemon=True).start()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-logbody-"))
    (tmp / "addon.py").write_text(ADDON)
    out = tmp / "calls.jsonl"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", tmp / "k.pem", "-out", tmp / "c.pem", "-subj", "/CN=a.test", "-days", "2"],
                   check=True, capture_output=True)
    text = f"""okena {{ overload off; workers 1; io_engine {ENGINE}; drain delay=0s timeout=1s }}
addon tap {{ run {sys.executable} -I {tmp}/addon.py {ROOT}/sdk/python {out}; phases log; log_body 16KiB }}
addon plain {{ run {sys.executable} -I {tmp}/addon.py {ROOT}/sdk/python {out}; phases log }}
http 127.0.0.1:{L} {{
    route /nolog/* {{ addon plain; to 127.0.0.1:{BACK} }}
    route /* {{ addon tap; to 127.0.0.1:{BACK} }}
}}
http 127.0.0.1:{TLS} {{
    http2 on
    tls {{ cert {tmp}/c.pem; key {tmp}/k.pem }}
    route /* {{ addon tap; to 127.0.0.1:{BACK} }}
}}
"""
    conf = tmp / "okena.conf"
    conf.write_text(text)
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(tmp / "log", "w"))

    def calls(target, n=1, wait=5):
        end = time.time() + wait
        while True:
            got = []
            if out.exists():
                for line in out.read_text().splitlines():
                    j = json.loads(line)
                    if j["target"] == target:
                        got.append(j)
            if len(got) >= n or time.time() > end:
                return got
            time.sleep(0.05)

    def get(path, port=L):
        c = socket.create_connection(("127.0.0.1", port), timeout=10)
        c.sendall(f"GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n".encode())
        times, r = [], b""
        t0 = time.time()
        while (d := c.recv(65536)):
            r += d
            times.append(time.time() - t0)
        c.close()
        return r, times
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", L), 1).close()
                break
            except OSError:
                time.sleep(0.05)
        time.sleep(0.3)                    # (the addons up)
        r, _ = get("/small")
        c = calls("/small")
        check("a small body: whole, its head and total its length, not truncated",
              c and c[0]["body"] == '{"id":"x","usage":{"total_tokens":42}}' and c[0]["head"] == c[0]["total"] == "38"
              and not c[0]["trunc"], c)
        r, times = get("/sse")
        spread = times[-1] - times[0] if times else 0
        check("a chunked stream in drips: the client gets it as it comes (nothing held)",
              len(times) >= 4 and spread > 0.5 and b"[DONE]" in r, (len(times), spread))
        c = calls("/sse")
        b = c[0]["body"] if c else ""
        check("  its log call: decoded (no chunk framing), the start and the end kept, the middle left out",
              c and b.startswith('data: {"n":0') and b.endswith("data: [DONE]\n\n") and '"usage"' in b
              and "\r\n" not in b and c[0]["trunc"] and int(c[0]["total"]) > len(b) and int(c[0]["head"]) == 8192
              and len(b) == 16384, (c and {k: v for k, v in c[0].items() if k != "body"}, len(b)))
        r, _ = get("/big")
        c = calls("/big")
        b = c[0]["body"].encode("latin-1") if c else b""
        check("a large sized body: kept (start and end), the client's whole",
              r.endswith(BIG) and c and b == BIG[:8192] + BIG[-8192:] and c[0]["total"] == str(len(BIG)), len(b))
        get("/nolog/x")
        c = calls("/nolog/x")
        check("an addon without log_body: no body", c and c[0]["body"] == "" and c[0]["head"] is None, c)
        rr = subprocess.run(["curl", "-q", "-sk", "--http2", "-o", "/dev/null", f"https://127.0.0.1:{TLS}/small?h2"],
                            capture_output=True, timeout=10)
        c = calls("/small?h2")
        check("HTTP/2: the same", c and c[0]["body"].endswith('"total_tokens":42}}'), c)
        for i in range(5):                 # a keep-alive's next response starts clean
            get(f"/small?k{i}")
        c = [calls(f"/small?k{i}") for i in range(5)]
        check("each exchange its own body", all(x and x[0]["total"] == "38" for x in c), c)
        bad = tmp / "bad.conf"
        bad.write_text(text.replace("phases log; log_body 16KiB", "phases request_headers; log_body 16KiB"))
        q = subprocess.run(["timeout", "5", str(BIN), "check", str(bad)], capture_output=True, text=True, timeout=8)
        check("refused: log_body without the log phase", q.returncode not in (0, 124) and "log_body" in q.stderr, q.stderr[-300:])
    finally:
        p.terminate()
        p.wait()
        if fails:
            print((tmp / "log").read_text()[-2000:])
    sys.exit(1 if fails else 0)


main()

#!/usr/bin/env python3
"""`buffer request [max=SIZE]`, on one engine (argument): a slow upload reaches
the backend whole and at once (the backend's connection comes after the
client's last byte), a chunked one and an HTTP/2 one without content-length
reach it with a Content-Length, a body past max= is given whole (max= at
once, the rest as it comes), a client that waits for 100 Continue is told,
and a route without it streams as before."""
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

HERE = pathlib.Path(__file__).resolve().parent
BIN = HERE.parents[1] / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 16300 + os.getpid() % 50 * 6 + (3 if ENGINE == "epoll" else 0)
BACK, FRONT = BASE, BASE + 1
fails = 0


def check(name, ok, more=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {more}"), flush=True)
    fails += 0 if ok else 1


def backend():
    """an HTTP/1.1 backend that says how its request came: when it connected,
    its first and last body bytes, its framing, the body's digest"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", BACK))
    srv.listen(128)

    def one(c):
        t_acc = time.monotonic()
        c.settimeout(10)
        try:
            d = b""
            while b"\r\n\r\n" not in d:
                x = c.recv(65536)
                if not x:
                    return
                d += x
            head, rest = d.split(b"\r\n\r\n", 1)
            lines = head.decode().split("\r\n")
            h = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:])}
            t_first = time.monotonic() if rest else None
            body = rest
            if "content-length" in h:
                n = int(h["content-length"])
                while len(body) < n:
                    x = c.recv(65536)
                    if not x:
                        break
                    if t_first is None:
                        t_first = time.monotonic()
                    body += x
            elif h.get("transfer-encoding", "").lower() == "chunked":
                raw = body
                out = b""
                while True:
                    while b"\r\n" not in raw:
                        x = c.recv(65536)
                        if t_first is None:
                            t_first = time.monotonic()
                        raw += x
                    line, raw = raw.split(b"\r\n", 1)
                    n = int(line.split(b";")[0], 16)
                    while len(raw) < n + 2:
                        raw += c.recv(65536)
                    if n == 0:
                        break
                    out += raw[:n]
                    raw = raw[n + 2:]
                body = out
            t_last = time.monotonic()
            r = json.dumps({"len": len(body), "sha": hashlib.sha256(body).hexdigest(), "cl": h.get("content-length"),
                            "te": h.get("transfer-encoding"), "expect": h.get("expect"), "acc": t_acc,
                            "first": t_first, "last": t_last}).encode()
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(r), r))
        except OSError:
            pass
        finally:
            c.close()

    def loop():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def upload(path, body, pieces=1, gap=0.0, chunked=False, expect=False, extra=""):
    """sends the body in pieces, gap seconds apart: (answer, when its last bytes
    started out: the body cannot be whole before, and a time taken after the
    send returns can come after the backend's, this process's threads taking
    turns)"""
    s = socket.create_connection(("127.0.0.1", FRONT), 5)
    s.settimeout(10)
    head = f"POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{extra}"
    head += "Transfer-Encoding: chunked\r\n" if chunked else f"Content-Length: {len(body)}\r\n"
    if expect:
        head += "Expect: 100-continue\r\n"
    s.sendall((head + "\r\n").encode())
    if expect:
        got = s.recv(4096)
        if not got.startswith(b"HTTP/1.1 100"):
            return ("no 100", got), 0
    size = (len(body) + pieces - 1) // pieces
    for i in range(pieces):
        part = body[i * size:(i + 1) * size]
        if chunked and part:
            part = b"%x\r\n" % len(part) + part + b"\r\n"
        sent = time.monotonic()
        s.sendall(part)
        if gap and i < pieces - 1:
            time.sleep(gap)
    if chunked:
        sent = time.monotonic()
        s.sendall(b"0\r\nx-trailer: 1\r\n\r\n")
    d = b""
    while True:
        x = s.recv(65536)
        if not x:
            break
        d += x
    s.close()
    try:
        return json.loads(d.split(b"\r\n\r\n", 1)[1]), sent
    except (IndexError, ValueError):
        return d[:200], sent


CONF = """okena {{ overload off; drain delay=0s timeout=1s; workers 2; io_engine {engine} }}
pool b {{ server 127.0.0.1:{back} }}
http 127.0.0.1:{front} {{
    http2 on
    limits {{ body_size 64MiB }}
    route /buf/* {{ buffer request; to pool b }}
    route /small/* {{ buffer request max=64KiB; to pool b }}
    route /plain/* {{ to pool b }}
}}
"""


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-rqbuf."))
    backend()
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
        body = os.urandom(300_000)
        sha = hashlib.sha256(body).hexdigest()
        r, sent = upload("/buf/a", body, pieces=6, gap=0.08)
        ok = isinstance(r, dict) and r["sha"] == sha and r["acc"] >= sent - 0.02 and r["last"] - r["acc"] < 0.2
        check("a slow upload: the backend is asked once the body is whole", ok, r if not isinstance(r, dict) else
              (r["sha"] == sha, round(r["acc"] - sent, 3), round(r["last"] - r["acc"], 3)))
        r, sent = upload("/plain/a", body, pieces=6, gap=0.08)
        check("  (without it: as it comes)", isinstance(r, dict) and r["sha"] == sha and r["acc"] < sent - 0.2,
              r if not isinstance(r, dict) else round(r["acc"] - sent, 3))
        r, sent = upload("/buf/c", body, pieces=5, gap=0.05, chunked=True)
        check("chunked: whole, and with a Content-Length", isinstance(r, dict) and r["sha"] == sha and
              r["cl"] == str(len(body)) and r["te"] is None and r["acc"] >= sent - 0.02, r)
        r, sent = upload("/buf/e", body, expect=True)
        check("a client that waits for 100 Continue: told, then its body", isinstance(r, dict) and r["sha"] == sha
              and r["expect"] is None, r)
        r, _ = upload("/buf/z", b"x", chunked=True)
        check("a one-byte chunked body", isinstance(r, dict) and r["len"] == 1 and r["cl"] == "1", r)
        big = os.urandom(200_000)
        r, sent = upload("/small/a", big, pieces=4, gap=0.08)
        check("past max=: whole all the same (max= at once, the rest as it comes)",
              isinstance(r, dict) and r["sha"] == hashlib.sha256(big).hexdigest() and r["acc"] < sent - 0.05, r)
        r, sent = upload("/small/c", big, pieces=4, gap=0.03, chunked=True)
        check("  chunked, past max=: given on as it came", isinstance(r, dict) and
              r["sha"] == hashlib.sha256(big).hexdigest() and r["te"] == "chunked", r)

        f = tmp / "up.bin"
        f.write_bytes(body)
        q = subprocess.run(["timeout", "8", "sh", "-c", f"cat {f} | curl -q -s --http2-prior-knowledge -T - "
                            f"http://127.0.0.1:{FRONT}/buf/h2"], capture_output=True, text=True)
        try:
            r = json.loads(q.stdout)
        except ValueError:
            r = q.stdout[:200] + q.stderr[-200:]
        check("HTTP/2 without content-length: whole, with a Content-Length",
              isinstance(r, dict) and r["sha"] == sha and r["cl"] == str(len(body)) and r["te"] is None, r)
        q = subprocess.run(["timeout", "8", "curl", "-q", "-s", "--http2-prior-knowledge", "--data-binary", f"@{f}",
                            f"http://127.0.0.1:{FRONT}/buf/h2cl"], capture_output=True, text=True)
        try:
            r = json.loads(q.stdout)
        except ValueError:
            r = q.stdout[:200] + q.stderr[-200:]
        check("  and with one", isinstance(r, dict) and r["sha"] == sha and r["cl"] == str(len(body)), r)

        res = [None] * 20

        def many(i):
            res[i] = upload(f"/buf/m{i}", body[:50_000 + i], pieces=2, gap=0.02)[0]
        ts = [threading.Thread(target=many, args=(i,)) for i in range(20)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        check("20 at once, each its own", all(isinstance(r, dict) and r["sha"] == hashlib.sha256(body[:50_000 + i]).hexdigest()
                                              for i, r in enumerate(res)), [r if not isinstance(r, dict) else "ok" for r in res])
        # a client that leaves in the middle: its spool back, others go on
        s = socket.create_connection(("127.0.0.1", FRONT), 5)
        s.sendall(b"POST /buf/x HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n" + body[:1000])
        s.close()
        r, _ = upload("/buf/after", body)
        check("a client gone in the middle of its body: the next one served", isinstance(r, dict) and r["sha"] == sha, r)
    finally:
        p.terminate()
        p.wait(10)
    check("no worker died", "killed" not in log.read_text(), log.read_text()[-300:])
    c = tmp / "bad.conf"
    for bad in ("buffer request max=1KiB", "buffer response", "buffer request max=2GiB"):
        c.write_text(CONF.format(engine=ENGINE, back=BACK, front=FRONT).replace("buffer request;", bad + ";"))
        q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True)
        check(f"`{bad}`: refused", q.returncode != 0 and q.stderr != "", q.stderr[-200:])
    print(f"rqbuf {ENGINE}: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


main()

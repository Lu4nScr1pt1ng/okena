#!/usr/bin/env python3
"""`consolidate on` (migrate.inc), on one engine (argument): four workers,
connections opened on all of them, then a light load on every one. Within a
few ticks they are held by fewer workers (the others park and hand theirs
over between two requests), every request is answered on the connection it
was sent on, and no worker exited. Without it, they stay where they are."""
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

ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"
PORT = 4800 + (50 if ENGINE == "epoll" else 0)
NCONN = 48
fails = 0


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {detail}"), flush=True)
    fails += not ok


def children(pid):
    try:
        with open(f"/proc/{pid}/task/{pid}/children") as f:
            return [int(x) for x in f.read().split()]
    except OSError:
        return []


def inodes_of(pid):
    out = set()
    d = f"/proc/{pid}/fd"
    try:
        for n in os.listdir(d):
            try:
                t = os.readlink(f"{d}/{n}")
            except OSError:
                continue
            if t.startswith("socket:["):
                out.add(int(t[8:-1]))
    except OSError:
        pass
    return out


def server_inodes():
    """client port -> inode of okena's socket for that connection"""
    out = {}
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = open(path).read().splitlines()[1:]
        except OSError:
            continue
        for ln in lines:
            p = ln.split()
            lport = int(p[1].rsplit(":", 1)[1], 16)
            rport = int(p[2].rsplit(":", 1)[1], 16)
            if lport == PORT and p[3] == "01":
                out[rport] = int(p[9])
    return out


def owners(workers):
    """client port -> worker pid holding its socket"""
    by_inode = {}
    for w in workers:
        for i in inodes_of(w):
            by_inode[i] = w
    return {port: by_inode.get(ino) for port, ino in server_inodes().items()}


def get(s, buf):
    s.sendall(b"GET /hi HTTP/1.1\r\nHost: x\r\n\r\n")
    while b"\r\n\r\nok" not in buf[0]:
        d = s.recv(4096)
        if not d:
            raise OSError("closed")
        buf[0] += d
    buf[0] = buf[0].split(b"\r\n\r\nok", 1)[1]


def run(cons):
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-cons-"))
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ workers 4; io_engine {ENGINE}; overload off; consolidate {cons} }}
http 127.0.0.1:{PORT} {{
    route /hi {{ respond 200 "ok" }}
}}
""")
    log = open(tmp / "log", "w+")
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stdout=log, stderr=subprocess.STDOUT)
    held = {}
    try:
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.02)
        workers = []
        deadline = time.time() + 5
        while time.time() < deadline and len(workers) < 4:
            workers = children(p.pid)
            time.sleep(0.02)
        conns = []
        for _ in range(NCONN):
            s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
            buf = [b""]
            get(s, buf)
            conns.append((s, buf))

        def holders():
            own = owners(workers)
            return {own.get(s.getsockname()[1]) for s, _ in conns}
        start = holders()
        stop = threading.Event()
        errors = []

        def drive(s, buf):
            try:
                while not stop.is_set():
                    get(s, buf)
                    time.sleep(0.02)
            except OSError as e:
                errors.append(repr(e))
        ts = [threading.Thread(target=drive, args=c, daemon=True) for c in conns]
        for t in ts:
            t.start()
        deadline = time.time() + (9 if cons == "on" else 5.5)
        while time.time() < deadline:
            time.sleep(0.5)
            held = holders()
            if cons == "on" and None not in held and len(held) <= 2:
                break
        time.sleep(0.5)
        stop.set()
        for t in ts:
            t.join(5)
        log.flush()
        log.seek(0)
        text = log.read()
        for s, _ in conns:
            s.close()
        return start, held, errors, text
    finally:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    start, held, errors, text = run("on")
    check("connections opened on several workers", len(start - {None}) >= 3, str(start))
    check("consolidate on: a light load ends on two workers or fewer", None not in held and len(held) <= 2, str(held))
    check("  every request answered on its connection", not errors, str(errors[:3]))
    check("  no worker exited", not re.search(r"seccomp refused|exited with status", text), text[-600:])
    start, held, errors, text = run("off")
    check("consolidate off: they stay where they are", held == start, f"{start} -> {held}")
    check("  every request answered", not errors, str(errors[:3]))
    sys.exit(1 if fails else 0)


main()

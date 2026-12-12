#!/usr/bin/env python3
"""Connections move between workers when the load is uneven (migrate.inc),
on one engine (argument), with a `files` route in the configuration (its
workers run under the files variant of the seccomp filter, which is what the
benchmark configuration has). Four workers; 400 connections are opened and
each is traced, through /proc, to the worker that holds its socket. Only
those of one worker are then kept busy, the rest stay idle: within a few
ticks some of the busy ones are held by another worker, every request is
still answered on the connection it was sent on, and no worker exited."""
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
PORT = 4700 + (50 if ENGINE == "epoll" else 0)
NCONN = 400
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


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-mig-"))
    (tmp / "www").mkdir()
    (tmp / "www" / "a.txt").write_text("a\n")
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ workers 4; io_engine {ENGINE}; overload off }}
http 127.0.0.1:{PORT} {{
    route /hi       {{ respond 200 "ok" }}
    route /static/* {{ files {tmp}/www }}
}}
""")
    log = open(tmp / "log", "w+")
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stdout=log, stderr=subprocess.STDOUT)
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
        check("four workers", len(workers) == 4, str(workers))

        conns = []
        for _ in range(NCONN):
            s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
            buf = [b""]
            get(s, buf)
            conns.append((s, buf))
        own = {}
        deadline = time.time() + 5
        while time.time() < deadline:
            own = owners(workers)
            if sum(1 for s, _ in conns if own.get(s.getsockname()[1])) == NCONN:
                break
            time.sleep(0.05)
        count = {}
        for s, _ in conns:
            w = own.get(s.getsockname()[1])
            count[w] = count.get(w, 0) + 1
        check("every connection traced to a worker", None not in count and len(count) >= 2, str(count))
        busy_w = max((w for w in count if w), key=lambda w: count[w])
        busy = [(s, b) for s, b in conns if own.get(s.getsockname()[1]) == busy_w]
        check("one worker holds enough to be uneven", len(busy) > 70, str(len(busy)))

        stop = threading.Event()
        errors = []

        def drive(s, buf):
            try:
                while not stop.is_set():
                    get(s, buf)
                    time.sleep(0.005)
            except OSError as e:
                errors.append(repr(e))

        ts = [threading.Thread(target=drive, args=c, daemon=True) for c in busy]
        for t in ts:
            t.start()
        moved = 0
        deadline = time.time() + 8
        while time.time() < deadline:
            time.sleep(0.5)
            own = owners(workers)
            moved = sum(1 for s, _ in busy if own.get(s.getsockname()[1]) not in (None, busy_w))
            if moved >= 10:
                break
        time.sleep(1)                       # requests on the moved ones, a while
        stop.set()
        for t in ts:
            t.join(5)
        check("busy connections moved to other workers", moved >= 10, f"{moved} of {len(busy)}")
        check("every request answered on its connection", not errors, str(errors[:3]))
        for s, buf in conns[:20]:
            try:
                get(s, buf)
            except OSError as e:
                errors.append(repr(e))
        check("idle connections still served", not errors, str(errors[:3]))
        log.flush()
        log.seek(0)
        text = log.read()
        check("no worker exited", not re.search(r"seccomp refused|exited with status", text), text[-600:])
        for s, _ in conns:
            s.close()
    finally:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(1 if fails else 0)


main()

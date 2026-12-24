#!/usr/bin/env python3
"""`accept_queue` on io_uring: `shared` (the default) opens one socket a
listener for every worker, `worker` one a worker (SO_REUSEPORT); with its own
queues, connections opened and closed at a rate are all answered, and a
reload back to `shared` keeps serving."""
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"
PORT = 36900 + os.getpid() % 90
fails = 0


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {detail}"), flush=True)
    fails += not ok


def conf(path, mode):
    q = f"accept_queue {mode}; " if mode else ""
    path.write_text(f"""okena {{ overload off; workers 4; io_engine io_uring; {q}drain delay=0s timeout=1s }}
http 127.0.0.1:{PORT} {{ route /* {{ respond 200 "ok" }} }}
""")


def listeners():
    out = subprocess.run(["ss", "-Hlnt", f"sport = :{PORT}"], capture_output=True, text=True).stdout
    return len([l for l in out.splitlines() if l.strip()])


def exchange(n):
    k = socket.create_connection(("127.0.0.1", PORT), 2)
    k.settimeout(2)
    got = 0
    for _ in range(n):
        k.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        buf = b""
        while not buf.endswith(b"ok"):
            d = k.recv(4096)
            if not d:
                break
            buf += d
        got += buf.startswith(b"HTTP/1.1 200")
    k.close()
    return got


def churn(threads, conns, n):
    res = []

    def run():
        g = 0
        for _ in range(conns):
            try:
                g += exchange(n)
            except OSError:
                pass
        res.append(g)
    ts = [threading.Thread(target=run) for _ in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return sum(res)


def wait_up():
    for _ in range(200):
        try:
            socket.create_connection(("127.0.0.1", PORT), 1).close()
            return True
        except OSError:
            time.sleep(0.02)
    return False


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-acq-"))
    c = tmp / "okena.conf"
    log = tmp / "log"
    conf(c, "")
    p = subprocess.Popen([str(BIN), "-c", str(c)], stderr=open(log, "w"))
    try:
        wait_up()
        check("shared (the default): one socket for the four workers", listeners() == 1, listeners())
    finally:
        p.terminate()
        p.wait(10)
    conf(c, "worker")
    p = subprocess.Popen([str(BIN), "-c", str(c)], stderr=open(log, "a"))
    try:
        wait_up()
        check("worker: a socket each", listeners() == 4, listeners())
        got = churn(16, 25, 3)
        check("  connections opened and closed: every request answered", got == 16 * 25 * 3, got)
        conf(c, "shared")
        p.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        got = churn(4, 10, 2)
        check("a reload to shared: still answered", got == 4 * 10 * 2, got)
    finally:
        p.terminate()
        p.wait(10)
    t = log.read_text()
    check("no worker died", "killed" not in t and "seccomp" not in t, t[-300:])
    shutil.rmtree(tmp, ignore_errors=True)
    print("acceptq: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


main()

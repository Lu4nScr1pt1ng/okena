#!/usr/bin/env python3
"""`transparent` on a tcp listener, on one engine (argument), in the
namespace run_all gives it (nftables there): connections an nft REDIRECT
sent to okena go on to their own original destinations (two backends, each
reached by the connections meant for it, bytes both ways, large ones too);
a connection made to the listener itself (no original destination, or this
one: a loop) is closed; `transparent tproxy` sets IP_TRANSPARENT and refuses
the same loop; the checker refuses `to` beside it. Skipped without nft or
outside a namespace of its own."""
import os
import pathlib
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
BASE = 24300 + os.getpid() % 40 * 10 + (5 if ENGINE == "epoll" else 0)
B1, B2, L, LT = BASE, BASE + 1, BASE + 2, BASE + 3
NFT = shutil.which("nft") or ("/sbin/nft" if os.path.exists("/sbin/nft") else None) \
    or ("/usr/sbin/nft" if os.path.exists("/usr/sbin/nft") else None)
fails = 0


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {detail}"), flush=True)
    fails += 0 if ok else 1


def backend(port, tag):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)

    def one(c):
        try:
            c.sendall(tag)
            while (d := c.recv(65536)):
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()
    while True:
        c, _ = s.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


def talk(dport, data=b"ping", src="127.0.0.2", port=None):
    c = socket.socket()
    c.settimeout(5)
    c.bind((src, 0))
    try:
        c.connect(("127.0.0.1", port or dport))
        c.sendall(data)
        c.shutdown(socket.SHUT_WR)
        out = b""
        while (d := c.recv(65536)):
            out += d
        return out
    except OSError as e:
        return repr(e).encode()
    finally:
        c.close()


def main():
    if not NFT:
        print("skip transparent: no nft")
        return 0
    r = subprocess.run([NFT, "add", "table", "ip", "okt"], capture_output=True, text=True)
    if r.returncode != 0:
        print("skip transparent: nft cannot change this namespace (run it under run_all)")
        return 0
    rules = f"""table ip okt {{
    chain out {{
        type nat hook output priority -100; policy accept;
        ip saddr 127.0.0.2 tcp dport {{ {B1}, {B2} }} redirect to :{L}
    }}
}}
"""
    r = subprocess.run([NFT, "-f", "-"], input=rules, capture_output=True, text=True)
    if r.returncode != 0:
        print("skip transparent: nft refused the rules:", r.stderr)
        return 0
    threading.Thread(target=backend, args=(B1, b"[one]"), daemon=True).start()
    threading.Thread(target=backend, args=(B2, b"[two]"), daemon=True).start()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-tpx-"))
    text = f"""okena {{ overload off; workers 2; io_engine {ENGINE}; drain delay=0s timeout=1s }}
tcp 127.0.0.1:{L} {{ transparent; access_log {tmp}/l4.log }}
tcp 127.0.0.1:{LT} {{ transparent tproxy }}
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
        check("redirected to the first backend's port: reaches it", talk(B1) == b"[one]ping", talk(B1))
        check("  to the second's: reaches that one", talk(B2) == b"[two]ping", talk(B2))
        big = os.urandom(2_000_000)
        out = talk(B2, big)
        check("  2 MB there and back, intact", out == b"[two]" + big, len(out))
        res = [None] * 16
        def go(i):
            res[i] = talk(B1 if i % 2 else B2, b"x%d" % i)
        ts = [threading.Thread(target=go, args=(i,)) for i in range(16)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        check("  sixteen at once, each to its own", all(res[i] == (b"[one]" if i % 2 else b"[two]") + b"x%d" % i for i in range(16)),
              res)
        out = talk(L, src="127.0.0.1", port=L)
        check("a connection to the listener itself (not redirected): closed, no loop", not out.startswith(b"["), out)
        out = talk(LT, src="127.0.0.1", port=LT)
        check("tproxy: the listener's own address: closed", not out.startswith(b"["), out)
        check("okena still serves after them", talk(B1) == b"[one]ping")
        lines = ""
        for _ in range(60):                 # (lines leave a worker once a tick)
            lines = (tmp / "l4.log").read_text() if (tmp / "l4.log").exists() else ""
            if '"upstream"' in lines:
                break
            time.sleep(0.05)
        check("the access log says where it went", '"upstream":"original"' in lines, lines[-300:])
        c = tmp / "bad.conf"
        c.write_text(text.replace("{ transparent tproxy }", "{ transparent tproxy; to 127.0.0.1:1 }"))
        q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True, timeout=8)
        check("refused: transparent with a `to`", q.returncode not in (0, 124) and "original destination" in q.stderr, q.stderr[-300:])
        c.write_text(text.replace("{ transparent tproxy }", "{ transparent nope }"))
        q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True, timeout=8)
        check("refused: transparent nope", q.returncode not in (0, 124), q.stderr[-300:])
    finally:
        p.terminate()
        p.wait()
        if fails:
            print((tmp / "log").read_text()[-2000:])
    return 1 if fails else 0


sys.exit(main())

#!/usr/bin/env python3
"""`tls { starttls postgres }` on a tcp listener, on one engine (argument):
psql (libpq) with sslmode=require and with sslnegotiation=direct reaches a
PostgreSQL backend (a small one of the test's own) over TLS ended by okena,
the backend sees the plaintext protocol, a GSSENCRequest gets 'N', and a
StartupMessage in the clear is closed."""
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
BIN = HERE.parents[1] / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 17900 + os.getpid() % 50 * 6 + (3 if ENGINE == "epoll" else 0)
BACK, FRONT = BASE, BASE + 1
fails = 0
startups = []


def check(name, ok, more=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {more}"), flush=True)
    fails += 0 if ok else 1


def msg(t, body):
    return t + struct.pack(">I", len(body) + 4) + body


def backend():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", BACK))
    srv.listen(64)

    def recv_exact(c, n):
        d = b""
        while len(d) < n:
            x = c.recv(n - len(d))
            if not x:
                raise ConnectionError
            d += x
        return d

    def one(c):
        try:
            n = struct.unpack(">I", recv_exact(c, 4))[0]
            body = recv_exact(c, n - 4)
            ver = struct.unpack(">I", body[:4])[0]
            params = body[4:].split(b"\0")
            startups.append((ver, dict(zip(params[::2], params[1::2]))))
            c.sendall(msg(b"R", struct.pack(">I", 0)) + msg(b"S", b"server_version\x0016.0\x00") +
                      msg(b"S", b"client_encoding\x00UTF8\x00") + msg(b"K", struct.pack(">II", 1, 2)) + msg(b"Z", b"I"))
            while True:
                t = recv_exact(c, 1)
                n = struct.unpack(">I", recv_exact(c, 4))[0]
                body = recv_exact(c, n - 4)
                if t == b"X":
                    break
                if t == b"Q":
                    q = body.rstrip(b"\0").decode()
                    val = q.split("'")[1] if "'" in q else "1"
                    row = struct.pack(">H", 1) + b"v\0" + struct.pack(">IHIhih", 0, 0, 25, -1, -1, 0)
                    c.sendall(msg(b"T", row) + msg(b"D", struct.pack(">HI", 1, len(val)) + val.encode()) +
                              msg(b"C", b"SELECT 1\0") + msg(b"Z", b"I"))
        except (ConnectionError, OSError):
            pass
        finally:
            c.close()

    def loop():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def psql(query, extra=""):
    env = dict(os.environ, PGCONNECT_TIMEOUT="5")
    q = subprocess.run(["timeout", "8", "psql", "-XAtq",
                        f"host=127.0.0.1 port={FRONT} user=ann dbname=app sslmode=require {extra}", "-c", query],
                       capture_output=True, text=True, env=env)
    return q.stdout.strip(), q.stderr.strip()


def main():
    if not shutil.which("psql"):
        print("skip pgssl: no psql")
        sys.exit(0)
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-pgssl."))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", str(tmp / "k.pem"), "-out", str(tmp / "c.pem"), "-subj", "/CN=db", "-days", "2"],
                   capture_output=True, check=True)
    backend()
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ overload off; drain delay=0s timeout=1s; workers 2; io_engine {ENGINE} }}
pool pg {{ server 127.0.0.1:{BACK} }}
tcp 127.0.0.1:{FRONT} {{
    tls {{ cert {tmp}/c.pem; key {tmp}/k.pem; starttls postgres }}
    to pool pg
}}
""")
    log = tmp / "log"
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(log, "w"))
    try:
        for i in range(50):
            try:
                socket.create_connection(("127.0.0.1", FRONT), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        out, err = psql("select 'hello'")
        check("psql, sslmode=require: through okena's TLS", out == "hello", err)
        check("  the backend got the startup in the clear", startups and startups[-1][1].get(b"user") == b"ann", startups[-1:])
        out, err = psql("select 'direct'", "sslnegotiation=direct")
        check("PostgreSQL 17's direct TLS (no SSLRequest)", out == "direct", err)
        out, err = psql("select 'gss'", "gssencmode=prefer")
        check("a GSSENCRequest first: N, then TLS", out == "gss", err)
        q = subprocess.run(["timeout", "8", "openssl", "s_client", "-starttls", "postgres", "-connect",
                            f"127.0.0.1:{FRONT}", "-brief"], input=b"", capture_output=True)
        check("openssl s_client -starttls postgres", b"Protocol version: TLSv1.3" in q.stderr or b"TLSv1.3" in q.stdout + q.stderr,
              q.stderr[-200:])
        s = socket.create_connection(("127.0.0.1", FRONT), 3)
        s.settimeout(3)
        body = struct.pack(">I", 196608) + b"user\0ann\0\0"
        s.sendall(struct.pack(">I", len(body) + 4) + body)
        try:
            got = s.recv(100)
        except OSError:
            got = b""
        s.close()
        n = len(startups)
        check("a StartupMessage in the clear: closed, never at the backend", got == b"" and len(startups) == n, got)
        res = []

        def many(i):
            res.append(psql(f"select 'n{i}'")[0] == f"n{i}")
        ts = [threading.Thread(target=many, args=(i,)) for i in range(16)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        check("16 at once", res.count(True) == 16, res)
    finally:
        p.terminate()
        p.wait(10)
    check("no worker died", "killed" not in log.read_text(), log.read_text()[-300:])
    c = tmp / "bad.conf"
    c.write_text(f"http 127.0.0.1:{FRONT} {{ tls {{ cert {tmp}/c.pem; key {tmp}/k.pem; starttls postgres }}; route /* {{ respond 200 }} }}\n")
    q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True)
    check("starttls on an http listener: refused", q.returncode != 0 and "starttls" in q.stderr, q.stderr[-200:])
    print(f"pgssl {ENGINE}: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


main()

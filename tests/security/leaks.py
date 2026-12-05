#!/usr/bin/env python3
"""Leaks, on one engine (argument): every pool of every worker back where it
was, and no descriptor left open, after each way a connection can go, the
ordinary ones and the ones cut short: HTTP/1.1 kept alive and closed, bodies
sized and chunked, pipelining, clients that close or reset in the middle of a
head, a body or an answer, timeouts, backends that close mid-answer, refuse or
stall, TLS handshakes cut short or never begun, HTTP/2 (TLS and h2c) with
streams reset and connections dropped, WebSocket. Then the whole of it again
and again: descriptors may not grow from one round to the next, nor memory past
its warm buffers (LEAK_ROUNDS rounds, 4 by default)."""
import os
import pathlib
import socket
import ssl
import sys
import time

import h2.config
import h2.connection
import h2.events

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # (python -I leaves it out)
import lib  # noqa: E402
from lib import check  # noqa: E402

lib.SLOT = 1
BACK = lib.base_port(1)
FRONT, TLSP, DEAD = BACK + 1, BACK + 2, BACK + 3

CONF = f"""
http 127.0.0.1:{FRONT} {{
    http2 on
    timeout {{ header 1s; body_idle 1s; response 700ms }}   # (a fraction: kept to the ms)
    compress gzip
    route /dead/* {{ to 127.0.0.1:{DEAD} }}
    route /* {{ to 127.0.0.1:{BACK} }}
}}
http 127.0.0.1:{TLSP} {{
    tls {{ cert {{crt}} key={{key}} }}
    http2 on
    timeout {{ header 1s; body_idle 1s; response 1s }}
    route /* {{ to 127.0.0.1:{BACK} }}
}}
"""


def tls_ctx(alpn):
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    c.set_alpn_protocols(alpn)
    return c


def conn(port=FRONT, timeout=5):
    return socket.create_connection(("127.0.0.1", port), timeout=timeout)


# ------------------------------------------------------------------ the flows

def keepalive():
    ok = 0
    for c in range(20):
        s = conn()
        for size in (2, 3000, 70000, 300000, 16):
            st, body = lib.get(FRONT, f"/{size}", keep=s)
            ok += st == 200 and len(body) == size
        st, body = lib.get(FRONT, "/chunked/50000", keep=s)
        s.close()
    return check("keep-alive requests answered", ok == 100, f"{ok}/100")


def closed():
    ok = sum(lib.get(FRONT, "/100")[0] == 200 for _ in range(100))
    return check("one request a connection", ok == 100, f"{ok}/100")


def bodies():
    ok = 0
    for _ in range(10):
        out = lib.request(FRONT, b"POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n"
                          + b"b" * 100000)
        ok += out.endswith(b"100000")
        out = lib.request(FRONT, b"POST /p HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                          + b"1000\r\n" + b"c" * 4096 + b"\r\n0\r\n\r\n")
        ok += out.startswith(b"HTTP/1.1 200")
    return check("bodies sized and chunked", ok == 20, f"{ok}/20")


def pipelined():
    s = conn()
    s.sendall(b"GET /10 HTTP/1.1\r\nHost: x\r\n\r\n" * 30)
    got = b""
    end = time.monotonic() + 5
    while got.count(b"HTTP/1.1 200") < 30 and time.monotonic() < end:
        got += s.recv(65536)
    s.close()
    s = conn()          # and a burst never read
    s.sendall(b"GET /300000 HTTP/1.1\r\nHost: x\r\n\r\n" * 30)
    time.sleep(0.05)
    s.close()
    return check("30 pipelined requests answered", got.count(b"HTTP/1.1 200") == 30)


def aborts():
    for _ in range(20):
        s = conn(); s.sendall(b"GET /10 HTTP/1.1\r\nHo"); s.close()
        s = conn(); s.sendall(b"GET /10 HTTP/1.1\r\nHo"); lib.rst(s)
        s = conn(); s.sendall(b"POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 50000\r\n\r\n" + b"b" * 1000); s.close()
        s = conn(); s.sendall(b"POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 50000\r\n\r\n" + b"b" * 1000); lib.rst(s)
        s = conn(); s.sendall(b"GET /2000000 HTTP/1.1\r\nHost: x\r\n\r\n"); s.recv(1000); s.close()
        s = conn(); s.sendall(b"GET /2000000 HTTP/1.1\r\nHost: x\r\n\r\n"); s.recv(1000); lib.rst(s)
        s = conn(); s.sendall(b"GET /chunked/900000 HTTP/1.1\r\nHost: x\r\n\r\n"); s.recv(100); lib.rst(s)
        s = conn(); s.close()
        s = conn(); lib.rst(s)
    return check("clients cut short", True)


def timeouts():
    socks = []
    for _ in range(10):
        s = conn(); s.sendall(b"GET /10 HTTP/1.1\r\nHo"); socks.append(s)
        s = conn(); s.sendall(b"POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 9000\r\n\r\nab"); socks.append(s)
        s = conn(); socks.append(s)
    time.sleep(2.3)
    closed = 0
    for s in socks:
        s.settimeout(2)
        try:
            while s.recv(65536):
                pass
            closed += 1
        except OSError:
            closed += 1
        s.close()
    return check("stalled clients let go by the timeouts", closed == 30, f"{closed}/30")


def backend_failures():
    st = [lib.get(FRONT, "/dead/x")[0] for _ in range(10)]
    ok = check("a backend that refuses: 502", all(x == 502 for x in st), f"{st}")
    st = [lib.get(FRONT, "/slow/1600")[0] for _ in range(5)]
    ok &= check("a backend that stalls: 504", all(x == 504 for x in st), f"{st}")
    for _ in range(10):
        lib.request(FRONT, b"GET /close/200000 HTTP/1.1\r\nHost: x\r\n\r\n", timeout=3)
    return ok


def tls_flows():
    ctx = tls_ctx(["http/1.1"])
    ok = 0
    for _ in range(20):
        out = lib.request(TLSP, b"GET /5000 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", tls=ctx)
        ok += out.startswith(b"HTTP/1.1 200") and len(out) > 5000
    for _ in range(10):
        s = conn(TLSP); s.sendall(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"\x00" * 40); s.close()
        s = conn(TLSP); s.sendall(b"GET / HTTP/1.1\r\n\r\n"); s.close()
        s = conn(TLSP); s.close()
        s = ctx.wrap_socket(conn(TLSP), server_hostname="localhost"); lib.rst(s)
        s = ctx.wrap_socket(conn(TLSP), server_hostname="localhost")
        s.sendall(b"GET /2000000 HTTP/1.1\r\nHost: localhost\r\n\r\n"); s.recv(100); lib.rst(s)
    return check("TLS requests answered", ok == 20, f"{ok}/20")


def h2_session(sock):
    c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    c.initiate_connection()
    sock.sendall(c.data_to_send())
    return c


def h2_run(sock, c, want, reset_after=None):
    """read until want streams ended (or reset_after bytes of data: reset all)"""
    ended, data = set(), 0
    end = time.monotonic() + 8
    while len(ended) < want and time.monotonic() < end:
        x = sock.recv(65536)
        if not x:
            break
        for ev in c.receive_data(x):
            if isinstance(ev, h2.events.DataReceived):
                data += len(ev.data)
                c.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            elif isinstance(ev, (h2.events.StreamEnded, h2.events.StreamReset)):
                ended.add(ev.stream_id)
        if reset_after is not None and data >= reset_after:
            for sid in list(c.streams):
                try:
                    c.reset_stream(sid)
                except Exception:
                    pass
            sock.sendall(c.data_to_send())
            return ended
        sock.sendall(c.data_to_send())
    return ended


def h2_flows():
    ok = 0
    for tls in (True, False):
        for _ in range(5):
            if tls:
                s = tls_ctx(["h2"]).wrap_socket(conn(TLSP), server_hostname="localhost")
            else:
                s = conn()
            c = h2_session(s)
            for i in range(30):
                c.send_headers(1 + 2 * i, [(":method", "GET"), (":path", f"/{(i * 7919) % 90000}"),
                                           (":scheme", "https" if tls else "http"), (":authority", "localhost")],
                               end_stream=True)
            s.sendall(c.data_to_send())
            ok += len(h2_run(s, c, 30)) == 30
            c.close_connection()
            s.sendall(c.data_to_send())
            s.close()
        # streams reset while their answers come, a connection dropped with
        # streams open, one reset
        for how in ("reset", "drop", "rst"):
            s = tls_ctx(["h2"]).wrap_socket(conn(TLSP), server_hostname="localhost") if tls else conn()
            c = h2_session(s)
            for i in range(20):
                c.send_headers(1 + 2 * i, [(":method", "GET"), (":path", "/1500000"),
                                           (":scheme", "https" if tls else "http"), (":authority", "localhost")],
                               end_stream=True)
            s.sendall(c.data_to_send())
            if how == "reset":
                h2_run(s, c, 20, reset_after=100000)
                time.sleep(0.1)
                s.close()
            elif how == "drop":
                s.recv(5000)
                s.close()
            else:
                s.recv(5000)
                lib.rst(s)
    return check("HTTP/2 streams answered (TLS and h2c)", ok == 10, f"{ok}/10")


def websocket():
    ok = 0
    for i in range(20):
        s = conn()
        s.sendall(b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
        head, rest = lib.read_head(s)
        if head and head.startswith(b"HTTP/1.1 101"):
            s.sendall(b"\x81\x85\x00\x00\x00\x00hello")
            got = rest
            while len(got) < 7:
                got += s.recv(100)
            ok += got.endswith(b"hello")
        if i % 2:
            lib.rst(s)
        else:
            s.close()
    return check("WebSocket relayed", ok == 20, f"{ok}/20")


WORKERS = 2
FLOWS = [keepalive, closed, bodies, pipelined, aborts, timeouts, backend_failures, tls_flows, h2_flows, websocket]


def fds_less_idle(o):
    c = o.census()
    return o.fds() - c.get("upstream_idle", 0)


def main():
    lib.serve(BACK, lib.http_backend)
    o = lib.Okena(CONF, workers=WORKERS)
    crt, key = lib.cert(o.dir)
    o.conf.write_text(o.conf.read_text().replace("{crt}", str(crt)).replace("{key}", str(key)))
    with o:
        base = o.settled()
        fd0 = fds_less_idle(o)
        check("census on", "sessions" in base and base.get("broken_free_lists") == 0, f"{base}")
        rounds = []
        n = max(3, int(os.environ.get("LEAK_ROUNDS", "4")))
        for r in range(n):
            for flow in FLOWS:
                flow()
                if not o.alive():
                    check(f"okena alive after {flow.__name__}", False, o.logged()[-2000:])
                    lib.done("leaks " + o.engine)
                o.back_to(base, f"{flow.__name__} (round {r + 1})")
            o.settled()
            rounds.append((o.rss_kib(), fds_less_idle(o)))
            print(f"     round {r + 1}: {rounds[-1][0]} KiB private, {rounds[-1][1]} descriptors, "
                  f"{o.rss_by_process()}", flush=True)
        check("descriptors back after every round", all(f <= fd0 for _, f in rounds), f"{fd0} at the start, {rounds}")
        # Memory is a coarse check: the exact ones are the census and the
        # descriptors. A worker keeps the buffers of the last HR_SLACK (1024)
        # sessions it freed resident (proxy.inc: the free list hands them out
        # first), and a session reused as TLS, HTTP/2 or plain HTTP touches
        # other parts of its 512 KiB each time, so resident memory creeps up
        # to a ceiling over many rounds. From the second round on it may not
        # grow by more than 1 MiB a worker.
        grew = rounds[-1][0] - rounds[1][0]
        check(f"memory flat from round 2 to {n}", grew <= 1024 * WORKERS, f"{grew} KiB more")
        c = o.census()
        check("no free list broken", c.get("broken_free_lists") == 0, f"{c}")
        check("no worker died", "exited" not in o.logged() and "killed" not in o.logged(),
              o.logged()[-2000:])
    lib.done("leaks " + o.engine)


if __name__ == "__main__":
    main()

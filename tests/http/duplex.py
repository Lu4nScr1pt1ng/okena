#!/usr/bin/env python3
"""A request body beside the response when only the client side is a stream
(HTTP/2 or HTTP/3) and the backend speaks HTTP/1.1, on one engine
(argument): a backend that answers before reading an 8 MB body is heard at
once; one that echoes each piece as it reads it gets the next piece only
after the client saw the last one's echo (both ways at once); an ordinary
upload arrives whole; the connection an early answer cut short is not
reused. aioquic and h2 come from build/qenv."""
import asyncio
import hashlib
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BIN = ROOT / "build" / "okena"
VENV = ROOT / "build" / "qenv" / "bin" / "python"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
sys.stdout.reconfigure(line_buffering=True)

try:
    import h2.config
    import h2.connection
    import h2.events
    from aioquic.asyncio import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
except ImportError:
    if VENV.exists() and sys.executable != str(VENV):
        os.execv(str(VENV), [str(VENV), "-I", __file__] + sys.argv[1:])
    print("skip duplex: no aioquic/h2 (build/qenv)")
    sys.exit(0)

BASE = 29000 + os.getpid() % 90 * 10 + (5 if ENGINE == "epoll" else 0)
H2P, H3P, BACK = BASE, BASE + 1, BASE + 2
BIG = 8 << 20
PIECES = [bytes([65 + i]) * 3000 for i in range(5)]
failures = 0
conns = []          # the backend's connections, as accepted (port, path of each request)


def check(what, ok, more=""):
    global failures
    print(("ok   " if ok else "FAIL ") + what + ("" if ok else f": {more}"))
    failures += not ok


def backend_conn(c, peer):
    f = c.makefile("rb")
    seen = []
    conns.append((peer, seen))
    try:
        while True:
            line = f.readline()
            if not line:
                return
            method, path, _ = line.decode().split(" ", 2)
            seen.append(path)
            n, chunked = 0, False
            while True:
                h = f.readline()
                if h in (b"\r\n", b""):
                    break
                k, v = h.decode().split(":", 1)
                if k.lower() == "content-length":
                    n = int(v)
                if k.lower() == "transfer-encoding" and "chunked" in v.lower():
                    chunked = True

            def pieces():
                """the body as it comes: chunks, or reads of its length"""
                if chunked:
                    while True:
                        size = int(f.readline().split(b";")[0], 16)
                        if not size:
                            f.readline()
                            return
                        yield f.read(size)
                        f.readline()
                left = n
                while left:
                    d = f.read1(min(left, 65536))
                    if not d:
                        return
                    left -= len(d)
                    yield d
            if path == "/hold":          # never reads, never answers (okena must)
                time.sleep(5)
                return
            if path == "/early":         # answer, read nothing, hold it a while
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nearly")
                time.sleep(3)
                return
            if path == "/echo":          # each piece back as it comes
                c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                for d in pieces():
                    if d:
                        c.sendall(b"%x\r\n" % len(d) + d + b"\r\n")
                c.sendall(b"0\r\n\r\n")
                continue
            body = b"".join(pieces())
            r = hashlib.md5(body).hexdigest().encode() + b" %d" % len(body)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(r) + r)
    except OSError:
        pass
    finally:
        c.close()


def backend():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", BACK))
    s.listen(64)
    while True:
        c, a = s.accept()
        threading.Thread(target=backend_conn, args=(c, a[1]), daemon=True).start()


class H2:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", H2P), timeout=10)
        self.c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
        self.c.initiate_connection()
        self.flush()

    def flush(self):
        d = self.c.data_to_send()
        if d:
            self.s.sendall(d)

    def events(self):
        out = []
        for e in self.c.receive_data(self.s.recv(65536)):
            if isinstance(e, h2.events.DataReceived):
                self.c.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
            out.append(e)
        self.flush()
        return out

    def head(self, path, n, chunked=False):
        sid = self.c.get_next_available_stream_id()
        h = [(":method", "POST"), (":scheme", "http"), (":authority", "x"), (":path", path)]
        if not chunked:
            h.append(("content-length", str(n)))
        self.c.send_headers(sid, h)
        self.flush()
        return sid

    def push(self, sid, data, end=False):
        """as much of data as the windows take now: the rest"""
        while data:
            room = min(self.c.local_flow_control_window(sid), self.c.max_outbound_frame_size)
            if room <= 0:
                break
            self.c.send_data(sid, data[:room], end_stream=end and len(data) <= room)
            data = data[room:]
        self.flush()
        return data


def h2_early(path="/early", chunked=False):
    """the 8 MB body pushed as windows allow; the answer must come before it all went"""
    k = H2()
    sid = k.head(path, BIG, chunked)
    rest, status, body, t0 = b"\0" * BIG, None, b"", time.monotonic()
    k.s.settimeout(0.2)
    while time.monotonic() - t0 < 10:
        rest = k.push(sid, rest, end=True)
        try:
            evs = k.events()
        except socket.timeout:
            continue
        for e in evs:
            if isinstance(e, h2.events.ResponseReceived):
                status = dict(e.headers)[b":status"]
            elif isinstance(e, h2.events.DataReceived):
                body += e.data
            elif isinstance(e, (h2.events.StreamEnded, h2.events.StreamReset)):
                k.s.close()
                return status, body, len(rest)
    k.s.close()
    return status, body, len(rest)


def h2_echo(chunked=False):
    k = H2()
    sid = k.head("/echo", sum(map(len, PIECES)), chunked)
    got, rounds = b"", 0
    for i, p in enumerate(PIECES):
        k.push(sid, p, end=i == len(PIECES) - 1)
        want = b"".join(PIECES[:i + 1])
        t0 = time.monotonic()
        while len(got) < len(want) and time.monotonic() - t0 < 5:
            for e in k.events():
                if isinstance(e, h2.events.DataReceived):
                    got += e.data
        rounds += got == want
    k.s.close()
    return rounds


def h2_md5(path="/md5", n=3 << 20, chunked=False):
    k = H2()
    data = os.urandom(n)
    sid = k.head(path, n, chunked)
    rest, body, done = data, b"", False
    k.s.settimeout(5)
    while not done:
        rest = k.push(sid, rest, end=True)
        for e in k.events():
            if isinstance(e, h2.events.DataReceived):
                body += e.data
            elif isinstance(e, h2.events.StreamEnded):
                done = True
    k.s.close()
    return body == hashlib.md5(data).hexdigest().encode() + b" %d" % n


class Q(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3 = H3Connection(self._quic)
        self.status, self.data, self.ended = None, b"", False

    def quic_event_received(self, e):
        for x in self.h3.handle_event(e):
            if isinstance(x, HeadersReceived):
                self.status = dict(x.headers)[b":status"]
            elif isinstance(x, DataReceived):
                self.data += x.data
                self.ended |= x.stream_ended


async def h3(kind, chunked=False):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE,
                            server_name="duplex.test")
    async with connect("127.0.0.1", H3P, configuration=cfg, create_protocol=Q) as c:
        sid = c._quic.get_next_available_stream_id()
        n = BIG if kind == "early" else sum(map(len, PIECES))
        h = [(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"duplex.test"),
             (b":path", b"/" + kind.encode())]
        if not chunked:
            h.append((b"content-length", str(n).encode()))
        c.h3.send_headers(sid, h)
        c.transmit()
        if kind == "early":
            c.h3.send_data(sid, b"\0" * BIG, end_stream=True)    # queued: flow control lets it out
            c.transmit()
            t0 = time.monotonic()
            while not c.ended and time.monotonic() - t0 < 10:
                await asyncio.sleep(0.01)
            return c.status, c.data
        rounds = 0
        for i, p in enumerate(PIECES):
            c.h3.send_data(sid, p, end_stream=i == len(PIECES) - 1)
            c.transmit()
            want = b"".join(PIECES[:i + 1])
            t0 = time.monotonic()
            while len(c.data) < len(want) and time.monotonic() - t0 < 5:
                await asyncio.sleep(0.005)
            rounds += c.data == want
        return rounds


def main():
    threading.Thread(target=backend, daemon=True).start()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-duplex-"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", tmp / "k.pem", "-out", tmp / "c.pem", "-days", "2", "-subj", "/CN=duplex.test",
                    "-addext", "subjectAltName=DNS:duplex.test"], check=True, capture_output=True)
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ overload off; drain delay=0s timeout=1s; workers 1; io_engine {ENGINE} }}
http 127.0.0.1:{H2P} {{
    http2 on
    route /small/* {{ body_size 64KiB; rewrite path /small/{{*}} -> /{{*}}; to 127.0.0.1:{BACK} }}
    route /* {{ to 127.0.0.1:{BACK} }}
}}
http 127.0.0.1:{H3P} {{
    http3 on
    tls {{ cert {tmp / 'c.pem'}; key {tmp / 'k.pem'} }}
    route /* {{ to 127.0.0.1:{BACK} }}
}}
""")
    log = open(tmp / "okena.log", "w+")
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=log)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", H2P), timeout=1).close()
                break
            except OSError:
                time.sleep(0.05)
        status, body, left = h2_early()
        check("HTTP/2 to HTTP/1.1: a backend that answers before reading the 8 MB body is heard at once",
              status == b"200" and body == b"early" and left > 0, (status, body, left))
        check("HTTP/2 to HTTP/1.1: each piece's echo before the next piece goes (both ways at once)",
              h2_echo() == len(PIECES))
        check("HTTP/2 to HTTP/1.1: a 3 MB upload whole", h2_md5())
        check("  the next one on a connection the early answer did not cut", h2_md5(n=100000))
        early = [paths for _, paths in conns if "/early" in paths]
        check("  the connection cut short was not reused", all(paths == ["/early"] for paths in early), early)
        status, body, left = h2_early(chunked=True)
        check("HTTP/2 to HTTP/1.1, chunked (no length): the early answer heard at once",
              status == b"200" and body == b"early" and left > 0, (status, body, left))
        check("HTTP/2 to HTTP/1.1, chunked: each piece's echo before the next piece goes",
              h2_echo(chunked=True) == len(PIECES))
        check("  a 3 MB chunked upload whole", h2_md5(chunked=True))
        status, body, left = h2_early("/small/hold", chunked=True)
        check("  chunked past the route's body_size: okena's 413, the backend never answering",
              status == b"413", (status, body[:60], left))
        status, body = asyncio.run(h3("early"))
        check("HTTP/3 to HTTP/1.1: the early answer heard at once", status == b"200" and body == b"early",
              (status, body))
        check("HTTP/3 to HTTP/1.1: each piece's echo before the next piece goes",
              asyncio.run(h3("echo")) == len(PIECES))
        check("HTTP/3 to HTTP/1.1, chunked: each piece's echo before the next piece goes",
              asyncio.run(h3("echo", chunked=True)) == len(PIECES))
        log.seek(0)
        bad = [ln for ln in log.read().splitlines() if "killed" in ln or "died" in ln]
        check("no worker lost", not bad, bad)
    finally:
        p.terminate()
        p.wait(10)
    print(f"duplex {ENGINE}: {'all passed' if not failures else f'{failures} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

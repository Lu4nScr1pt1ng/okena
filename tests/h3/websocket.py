#!/usr/bin/env python3
"""WebSocket over HTTP/3 (RFC 9220), on one engine (argument): okena's
SETTINGS say ENABLE_CONNECT_PROTOCOL; an extended CONNECT (:protocol
websocket) on a request stream becomes an HTTP/1.1 upgrade to the backend
with okena's own Sec-WebSocket-Key; the backend's 101 is the stream's 200,
without its answer key or hop-by-hop fields; bytes go both ways as DATA,
large ones too, until the backend closes (FIN); a backend that refuses is
answered as it says; several at once on one connection. aioquic comes from
build/qenv."""
import base64
import hashlib
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"
VENV = ROOT / "build" / "qenv" / "bin" / "python"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
sys.stdout.reconfigure(line_buffering=True)

try:
    import asyncio
    from aioquic.asyncio import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
except ImportError:
    if VENV.exists() and sys.executable != str(VENV):
        os.execv(str(VENV), [str(VENV), "-I", __file__] + sys.argv[1:])
    print("skip h3 websocket: no aioquic (build/qenv)")
    sys.exit(0)

BASE = 23000 + os.getpid() % 90 * 10 + (5 if ENGINE == "epoll" else 0)
BACK, H3P = BASE, BASE + 1
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
failures = 0
heads = []
BOTH_DOWN = os.urandom(400000)
BOTH_UP_LEN = 300000


def check(what, ok, more=""):
    global failures
    print(("ok   " if ok else "FAIL ") + what + ("" if ok else f": {more}"))
    failures += not ok


def backend():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", BACK))
    s.listen(64)

    def handle(c):
        try:
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = c.recv(4096)
                if not d:
                    return
                buf += d
            head, rest = buf.split(b"\r\n\r\n", 1)
            lines = head.split(b"\r\n")
            fields = {k.strip().lower(): v.strip() for k, v in (l.split(b":", 1) for l in lines[1:])}
            heads.append((lines[0], fields))
            if lines[0].startswith(b"GET /refuse"):
                c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno")
                return
            key = fields.get(b"sec-websocket-key", b"")
            accept = base64.b64encode(hashlib.sha1(key + GUID).digest())
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
            if lines[0].startswith(b"GET /close"):
                c.sendall(b"bye")
                return
            if lines[0].startswith(b"GET /both"):
                # 400 KB of its own first, not reading: the client's bytes wait in
                # okena's queue while the answer fills the stream's send ring
                c.sendall(BOTH_DOWN)
                got = rest
                while len(got) < BOTH_UP_LEN:
                    d = c.recv(65536)
                    if not d:
                        return
                    got += d
                c.sendall(hashlib.sha256(got[:BOTH_UP_LEN]).hexdigest().encode())
                return
            if rest:
                c.sendall(rest)
            while True:
                d = c.recv(65536)
                if not d:
                    return
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


class Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3 = H3Connection(self._quic)
        self.events = asyncio.Queue()

    def quic_event_received(self, e):
        for x in self.h3.handle_event(e):
            self.events.put_nowait(x)


async def run():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name="ws.test")
    async with connect("127.0.0.1", H3P, configuration=cfg, create_protocol=Client) as c:
        # okena's SETTINGS: wait for them, then look
        for _ in range(50):
            if c.h3._received_settings is not None:
                break
            await asyncio.sleep(0.02)
        st = c.h3._received_settings or {}
        check("SETTINGS: ENABLE_CONNECT_PROTOCOL", st.get(0x08) == 1, str(st))

        def open_ws(path):
            sid = c._quic.get_next_available_stream_id()
            c.h3.send_headers(sid, [(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"),
                                    (b":authority", b"ws.test"), (b":path", path.encode()),
                                    (b"sec-websocket-version", b"13"), (b"origin", b"https://ws.test")])
            c.transmit()
            return sid

        state = {}

        async def until(pred, timeout=4):
            loop = asyncio.get_running_loop()
            end = loop.time() + timeout
            while not pred():
                left = end - loop.time()
                if left <= 0:
                    return False
                try:
                    e = await asyncio.wait_for(c.events.get(), left)
                except asyncio.TimeoutError:
                    return False
                s = state.setdefault(e.stream_id, {"head": None, "data": b"", "ended": False})
                if isinstance(e, HeadersReceived):
                    s["head"] = dict(e.headers)
                    s["ended"] |= e.stream_ended
                elif isinstance(e, DataReceived):
                    s["data"] += e.data
                    s["ended"] |= e.stream_ended
            return True

        st_ = lambda sid: state.setdefault(sid, {"head": None, "data": b"", "ended": False})
        sid = open_ws("/echo")
        await until(lambda: st_(sid)["head"] is not None)
        h = st_(sid)["head"] or {}
        check("extended CONNECT: the backend's 101 is the stream's 200", h.get(b":status") == b"200", str(h))
        check("  without its answer key or hop-by-hop fields",
              b"sec-websocket-accept" not in h and b"upgrade" not in h and b"connection" not in h, str(h))
        line, f = heads[-1] if heads else (b"", {})
        check("the backend: GET with an upgrade, okena's own 16-byte key, the client's fields",
              line == b"GET /echo HTTP/1.1" and f.get(b"upgrade", b"").lower() == b"websocket"
              and len(base64.b64decode(f.get(b"sec-websocket-key", b"") or b"==")) == 16
              and f.get(b"sec-websocket-version") == b"13" and f.get(b"host") == b"ws.test", f"{line} {f}")
        frame = b"\x81\x05hello"
        c.h3.send_data(sid, frame, False)
        c.transmit()
        await until(lambda: len(st_(sid)["data"]) >= len(frame))
        check("bytes there and back as DATA", st_(sid)["data"] == frame, repr(st_(sid)["data"][:40]))
        big = os.urandom(300000)
        st_(sid)["data"] = b""
        c.h3.send_data(sid, big, False)
        c.transmit()
        await until(lambda: len(st_(sid)["data"]) >= len(big), 10)
        check("300 KB there and back, intact", st_(sid)["data"] == big, str(len(st_(sid)["data"])))
        # both ways at once: the answer fills the ring while the upload waits
        sid = open_ws("/both")
        await until(lambda: st_(sid)["head"] is not None)
        up = os.urandom(BOTH_UP_LEN)
        c.h3.send_data(sid, up, False)
        c.transmit()
        want = len(BOTH_DOWN) + 64
        await until(lambda: len(st_(sid)["data"]) >= want, 15)
        d = st_(sid)["data"]
        check("400 KB down while 300 KB go up, at once: both intact (the ring wrote over the queue)",
              d[:len(BOTH_DOWN)] == BOTH_DOWN and d[len(BOTH_DOWN):] == hashlib.sha256(up).hexdigest().encode(),
              f"{len(d)} down ok {d[:len(BOTH_DOWN)] == BOTH_DOWN}")
        # several at once
        sids = [open_ws(f"/echo{i}") for i in range(4)]
        await until(lambda: all(st_(x)["head"] is not None for x in sids))
        for i, x in enumerate(sids):
            c.h3.send_data(x, b"m%d" % i, False)
        c.transmit()
        await until(lambda: all(len(st_(x)["data"]) >= 2 for x in sids))
        check("four at once on one connection, each its own",
              [st_(x)["data"] for x in sids] == [b"m%d" % i for i in range(4)], str([st_(x)["data"] for x in sids]))
        sid = open_ws("/close")
        await until(lambda: st_(sid)["ended"])
        check("the backend closes: its last bytes, then FIN", st_(sid)["data"] == b"bye" and st_(sid)["ended"],
              str(st_(sid)))
        sid = open_ws("/refuse")
        await until(lambda: st_(sid)["ended"])
        h = st_(sid)["head"] or {}
        check("a backend that refuses: its answer", h.get(b":status") == b"403" and st_(sid)["data"] == b"no", str(st_(sid)))
        # :protocol other than websocket (no connect-udp routes here): refused, the connection stays
        sid = c._quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [(b":method", b"CONNECT"), (b":protocol", b"bogus"), (b":scheme", b"https"),
                                (b":authority", b"ws.test"), (b":path", b"/x")], end_stream=True)
        c.transmit()
        await until(lambda: st_(sid)["head"] is not None or st_(sid)["ended"], 2)
        sid2 = open_ws("/echo")
        await until(lambda: st_(sid2)["head"] is not None)
        check("an unknown :protocol refused, the connection still serves",
              (st_(sid2)["head"] or {}).get(b":status") == b"200", str(st_(sid2)))


def main():
    threading.Thread(target=backend, daemon=True).start()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-h3ws-"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", tmp / "k.pem", "-out", tmp / "c.pem", "-days", "2", "-subj", "/CN=ws.test",
                    "-addext", "subjectAltName=DNS:ws.test"], check=True, capture_output=True)
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ overload off; drain delay=0s timeout=1s; workers 1; io_engine {ENGINE} }}
http 127.0.0.1:{H3P} {{
    http3 on
    tls {{ cert {tmp / 'c.pem'}; key {tmp / 'k.pem'} }}
    route /* {{ to 127.0.0.1:{BACK} }}
}}
""")
    log = open(tmp / "log", "w+")
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=log)
    try:
        import time
        for _ in range(100):
            log.seek(0)
            if "started with" in log.read():
                break
            time.sleep(0.05)
        asyncio.run(asyncio.wait_for(run(), 40))
    except Exception as e:      # (a hang or a crash of the client: one failure, said)
        check("the client ran to its end", False, repr(e))
    finally:
        p.terminate()
        p.wait()
        if failures:
            log.seek(0)
            print(log.read()[-2000:])
    print(f"h3 websocket ({ENGINE}): " + ("all passed" if not failures else f"{failures} failed"))
    sys.exit(1 if failures else 0)


main()

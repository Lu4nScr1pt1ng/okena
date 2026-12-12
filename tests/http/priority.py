#!/usr/bin/env python3
"""Extensible priorities (RFC 9218) on one engine (argument): four large
answers on one connection, three at u=6 and the last at u=0, by the request's
`priority` field or by a PRIORITY_UPDATE frame; the urgent one must end
first. Over HTTP/2 the client opens its window only once all four heads are
in, so what okena's waiting list does decides the order; over HTTP/3 the
sender picks the most urgent stream. Without priorities, no promise (only
that all four come whole). aioquic and h2 come from build/qenv."""
import asyncio
import http.server
import os
import pathlib
import random
import socket
import socketserver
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
    import h2.settings
    from aioquic.asyncio import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection, encode_frame
    from aioquic.h3.events import DataReceived
    from aioquic.quic.configuration import QuicConfiguration
except ImportError:
    if VENV.exists() and sys.executable != str(VENV):
        os.execv(str(VENV), [str(VENV), "-I", __file__] + sys.argv[1:])
    print("skip priority: no aioquic/h2 (build/qenv)")
    sys.exit(0)

BASE = 28000 + os.getpid() % 90 * 10 + (5 if ENGINE == "epoll" else 0)
H2P, H3P, BACK = BASE, BASE + 1, BASE + 2
SIZE = 2_000_000
STEP = 65536                    # HTTP/3: the window opened this much at a time
NAMES = (("a", 6), ("b", 6), ("c", 6), ("urgent", 0))
# identical heads (the second made from the first, kept): its priority too;
# a field-less one (u=3) goes before both
SAME = (("a", 5), ("b", 5), ("plain", None))
last_req = 0.0
failures = 0


def check(what, ok, more=""):
    global failures
    print(("ok   " if ok else "FAIL ") + what + ("" if ok else f": {more}"))
    failures += not ok


class Back(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        n = int(self.path.rsplit("/", 1)[1])
        b = random.Random(n).randbytes(n)
        # every request of a batch here before any answer: priorities order
        # answers that wait together, and one whose request came late (a slow
        # machine) would otherwise just go last, whatever its priority
        global last_req
        last_req = time.monotonic()
        while time.monotonic() - last_req < 0.1:
            time.sleep(0.01)
        self.send_response(200)
        self.send_header("Content-Length", str(n))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def v(n):
    if n < 64:
        return bytes([n])
    if n < 16384:
        return (0x4000 | n).to_bytes(2, "big")
    return (0x80000000 | n).to_bytes(4, "big")


def over_h2(mode, names=NAMES):
    """mode: none, field or update: (the order the streams ended, sizes ok,
    whether okena said NO_RFC7540_PRIORITIES)"""
    s = socket.create_connection(("127.0.0.1", H2P), timeout=10)
    c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    c.local_settings = h2.settings.Settings(client=True, initial_values={
        h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 0})
    c.initiate_connection()
    s.sendall(c.data_to_send())
    ids, raw = {}, b""
    for name, u in names:
        sid = c.get_next_available_stream_id()
        h = [(":method", "GET"), (":scheme", "http"), (":authority", "x"), (":path", f"/big/{SIZE}")]
        if mode == "field" and u is not None:
            h.append(("priority", f"u={u}"))
        c.send_headers(sid, h, end_stream=True)
        ids[sid] = name
        if mode == "update":     # PRIORITY_UPDATE (type 0x10) on stream 0
            p = sid.to_bytes(4, "big") + f"u={u}".encode()
            raw += len(p).to_bytes(3, "big") + bytes([0x10, 0]) + bytes(4) + p
    s.sendall(c.data_to_send() + raw)
    heads, order, sizes, opened = set(), [], {}, False
    end = time.monotonic() + 20
    while len(order) < len(names) and time.monotonic() < end:
        d = s.recv(65536)
        if not d:
            break
        for e in c.receive_data(d):
            if isinstance(e, h2.events.ResponseReceived):
                heads.add(e.stream_id)
            elif isinstance(e, h2.events.DataReceived):
                sizes[e.stream_id] = sizes.get(e.stream_id, 0) + len(e.data)
                c.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
            elif isinstance(e, h2.events.StreamEnded):
                order.append(ids[e.stream_id])
        if not opened and len(heads) == len(names):     # all four waiting: open
            c.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 65535})
            opened = True
        s.sendall(c.data_to_send())
    said = c.remote_settings.get(9) == 1
    s.close()
    return order, all(sizes.get(i) == SIZE for i in ids), said


class H3(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3 = H3Connection(self._quic)
        self.order, self.sizes = [], {}

    def quic_event_received(self, e):
        for x in self.h3.handle_event(e):
            if isinstance(x, DataReceived):
                self.sizes[x.stream_id] = self.sizes.get(x.stream_id, 0) + len(x.data)
                if x.stream_ended:
                    self.order.append(x.stream_id)


async def over_h3(mode, names=NAMES):
    # (a connection window of 0 until every answer waits in okena, then a
    # large one, as over_h2 does: okena then picks whose bytes go by their
    # priorities; with a window open from the start each went out as it came,
    # the first to come first, and the order said nothing)
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE,
                            server_name="prio.test", max_data=0)
    async with connect("127.0.0.1", H3P, configuration=cfg, create_protocol=H3) as c:
        ids = {}
        for name, u in names:
            sid = c._quic.get_next_available_stream_id()
            h = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.test"),
                 (b":path", f"/big/{SIZE}".encode())]
            if mode == "field" and u is not None:
                h.append((b"priority", f"u={u}".encode()))
            c.h3.send_headers(sid, h, end_stream=True)
            ids[sid] = name
            if mode == "update":     # PRIORITY_UPDATE (0xF0700) on the control stream
                c._quic.send_stream_data(c.h3._local_control_stream_id,
                                         encode_frame(0xF0700, v(sid) + f"u={u}".encode()))
        c.transmit()
        await asyncio.sleep(0.5)
        # then the window opens 64 KiB at a time, each step once the last is
        # taken: the client stays the slower side, every answer has bytes
        # waiting in okena at each step, and the step goes by priority (a
        # window opened wide made the backend the slower side: whose bytes
        # came back first from it then went, and the order said nothing)
        lim = c._quic._local_max_data
        orig = c._quic._write_connection_limits

        def limits(builder, space):     # aioquic's, without its own doubling
            used, lim.used = lim.used, 0
            try:
                orig(builder=builder, space=space)
            finally:
                lim.used = used
        c._quic._write_connection_limits = limits
        lim.value = STEP
        c.transmit()
        end = time.monotonic() + 20
        while len(c.order) < len(names) and time.monotonic() < end:
            if lim.value - lim.used < STEP // 2:
                lim.value += STEP
                c.transmit()
            await asyncio.sleep(0.002)
        return [ids[i] for i in c.order], all(c.sizes.get(i) == SIZE for i in ids)


def main():
    srv = Server(("127.0.0.1", BACK), Back)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-prio-"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", tmp / "k.pem", "-out", tmp / "c.pem", "-days", "2", "-subj", "/CN=prio.test",
                    "-addext", "subjectAltName=DNS:prio.test"], check=True, capture_output=True)
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ overload off; drain delay=0s timeout=1s; workers 1; io_engine {ENGINE} }}
http 127.0.0.1:{H2P} {{
    http2 on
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
        order, whole, said = over_h2("none")
        check("HTTP/2 without priorities: all four whole; SETTINGS_NO_RFC7540_PRIORITIES said",
              len(order) == 4 and whole and said, (order, whole, said))
        order, whole, _ = over_h2("field")
        check("HTTP/2 `priority: u=0` on the last: it ends first", order[:1] == ["urgent"] and whole,
              (order, whole))
        order, whole, _ = over_h2("update")
        check("HTTP/2 PRIORITY_UPDATE u=0 for the last: it ends first", order[:1] == ["urgent"] and whole,
              (order, whole))
        order, whole = asyncio.run(over_h3("none"))
        check("HTTP/3 without priorities: all four whole", len(order) == 4 and whole, (order, whole))
        order, whole = asyncio.run(over_h3("field"))
        check("HTTP/3 `priority: u=0` on the last: it ends first", order[:1] == ["urgent"] and whole,
              (order, whole))
        order, whole, _ = over_h2("field", SAME)
        check("HTTP/2 a head the same as the last keeps its priority: the field-less (u=3) first",
              order[:1] == ["plain"] and whole, (order, whole))
        order, whole = asyncio.run(over_h3("field", SAME))
        check("HTTP/3 a head the same as the last keeps its priority: the field-less (u=3) first",
              order[:1] == ["plain"] and whole, (order, whole))
        order, whole = asyncio.run(over_h3("update"))
        check("HTTP/3 PRIORITY_UPDATE u=0 for the last (control stream): it ends first",
              order[:1] == ["urgent"] and whole, (order, whole))
        log.seek(0)
        bad = [ln for ln in log.read().splitlines() if "killed" in ln or "died" in ln]
        check("no worker lost", not bad, bad)
    finally:
        p.terminate()
        p.wait(10)
        srv.shutdown()
    print(f"priority {ENGINE}: {'all passed' if not failures else f'{failures} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

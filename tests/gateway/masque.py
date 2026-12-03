#!/usr/bin/env python3
"""MASQUE (CONNECT-UDP, RFC 9298) on one engine (argument): `tunnel udp` on a
route takes HTTP/1.1's Upgrade: connect-udp, HTTP/2's and HTTP/3's extended
CONNECT; datagrams to a UDP echo and back as capsules (RFC 9297), and over
HTTP/3 as QUIC DATAGRAMs when the client takes them; what is refused. And the
client side: a udp listener whose pool says `masque relay` sends its flows
through okena's own HTTP/3 listener as the proxy (QUIC DATAGRAMs both ways).

Runs in a namespace of its own (run_all's): the echo listens on 10.99.0.1
and fd00::99, private addresses (`private=on`), as loopback is never a
tunnel's target. aioquic and h2 come from build/qenv."""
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
    import asyncio
    import h2.config
    import h2.connection
    import h2.events
    from aioquic.asyncio import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, DatagramReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
except ImportError:
    if VENV.exists() and sys.executable != str(VENV):
        os.execv(str(VENV), [str(VENV), "-I", __file__] + sys.argv[1:])
    print("skip masque: no aioquic/h2 (build/qenv)")
    sys.exit(0)

BASE = 27000 + os.getpid() % 90 * 10 + (5 if ENGINE == "epoll" else 0)
H1, H3P, ECHO, OTHER = BASE, BASE + 1, BASE + 2, BASE + 3
UDPL, UDPL6, UDPR = BASE + 40, BASE + 41, BASE + 42     # (run_all: a namespace each)
V4, V6 = "10.99.0.1", "fd00::99"
failures = 0


def check(what, ok, more=""):
    global failures
    print(("ok   " if ok else "FAIL ") + what + ("" if ok else f": {more}"))
    failures += not ok


def addresses():
    """The echo's addresses on lo (in run_all's namespace we are its root)."""
    r1 = subprocess.run(["ip", "addr", "add", V4 + "/32", "dev", "lo"], capture_output=True)
    r2 = subprocess.run(["ip", "-6", "addr", "add", V6 + "/128", "dev", "lo", "nodad"], capture_output=True)
    ok = r1.returncode == 0 or b"File exists" in r1.stderr
    ok6 = r2.returncode == 0 or b"File exists" in r2.stderr
    return ok, ok6


ECHOED = {}     # (address, port) of each echo: datagrams it took (diagnostics)


def echo(s):
    """(bound before okena starts: a datagram before the bind would draw an
    ICMP unreachable, and the flow's answers would never come)"""
    me = s.getsockname()[:2]
    while True:
        d, a = s.recvfrom(65536)
        ECHOED[me] = ECHOED.get(me, 0) + 1
        s.sendto(b"echo:" + d, a)


def v(n):
    if n < 64:
        return bytes([n])
    if n < 16384:
        return (0x4000 | n).to_bytes(2, "big")
    return (0x80000000 | n).to_bytes(4, "big")


def cap(p):
    return b"\x00" + v(len(p) + 1) + b"\x00" + p


def caps(buf):
    """Whole DATAGRAM capsules' payloads (context 0 stripped), the rest."""
    out = []
    while len(buf) >= 2:
        t = buf[0]
        n = 1 << (buf[1] >> 6)
        if len(buf) < 1 + n:
            break
        ln = int.from_bytes(bytes([buf[1] & 0x3F]) + buf[2:1 + n], "big")
        if len(buf) < 1 + n + ln:
            break
        if t == 0:
            out.append(buf[2 + n:1 + n + ln])
        buf = buf[1 + n + ln:]
    return out, buf


MSGS = [b"hello", b"x" * 1200, b"third"]
WANT = [b"echo:" + m for m in MSGS]
DG_MSGS = [b"hello", b"x" * 1000, b"third"]         # (in aioquic's 1200-byte packets)


def path(host, port=ECHO):
    return f"/.well-known/masque/udp/{host}/{port}/"


def h1(target, upgrade=True, method="GET"):
    c = socket.create_connection(("127.0.0.1", H1))
    c.settimeout(3)
    host = target if method == "CONNECT" else "proxy"   # (a CONNECT's Host is its target)
    hdr = f"{method} {target} HTTP/1.1\r\nHost: {host}\r\n"
    if upgrade:
        hdr += "Connection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n"
    c.sendall(hdr.encode() + b"\r\n")
    r = b""
    while b"\r\n\r\n" not in r:
        d = c.recv(4096)
        if not d:
            break
        r += d
    head, _, rest = r.partition(b"\r\n\r\n")
    return c, head, rest


def h1_tunnel(host):
    c, head, rest = h1(path(host))
    if not head.startswith(b"HTTP/1.1 101"):
        return head.split(b"\r\n")[0], []
    c.sendall(b"".join(cap(m) for m in MSGS) + b"\x2a\x03abc")   # (and a capsule of another type)
    got, buf = caps(rest)
    t = time.time()
    while len(got) < 3 and time.time() - t < 3:
        try:
            d = c.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        g, buf = caps(buf + d)
        got += g
    c.close()
    return head, got


def udp_ask(port, msg, fresh=False, wait=3):
    """a datagram to a local udp listener: its answer, or None"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(wait)
    try:
        s.sendto(msg, ("127.0.0.1", port))
        return s.recvfrom(70000)[0]
    except socket.timeout:
        return None
    finally:
        s.close()


def h1_big(n):
    """one datagram of n bytes as a capsule over HTTP/1.1, there and back"""
    c, head, rest = h1(path(V4))
    if not head.startswith(b"HTTP/1.1 101"):
        return None
    m = os.urandom(n)
    c.sendall(cap(m))
    got, buf = caps(rest)
    t = time.time()
    while not got and time.time() - t < 3:
        try:
            d = c.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        g, buf = caps(buf + d)
        got += g
    c.close()
    return got == [b"echo:" + m]


def h2_tunnel():
    s = socket.create_connection(("127.0.0.1", H1))
    s.settimeout(3)
    c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    c.initiate_connection()
    s.sendall(c.data_to_send())
    t = time.time()
    while time.time() - t < 2:
        ev = c.receive_data(s.recv(65536))
        s.sendall(c.data_to_send())
        if any(isinstance(e, h2.events.RemoteSettingsChanged) for e in ev):
            break
    sid = c.get_next_available_stream_id()
    c.send_headers(sid, [(":method", "CONNECT"), (":protocol", "connect-udp"), (":scheme", "https"),
                         (":authority", "proxy"), (":path", path(V4)), ("capsule-protocol", "?1")])
    s.sendall(c.data_to_send())
    status, buf, got = None, b"", []
    t = time.time()
    while len(got) < 3 and time.time() - t < 4:
        try:
            d = s.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        for e in c.receive_data(d):
            if isinstance(e, h2.events.ResponseReceived):
                status = dict(e.headers).get(b":status")
                if status == b"200":
                    c.send_data(sid, b"".join(cap(m) for m in MSGS))
            elif isinstance(e, h2.events.DataReceived):
                c.acknowledge_received_data(e.flow_controlled_length, sid)
                g, buf = caps(buf + e.data)
                got += g
        s.sendall(c.data_to_send())
    s.close()
    return status, got


class Client(QuicConnectionProtocol):
    def __init__(self, *a, datagrams=False, **k):
        super().__init__(*a, **k)
        self.h3 = H3Connection(self._quic, enable_webtransport=datagrams)
        self.events = asyncio.Queue()

    def quic_event_received(self, e):
        for x in self.h3.handle_event(e):
            self.events.put_nowait(x)


async def h3_tunnel(datagrams):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE,
                            server_name="masque.test", max_datagram_frame_size=65536)

    def make(*a, **k):
        return Client(*a, datagrams=datagrams, **k)
    async with connect("127.0.0.1", H3P, configuration=cfg, create_protocol=make) as c:
        sid = c._quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"),
                                (b":authority", b"masque.test"), (b":path", path(V4).encode()),
                                (b"capsule-protocol", b"?1")])
        c.transmit()
        status, got, buf, via = None, [], b"", {"datagram": 0, "capsule": 0}
        while len(got) < 3:
            e = await asyncio.wait_for(c.events.get(), 4)
            if isinstance(e, HeadersReceived):
                status = dict(e.headers).get(b":status")
                if datagrams:
                    for m in DG_MSGS:
                        c.h3.send_datagram(sid, b"\x00" + m)
                else:
                    c.h3.send_data(sid, b"".join(cap(m) for m in MSGS), False)
                c.transmit()
            elif isinstance(e, DataReceived):
                g, buf = caps(buf + e.data)
                got += g
                via["capsule"] += len(g)
            elif isinstance(e, DatagramReceived) and e.data[:1] == b"\x00":
                got.append(e.data[1:])
                via["datagram"] += 1
        return status, got, via


def main():
    ok4, ok6 = addresses()
    if not ok4:
        print("skip masque: cannot add an address to lo (run it under run_all's namespace)")
        return 0
    for fam, addr, port, ok in ((socket.AF_INET, V4, ECHO, True), (socket.AF_INET6, V6, ECHO, ok6),
                                (socket.AF_INET, V4, OTHER, True)):
        if ok:      # (an echo on OTHER too: only the proxy, which refuses that port, keeps it silent)
            e = socket.socket(fam, socket.SOCK_DGRAM)
            e.bind((addr, port))
            threading.Thread(target=echo, args=(e,), daemon=True).start()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-masque-"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", tmp / "k.pem", "-out", tmp / "c.pem", "-days", "2", "-subj", "/CN=masque.test",
                    "-addext", "subjectAltName=DNS:masque.test"], check=True, capture_output=True)
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ overload off; drain delay=0s timeout=1s; workers 1; io_engine {ENGINE} }}
http 127.0.0.1:{H1} {{
    http2 on
    route /.well-known/masque/udp/* {{ tunnel udp ports={ECHO} private=on }}
    route /* {{ tunnel udp ports={ECHO} private=on }}
}}
http 127.0.0.1:{H3P} {{
    http3 on
    tls {{ cert {tmp / 'c.pem'}; key {tmp / 'k.pem'} }}
    route /.well-known/masque/udp/* {{ tunnel udp ports={ECHO} private=on }}
}}
pool via4 {{ server {V4}:{ECHO}; masque relay }}
pool via6 {{ server [{V6}]:{ECHO}; masque relay }}
pool viax {{ server {V4}:{OTHER}; masque relay }}
pool relay {{ server 127.0.0.1:{H3P}; protocol h3; tls {{ trust {tmp / 'c.pem'}; sni masque.test }} }}
udp 127.0.0.1:{UDPL} {{ to pool via4; timeout {{ idle 5s }} }}
udp 127.0.0.1:{UDPL6} {{ to pool via6; responses 1 }}
udp 127.0.0.1:{UDPR} {{ to pool viax; responses 1 }}
""")
    log = open(tmp / "okena.log", "w+")
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=log)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", H1), timeout=1).close()
                break
            except OSError:
                time.sleep(0.05)
        head, got = h1_tunnel(V4)
        check("HTTP/1.1 Upgrade: connect-udp: 101, three datagrams there and back (a capsule of another type skipped)",
              head.startswith(b"HTTP/1.1 101") and b"Capsule-Protocol: ?1" in head and got == WANT,
              (head[:120], [len(g) for g in got]))
        if ok6:
            before = ECHOED.get((V6, ECHO), 0)
            head, got = h1_tunnel("fd00%3A%3A99")
            check("  an IPv6 target, its colons as %3A", head.startswith(b"HTTP/1.1 101") and got == WANT,
                  (head[:60], [len(g) for g in got], "the echo took", ECHOED.get((V6, ECHO), 0) - before))
        status, got = h2_tunnel()
        check("HTTP/2 extended CONNECT (:protocol connect-udp): 200, the datagrams there and back",
              status == b"200" and got == WANT, (status, [len(g) for g in got]))
        status, got, via = asyncio.run(h3_tunnel(False))
        check("HTTP/3 extended CONNECT, capsules on the stream: 200, the datagrams there and back",
              status == b"200" and sorted(got) == sorted(WANT) and via["capsule"] == 3, (status, via))
        status, got, via = asyncio.run(h3_tunnel(True))
        check("HTTP/3 with HTTP Datagrams (H3_DATAGRAM, QUIC DATAGRAM frames) both ways",
              status == b"200" and sorted(got) == sorted(b"echo:" + m for m in DG_MSGS) and via["datagram"] == 3,
              (status, via))
        check("HTTP/1.1: a 40000-byte datagram as one capsule, there and back (past what IN holds)",
              h1_big(40000))
        # refusals
        _, head, _ = h1(path("127.0.0.1"))
        check("loopback as the target: 403", head.startswith(b"HTTP/1.1 403"), head[:40])
        _, head, _ = h1(path(V4, OTHER))
        check("a port not in ports=: 403", head.startswith(b"HTTP/1.1 403"), head[:40])
        _, head, _ = h1(path(V4), upgrade=False)
        check("no upgrade, on a route with no `to`: 405", head.startswith(b"HTTP/1.1 405"), head[:40])
        _, head, _ = h1("/.well-known/masque/udp/" + V4 + "/notaport/")
        check("a path that is not the template: 400", head.startswith(b"HTTP/1.1 400"), head[:40])
        _, head, _ = h1(f"{V4}:{ECHO}", upgrade=False, method="CONNECT")
        check("a TCP CONNECT there: 405", head.startswith(b"HTTP/1.1 405"), head[:40])
        # the client side: a udp listener's flows through the proxy above
        got = [udp_ask(UDPL, b"q%d" % i, fresh=True) for i in range(3)]
        check("masque client: three flows, each through a CONNECT-UDP stream of okena's QUIC client",
              got == [b"echo:q%d" % i for i in range(3)], got)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        got = []
        for i in range(5):
            s.sendto(b"long%d" % i, ("127.0.0.1", UDPL))
            try:
                got.append(s.recvfrom(2048)[0])
            except socket.timeout:
                break
        s.close()
        check("  one flow, five datagrams there and back (its stream kept)",
              got == [b"echo:long%d" % i for i in range(5)], got)
        for n in (3000, 60000):
            m = os.urandom(n)
            got = udp_ask(UDPL, m)
            check(f"  a datagram of {n} bytes: as DATAGRAM capsules on the stream, both ways",
                  got == b"echo:" + m, got and len(got))
        if ok6:
            got = udp_ask(UDPL6, b"six", fresh=True)
            check("  an IPv6 target (its colons as %3A in the template)", got == b"echo:six", got)
        got = udp_ask(UDPR, b"nope", fresh=True, wait=1)
        check("  a port the proxy refuses (an echo is there): no answer, so it went through the proxy",
              got is None, got)
        log.seek(0)
        bad = [ln for ln in log.read().splitlines() if "killed" in ln or "seccomp" in ln]
        check("no worker lost", not bad, bad)
    finally:
        p.terminate()
        p.wait(10)
    print(f"masque {ENGINE}: {'all passed' if not failures else f'{failures} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

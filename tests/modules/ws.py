#!/usr/bin/env python3
"""WebSocket answered by a handler module (src/http/ws.inc), on one engine
(argument), with build/okena-modtest: the upgrade (101 and its
Sec-WebSocket-Accept; 426 or 400 for what is not one), messages in text and
binary at each length form, fragments put together with a ping among them,
frames split over reads and many in one read, answers written in place, pings,
messages larger than a connection's buffer (read into a spool, answered from
there, what came after them read on), the close handshake, and what breaks
the protocol (1002), text that is not UTF-8 (1007) and a message too large
(1009); idle connections that keep working."""
import base64
import hashlib
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena-modtest"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 18300 + os.getpid() % 40 * 4 + (2 if ENGINE == "epoll" else 0)
LST = BASE
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
fails = 0


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {detail}"), flush=True)
    fails += 0 if ok else 1


def frame(op, payload=b"", fin=True, mask=True, rsv=0):
    b = bytes([(0x80 if fin else 0) | rsv | op])
    n = len(payload)
    m = 0x80 if mask else 0
    if n < 126:
        b += bytes([m | n])
    elif n < 65536:
        b += bytes([m | 126]) + struct.pack(">H", n)
    else:
        b += bytes([m | 127]) + struct.pack(">Q", n)
    if not mask:
        return b + payload
    k = os.urandom(4)
    if not n:
        return b + k
    kk = (k * (n // 4 + 1))[:n]
    return b + k + (int.from_bytes(payload, "big") ^ int.from_bytes(kk, "big")).to_bytes(n, "big")


def upgrade(path="/ws", extra="", version="13", key=None, method="GET", proto="HTTP/1.1"):
    s = socket.create_connection(("127.0.0.1", LST), 5)
    key = key if key is not None else base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"{method} {path} {proto}\r\nHost: t\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: {version}\r\n{extra}\r\n").encode())
    head = b""
    while b"\r\n\r\n" not in head:
        d = s.recv(1)
        if not d:
            break
        head += d
    lines = head.decode(errors="replace").split("\r\n")
    status = int(lines[0].split()[1]) if lines[0] else 0
    h = {k.lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:] if x)}
    return s, status, h, key


class Reader:
    def __init__(self, s):
        self.s, self.buf = s, b""

    def need(self, n):
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d:
                raise EOFError
            self.buf += d
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def frame(self):
        b0, b1 = self.need(2)
        n = b1 & 127
        if n == 126:
            n = struct.unpack(">H", self.need(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", self.need(8))[0]
        if b1 & 0x80:
            raise ValueError("a server frame was masked")
        return b0 & 0x80, b0 & 15, self.need(n)

    def eof(self):
        try:
            self.s.settimeout(3)
            return self.s.recv(1) == b""
        except OSError:
            return True


def close_code(r):
    fin, op, p = r.frame()
    return op, (struct.unpack(">H", p[:2])[0] if len(p) >= 2 else None)


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-ws."))
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ drain delay=0s timeout=1s; workers 2; io_engine {ENGINE}; overload off }}
http 127.0.0.1:{LST} {{
    route /ws {{ handler wsecho }}
    route /up {{ handler wsup }}
}}
""")
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(tmp / "log", "w"))
    try:
        for i in range(50):
            try:
                socket.create_connection(("127.0.0.1", LST), 1).close()
                break
            except OSError:
                time.sleep(0.1)

        s, st, h, key = upgrade()
        acc = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
        check("upgrade: 101, Upgrade and Connection, its Sec-WebSocket-Accept", st == 101
              and h.get("upgrade", "").lower() == "websocket" and h.get("connection", "").lower() == "upgrade"
              and h.get("sec-websocket-accept") == acc, (st, h))
        r = Reader(s)
        s.sendall(frame(1, b"hello"))
        check("text: back as it came", r.frame() == (0x80, 1, b"hello"))
        blob = os.urandom(300)
        s.sendall(frame(2, blob))
        check("binary, 16-bit length: back", r.frame() == (0x80, 2, blob))
        blob = os.urandom(16000)
        s.sendall(frame(2, blob))
        check("binary, 16000 bytes: back", r.frame() == (0x80, 2, blob))
        s.sendall(frame(1, b"") )
        check("an empty message: back", r.frame() == (0x80, 1, b""))
        s.sendall(frame(1, b"frag", fin=False) + frame(9, b"ping!") + frame(0, b"men", fin=False) + frame(0, b"ts"))
        a, b = r.frame(), r.frame()
        check("fragments with a ping among them: its pong, then the message whole",
              a == (0x80, 10, b"ping!") and b == (0x80, 1, b"fragments"), (a, b))
        msgs = [f"m{i}".encode() for i in range(16)]
        s.sendall(b"".join(frame(1, m) for m in msgs))
        got = [r.frame()[2] for _ in msgs]
        check("16 messages in one write: 16 answers, in order", got == msgs, got)
        whole = frame(1, b"split over reads")
        for i in range(len(whole)):
            s.sendall(whole[i:i + 1])
            time.sleep(0.002)
        check("a frame a byte at a time", r.frame() == (0x80, 1, b"split over reads"))
        for n in (16370, 65535, 65536, 300000, 1 << 20):
            blob = os.urandom(n)
            s.sendall(frame(2, blob))
            got = r.frame()
            check(f"binary, {n} bytes (past IN): back whole", got == (0x80, 2, blob), (got[:2], len(got[2])))
        text = ("€a" * 30000).encode()[:65536]
        parts = [text[i:i + 1300] for i in range(0, len(text), 1300)]
        data = b"".join(frame(1 if i == 0 else 0, p, fin=i == len(parts) - 1) + (frame(9, b"mid") if i == 20 else b"")
                        for i, p in enumerate(parts))
        s.sendall(data)
        a, b = r.frame(), r.frame()
        check("65536 bytes of text in 1300-byte fragments, a ping among them: its pong, then the message",
              a == (0x80, 10, b"mid") and b == (0x80, 1, text), (a, b[:2], len(b[2])))
        big1, big2 = os.urandom(100000), os.urandom(70000)
        data = frame(2, big1) + frame(1, b"between") + frame(2, big2) + frame(1, b"after")
        for i in range(0, len(data), 4093):
            s.sendall(data[i:i + 4093])
        got = [r.frame() for _ in range(4)]
        check("two large messages and small ones in one stream, split anyhow: each back, in order",
              got == [(0x80, 2, big1), (0x80, 1, b"between"), (0x80, 2, big2), (0x80, 1, b"after")],
              [(g[1], len(g[2])) for g in got])
        s.sendall(frame(10, b"unasked"))
        s.sendall(frame(1, "çã€😀".encode()))
        check("a pong: nothing; UTF-8 text with every length of sequence", r.frame() == (0x80, 1, "çã€😀".encode()))
        s.sendall(frame(8, struct.pack(">H", 1000) + b"bye"))
        op, code = close_code(r)
        check("close 1000: answered with 1000, then the connection ends", op == 8 and code == 1000 and r.eof(), (op, code))
        s.close()

        s, st, h, _ = upgrade("/up")
        r = Reader(s)
        s.sendall(frame(1, b"abc"))
        a = r.frame()
        s.sendall(frame(1, b"x" * 200))
        b = r.frame()
        s.sendall(frame(2, b"ignored") + frame(1, b"z"))
        c = r.frame()
        check("an answer written in place, short and 16-bit; none for what the module leaves",
              a == (0x80, 1, b"ABC") and b == (0x80, 1, b"X" * 200) and c == (0x80, 1, b"Z"), (a, b[:2], c))
        s.sendall(frame(8))
        op, code = close_code(r)
        check("a close with no code: an empty close back", op == 8 and code is None and r.eof(), (op, code))
        s.close()

        def broken(name, data, want, first=None):
            s, st, h, _ = upgrade()
            r = Reader(s)
            s.sendall(data)
            try:
                if first is not None and r.frame() != first:
                    raise ValueError("not the message before")
                op, code = close_code(r)
                end = r.eof()
            except (EOFError, OSError, ValueError) as e:
                op, code, end = None, str(e), False
            check(name, op == 8 and code == want and end, (op, code, end))
            s.close()

        broken("an unmasked frame: 1002", frame(1, b"x", mask=False), 1002)
        broken("reserved bits: 1002", frame(1, b"x", rsv=0x40), 1002)
        broken("a reserved opcode: 1002", frame(3, b"x"), 1002)
        broken("a continuation with no message: 1002", frame(0, b"x"), 1002)
        broken("a new message within a fragmented one: 1002", frame(1, b"a", fin=False) + frame(1, b"b"), 1002)
        broken("a fragmented ping: 1002", frame(9, b"p", fin=False), 1002)
        broken("a ping past 125 bytes: 1002", frame(9, b"p" * 126), 1002)
        broken("a close code never on the wire (1005): 1002", frame(8, struct.pack(">H", 1005)), 1002)
        broken("text that is not UTF-8: 1007", frame(1, b"\xc3\x28"), 1007)
        broken("  an overlong form: 1007", frame(1, b"\xc0\xaf"), 1007)
        broken("  a surrogate: 1007", frame(1, b"\xed\xa0\x80"), 1007)
        broken("  UTF-8 split across fragments is fine, cut short is not: 1007",
               frame(1, b"\xe2\x82", fin=False) + frame(0, b"\xac") + frame(1, b"\xe2\x82"), 1007,
               first=(0x80, 1, "€".encode()))
        # (only what okena reads before it answers: the rest would meet a closed socket)
        broken("a message past what okena takes (1 MiB): 1009", frame(2, b"x" * ((1 << 20) + 1))[:4096], 1009)
        first = frame(2, b"x" * 600000, fin=False)
        broken("  in fragments: 1009", first + frame(0, b"y" * 600000)[:4096], 1009)

        s, st, h, _ = upgrade("/up")
        r = Reader(s)
        s.sendall(frame(1, b"a" * 50000) + frame(1, b"ok"))
        a = r.frame()
        check("an answer written in place past the room okena gave: the module leaves it", a == (0x80, 1, b"OK"),
              (a[:2], len(a[2])))
        s.close()

        socks = []
        for i in range(40):
            s, st, h, _ = upgrade()
            blob = os.urandom(70000 + i)
            socks.append((s, Reader(s), blob, frame(2, blob)))
        for s, r, blob, f in socks:
            s.sendall(f[:50000])
        for s, r, blob, f in socks:
            s.sendall(f[50000:])
        ok, seen = True, []
        for s, r, blob, f in socks:
            try:
                got = r.frame()
            except (EOFError, OSError) as e:
                got = (None, None, repr(e).encode())
            seen.append("ok" if got == (0x80, 2, blob) else (got[1], got[2][:40]))
            ok &= got == (0x80, 2, blob) or got[1] == 8
            s.close()
        check("40 large messages at once on 2 workers' 32 spools each: answered (or 1009 when none is free)", ok,
              [x for x in seen if x != "ok"])

        s, st, h, _ = upgrade(version="8")
        check("Sec-WebSocket-Version 8: 426, the version okena speaks", st == 426
              and h.get("sec-websocket-version") == "13", (st, h))
        s.close()
        s, st, h, _ = upgrade(key="short")
        check("a key that is not 16 bytes: 400", st == 400, st)
        s.close()
        s, st, h, _ = upgrade(method="POST")
        check("POST: 400", st == 400, st)
        s.close()
        s = socket.create_connection(("127.0.0.1", LST), 5)
        s.sendall(b"GET /ws HTTP/1.1\r\nHost: t\r\n\r\n")
        d = s.recv(4096)
        check("a plain GET of a WebSocket route: 426", d.startswith(b"HTTP/1.1 426"), d[:40])
        s.close()

        socks = []
        for i in range(200):
            s, st, h, _ = upgrade()
            socks.append((s, Reader(s)))
        time.sleep(2.5)                                       # (idle past the buffers' tick)
        ok = True
        for i, (s, r) in enumerate(socks):
            s.sendall(frame(1, f"idle{i}".encode()))
        for i, (s, r) in enumerate(socks):
            ok &= r.frame() == (0x80, 1, f"idle{i}".encode())
            s.close()
        check("200 idle WebSockets: each answers after waiting", ok)

        check("no crash", p.poll() is None and "killed by signal" not in (tmp / "log").read_text())
    finally:
        p.terminate()
        p.wait(5)
    sys.exit(1 if fails else 0)


main()

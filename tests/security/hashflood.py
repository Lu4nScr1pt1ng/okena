#!/usr/bin/env python3
"""Rate limit and ban tables against chosen keys, on one engine (argument).

* Keys made to collide (two values whose 8-byte words differ by a top bit
  and its echo, which matched in the old unkeyed mix whatever the seed) are
  two keys: one client's bucket, or ban, is not another's.
* A flood of new keys (far past what one limit's neighbourhoods hold) does
  not get a hot key past its limit, and gets none of its own keys past
  theirs; a normal request still answers in time.
* A flood of new keys into the ban table does not keep a client that earns a
  ban from getting it, nor bans one that did not.
"""
import pathlib
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # (python -I leaves it out)
import lib  # noqa: E402
from lib import check  # noqa: E402

lib.SLOT = 7
BACK = lib.base_port(7)
FRONT = BACK + 1

CONF = f"""
http 127.0.0.1:{FRONT} {{
    route /lim/* {{
        limit 5/s burst=5 key=header:x-user
        to 127.0.0.1:{BACK}
    }}
    route /ban/* {{
        ban 3 in 30s for 60s on=404 key=header:x-user
        to 127.0.0.1:{BACK}
    }}
    route /* {{ to 127.0.0.1:{BACK} }}
}}
"""

M = (1 << 64) - 1


def rol(x, r):
    return ((x << r) | (x >> (64 - r))) & M


def collide(v):
    """a value that limit_mix (xor, multiply, rotate 29) hashed as v, whatever
    its seed: the first word's top bit flipped, its echo (bit 28) in the next"""
    w0, w1 = struct.unpack("<QQ", v[:16])
    return struct.pack("<QQ", w0 ^ (1 << 63), w1 ^ rol(1 << 63, 29)) + v[16:]


def backend(sock):
    sock.settimeout(30)
    data = b""
    while True:
        head, data = lib.read_head(sock, data)
        if head is None:
            return
        path = head.split(b" ")[1]
        code = b"404 Not Found" if path.startswith(b"/ban/miss") else b"200 OK"
        sock.sendall(b"HTTP/1.1 " + code + b"\r\nContent-Length: 2\r\n\r\nok")


class Conn:
    """one kept-alive connection, requests one after another"""

    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", FRONT), timeout=10)
        self.buf = b""

    def get(self, path, user):
        self.s.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: a.test\r\nX-User: " + user + b"\r\n\r\n")
        head, self.buf = lib.read_head(self.s, self.buf)
        if head is None:
            raise ConnectionError("closed")
        line, h = lib.headers(head)
        n = int(h.get("content-length", 0))
        while len(self.buf) < n:
            self.buf += self.s.recv(65536)
        self.buf = self.buf[n:]
        return int(line.split(" ")[1])


def main():
    lib.serve(BACK, backend)
    with lib.Okena(CONF, workers=2) as o:
        base = o.settled()
        c = Conn()
        # colliding keys are two keys
        a = b"user-aaaaaaaabbbbbbbb"
        b = collide(a)
        check("the two values differ, as bytes", a != b)
        st_a = [c.get(b"/lim/x", a) for _ in range(5)]
        st_b = [c.get(b"/lim/x", b) for _ in range(3)]
        check("colliding keys: the first's 5 pass", st_a == [200] * 5, st_a)
        check("  and the second's are its own bucket (not the first's, spent)", st_b == [200] * 3, st_b)
        for _ in range(3):
            c.get(b"/ban/miss", a)
        st = c.get(b"/ban/x", b)
        check("colliding keys: the first banned, the second not", c.get(b"/ban/x", a) == 403 and st == 200, st)
        # a flood of new keys, from several connections at once
        stop = threading.Event()
        flood_n = [0]

        def flood(k):
            fc = Conn()
            i = 0
            while not stop.is_set():
                try:
                    fc.get(b"/lim/f", b"flood-%d-%d" % (k, i))
                    fc.get(b"/ban/miss", b"bflood-%d-%d" % (k, i))
                except (OSError, ConnectionError):
                    fc = Conn()
                i += 1
                flood_n[0] += 2
        ts = [threading.Thread(target=flood, args=(k,), daemon=True) for k in range(4)]
        for t in ts:
            t.start()
        time.sleep(3)
        # a hot key during it: its limit holds, its earned ban comes
        hot = [c.get(b"/lim/hot", b"hot-user") for _ in range(12)]
        check("during the flood a hot key gets 5, then 429", hot[:5] == [200] * 5 and hot[5:] == [429] * 7, hot)
        for _ in range(3):
            c.get(b"/ban/miss", b"bad-user")
        check("  a client that earns a ban gets it", c.get(b"/ban/x", b"bad-user") == 403)
        check("  one that did nothing is not banned", c.get(b"/ban/x", b"good-user") == 200)
        t0 = time.monotonic()
        st = c.get(b"/plain", b"x")
        took = time.monotonic() - t0
        check("  a request without limits answers in time (under 200 ms)", st == 200 and took < 0.2, (st, took))
        stop.set()
        for t in ts:
            t.join(5)
        print(f"     {flood_n[0]} flooding requests", flush=True)
        check("the flood was a flood (over 2000 new keys)", flood_n[0] > 2000, flood_n[0])
        # any one flooding key stays under its limit: one of them, 8 times
        st = [c.get(b"/lim/f", b"flood-0-0") for _ in range(8)]
        check("a key of the flood keeps its own limit", st.count(200) <= 5, st)
        check("okena alive", o.alive(), o.logged()[-1500:])
        c.s.close()
        o.back_to(base, "the flood")
    lib.done("hashflood " + lib.engine_arg())


if __name__ == "__main__":
    main()

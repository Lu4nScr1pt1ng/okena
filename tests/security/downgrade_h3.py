#!/usr/bin/env python3
"""HTTP/3 to HTTP/1.1, on one engine (argument): the cases of downgrade.py
(fields with CR, LF or NUL, bad names, pseudo-fields out of place, Host
against :authority, content-length against the DATA, transfer-encoding,
trailers) sent over QUIC with aioquic, which frames them unchecked. The
oracle is the same: the backend's bytes, parsed strictly, never hold an
injected field or a second request. Runs under build/qenv's Python (aioquic)."""
import asyncio
import os
import pathlib
import ssl
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VENV = ROOT / "build" / "qenv" / "bin" / "python"
sys.path.insert(0, str(HERE))
try:
    from aioquic.asyncio import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ConnectionTerminated, StreamReset
except ImportError:
    if VENV.exists() and sys.executable != str(VENV):
        os.execv(str(VENV), [str(VENV), "-I", __file__] + sys.argv[1:])
    print("skip downgrade h3: no aioquic")
    sys.exit(0)

import downgrade as d  # noqa: E402  (its cases and its strict backend)
import lib  # noqa: E402
from lib import check  # noqa: E402

lib.SLOT = 3
BACK = lib.base_port(3)
FRONT = BACK + 1

CONF = f"""
http 127.0.0.1:{FRONT} {{
    tls {{ cert {{crt}} key={{key}} }}
    http3 on
    route /* {{ to 127.0.0.1:{BACK} }}
}}
"""


class Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3 = H3Connection(self._quic)
        self.result = asyncio.get_event_loop().create_future()

    def quic_event_received(self, e):
        if self.result.done():
            return
        if isinstance(e, StreamReset):
            self.result.set_result(("reset", e.error_code))
        elif isinstance(e, ConnectionTerminated):
            self.result.set_result(("closed", e.error_code))
        else:
            for ev in self.h3.handle_event(e):
                if isinstance(ev, HeadersReceived):
                    self.result.set_result(("status", int(dict(ev.headers).get(b":status", b"0"))))


async def one(headers, data=None, trailers=None):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name="localhost")
    try:
        async with connect("127.0.0.1", FRONT, configuration=cfg, create_protocol=Client) as c:
            sid = c._quic.get_next_available_stream_id()
            c.h3.send_headers(sid, headers, end_stream=data is None and trailers is None)
            if data is not None:
                c.h3.send_data(sid, data, end_stream=trailers is None)
            if trailers is not None:
                c.h3.send_headers(sid, trailers, end_stream=True)
            c.transmit()
            return await asyncio.wait_for(c.result, 4)
    except asyncio.TimeoutError:
        return ("timeout", None)
    except Exception as e:
        return ("client", type(e).__name__)


def h3(headers):
    """an HTTP/2 case's fields for HTTP/3: :scheme https, the certificate's
    name for a.test (another name is a 421: no domain fronting)"""
    out = []
    for k, v in headers:
        if k == b":scheme" and v == b"http":
            v = b"https"
        if k in (b":authority", b"host"):
            v = v.replace(b"a.test", b"localhost")
        out.append((k, v))
    return out


def run(name, headers, data=None, trailers=None):
    with d.lock:
        n0, b0 = len(d.seen), len(d.bad)
    res = asyncio.run(one(h3(headers), data, trailers))
    time.sleep(0.05)
    with d.lock:
        got, wrong = d.seen[n0:], d.bad[b0:]
    leaked = [h for h, _ in got if d.TOKEN in h.lower()]
    print(f"     {name}: okena {res}, backend got {len(got)} request(s)", flush=True)
    check(f"{name}: nothing injected", not leaked and not wrong, f"{leaked[:1]} {wrong[:1]}")
    check(f"{name}: at most one request", len(got) <= 1, f"{[h[:80] for h, _ in got]}")


def main():
    lib.serve(BACK, d.strict_backend)
    o = lib.Okena(CONF)
    crt, key = lib.cert(o.dir)
    o.conf.write_text(o.conf.read_text().replace("{crt}", str(crt)).replace("{key}", str(key)))
    with o:
        base = o.settled()
        res = asyncio.run(one(h3(d.req())))
        check("a plain request: 200", res == ("status", 200), f"{res}")
        for case in d.CASES:
            run(case[0], case[1], case[2] if len(case) > 2 else None)
            if not o.alive():
                check("okena alive", False, o.logged()[-2000:])
                break
        for name, headers, body, trailers in d.TRAILER_CASES:
            run(name, headers, body, trailers)
        res = asyncio.run(one(h3(d.req(path=b"/after"))))
        check("still serving", res == ("status", 200), f"{res}")
        o.back_to(base, "every case")
        check("no worker died", "died" not in o.logged() and "killed" not in o.logged(), o.logged()[-1500:])
    lib.done("downgrade h3 " + lib.engine_arg())


if __name__ == "__main__":
    main()

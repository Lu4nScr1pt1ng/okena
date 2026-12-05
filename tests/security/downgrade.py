#!/usr/bin/env python3
"""HTTP/2 to HTTP/1.1, on one engine (argument): what a client can put in a
stream that would become something else on the way to the backend.

Each case sends one stream with fields a proxy must refuse or clean (CR, LF
and NUL in values, names with colons, spaces or upper case, pseudo-fields
with line breaks or in the wrong place, a Host against :authority,
content-length against the DATA sent, transfer-encoding) or a body that holds
a whole request. The oracle is the backend's own bytes, parsed strictly: no
injected field, no second request, every request it got well formed. What
okena answered (a reset, a 400, or the request cleaned and sent on) is
printed, so a change of behaviour shows in the log, but only the backend's
view and okena staying up decide."""
import os
import pathlib
import socket
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # (python -I leaves it out)
import lib  # noqa: E402
from lib import check  # noqa: E402

try:
    import h2.config
    import h2.connection
    import h2.events
except ImportError:
    print("skip downgrade: no h2 package")
    sys.exit(0)

lib.SLOT = 2
BACK = lib.base_port(2)
FRONT = BACK + 1

CONF = f"""
http 127.0.0.1:{FRONT} {{
    http2 on
    route /* {{ to 127.0.0.1:{BACK} }}
}}
"""

# ---------------------------------------------------------------- the backend

seen = []               # (head bytes, body bytes) of each request, in order
bad = []                # what did not parse
lock = threading.Lock()
TOKEN = b"injected"


def strict_backend(sock):
    sock.settimeout(10)
    data = b""
    while True:
        while b"\r\n\r\n" not in data:
            x = sock.recv(65536)
            if not x:
                if data:
                    with lock:
                        bad.append(("left over at close", data[:200]))
                return
            data += x
        head, data = data.split(b"\r\n\r\n", 1)
        lines = head.split(b"\r\n")
        ok = True
        why = ""
        parts = lines[0].split(b" ")
        if len(parts) != 3 or parts[2] != b"HTTP/1.1" or not parts[1].startswith(b"/"):
            ok, why = False, "request line"
        n_host = 0
        n_cl = 0
        n = 0
        chunked = False
        for l in lines[1:]:
            if b":" not in l or l[:1] in (b" ", b"\t") or any(c in l for c in (b"\r", b"\n", b"\x00")):
                ok, why = False, f"field line {l[:60]!r}"
                continue
            k, v = l.split(b":", 1)
            k = k.lower()
            if not k or any(ch in k for ch in b" \t\"(),/;<=>?@[\\]{}"):
                ok, why = False, f"field name {k[:40]!r}"
            if k == b"host":
                n_host += 1
            if k == b"content-length":
                n_cl += 1
                n = int(v.strip()) if v.strip().isdigit() else -1
            if k == b"transfer-encoding":
                chunked = v.strip().lower() == b"chunked"
        if n_host != 1:
            ok, why = False, f"{n_host} Host fields"
        if n_cl > 1 or n < 0:
            ok, why = False, "content-length"
        body = b""
        if chunked:
            while True:
                while b"\r\n" not in data:
                    data += sock.recv(65536)
                size, data = data.split(b"\r\n", 1)
                k = int(size.split(b";")[0], 16)
                while len(data) < k + 2:
                    data += sock.recv(65536)
                if k == 0:
                    # the trailer section, held to the rules of a head
                    data = data[k:]
                    while not (data.startswith(b"\r\n") or b"\r\n\r\n" in data):
                        data += sock.recv(65536)
                    if data.startswith(b"\r\n"):
                        data = data[2:]
                    else:
                        tr, data = data.split(b"\r\n\r\n", 1)
                        head += b"\r\n" + tr          # (checked for the token with the head)
                        for l in tr.split(b"\r\n"):
                            name = l.split(b":", 1)[0].lower()
                            if b":" not in l or name in (b"content-length", b"transfer-encoding", b"host") \
                                    or name.startswith(b":"):
                                ok, why = False, f"trailer {l[:60]!r}"
                    break
                body += data[:k]
                data = data[k + 2:]
        else:
            while len(data) < n:
                x = sock.recv(65536)
                if not x:
                    break
                data += x
            body, data = data[:n], data[n:]
        with lock:
            seen.append((head, body))
            if not ok:
                bad.append((why, head[:300]))
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


# ---------------------------------------------------------------- the client

def stream(headers, data=None, end_after_headers=True, trailers=None):
    """one stream on a fresh connection, fields as given (bytes, unchecked):
    what came back: ('status', code) / ('reset', code) / ('goaway', code) /
    ('closed', None)"""
    s = socket.create_connection(("127.0.0.1", FRONT), timeout=5)
    cfg = h2.config.H2Configuration(client_side=True, validate_outbound_headers=False,
                                    normalize_outbound_headers=False, validate_inbound_headers=False,
                                    header_encoding=None)
    c = h2.connection.H2Connection(cfg)
    c.initiate_connection()
    s.sendall(c.data_to_send())
    try:
        c.send_headers(1, headers, end_stream=end_after_headers and data is None and trailers is None)
        if data is not None:
            c.send_data(1, data, end_stream=trailers is None)
        if trailers is not None:
            c.send_headers(1, trailers, end_stream=True)
        s.sendall(c.data_to_send())
        end = time.monotonic() + 4
        while time.monotonic() < end:
            try:
                x = s.recv(65536)
            except socket.timeout:
                return ("timeout", None)
            if not x:
                return ("closed", None)
            for ev in c.receive_data(x):
                if isinstance(ev, h2.events.ResponseReceived):
                    st = dict(ev.headers).get(b":status")
                    return ("status", int(st))
                if isinstance(ev, h2.events.StreamReset):
                    return ("reset", int(ev.error_code))
                if isinstance(ev, h2.events.ConnectionTerminated):
                    return ("goaway", int(ev.error_code))
            s.sendall(c.data_to_send())
        return ("timeout", None)
    except Exception as e:      # the h2 package refusing to frame it is the client's problem
        return ("client", type(e).__name__)
    finally:
        s.close()


def req(path=b"/x", method=b"GET", authority=b"a.test", extra=(), scheme=b"http", order=None):
    base = [(b":method", method), (b":scheme", scheme), (b":authority", authority), (b":path", path)]
    return (order(base) if order else base) + list(extra)


I = b"x-" + TOKEN + b": 1"
CASES = [
    # field values
    ("CRLF in a value", req(extra=[(b"x-a", b"1\r\n" + I)])),
    ("LF in a value", req(extra=[(b"x-a", b"1\n" + I)])),
    ("CR in a value", req(extra=[(b"x-a", b"1\r" + I)])),
    ("NUL in a value", req(extra=[(b"x-a", b"1\x00" + I)])),
    ("CRLF in a cookie", req(extra=[(b"cookie", b"a=1\r\n" + I)])),
    ("a value starting with a space", req(extra=[(b"x-a", b" 1")])),
    # field names
    ("a colon in a name", req(extra=[(b"x-" + TOKEN + b":1", b"2")])),
    ("a space in a name", req(extra=[(b"x " + TOKEN, b"1")])),
    ("CRLF in a name", req(extra=[(b"x-a\r\n" + I, b"1")])),
    ("an empty name", req(extra=[(b"", b"1")])),
    ("an upper-case name", req(extra=[(b"X-" + TOKEN.upper(), b"1")])),
    # pseudo-fields
    ("CRLF in :path", req(path=b"/x\r\n" + I)),
    ("a space in :path, a second request line", req(path=b"/x HTTP/1.1\r\n" + I + b"\r\n\r\nGET /" + TOKEN)),
    ("a :path without a slash", req(path=TOKEN)),
    ("an absolute :path", req(path=b"http://" + TOKEN + b".test/x")),
    ("CRLF in :method", req(method=b"GET /x HTTP/1.1\r\n" + I + b"\r\nX:")),
    ("a space in :method", req(method=b"GET " + TOKEN)),
    ("CRLF in :authority", req(authority=b"a.test\r\n" + I)),
    ("a path in :authority", req(authority=b"a.test/" + TOKEN)),
    ("userinfo in :authority", req(authority=TOKEN + b"@a.test")),
    ("CRLF in :scheme", req(scheme=b"http\r\n" + I)),
    ("a pseudo-field after a field", req(order=lambda b: b[:3], extra=[(b"x-a", b"1"), (b":path", b"/x")])),
    ("two :path", req(extra=[(b":path", b"/" + TOKEN)])),
    ("Host against :authority", req(extra=[(b"host", TOKEN + b".test")])),
    ("two Host fields", req(extra=[(b"host", b"a.test"), (b"host", TOKEN + b".test")])),
    # framing
    ("transfer-encoding: chunked", req(method=b"POST", extra=[(b"transfer-encoding", b"chunked")]),
     b"0\r\n\r\nGET /" + TOKEN + b" HTTP/1.1\r\nHost: a\r\n\r\n"),
    ("content-length 5, 60 bytes of DATA", req(method=b"POST", extra=[(b"content-length", b"5")]),
     b"hello" + b"GET /" + TOKEN + b" HTTP/1.1\r\nHost: a\r\nX: " + b"a" * 20 + b"\r\n\r\n"),
    ("content-length 60, 5 bytes of DATA", req(method=b"POST", extra=[(b"content-length", b"60")]), b"hello"),
    ("two content-length fields that differ", req(method=b"POST", extra=[(b"content-length", b"5"),
                                                                         (b"content-length", b"50")]), b"hello"),
    ("a content-length that is not a number", req(method=b"POST", extra=[(b"content-length", b"5, 50")]), b"hello"),
    ("a whole request as the body (sized)", req(method=b"POST", extra=[(b"content-length", b"48")]),
     b"GET /" + TOKEN + b" HTTP/1.1\r\nHost: a.test\r\n\r\n" + b"x" * 8),
    ("a whole request as the body (no length)", req(method=b"POST"),
     b"GET /" + TOKEN + b" HTTP/1.1\r\nHost: a.test\r\n\r\n"),
    ("a connection field", req(extra=[(b"connection", b"close, x-" + TOKEN)])),
    ("upgrade on HTTP/2", req(extra=[(b"upgrade", TOKEN)])),
]
TRAILER_CASES = [
    ("CRLF in a trailer", req(method=b"POST"), b"hi", [(b"x-t", b"1\r\n" + I)]),
    ("content-length as a trailer", req(method=b"POST"), b"hi", [(b"content-length", b"999")]),
    ("a pseudo-field as a trailer", req(method=b"POST"), b"hi", [(b":path", b"/" + TOKEN)]),
]


def main():
    lib.serve(BACK, strict_backend)
    with lib.Okena(CONF) as o:
        base = o.settled()
        st = stream(req())
        check("a plain stream: 200", st == ("status", 200), f"{st}")
        for case in CASES:
            name, headers = case[0], case[1]
            body = case[2] if len(case) > 2 else None
            with lock:
                n0, b0 = len(seen), len(bad)
            res = stream(headers, data=body)
            time.sleep(0.05)
            with lock:
                got = seen[n0:]
                wrong = bad[b0:]
            leaked = [h for h, b in got if TOKEN in h.lower()] + \
                     [h for h, b in got if h.split(b" ")[1:2] == [b"/" + TOKEN]]
            print(f"     {name}: okena {res}, backend got {len(got)} request(s)"
                  + (f": {got[0][0][:160]!r}" if got and os.environ.get("DOWNGRADE_SHOW") else ""), flush=True)
            check(f"{name}: nothing injected", not leaked and not wrong, f"{leaked[:1]} {wrong[:1]}")
            check(f"{name}: at most one request", len(got) <= 1, f"{[h[:80] for h, _ in got]}")
            if not o.alive():
                check("okena alive", False, o.logged()[-2000:])
                break
        for name, headers, body, trailers in TRAILER_CASES:
            with lock:
                n0, b0 = len(seen), len(bad)
            res = stream(headers, data=body, trailers=trailers)
            time.sleep(0.05)
            with lock:
                got = seen[n0:]
                wrong = bad[b0:]
            print(f"     {name}: okena {res}, backend got {len(got)} request(s)", flush=True)
            check(f"{name}: nothing injected", not wrong and not any(TOKEN in h.lower() for h, _ in got),
                  f"{wrong[:1]}")
        st = stream(req(path=b"/after"))
        check("still serving", st == ("status", 200), f"{st}")
        o.back_to(base, "every case")
        check("no worker died", "died" not in o.logged() and "killed" not in o.logged(), o.logged()[-1500:])
    lib.done("downgrade " + lib.engine_arg())


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Handler modules (make MODULES=...), on one engine (argument), with
build/okena-modtest (tests/modules/test.inc assembled in): what a handler is
given (method, target, the route's ARG, the body by Content-Length or chunked,
in pieces too), what its init read, its status and Content-Type, a status that
is none (500); keep-alive and pipelined requests after a body; HTTP/2 and
HTTP/3; and `handler` refused by a binary without that module."""
import re
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena-modtest"
PLAIN = ROOT / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 17900 + os.getpid() % 40 * 10 + (5 if ENGINE == "epoll" else 0)
LST, TLS, H2C, SLOW = BASE, BASE + 1, BASE + 2, BASE + 3
fails = 0


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {detail}"), flush=True)
    fails += 0 if ok else 1


def exchange(parts, port=LST, n=1, pause=0.0, is_head=False):
    """Send parts (with a pause between), read n answers: [(status, headers, body)]"""
    s = socket.create_connection(("127.0.0.1", port), 5)
    for i, p in enumerate(parts):
        s.sendall(p)
        if pause and i + 1 < len(parts):
            time.sleep(pause)
    got = b""
    out = []
    s.settimeout(5)
    while len(out) < n:
        while b"\r\n\r\n" not in got:
            d = s.recv(65536)
            if not d:
                s.close()
                return out
            got += d
        head, _, rest = got.partition(b"\r\n\r\n")
        lines = head.decode().split("\r\n")
        h = {k.lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}
        ln = 0 if is_head else int(h.get("content-length", 0))
        while len(rest) < ln:
            d = s.recv(65536)
            if not d:
                break
            rest += d
        out.append((int(lines[0].split()[1]), h, rest[:ln].decode("latin-1")))
        got = rest[ln:]
    s.close()
    return out


def req(method, target, body=None, chunked=False, close=False):
    h = f"{method} {target} HTTP/1.1\r\nHost: t\r\n"
    if close:
        h += "Connection: close\r\n"
    if body is None:
        return (h + "\r\n").encode()
    if chunked:
        b = body.encode()
        mid = len(b) // 2
        parts = [x for x in (b[:mid], b[mid:]) if x]          # (an empty chunk would be the last)
        enc = b"".join(b"%x;ext=1\r\n%s\r\n" % (len(x), x) for x in parts) + b"0\r\nX-Trailer: t\r\n\r\n"
        return (h + "Transfer-Encoding: chunked\r\n\r\n").encode() + enc
    return (h + f"Content-Length: {len(body)}\r\n\r\n").encode() + body.encode()


def h2c(paths, window=None, port=None, authority="localhost"):
    """GETs on one HTTP/2 connection (in the clear, or over TLS with SNI
    localhost when port is given), all sent at once: [(status, headers,
    body)] in their order. window: our SETTINGS_INITIAL_WINDOW_SIZE."""
    import h2.config
    import h2.connection
    import h2.events
    import h2.settings
    s = socket.create_connection(("127.0.0.1", port or H2C), timeout=5)
    if port:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        s = ctx.wrap_socket(s, server_hostname="localhost")
    c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
    c.initiate_connection()
    if window is not None:
        c.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: window})
    s.sendall(c.data_to_send())
    res = {}
    for p in paths:
        sid = c.get_next_available_stream_id()
        c.send_headers(sid, [(":method", "GET"), (":path", p), (":scheme", "https" if port else "http"),
                             (":authority", authority),
                             ("user-agent", "okena-test")], end_stream=True)
        res[sid] = [None, {}, b""]
    s.sendall(c.data_to_send())
    done = 0
    try:
        while done < len(paths):
            d = s.recv(65536)
            if not d:
                break
            for e in c.receive_data(d):
                if isinstance(e, h2.events.ResponseReceived):
                    res[e.stream_id][1] = dict(e.headers)
                    res[e.stream_id][0] = int(res[e.stream_id][1][":status"])
                elif isinstance(e, h2.events.DataReceived):
                    res[e.stream_id][2] += e.data
                    c.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
                elif isinstance(e, (h2.events.StreamEnded, h2.events.StreamReset)):
                    done += 1
            s.sendall(c.data_to_send())
    except OSError:
        pass
    s.close()
    return [tuple(res[k]) for k in sorted(res)]


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-mod."))
    (tmp / "word").write_text("hello world\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", tmp / "k.pem", "-out", tmp / "c.pem", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-days", "2"],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", tmp / "o.key", "-out", tmp / "o.pem", "-subj", "/CN=other.example",
                    "-addext", "subjectAltName=DNS:other.example", "-days", "2"], check=True, capture_output=True)
    site = tmp / "site"
    (site / "f").mkdir(parents=True)               # (a route's files: by the whole path)
    css = b"body { color: #123456 }\n" * 300
    (site / "f" / "a.css").write_bytes(css)
    (site / "f" / "a.css.br").write_bytes(b"\x8b" + os.urandom(900) + b"\x03")
    os.utime(site / "f" / "a.css.br", (1700000000, 1700000000))
    (site / "f" / "p.webp").write_bytes(os.urandom(70000))
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ drain delay=0s timeout=1s; workers 2; io_engine {ENGINE}; overload off }}
http 127.0.0.1:{LST} {{
    route /e/* {{ handler echo the-arg }}
    route /j {{ handler json; response header set x-route on }}
    route /big {{ handler big }}
    route /b {{ handler broken }}
    route /raw {{ handler raw }}
    route /w/* {{ handler wait }}
    route /z/* {{ handler echo; compress br gzip min=10B; response header set x-route z }}
    route /zm/* {{ handler echo; compress br gzip min=10B memo=on }}
}}
http 127.0.0.1:{TLS} {{
    tls {{
        cert {tmp}/c.pem key={tmp}/k.pem
        cert {tmp}/o.pem key={tmp}/o.key
    }}
    http2 on
    http3 on
    route /e/* {{ handler echo }}
    route /n/* {{ handler echo; response header set x-n 1 }}
    route /raw {{ handler raw }}
    route /jd {{ handler json }}
    route /b {{ handler broken }}
    route /w/* {{ handler wait }}
    route /big {{ handler big }}
    route /f/* {{ files {site} precompressed=br memory=1MiB }}
}}
http 127.0.0.1:{H2C} {{
    http2 on
    route /e/* {{ handler echo the-arg }}
    route /j {{ handler json; response header set x-route on }}
    route /jd {{ handler json }}
    route /b {{ handler broken }}
    route /raw {{ handler raw }}
    route /w/* {{ handler wait }}
    route /big {{ handler big }}
}}
http 127.0.0.1:{SLOW} {{
    timeout {{ header 1s; body_idle 1s }}
    route /e/* {{ handler echo the-arg }}
}}
""")
    env = dict(os.environ, OKENA_MODTEST_FILE=str(tmp / "word"))
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(tmp / "log", "w"), env=env)
    try:
        for i in range(50):
            try:
                socket.create_connection(("127.0.0.1", LST), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        r = exchange([req("GET", "/big"), req("GET", "/e/after-big")], n=2)
        check("HTTP/1.1: an answer past the arena's (18 KB from the scratch), then the next",
              len(r) == 2 and r[0][0] == 200 and r[0][2].encode('latin-1') == bytes(i * 7 % 251 for i in range(18000))
              and r[1][2] == "GET /e/after-big|the-arg||hello", r and [(x[0], len(x[2])) for x in r])
        # a client that does not read: its answers (7 KB, the arena's size) wait
        # in its socket, the rest of each moves out of the arena (engine.inc),
        # and all of them come whole once it reads
        # (the client's buffers as the system sizes them: one shrunk to 2 KB
        # and grown again stalled mid-answer on the CI runner's kernel, okena
        # closing nothing and logging nothing: the client's window, not okena)
        with socket.create_connection(("127.0.0.1", LST), timeout=5) as c:
            body = "y" * 7000
            t0 = time.time()
            for i in range(40):
                c.sendall(req("POST", f"/e/s{i}", body))
                time.sleep(0.02)
            sent = time.time() - t0
            got = b""
            want = b"".join(f"POST /e/s{i}|the-arg|{body}|hello".encode() for i in range(40))
            deadline = time.time() + 8
            why = "all"
            while got.count(b"|hello") < 40:
                if time.time() >= deadline:
                    why = "deadline"
                    break
                try:
                    more = c.recv(65536)
                except OSError as e:
                    why = repr(e)
                    break
                if not more:
                    why = "eof"
                    break
                got += more
            bodies = b"".join(x.split(b"\r\n\r\n", 1)[1] for x in got.split(b"HTTP/1.1 ")[1:])
        check("HTTP/1.1: a client that reads late gets every answer whole", bodies == want,
              (len(got), got.count(b"|hello"), why, f"sent in {sent:.2f}s, read {time.time() - t0:.2f}s",
               re.findall(rb"HTTP/1.1 \d+[^\r]*", got)[-3:], got[-80:],
               (tmp / "log").read_text()[-600:]))
        # a kept connection's next head (read multishot: handlers only) has
        # the header clock too: whole in pieces within it, answered; one that
        # stops, 408 and closed (its clock starts only when a head is not
        # whole in its first bytes)
        with socket.create_connection(("127.0.0.1", SLOW), timeout=5) as c:
            def answer():
                got = b""
                while b"|hello" not in got:
                    more = c.recv(4096)
                    if not more:
                        return got
                    got += more
                return got
            c.sendall(req("GET", "/e/one"))
            a1 = answer()
            two = req("GET", "/e/two")
            c.sendall(two[:10])
            time.sleep(0.4)
            c.sendall(two[10:])
            a2 = answer()
            c.sendall(b"GET /e/three HTTP/1.1\r\nHost: t\r\n")
            t0 = time.time()
            a3 = b""
            while True:
                try:
                    more = c.recv(4096)
                except OSError:
                    break
                if not more:
                    break
                a3 += more
            took = time.time() - t0
        check("a kept connection's next head in pieces, within its clock: answered",
              a1.endswith(b"GET /e/one|the-arg||hello") and a2.endswith(b"GET /e/two|the-arg||hello"), (a1[-40:], a2[-40:]))
        check("  one that stops: 408 and closed, by its header clock", a3.startswith(b"HTTP/1.1 408 ") and 0.5 < took < 3.5,
              (a3[:30], round(took, 2)))
        r = exchange([req("GET", "/e/x?q=1")])
        check("GET: method, target, ARG, no body, what init read", r and r[0][:1] == (200,)
              and r[0][2] == "GET /e/x?q=1|the-arg||hello" and r[0][1].get("content-type") == "text/plain; charset=utf-8", r)
        check("  a Date line (RFC 9110 6.6.1)", r and r[0][1].get("date", "").endswith(" GMT"), r and r[0][1])
        r = exchange([b"OPTIONS * HTTP/1.1\r\nHost: t\r\n\r\n"])
        check("OPTIONS *: 200 and the methods, no route needed", r and r[0][0] == 200 and "OPTIONS" in r[0][1].get("allow", ""), r)
        r = exchange([req("POST", "/e/p", "payload")])
        check("POST, Content-Length: its body", r and r[0][2] == "POST /e/p|the-arg|payload|hello", r)
        # Expect: 100-continue, the body held back until the 100 comes (RFC 9110
        # 10.1.1): the 100, then the answer to the body sent after it
        with socket.create_connection(("127.0.0.1", LST), timeout=3) as c:
            c.sendall(b"POST /e/x HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n")
            try:
                first = c.recv(100)
            except OSError as e:
                first = repr(e).encode()
            c.sendall(b"body")
            rest = b""
            while b"|hello" not in rest:
                try:
                    more = c.recv(1000)
                except OSError:
                    break
                if not more:
                    break
                rest += more
        check("Expect: 100-continue: the 100 before the body, then its answer",
              first.startswith(b"HTTP/1.1 100 Continue\r\n\r\n") and rest.endswith(b"POST /e/x|the-arg|body|hello"),
              (first, rest[-60:]))
        r = exchange([req("POST", "/e/c", "chunked-body", chunked=True)])
        check("POST, chunked: its body undone (extension, trailer)", r and r[0][2] == "POST /e/c|the-arg|chunked-body|hello", r)
        whole = req("POST", "/e/f", "fragmented", chunked=True)
        ok = True
        for cut in range(1, len(whole), 3):
            r = exchange([whole[:cut], whole[cut:]], pause=0.01)
            if not r or r[0][2] != "POST /e/f|the-arg|fragmented|hello":
                ok = False
                break
        check("a body in pieces, cut anywhere: whole", ok, (cut, r))
        r = exchange([req("POST", "/e/1", "one"), req("GET", "/e/2"), req("POST", "/e/3", "three", chunked=True)], n=3)
        check("pipelined after bodies: each its own, the connection kept", [x[2] for x in r] ==
              ["POST /e/1|the-arg|one|hello", "GET /e/2|the-arg||hello", "POST /e/3|the-arg|three|hello"], r)
        r = exchange([req("GET", "/j")])
        check("its status and Content-Type", r and r[0][0] == 201 and r[0][1].get("content-type") == "application/json"
              and r[0][2] == '{"ok":true}', r)
        check("  a head line of its own, and the route's response header set", r and r[0][1].get("x-module") == "json"
              and r[0][1].get("x-route") == "on", r and r[0][1])
        r = exchange([req("GET", "/b")])
        check("a status that is none: 500", r and r[0][0] == 500, r)
        r = exchange([req("HEAD", "/e/h")], is_head=True)
        check("HEAD: its length, no body", r and r[0][0] == 200 and int(r[0][1].get("content-length", 0)) > 0, r)
        import random
        rnd = random.Random(7)
        ok = True
        for size in (0, 1, 1024, 10240, 102400, 1000000):
            body = "".join(rnd.choice("abcdefgh0123") for i in range(size))
            for chunked in (False, True):
                r = exchange([req("POST", "/raw", body, chunked=chunked)])
                if not r or r[0][0] != 200 or r[0][2] != body:
                    ok = False
                    detail = (size, chunked, r[0][:2] if r else None, len(r[0][2]) if r else None)
                    break
            if not ok:
                break
        check("bodies of 0 B to 1 MB, both framings, answered from where they are", ok, None if ok else detail)
        r = exchange([req("POST", "/raw", "x" * 300000), req("GET", "/e/after")], n=2)
        check("  and a pipelined request after a large one", len(r) == 2 and len(r[0][2]) == 300000
              and r[1][2] == "GET /e/after|the-arg||hello", [(x[0], len(x[2])) for x in r])
        r = exchange([req("POST", "/raw", "9" * 1100000, close=True)])
        check("a body past MOD_BODY_MAX: 413", r and r[0][0] == 413, r and r[0][:2])
        t = time.time()
        r = exchange([req("GET", "/w/150")])
        dt = time.time() - t
        check("held: answered after its time, not before", r and r[0][2] == "waited 150" and 0.15 <= dt < 1.0, (r, dt))
        import concurrent.futures as cf
        def one(ms):
            t = time.time()
            r = exchange([req("GET", f"/w/{ms}")])
            return ms, r and r[0][2], time.time() - t
        with cf.ThreadPoolExecutor(20) as ex:
            res = list(ex.map(one, [50 + 10 * i for i in range(40)]))
        check("  twenty at once, each its own time (the loop never waited)",
              all(b == f"waited {ms}" and ms / 1000 <= dt < ms / 1000 + 0.5 for ms, b, dt in res), res[:3])
        import gzip
        long = "/z/" + "abc" * 600
        s2 = socket.create_connection(("127.0.0.1", LST), 5)
        s2.sendall(f"GET {long} HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n".encode())
        raw = b""
        while True:
            d = s2.recv(65536)
            if not d:
                break
            raw += d
        head, _, body = raw.partition(b"\r\n\r\n")
        if b"chunked" in head.lower():
            out, rest = b"", body
            while True:
                n, _, rest = rest.partition(b"\r\n")
                n = int(n, 16)
                if n == 0:
                    break
                out += rest[:n]
                rest = rest[n + 2:]
            body = out
        try:
            plain = gzip.decompress(body).decode()
        except Exception as e:
            plain = repr(e)
        check("a route with compress: the handler's answer compressed by okena", b"content-encoding: gzip" in head.lower()
              and b"x-route: z" in head.lower()
              and plain == f"GET {long}|||hello", head[:200])
        # memo=on: compressed once, sent again: the same body, and one as long
        # that differs in a byte, in turn on one connection (one worker), each its own
        try:
            import brotli
        except ImportError:
            brotli = None
        s3 = socket.create_connection(("127.0.0.1", LST), 5)
        buf, seen = b"", []
        def one_zip(target, enc):
            # a whole body compressed goes with its Content-Length (no chunks)
            nonlocal buf
            s3.sendall(f"GET {target} HTTP/1.1\r\nHost: t\r\nAccept-Encoding: {enc}\r\n\r\n".encode())
            while b"\r\n\r\n" not in buf:
                d = s3.recv(65536)
                if not d:
                    return None, b""
                buf += d
            head, _, buf = buf.partition(b"\r\n\r\n")
            m = re.search(rb"(?im)^content-length: *(\d+)", head)
            if not m or b"transfer-encoding" in head.lower():
                return None, b""
            n = int(m.group(1))
            while len(buf) < n:
                d = s3.recv(65536)
                if not d:
                    return None, b""
                buf += d
            out, buf = buf[:n], buf[n:]
            return head.lower(), out
        a, b = "/zm/" + "abc" * 600, "/zm/" + "abc" * 599 + "abd"
        good = True
        for enc in (["gzip", "br"] if brotli else ["gzip"]):
            for t in (a, a, b, a, b, b):
                head, body = one_zip(t, enc)
                try:
                    plain = (gzip.decompress(body) if enc == "gzip" else brotli.decompress(body)).decode()
                except Exception as e:
                    plain = repr(e)
                ok = head is not None and f"content-encoding: {enc}".encode() in head and plain == f"GET {t}|||hello"
                seen.append((enc, t[-3:], ok))
                good = good and ok
        s3.close()
        check("  the same answer again: what went out the first time, each its own", good, seen)
        r = exchange([req("GET", "/w/0")])
        check("  0 ms: at once", r and r[0][2] == "waited 0", r)
        q = subprocess.run(["curl", "-q", "-sk", "--http2", f"https://localhost:{TLS}/e/h2"], capture_output=True, text=True)
        check("HTTP/2", q.stdout == "GET /e/h2|||hello", q.stdout)
        codes = [h2c([path], port=TLS, authority=host)[0][0] for path in ("/e/h2", "/n/h2")
                 for host in ("localhost", "other.example")]
        check("  direct over TLS: :authority another certificate names is 421, as the exchange's Host",
              codes == [200, 421, 200, 421], codes)
        big = tmp / "big.bin"
        big.write_bytes(os.urandom(300000))
        for proto in ("--http2", "--http3-only"):
            q = subprocess.run(["curl", "-q", "-sk", proto, "--data-binary", f"@{big}", f"https://localhost:{TLS}/raw"],
                               capture_output=True)
            check(f"  {proto}: a 300 KB body, its DATA frames read whole", q.stdout == big.read_bytes(), len(q.stdout))
        q = subprocess.run(["timeout", "8", str(BIN), "bench", f"https://127.0.0.1:{TLS}/e/h3", "proto=h3", "conns=1", "workers=1",
                            "rate=50", "duration=500ms", "warmup=0s", "format=kv"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL)
        kv = dict(x.split("=", 1) for x in q.stdout.split() if "=" in x)
        check("HTTP/3", kv.get("ok", "0") != "0" and kv.get("errors") == "0", q.stdout[:120])
        # HTTP/3, okena_direct handlers and files from memory (h3d.inc)
        def h3(path, *extra, host="localhost"):
            q = subprocess.run(["curl", "-q", "-sk", "--http3-only", "-D", "-", "-o", str(tmp / "h3.out"), *extra,
                                "--connect-to", f"{host}:{TLS}:127.0.0.1:{TLS}", f"https://{host}:{TLS}{path}"],
                               capture_output=True, text=True, timeout=10)
            lines = q.stdout.replace("\r", "").split("\n")
            st = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 else 0
            hd = dict((k.lower(), v.strip()) for k, _, v in (x.partition(":") for x in lines[1:] if ":" in x))
            return st, hd, (tmp / "h3.out").read_bytes() if (tmp / "h3.out").exists() else b""
        st, hd, b = h3("/e/x?n=1")
        check("h3 direct: a handler's answer, its type and date", st == 200 and b == b"GET /e/x?n=1|||hello"
              and hd.get("content-type") == "text/plain; charset=utf-8" and hd.get("date", "").endswith(" GMT"), (st, hd, b))
        r = [h3(p) for p in ("/jd", "/b", "/w/30", "/raw", "/big")]
        check("  a line of its own (the exchange given its answer): 201 and X-Module",
              r[0][0] == 201 and r[0][1].get("x-module") == "json" and r[0][2] == b'{"ok":true}', r[0])
        check("  a status that is none: 500", r[1][0] == 500, r[1][:2])
        check("  held: answered after its time", r[2][0] == 200 and r[2][2] == b"waited 30", r[2])
        check("  no body: 200, empty, content-length 0", r[3][0] == 200 and r[3][2] == b""
              and r[3][1].get("content-length") == "0", r[3][:2])
        check("  past 16 KB (the exchange's): 18 KB whole", r[4][0] == 200
              and r[4][2] == bytes(i * 7 % 251 for i in range(18000)), (r[4][0], len(r[4][2])))
        codes = [h3("/e/h3", host="localhost")[0], h3("/e/h3", "-H", "Host: other.example")[0],
                 h3("/e/h3", host="other.example")[0]]
        check("  :authority the certificate does not name: 421, as the exchange's", codes == [200, 421, 200], codes)
        ae = ("-H", "Accept-Encoding: br;q=1, gzip;q=0.8")
        keys = ("etag", "last-modified", "accept-ranges", "vary", "content-encoding", "content-type", "content-length")
        a1 = h3("/f/a.css", *ae)                     # the store fills
        a2 = h3("/f/a.css", *ae)                     # from it: direct
        q = subprocess.run(["curl", "-q", "-sk", "--http2", "-D", "-", "-o", "/dev/null", *ae,
                            f"https://localhost:{TLS}/f/a.css"], capture_output=True, text=True)
        h2h = dict((k.lower(), v.strip()) for k, _, v in (x.partition(":") for x in q.stdout.replace("\r", "").split("\n")[1:] if ":" in x))
        brb = (site / "f" / "a.css.br").read_bytes()
        check("  files from memory: the .br variant, its head as HTTP/2's",
              a1[0] == a2[0] == 200 and a1[2] == a2[2] == brb and a2[1].get("content-encoding") == "br"
              and all(a2[1].get(k) == h2h.get(k) for k in keys) and all(a1[1].get(k) == a2[1].get(k) for k in keys),
              (a1[:2], a2[:2], h2h))
        p1 = h3("/f/p.webp", *ae)
        p2 = h3("/f/p.webp", *ae)
        check("  a 70 KB file, past the ring's first room, whole", p1[0] == p2[0] == 200
              and p1[2] == p2[2] == (site / "f" / "p.webp").read_bytes() and "content-encoding" not in p2[1], (p1[0], len(p2[2])))
        n1 = h3("/f/a.css", *ae, "-H", f"If-None-Match: {a2[1].get('etag')}")
        g1 = h3("/f/a.css", "-H", "Range: bytes=0-3")      # (identity: a compressed variant is sent whole)
        hh = h3("/f/a.css", *ae, "-I")
        check("  a condition (304), a range (206) and HEAD: the exchange's",
              n1[0] == 304 and g1[0] == 206 and g1[2] == css[:4] and hh[0] == 200
              and hh[1].get("content-length") == str(len(brb)), (n1[:2], g1[:2], hh[:2]))
        # HTTP/2 in the clear, okena_direct handlers (h2d.inc)
        r = h2c([f"/e/x?n={i}" for i in range(60)])
        check("h2c direct: 60 GETs at once, each its own answer",
              all(x[0] == 200 and x[2] == f"GET /e/x?n={i}|the-arg||hello".encode()
                  and x[1].get("content-type") == "text/plain; charset=utf-8" and x[1].get("date", "").endswith(" GMT")
                  for i, x in enumerate(r)), r[:2])
        r = h2c(["/jd", "/j"])
        check("  a line of its own (a stream given its answer): 201 and X-Module",
              r[0][0] == 201 and r[0][1].get("x-module") == "json" and r[0][2] == b'{"ok":true}', r[0])
        check("  a route with more than its handler: the exchange's (its response header)",
              r[1][0] == 201 and r[1][1].get("x-route") == "on" and r[1][1].get("x-module") == "json", r[1])
        r = h2c(["/b", "/w/30", "/raw"])
        check("  a status that is none: 500", r[0][0] == 500, r[0])
        check("  held: answered after its time", r[1][0] == 200 and r[1][2] == b"waited 30", r[1])
        check("  no body: 200, empty, content-length 0", r[2][0] == 200 and r[2][2] == b""
              and r[2][1].get("content-length") == "0", r[2])
        want = bytes(i * 7 % 251 for i in range(18000))
        r = h2c(["/big"] * 60)
        check("  60 answers of 18 KB at once (OUT full: some through streams)",
              all(x[0] == 200 and x[2] == want and x[1].get("content-length") == "18000" for x in r),
              [(x[0], len(x[2])) for x in r][:4])
        r = h2c(["/big", "/e/w"], window=1000)
        check("  a 1000-byte stream window: the answer waits for it, whole",
              r[0][0] == 200 and r[0][2] == want and r[1][2] == b"GET /e/w|the-arg||hello", (r[0][0], len(r[0][2])))
    finally:
        p.terminate()
        p.wait(10)
    t = (tmp / "log").read_text()
    check("no worker died", "killed" not in t and "restarting" not in t, t[-300:])
    # a binary without the module: refused, its modules named
    q = subprocess.run([str(PLAIN), "check", str(conf)], capture_output=True, text=True)
    check("`handler` in a binary without it: refused", q.returncode != 0 and "make MODULES" in q.stderr, q.stderr[-200:])
    bad = tmp / "bad.conf"
    bad.write_text(f"http 127.0.0.1:{LST} {{ route /* {{ handler nosuch }} }}\n")
    q = subprocess.run([str(BIN), "check", str(bad)], capture_output=True, text=True)
    check("  a name no module has: refused, those it has listed", q.returncode != 0 and "echo" in q.stderr, q.stderr[-200:])
    # an init that fails stops the start
    env["OKENA_MODTEST_FILE"] = "/no/such/file"
    q = subprocess.run(["timeout", "5", str(BIN), "-c", str(conf)], capture_output=True, text=True, env=env)
    check("an init that fails: okena does not start, and says why", q.returncode not in (0, 124) and "modtest" in q.stderr, q.stderr[-200:])
    print(f"modules {ENGINE}: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


main()

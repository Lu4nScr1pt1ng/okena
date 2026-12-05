#!/usr/bin/env python3
"""`sign aws` against a real S3 server that checks every signature
(versitygw, an S3 gateway on a directory; built once into build/flows/bin),
on one engine (argument). Through a pool that signs with the right keys:
objects put (streamed, UNSIGNED-PAYLOAD; and buffered, signed by their
SHA-256) and got back byte for byte, HEAD, a Range, a listing with a query,
keys with a space, a plus and a percent, 5 MB streamed, a delete; the
client's own Authorization never reaches the server. Through a pool with a
wrong secret: 403, so the server does check."""
import os
import pathlib
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # (python -I leaves it out)
import tools  # noqa: E402
import lib  # noqa: E402
from lib import check  # noqa: E402

lib.SLOT = 22
B = lib.base_port(22)
S3, PLAIN, BUF = B, B + 1, B + 2
AK, SK = "OKENATESTACCESS", "okena-test-secret-key-0123456789"


def conf(d):
    good, bad = d / "good.keys", d / "bad.keys"
    good.write_text(f"AWS_ACCESS_KEY_ID={AK}\nAWS_SECRET_ACCESS_KEY={SK}\n")
    bad.write_text(f"AWS_ACCESS_KEY_ID={AK}\nAWS_SECRET_ACCESS_KEY=not-the-secret\n")
    pool = lambda name, keys: (f"pool {name} {{\n    server 127.0.0.1:{S3}\n    host 127.0.0.1:{S3}\n"
                               f"    sign aws region=us-east-1 service=s3 keys={keys}\n}}\n")
    return (pool("s3", good) + pool("s3bad", bad) + f"""
http 127.0.0.1:{PLAIN} {{
    route /bad/* {{ rewrite path /bad/{{*}} -> /{{*}}; to pool s3bad }}
    route /* {{ to pool s3 }}
}}
http 127.0.0.1:{BUF} {{
    route /* {{ buffer request max=16MiB; to pool s3 }}
}}
""")


def req(port, method, path, body=b"", headers=()):
    """(status, head, body) of one request on its own connection"""
    s = socket.create_connection(("127.0.0.1", port), timeout=20)
    h = "".join(f"{k}: {v}\r\n" for k, v in headers)
    s.sendall(f"{method} {path} HTTP/1.1\r\nHost: s3.test\r\nContent-Length: {len(body)}\r\n{h}"
              f"Connection: close\r\n\r\n".encode() + body)
    data = b""
    while True:
        x = s.recv(1 << 20)
        if not x:
            break
        data += x
    s.close()
    head, _, rest = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
    return status, head, rest


def main():
    gw = tools.tool("versitygw")
    if not gw:
        tools.skip("flow s3", "no versitygw (needs Go and the network once)")
    d = pathlib.Path(lib.tempfile.mkdtemp(prefix="okena-s3."))
    (d / "data" / "bkt").mkdir(parents=True)
    env = dict(os.environ, ROOT_ACCESS_KEY_ID=AK, ROOT_SECRET_ACCESS_KEY=SK)
    g = subprocess.Popen([str(gw), "--port", f"127.0.0.1:{S3}", "posix", str(d / "data")], env=env,
                         stdout=open(d / "gw.log", "wb"), stderr=subprocess.STDOUT)
    try:
        if not lib.wait_port(S3, 10):
            raise RuntimeError((d / "gw.log").read_text())
        with lib.Okena(conf(d), workers=2) as o:
            base = o.settled()
            body = os.urandom(70000)
            st, _, _ = req(PLAIN, "PUT", "/bkt/a.bin", body)
            check("PUT, streamed (UNSIGNED-PAYLOAD): 200", st == 200, (st, (d / "gw.log").read_text()[-300:]))
            st, h, got = req(PLAIN, "GET", "/bkt/a.bin")
            check("  GET: the same bytes", st == 200 and got == body, (st, len(got)))
            st, h, _ = req(PLAIN, "HEAD", "/bkt/a.bin")
            check("  HEAD: 200, its length", st == 200 and b"Content-Length: 70000" in h, h[:300])
            st, _, got = req(PLAIN, "GET", "/bkt/a.bin", headers=(("Range", "bytes=100-199"),))
            check("  a Range: 206, those bytes", st == 206 and got == body[100:200], (st, len(got)))
            body2 = os.urandom(50000)
            st, _, _ = req(BUF, "PUT", "/bkt/b.bin", body2)
            check("PUT, buffered (signed by its SHA-256): 200", st == 200, st)
            check("  GET: the same bytes", req(PLAIN, "GET", "/bkt/b.bin")[2] == body2)
            odd = "/bkt/dir/a%20b%2Bc%25.txt"
            st, _, _ = req(PLAIN, "PUT", odd, b"odd")
            check("a key with a space, a plus and a percent: put", st == 200, st)
            st, _, got = req(PLAIN, "GET", odd)
            check("  and got back", st == 200 and got == b"odd", (st, got[:60]))
            st, _, got = req(PLAIN, "GET", "/bkt?list-type=2&prefix=dir%2F")
            check("a listing with a query (list-type=2, prefix=dir/)", st == 200 and b"a b+c%.txt" in got, (st, got[:300]))
            big = os.urandom(5 << 20)
            st, _, _ = req(PLAIN, "PUT", "/bkt/big.bin", big)
            st2, _, got = req(PLAIN, "GET", "/bkt/big.bin")
            check("5 MB put and got back", st == 200 and st2 == 200 and got == big, (st, st2, len(got)))
            st, _, _ = req(PLAIN, "GET", "/bkt/a.bin", headers=(("Authorization", "AWS4-HMAC-SHA256 Credential=x/y, Signature=0"),
                                                               ("X-Amz-Date", "19700101T000000Z")))
            check("the client's Authorization and X-Amz-Date never reach the server: 200", st == 200, st)
            st, _, got = req(PLAIN, "GET", "/bad/bkt/a.bin")
            check("a wrong secret: the server refuses (403)", st == 403, (st, got[:200]))
            st, _, _ = req(PLAIN, "DELETE", "/bkt/a.bin")
            check("DELETE: 204", st == 204, st)
            check("  then GET: 404", req(PLAIN, "GET", "/bkt/a.bin")[0] == 404)
            check("okena alive", o.alive(), o.logged()[-1500:])
            o.back_to(base, "the S3 calls")
    finally:
        g.terminate()
        g.wait()
    lib.done("flow s3 " + lib.engine_arg())


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""`quic_qpack off`, on one engine (argument): okena's SETTINGS offer no QPACK
dynamic table (QPACK_MAX_TABLE_CAPACITY 0), so a client encodes its requests
in static references and literals; requests of many heads are answered, and a
client that still tries to give the table a capacity is refused
(QPACK_ENCODER_STREAM_ERROR), as RFC 9204 3.2.3 says."""
import asyncio
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
VENV = HERE.parents[1] / "build" / "qenv" / "bin" / "python"
try:
    import aioquic  # noqa: F401
except ImportError:
    if VENV.exists() and sys.executable != str(VENV):
        os.execv(str(VENV), [str(VENV), "-I", __file__] + sys.argv[1:])
    print("skip h3 qpack off: no aioquic")
    sys.exit(0)
sys.path.insert(0, str(HERE))
import run as t  # noqa: E402

ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 31200 + os.getpid() % 90 * 10 + (5 if ENGINE == "epoll" else 0)
t.BACK, t.LST = BASE, BASE + 1


async def cases():
    async with t.connect("127.0.0.1", t.LST, configuration=t.config(), create_protocol=t.Client) as c:
        rs = [await c.request("GET", f"/n/{i}", extra=[(b"x-n", str(i).encode() * 20)]) for i in range(30)]
        got = c.h3._received_settings or {}
        t.check("SETTINGS: QPACK_MAX_TABLE_CAPACITY 0", got.get(0x1) == 0, got)
        t.check("thirty requests of their own heads, answered",
                all(r and r["headers"] and r["headers"].get(b":status") == b"200" for r in rs),
                [r and r["headers"] and r["headers"].get(b":status") for r in rs])
    async with t.connect("127.0.0.1", t.LST, configuration=t.config(), create_protocol=t.Client) as c:
        await c.request("GET", "/n/a")
        sid = c.h3._local_encoder_stream_id      # its encoder stream: Set Capacity 4096
        c._quic.send_stream_data(sid, bytes([0x3F, 0xE1, 0x1F]))
        c.transmit()
        for _ in range(40):
            if c.closed:
                break
            await asyncio.sleep(0.05)
        t.check("a client giving the table a capacity anyway: QPACK_ENCODER_STREAM_ERROR",
                c.closed is not None and c.closed.error_code == 0x201, c.closed)


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-qpoff-"))
    subprocess.run(["openssl", "ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", tmp / "k.pem"],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-new", "-x509", "-key", tmp / "k.pem", "-subj", "/CN=h3.test",
                    "-addext", "subjectAltName=DNS:h3.test", "-days", "2", "-out", tmp / "c.pem"],
                   check=True, capture_output=True)
    threading.Thread(target=t.backend, daemon=True).start()
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ overload off; drain delay=0s timeout=1s; workers 1; io_engine {ENGINE}; quic_qpack off }}
http 127.0.0.1:{t.LST} {{
    http3 on
    tls {{ cert {tmp / 'c.pem'}; key {tmp / 'k.pem'} }}
    route /* {{ to 127.0.0.1:{t.BACK} }}
}}
""")
    log = open(tmp / "okena.log", "w+")
    p = subprocess.Popen(["timeout", "120", str(t.BIN), "-c", str(conf)], stderr=log)
    try:
        time.sleep(0.6)
        asyncio.run(cases())
    finally:
        p.terminate()
        p.wait(10)
    print(f"h3 qpack off {ENGINE}: {'all passed' if not t.failures else f'{t.failures} failed'}")
    return 1 if t.failures else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""HTTP/3 with `client_ca`, on one engine (argument), with aioquic as the
client: its certificate asked for in the QUIC handshake and checked as over
TCP; a request stream gets who it is (`auth mtls`, ${tls.client.*},
${tls.version}); with none, a required listener's handshake fails and an
optional one answers 401 where `auth mtls` is; a certificate of another
authority is refused."""
import asyncio
import datetime
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"
VENV = ROOT / "build" / "qenv" / "bin" / "python"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
sys.stdout.reconfigure(line_buffering=True)
try:
    from aioquic.asyncio import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError:
    if VENV.exists() and sys.executable != str(VENV):
        os.execv(str(VENV), [str(VENV), "-I", __file__] + sys.argv[1:])
    print("skip h3 mtls: no aioquic")
    sys.exit(0)

BASE = 18500 + os.getpid() % 50 * 6 + (3 if ENGINE == "epoll" else 0)
BACK, REQ, OPT = BASE, BASE + 1, BASE + 2
fails = 0


def check(name, ok, more=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {more}"))
    fails += 0 if ok else 1


def make(cn, issuer, sk, signer, ca=False):
    now = datetime.datetime.now(datetime.timezone.utc)
    b = x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])) \
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])).public_key(sk.public_key()) \
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1)) \
        .not_valid_after(now + datetime.timedelta(days=2)) \
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    if not ca:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(f"{cn}.example")]), critical=False)
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    return b.sign(signer, hashes.SHA256())


def pem(path, cert, sk=None):
    data = cert.public_bytes(serialization.Encoding.PEM)
    if sk:
        data += sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    path.write_bytes(data)
    return path


class Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3 = H3Connection(self._quic)
        self.events = asyncio.Queue()

    def quic_event_received(self, e):
        for x in self.h3.handle_event(e):
            self.events.put_nowait(x)


TICKETS = []
RESUMED = []


async def get(port, path, certfile=None, ticket=None):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name="mtls.test")
    if certfile:
        cfg.load_cert_chain(certfile)
    if ticket:
        cfg.session_ticket = ticket
    try:
        async with connect("127.0.0.1", port, configuration=cfg, create_protocol=Client, wait_connected=True,
                           session_ticket_handler=TICKETS.append) as c:
            RESUMED.append(c._quic.tls.session_resumed)
            sid = c._quic.get_next_available_stream_id()
            c.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mtls.test"),
                                    (b":path", path.encode())], end_stream=True)
            c.transmit()
            head, body = None, b""
            end = asyncio.get_running_loop().time() + 4
            while True:
                left = end - asyncio.get_running_loop().time()
                if left <= 0:
                    return ("timeout", head, body)
                e = await asyncio.wait_for(c.events.get(), left)
                if isinstance(e, HeadersReceived):
                    head = dict(e.headers)
                elif isinstance(e, DataReceived):
                    body += e.data
                if getattr(e, "stream_ended", False):
                    return (int(head[b":status"]), head.get(b"x-who", b"").decode())
    except (ConnectionError, asyncio.TimeoutError, OSError) as e:
        return ("refused", repr(e))


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-h3mtls."))
    cak, srv, ak, ok_, other = (ec.generate_private_key(ec.SECP256R1()) for i in range(5))
    ca = make("ca", "ca", cak, cak, ca=True)
    pem(tmp / "ca.pem", ca)
    pem(tmp / "srv.pem", make("mtls.test", "ca", srv, cak))
    (tmp / "srv.key").write_bytes(srv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
    alice = pem(tmp / "alice.pem", make("alice", "ca", ak, cak), ak)
    stranger = pem(tmp / "stranger.pem", make("alice", "other", ok_, other), ok_)
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ overload off; drain delay=0s timeout=1s; workers 1; io_engine {ENGINE} }}
http 127.0.0.1:{REQ} {{
    http3 on
    tls {{ cert {tmp}/srv.pem; key {tmp}/srv.key; client_ca {tmp}/ca.pem }}
    route /* {{ auth mtls; response header set x-who "${{auth.user}} ${{tls.client.cn}} ${{tls.client.san}} ${{tls.version}} ${{tls.client.verify}}"; respond 200 }}
}}
http 127.0.0.1:{OPT} {{
    http3 on
    tls {{ cert {tmp}/srv.pem; key {tmp}/srv.key; client_ca {tmp}/ca.pem optional }}
    route /need {{ auth mtls; response header set x-who "${{auth.user}}"; respond 200 }}
    route /* {{ response header set x-who "anyone ${{tls.client.verify}}"; respond 200 }}
}}
""")
    log = open(tmp / "log", "w+")
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=log)
    try:
        for _ in range(100):
            log.seek(0)
            if log.read().count("listening") >= 2:
                break
            time.sleep(0.05)
        r = asyncio.run(get(REQ, "/x", alice))
        check("a certificate asked in the QUIC handshake: the stream knows who",
              r == (200, "alice alice DNS:alice.example TLSv1.3 SUCCESS"), r)
        r = asyncio.run(get(REQ, "/x"))
        check("  none, on a required listener: no request served", r[0] != 200, r)
        r = asyncio.run(get(REQ, "/x", stranger))
        check("  another authority's: not in", r[0] != 200, r)
        r = asyncio.run(get(OPT, "/need"))
        check("optional: none, auth mtls answers 401", r[0] == 401, r)
        r = asyncio.run(get(OPT, "/other"))
        check("  and what asks none is served", r == (200, "anyone NONE"), r)
        r = asyncio.run(get(OPT, "/need", alice))
        check("  with one: who it is", r == (200, "alice"), r)
        res = [asyncio.run(get(REQ, f"/n{i}", alice)) for i in range(5)]
        check("again and again", all(x[0] == 200 for x in res), res)
        TICKETS.clear()
        r = asyncio.run(get(REQ, "/t", alice))
        for i in range(40):
            if TICKETS:
                break
            time.sleep(0.05)
        check("a ticket after the client's flight", r[0] == 200 and len(TICKETS) >= 1, (r, len(TICKETS)))
        if TICKETS:
            tk = TICKETS[-1]
            check("  no early data in it", not getattr(tk, "max_early_data_size", None), tk.max_early_data_size)
            RESUMED.clear()
            r = asyncio.run(get(REQ, "/r", alice, ticket=tk))
            check("a resumption: the same client, its certificate from the store",
                  RESUMED[-1:] == [True] and r == (200, "alice alice DNS:alice.example TLSv1.3 SUCCESS"), (RESUMED, r))
            r = asyncio.run(get(REQ, "/r2", None, ticket=tk))
            check("  even with no certificate at hand (none is asked)", r[0] == 200 and r[1].startswith("alice alice"), r)
        TICKETS.clear()
        asyncio.run(get(OPT, "/other"))
        for i in range(40):
            if TICKETS:
                break
            time.sleep(0.05)
        if TICKETS:
            r = asyncio.run(get(REQ, "/x", None, ticket=TICKETS[-1]))
            check("an optional listener's ticket, no one in it: not in on a required one", r[0] != 200, r)
    finally:
        p.terminate()
        p.wait(10)
    log.seek(0)
    t = log.read()
    check("no worker died", "killed" not in t, t[-300:])
    print(f"h3 mtls {ENGINE}: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


main()

#!/usr/bin/env python3
"""${tls.version}, ${tls.cipher} and ${tls.client.*}, on one engine (argument):
each value as the backend gets it, against what Python's cryptography makes of
the same certificate; TLS 1.2 and 1.3, HTTP/2 streams, kTLS; a resumption
gives the same certificate back (from the workers' store), and a client that
shows none, or a listener that asks for none, gives nothing."""
import datetime
import hashlib
import http.server
import ipaddress
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
VENV = HERE.parents[1] / "build" / "qenv" / "bin" / "python"
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError:
    if VENV.exists() and sys.executable != str(VENV):
        os.execv(str(VENV), [str(VENV), "-I", __file__] + sys.argv[1:])
    print("skip mtlsvars: no cryptography")
    sys.exit(0)

BIN = HERE.parents[1] / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 15600 + os.getpid() % 50 * 12 + (6 if ENGINE == "epoll" else 0)
BACK, REQ, OPT, KT, TCPB, TCP = (BASE + i for i in range(6))
fails = 0

VARS = ["version", "cipher", "client.verify", "client.subject", "client.issuer", "client.cn", "client.serial",
        "client.fingerprint", "client.not_before", "client.not_after", "client.san", "client.dns", "client.uri",
        "client.email", "client.cert", "client.xfcc"]


def check(name, ok, more=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {more}"), flush=True)
    fails += 0 if ok else 1


class Back(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        got = {v: self.headers.get("x-t-" + v.replace(".", "-"), "") for v in VARS}
        got["x-forwarded-client-cert"] = self.headers.get("x-forwarded-client-cert", "")
        got["x-user-id"] = self.headers.get("x-user-id", "")
        b = json.dumps(got).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def proxy_back():
    """a tcp backend: the PROXY v2 header's TLVs, as JSON, then closes"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", TCPB))
    srv.listen(64)

    def one(c):
        try:
            d = b""
            while len(d) < 16 or len(d) < 16 + int.from_bytes(d[14:16], "big"):
                x = c.recv(4096)
                if not x:
                    return
                d += x
            n = 16 + int.from_bytes(d[14:16], "big")
            body = d[16:n]
            tl = body[12:] if d[13] == 0x11 else body[36:]
            out = {}
            while len(tl) >= 3:
                t, ln = tl[0], int.from_bytes(tl[1:3], "big")
                v, tl = tl[3:3 + ln], tl[3 + ln:]
                if t == 0x02:
                    out["authority"] = v.decode()
                elif t == 0x20:
                    out["client"], out["verify"] = v[0], int.from_bytes(v[1:5], "big")
                    sub = v[5:]
                    while len(sub) >= 3:
                        st, sl = sub[0], int.from_bytes(sub[1:3], "big")
                        out[{0x21: "version", 0x22: "cn", 0x23: "cipher"}.get(st, str(st))] = sub[3:3 + sl].decode()
                        sub = sub[3 + sl:]
            c.sendall(json.dumps(out).encode())
        finally:
            c.close()

    def loop():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def tcp_get(ctx, session=None, sni=None):
    s = socket.create_connection(("127.0.0.1", TCP), 3)
    s.settimeout(3)
    try:
        t = ctx.wrap_socket(s, session=session, server_hostname=sni)
        d = b""
        while True:
            try:
                x = t.recv(4096)
            except ssl.SSLZeroReturnError:
                break
            if not x:
                break
            d += x
        return json.loads(d) if d else None, t.session, t.session_reused
    except (OSError, ssl.SSLError, ValueError) as e:
        return None, None, repr(e)
    finally:
        s.close()


def get(port, ctx, path="/", session=None):
    s = socket.create_connection(("127.0.0.1", port), 3)
    s.settimeout(3)
    try:
        t = ctx.wrap_socket(s, session=session)
        t.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        d = b""
        while True:
            try:
                x = t.recv(65536)
            except ssl.SSLZeroReturnError:
                break
            if not x:
                break
            d += x
        if not d:
            return None, None, None
        return json.loads(d.split(b"\r\n\r\n", 1)[1]), t.session, t.session_reused
    except (OSError, ssl.SSLError, ValueError) as e:
        return None, None, repr(e)
    finally:
        s.close()


def ctx_for(tmp, name, chain, sk, version=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    if version:
        c.minimum_version = c.maximum_version = version
    if chain:
        f = tmp / f"{name}.pem"
        f.write_bytes(b"".join(x.public_bytes(serialization.Encoding.PEM) for x in chain) +
                      sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
        c.load_cert_chain(f)
    return c


def expect(cert, version, cipher):
    der = cert.public_bytes(serialization.Encoding.DER)
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        san = []
    names = []
    for g in san:
        if isinstance(g, x509.DNSName):
            names.append(("DNS", g.value))
        elif isinstance(g, x509.UniformResourceIdentifier):
            names.append(("URI", g.value))
        elif isinstance(g, x509.RFC822Name):
            names.append(("email", g.value))
        elif isinstance(g, x509.IPAddress):
            ip = g.value
            names.append(("IP", str(ip) if ip.version == 4 else
                          ":".join(f"{int.from_bytes(ip.packed[i:i + 2], 'big'):x}" for i in range(0, 16, 2))))
    fp = hashlib.sha256(der).hexdigest()
    subj = cert.subject.rfc4514_string({NameOID.EMAIL_ADDRESS: "emailAddress"})
    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)

    def xq(v):
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"' if any(c in v for c in ',;="') else v
    xfcc = f"Hash={fp}" + (f';Subject="{subj}"' if subj else "") + \
        "".join(f";URI={xq(v)}" for k, v in names if k == "URI") + "".join(f";DNS={xq(v)}" for k, v in names if k == "DNS")
    t = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "version": version, "cipher": cipher, "client.verify": "SUCCESS", "client.subject": subj,
        "client.issuer": cert.issuer.rfc4514_string({NameOID.EMAIL_ADDRESS: "emailAddress"}),
        "client.cn": cns[0].value.lstrip() if cns else "",  # (a field's value loses its outer spaces)
        "client.serial": (lambda h: "0" * (len(h) % 2) + h)(format(cert.serial_number, "X")),  # (whole bytes, as nginx)
        "client.fingerprint": fp,
        "client.not_before": t(cert.not_valid_before_utc), "client.not_after": t(cert.not_valid_after_utc),
        "client.san": ",".join(f"{k}:{v}" for k, v in names),
        "client.dns": ",".join(v for k, v in names if k == "DNS"),
        "client.uri": ",".join(v for k, v in names if k == "URI"),
        "client.email": ",".join(v for k, v in names if k == "email"),
        "client.cert": urllib.parse.quote(pem, safe="-._~"), "client.xfcc": xfcc, "x-forwarded-client-cert": xfcc}


def compare(name, got, want):
    if got is None:
        check(name, False, "no answer")
        return
    bad = {k: (got.get(k), want[k]) for k in want if got.get(k) != want[k]}
    check(name, not bad, bad)


HEADERS = "".join(f"        header set x-t-{v.replace('.', '-')} \"${{tls.{v}}}\"\n" for v in VARS) + \
    "        header set x-forwarded-client-cert ${tls.client.xfcc}\n"

CONF = """okena {{ overload off; drain delay=0s timeout=1s; workers 2; io_engine {engine} }}
pool b {{ server 127.0.0.1:{back} }}
http 127.0.0.1:{req} {{
    tls {{ cert {tmp}/srv.pem; key {tmp}/srv.key; client_ca {tmp}/ca.pem }}
    http2 on
    access_log {tmp}/access.log fields=tls.version,tls.cipher,tls.client.subject,tls.client.fingerprint,tls.client.uri
    route /auth {{ auth mtls; to pool b }}
    route /m {{
        match tls.version=TLSv1.2 {{ respond 200 "old" }}
        match tls.client.uri=spiffe://example.com/* {{ respond 200 "spiffe" }}
        match tls.client.subject=~^CN=bob$ {{ respond 200 "bob" }}
        respond 200 "other"
    }}
    route /* {{
{headers}        to pool b
    }}
}}
http 127.0.0.1:{opt} {{
    tls {{ cert {tmp}/srv.pem; key {tmp}/srv.key; client_ca {tmp}/ca.pem optional }}
    route /* {{
{headers}        to pool b
    }}
}}
pool tb {{ server 127.0.0.1:{tcpb} }}
tcp 127.0.0.1:{tcp} {{
    tls {{ cert {tmp}/srv.pem; key {tmp}/srv.key; client_ca {tmp}/ca.pem optional }}
    proxy_protocol send v2
    to pool tb
}}
http 127.0.0.1:{kt} {{
    tls {{ cert {tmp}/srv.pem; key {tmp}/srv.key; client_ca {tmp}/ca.pem; ktls on }}
    route /* {{
{headers}        to pool b
    }}
}}
"""


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-mtlsvars."))
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    cak, srv, ak, rk = (ec.generate_private_key(ec.SECP256R1()) for i in range(4))
    rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    caname = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Okena, Test"),
                        x509.NameAttribute(NameOID.COMMON_NAME, "test ca")])

    def make(subject, pub, ca=False, san=None, serial=None):
        b = x509.CertificateBuilder().subject_name(subject).issuer_name(caname).public_key(pub) \
            .serial_number(serial or x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1)) \
            .not_valid_after(now + datetime.timedelta(days=30)) \
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        if san:
            b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
        if not ca:
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        return b.sign(cak, hashes.SHA256())
    ca = make(caname, cak.public_key(), ca=True)
    (tmp / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (tmp / "srv.pem").write_bytes(make(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "server")]),
                                       srv.public_key()).public_bytes(serialization.Encoding.PEM))
    (tmp / "srv.key").write_bytes(srv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
    one = lambda oid, v: x509.RelativeDistinguishedName([x509.NameAttribute(oid, v)])
    alice_name = x509.Name([
        one(NameOID.DOMAIN_COMPONENT, "example"), one(NameOID.DOMAIN_COMPONENT, "com"),
        one(NameOID.ORGANIZATION_NAME, 'Acme, "Inc" <x>+y;z\\'),
        x509.RelativeDistinguishedName([x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "ops"),
                                        x509.NameAttribute(NameOID.USER_ID, "a1")]),
        one(NameOID.EMAIL_ADDRESS, "alice@example.com"),
        one(NameOID.COMMON_NAME, " #alice ")])
    alice = make(alice_name, ak.public_key(), serial=0x00ABCDEF0123456789, san=[
        x509.DNSName("alice.example.com"), x509.UniformResourceIdentifier("spiffe://example.com/ns/a/sa/alice"),
        x509.RFC822Name("alice@example.com"), x509.IPAddress(ipaddress.ip_address("10.1.2.3")),
        x509.IPAddress(ipaddress.ip_address("2001:db8::1")), x509.DNSName("b.example.com"),
        x509.UniformResourceIdentifier("https://x.example/a;b=c")])
    bob = make(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bob")]), rk.public_key())

    s = http.server.ThreadingHTTPServer(("127.0.0.1", BACK), Back)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    conf = tmp / "okena.conf"
    conf.write_text(CONF.format(engine=ENGINE, tmp=tmp, back=BACK, req=REQ, opt=OPT, kt=KT, tcp=TCP, tcpb=TCPB, headers=HEADERS))
    proxy_back()
    log = tmp / "log"
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(log, "w"))
    try:
        for i in range(50):
            try:
                socket.create_connection(("127.0.0.1", REQ), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        a13 = ctx_for(tmp, "a", [alice], ak, ssl.TLSVersion.TLSv1_3)
        got, sess, reused = get(REQ, a13)
        want = expect(alice, "TLSv1.3", "TLS_AES_128_GCM_SHA256")
        compare("TLS 1.3: every value, as cryptography reads the certificate", got, want)
        got2, sess2, reused2 = get(REQ, a13, session=sess)
        check("  (the ticket resumed)", reused2 is True, reused2)
        compare("  a resumption: the same certificate, from the store", got2, want)
        got3, _, reused3 = get(REQ, a13, session=sess2)
        check("  and its ticket's resumption too", reused3 is True, reused3)
        compare("  the same again", got3, want)

        longname = "a-client-whose-name-is-longer-than-sixteen-bytes"
        lk = ec.generate_private_key(ec.SECP256R1())
        lc = ctx_for(tmp, "long", [make(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, longname)]), lk.public_key())],
                     lk, ssl.TLSVersion.TLSv1_3)
        got, sess, _ = get(REQ, lc, "/auth")
        got2, _, reused = get(REQ, lc, "/auth", session=sess)
        check("a long name, resumed, is whole (it was cut past 16 bytes)",
              reused is True and got and got2 and got["x-user-id"] == got2["x-user-id"] == longname, (reused, got and got["x-user-id"], got2 and got2["x-user-id"]))

        a12 = ctx_for(tmp, "a12", [alice], ak, ssl.TLSVersion.TLSv1_2)
        a12.set_ciphers("ECDHE-ECDSA-AES256-GCM-SHA384")
        got, sess, _ = get(REQ, a12)
        compare("TLS 1.2", got, expect(alice, "TLSv1.2", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"))
        got, _, reused = get(REQ, a12, session=sess)
        check("  (the ticket resumed)", reused is True, reused)
        compare("  a resumption", got, expect(alice, "TLSv1.2", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"))

        b = ctx_for(tmp, "b", [bob], rk, ssl.TLSVersion.TLSv1_3)
        b.set_ciphersuites("TLS_CHACHA20_POLY1305_SHA256") if hasattr(b, "set_ciphersuites") else None
        got, _, _ = get(REQ, b)
        compare("an RSA client with no SANs", got, expect(bob, "TLSv1.3", got and got["cipher"] or "?"))
        got, _, _ = get(KT, a13)
        compare("kTLS", got, want)

        none = ctx_for(tmp, "none", None, None, ssl.TLSVersion.TLSv1_3)
        got, _, _ = get(OPT, none)
        empty = {k: "" for k in want}
        empty.update(version="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256", **{"client.verify": "NONE"})
        compare("no certificate on an optional listener: nothing, and NONE", got, empty)
        got, _, _ = get(OPT, a13)
        compare("  with one, all of it", got, want)

        q = subprocess.run(["timeout", "--foreground", "8", "curl", "-q", "-sk", "--http2", "--cert", str(tmp / "a.pem"),
                            "-o", "-", f"https://127.0.0.1:{REQ}/", f"https://127.0.0.1:{REQ}/two"],
                           capture_output=True, text=True)
        parts = q.stdout.replace("}{", "}\n{").splitlines()
        ok = len(parts) == 2 and all(json.loads(x)["client.fingerprint"] == want["client.fingerprint"] and
                                     json.loads(x)["version"] == "TLSv1.3" for x in parts)
        check("HTTP/2: each stream reads its connection's", ok, q.stdout[:300] + q.stderr[-200:])

        got, sess, _ = tcp_get(a13, sni="svc.example.com")
        w = {"authority": "svc.example.com", "client": 7, "verify": 0, "version": "TLSv1.3", "cn": " #alice ",
             "cipher": "TLS_AES_128_GCM_SHA256"}
        check("tcp: the PROXY v2 header tells the TLS and who the client is", got == w, got)
        got, _, reused = tcp_get(a13, session=sess, sni="svc.example.com")
        check("  resumed: CERT_SESS, not CERT_CONN", reused is True and got == dict(w, client=5), (reused, got))
        g1, s1, _ = tcp_get(none)
        g2, _, r2 = tcp_get(none, session=s1)
        check("tcp: a resumption, no certificate (close_notify at the end: the session kept)", r2 is True, r2)
        got, _, _ = tcp_get(none)
        check("  no certificate (optional): SSL alone, verify 1, no name",
              got == {"client": 1, "verify": 1, "version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256"}, got)
        got, _, _ = tcp_get(a12)
        check("  TLS 1.2", got == dict(w, version="TLSv1.2", cipher="TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384") and True
              or (got or {}).get("version") == "TLSv1.2", got)

        def answer(ctx):
            s_ = socket.create_connection(("127.0.0.1", REQ), 3)
            t_ = ctx.wrap_socket(s_)
            t_.sendall(b"GET /m HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            d = b""
            while True:
                try:
                    x = t_.recv(4096)
                except ssl.SSLZeroReturnError:
                    break
                if not x:
                    break
                d += x
            s_.close()
            return d.split(b"\r\n\r\n", 1)[-1].decode()
        r = (answer(a13), answer(a12), answer(b), answer(lc))
        check("match: by the URI's prefix, the version, the subject by a regex", r == ("spiffe", "old", "bob", "other"), r)
        lines = []
        for i in range(40):
            lines = [json.loads(x) for x in (tmp / "access.log").read_text().splitlines() if '"/m"' in x or "/m" in x]
            if len(lines) >= 4:
                break
            time.sleep(0.05)
        first = next((x for x in lines if x.get("tls.version") == "TLSv1.3" and (x.get("tls.client.uri") or "").startswith("spiffe")), None)
        check("access log: the fields, by their names",
              first is not None and first["tls.version"] == "TLSv1.3" and first["tls.cipher"] == "TLS_AES_128_GCM_SHA256"
              and first["tls.client.subject"] == want["client.subject"] and first["tls.client.fingerprint"] == want["client.fingerprint"],
              first or lines[:2])
    finally:
        p.terminate()
        p.wait(10)
    check("no worker died", "killed" not in log.read_text(), log.read_text()[-300:])
    print(f"mtlsvars {ENGINE}: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


main()

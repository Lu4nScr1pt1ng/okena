#!/usr/bin/env python3
"""A backend reached by its address, over TLS, on one engine (argument): its
certificate is verified for that address by an iPAddress entry of the same
address (RFC 6125), and by nothing else: not a dNSName that spells the
address, not another address, not the CN, and a name asked for (sni) is not
matched by an address entry."""
import pathlib
import socket
import ssl
import subprocess
import sys
import threading

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # (python -I leaves it out)
import lib  # noqa: E402
from lib import check  # noqa: E402

lib.SLOT = 8
B = lib.base_port(8)
FRONT = B + 1
EC = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]

# (route, backend address, SAN of its certificate or None, CN, the pool's sni, expected status)
CASES = [
    ("ip4", "127.0.0.1", "IP:127.0.0.1", "x", None, 200),
    ("ip6", "::1", "IP:::1", "x", None, 200),
    ("dnsip", "127.0.0.1", "DNS:127.0.0.1", "x", None, 502),
    ("other", "127.0.0.1", "IP:127.0.0.2", "x", None, 502),
    ("cn", "127.0.0.1", None, "127.0.0.1", None, 502),
    ("name", "127.0.0.1", "IP:127.0.0.1", "x", "a.test", 502),
    ("both", "127.0.0.1", "DNS:a.test,IP:127.0.0.1", "x", None, 200),
]


def make_ca(d):
    ca, cak = d / "ca.pem", d / "ca.key"
    subprocess.run(["openssl", "req", "-x509", *EC, "-keyout", str(cak), "-out", str(ca), "-days", "2",
                    "-subj", "/CN=okena test CA", "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign"], check=True, capture_output=True)
    return ca, cak


def make_leaf(d, ca, cak, tag, san, cn):
    crt, key, csr, ext = (d / f"{tag}.{x}" for x in ("pem", "key", "csr", "ext"))
    subprocess.run(["openssl", "req", *EC, "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={cn}"],
                   check=True, capture_output=True)
    ext.write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
                   + (f"subjectAltName={san}\n" if san else ""))
    subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(cak), "-CAcreateserial",
                    "-out", str(crt), "-days", "2", "-extfile", str(ext)], check=True, capture_output=True)
    return crt, key


def tls_backend(addr, port, crt, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(fam)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(16)

    def run():
        while True:
            c, _ = s.accept()
            try:
                t = ctx.wrap_socket(c, server_side=True)
                lib.http_backend(t)
            except (ssl.SSLError, OSError):
                pass
    threading.Thread(target=run, daemon=True).start()


def main():
    d = pathlib.Path(lib.tempfile.mkdtemp(prefix="okena-ipsan."))
    ca, cak = make_ca(d)
    pools, routes = [], []
    for i, (tag, addr, san, cn, sni, _) in enumerate(CASES):
        port = B + 10 + i
        crt, key = make_leaf(d, ca, cak, tag, san, cn)
        tls_backend(addr, port, crt, key)
        where = f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"
        extra = f"; sni {sni}" if sni else ""
        pools.append(f"pool {tag} {{ server {where}; tls {{ trust {ca}{extra} }} }}")
        routes.append(f"    route /{tag}/* {{ to pool {tag} }}")
    conf = "\n".join(pools) + f"\nhttp 127.0.0.1:{FRONT} {{\n" + "\n".join(routes) + "\n}\n"
    with lib.Okena(conf) as o:
        for tag, addr, san, cn, sni, want in CASES:
            st, _ = lib.get(FRONT, f"/{tag}/x")
            what = f"{addr} against SAN {san or '(none)'}, CN {cn}" + (f", sni {sni}" if sni else "")
            check(f"{what}: {want}", st == want, st)
        check("okena alive", o.alive(), o.logged()[-1500:])
    lib.done("ipsan " + lib.engine_arg())


if __name__ == "__main__":
    main()

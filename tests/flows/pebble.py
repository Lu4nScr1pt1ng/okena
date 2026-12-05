#!/usr/bin/env python3
"""Automatic HTTPS against Pebble, the ACME server Let's Encrypt keeps to
test clients (RFC 8555, strict, a tenth of its nonces refused as bad), on
one engine (argument):

* HTTP-01: okena gets a certificate for each of two names; each chain is
  verified against Pebble's own root, and plain HTTP to a name is redirected.
* TLS-ALPN-01: the same with no plain HTTP listener at all.
* A restart serves the certificate it has at once, asking for nothing.

Pebble resolves the names through a DNS server of the test's own (every
name is 127.0.0.1) and checks the challenges on okena's ports."""
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # (python -I leaves it out)
import tools  # noqa: E402
import lib  # noqa: E402
from lib import check  # noqa: E402

lib.SLOT = 20
B = lib.base_port(20)
ACME, MGMT, DNS, HTTP, TLS, TLS2 = B, B + 1, B + 2, B + 3, B + 4, B + 5


def pebble_up(d):
    ca, crt, key = lib.ca_and_leaf(d, "localhost")
    conf = d / "pebble.json"
    conf.write_text(json.dumps({"pebble": {
        "listenAddress": f"127.0.0.1:{ACME}", "managementListenAddress": f"127.0.0.1:{MGMT}",
        "certificate": str(crt), "privateKey": str(key), "httpPort": HTTP, "tlsPort": TLS,
        "ocspResponderURL": "", "externalAccountBindingRequired": False}}))
    env = dict(os.environ, PEBBLE_VA_NOSLEEP="1", PEBBLE_WFE_NONCEREJECT="10")
    p = subprocess.Popen([str(tools.tool("pebble")), "-config", str(conf), "-dnsserver", f"127.0.0.1:{DNS}"],
                         env=env, stdout=open(d / "pebble.log", "wb"), stderr=subprocess.STDOUT)
    if not lib.wait_port(ACME, 10):
        raise RuntimeError((d / "pebble.log").read_text())
    return p, ca                                   # (okena's trust= for Pebble's HTTPS)


def pebble_root():
    ctx = ssl._create_unverified_context()
    return urllib.request.urlopen(f"https://127.0.0.1:{MGMT}/roots/0", context=ctx, timeout=5).read().decode()


def verified(port, name, root_pem):
    """the leaf's issuer when okena's chain for name verifies against root_pem, else None"""
    ctx = ssl.create_default_context(cadata=root_pem)
    ctx.check_hostname = True
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            with ctx.wrap_socket(s, server_hostname=name) as t:
                return dict(x[0] for x in t.getpeercert()["issuer"]).get("commonName", "?")
    except (ssl.SSLError, OSError):
        return None


def until(f, t):
    end = time.monotonic() + t
    while time.monotonic() < end:
        v = f()
        if v:
            return v
        time.sleep(0.3)
    return None


def okena_conf(d, pebble_crt, challenge, names, port, http=True):
    acme = d / "acme"
    lines = [f"acme {acme} ca=https://127.0.0.1:{ACME}/dir trust={pebble_crt} challenge={challenge}"]
    hosts = "\n".join(f'    host {n} {{ route /* {{ respond 200 "{n}" }} }}' for n in names)
    text = f"""
http 127.0.0.1:{port} {{
    tls {{ auto }}
{hosts}
}}
"""
    if http:
        text += f"""
http 127.0.0.1:{HTTP} {{ route /* {{ respond 404 }} }}
"""
    return text, "    " + lines[0] + "\n"


def main():
    if not tools.tool("pebble"):
        tools.skip("pebble", "no Pebble (needs Go and the network once)")
    d = pathlib.Path(tempfile.mkdtemp(prefix="okena-pebble."))
    dns = tools.dns_server(DNS)
    pb, pcrt = pebble_up(d)
    try:
        root = pebble_root()
        # HTTP-01
        text, acme_line = okena_conf(d / "h", pcrt, "http-01", ["a.test", "b.test"], TLS)
        (d / "h").mkdir()
        with lib.Okena(text, extra_okena=acme_line, workers=2) as o:
            iss_a = until(lambda: verified(TLS, "a.test", root), 60)
            iss_b = until(lambda: verified(TLS, "b.test", root), 30)
            check("HTTP-01: a.test's certificate verifies against Pebble's root", iss_a, o.logged()[-1500:])
            check("  and b.test's", iss_b, o.logged()[-800:])
            r = lib.request(HTTP, b"GET /x?y=1 HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
            check("  plain HTTP to a.test: 308 to https", r.startswith(b"HTTP/1.1 308") and b"Location: https://a.test" in r,
                  r[:200])
        # a restart: the certificates are on disk, served at once
        with lib.Okena(text, extra_okena=acme_line, workers=1) as o:
            iss = until(lambda: verified(TLS, "a.test", root), 3)
            check("a restart serves the certificate it has, at once", iss, o.logged()[-800:])
            check("  and asks Pebble for nothing", "order" not in o.logged().lower() or "new order" not in o.logged().lower(),
                  o.logged()[-800:])
        # TLS-ALPN-01 on a listener Pebble checks (its tlsPort), no plain HTTP
        (d / "t").mkdir()
        text, acme_line = okena_conf(d / "t", pcrt, "tls-alpn-01", ["c.test"], TLS, http=False)
        with lib.Okena(text, extra_okena=acme_line, workers=1) as o:
            iss = until(lambda: verified(TLS, "c.test", root), 60)
            check("TLS-ALPN-01: c.test's certificate verifies against Pebble's root", iss, o.logged()[-1500:])
        bad = (d / "pebble.log").read_text(errors="replace").count("badNonce")
        print(f"     (Pebble refused {bad} nonces as bad on the way)")
    finally:
        pb.terminate()
        pb.wait()
        dns.close()
    lib.done("pebble " + lib.engine_arg())


if __name__ == "__main__":
    main()

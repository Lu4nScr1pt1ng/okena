#!/usr/bin/env python3
"""`sign aws`, on one engine (argument): every request reaches the backend
signed with AWS Signature Version 4, checked here by an implementation of its
own (the canonical request from what the backend got): paths and queries that
need encoding, a body all here (`buffer request`: its SHA-256) and one that is
not (UNSIGNED-PAYLOAD), a session token, keys from a file and from the
environment; the client's Authorization and X-Amz-* never reach the backend."""
import hashlib
import hmac
import http.client
import http.server
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
BIN = HERE.parents[1] / "build" / "okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 17000 + os.getpid() % 50 * 6 + (3 if ENGINE == "epoll" else 0)
BACK, FRONT = BASE, BASE + 1
KID, SECRET, TOKEN = "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "FQoGZXIvYXdzE" + "x" * 600
fails = 0


def check(name, ok, more=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {more}"), flush=True)
    fails += 0 if ok else 1


def enc(s, keep_slash):
    s = urllib.parse.unquote_to_bytes(s)
    return urllib.parse.quote(s, safe="/-._~" if keep_slash else "-._~")


def verify(method, target, headers, body, secrets):
    """True, or why not"""
    auth = headers.get("authorization", "")
    if not auth.startswith("AWS4-HMAC-SHA256 "):
        return "no authorization: " + auth
    parts = dict(p.strip().split("=", 1) for p in auth[17:].split(","))
    kid, date, region, service, term = parts["Credential"].split("/")
    secret = secrets.get(kid)
    if secret is None:
        return "unknown key " + kid
    signed = parts["SignedHeaders"].split(";")
    for h in headers:
        if h.startswith("x-amz-") and h not in signed:
            return "x-amz field not signed: " + h
    path, _, query = target.partition("?")
    q = []
    for p in query.split("&"):
        if not p:
            continue
        n, _, v = p.partition("=")
        q.append((enc(n, False), enc(v, False)))
    q.sort()
    ph = headers["x-amz-content-sha256"]
    if ph != "UNSIGNED-PAYLOAD" and ph != hashlib.sha256(body).hexdigest():
        return "payload hash"
    creq = "\n".join([method, enc(path, True), "&".join(f"{n}={v}" for n, v in q),
                      "".join(f"{h}:{headers[h].strip()}\n" for h in signed), ";".join(signed), ph])
    amzdate = headers["x-amz-date"]
    scope = f"{date}/{region}/{service}/{term}"
    sts = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, hashlib.sha256(creq.encode()).hexdigest()])
    k = hmac.new(("AWS4" + secret).encode(), date.encode(), hashlib.sha256).digest()
    for x in (region, service, "aws4_request"):
        k = hmac.new(k, x.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    if sig != parts["Signature"]:
        return "signature: " + creq.replace("\n", "|")
    if abs(time.mktime(time.strptime(amzdate, "%Y%m%dT%H%M%SZ")) - time.mktime(time.gmtime())) > 120:
        return "date " + amzdate
    return True


class Back(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle_any(self):
        n = int(self.headers.get("content-length", 0))
        body = self.rfile.read(n) if n else b""
        h = {k.lower(): v for k, v in self.headers.items()}
        r = verify(self.command, self.path, h, body, {KID: SECRET, "AKIDFILE": "filesecret"})
        out = json.dumps({"ok": r, "ph": h.get("x-amz-content-sha256"), "tok": h.get("x-amz-security-token"),
                          "region": (h.get("authorization", "").split("/") + ["", "", ""])[2],
                          "evil": h.get("x-amz-evil"), "host": h.get("host"), "len": len(body)}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    do_GET = do_POST = do_PUT = do_DELETE = handle_any

    def log_message(self, *a):
        pass


def ask(method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", FRONT, timeout=5)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    d = r.read()
    c.close()
    try:
        return json.loads(d)
    except ValueError:
        return (r.status, d[:200])


CONF = """okena {{ overload off; drain delay=0s timeout=1s; workers 2; io_engine {engine} }}
pool s3 {{
    server 127.0.0.1:{back}
    host my-bucket.s3.eu-west-1.amazonaws.com
    sign aws region=eu-west-1 service=s3
}}
pool lam {{
    server 127.0.0.1:{back}
    host abc.lambda-url.us-east-1.on.aws
    sign aws region=us-east-1 service=lambda keys={tmp}/aws.keys
}}
http 127.0.0.1:{front} {{
    route /lambda/* {{ buffer request; to pool lam }}
    route /* {{ to pool s3 }}
}}
"""


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-sigv4."))
    (tmp / "aws.keys").write_text("[default]\naws_access_key_id = AKIDFILE\naws_secret_access_key = filesecret\n")
    http.server.ThreadingHTTPServer.request_queue_size = 256
    s = http.server.ThreadingHTTPServer(("127.0.0.1", BACK), Back)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    conf = tmp / "okena.conf"
    conf.write_text(CONF.format(engine=ENGINE, back=BACK, front=FRONT, tmp=tmp))
    env = dict(os.environ, AWS_ACCESS_KEY_ID=KID, AWS_SECRET_ACCESS_KEY=SECRET, AWS_SESSION_TOKEN=TOKEN)
    log = tmp / "log"
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(log, "w"), env=env)
    try:
        for i in range(50):
            try:
                socket.create_connection(("127.0.0.1", FRONT), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        r = ask("GET", "/photos/2026/a.jpg")
        check("a GET, signed (keys and session token from the environment)", r.get("ok") is True and
              r["tok"] == TOKEN and r["host"] == "my-bucket.s3.eu-west-1.amazonaws.com", r)
        r = ask("GET", "/a%20b/caf%C3%A9+x(1)!.txt?versionId=3&prefix=a%2Fb&list-type=2&marker&z=%7e")
        check("a path and a query that need encoding, sorted", r.get("ok") is True, r)
        r = ask("GET", "/?b=2&a=1&a=0&ab=1")
        check("  parameters of one name, and a name that is another's start", r.get("ok") is True, r)
        r = ask("PUT", "/up/x.bin", body=b"x" * 5000)
        check("a body not buffered: UNSIGNED-PAYLOAD", r.get("ok") is True and r["ph"] == "UNSIGNED-PAYLOAD" and r["len"] == 5000, r)
        r = ask("DELETE", "/up/x.bin")
        check("no body: the empty body's hash", r.get("ok") is True and r["ph"] == hashlib.sha256(b"").hexdigest(), r)
        r = ask("POST", "/lambda/run", body=b'{"a":1}', headers={"content-type": "application/json"})
        check("buffer request: the body's own SHA-256; keys from a credentials file",
              r.get("ok") is True and r["ph"] == hashlib.sha256(b'{"a":1}').hexdigest() and r["tok"] is None and
              r["region"] == "us-east-1", r)
        r = ask("GET", "/x", headers={"Authorization": "Bearer mine", "X-Amz-Evil": "1", "x-amz-date": "19990101T000000Z"})
        check("the client's Authorization and X-Amz-* do not reach the backend", r.get("ok") is True and r["evil"] is None, r)
        res = []

        def many(i):
            res.append(ask("GET", f"/many/{i}?n={i}").get("ok"))
        ts = [threading.Thread(target=many, args=(i,)) for i in range(50)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        check("50 at once, each signed", res.count(True) == 50, [x for x in res if x is not True][:2])
    finally:
        p.terminate()
        p.wait(10)
    check("no worker died", "killed" not in log.read_text(), log.read_text()[-300:])
    c = tmp / "bad.conf"
    good = CONF.format(engine=ENGINE, back=BACK, front=FRONT, tmp=tmp)
    for what, bad, e in (
            ("no host", good.replace("    host my-bucket.s3.eu-west-1.amazonaws.com\n", ""), env),
            ("no keys", good, {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}),
            ("no region", good.replace("region=eu-west-1 ", ""), env),
            ("a keys file that is not there", good.replace(f"{tmp}/aws.keys", "/nosuch"), env)):
        c.write_text(bad)
        q = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True, env=e)
        check(f"{what}: refused", q.returncode != 0 and "sign aws" in q.stderr, q.stderr[-200:])
    print(f"sigv4 {ENGINE}: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


main()

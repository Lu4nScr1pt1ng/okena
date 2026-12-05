#!/usr/bin/env python3
"""addons/captcha (captcha-okena), on one engine (argument), against a
siteverify of the test's own: a page load without a pass gets the widget's
page; a token the provider accepts sets a pass and sends the browser back
(never to another site); with the pass the backend is reached; a token it
refuses, a pass from another address, a forged or expired one are no pass;
an API call without a pass gets 403; a target cannot break out of the page's
script."""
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

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"
ADDON = ROOT / "build" / "captcha-okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
if not ADDON.exists():
    print("skip captcha: no build/captcha-okena (Go missing)")
    sys.exit(0)
BASE = 18200 + os.getpid() % 50 * 6 + (3 if ENGINE == "epoll" else 0)
VERIFY, BACK, L = BASE, BASE + 1, BASE + 2
fails = 0
asked = []


def check(name, ok, more=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {more}"), flush=True)
    fails += 0 if ok else 1


class Verify(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        f = urllib.parse.parse_qs(self.rfile.read(int(self.headers["content-length"])).decode())
        asked.append(f)
        ok = f.get("secret") == ["s3cret"] and f.get("response", [""])[0].startswith("good")
        b = json.dumps({"success": ok, "error-codes": [] if ok else ["invalid-input-response"]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


class Back(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        b = b"backend " + self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    do_POST = do_GET

    def log_message(self, *a):
        pass


def ask(method, path, headers=None, who="10.0.0.1"):
    c = http.client.HTTPConnection("127.0.0.1", L, timeout=10)
    h = {"X-Forwarded-For": who}
    h.update(headers or {})
    c.request(method, path, headers=h)
    r = c.getresponse()
    d = r.read().decode(errors="replace")
    c.close()
    return r.status, dict((k.lower(), v) for k, v in r.getheaders()), d


PAGE = {"accept": "text/html,application/xhtml+xml"}


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-captcha."))
    (tmp / "secret").write_text("s3cret\n")
    (tmp / "key").write_text("ab" * 32 + "\n")
    for port, h in ((VERIFY, Verify), (BACK, Back)):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", port), h)
        threading.Thread(target=s.serve_forever, daemon=True).start()
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ overload off; workers 1; io_engine {ENGINE}; drain delay=0s timeout=1s }}
addon captcha {{
    run {ADDON} -provider turnstile -site-key 0xSITE -secret-file {tmp}/secret -key-file {tmp}/key -verify-url http://127.0.0.1:{VERIFY}/siteverify -insecure-cookie -pass 2s
    timeout 5s
}}
http 127.0.0.1:{L} {{
    trusted_proxies 127.0.0.1
    route /open/* {{ to 127.0.0.1:{BACK} }}
    route /* {{ addon captcha; to 127.0.0.1:{BACK} }}
}}
""")
    log = tmp / "log"
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(log, "w"))
    try:
        for i in range(100):
            try:
                socket.create_connection(("127.0.0.1", L), 1).close()
                if ask("GET", "/open/x")[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        st, h, body = ask("GET", "/signup?a=1", PAGE)
        check("a page load without a pass: the widget's page", st == 403 and 'class="cf-turnstile"' in body and
              'data-sitekey="0xSITE"' in body and "challenges.cloudflare.com/turnstile/v0/api.js" in body and
              h.get("cache-control") == "no-store", (st, body[:200]))
        check("  its script goes back to where it was", '"\\/signup?a=1"' in body or '"/signup?a=1"' in body, body[-300:])
        st, h, body = ask("GET", "/x%3C/script%3E%3Cscript%3Ealert(1)", PAGE)
        st2, h2, body2 = ask("GET", "/x</script><script>alert(1)</script>", PAGE)
        check("a target cannot end the page's script (encoded: kept so; raw: refused before)",
              st == 403 and "</script><script>alert" not in body and "alert(1)" in body and st2 == 400, (st, st2, body[-300:]))
        st, h, body = ask("GET", "/api/data", {"accept": "application/json"})
        check("an API call without a pass: 403, no page", st == 403 and "cf-turnstile" not in body, (st, body))
        st, h, body = ask("GET", "/.okena/captcha?token=bad&return=%2Fsignup", PAGE)
        check("a token the provider refuses: the page again, no pass", st == 403 and "set-cookie" not in h, (st, h))
        check("  siteverify asked with the secret, the token, the client's address",
              asked and asked[-1].get("secret") == ["s3cret"] and asked[-1].get("remoteip") == ["10.0.0.1"], asked[-1:])
        st, h, body = ask("GET", "/.okena/captcha?token=good1&return=%2Fsignup%3Fa%3D1", PAGE)
        cookie = h.get("set-cookie", "").split(";")[0]
        check("a good token: a pass, back where it was", st == 303 and h.get("location") == "/signup?a=1" and
              cookie.startswith("okena_captcha=") and "HttpOnly" in h.get("set-cookie", ""), (st, h))
        st, h, body = ask("GET", "/signup?a=1", dict(PAGE, cookie=cookie))
        check("  with it, the backend", st == 200 and body == "backend /signup?a=1", (st, body))
        st, h, body = ask("POST", "/form", {"cookie": "x=1; " + cookie})
        check("  a POST with it too", st == 200, (st, body))
        st, h, body = ask("GET", "/signup", dict(PAGE, cookie=cookie), who="10.0.0.2")
        check("a pass from another address: no pass", st == 403, st)
        forged = cookie[:-3] + ("AAA" if not cookie.endswith("AAA") else "BBB")
        check("a forged pass: no pass", ask("GET", "/signup", dict(PAGE, cookie=forged))[0] == 403)
        for back in ("https://evil.example/", "//evil.example/", "/\\evil.example"):
            st, h, body = ask("GET", "/.okena/captcha?token=good2&return=" + urllib.parse.quote(back, safe=""), PAGE)
            check(f"return={back!r}: never another site", st == 303 and h.get("location") == "/", h.get("location"))
        time.sleep(2.2)
        check("an expired pass: no pass", ask("GET", "/signup", dict(PAGE, cookie=cookie))[0] == 403)
    finally:
        p.terminate()
        p.wait(10)
    check("no worker died", "killed" not in log.read_text(), log.read_text()[-300:])
    print(f"captcha {ENGINE}: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


main()

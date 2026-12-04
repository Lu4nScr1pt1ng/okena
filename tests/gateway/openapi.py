#!/usr/bin/env python3
"""addons/openapi (openapi-okena), on one engine (argument): requests held to
an OpenAPI 3.1 document in YAML. Good ones reach the backend untouched; a path
or method the document lacks is 404 or 405 (with Allow); path, query and
header parameters are checked against their schemas (integers, enums,
patterns, required ones); a JSON body against its schema ($ref, required,
additionalProperties false, nested arrays, formats, oneOf, readOnly not asked
for), another media type is 415; each refusal is problem+json naming where;
-report-only lets a bad request on with what was wrong in a field."""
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

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"
ADDON = ROOT / "build" / "openapi-okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 18800 + os.getpid() % 40 * 10 + (5 if ENGINE == "epoll" else 0)
BACK, L, R = BASE, BASE + 1, BASE + 2
fails = 0
seen = []

if not ADDON.exists():
    print("skip openapi: no build/openapi-okena (Go missing)")
    sys.exit(0)

SPEC = """openapi: 3.1.0
info: {title: shop, version: "1"}
servers: [{url: /api}]
paths:
  /users/me:
    get: {responses: {"200": {description: me}}}
  /users/{id}:
    parameters:
      - {name: id, in: path, required: true, schema: {type: integer, minimum: 1}}
    get:
      parameters:
        - {name: fields, in: query, schema: {type: array, items: {type: string, enum: [name, email]}}}
        - {name: x-tenant, in: header, required: true, schema: {type: string, pattern: "^[a-z]+$"}}
      responses: {"200": {description: a user}}
    delete: {responses: {"204": {description: gone}}}
  /users:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: {$ref: "#/components/schemas/User"}
      responses: {"201": {description: made}}
  /search:
    get:
      parameters:
        - {name: q, in: query, required: true, schema: {type: string, minLength: 2}}
        - {name: limit, in: query, schema: {type: integer, maximum: 100}}
      responses: {"200": {description: found}}
components:
  schemas:
    User:
      type: object
      additionalProperties: false
      required: [id, name, email, tags]
      properties:
        id: {type: integer, readOnly: true}
        name: {type: string, minLength: 1}
        email: {type: string, format: email}
        tags: {type: array, items: {type: string}, maxItems: 3, uniqueItems: true}
        pet:
          oneOf:
            - {type: object, required: [cat], properties: {cat: {type: string}}, additionalProperties: false}
            - {type: object, required: [dog], properties: {dog: {type: string}}, additionalProperties: false}
        age: {type: [integer, "null"], minimum: 0}
"""


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {detail}"), flush=True)
    fails += 0 if ok else 1


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def any(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else b""
        seen.append((self.command, self.path, dict(self.headers), body))
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = do_DELETE = do_PUT = any

    def log_message(self, *a):
        pass


def req(method, path, body=None, headers=None, port=L):
    c = socket.create_connection(("127.0.0.1", port), timeout=5)
    h = f"{method} {path} HTTP/1.1\r\nHost: shop.test\r\n"
    for k, v in (headers or {}).items():
        h += f"{k}: {v}\r\n"
    b = b""
    if body is not None:
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        if "Content-Type" not in (headers or {}):
            h += "Content-Type: application/json\r\n"
        h += f"Content-Length: {len(b)}\r\n"
    c.sendall((h + "Connection: close\r\n\r\n").encode() + b)
    r = b""
    try:
        while (d := c.recv(65536)):
            r += d
    except OSError:
        pass
    c.close()
    head, _, rb = r.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    f = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}
    try:
        j = json.loads(rb)
    except ValueError:
        j = None
    return int(lines[0][9:12] or 0), f, j


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-openapi-"))
    (tmp / "api.yaml").write_text(SPEC)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", BACK), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ overload off; workers 1; io_engine {ENGINE}; drain delay=0s timeout=1s }}
addon openapi {{ run {ADDON} -spec {tmp}/api.yaml; phases request_headers request_body; body 64KiB; timeout 2s }}
addon report {{ run {ADDON} -spec {tmp}/api.yaml -report-only; phases request_headers request_body; timeout 2s }}
http 127.0.0.1:{L} {{ route /api/* {{ addon openapi; to 127.0.0.1:{BACK} }} }}
http 127.0.0.1:{R} {{ route /api/* {{ addon report; to 127.0.0.1:{BACK} }} }}
""")
    p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(tmp / "log", "w"))
    try:
        for _ in range(100):
            try:
                if req("GET", "/api/users/me")[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.05)
        T = {"X-Tenant": "acme"}
        n = len(seen)
        st, _, _ = req("GET", "/api/users/7?fields=name,email", headers=T)
        check("a good request: to the backend untouched", st == 200 and seen[-1][1] == "/api/users/7?fields=name,email", st)
        check("  a literal path before a template's (/users/me)", req("GET", "/api/users/me")[0] == 200)
        st, f, j = req("GET", "/api/nope")
        check("a path the API lacks: 404 problem+json", st == 404 and f.get("content-type") == "application/problem+json"
              and j and j["status"] == 404, (st, f, j))
        st, f, j = req("PUT", "/api/users/7", body={})
        check("a method it lacks: 405, Allow listing those it has", st == 405 and f.get("allow") == "DELETE, GET", (st, f))
        st, _, j = req("GET", "/api/users/0", headers=T)
        check("a path parameter below its minimum: 400, where", st == 400 and j["errors"][0]["in"] == "path"
              and j["errors"][0]["name"] == "id", j)
        st, _, j = req("GET", "/api/users/abc", headers=T)
        check("  not an integer: 400", st == 400 and "integer" in j["errors"][0]["message"], j)
        st, _, j = req("GET", "/api/users/7?fields=name,phone", headers=T)
        check("a query array with a value not in its enum: 400, its index", st == 400 and j["errors"][0]["path"] == "/1", j)
        st, _, j = req("GET", "/api/users/7")
        check("a required header missing: 400", st == 400 and j["errors"][0] == {"in": "header", "name": "x-tenant", "message": "required"}, j)
        st, _, j = req("GET", "/api/users/7", headers={"X-Tenant": "ACME!"})
        check("  one that misses its pattern: 400", st == 400 and "match" in j["errors"][0]["message"], j)
        st, _, j = req("GET", "/api/search?limit=500")
        check("required query missing and another above its maximum: both said", st == 400 and len(j["errors"]) == 2, j)
        good = {"name": "Ann", "email": "ann@example.com", "tags": ["a", "b"], "pet": {"cat": "Tom"}, "age": None}
        n = len(seen)
        st, _, _ = req("POST", "/api/users", body=good)
        check("a good body ($ref, oneOf, a nullable integer; readOnly id not asked): through, as it was",
              st == 200 and len(seen) == n + 1 and json.loads(seen[-1][3]) == good, st)
        bad = {"name": "", "email": "not-an-email", "tags": ["a", "a", "b", "c"], "pet": {"cat": "x", "dog": "y"}, "extra": 1}
        st, _, j = req("POST", "/api/users", body=bad)
        paths = sorted(e["path"] for e in (j or {}).get("errors", []))
        check("a bad body: each fault at its place", st == 400 and paths == ["/email", "/extra", "/name", "/pet", "/tags", "/tags"], j)
        st, _, j = req("POST", "/api/users", body={"name": "x", "email": "a@b.c"})
        check("  required properties missing", st == 400 and {"/tags"} <= {e["path"] for e in j["errors"]}, j)
        st, _, j = req("POST", "/api/users", body=b"{not json", headers={"Content-Type": "application/json"})
        check("  not JSON: 400", st == 400 and j["errors"][0]["message"] == "not JSON", j)
        st, _, j = req("POST", "/api/users", body=b"name=x", headers={"Content-Type": "application/x-www-form-urlencoded"})
        check("another media type: 415", st == 415, (st, j))
        st, _, j = req("POST", "/api/users")
        check("a required body missing: 400", st == 400 and j["errors"][0] == {"in": "body", "message": "required"}, j)
        n = len(seen)
        st, _, _ = req("GET", "/api/users/0", port=R)
        hdr = seen[-1][2] if len(seen) > n else {}
        check("-report-only: on to the backend, what was wrong in a field",
              st == 200 and "path id" in hdr.get("x-openapi-violation", "") and "header x-tenant" in hdr.get("x-openapi-violation", ""), hdr)
    finally:
        p.terminate()
        p.wait()
        if fails:
            print((tmp / "log").read_text()[-2000:])
    sys.exit(1 if fails else 0)


main()

#!/usr/bin/env python3
"""DNS-01 through more providers, on one engine (argument), against acme.py's
test CA and one HTTPS server here that answers as each provider's API does,
as much as DNS-01 uses: DigitalOcean (records by id, Bearer), Gandi LiveDNS
(record sets, Bearer), deSEC (record sets, Token, quoted values), Porkbun
(keys in the body, records by id), acme-dns (X-Api-User/X-Api-Key, the
subdomain from its /register answer, its last two values kept) and lego's
httpreq (POST /present and /cleanup, Basic auth). Each issues a wildcard and
its parent: the zone found from the name up, both values there at once
where one record set holds them, the records removed after; the checker
refuses a provider without its credentials."""
import base64
import importlib.util
import json
import pathlib
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import datetime
import http.server

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("acme_t", HERE / "acme.py")
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ENGINE = A.ENGINE
BIN = A.BIN
BASE = A.BASE + 11                       # (acme.py's ports end at BASE + 10)
API = BASE
TLSP = {p: BASE + 1 + i for i, p in enumerate(["do", "gandi", "desec", "pb", "adns", "hook"])}
TOK = {"do": "do-token-1", "gandi": "gandi-pat-2", "desec": "desec-tok-3"}
PB = ("pk1_api", "sk1_secret")
ADNS = {"username": "c36f50e8-4632-44f0-83fe-e070fef28a10", "password": "htB9mR9DYgcu9bX_afHF62erXaH2TS7bg9KW3F7Z",
        "fulldomain": "8e5700ea-a4bf-41c7-8a77-e990661dcc6a.auth.test", "subdomain": "8e5700ea-a4bf-41c7-8a77-e990661dcc6a",
        "allowfrom": []}
HOOK = ("hookuser", "hook:pass")
S = {"lock": threading.Lock(), "log": [], "recs": {}, "rrsets": {}, "adns": [], "n": 0, "bad": []}
ZONE = "example.test"


def txt_of(name):
    """what DNS would answer for a TXT NAME: every provider's records here"""
    with S["lock"]:
        got = [v for (prov, n), vs in S["rrsets"].items() if n == name for v in vs]
        got += [r["value"] for r in S["recs"].values() if r["name"] == name]
        if name.startswith("_acme-challenge.") and name.endswith(".adns." + ZONE):
            got += S["adns"][-2:]                 # (its CNAME to the account's subdomain)
    return got


A.txt_of = txt_of


class Api(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def answer(self, code, j=None):
        b = json.dumps(j).encode() if j is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b)
        self.close_connection = True

    def any(self, method):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n) if n else b""
        body = json.loads(raw) if raw else None
        p = self.path
        auth = self.headers.get("Authorization")
        with S["lock"]:
            S["log"].append((method, p, auth, body, self.headers.get("X-Api-User"), self.headers.get("X-Api-Key")))
            prov = p.split("/")[1]
            rest = "/" + "/".join(p.split("/")[2:])
            if prov == "do":
                if auth != "Bearer " + TOK["do"]:
                    return self.answer(401, {"id": "unauthorized"})
                if method == "GET" and rest.startswith("/v2/domains/"):
                    d = rest.split("/")[3]
                    return self.answer(200 if d == "do." + ZONE else 404, {"domain": {"name": d}})
                if method == "POST" and rest == f"/v2/domains/do.{ZONE}/records":
                    S["n"] += 1
                    S["recs"][("do", S["n"])] = {"name": body["name"] + ".do." + ZONE, "value": body["data"], "body": body}
                    return self.answer(201, {"domain_record": {"id": S["n"], "type": "TXT"}})
                if method == "DELETE" and rest.startswith(f"/v2/domains/do.{ZONE}/records/"):
                    k = ("do", int(rest.split("/")[-1]))
                    return self.answer(204) if S["recs"].pop(k, None) else self.answer(404, {})
            if prov == "gandi":
                if auth != "Bearer " + TOK["gandi"]:
                    return self.answer(403, {})
                parts = rest.split("/")
                if method == "GET" and len(parts) == 5:
                    return self.answer(200 if parts[4] == "gandi." + ZONE else 404, {})
                if parts[4] == "gandi." + ZONE and parts[5] == "records" and parts[7] == "TXT":
                    k = ("gandi", parts[6] + ".gandi." + ZONE)
                    if method == "PUT":
                        S["rrsets"][k] = list(body["rrset_values"])
                        return self.answer(201, {"message": "DNS Record Created"})
                    if method == "DELETE":
                        return self.answer(204) if S["rrsets"].pop(k, None) is not None else self.answer(404, {})
            if prov == "desec":
                if auth != "Token " + TOK["desec"]:
                    return self.answer(401, {})
                parts = rest.split("/")
                if method == "GET" and len(parts) == 6 and parts[5] == "":
                    return self.answer(200 if parts[4] == "desec." + ZONE else 404, {})
                if parts[4] == "desec." + ZONE and parts[5] == "rrsets":
                    if method == "PATCH":
                        for rr in body:
                            vals = rr["records"]
                            if not all(v.startswith('"') and v.endswith('"') for v in vals) or rr["ttl"] < 3600:
                                S["bad"].append(rr)
                                return self.answer(400, {})
                            S["rrsets"][("desec", rr["subname"] + ".desec." + ZONE)] = [v.strip('"') for v in vals]
                        return self.answer(200, body)
                    if method == "DELETE" and parts[7] == "TXT":
                        k = ("desec", parts[6] + ".desec." + ZONE)
                        return self.answer(204) if S["rrsets"].pop(k, None) is not None else self.answer(404, {})
            if prov == "pb":
                if not body or body.get("apikey") != PB[0] or body.get("secretapikey") != PB[1]:
                    return self.answer(400, {"status": "ERROR", "message": "Invalid API key."})
                parts = rest.split("/")
                if parts[5] == "retrieve":
                    ok = parts[6] == "pb." + ZONE
                    return self.answer(200 if ok else 400, {"status": "SUCCESS" if ok else "ERROR", "records": []})
                if parts[5] == "create" and parts[6] == "pb." + ZONE:
                    S["n"] += 1
                    S["recs"][("pb", S["n"])] = {"name": body["name"] + ".pb." + ZONE, "value": body["content"], "body": body}
                    return self.answer(200, {"status": "SUCCESS", "id": S["n"]})
                if parts[5] == "delete" and parts[6] == "pb." + ZONE:
                    k = ("pb", int(parts[7]))
                    ok = S["recs"].pop(k, None) is not None
                    return self.answer(200 if ok else 400, {"status": "SUCCESS" if ok else "ERROR"})
            if prov == "adns":
                if self.headers.get("X-Api-User") != ADNS["username"] or self.headers.get("X-Api-Key") != ADNS["password"]:
                    return self.answer(401, {"error": "forbidden"})
                if method == "POST" and rest == "/update" and body.get("subdomain") == ADNS["subdomain"] and len(body.get("txt", "")) == 43:
                    S["adns"].append(body["txt"])
                    return self.answer(200, {"txt": body["txt"]})
                return self.answer(400, {"error": "bad_subdomain"})
            if prov == "hook":
                want = "Basic " + base64.b64encode(f"{HOOK[0]}:{HOOK[1]}".encode()).decode()
                if auth != want:
                    return self.answer(401, {})
                name = body["fqdn"].rstrip(".")
                if rest == "/present":
                    S["n"] += 1
                    S["recs"][("hook", S["n"])] = {"name": name, "value": body["value"], "body": body}
                    return self.answer(200, {})
                if rest == "/cleanup":
                    for k, r in list(S["recs"].items()):
                        if k[0] == "hook" and r["name"] == name and r["value"] == body["value"]:
                            del S["recs"][k]
                    return self.answer(200, {})
            return self.answer(404, {})

    def do_GET(self):
        self.any("GET")

    def do_POST(self):
        self.any("POST")

    def do_PUT(self):
        self.any("PUT")

    def do_PATCH(self):
        self.any("PATCH")

    def do_DELETE(self):
        self.any("DELETE")


def main():
    check, until = A.check, A.until
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-acmedns-"))
    ca_k, ca_c = A.make_ca()
    (tmp / "ca.pem").write_bytes(ca_c.public_bytes(serialization.Encoding.PEM))
    sk = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    sc = A.issue(ca_k, ca_c, sk.public_key(), ["localhost"], now - datetime.timedelta(days=1), now + datetime.timedelta(days=5))
    (tmp / "srv.pem").write_bytes(sc.public_bytes(serialization.Encoding.PEM))
    (tmp / "srv.key").write_bytes(sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
    A.ST = A.CAState(ca_k, ca_c)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(tmp / "srv.pem", tmp / "srv.key")
    ca = http.server.ThreadingHTTPServer(("127.0.0.1", A.CA), A.H)
    ca.st = A.ST
    ca.socket = sctx.wrap_socket(ca.socket, server_side=True)
    threading.Thread(target=ca.serve_forever, daemon=True).start()
    threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", A.BACK), A.Back).serve_forever, daemon=True).start()
    api = http.server.ThreadingHTTPServer(("127.0.0.1", API), Api)
    api.socket = sctx.wrap_socket(api.socket, server_side=True)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    for k, v in TOK.items():
        (tmp / f"{k}.token").write_text(v + "\n")
    (tmp / "pb.key").write_text(f"{PB[0]}:{PB[1]}\n")
    (tmp / "adns.json").write_text(json.dumps(ADNS))
    (tmp / "hook.key").write_text(f"{HOOK[0]}:{HOOK[1]}\n")
    creds = {"do": f"dns=digitalocean dns_token={tmp}/do.token", "gandi": f"dns=gandi dns_token={tmp}/gandi.token",
             "desec": f"dns=desec dns_token={tmp}/desec.token", "pb": f"dns=porkbun dns_key={tmp}/pb.key",
             "adns": f"dns=acme-dns dns_key={tmp}/adns.json", "hook": f"dns=httpreq dns_key={tmp}/hook.key"}
    log = tmp / "log"
    cafile = str(tmp / "ca.pem")
    procs = []
    try:
        for prov in ("do", "gandi", "desec", "pb", "adns", "hook"):
            sub = {"do": "a.do", "gandi": "b.gandi", "desec": "c.desec", "pb": "d.pb", "adns": "e.adns", "hook": "f.hook"}[prov]
            name = f"{sub}.{ZONE}"
            conf = tmp / f"{prov}.conf"
            conf.write_text(f"""okena {{ overload off; workers 1; io_engine {ENGINE}; drain delay=0s timeout=1s
    acme {tmp}/acme-{prov} ca=https://localhost:{A.CA}/dir trust={tmp}/ca.pem challenge=dns-01 {creds[prov]} dns_api=https://localhost:{API}/{prov} dns_wait=100ms dns_trust={tmp}/ca.pem }}
pool b {{ server 127.0.0.1:{A.BACK} }}
http 127.0.0.1:{TLSP[prov]} {{
    tls {{ acme *.{name} {name} }}
    route /* {{ to pool b }}
}}
""")
            n0, l0 = len(A.ST.log), len(S["log"])
            p = subprocess.Popen([str(BIN), "-c", str(conf)], stdout=subprocess.DEVNULL, stderr=open(log, "a"))
            procs.append(p)
            ok = until(lambda: A.served("x." + name, TLSP[prov]).issuer == ca_c.subject, 15) \
                and A.verified_on(name, cafile, TLSP[prov]).startswith(b"HTTP/1.1 200")
            v = [e[1] for e in A.ST.log[n0:] if e[0] == "validated"]
            check(f"{prov}: a wildcard and its parent issued, both proven over dns-01",
                  ok and len(v) == 2 and all(x[1] for x in v), (v, S["log"][l0:][-6:], log.read_text()[-500:]))
            calls = S["log"][l0:]
            if prov == "do":
                check("  the zone from the name up (a.do 404, then do.example.test), records by id, removed",
                      [c[1] for c in calls[:3]] == ["/do/v2/domains/a.do.example.test", "/do/v2/domains/do.example.test",
                                                    "/do/v2/domains/do.example.test/records"]
                      and calls[2][3] == {"type": "TXT", "name": "_acme-challenge.a", "data": calls[2][3]["data"], "ttl": 60}
                      and until(lambda: not [k for k in S["recs"] if k[0] == "do"], 3)
                      and sum(1 for c in calls if c[0] == "DELETE") == 2, calls)
            if prov == "gandi":
                puts = [c for c in calls if c[0] == "PUT"]
                check("  one record set, both values in it at the second PUT, then removed",
                      len(puts) == 2 and len(puts[0][3]["rrset_values"]) == 1 and len(puts[1][3]["rrset_values"]) == 2
                      and puts[0][1] == "/gandi/v5/livedns/domains/gandi.example.test/records/_acme-challenge.b/TXT"
                      and until(lambda: not [k for k in S["rrsets"] if k[0] == "gandi"], 3), calls)
            if prov == "desec":
                pt = [c for c in calls if c[0] == "PATCH"]
                check("  PATCH of the record set: values quoted, TTL 3600, both at the second; then removed",
                      len(pt) == 2 and len(pt[1][3][0]["records"]) == 2 and not S["bad"]
                      and until(lambda: not [k for k in S["rrsets"] if k[0] == "desec"], 3), (calls, S["bad"]))
            if prov == "pb":
                check("  keys in the body, the zone by retrieve, records by id, removed",
                      any(c[1] == "/pb/api/json/v3/dns/retrieve/pb.example.test" for c in calls)
                      and until(lambda: not [k for k in S["recs"] if k[0] == "pb"], 3)
                      and sum(1 for c in calls if "/dns/delete/" in c[1]) == 2, calls)
            if prov == "adns":
                check("  /update with the account's subdomain, its user and key as headers",
                      [c[1] for c in calls] == ["/adns/update", "/adns/update"]
                      and all(c[4] == ADNS["username"] and c[5] == ADNS["password"] for c in calls), calls)
            if prov == "hook":
                pres = [c for c in calls if c[1] == "/hook/present"]
                check("  present, then cleanup, for each: fqdn with its dot, Basic auth",
                      len(pres) == 2 and pres[0][3]["fqdn"] == f"_acme-challenge.{name}."
                      and until(lambda: not [k for k in S["recs"] if k[0] == "hook"], 3)
                      and sum(1 for c in calls if c[1] == "/hook/cleanup") == 2, calls)
            p.terminate()
            p.wait(10)
        for bad, why in (("dns=digitalocean", "dns="), ("dns=porkbun dns_key=/nonexistent", "dns="),
                         ("dns=acme-dns", "dns="), ("dns=nope dns_token=x", "dns=")):
            c = tmp / "bad.conf"
            c.write_text(f"okena {{ overload off; acme {tmp}/x ca=https://localhost:{A.CA}/dir challenge=dns-01 {bad} }}\n"
                         f"http 127.0.0.1:1 {{ tls {{ acme *.x.test }}\n route /* {{ respond 200 }} }}\n")
            r = subprocess.run(["timeout", "5", str(BIN), "check", str(c)], capture_output=True, text=True, timeout=10)
            check(f"refused: {bad}", r.returncode not in (0, 124) and why in r.stderr, r.stderr[-300:])
    finally:
        for q in procs:
            if q.poll() is None:
                q.terminate()
                q.wait(10)
    t = log.read_text()
    check("no process died", "seccomp" not in t and "killed by signal" not in t, t[-500:])
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"acmedns {ENGINE}: {'all passed' if not A.fails else f'{A.fails} failed'}")
    sys.exit(1 if A.fails else 0)


main()

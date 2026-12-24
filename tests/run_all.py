#!/usr/bin/env python3
"""Run every test suite at once and report like one suite.

The suites are independent, so they run in parallel and the whole run
takes about as long as the slowest one. Each runs in its own network
namespace (unshare -rn, loopback only): its own ports, its own TIME_WAIT
space and no connection tracking. On the host, tens of thousands of test
connections in half a minute fill the conntrack table (each closed one is
kept up to two minutes), and the kernel then drops new connections of
every program, the tests included. Where user namespaces are not
allowed, the suites run on the host network, still in parallel. The
output of a suite is shown only when it fails; a summary line per suite
gives its time. Exit status: 0 when every suite passed.

    tests/run_all.py            all suites
    tests/run_all.py l4 http    only the suites whose name contains a word
    tests/run_all.py --sec      the slower suites of make test-sec instead
    tests/run_all.py --check    on the check build (make test-check)
"""
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
TIMES = ROOT / "build" / "run_all.times"         # each suite's last time alone, the slowest started first

SUITES = [
    ("httpproxy io_uring", ["tests/httpproxy/run.py", "io_uring"]),
    ("httpproxy epoll", ["tests/httpproxy/run.py", "epoll"]),
    ("edge io_uring", ["tests/httpproxy/edge.py", "io_uring"]),
    ("wss io_uring", ["tests/httpproxy/wss.py", "io_uring"]),
    ("wss epoll", ["tests/httpproxy/wss.py", "epoll"]),
    ("edge epoll", ["tests/httpproxy/edge.py", "epoll"]),
    ("bigbody io_uring", ["tests/httpproxy/bigbody.py", "io_uring"]),
    ("bigbody epoll", ["tests/httpproxy/bigbody.py", "epoll"]),
    ("upstream io_uring", ["tests/httpproxy/upstream.py", "io_uring"]),
    ("upstream epoll", ["tests/httpproxy/upstream.py", "epoll"]),
    ("routing io_uring", ["tests/httpproxy/routing.py", "io_uring"]),
    ("routing epoll", ["tests/httpproxy/routing.py", "epoll"]),
    ("identity io_uring", ["tests/httpproxy/identity.py", "io_uring"]),
    ("identity epoll", ["tests/httpproxy/identity.py", "epoll"]),
    ("hvars io_uring", ["tests/httpproxy/hvars.py", "io_uring"]),
    ("rqbuf io_uring", ["tests/httpproxy/rqbuf.py", "io_uring"]),
    ("rqbuf epoll", ["tests/httpproxy/rqbuf.py", "epoll"]),
    ("hvars epoll", ["tests/httpproxy/hvars.py", "epoll"]),
    ("scale io_uring", ["tests/httpproxy/scale.py", "io_uring"]),
    ("scale epoll", ["tests/httpproxy/scale.py", "epoll"]),
    ("failures io_uring", ["tests/httpproxy/failures.py", "io_uring"]),
    ("failures epoll", ["tests/httpproxy/failures.py", "epoll"]),
    ("streaming io_uring", ["tests/httpproxy/streaming.py", "io_uring"]),
    ("streaming epoll", ["tests/httpproxy/streaming.py", "epoll"]),
    ("migrate io_uring", ["tests/httpproxy/migrate.py", "io_uring"]),
    ("consolidate io_uring", ["tests/httpproxy/consolidate.py", "io_uring"]),
    ("consolidate epoll", ["tests/httpproxy/consolidate.py", "epoll"]),
    ("migrate epoll", ["tests/httpproxy/migrate.py", "epoll"]),
    ("cachedge io_uring", ["tests/gateway/cachedge.py", "io_uring"]),
    ("cachedge epoll", ["tests/gateway/cachedge.py", "epoll"]),
    ("pgssl io_uring", ["tests/l4/pgssl.py", "io_uring"]),
    ("pgssl epoll", ["tests/l4/pgssl.py", "epoll"]),
    ("l4 edges io_uring", ["tests/l4/edges.py", "io_uring"]),
    ("l4 edges epoll", ["tests/l4/edges.py", "epoll"]),
    ("l4 bulk io_uring", ["tests/l4/bulk.py", "io_uring"]),
    ("l4 bulk epoll", ["tests/l4/bulk.py", "epoll"]),
    ("admin edges", ["tests/admin/edges.py"]),
    ("fdlimit io_uring", ["tests/httpproxy/fdlimit.py", "io_uring"]),
    ("fdlimit epoll", ["tests/httpproxy/fdlimit.py", "epoll"]),
    ("h3 edges io_uring", ["tests/h3/edges.py", "io_uring"]),
    ("h3 mtls io_uring", ["tests/h3/mtls.py", "io_uring"]),
    ("h3 mtls epoll", ["tests/h3/mtls.py", "epoll"]),
    ("h3 edges epoll", ["tests/h3/edges.py", "epoll"]),
    ("hello io_uring", ["tests/tls/hello.py", "io_uring"]),
    ("hello epoll", ["tests/tls/hello.py", "epoll"]),
    ("quarantine io_uring", ["tests/gateway/quarantine.py", "io_uring"]),
    ("quarantine epoll", ["tests/gateway/quarantine.py", "epoll"]),
    ("concurrency io_uring", ["tests/gateway/concurrency.py", "io_uring"]),
    ("concurrency epoll", ["tests/gateway/concurrency.py", "epoll"]),
    ("rtimeout io_uring", ["tests/gateway/rtimeout.py", "io_uring"]),
    ("rtimeout epoll", ["tests/gateway/rtimeout.py", "epoll"]),
    ("connect io_uring", ["tests/gateway/connect.py", "io_uring"]),
    ("connect epoll", ["tests/gateway/connect.py", "epoll"]),
    ("hdrscope io_uring", ["tests/httpproxy/hdrscope.py", "io_uring"]),
    ("hdrscope epoll", ["tests/httpproxy/hdrscope.py", "epoll"]),
    ("canonical io_uring", ["tests/httpproxy/canonical.py", "io_uring"]),
    ("canonical epoll", ["tests/httpproxy/canonical.py", "epoll"]),
    ("addon io_uring", ["tests/gateway/addon.py", "io_uring"]),
    ("waf io_uring", ["tests/gateway/waf.py", "io_uring"]),
    ("wasm io_uring", ["tests/gateway/wasm.py", "io_uring"]),
    ("envoyext io_uring", ["tests/gateway/envoyext.py", "io_uring"]),
    ("envoyext epoll", ["tests/gateway/envoyext.py", "epoll"]),
    ("wasm epoll", ["tests/gateway/wasm.py", "epoll"]),
    ("waf epoll", ["tests/gateway/waf.py", "epoll"]),
    ("addon epoll", ["tests/gateway/addon.py", "epoll"]),
    ("respond io_uring", ["tests/httpproxy/respond.py", "io_uring"]),
    ("respond epoll", ["tests/httpproxy/respond.py", "epoll"]),
    ("retry io_uring", ["tests/gateway/retry.py", "io_uring"]),
    ("retry epoll", ["tests/gateway/retry.py", "epoll"]),
    ("outlier io_uring", ["tests/gateway/outlier.py", "io_uring"]),
    ("outlier epoll", ["tests/gateway/outlier.py", "epoll"]),
    ("source io_uring", ["tests/l4/source.py", "io_uring"]),
    ("source epoll", ["tests/l4/source.py", "epoll"]),
    ("mss io_uring", ["tests/l4/mss.py", "io_uring"]),
    ("acceptq io_uring", ["tests/http/acceptq.py"]),
    ("mss epoll", ["tests/l4/mss.py", "epoll"]),
    ("tls policy io_uring", ["tests/tls/policy.py", "io_uring"]),
    ("tls policy epoll", ["tests/tls/policy.py", "epoll"]),
    ("aes256 io_uring", ["tests/tls/aes256.py", "io_uring"]),
    ("aes256 epoll", ["tests/tls/aes256.py", "epoll"]),
    ("h2 abuse io_uring", ["tests/h2/abuse.py", "io_uring"]),
    ("h2 abuse epoll", ["tests/h2/abuse.py", "epoll"]),
    ("l4 io_uring core", ["tests/l4/run.py", "io_uring", "core"]),
    ("l4 io_uring faults", ["tests/l4/run.py", "io_uring", "faults"]),
    ("l4 epoll core", ["tests/l4/run.py", "epoll", "core"]),
    ("l4 epoll faults", ["tests/l4/run.py", "epoll", "faults"]),
    ("dns", ["tests/dns/run.py"]),
    ("tunnel io_uring", ["tests/gateway/tunnel.py", "io_uring"]),
    ("tunnel epoll", ["tests/gateway/tunnel.py", "epoll"]),
    ("masque io_uring", ["tests/gateway/masque.py", "io_uring"]),
    ("masque epoll", ["tests/gateway/masque.py", "epoll"]),
    ("priority io_uring", ["tests/http/priority.py", "io_uring"]),
    ("priority epoll", ["tests/http/priority.py", "epoll"]),
    ("duplex io_uring", ["tests/http/duplex.py", "io_uring"]),
    ("duplex epoll", ["tests/http/duplex.py", "epoll"]),
    ("overload io_uring", ["tests/overload/run.py", "io_uring"]),
    ("overload epoll", ["tests/overload/run.py", "epoll"]),
    ("reload", ["tests/reload/run.py"]),
    ("lastgood", ["tests/reload/lastgood.py"]),
    ("onchange", ["tests/reload/onchange.py"]),
    ("check diff", ["tests/reload/diff.py"]),
    ("health", ["tests/health/run.py"]),
    ("health match", ["tests/health/match.py"]),
    ("lb", ["tests/lb/run.py"]),
    ("zone io_uring", ["tests/lb/zone.py", "io_uring"]),
    ("zone epoll", ["tests/lb/zone.py", "epoll"]),
    ("admin io_uring", ["tests/admin/run.py", "io_uring"]),
    ("admin epoll", ["tests/admin/run.py", "epoll"]),
    ("observability io_uring", ["tests/admin/obs.py", "io_uring"]),
    ("observability epoll", ["tests/admin/obs.py", "epoll"]),
    ("http parser", ["tests/http/run.py", "5000"]),
    ("crypto kat", ["tests/kat/run.py"]),
    ("wycheproof", ["tests/wycheproof/run.py"]),
    ("tls certs", ["tests/tls/run.py"]),
    ("tls handshake", ["tests/tls/handshake.py"]),
    ("https io_uring", ["tests/tls/https.py", "io_uring"]),
    ("https epoll", ["tests/tls/https.py", "epoll"]),
    ("https io_uring user", ["tests/tls/https.py", "io_uring", "user"]),
    ("https epoll user", ["tests/tls/https.py", "epoll", "user"]),
    ("certcomp io_uring", ["tests/tls/certcomp.py", "io_uring"]),
    ("certcomp epoll", ["tests/tls/certcomp.py", "epoll"]),
    ("ech io_uring", ["tests/tls/ech.py", "io_uring"]),
    ("ech epoll", ["tests/tls/ech.py", "epoll"]),
    ("passthrough io_uring", ["tests/tls/passthrough.py", "io_uring"]),
    ("passthrough epoll", ["tests/tls/passthrough.py", "epoll"]),
    ("tls client", ["tests/tls/client.py"]),
    ("keyupdate io_uring", ["tests/tls/keyupdate.py", "io_uring"]),
    ("keyupdate epoll", ["tests/tls/keyupdate.py", "epoll"]),
    ("tls 1.2 client", ["tests/tls/client12.py"]),
    ("tlsfuzzer", ["tests/tls/tlsfuzz.py"]),
    ("tls12 server", ["tests/tls/server12.py"]),
    ("tls12 io_uring", ["tests/tls/tls12.py", "io_uring"]),
    ("tls12 epoll", ["tests/tls/tls12.py", "epoll"]),
    ("uptls io_uring", ["tests/tls/uptls.py", "io_uring"]),
    ("uptls epoll", ["tests/tls/uptls.py", "epoll"]),
    ("uptrust io_uring", ["tests/tls/uptrust.py", "io_uring"]),
    ("uptrust epoll", ["tests/tls/uptrust.py", "epoll"]),
    ("mpush io_uring", ["tests/admin/mpush.py", "io_uring"]),
    ("modules io_uring", ["tests/modules/run.py", "io_uring"]),
    ("modules epoll", ["tests/modules/run.py", "epoll"]),
    ("websocket io_uring", ["tests/modules/ws.py", "io_uring"]),
    ("websocket epoll", ["tests/modules/ws.py", "epoll"]),
    ("mpush epoll", ["tests/admin/mpush.py", "epoll"]),
    ("ja4 io_uring", ["tests/tls/ja4.py", "io_uring"]),
    ("ja4 epoll", ["tests/tls/ja4.py", "epoll"]),
    ("ed25519 io_uring", ["tests/tls/ed25519.py", "io_uring"]),
    ("ed25519 epoll", ["tests/tls/ed25519.py", "epoll"]),
    ("budget io_uring", ["tests/tls/budget.py", "io_uring"]),
    ("budget epoll", ["tests/tls/budget.py", "epoll"]),
    ("peer io_uring", ["tests/peer/run.py", "io_uring"]),
    ("peer epoll", ["tests/peer/run.py", "epoll"]),
    ("peer accept io_uring", ["tests/peer/accept.py", "io_uring"]),
    ("peer accept epoll", ["tests/peer/accept.py", "epoll"]),
    ("l4 acl io_uring", ["tests/l4/acl.py", "io_uring"]),
    ("l4 acl epoll", ["tests/l4/acl.py", "epoll"]),
    ("l4 alog io_uring", ["tests/l4/alog.py", "io_uring"]),
    ("l4 alog epoll", ["tests/l4/alog.py", "epoll"]),
    ("config fuzz", ["tests/config/fuzz.py", "2000"]),
    ("config", ["tests/config/run.py"]),
    ("host check", ["tests/config/host.py"]),
    ("fmt", ["tests/config/fmt.py"]),
    ("explain", ["tests/config/explain.py"]),
    ("helm", ["tests/config/helm.py"]),
    ("ingress io_uring", ["tests/gateway/ingress.py", "io_uring"]),
    ("ingress epoll", ["tests/gateway/ingress.py", "epoll"]),
    ("bench", ["tests/bench/run.py"]),
    ("hpack", ["tests/h2/hpack_suite.py"]),
    ("h2 io_uring", ["tests/h2/run.py", "io_uring"]),
    ("h2 epoll", ["tests/h2/run.py", "epoll"]),
    ("h2 upstream io_uring", ["tests/h2/upstream.py", "io_uring"]),
    ("h2 upstream epoll", ["tests/h2/upstream.py", "epoll"]),
    ("h2 fuzz io_uring", ["tests/h2/fuzz.py", "io_uring", "300"]),
    ("h2 fuzz epoll", ["tests/h2/fuzz.py", "epoll", "300"]),
    ("h2spec io_uring", ["tests/h2/h2spec.py", "io_uring"]),
    ("h2spec epoll", ["tests/h2/h2spec.py", "epoll"]),
    ("websocket h2 io_uring", ["tests/h2/websocket.py", "io_uring"]),
    ("websocket h2 epoll", ["tests/h2/websocket.py", "epoll"]),
    ("h3 io_uring", ["tests/h3/run.py", "io_uring"]),
    ("h3spec io_uring", ["tests/h3/h3spec.py", "io_uring"]),
    ("h3spec epoll", ["tests/h3/h3spec.py", "epoll"]),
    ("h3 epoll", ["tests/h3/run.py", "epoll"]),
    ("h3 steering io_uring", ["tests/h3/steer.py", "io_uring"]),
    ("h3 steering epoll", ["tests/h3/steer.py", "epoll"]),
    ("h3 bbr io_uring", ["tests/h3/bbr.py", "io_uring"]),
    ("h3 bbr epoll", ["tests/h3/bbr.py", "epoll"]),
    ("h3 qpack off io_uring", ["tests/h3/qpackoff.py", "io_uring"]),
    ("h3 qpack off epoll", ["tests/h3/qpackoff.py", "epoll"]),
    ("h3 bench io_uring", ["tests/h3/bench.py", "io_uring"]),
    ("h3 bench epoll", ["tests/h3/bench.py", "epoll"]),
    ("subsecond io_uring", ["tests/gateway/subsec.py", "io_uring"]),
    ("subsecond epoll", ["tests/gateway/subsec.py", "epoll"]),
    ("jwt require io_uring", ["tests/gateway/jwtreq.py", "io_uring"]),
    ("jwt require epoll", ["tests/gateway/jwtreq.py", "epoll"]),
    ("body_size io_uring", ["tests/gateway/bodysize.py", "io_uring"]),
    ("body_size epoll", ["tests/gateway/bodysize.py", "epoll"]),
    ("response rewrite io_uring", ["tests/gateway/resprw.py", "io_uring"]),
    ("response rewrite epoll", ["tests/gateway/resprw.py", "epoll"]),
    ("alog fields io_uring", ["tests/gateway/alogx.py", "io_uring"]),
    ("alog fields epoll", ["tests/gateway/alogx.py", "epoll"]),
    ("alog format io_uring", ["tests/gateway/alogfmt.py", "io_uring"]),
    ("alog format epoll", ["tests/gateway/alogfmt.py", "epoll"]),
    ("matchx io_uring", ["tests/gateway/matchx.py", "io_uring"]),
    ("matchx epoll", ["tests/gateway/matchx.py", "epoll"]),
    ("h3 websocket io_uring", ["tests/h3/websocket.py", "io_uring"]),
    ("h3 websocket epoll", ["tests/h3/websocket.py", "epoll"]),
    ("acmedns io_uring", ["tests/gateway/acmedns.py", "io_uring"]),
    ("acmedns epoll", ["tests/gateway/acmedns.py", "epoll"]),
    ("challenge io_uring", ["tests/gateway/challenge.py", "io_uring"]),
    ("challenge epoll", ["tests/gateway/challenge.py", "epoll"]),
    ("transparent io_uring", ["tests/l4/transparent.py", "io_uring"]),
    ("transparent epoll", ["tests/l4/transparent.py", "epoll"]),
    ("host rewrite io_uring", ["tests/gateway/hostrw.py", "io_uring"]),
    ("host rewrite epoll", ["tests/gateway/hostrw.py", "epoll"]),
    ("fault io_uring", ["tests/gateway/fault.py", "io_uring"]),
    ("fault epoll", ["tests/gateway/fault.py", "epoll"]),
    ("limit io_uring", ["tests/gateway/limit.py", "io_uring"]),
    ("limit epoll", ["tests/gateway/limit.py", "epoll"]),
    ("ratelimit headers io_uring", ["tests/gateway/ratehdr.py", "io_uring"]),
    ("ratelimit headers epoll", ["tests/gateway/ratehdr.py", "epoll"]),
    ("fleet limits io_uring", ["tests/gateway/fleetlim.py", "io_uring"]),
    ("fleet limits epoll", ["tests/gateway/fleetlim.py", "epoll"]),
    ("limit_rate io_uring", ["tests/gateway/pace.py", "io_uring"]),
    ("limit_rate epoll", ["tests/gateway/pace.py", "epoll"]),
    ("routes io_uring", ["tests/admin/routes.py", "io_uring"]),
    ("routes epoll", ["tests/admin/routes.py", "epoll"]),
    ("env io_uring", ["tests/config/env.py", "io_uring"]),
    ("env epoll", ["tests/config/env.py", "epoll"]),
    ("bcrypt io_uring", ["tests/gateway/htpasswd.py", "io_uring"]),
    ("bcrypt epoll", ["tests/gateway/htpasswd.py", "epoll"]),
    ("captcha io_uring", ["tests/gateway/captcha.py", "io_uring"]),
    ("captcha epoll", ["tests/gateway/captcha.py", "epoll"]),
    ("oidc io_uring", ["tests/gateway/oidc.py", "io_uring"]),
    ("oidc epoll", ["tests/gateway/oidc.py", "epoll"]),
    ("openapi io_uring", ["tests/gateway/openapi.py", "io_uring"]),
    ("openapi epoll", ["tests/gateway/openapi.py", "epoll"]),
    ("logbody io_uring", ["tests/gateway/logbody.py", "io_uring"]),
    ("logbody epoll", ["tests/gateway/logbody.py", "epoll"]),
    ("llm io_uring", ["tests/gateway/llm.py", "io_uring"]),
    ("llm epoll", ["tests/gateway/llm.py", "epoll"]),
    ("grpcjson io_uring", ["tests/gateway/grpcjson.py", "io_uring"]),
    ("grpcjson epoll", ["tests/gateway/grpcjson.py", "epoll"]),
    ("tcp limit_rate io_uring", ["tests/l4/rate.py", "io_uring"]),
    ("tcp limit_rate epoll", ["tests/l4/rate.py", "epoll"]),
    ("cors io_uring", ["tests/gateway/cors.py", "io_uring"]),
    ("cors epoll", ["tests/gateway/cors.py", "epoll"]),
    ("split io_uring", ["tests/gateway/split.py", "io_uring"]),
    ("split epoll", ["tests/gateway/split.py", "epoll"]),
    ("mirror io_uring", ["tests/gateway/mirror.py", "io_uring"]),
    ("mirror epoll", ["tests/gateway/mirror.py", "epoll"]),
    ("hedge io_uring", ["tests/gateway/hedge.py", "io_uring"]),
    ("hedge epoll", ["tests/gateway/hedge.py", "epoll"]),
    ("overload io_uring", ["tests/gateway/overload.py", "io_uring"]),
    ("overload epoll", ["tests/gateway/overload.py", "epoll"]),
    ("auth io_uring", ["tests/gateway/auth.py", "io_uring"]),
    ("auth epoll", ["tests/gateway/auth.py", "epoll"]),
    ("jwt io_uring", ["tests/gateway/jwt.py", "io_uring"]),
    ("jwt epoll", ["tests/gateway/jwt.py", "epoll"]),
    ("jwks io_uring", ["tests/gateway/jwks.py", "io_uring"]),
    ("jwks epoll", ["tests/gateway/jwks.py", "epoll"]),
    ("upgrade io_uring", ["tests/gateway/upgrade.py", "io_uring"]),
    ("upgrade epoll", ["tests/gateway/upgrade.py", "epoll"]),
    ("upgrade 260 workers", ["tests/gateway/upgrade.py", "epoll", "260"]),
    ("gwscale io_uring", ["tests/gateway/gwscale.py", "io_uring"]),
    ("pinning", ["tests/httpproxy/pinning.py"]),
    ("gwscale epoll", ["tests/gateway/gwscale.py", "epoll"]),
    ("admin io_uring", ["tests/gateway/admin.py", "io_uring"]),
    ("admin epoll", ["tests/gateway/admin.py", "epoll"]),
    ("udp io_uring", ["tests/gateway/udp.py", "io_uring"]),
    ("udp epoll", ["tests/gateway/udp.py", "epoll"]),
    ("hash io_uring", ["tests/gateway/hash.py", "io_uring"]),
    ("hash epoll", ["tests/gateway/hash.py", "epoll"]),
    ("sticky io_uring", ["tests/gateway/sticky.py", "io_uring"]),
    ("sticky epoll", ["tests/gateway/sticky.py", "epoll"]),
    ("maxconn io_uring", ["tests/gateway/maxconn.py", "io_uring"]),
    ("maxconn epoll", ["tests/gateway/maxconn.py", "epoll"]),
    ("discover io_uring", ["tests/gateway/discover.py", "io_uring"]),
    ("discover epoll", ["tests/gateway/discover.py", "epoll"]),
    ("docker io_uring", ["tests/gateway/docker.py", "io_uring"]),
    ("docker epoll", ["tests/gateway/docker.py", "epoll"]),
    ("kube io_uring", ["tests/gateway/kube.py", "io_uring"]),
    ("kube epoll", ["tests/gateway/kube.py", "epoll"]),
    ("fleet io_uring", ["tests/gateway/fleet.py", "io_uring"]),
    ("fleet epoll", ["tests/gateway/fleet.py", "epoll"]),
    ("alerts io_uring", ["tests/gateway/alerts.py", "io_uring"]),
    ("alerts epoll", ["tests/gateway/alerts.py", "epoll"]),
    ("logsink io_uring", ["tests/gateway/logsink.py", "io_uring"]),
    ("logsink epoll", ["tests/gateway/logsink.py", "epoll"]),
    ("tracing io_uring", ["tests/gateway/tracing.py", "io_uring"]),
    ("tracing epoll", ["tests/gateway/tracing.py", "epoll"]),
    ("top io_uring", ["tests/gateway/top.py", "io_uring"]),
    ("top epoll", ["tests/gateway/top.py", "epoll"]),
    ("errpage io_uring", ["tests/gateway/errpage.py", "io_uring"]),
    ("errpage epoll", ["tests/gateway/errpage.py", "epoll"]),
    ("maint io_uring", ["tests/gateway/maint.py", "io_uring"]),
    ("maint epoll", ["tests/gateway/maint.py", "epoll"]),
    ("landlock io_uring", ["tests/gateway/landlock.py", "io_uring"]),
    ("landlock epoll", ["tests/gateway/landlock.py", "epoll"]),
    ("privdrop io_uring", ["tests/gateway/privdrop.py", "io_uring"]),
    ("privdrop epoll", ["tests/gateway/privdrop.py", "epoll"]),
    ("systemd io_uring", ["tests/gateway/systemd.py", "io_uring"]),
    ("systemd epoll", ["tests/gateway/systemd.py", "epoll"]),
    ("goaway io_uring", ["tests/gateway/goaway.py", "io_uring"]),
    ("goaway epoll", ["tests/gateway/goaway.py", "epoll"]),
    ("drain time io_uring", ["tests/reload/draintime.py", "io_uring"]),
    ("drain time epoll", ["tests/reload/draintime.py", "epoll"]),
    ("tcp uptls io_uring", ["tests/l4/uptls.py", "io_uring"]),
    ("tcp uptls epoll", ["tests/l4/uptls.py", "epoll"]),
    ("proxy tlvs io_uring", ["tests/peer/tlv.py", "io_uring"]),
    ("proxy tlvs epoll", ["tests/peer/tlv.py", "epoll"]),
    ("routes-api io_uring", ["tests/admin/routesapi.py", "io_uring"]),
    ("routes-api epoll", ["tests/admin/routesapi.py", "epoll"]),
    ("geoip io_uring", ["tests/gateway/geoip.py", "io_uring"]),
    ("geoip epoll", ["tests/gateway/geoip.py", "epoll"]),
    ("acl io_uring", ["tests/gateway/acl.py", "io_uring"]),
    ("acl epoll", ["tests/gateway/acl.py", "epoll"]),
    ("idem io_uring", ["tests/gateway/idem.py", "io_uring"]),
    ("idem epoll", ["tests/gateway/idem.py", "epoll"]),
    ("rmaphold io_uring", ["tests/gateway/rmaphold.py", "io_uring"]),
    ("rmaphold epoll", ["tests/gateway/rmaphold.py", "epoll"]),
    ("hints io_uring", ["tests/gateway/hints.py", "io_uring"]),
    ("hints epoll", ["tests/gateway/hints.py", "epoll"]),
    ("route", ["tests/gateway/route.py"]),
    ("compress io_uring", ["tests/gateway/compress.py", "io_uring"]),
    ("compress epoll", ["tests/gateway/compress.py", "epoll"]),
    ("files io_uring", ["tests/gateway/files.py", "io_uring"]),
    ("files epoll", ["tests/gateway/files.py", "epoll"]),
    ("match io_uring", ["tests/gateway/match.py", "io_uring"]),
    ("match epoll", ["tests/gateway/match.py", "epoll"]),
    ("cache io_uring", ["tests/gateway/cache.py", "io_uring"]),
    ("cache epoll", ["tests/gateway/cache.py", "epoll"]),
    ("cachedisk io_uring", ["tests/gateway/cachedisk.py", "io_uring"]),
    ("cachedisk epoll", ["tests/gateway/cachedisk.py", "epoll"]),
    ("zerocopy io_uring", ["tests/gateway/zerocopy.py", "io_uring"]),
    ("zerocopy epoll", ["tests/gateway/zerocopy.py", "epoll"]),
    ("cachekeys io_uring", ["tests/gateway/cachekeys.py", "io_uring"]),
    ("cachekeys epoll", ["tests/gateway/cachekeys.py", "epoll"]),
    ("purge io_uring", ["tests/gateway/purge.py", "io_uring"]),
    ("purge epoll", ["tests/gateway/purge.py", "epoll"]),
    ("slice io_uring", ["tests/gateway/slice.py", "io_uring"]),
    ("slice epoll", ["tests/gateway/slice.py", "epoll"]),
    ("signed io_uring", ["tests/gateway/signed.py", "io_uring"]),
    ("signed epoll", ["tests/gateway/signed.py", "epoll"]),
    ("ranges io_uring", ["tests/gateway/ranges.py", "io_uring"]),
    ("ranges epoll", ["tests/gateway/ranges.py", "epoll"]),
    ("originpull io_uring", ["tests/gateway/originpull.py", "io_uring"]),
    ("originpull epoll", ["tests/gateway/originpull.py", "epoll"]),
    ("shield io_uring", ["tests/gateway/shield.py", "io_uring"]),
    ("shield epoll", ["tests/gateway/shield.py", "epoll"]),
    ("bird io_uring", ["tests/gateway/bird.py", "io_uring"]),
    ("bird epoll", ["tests/gateway/bird.py", "epoll"]),
    ("vrrp io_uring", ["tests/gateway/vrrp.py", "io_uring"]),
    ("vrrp epoll", ["tests/gateway/vrrp.py", "epoll"]),
    ("vrrp6 io_uring", ["tests/gateway/vrrp6.py", "io_uring"]),
    ("vrrp6 epoll", ["tests/gateway/vrrp6.py", "epoll"]),
    ("certgen io_uring", ["tests/gateway/certgen.py", "io_uring"]),
    ("certgen epoll", ["tests/gateway/certgen.py", "epoll"]),
    ("acme io_uring", ["tests/gateway/acme.py", "io_uring"]),
    ("acme epoll", ["tests/gateway/acme.py", "epoll"]),
    ("acmefb io_uring", ["tests/gateway/acmefb.py", "io_uring"]),
    ("acmefb epoll", ["tests/gateway/acmefb.py", "epoll"]),
    ("ocsp io_uring", ["tests/gateway/ocsp.py", "io_uring"]),
    ("ocsp epoll", ["tests/gateway/ocsp.py", "epoll"]),
    ("acmeod io_uring", ["tests/gateway/acmeod.py", "io_uring"]),
    ("acmeod epoll", ["tests/gateway/acmeod.py", "epoll"]),
    ("acmefleet io_uring", ["tests/gateway/acmefleet.py", "io_uring"]),
    ("acmefleet epoll", ["tests/gateway/acmefleet.py", "epoll"]),
    ("localca io_uring", ["tests/gateway/localca.py", "io_uring"]),
    ("localca epoll", ["tests/gateway/localca.py", "epoll"]),
    ("acmeauto io_uring", ["tests/gateway/acmeauto.py", "io_uring"]),
    ("acmeauto epoll", ["tests/gateway/acmeauto.py", "epoll"]),
    ("certexpiry io_uring", ["tests/gateway/certexpiry.py", "io_uring"]),
    ("certexpiry epoll", ["tests/gateway/certexpiry.py", "epoll"]),
    ("mtlsca io_uring", ["tests/gateway/mtlsca.py", "io_uring"]),
    ("mtlsca epoll", ["tests/gateway/mtlsca.py", "epoll"]),
    ("fastcgi io_uring", ["tests/gateway/fastcgi.py", "io_uring"]),
    ("fastcgi epoll", ["tests/gateway/fastcgi.py", "epoll"]),
    ("regex io_uring", ["tests/gateway/regex.py", "io_uring"]),
    ("regex epoll", ["tests/gateway/regex.py", "epoll"]),
    ("grpcweb io_uring", ["tests/gateway/grpcweb.py", "io_uring"]),
    ("grpcweb epoll", ["tests/gateway/grpcweb.py", "epoll"]),
    ("brotli io_uring", ["tests/gateway/brotli.py", "io_uring"]),
    ("brotli epoll", ["tests/gateway/brotli.py", "epoll"]),
    ("zstd io_uring", ["tests/gateway/zstd.py", "io_uring"]),
    ("zstd epoll", ["tests/gateway/zstd.py", "epoll"]),
    ("consul io_uring", ["tests/gateway/consul.py", "io_uring"]),
    ("consul epoll", ["tests/gateway/consul.py", "epoll"]),
    ("gwapi io_uring", ["tests/gateway/gwapi.py", "io_uring"]),
    ("gwapi epoll", ["tests/gateway/gwapi.py", "epoll"]),
    ("forward io_uring", ["tests/gateway/forward.py", "io_uring"]),
    ("forward epoll", ["tests/gateway/forward.py", "epoll"]),
    ("mtls io_uring", ["tests/gateway/mtls.py", "io_uring"]),
    ("mtls epoll", ["tests/gateway/mtls.py", "epoll"]),
    ("mtlsvars io_uring", ["tests/gateway/mtlsvars.py", "io_uring"]),
    ("map io_uring", ["tests/gateway/map.py", "io_uring"]),
    ("map epoll", ["tests/gateway/map.py", "epoll"]),
    ("cachecond io_uring", ["tests/gateway/cachecond.py", "io_uring"]),
    ("cachecond epoll", ["tests/gateway/cachecond.py", "epoll"]),
    ("sigv4 io_uring", ["tests/gateway/sigv4.py", "io_uring"]),
    ("sigv4 epoll", ["tests/gateway/sigv4.py", "epoll"]),
    ("ban io_uring", ["tests/gateway/ban.py", "io_uring"]),
    ("ban epoll", ["tests/gateway/ban.py", "epoll"]),
    ("mtlsvars epoll", ["tests/gateway/mtlsvars.py", "epoll"]),
    ("chain io_uring", ["tests/gateway/chain.py", "io_uring"]),
    ("chain epoll", ["tests/gateway/chain.py", "epoll"]),
    ("policy io_uring", ["tests/gateway/policy.py", "io_uring"]),
    ("policy epoll", ["tests/gateway/policy.py", "epoll"]),
    ("jwt fuzz io_uring", ["tests/gateway/jwtfuzz.py", "io_uring", "7", "15000"]),
    ("jwt fuzz epoll", ["tests/gateway/jwtfuzz.py", "epoll", "8", "15000"]),
]

# make test-sec (tests/run_all.py --sec): the slower tier of phase 20, minutes
# rather than seconds, kept out of make test
SEC_SUITES = [
    ("leaks io_uring", ["tests/security/leaks.py", "io_uring"]),
    ("leaks epoll", ["tests/security/leaks.py", "epoll"]),
    ("downgrade io_uring", ["tests/security/downgrade.py", "io_uring"]),
    ("downgrade epoll", ["tests/security/downgrade.py", "epoll"]),
    ("downgrade h3 io_uring", ["tests/security/downgrade_h3.py", "io_uring"]),
    ("downgrade h3 epoll", ["tests/security/downgrade_h3.py", "epoll"]),
    ("inject io_uring", ["tests/security/inject.py", "io_uring"]),
    ("inject epoll", ["tests/security/inject.py", "epoll"]),
    ("cachepoison io_uring", ["tests/security/cachepoison.py", "io_uring"]),
    ("cachepoison epoll", ["tests/security/cachepoison.py", "epoll"]),
    ("sandbox io_uring", ["tests/security/sandbox.py", "io_uring"]),
    ("sandbox epoll", ["tests/security/sandbox.py", "epoll"]),
    ("hashflood io_uring", ["tests/security/hashflood.py", "io_uring"]),
    ("hashflood epoll", ["tests/security/hashflood.py", "epoll"]),
    ("consttime", ["tests/security/consttime.py"]),
    ("ipsan io_uring", ["tests/security/ipsan.py", "io_uring"]),
    ("ipsan epoll", ["tests/security/ipsan.py", "epoll"]),
    ("flow pebble io_uring", ["tests/flows/pebble.py", "io_uring"]),
    ("flow pebble epoll", ["tests/flows/pebble.py", "epoll"]),
    ("flow grpc io_uring", ["tests/flows/grpcflow.py", "io_uring"]),
    ("flow grpc epoll", ["tests/flows/grpcflow.py", "epoll"]),
    ("flow s3 io_uring", ["tests/flows/s3.py", "io_uring"]),
    ("flow s3 epoll", ["tests/flows/s3.py", "epoll"]),
]


def netns_ok():
    try:
        return subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode == 0
    except OSError:
        return False


# a private network with loopback up, then the suite
# A suite whose backends bind port 0 keeps its fixed ports below 32768: the
# kernel hands out ephemeral ones from 32768 up, and one landing on a fixed
# port answers in okena's place (retry epoll, 2026-11-14).
# Its ephemeral ports from 60000 up (the range is the namespace's own): many
# suites keep fixed ports between 32768 and 59000, where the kernel would hand
# one out to a connection of the suite's, and the suite's own bind then found
# it taken (vrrp, "Address already in use", 2026-12-05). Fixed ports stay
# below 60000.
EPHEMERAL = 'echo "60000 65535" > /proc/sys/net/ipv4/ip_local_port_range'
NETNS = ["unshare", "-rn", "sh", "-c", 'ip link set lo up && ' + EPHEMERAL + ' && exec "$0" "$@"']
# --check: the same, in a mount namespace too, with build/okena-check (the
# check build, src/core/check.inc) mounted over build/okena; each suite's
# failed checks go to a file of its own (OKENA_CHECK_LOG), and one that is
# not empty fails the suite, even when a replaced worker let it pass
NETNS_CHECK = ["unshare", "-rnm", "sh", "-c",
               'ip link set lo up && ' + EPHEMERAL + ' && mount --bind build/okena-check build/okena && exec "$0" "$@"']


# a suite takes about a minute at most; past this it is stuck
SUITE_TIMEOUT = int(os.environ.get("OKENA_SUITE_TIMEOUT", "600" if "--sec" in sys.argv else "150"))
running = []


def kill_group(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except OSError:
        pass


def main():
    sec = "--sec" in sys.argv
    checked = "--check" in sys.argv
    words = [w for w in sys.argv[1:] if w not in ("--sec", "--check")]
    if checked and not (ROOT / "build" / "okena-check").exists():
        sys.exit("run_all: --check needs build/okena-check (make check-build)")
    # stopped (make's timeout, ^C): every suite with it, not orphans
    def stop(sig, frame):
        for p in list(running):
            kill_group(p)
        sys.exit(128 + sig)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    # the suites' temporary directories (certificates, logs, files to serve)
    # under one of the run's, gone with it: /tmp is often memory (tmpfs), and
    # thousands left behind are memory taken from the next runs
    tmp_root = tempfile.mkdtemp(prefix="okena-tests.")
    # passable by other users (not listable): a suite whose okena drops to
    # another uid (privdrop) has it write its own directory below this one
    os.chmod(tmp_root, 0o711)
    env = dict(os.environ, TMPDIR=tmp_root)
    isolate = netns_ok()
    if not isolate:
        print("note: no user namespaces here; the suites share the host network")
    chosen = [s for s in (SEC_SUITES if sec else SUITES) if not words or any(w in s[0] for w in words)]
    # at most a few suites a CPU at once, the slowest of the last run first: all
    # at once, hundreds of okenas set up io_uring rings together, and the kernel
    # counts those against the user's locked memory (RLIMIT_MEMLOCK, 8 MiB by
    # default, summed over every process of the user): past it a ring is
    # refused (ENOMEM) and a suite that asks for io_uring fails
    times = {}
    try:
        times = json.loads(TIMES.read_text())
    except (OSError, ValueError):
        pass
    chosen.sort(key=lambda s: -times.get(s[0], 30.0))
    gate = threading.Semaphore(max(32, 6 * (os.cpu_count() or 4)))
    start = time.time()
    results = []                    # in the order they finish
    lock = threading.Lock()

    def run(name, cmd):
        with gate:
            run_one(name, cmd)

    def run_one(name, cmd):
        t0 = time.time()
        argv = [sys.executable, "-I", *cmd]
        # the DNS and tunnel suites make their own namespace (with /etc mounts); Wycheproof
        # fetches its vectors once and touches no network after that
        # (privdrop makes one with uids to spare, unshare --map-auto)
        own_env = env
        check_log = None
        if isolate and name not in ("dns", "wycheproof") and not name.startswith(("privdrop", "tunnel")):
            argv = (NETNS_CHECK if checked else NETNS) + argv
            if checked:
                check_log = pathlib.Path(tmp_root) / ("check." + name.replace(" ", "_"))
                own_env = dict(env, OKENA_CHECK_LOG=str(check_log))
        # a session of its own: a suite that hangs is killed whole (its okena,
        # its backends), never left running
        p = subprocess.Popen(argv, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                             env=own_env)
        with lock:
            running.append(p)
        try:
            out, _ = p.communicate(timeout=SUITE_TIMEOUT)   # read as it comes: a full pipe never stalls a suite
            ok = p.returncode == 0
        except subprocess.TimeoutExpired:
            kill_group(p)
            out, _ = p.communicate()
            out += f"\nrun_all: timed out after {SUITE_TIMEOUT} s, killed with all it started\n".encode()
            ok = False
        if check_log is not None and check_log.exists() and check_log.stat().st_size:
            out += b"\nrun_all: the check build failed:\n" + check_log.read_bytes()
            ok = False
        with lock:
            running.remove(p)
            results.append((name, ok, time.time() - start, out.decode(errors="replace")))
            times[name] = round(time.time() - t0, 1)
            print(f"{'ok  ' if ok else 'FAIL'} {name:<20} {time.time() - start:5.1f}s", flush=True)

    threads = [threading.Thread(target=run, args=suite) for suite in chosen]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    try:
        TIMES.write_text(json.dumps(times, indent=0, sort_keys=True))
    except OSError:
        pass
    failed = [(name, out) for name, ok, _, out in results if not ok]
    for name, out in failed:
        print(f"\n===== {name} =====\n{out}")
    total = time.time() - start
    if failed:
        print(f"\n(the suites' files are kept in {tmp_root})")
    else:
        shutil.rmtree(tmp_root, ignore_errors=True)
    print(f"\n{len(chosen) - len(failed)}/{len(chosen)} suites passed in {total:.1f}s")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

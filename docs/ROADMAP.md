# Roadmap

Phases 0-3 make the first product: an L4 and HTTP/1.1 balancer with TLS
that runs anywhere, Docker included. Everything after builds on code that
already carries traffic.

Every case in [EDGE_CASES.md](EDGE_CASES.md) that a phase touches is a
test in that phase.

Each phase ends with something usable in production for its scope, and
with its exit criteria met: tests, fuzzing, and a benchmark against the
established proxy for that job, on the same machine, cores pinned,
open-loop load, p50/p99/p99.9 reported. A phase that loses on latency to
the reference is not finished.

References used for comparison: HAProxy 3.x (L4 and HTTP/1), nginx
(HTTP/1, static), Envoy (h2, gRPC, gateway features), Katran (XDP); phase 11
adds Caddy, Traefik, Pingora, Kong, APISIX, IPVS and dnsdist, and compares
okena as a whole.

## Phase 0 — Foundation

* Repository, pinned fasm2 toolchain, `make`, `make test`, CI.
* Core carried over from fasm2crud and generalised: supervisor, worker
  per CPU, io_uring loop, pools with trimming, seccomp, stats pages.
* Timer wheel (hierarchical, O(1)), TSC/vDSO time, CPUID dispatch,
  kernel feature probing (`okena check --host`).
* Configuration: lexer, parser, validator with suggestions, compiler to
  the sealed plan (in a compiler child); `okena check`, `okena fmt`,
  `okena explain`; last good configuration kept.
* Worker heartbeat watchdog and query-of-death quarantine.
* Provided buffer rings with incremental consumption, recv/send bundles.
* Test harness: unit tests in assembly, Python integration runner,
  `okena bench` (open loop, coordinated-omission corrected). **Done:**
  `okena bench` (src/bench/bench.inc) drives HTTP, HTTPS (kTLS) and TCP
  echo on a per-connection schedule, wrk2's correction, and reports the
  generator's own lag beside it (tests/bench/run.py).
* Two I/O engines from day one: io_uring and epoll, same code above them,
  both in CI.
* Container awareness: cgroup CPU quota and memory limit, `scratch`
  image, seccomp profile, `okena health`, `okena check --host`.
* Benchmark topologies: netns/veth on one host (CI) and two hosts over a
  real NIC; measure the no-op forwarding floor and set the latency targets
  as floor + X.

Exit: a worker echoes TCP at line rate on both engines; 1M idle
connections fit in the memory budget; config errors point at the right
line; the image runs under Docker's default profile (epoll) and with the
okena profile (io_uring), and the startup line says which.

## Phase 1 — L4

* `tcp` and `udp` listeners, pools, `round-robin`, `least-conn`,
  `source-hash`, `maglev`, `random` (and `ring-hash`; the hashing ones done on
  2026-11-07, with `udp`).
* Data path: copy through provided buffers, splice through a pipe pool,
  and sockmap via an eBPF program assembled by fasm2 — measured against
  each other, default chosen per message size; half-close handled.
* Names as backends (async resolver, `/etc/resolv.conf`, TTLs), so
  `to db:5432` works in compose.
* Upstream port management (`IP_BIND_ADDRESS_NO_PORT`, source addresses),
  `TCP_USER_TIMEOUT`, connect rate limits.
* Hot-worker detection and steering away from overloaded workers.
* TCP health checks, passive failure detection, backup servers.
* PROXY protocol v1/v2 in and out, trusted sources.
* Reuseport eBPF steering by CPU.
* Overload manager v1 (slots, loop lag), per-source connection limits.
* Graceful drain, reload of pools and listeners.
* `make chaos`: workers killed and stopped, backends killed and
  black-holed, netem loss/delay, port and memory exhaustion.

Exit: beats HAProxy `mode tcp` on added latency and connections/s per
core; reload under load drops nothing; chaos suite passes (backend
killed, black-holed without RST, slow, refusing, port range exhausted).

## Phase 2 — HTTP/1.1 reverse proxy

* Strict parser with chunked support and smuggling rules; serialiser.
* Compiled router (host hash, wildcard trie, path radix, predicates).
* Upstream keep-alive pools with warm connections, LIFO reuse.
* `least-request` (P2C), `peak-ewma`; HTTP health checks; outlier
  ejection; slow start; panic mode.
* Timeouts, retries with budgets, CoDel queueing, adaptive concurrency.
* Header rewrites, `Forwarded`/`X-Forwarded-*`, request IDs, redirects.
* WebSocket upgrade (then L4 splicing for the upgraded stream).
* Strict response parsing (HEAD, 1xx, 204/304, close-delimited), the
  keep-alive reuse race handled.
* Access logs through the logger process; `/metrics`.
* Differential fuzzing of the parser; smuggling test corpus.

Exit: beats HAProxy and nginx on added p99 for h1 keep-alive; survives a
10x spike above capacity with flat latency for admitted traffic and fast
503s for the rest; no smuggling case in the corpus passes.

## Phase 3 — TLS

Progress: `src/crypto/` has SHA-256 (SHA-NI, and a scalar path for
CPUs without it, picked by CPUID), HMAC, HKDF and the TLS 1.3
HKDF-Expand-Label, X25519 (constant time; mulx/adcx/adox, the ladder in
OpenSSL's order; 25.6 us, as fast as OpenSSL 3.5 on the same machine)
and AES-128-GCM (AES-NI and PCLMULQDQ; in place with the tag
after the record, the tag checked in constant time before anything is
decrypted) and P-256 ECDSA (deterministic nonces, RFC 6979; a fixed-base
table of 37 Booth windows with constant-time selection and Jacobian mixed
additions, a P-256-shaped Montgomery multiply and square on ADX, the
nonce's inversion blinded; 15.6 us per signature, as fast as OpenSSL 3.5
on the same machine), all checked by `tests/kat`
against the published vectors and reference implementations (the
signatures byte for byte against the cryptography package).
`tls { cert FILE; key FILE }` loads a PEM chain (leaf first) and its EC
P-256 key (SEC 1 or unencrypted PKCS #8), and `okena check` refuses RSA,
other curves, encrypted keys, broken PEM and a key that does not match the
certificate (`tests/tls`); until the handshake exists okena refuses to
serve such a listener rather than serve it in plaintext. The TLS 1.3
server handshake (`src/tls/handshake.inc`: x25519, AES-128-GCM, ECDSA
P-256, ALPN, middlebox compatibility) and user-space records pass
`tests/tls/handshake.py` through an echo harness, against OpenSSL,
`s_client` and curl: records split and dribbled, a forged Finished, and the
refusals with their alerts. `http` listeners serve HTTPS on both engines
(`src/http/tls.inc`, `tests/tls/https.py`): the handshake before the first
request, the client Finished taken with a peek so a request sent with it
stays in the socket, then kTLS (TCP_ULP, TLS_TX, TLS_RX; linked socket
commands on io_uring). On this machine, 4 workers, a route okena answers
itself: 284k requests/s over keep-alive HTTPS (406k plain), and ~75 us of
worker CPU per new HTTPS connection (wrk was the limit at 16k/s). Without
kTLS (no module, the kernel refusing the keys, or `OKENA_KTLS=off`) the
client side of the exchange goes through user-space records, sealed two
at a time, invisible to proxy.inc: 302k requests/s keep-alive (ahead of
kTLS for small answers), 755 MB/s on a 50 MB download against 933 with
kTLS (one AES block at a time for now). `tcp` listeners terminate TLS
too: the handshake on the same code, then the L4 session over kTLS
(both engines, `tests/tls/https.py`). A client that offers x25519 but
sends another group's share first gets a HelloRetryRequest (s_client and
curl with P-256 first). The ephemeral key comes from a fixed-base table
on the Edwards curve (`x25519_base`: 8.0 us against 26 us for the
ladder), and secrets are wiped 16 bytes a store: `tls_hello` takes 57 us
on a real ClientHello (`tests/tls/server.asm`, mode P). In the proxy, 4
workers, a new HTTPS connection each request, client on other cores:
77 us of user and 61 us of kernel CPU per connection. Session tickets
(stateless, AES-GCM under a key the supervisor makes before the workers
fork, so any worker resumes any ticket, and reloads keep it): issued in
the server's flight (the resumption secret needs only the client
Finished, known then), resumed with psk_dhe_ke (ECDHE still: forward
secrecy), binders checked, no certificate or signature, about 27 us of
worker CPU saved. AES-128-GCM runs eight blocks at a time (eight AES
pipelines side by side; GHASH by H^8..H^1 with one reduction): 4.3 GB/s
on 16 KiB records, from 1.84; a 50 MB download
with user-space records went from 755 MB/s to 1.05 GB/s, level with
kTLS. Ticket keys rotate hourly in the supervisor: three slots on a page
shared with the workers, the new key written into the slot not in use,
then made current; tickets open under the current or the previous key.
Where the CPU has VAES and VPCLMULQDQ the eight blocks go two to an
instruction on ymm: 6.9 GB/s on 16 KiB records (OpenSSL 3.5: 5.8). `okena {
ticket_keys FILE }` shares the keys across a fleet (tickets resume on any
instance; the operator rotates with a new first line and a reload). SNI picks
among several certificates of a listener by their subjectAltName names
(exact, then one wildcard label, else the first), and a Host the chosen
certificate does not name gets 421. `tls passthrough` routes tcp
connections on the ClientHello's server_name without decrypting (both
engines, `tests/tls/passthrough.py`). Key exchange is x25519 or secp256r1 (`p256_ecdh`, the P-256 arithmetic
already present for ECDSA; the client's share decides, x25519 preferred,
HelloRetryRequest for a supported group sent without its share), so the
default clients of the ecosystem and tlsfuzzer negotiate (its TLS 1.3
sanity passes). TLS to the upstreams is in: a pool's `tls { trust FILE;
sni NAME }` runs a TLS 1.3 client handshake to the backend (the same
crypto as the server), verifies the server certificate (the chain to the
trust anchor, the validity window and the host name), and hands the keys
to kTLS so the proxy data path stays plaintext; a backend's session
tickets (kTLS control records) are drained with recvmsg. Both engines
(on epoll the kTLS options are set at once and the tickets drained with a
non-blocking recvmsg), and verified connections go back to the pool. Still open
from the list: TLS 1.2 for older clients, a full tlsfuzzer conformance
run (needs an HTTP-responding harness); then phase 4. TLS 1.2 for older
clients is in on the server side: a ClientHello without TLS 1.3 runs an
ECDHE_ECDSA / AES-128-GCM 1.2 handshake (ServerHello, Certificate, a signed
ServerKeyExchange, ServerHelloDone, then ClientKeyExchange and the Finished
exchange) and the keys go to kTLS 1.2; it is kTLS-only (no module, the
connection is refused). TLS 1.2 to upstreams is in too: a pool's tls { }
falls back to a 1.2 ECDHE handshake (ECDHE_ECDSA / ECDHE_RSA, AES-128-GCM)
for a backend that has no 1.3, verifying the ServerKeyExchange signature
and the certificate chain, over kTLS. A tlsfuzzer harness (tests/tls/tlsfuzz.py) drives tlsfuzzer's
TLS stack against a live okena -- TLS 1.3 and 1.2 handshakes with an HTTP
response, and negative probes -- skipped unless tlsfuzzer is installed (in
build/qenv, from git). The broad run over its 168 scripts (an EC and an RSA
certificate, AEAD suites forced where a script takes -C) found, all fixed and
probed in that suite now: TLS 1.2 records with a bad tag drew a garbage alert
(bad_record_mac now, record_overflow and unexpected_message where due);
ec_point_formats neither checked (empty: decode_error; no uncompressed:
illegal_parameter) nor echoed; a ClientKeyExchange with a compressed,
hybrid, raw, padded, truncated or off-curve key closed silently or waited
for the rest of the flight (illegal_parameter or decode_error at once);
application data, an unknown record type or a CCS of another size before
the Finished waited instead of unexpected_message; a ClientHello version
past 1.2 was refused instead of answered with 1.2 (RFC 5246 E.1). What
stays, by design: no CBC, RSA key exchange, DHE, CCM, SHA-1, renegotiation,
brainpool or ffdhe; the ticket in the server's flight (scripts that count
NewSessionTickets after the client Finished); handshake_failure (the
scripts want illegal_parameter) for a key share in an obsolete group; PSK without (EC)DHE; RSA-PSS
past SHA-256; a ClientHello past 16 KiB.
The handshake budget is in (`okena { handshake_budget 100us wait=1s }`,
src/http/hsbudget.inc): server hellos spend at most that much TSC time per
loop iteration, the rest wait in a bounded FIFO the loop drains first on
the next iterations (never sleeping while it holds any), resumptions skip
it up to twice the budget, and hellos that waited past `wait` are closed
(okena_tls_handshakes_deferred_total, okena_tls_handshakes_shed_total;
tests/tls/budget.py on both engines). With 6000 handshakes at once on one
worker, an open connection's p99 went from 1.6 ms to 0.47 ms.
X25519MLKEM768 is in, preferred over x25519 and secp256r1 when the client
sends its share (Chrome, Firefox, curl and OpenSSL 3.5 by default):
Keccak (SHA-3, SHAKE) and ML-KEM-768 encapsulation in src/crypto, the
client's key checked (FIPS 203's modulus check, illegal_parameter
otherwise), the 64-byte hybrid secret (ML-KEM's, then x25519's) into the
key schedule, resumption on top (psk_dhe_ke). Checked byte for byte against
a FIPS 203 reference in tests/kat and against OpenSSL's decapsulation;
s_client and curl negotiate it. The polynomial arithmetic runs on AVX2
(eight dword coefficients a ymm, a 32-bit Barrett) and the matrix rows and
the noise on a four-way Keccak: key generation 12.9 us, encapsulation
15.5 us, decapsulation 16.6 us, against OpenSSL 3.5's 36, 25 and 37 us on
the same core (docs/BENCHMARK.md). Towards
upstreams too: ML-KEM-768 key generation and decapsulation (implicit
rejection in constant time), the client's ClientHello offering the hybrid
first beside x25519 and P-256, the decapsulation run once however the
server's flight arrives; checked against the reference and, both ways,
against OpenSSL (tests/kat, tests/tls/client.py against an s_server that
takes nothing else). TLS_CHACHA20_POLY1305_SHA256 is in: ChaCha20 on
AVX2 two blocks at a time, Poly1305 on mulx, the RFC 8439 AEAD (tag checked
before decrypting), picked when it is the client's first suite (no AES in
its hardware, OpenSSL's PRIORITIZE_CHACHA) or the only one shared; the
flight, tickets, user-space records and kTLS (its 56-byte crypto_info; a
kernel without it falls back to user-space records for that suite only)
all take it. Ed25519 is in (SHA-512 and RFC 8032 in src/crypto; signing
9.7 us, verification 39 us, OpenSSL 3.5: 30 and 80): servers present
Ed25519 certificates (PKCS #8 keys) to clients that offer ed25519, beside an
EC sibling for the rest, and upstream chains and CertificateVerify verify
with it. Wycheproof runs in make test (tests/wycheproof, vectors fetched once
at a pinned commit into build/wycheproof, skipped without them): 2821
cases over AES-128-GCM, ChaCha20-Poly1305, X25519, ECDSA and ECDH P-256,
Ed25519, RSA PKCS #1 v1.5 and PSS, HMAC and HKDF, and ML-KEM-768
encapsulation, key generation and decapsulation; it found RSA signatures
not below n verifying (refused now). DER ECDSA signatures go through one
strict parser (ecdsa_sig_rs: short-form lengths, minimal non-negative
INTEGERs, nothing after) in CertificateVerify, X.509 and client
certificates, and Wycheproof's 484 DER cases run through it.
The steady-state exit, measured open loop with `okena bench`
(docs/BENCHMARK.md): kTLS was 20% under plaintext on keep-alive requests,
with a p99 four to eight times plaintext's, all of it kernel time in the
kernel's TLS. `http` listeners now seal records in user space by default
(`ktls on` for the kernel): 161k requests/s against 163.5k plain on two
cores (-1.5%), p50 43-53 us against 38 us at 100k/s. Handshakes, open loop
against HAProxy 3.2 on the same two cores (tests/bench/tls.sh): 17.1k new
HTTPS connections/s against 4.55k (3.7 times), and keep-alive 169k/s
against 87k/s with a p99 of 49 us at 50k/s against HAProxy's 64 ms. Both
exits are met. Open, not blocking: a latency knee near 5k new
connections/s at ~35% CPU and the p99.9 tail of this desktop machine (the
broad tlsfuzzer run is done: see TLS 1.2 above).
Found on the way: ECDSA verification ran two constant-time ladders on
public data (259 us; 67 us now, OpenSSL 48), and a server flight split
across reads failed upstream TLS (fixed).

* SHA-2, HMAC, HKDF (from fasm2crud), AES-GCM (AES-NI, VAES/VPCLMULQDQ),
  ChaCha20-Poly1305, X25519, ML-KEM-768, P-256 ECDH/ECDSA, Ed25519.
* TLS 1.3 server: X25519MLKEM768, SNI, ALPN, tickets with rotation,
  handshake budget.
* kTLS handoff, so splice and zero-copy work on TLS connections.
* `tls` listener (SNI routing, passthrough).
* TLS to upstreams: TLS 1.3 and 1.2 client, X.509 validation,
  RSA/ECDSA/Ed25519 verification, session resumption.
* TLS 1.2 server (ECDHE_ECDSA + AES-GCM) for older clients, over kTLS.
* Known-answer, Wycheproof and differential tests; constant-time checks;
  tlsfuzzer.

Exit: handshakes/s per core at or above OpenSSL-based HAProxy for ECDSA
certificates; kTLS steady state within a few percent of plaintext.

## Phase 4 — HTTP/2 and gRPC

Progress: HPACK is in (src/http/hpack.inc: the dynamic table, Huffman both
ways, a stateless encoder, expansion bounded by the caller's buffer;
tests/h2/hpack_suite.py: RFC 7541 appendix C byte for byte and a
differential run against the hpack package). HTTP/2 towards clients is in
(src/http/h2.inc, `http2 on`): ALPN h2 and prior knowledge, the frames and
their errors, flow control both ways, up to 100 streams each proxied as an
HTTP/1.1 exchange of its own (the design below), malformed requests reset,
rapid reset answered with GOAWAY; tests/h2/run.py on both engines, plain
and TLS. Abuse budgets: rapid reset (200 resets a second), a CONTINUATION
flood (64 frames a block, 16 KiB), frames that ask work and carry nothing
(PRIORITY, SETTINGS, PING, WINDOW_UPDATE, empty DATA: 2000 a second),
pings and settings a client does not read the answers to; each ends in
GOAWAY ENHANCE_YOUR_CALM. tests/h2/fuzz.py sends mutated and random frame
sequences (4000 connections an engine clean; `make fuzz` runs more).
A chunked response's trailers reach the client (after the last chunk for
HTTP/1.1, a trailing HEADERS for HTTP/2), so gRPC's status gets through.
HTTP/2 towards backends is in (src/http/h2u.inc, `protocol h2` in a
pool): connections of their own a server (at most 4, streams up to what
the server allows), the h2.inc connection code in client mode, the
requesting session's upstream side served like an HTTP/2 stream's client
side (its HTTP/1.1 head into HEADERS with :authority and te: trailers,
the body unframed into DATA, the response back as HTTP/1.1, chunk-framed
with its trailers when it has no length); RST_STREAM, GOAWAY and a lost
connection fail the requests they hold. tests/h2/upstream.py on both
engines against an HTTP/2 server and okena itself. okena's own errors to a
gRPC request (content-type application/grpc) are gRPC answers:
Trailers-Only, grpc-status from the HTTP status (502/503 UNAVAILABLE,
504/408 DEADLINE_EXCEEDED, ...); a head with content-length: 0 ends its
HTTP/2 stream itself. ALPN h2 over a pool's TLS is tested okena to
okena (tests/h2/upstream.py, when the tls module is loaded); that found
the upstream TLS client stuck on a server that sends its NewSessionTicket
with its Finished, fixed. h2spec (v2.6.0, fetched pinned into build/,
tests/h2/h2spec.py) passes every case on both engines over TLS (ALPN h2 on
TLS 1.2 too, which its client speaks) and all but the invalid preface by
prior knowledge, which a listener shared with HTTP/1.1 reads as HTTP/1.1.
Against Envoy 1.40.2 (tests/bench/grpc.sh, docs/BENCHMARK.md) okena adds
less latency at p99 for unary calls, server-streamed messages and
bidirectional streams at every rate measured (unary at 5k/s: 48 us
against 150; bidirectional at 20k/s: 47 against 64). Bidirectional
streams: when the client side is an HTTP/2 stream and the pool speaks
HTTP/2, the response is read as soon as the request head is out and the
body goes upstream beside it (http_duplex_pump). Those runs found the
cheap-frame budget cutting gRPC peers off (their BDP pings and window
updates follow every DATA frame: DATA and HEADERS sent earn four now, no
budget towards backends), OUT full of DATA turning a PING into GOAWAY
CALM (512 bytes are kept for control frames), queue checks reading a
clobbered length, and an epoll worker sleeping with deliveries queued.
WebSocket over h2 is in (RFC 8441: SETTINGS_ENABLE_CONNECT_PROTOCOL, an
extended CONNECT with :protocol websocket becomes an HTTP/1.1 upgrade
with okena's own Sec-WebSocket-Key, the backend's 101 the stream's 200;
then the backend's bytes go to the stream by the exchange's loop and the
client's DATA to the backend beside it, with sends of its own, until the
backend closes; tests/h2/websocket.py on both engines). Open: okena's
p99.9 at some rates (wakeups). A request body goes on beside the response
when only the client is HTTP/2 or HTTP/3 and the backend speaks HTTP/1.1
too, sized or chunked (body_size's 413 kept; tests/http/duplex.py). RFC 9218
priorities are in, HTTP/2 and HTTP/3 (the `priority` field, PRIORITY_UPDATE;
tests/http/priority.py). gRPC health checks are in (`health grpc [SERVICE]`:
grpc.health.v1.Health/Check over HTTP/2 by prior knowledge from the
health process, which walks the answer's frames, not its headers: SERVING
passes; another status, Trailers-Only, RST_STREAM or GOAWAY fail, each
logged with its reason; tests/health/run.py). The design: an h2
connection is a session whose streams are sessions of their own, each
running the existing HTTP/1.1 exchange (routing, pools, retries, upstream
TLS, logs, rewrites) with its client side redirected to the connection,
as user-space TLS records redirect it today: h_recv on a stream hands it
the request (from HEADERS, CONTINUATION and DATA), h_send takes its
response and turns it into HEADERS and DATA. Then the connection itself:
the preface, SETTINGS, PING, GOAWAY, RST_STREAM, WINDOW_UPDATE and flow
control both ways, the abuse budgets (rapid reset, CONTINUATION, SETTINGS
and PING floods, empty frames, window-zero stalls); ALPN h2 on TLS
listeners and prior knowledge on plain ones; h2spec and frame fuzzing.
Upstream h2 and gRPC come after.

* h2 downstream and upstream, HPACK, RFC 9218 priorities, flow control.
* Protocol translation h1 ↔ h2 in both directions; WebSocket over h2.
* Upstream multiplexing; gRPC routing, trailers, gRPC health checks,
  gRPC status mapping.
* Abuse limits (rapid reset, CONTINUATION, HPACK bomb, floods).
* h2spec clean; fuzzing of frames and HPACK.

Exit: beats Envoy on added p99 for gRPC unary and streaming. Met
(2026-10-31, docs/BENCHMARK.md): unary, server streaming and
bidirectional streams, every rate measured.

## Phase 5 — HTTP/3 and QUIC

Next after phase 4. QUIC terminates on the same workers: one UDP socket
per worker per listener (SO_REUSEPORT), the connection ID naming the
worker so an eBPF reuseport program steers every packet of a connection
to the worker that holds it; TLS 1.3 from src/tls (the handshake without
records, QUIC's packet protection with the same AES-GCM, ChaCha20 and
header protection); each HTTP/3 request stream a session running the
HTTP/1.1 exchange, as HTTP/2 streams do (src/http/h2.inc), so routing,
pools and everything after them stay one code path.

**Done** (2026-11-05; `http3 on`, off by default). As built, against the plan
below: steering is classic BPF on the reuseport group, not eBPF; 0-RTT goes by
method (GET, HEAD, OPTIONS), not by route; BBR is there but CUBIC stays the
default (`quic_cc bbr`: far better under loss, about 20% slower without). Of
the exit, two measures are accepted as they stand and left open: quiet latency,
ahead open loop but 10 to 40 µs behind at p50 under h2load, unexplained; and
the flood, close to flat (p99 0.5 ms against 0.2) but p99.9 at 2 ms against 0.4.

In: packet protection (RFC
9001, 9369, with the RFC's test vectors), Version Negotiation, the
handshake on a UDP socket per worker (TLS 1.3 in QUIC mode, X25519 and
X25519MLKEM768), the 3x amplification limit, ACK ranges, PTO, CUBIC (RFC 9438)
with packet and time threshold loss detection; request streams as
sessions running the HTTP/1.1 exchange, QPACK with the static and the dynamic table (the client's inserts, our decoder stream),
stream and connection flow control, out-of-order stream data held until
the gap fills, Retry with sealed address tokens (under load or always:
`http3 retry`), GOAWAY on drain, Alt-Svc on HTTP/1.1 and HTTP/2 answers.
Stateless resets with a key the workers share. Key updates (RFC 9001 6)
and NAT rebinding (the client followed to its new address, the path
validated), preferred_address (each path probed both ways, a probe's
answer 3x what came at most), packets steered to the worker their connection ID names
(classic BPF on the reuseport group). Resumption with session tickets,
0-RTT behind `early_data on` (safe methods only), ECN marks and ACK_ECN, compatible version negotiation to v2
(RFC 9368), the loss timer, hq-interop for the interop runner
(tests/interop). tests/h3/run.py drives
it with aioquic and curl (ngtcp2) on both engines, through a relay that
loses a tenth of the datagrams each way. Measured against HAProxy 3.2
and nginx 1.27 (docs/BENCHMARK.md, h2load with HTTP/3 and `okena bench
proto=h3`): ahead on many streams (196k/s against 132k and 95k), on
handshakes (10k/s on two cores, none failing, against about 1.2k) and under
an Initial flood (18k/s kept, p99 0.5 ms; they fall to 2.1k and 4.1k/s). Quiet:
ahead open loop at p50 and p99, 10 to 40 µs behind at p50 under h2load. The
interop runner: 22 of 22 with ngtcp2, neqo, picoquic; only client limits left
on the others. BBR behind `quic_cc bbr`. Open: why the two generators disagree
on quiet latency, the flood's p99.9 (2 ms against 0.4). `okena bench proto=h3`
is in. QUIC-LB IDs in the clear or encrypted
(`quic_server_id`), budgets on rapid reset, probes and ACKs, the header
deadline per stream.

* QUIC v1 (RFC 9000/9001/9002) and v2 (RFC 9369): packets, frames,
  streams and their flow control, ACKs, loss recovery, CUBIC then BBR,
  pacing, PMTU, connection migration; stateless retry and address
  validation tokens under load; 0-RTT off by default, and when on only
  for routes marked idempotent.
* QUIC-LB connection IDs (worker, and instance for a fleet) with eBPF
  steering; GSO/GRO and recvmmsg/sendmmsg batching, ECN.
* QPACK (RFC 9204) with its encoder and decoder streams; HTTP/3 (RFC
  9114) with SETTINGS, GOAWAY, server-initiated cancellation; Alt-Svc
  on HTTP/1.1 and HTTP/2 answers, and HTTPS DNS records documented.
* Abuse limits as in HTTP/2 (stream floods, resets, ACK and crypto
  frame floods, amplification bounded by the 3x rule before validation).
* `okena bench` speaks HTTP/3 too, so the exits are measured open loop.

Exit: the QUIC interop runner clean against the main clients and servers;
handshakes/s per core and added p99 for HTTP/3 at or better than HAProxy
3.x's QUIC (and nginx's) on the same machine; loss and reordering (netem)
do not stall a connection; under a flood of Initial packets retry keeps
the accepted connections' latency flat.
## Phase 6 — Gateway

Done. OIDC login is not built in: `auth forward` hands it to a proxy that does it, such as
oauth2-proxy, as a login flow is a lot of security surface for what that gives. In: `fault abort= delay=`, `cors`, `split`, `mirror`, `hedge`, `policy` and `use`, `cache` in memory with coalescing and stale-while-revalidate, `files` with ranges, validators, precompressed variants and a fallback, `compress gzip`, `early_hints`, `headers preset=`, `okena route`, `redirects`, `hold`, `priority` with an overload manager, `auth api_key`,
`basic`, `mtls` (`client_ca` over TCP), `forward` and `jwt` (a JWK set from a file or a URL), `match` blocks, `limit` (by rate, up to a day), `idempotency`, `allow` and `deny`, GeoIP by country.

* JWT/JWKS (fetched by a process of its own, not the control process: a slow
  provider must not hold up DNS), verified-token cache, API
  keys, Basic, mTLS identity, forward-auth with answer cache.
* Rate limits: GCRA per instance through leases, bounded key table with
  eviction under key floods; quotas.
* CORS, path rewrites, splits, mirroring, hedging, priorities.
* HTTP cache with coalescing and stale-while-revalidate.
* Static files and SPAs (fallback, ranges, ETag), precompressed variants,
  on-the-fly gzip/zstd for text, 103 Early Hints.
* Fault injection per route (`fault delay=`, `fault abort=`).
* Idempotency keys, GeoIP (country), redirect maps, security header
  presets, deploy hold.
* `okena route` dry-run.

Exit: each filter's added latency measured and documented; a route with
auth + limit stays within the latency budget in ARCHITECTURE.md. Met with `busy_poll`
(docs/BENCHMARK.md); without it p99.9 is over, by what a worker's sleep costs.

## Phase 7 — Operations

* Binary upgrade with socket handoff (`okena upgrade`: done); admin API and CLI
  (`okena backend`, `okena reload`: done).
* SRV/file discovery, Docker discovery by labels, Kubernetes EndpointSlices
  (`discover file`, `srv`, `docker`, `kubernetes`: done).
* Shared ticket keys and drain API for fleets (`ticket_keys` followed without a
  reload, `okena drain` and `resume`, GOAWAY on a drain for HTTP/2 and 3: done).
* Alerts (webhook, Telegram, Slack) from the control process (done).
* OTLP tracing; access logs out over OTLP and syslog (RFC 5424, UDP, TCP and
  TLS) besides files, through the logger process (done).
* `okena top`; a read-only dashboard from the admin process (listeners, routes,
  pools and servers with their health, drains and limits), behind the admin
  socket or an address with its own auth (done: `/status`, `/dashboard`,
  `metrics ... token=`; bytes by HTTP listener and passive ejections are not
  counted yet).
* Error pages of one's own (`errors 502 503 504 file=/srv/down.html`, by status
  and by route, also for errors a backend sent: done) and a maintenance mode (done)
  (`okena maintenance on [route]`: a page and a Retry-After, health checks
  and allowed addresses still let in).
* Landlock, privilege drop, systemd socket activation, container image (done:
  Landlock in every process, `user`, socket activation and the notify protocol
  with contrib/systemd units, a `scratch` image as uid 65532 with its seccomp
  profile).

Exit: a week-long soak with reloads and upgrades every minute under load
loses no request; `make chaos` passes with every dependency (DNS,
discovery, JWKS, control process, logger, disk) failed in turn (`make chaos`
passes for all of them, with workers, backends and ports too; `make soak`
runs the soak for as long as asked, and passes on both engines with a
reload every 5 s and an upgrade every 15 s; the week-long run is to be done
on a machine that can spare it).

## Phase 8 — Edge and CDN

* Disk cache tier: append-only segments, lock-free shared index, S3-FIFO,
  sendfile to the socket. (Done: `cache_disk`, with segments, a lock-free
  index shared by all workers and processes, pins, and a store that
  outlives reloads, upgrades and restarts; zero copy from the page cache to
  the socket, splice with io_uring and sendfile with epoll, kTLS too;
  S3-FIFO, kept by a process of its own off the request path.)
* Cache keys, `Vary` normalisation, slicing, `stale-if-error`, purge by
  URL/prefix/tag with fleet fan-out, `Cache-Status`. (Done: keys with
  `query=` and `host=off`, Accept-Encoding normalised, `stale-if-error`
  from the route and the origin, `Cache-Status` on every answer; purge by
  URL, prefix and tag, kept in the store, over the admin socket and HTTP,
  fanned out to `fleet`; ranges answered from the cache, and `slice=` for
  large objects.)
* Shield tier, signed URLs, CDN provider ranges, authenticated origin
  pulls, health-driven BGP announcement (through BIRD). (Done: signed
  URLs, with prefix, client address and key rotation, and `okena sign`;
  Cloudflare's ranges by name in `trusted_proxies` and `allow`, and
  `file:PATH` lists; authenticated origin pulls, a pool's client
  certificate over TLS 1.3; the shield tier, `key=url` and `cdn_loop`;
  health-driven anycast through BIRD's control socket; VRRP v3.)
* A floating address for a pair of instances without BGP: VRRP v3 (RFC 9568),
  with health deciding who holds it and gratuitous ARP / unsolicited NA on a
  change, as keepalived beside HAProxy does it. (Done: IPv4 with
  gratuitous ARP, IPv6 to ff02::12 from the link-local address with an
  unsolicited Neighbor Advertisement.)

Exit: hit path serves from page cache at line rate with zero copies;
origin load stays flat during a purge-and-refill storm. (Done, on one host
over loopback: 80-100 Gbit/s from the page cache on two cores, 0.15-0.22
CPU s/GiB, a millisecond of it in user space; during a purge every 50 ms the
origin sees at most one fetch per object and worker after each, at 4 clients
and at 128 alike. BENCHMARK.md has both, and the three defects they found. Line
rate on a NIC is inferred, as the two-host lab is not in place.)

## Phase 9 — Breadth

* Automatic HTTPS, as Caddy does it: `tls auto` (or a listener on :443 with host
  names and no certificate) and okena does the rest. ACME (RFC 8555) in a process
  of its own, the only one that talks to a CA and writes keys, out of the
  workers' seccomp and Landlock: HTTP-01 answered by the :80 listener,
  TLS-ALPN-01 by the :443 one (no port 80 needed), DNS-01 through a provider
  (Cloudflare, Route 53, RFC 2136) for wildcards. Let's Encrypt by default,
  ZeroSSL and any ACME CA (an internal step-ca) as fallbacks when one fails or
  rate-limits; External Account Binding. ECDSA P-256 keys, renewal at two
  thirds of the lifetime with jitter, and earlier when ARI (RFC 9773) says so;
  backoff that respects the CA's limits, and the staging CA first when a name
  has failed. Certificates reach the workers as a reload of keys only, with no
  connection dropped; until a name has one it is served a short-lived
  self-signed certificate, never a refused handshake. OCSP stapling, with the
  staple refreshed before it ends and a revoked certificate replaced at once.
  Plain http redirected to https for those names (`redirect off` to keep it).
  On-demand certificates for names not in the file, behind a check (`ask` URL
  or an allow list) so a stranger's name cannot make okena ask for one. Storage
  in a directory (0700, keys 0600) that a fleet can share, with a lock so one
  instance orders and the others take its result; `okena certs` lists them with
  their expiry and what was last tried. A local CA for development names
  (`localhost`, `*.test`), trusted with one command. Metrics and alerts for
  certificates near their end.
  Built so far: `okena { acme DIR ca=URL }` and `tls { acme NAME... }`: the
  okena-acme process (account key, JWS ES256, orders, HTTP-01 answered by any
  http listener's workers or TLS-ALPN-01 by their TLS 1.3 handshake or DNS-01
  through Cloudflare's API, RFC 2136 (TSIG) or Route 53 (SigV4), wildcards
  included, CSR, the chain), a self-signed certificate until then,
  files renamed into DIR, a reload of its own, renewal at two thirds, backoff
  from a minute to six hours; `okena cert` for keys, CSRs and self-signed ones.
  A fallback CA, asked at once when the first fails; external account binding
  (EAB) for either. ARI (RFC 9773): the CA's renewal window followed, the
  order naming the certificate it replaces. OCSP stapling (TLS 1.3 and 1.2),
  for every certificate with a responder, ACME's or not: issuer- or
  delegate-signed answers only, refreshed halfway to nextUpdate; an ACME
  certificate the CA says is revoked renewed at once.
  On-demand certificates (`on_demand` patterns, `ask=`, `max=`): the handshake
  parked until the acme process has one, then served from a shared store.
  `okena certs`. A fleet sharing DIR (`shared=on`): a lock per certificate
  (link(2), stale ones moved aside), HTTP-01 challenges shared through
  DIR/NAME/http-01, the others taking the certificate from disk.
  The local CA: `tls { local NAME... }`, `okena { local_ca DIR }`, made at the
  first start, leaves of 7 days signed at each compile (AKI, IP SANs), renewed
  by a reload of its own; `okena trust [remove]` for the system's store.
  `tls { auto }`: the host blocks' names, Let's Encrypt and /var/lib/okena/acme
  by default; plain http redirected (308) to https for every name from the CA,
  `redirect off` to keep it. Renewal with jitter (up to 1/20 of the life
  earlier); after a failure the staging CA first (`staging=`, Let's Encrypt's
  by default for it), across restarts. `okena_tls_certificate_not_after_seconds`
  on /metrics and `alerts { on certificate }` (under 14 days left, told daily).
  Exit: a fresh install with `tls auto` serves a valid certificate within a
  minute; a CA down, rate-limited or answering wrongly never takes a served
  certificate away; `make chaos` with the CA failed in turn passes. (`make
  chaos` now fails the CA in turn, rate-limited, down and answering garbage, a
  renewal asked each time, with TLS clients verifying throughout: passes. The
  minute is met against the test CA, `tests/gateway/acmeauto.py`, in seconds;
  against Let's Encrypt itself it is still to be measured on a public host.)
* TLS 1.2, RSA certificates (signing), client-certificate auth at scale.
  Done: the 1.2 server reads the ClientHello in full and negotiates: ECDHE
  with ECDSA or RSA, AES-128-GCM, ChaCha20-Poly1305 (RFC 7905) or AES-256-GCM
  with SHA-384 (kTLS for all), x25519 or secp256r1, rsa_pss_rsae_sha256 or rsa_pkcs1_sha256, the
  extended master secret (RFC 7627), renegotiation_info only when offered, a
  handshake_failure alert when nothing is in common. Without kTLS its
  records are sealed and opened in user space (both suites), as 1.3's; a
  dual-certificate name picks by the client's 1.2 suites. Session tickets
  (RFC 5077) under the 1.3 ticket keys: abbreviated handshakes, counted as
  resumed. A close_notify when okena closes after an answer (1.2 and 1.3,
  records here or on kTLS: an alert record through sendmsg). Client
  certificates: every CA in `client_ca`'s file (found by the chain's issuer
  name), `crl=` lists (signed by one of them, serials in a hash table, a
  stale list failing shut). mTLS resumption: the ticket after the client's
  flight, with its identity and the listener's CAs; TLS 1.2 client
  certificates (CertificateRequest, ECDSA / RSA-PSS / PKCS #1 verify, the
  same chain checks), 1.2 tickets with the identity too. TLS 1.3
  TLS_AES_256_GCM_SHA384 (tests/tls/aes256.py): the key schedule, Finished,
  CertificateVerify and HRR's message_hash on SHA-384, its records here or on
  kTLS; taken only when the client offers neither AES-128 nor ChaCha20, and
  not resumed (tickets and binders stay SHA-256), nor with client
  certificates, ECH or QUIC.
* FastCGI to PHP-FPM and others (`php` on a route: index files, the script
  path checked against the root, try-files), as nginx and Caddy do it.
  Done: `protocol fastcgi` (records under h_send/h_recv on the upstream side,
  the answer read back as HTTP/1.1 chunks, the connection kept), `php DIR
  [index=]` (script, PATH_INFO, directory index, static files as `files`, the
  front controller). Chunked request bodies too (spooled: phase 14, item 18).
* (Done: `route ~REGEX`, `match ...=~REGEX`, `rewrite path ~REGEX -> /x/$1`, a
  Pike VM over a compiled program, checked against Python's re at random;
  `okena regex`.) Regular expressions in routes, `match` and `rewrite`, compiled to an
  automaton that runs in linear time (no backtracking, so no ReDoS), with
  captures for the rewrite.
* (Done: gRPC-Web, binary and text (base64, streamed both ways) modes, to HTTP/2
  pools: content-types turned, trailers as a trailer frame over HTTP/1.1, 2 and 3.
  Transcoding to JSON as an addon: addons/grpcjson, phase 14.)
  gRPC-Web for browsers, and gRPC to JSON transcoding from the service's
  descriptors.
* (Done: Brotli on the fly, `compress br gzip`: a meta-block a piece with its own
  Huffman codes, flushed to a byte, stored when it does not shrink.) Brotli on the fly.
* (Done: `discover consul`, the agent's health API: passing instances, weights,
  dc=, tag=, the ACL token from a file. `gateway kubernetes`: Gateways and
  HTTPRoutes written as okena's configuration and reloaded; `include` and
  `respond`, `{host}` on the way; status written back (class, Gateways and
  listeners, routes' parents); GRPCRoute, ReferenceGrant, regular expression
  paths and headers, TLSRoute (passthrough), TCPRoute and UDPRoute.) Consul discovery, Kubernetes Gateway API.
* (Done: certificate compression, RFC 8879, brotli and zlib, kept per worker;
  Encrypted Client Hello, 0xfe0d: HPKE X25519/HKDF-SHA256/AES-128-GCM, inner
  hello rebuilt with ech_outer_extensions, accept confirmation, retry_configs,
  `okena ech new|print`, and after a HelloRetryRequest.) Certificate
  compression, Encrypted Client Hello.
* AVX-512 paths where they pay. (Deferred, 2026-11-11: the development machine
  is Zen 3, without AVX-512, and QEMU's TCG does not run it, so neither the
  code nor its gain can be checked here. Picked up with Intel's SDE for
  correctness and AVX-512 hardware for the measurement.)

## Phase 11 — Proof at scale: benchmarks, performance, no needless limits

Every phase so far met its own exit against one reference. This one measures
okena as a whole against the best of each field, makes it faster where it
loses, removes every limit that exists only because it was simpler, and shows,
with numbers and not claims, how far it goes: from one core to a fleet that
carries a large CDN's traffic. Nothing is added here that is not measured, and
nothing measured is left worse than before.

**First, the two documents everything rests on.** Before any measurement,
[EDGE_CASES.md](EDGE_CASES.md) and [ARCHITECTURE.md](ARCHITECTURE.md) are
read again against the code as it is and against what the best proxies have
learned since they were written. For the edge cases: is each one handled the
best way and not only a way (the RFC's behaviour, what HAProxy, nginx and
Envoy do, and why okena differs where it does), does every line have a test
that would fail without its handling, and what is missing: the smuggling,
desync, protocol-confusion, resource-exhaustion and timing cases published
since, each protocol okena gained after the list was made (HTTP/2, HTTP/3,
QUIC, `udp`, discovery, the admin API), and the cases only a fleet meets. For
the architecture: does each decision still hold with what was built and
measured (processes, engines, the shared tables, where state lives, how a
worker is confined), is there a better structure now that the whole is
known, and is what the document says what the code does. Both come out of it
corrected and complete, and the rest of the phase measures against them.

**The bench lab.** A reproducible setup, in the repository: two to four hosts
(and one-host netns topologies for CI), cores pinned, IRQs and RSS queues
placed, CPU frequency fixed, SMT noted, kernel and NIC firmware recorded. Open
loop throughout (`okena bench`, wrk2-style corrected latency, and h2load,
k6 or Gatling where a second generator settles a doubt), p50 to p99.99 and
the maximum, and every run kept with its raw histograms, so that a regression
in any later commit is seen by CI against the last release.

**Against whom.** On the same hardware and with each one tuned by its own
documentation, not left at defaults:

* L4 TCP and UDP: HAProxy, nginx stream, Envoy, IPVS, Katran (XDP).
* HTTP/1.1 and HTTP/2, plain and TLS: HAProxy, nginx, Envoy, Caddy, Traefik,
  Pingora; gRPC: Envoy, HAProxy.
* HTTP/3: nginx, Caddy, HAProxy, Envoy where each supports it.
* Gateway features (auth, JWT, rate limits, cache, compression): Envoy, Kong,
  APISIX, nginx; static files: nginx.
* DNS load balancing: dnsdist; game-style UDP: a tuned HAProxy/nginx stream
  setup and a bare C relay as the floor.

**What is measured.** Requests and packets per second per core and per host;
latency at fixed loads from 10% to past saturation, and how it degrades past
it (it must degrade, not collapse); connections per second and TLS handshakes
per second (full and resumed, P-256, Ed25519, X25519MLKEM768); idle connection
cost (memory per connection at 1M and 10M); reload, upgrade and drain under
load (requests lost: none); behaviour under abuse (slowloris, rapid reset,
floods) while measuring the legitimate traffic's latency; tail under noisy
neighbours and CPU quota in containers.

**Performance work.** Profiles (perf, eBPF off-CPU and wake-up tracing, TSC
counters in the hot paths) decide, not guesses. Already known to look at: the
worker wake-up that makes the p99.9 tail (adaptive busy polling instead of
all or nothing, NAPI busy poll, `SO_PREFER_BUSY_POLL`); batching of sends and
receives on every path; zero-copy (`SEND_ZC`, splice, sockmap, kTLS with
`sendfile`) chosen per size by measurement; GSO/GRO for UDP and QUIC; cache
lines shared between cores (none on the hot path, proven by perf c2c);
branch layout and AVX-512 where it pays; the cost of each gateway feature per
request, so that a route pays only for what it uses.

**Memory.** Every structure accounted for and exported (`okena_memory_bytes`
by kind): pools that grow and shrink with the load and give pages back
(`MADV_FREE`) when it falls, never on the request path; bounded everything,
with a clear behaviour when a bound is reached (shed, queue or refuse, never
crash or swap); huge pages for the big tables where they help the TLB;
NUMA-local allocation per worker; a steady state that does not grow over a
week of churn (checked by the soak). Memory must never be the reason a
request waits.

**Limits that need not be.** Each fixed limit in the code is listed (servers,
pools, listeners, routes, flows, header sizes, queue lengths, discovered
servers, ...) and either removed (sized from the configuration, or growing),
or kept with the reason written next to it and a number high enough that no
real deployment meets it. A configuration that grows tenfold must work without
a rebuild.

  *First block (2026-11-12).* The plan's tables: 1024 listener addresses (was
  64), 4096 pools (512), 16384 servers (1024), 65536 route paths and host
  names (1024 each), 65536 header operations (4096), 16384 trusted_proxies
  ranges (1024). They are address space, reserved and untouched: a reload
  copies and clears only the entries in use (a watermark covers what a failed
  compile left), the route and host tables are sized from what goes in them,
  a worker publishes only the listeners and servers there are, and the
  zero-initialised state is on 4 KiB pages (`MADV_NOHUGEPAGE` before anything
  is written: with THP on `always` a sparse touch made 2 MiB resident; a
  three-line configuration went from 19 MB to 3 MB). Every lookup of the
  checker and the compiler that walked the tree (a route's path or a host
  name seen before, a pool by name, which pools are used, a listener's
  `header` lines for each of its routes) goes through one index sized from
  the tree and given back to the kernel before the workers fork: `okena
  check` of 300 listeners, 2000 pools, 10000 servers, 40000 routes and 20000
  host names went from 15.5 s to 0.1 s of CPU, and the whole runs in about
  40 MiB (tests/httpproxy/scale.py). Two limits that broke silently are gone:
  a socket id held a listener in 8 bits (a 257th listener accepted nothing),
  and io_uring had 2048 address-taking accepts for the whole worker (past 256
  listeners, the last ones got none). The same suite found a reload losing
  requests on io_uring with hundreds of listeners (EDGE_CASES, reload). Still
  fixed and to be gone through: regexes (256), servers a discovery source may
  have (256), requests waiting for a pool in a worker (1024), request headers
  (100), and the smaller tables of the gateway features.

  *Second block (2026-11-12).* The gateway's per-route tables follow the
  routes: rate limits and cors 65536, splits, auth, caches and ACLs 16384,
  files, redirects, idempotency, signed_urls and claims 4096, JWK keys and
  JWKS sets 1024, match variants 65536 and their conditions 262144, error
  pages 16384, countries in an allow or deny 256 (all). TLS blocks 4096 (was
  64), with 64 MiB of chains and 131072 SNI names; regexes 16384 (256).
  Discovery: 4096 servers a source (256), 256 sources (32), and a file of
  16 MiB (64 KiB: a few thousand lines did not fit; an API's answer already
  had 4 MiB, a Service of 3000 pods in 30 slices is ~450 KB, checked in
  tests/gateway/kube.py); servers by DNS name 4096 (64). Workers 1024
  (256: hosts with more threads exist). Each table is saved, restored and
  cleared only as far as it is used, the large others cleared by giving
  pages back. `okena upgrade` passed each listener's sockets in one message,
  past the kernel's 253 descriptors a message from 254 workers on: it failed
  (checked with the old binary at 255); they go in messages of 240 now
  (tests/gateway/upgrade.py with 260 workers). Kept, with their reason: 100
  request headers (Envoy's default; a count, besides the size limit, that a
  flood of tiny headers cannot pass), the protocol bounds (an HPACK table
  4096, a TLS record 16 KiB, a ClientHello 16 KiB), 512 idle connections a
  server in a worker (`connect max=` sets it), 1024 requests waiting for a
  pool in a worker (each a slot of a ring sized up front; past it, 503).

  *Third block (2026-11-12).* The state above was the executable's bss, ~600
  MiB the kernel accounts at exec: on a host with less RAM and swap than that
  okena would not have started. It is now a mapping of its own, made by the
  first instructions at a fixed address, no-reserve; the shared tables are
  no-reserve too. Servers 65536. A discovery source without `max=` reserved
  64 slots whether it used them or not, and was cut there silently: its room
  now follows what it has (twice, at each reload; a source past it asks for a
  reload, tests/gateway/discover.py). The Gateway API controller's tables
  went from 1024 routes, 512 pools, 256 listeners, 64 gateways and 120
  regexes to 16384, 4096, 4096, 1024 and 4096, its lists from 16 to 256 MiB:
  3000 HTTPRoutes over 600 Services are served in 2 s (tests/gateway/
  gwscale.py), 10000 over 2000 in 7 s. A table past its limit is named in
  the error, with its number.

**A review of everything.** Each subsystem read again with the measurements in
hand: is this the fastest correct way, does it do work it need not, does it
take a lock, a syscall or a copy it could avoid, does its worst case have a
bound. Findings fixed, and the ones not fixed written down with why.

**How far it scales.** The question, answered with measurements and a model:
what it takes to carry millions of requests per second, and a traffic of the
order of Cloudflare's (tens of millions of HTTP requests per second, and DNS
at the same order), and where okena would stop first. Per core, per host
(cores, NIC queues, memory bandwidth), and across a fleet (ECMP or anycast in
front, QUIC-LB connection IDs, shared ticket keys, fleet-wide rate limits,
cache shield): what grows linearly, what does not, and what is changed so that
it does. The same for the extremes of latency: DNS (answers in microseconds,
millions of queries per second per host, behind `udp` or in front of an
authoritative server) and online games (UDP flows whose jitter matters more
than their mean, measured as a distribution per flow, with busy polling and
core isolation).

**What runs the largest edges, replaced.** The aim is not to be fast in a lab
but to be able to take the place of what carries the world's traffic today:
Cloudflare's (Pingora for HTTP, Unimog for L4, its DNS), AWS's (ELB/ALB/NLB,
Hyperplane, CloudFront, Route 53), Google's (Maglev, the GFE), Meta's (Katran,
Proxygen), Fastly's and Akamai's edges. For each, what it does that okena must
do too, as well or better, written down and checked off:

* Many tenants on one fleet: millions of host names and certificates loaded
  and changed without a reload that costs anything (configuration as data,
  pushed by API and applied per tenant), each tenant isolated in its limits,
  its memory and its share of CPU, so that one tenant's surge or attack never
  touches another's latency.
* Global anycast: the same addresses everywhere, BGP announced by health
  (phase 8), consistent hashing that survives a site joining or leaving,
  QUIC and TCP connections that keep their backend when the path moves.
* Attack traffic as a normal load: millions of packets per second of SYN, UDP
  and HTTP floods absorbed at the edge (XDP pre-filter, SYN cookies, per-source
  and per-tenant budgets, challenge responses) while real users keep their
  latency; layer 7 attacks told apart by behaviour, not only by rate.
* Change without fear: upgrades, reloads and configuration pushes to a whole
  fleet in stages, with automatic rollback when error rates or latency move;
  no global outage from one bad push.
* Observability at that size: metrics, logs and traces sampled and aggregated
  so that seeing the traffic never costs what serving it does.
* DNS at the scale of a public resolver and of an authoritative service: rate
  limiting, response rate limiting, DNSSEC passing through untouched, and
  answers in microseconds.

**A real case to prove it on: an online game.** okena is a balancer, not a
matchmaker, and the point is to show that in the busiest kind of game service it
helps everywhere it sits and never stands in the way. A competitive shooter's
platform, end to end:

* The lobby and matchmaking: millions of players at once searching for a
  match or browsing servers, over HTTPS, gRPC and WebSocket. okena in front of
  the matchmakers sends each player to the nearest region (GeoIP, latency to
  each region measured by the health checks, not guessed), keeps a player's
  session on its matchmaker (`sticky`, `maglev`), absorbs the surge when a
  season starts (queues with `max=`, rate limits per player, cache for the
  server list), and shows which servers are up and how loaded through its
  metrics and admin API. Measured: requests per second per host, p99 at the
  peak, and that no matchmaker is overloaded while another is idle.
* The match itself: once placed, a player's UDP traffic goes to one game
  server and stays there for the whole match. With okena in that path (to
  hide the servers' addresses and take attacks, as a game-oriented DDoS
  service does), a flow never moves while its server is up: not on a reload,
  an upgrade, a change in the number of workers, nor on another site taking
  over the address (flows keyed so that any okena sends them to the same
  server). What it adds is measured per flow as a distribution, mean and
  jitter (p99 minus p50) at 64 to 1200 bytes and 20 to 128 packets a second
  per player, with busy polling and isolated cores: the target is tens of
  microseconds added, and jitter no larger than the network's own. A player
  whose server dies is not silently moved to one that knows nothing of the
  match: the flow ends and the game's own reconnect decides.
* Where okena should not be: the case where players connect straight to the
  game server's address is said plainly, with what okena still does around it
  (the lobby, the server list, attack filtering in front of the servers' own
  addresses with `xdp`).

The exit for this case: a simulated platform of millions of players (the
lobby load and the match traffic generated together) runs through okena with
no player moved off a match, no p99 latency target missed, and nothing in
okena that the game's design would have to work around.

Each of these is shown on the lab first and in the model of a fleet next:
how many hosts, of which kind, carry a given share of a global load, and that
the cost per request falls, not rises, as the fleet grows.

Exit: published results, reproducible from the repository, in which okena
equals or beats the best compared on latency (p50, p99, p99.9) in every
category above, and on throughput per core in all but those where a
kernel-only path (IPVS, Katran) is the reference, where it comes within 10%
with `xdp`; memory per idle connection at or under the best; no fixed limit
that a real deployment can reach; a written, measured path to a fleet that
carries tens of millions of requests per second; and, for each of the large
edges named above, the list of what it does with okena's answer to each item,
measured, so that the claim that okena can replace it stands on numbers.

## Phase 12 — Kernel fast paths (was phase 10)

Moved after the others on 2026-11-11 (loading eBPF needs privileges the
development machine does not give: no unprivileged BPF, no root; and its exit
is measured on NICs that are not here), then made phase 12, next after phase
11, on 2026-11-12. Phase 11's comparisons with IPVS and Katran, and its XDP
pre-filter, wait for this.

* `xdp` listener: Maglev in eBPF, IPIP/GUE encapsulation, DSR,
  connection tracking table, backend health from user space. Done
  2026-11-12: IPv4 and IPv6 VIPs and reals in any mix, IP in IP or GUE,
  ICMP (echo, errors carried to the flow's real, too big answered), the
  next hop kept per CPU, a bound on new flows remembered.
* XDP pre-filter for the other engines: drop lists, per-source SYN rate.
  Done 2026-11-12 (`drop`, `syn_rate`; tests/xdp/filter.sh).
* zcrx zero-copy receive on supported NICs; NIC TLS offload.

Exit: packets/s per core comparable to Katran. Measured 2026-11-12
(docs/BENCHMARK.md, tests/bench/xdp.sh, veth and pktgen): okena 2.57 M a
core against Katran's 2.20 M for flows in the table, 1.98 M against 1.60 M
for new flows. On a NIC: not yet (none here).

## Phase 13 — Addons

* Shared-memory addon protocol, supervision, deadlines, circuit breakers.
  Done 2026-11-13 for the request_headers phase (docs/ADDONS.md,
  tests/gateway/addon.py): continue with the head changed, or answer
  directly; on_error, concurrency, per-worker breaker; restarts with backoff;
  a reload keeps an unchanged addon's process. Python SDK (sdk/python).
* Phases: request_body (the body read first, up to 16 KiB, in the call) and
  an addon choosing the pool, 2026-11-13: the WAF judges form and JSON
  bodies, plugins get proxy_on_request_body, ext_authz with_request_body and
  ext_proc's body phase.
* Phases: response_headers (the response's fields changed, or the response
  replaced), response_body (counted bodies up to 16 KiB), log (never waited
  for); a stream key shared by one request's calls. 2026-11-13.
* Bodies past the session buffers (2026-11-13): up to `body` (16 MiB) in
  worker body buffers, given on to the backend or the client from there;
  chunked ones up to their last chunk; 100 Continue sent for the addon; an
  addon replacing either body (wasm proxy_set_buffer_bytes, ext_proc
  body_mutation). Routes without addons measured unchanged.
* SDKs: Python, C, Go, Rust (sdk/), each tested against okena in
  tests/gateway/addon.py. Done 2026-11-13.
* Reference WAF: addons/coraza, Coraza 3.8 with CRS 4.25 built in, blocking or
  detection only (tests/gateway/waf.py). Done 2026-11-13; request bodies wait
  for the request_body phase.
* proxy-wasm: addons/wasm (wasm-okena) on wazero, ABI 0.2.1 and 0.1.0's
  names; headers, properties, local answers, HTTP callouts, shared data,
  ticks; plugins on the Go and Rust SDKs tested (tests/gateway/wasm.py).
  Done 2026-11-13 for request headers.
* ext_authz / ext_proc: addons/envoyext (ext-okena), the gRPC APIs as Envoy
  speaks them; OK with header and query changes, denials, header mutations,
  immediate responses (tests/gateway/envoyext.py). Done 2026-11-13 for
  request headers.
* SDKs (C, Rust, Go, Python); a reference WAF addon on Coraza.
* proxy-wasm plugins (the ABI Envoy, nginx and Traefik run), in a process of
  their own like the other addons.
* `ext_authz` / `ext_proc` adapter.

Exit: an addon that answers immediately adds under 5 us at p99; a crashing
or hanging addon never affects routes that do not use it. Measured
2026-11-13 (docs/BENCHMARK.md, tests/bench/addon.sh): with `poll 2ms`, p99
+3.1 us at 5,000/s and +1.0 us at 20,000/s, the call's round trip p99 at
most 2 us; tests/gateway/addon.py has a hanging and a crashing addon beside
routes that never wait for them.

## Phase 14 — Essentials

What proxies of this kind are commonly expected to do and okena did not
(an audit on 2026-11-14). Each item ships with tests on both engines and,
where it touches the request path, a benchmark showing routes that do not
use it unchanged.

Status 2026-11-16: all twenty items in, TLS origination from `tcp`
listeners and ES384 included. Still open: the smaller "Left:" notes under
the items.

1. PROXY protocol v1/v2 accepted on `tcp` and `http` listeners
   (`proxy_protocol accept [FROM...]`); the client becomes the PROXY
   header's source for logs, limits, `allow`/`deny`, `per_source` and
   `X-Forwarded-For`. **Done 2026-11-14** (src/l4/ppin.inc,
   tests/peer/accept.py): a peek and an exact take right after accept (two
   system calls, no ring wait, TCP_DEFER_ACCEPT on tcp listeners where every
   peer sends one), the ring or epoll only for a header in pieces. TLVs:
   **done 2026-11-16** (src/l4/pptlv.inc, tests/peer/tlv.py): authority,
   unique ID, ALPN, SSL version, AWS VPC endpoint, Azure LinkID, GCP PSC as
   ${proxy.NAME}, `match proxy.NAME`, and a "proxy" object in http and tcp
   logs; inherited by HTTP/2 streams; non-printable text TLVs dropped.
2. The `Host` (and `:authority`) sent to a pool: `host NAME` in a pool.
   **Done 2026-11-14** (tests/gateway/hostrw.py): the client's Host in
   X-Forwarded-Host, also the TLS name (SNI, verification) and the health
   check's Host by default; written while the head is copied, so routes
   without it pay one compare per request.
3. Upstream TLS: `trust` takes a bundle (every anchor), `trust system`
   for the system's roots, `verify off` for a private backend; TLS
   origination from `tcp` listeners. Trust: **done 2026-11-14**
   (src/tls/upanchors.inc, tests/tls/uptrust.py): anchors in the plan,
   picked by the issuer's name hash as client_ca does. Origination:
   **done 2026-11-16** (uptls.inc, tests/l4/uptls.py): a tcp session runs
   the client handshake on the http machinery (SF_TLS_HS, as its own TLS
   does), after a PROXY header, then the relay over kTLS; control records
   (NewSessionTicket) on the kTLS upstream taken and dropped by the relay.
4. `allow`/`deny` and `access_log` on `tcp` and `udp` listeners (one
   line per connection or flow: bytes both ways, duration, upstream). allow/deny: **done 2026-11-14** (tests/l4/acl.py): checked in
   peer_admit (after a PROXY header) and once per UDP flow; refusals by
   reason in okena_listener_refused_total (denied, proxy_protocol). Access logs: **done 2026-11-14** (src/l4/l4log.inc, tests/l4/alog.py):
   a side table of clock and counts only when a listener logs, one byte
   compared per relay read otherwise.
5. Sub-second timeouts everywhere (`timeout try=200ms total=1500ms`). **Done 2026-11-14** (tests/gateway/subsec.py): phase clocks in
   milliseconds (g_now_ms, read once a loop turn on both engines), a
   clock that is not whole seconds bounds the engine's wait; whole seconds
   stay on the tick. Found on the way: a tcp listener's PROXY header was
   never timed without tls (ph_expire skipped it).
6. JWT authorization: `require CLAIM VALUE[,VALUE]` (scope lists,
   arrays, roles); RS384, RS512, ES384, PS384, PS512. require: **done
   2026-11-14** (tests/gateway/jwtreq.py): 403, decided once and kept with
   the verified token; dotted paths, arrays, scope words. RS384/512, PS384/512:
   **done 2026-11-14**: rsa.inc's PKCS #1 and PSS verification take the hash
   (g_rsa_hlen, SHA-256 by default for TLS), checked against Wycheproof's
   SHA-384 and SHA-512 vectors (2048 to 4096 bits). ES384: **done
   2026-11-16** (src/crypto/p384.inc): verification only, six limbs, a
   generic Montgomery multiply, Jacobian points, Shamir's trick (public
   data: no need for constant time); KAT against the library (valid, the
   other s, tampered, wrong key, out of range, off curve).
7. Health checks: `http` with `body=` and headers; `tcp send=/expect=`
   (Redis `role:master`, a PostgreSQL primary, MySQL); `udp` (a DNS
   query); an agent check. **Done 2026-11-14** (tests/health/match.py), but
   the agent check (HAProxy's own protocol) is left out: `match=` on the
   answer (an HTTP body, a TCP stream, a datagram), `send=` for tcp and udp,
   matches across reads with a carry of 255 bytes a server; config strings
   gained \r and \xHH.
8. `limits { body_size }` per route and host. **Done 2026-11-14** (tests/gateway/bodysize.py):
   `body_size SIZE|off` on a route or host block, judged once the route is
   known and still before a byte of the body (100 Continue included).
9. `Location`, `Content-Location` and `Set-Cookie` (domain, path)
   rewritten back from the backend (`response rewrite location`). **Done
   2026-11-14** (src/http/resprw.inc, tests/gateway/resprw.py): auto (the
   backend's authority, the route's rewrite path undone, http:// behind
   TLS) and FROM -> TO; cookie_domain, cookie_path; only routes with lines
   pay for it.
10. Observability: metrics per route/host and per server (latency,
    status classes), counters of 401/403/429 by cause; access log fields
    (user agent, referer, TLS version, upstream time, bytes in), a
    chosen field list, per-route off and sampling. Metrics: **done 2026-11-14**
    (tests/admin/obs.py): per server by class and time, per `metrics NAME`
    route with a histogram, refusals by reason; counted where the exchange
    ends (a multiply and a few increments). Log fields and per-route
    `log off` / `log sample=`: **done 2026-11-14** (src/core/alx.inc,
    tests/gateway/alogx.py), a side table only when an http listener logs.
    Left out: a chosen field list (the lines are JSON: consumers pick).
11. Kubernetes `Ingress` (networking.k8s.io/v1) beside the Gateway API,
    and a Helm chart. **Done 2026-11-14** (src/core/ingress.inc,
    tests/gateway/ingress.py; contrib/helm/okena, tests/config/helm.py runs
    when helm is at build/helm/helm): Ingresses become made-up Gateways and
    HTTPRoutes read by gwgen.inc's own code. Status and annotations: **done
    2026-11-16** (src/core/ingann.inc, gwstatus.inc): loadBalancer.ingress
    and Gateways' status.addresses from `address=` or `publish_service=`;
    nginx's rewrite-target (with groups), use-regex, ssl-redirect (on by
    default, as nginx), force-ssl-redirect, backend-protocol, permanent and
    temporal redirects, app-root, allow/deny lists, proxy-body-size, CORS,
    timeouts, limit-rps/rpm, cookie affinity. Not taken: snippets (canary
    annotations and auth-url: taken since, phase 15).
12. Rate limits shared across a fleet; `RateLimit-*` response headers. **Done
    2026-11-14** (src/gw/fleetlim.inc, tests/gateway/fleetlim.py,
    tests/gateway/ratehdr.py): `limit ... headers=on`; `fleet_limits` and
    `limit ... fleet=on`, a ring a worker written once a batch, okena-fleet
    sending sealed sums every interval and taking the others' from its
    buckets.
13. Bandwidth limits per connection (`limit_rate`) on http and tcp. **Done
    2026-11-16** (src/http/pace.inc, tests/gateway/pace.py,
    tests/l4/rate.py): `limit_rate RATE [after=SIZE]` on a route (proxied,
    files, cache, HTTP/2 streams) and `limit_rate RATE [upload=RATE]
    [after=SIZE]` on a tcp listener, on a 1 ms timing wheel; paced tcp
    directions read at most 1/16 s of bytes and skip bulk.inc's loop.
14. zstd compression on the fly. **Done 2026-11-16** (src/gw/zstd.inc,
    tests/gateway/zstd.py): `compress zstd br gzip`, in the order preferred.
    A block a piece: Huffman literals in four streams (weights direct or
    FSE-compressed), sequences with repeat offsets and FSE tables of their
    own (predefined under 64 sequences, RLE for one code); beats okena's br
    and gzip in ratio and speed. Also fixed on the way: compressed answers
    over HTTP/2 and 3 kept the backend's Content-Length.
15. Admin API to add and change routes at runtime. **Done 2026-11-16**
    (src/admin/routes.inc, tests/admin/routes.py): `routes FILE` in an
    http listener or a host, read after the line (an include that may be
    missing, kept out of last_good's copy); `okena routes NAME put|delete`
    writes FILE atomically under a lock, compiles the whole configuration
    in a child (its errors printed), reloads through the admin socket, and
    puts FILE back when either fails. Done in the CLI, as its user, not in
    the admin process: what reaches the metrics address cannot change
    routes. HTTP API: **done 2026-11-16** (src/admin/rtapi.inc,
    tests/admin/routesapi.py): `okena routes-api unix:/PATH|loopback:PORT
    token=FILE`, a process of its own run as the files' user: Bearer token
    (constant time), GET/PUT/DELETE /routes[/NAME], each change `okena
    routes` itself as a child (argv, no shell), 200/422/404; one line of
    16 KiB at most, 5 s to arrive; the admin process still has no right to
    rewrite the configuration.
16. Environment variables in the configuration (`${env:NAME}`). **Done
    2026-11-16** (parse.inc: cfg_env_expand, tests/config/env.py):
    `${env:NAME}` and `${env:NAME:-DEFAULT}` in any value, expanded as the
    argument is made (the source, `okena fmt` and last_good's copy keep what
    was written); okena's own environment on reloads; unset without a
    default is an error at its place.
17. Built-in OIDC login (or the docs say it is an addon); gRPC-JSON
    transcoding as an addon; htpasswd bcrypt files accepted (verified off
    the worker). bcrypt: **done 2026-11-16** (src/gw/bcrypt.inc,
    tests/gateway/htpasswd.py): Blowfish/eksblowfish in okena-bcrypt, a ring
    and a shared table of answers (yes 5 min, no 10 s), the request held
    2 ms at a time (fault_hold), 503 past 8 s or 256 waiting. OIDC: **done
    2026-11-16** as an addon (addons/oidc, tests/gateway/oidc.py): code
    flow with PKCE, ID token checked against the provider's JWKS, sealed
    session cookie, allow lists; the standard library only. Later the same
    day: refresh tokens (-refresh-every: the session checked again with the
    provider, one refresh for requests at once, a refused one ends it, the
    renewed cookie on the response or a page load sent to itself), the
    access token to the backend, RP-initiated logout (end_session_endpoint,
    id_token_hint) and the refresh token revoked (RFC 7009). gRPC-JSON
    transcoding: **done 2026-11-16** as an addon (addons/grpcjson,
    tests/gateway/grpcjson.py): google.api.http rules and
    POST /package.Service/Method, dynamic messages from a descriptor set,
    gRPC errors as HTTP statuses. Streaming methods (later the same day):
    server streams gathered and answered as NDJSON {"result": ...} lines
    (or an array), a mid-stream error as a last {"error": ...} line, capped
    to what an answer ring holds; client and bidirectional streams from a
    JSON array or JSON lines; custom verbs in request paths matched.
18. Chunked request bodies to FastCGI. **Done 2026-11-16**
    (src/http/fastcgi.inc, tests/gateway/fastcgi.py): read whole into one
    of a worker's spools (32 of 8 MiB, address space until used), its
    chunks undone in place, the head's Transfer-Encoding line made
    Content-Length, and the request run again (HX_FAULTED: its limits
    counted once) with its body replayed from the spool; a client that
    expects 100 Continue gets it first.
19. GeoIP ASN (`client.asn`). **Done 2026-11-16** (src/gw/geoip.inc,
    tests/gateway/geoip.py): `geoip_asn FILE` beside `geoip FILE` (each
    file's state a slot, the reader shared), `match client.asn=` and
    `allow`/`deny asn:` on routes and tcp/udp listeners.
20. Docs: EDGE_CASES (PROXY accept), ARCHITECTURE (OIDC, per-route size
    limits, client.asn, zstd), CONFIG (`match` blocks: 32 or 1024) made
    true. **Done 2026-11-16**: ARCHITECTURE says OIDC is the oidc addon,
    request body limits per route and host (there is no response size
    limit), client.asn and zstd as they now are; CONFIG's `match` limit is
    1024, as the code has it.

## Phase 15 — Gaps

What a second audit (2026-11-17), after phase 14, still found missing
against HAProxy, nginx, Envoy, Traefik, Caddy and Kong. Same rules: tests on
both engines, routes that do not use an item unchanged.

1. Two documents made true: CONFIG said a `tcp` listener could not use a
   pool's `tls` (it can, since phase 14 item 3); EDGE_CASES promised a
   CONNECT tunnel a route could allow (item 5 below). **CONFIG done
   2026-11-17.**
2. Kubernetes Ingress: the `canary-*` annotations (weight, by header, by
   header value, by cookie) and `auth-url` (with `auth-signin` and
   `auth-response-headers`), the two most used by an ingress-nginx
   migration. **Done 2026-11-17** (src/core/ingann.inc, gwgen.inc;
   tests/gateway/ingress.py): canary Ingresses are not served, their paths
   joining the same host, path and type of their namespace as rules matched
   first (header, header value or pattern, then cookie, as nginx) and the
   rule itself a weighted split; auth-url as `auth forward` to a Service's
   pool (NAME, NAME.NS.svc...) or one by name (`$host` the rule's), a URL or
   Service that cannot be had answering 500; auth-signin as the new
   `signin=` of `auth forward` (3f650b2: a 401 made a 302, nginx's
   variables as okena's), auth-response-headers as copy=, auth-cache-key
   and -duration as cache=.
3. TLS client fingerprints, JA4 (FoxIO's, the one browsers' randomised
   extension order does not change): `${tls.ja4}`, `match tls.ja4=`, a
   `limit` key and a field of the access log. **Done 2026-11-17**
   (src/tls/ja4.inc, tests/tls/ja4.py): the first ClientHello as it came
   (ECH's outer one; TLS 1.2 handshakes too), `q` over QUIC, streams of
   HTTP/2 and 3 taking their connection's; checked against a fingerprint
   computed in Python from the very bytes the client sent. Computed only
   when used or with `okena { ja4 on }`: other handshakes pay a compare.
4. Zone-aware balancing: `okena { zone NAME }`, `server ... zone=NAME`;
   servers in the local zone preferred while enough of them are up.
   **Done 2026-11-17** (src/l4/tcp.inc: zone_tick, server_pick;
   tests/lb/zone.py): pass 0 of the picker keeps to the local zone while
   `zone prefer min=` (1) of its servers are up, counted once a tick per
   pool; a pick that finds none there takes any zone. EndpointSlices' zones
   come with `discover kubernetes`; the Helm chart's `zone: node` reads the
   pod's topology label. Pools without zones, or an instance without one:
   one compare per pick.
5. Forward proxy: CONNECT tunnels a route allows, to the destinations it
   lists. **Done 2026-11-17** (src/gw/tunnel.inc, tests/gateway/tunnel.py):
   `tunnel [ports=] [private=on]` on a route; a CONNECT routed as / on its
   target's host (host blocks: the destinations), names looked up by
   okena-resolve (a process of its own, a shared table as okena-bcrypt's,
   the request held meanwhile), the address checked after the lookup, the
   connect forced to a slot of a hidden pool, then the upgrade's tunnel;
   Proxy-Authorization and 407 for `auth basic`. EDGE_CASES made true.
6. Metrics pushed over OTLP (beside Prometheus' pull); B3 trace headers
   beside W3C Trace Context.
   B3: **done 2026-11-19** (src/http/trace.inc, tests/gateway/tracing.py):
   `tracing ... propagate=w3c,b3,b3multi`, B3 read when there is no valid
   traceparent, the client's B3 fields replaced.
   Metrics push: **done 2026-11-19** (src/core/mpush.inc,
   tests/admin/mpush.py): `okena { metrics_push otlp://... every= }`, the
   logger rendering /metrics and posting it as OTLP JSON.
7. Directory listings for `files`. **Done 2026-11-19** (src/gw/files.inc: fs_list,
   tests/gateway/files.py): `files DIR browse=on`, getdents64 beneath the
   root (the workers with `files` routes are allowed it), sorted, escaped,
   16 KiB of a page at most with how many were left out.

Not in this phase: an AArch64 port (okena is x86-64 assembly: a port is a
second implementation of every hot path, not a feature).

## Phase 16 — Handler modules

Code assembled into okena for answers no configuration gives, as nginx's
modules: `make MODULES=...`, `okena_handler` and `okena_init` in the module,
`handler NAME [ARG]` on a route. **Done 2026-11-19** (src/core/modules.inc,
tests/modules/run.py): the body read whole first (Content-Length, chunked
undone, in pieces), keep-alive and pipelining after it, HTTP/1.1, 2 and 3,
an init in the supervisor (the workers inherit its data; a reload reads it
again). First user: the HttpArena benchmark's module.

WebSocket answered by a module (src/http/ws.inc, tests/modules/ws.py): a
handler returns 101 with a message function; okena takes the RFC 6455
upgrade and framing. **Done 2026-12-01.**

## Phase 17 — HTTP/3 to backends

Pools that speak QUIC: `protocol h3` on a pool, okena a QUIC client of its
backends. Worth it where the path to the origin is long or lossy (an edge
in front of an origin in another region or provider: no head-of-line
blocking across requests, 0-RTT on reconnects); inside a datacenter TCP
with h2 keep-alive is already as good. Needs, to be a strength and not a
checkbox: a pool of QUIC connections per server, loss recovery and
congestion control as the server side has, 0-RTT only for requests safe
to replay, connection migration when the local address changes, health
checks over h3, and the backend's QPACK/flow-control limits honoured. The
`okena bench` h3 client (src/bench/h3.inc) is the starting point
(handshake, streams, QPACK).

With it, okena takes the client role in the QUIC Interop Runner too
(tests/interop: today server only, `run_endpoint.sh` exits 127 as a
client): hq-interop, resumption and 0-RTT, keyupdate, active migration to
a preferred address, v2, ECN, an SSLKEYLOGFILE. Later: CONNECT-UDP
(MASQUE, RFC 9298) on the same QUIC client and server pieces.

`protocol h3` is in (2026-12-03): src/quic/client.inc runs the server's
connection code in client mode (QF_CLIENT on a QUIC session: its own
CIDs, Initial keys swapped, the TLS client of src/tls/client.inc in QUIC
mode with our transport parameters, the backend's certificate checked as
a TLS pool's, 1-RTT from the client's keys, HANDSHAKE_DONE confirming),
per-worker unbound UDP sockets; src/quic/h3u.inc attaches requests to up
to 2 connections a server (streams up to what it allows, waiting ones
taking turns), the HTTP/1.1 head QPACK-encoded (static table and
literals; a client table of capacity 0, so responses decode as they
come), the body in DATA frames under the server's MAX_STREAM_DATA, the
response back as HTTP/1.1 (chunk-framed with its trailers when it has no
length), its window opened as read. A server's early, whole response
with STOP_SENDING ends the body (RESET_STREAM H3_NO_ERROR, RFC 9114 4.1);
the server side now sends that STOP_SENDING itself, and RESET_STREAM
carries the real final size. The pool's connect timeout bounds the
handshake. A relay losing a tenth of the datagrams each way: downloads and
uploads intact (lost MAX_STREAM_DATA and request data now go again for the
client's streams). Retry followed (integrity tag checked, its token in our
Initials, retry_source_connection_id verified); a Version Negotiation with
nothing in common fails at once. Health of an h3 pool: a QUIC probe from
the health process (an Initial with a ClientHello, passed on an answer to
our connection ID, closed with CONNECTION_CLOSE). A draining worker takes
no new QUIC connection. Client connections close on their own idle rule
(the pool's idle=, the server's idle timeout) and resume with the last
ticket (TLS 1.3 PSK, no certificate); with a ticket that allows early data,
GET/HEAD/OPTIONS without a body go in 0-RTT (refused: sent again in
1-RTT). tests/h3/run.py on both engines, okena to okena.

The interop client role is in (tests/interop/run_endpoint.sh: okena a
loopback proxy whose pool speaks hq-interop or HTTP/3, curl through it):
hq-interop, keylog, connections=, ChaCha20, key updates of ours, v2 by
compatible negotiation, ECN, active migration to a preferred address.

MASQUE (CONNECT-UDP, RFC 9298) is in, server side (src/gw/masque.inc,
tests/gateway/masque.py): `tunnel udp` on a route; HTTP/1.1 Upgrade,
HTTP/2 and HTTP/3 extended CONNECT (SETTINGS_ENABLE_CONNECT_PROTOCOL);
DATAGRAM capsules on the stream (RFC 9297) and QUIC DATAGRAM frames (RFC
9221, SETTINGS_H3_DATAGRAM, max_datagram_frame_size) over HTTP/3; targets
checked as a TCP tunnel's; a connected UDP socket a tunnel on an epoll of
its own both engines watch. The client side too (src/gw/masquec.inc): a
`udp` listener's pool with `masque POOL` sends each flow through a CONNECT-UDP
stream on okena's QUIC client to that `protocol h3` pool (the template's
path, datagrams held until the 2xx, then QUIC DATAGRAM frames both ways; a
stream that fails, or its connection, reopened by the next datagram;
datagrams too large for a packet as DATAGRAM capsules on the stream, both
ways, up to UDP's largest, on the server side too, which had taken none
past 16 KiB). Found on the way: a UDP flow waiting for an answer held a
draining worker past its drain timeout (until its idle timeout); every flow
goes at the drain timeout now.

## Phase 18 — Everyday ergonomics

What a third audit (2026-12-04) found still missing that people reach for
every day in nginx, HAProxy, Envoy, Caddy, Traefik and Kong. Same rules:
tests on both engines, routes that do not use an item unchanged.

1. Variables in header values (request and response) and redirects:
   `${host}`, `${path}`, `${target}`, `${query}`, `${scheme}`, `${method}`,
   `${header.NAME}`, `${cookie.NAME}`, `${query.NAME}`, `${auth.user}`,
   `${client.country}`, `${client.asn}`, `${tls.sni}`, beside the ones
   there are. **Done 2026-12-04** (src/http/hvars.inc,
   tests/httpproxy/hvars.py): names parsed by one table (hvar_parse) at
   load and at run time; the value's room checked per variable (a 502, not
   the old 40 bytes a variable); a response's values read the method, host
   and target kept when the route is chosen (hv_keep, RA_HVKEEP: routes
   without it copy nothing), its fields and cookies refused at load;
   `${tls.sni}` kept per session beside JA4 (ja4.inc, only when used),
   streams taking their connection's. `${client.port}` left out (the
   session keeps the address only).
2. Access logs of one's choosing: `fields=` adds request and response
   headers, cookies, query parameters, the authenticated user, the cache
   status, the protocol, SNI, country and ASN to the JSON line;
   `format=combined|common` writes the NCSA lines GoAccess, fail2ban and
   AWStats read. The JSON line's `request_id` documented. **Done
   2026-12-04** (src/core/alf.inc, tests/gateway/alogfmt.py): a
   listener's list compiled once (g_alf, g_ls_alf); request values kept as
   its head is parsed (alx_request), the backend's fields as its head
   comes (alx_resp_head), in a table of 4 KiB records mapped only when some
   listener keeps values; the cache's verdict noted on its buffers
   (cache_status_emit, cache_finish); NCSA lines built from the JSON
   line's own copies. The TLS cipher left out (the version is there).
3. Richer `match`: negation (`!NAME=VALUE`), the server name (`tls.sni=`),
   and the claims of a verified JWT (`jwt.CLAIM=`). **Done 2026-12-04**
   (src/gw/match.inc, tests/gateway/matchx.py): MC_NOT turns a
   condition's answer (`!NAME=VALUE` comes from the lexer as one word and
   is split there); tls.sni reads the name kept per session; jwt.CLAIM
   decodes the bearer token's claims and asks them a `require` line
   (jwt_require, a stand-in auth of one line), the variant's `auth jwt`
   required at load (mc_jwt_verified), so a forged token is refused before
   it is routed anywhere. Found on the way: `method=GET,HEAD` compared the
   whole list to the method (only one method worked); now each.
4. WebSocket over HTTP/3 (RFC 9220): extended CONNECT with `:protocol
   websocket` on HTTP/3, an HTTP/1.1 upgrade to the backend, as for HTTP/2.
   **Done 2026-12-04** (src/quic/http3.inc, tests/h3/websocket.py): a
   server's SETTINGS always carry ENABLE_CONNECT_PROTOCOL (H3_DATAGRAM
   still only with `tunnel udp`); the request made as HTTP/2's (GET, the
   upgrade, a fresh key: H3N_KEY), the stream unframed both ways as
   connect-udp's (H3F_CU) with the answer key dropped (H3F_WS); the
   tunnel is HTTP/2's (http_h2tun_*), the client's bytes taken with
   h3s_copy so MAX_STREAM_DATA moves as they drain.
5. More DNS-01 providers: acme-dns, a generic HTTP hook (lego's httpreq
   protocol), DigitalOcean, Hetzner, Gandi, deSEC, Porkbun, Google Cloud
   DNS, Azure DNS. **Done 2026-12-04**, as far as APIs could be checked
   (src/core/acmedns.inc, tests/gateway/acmedns.py): acme-dns, httpreq,
   DigitalOcean, Gandi, deSEC, Porkbun, through the ACME process's own
   HTTPS client (dns_request): the zone from the name up, records by id
   or record sets holding a wildcard's and its parent's values together,
   removed after. Left to httpreq: Google Cloud DNS and Azure (an OAuth
   token each, signed with a service account's RSA key or a client
   secret) and Hetzner (its DNS moved to the Cloud API; not checked).
6. A proof-of-work challenge for bots and scrapers: `challenge` on a route
   (or a `match` block: by ASN, country, JA4), a page whose script finds a
   nonce, a signed cookie that lets the client through after. **Done
   2026-12-04** (src/gw/pow.inc, tests/gateway/challenge.py): seeds and
   passes are an expiry and an HMAC-SHA256 of it and the client's address
   under a key the supervisor draws at start; the page and the 204 that
   hands the pass over are actions of their own (okena's `respond` path,
   pow_emit adding the Set-Cookie); the page's SHA-256 is plain JavaScript
   (crypto.subtle is missing on plain HTTP), checked by running it in node.
   Found on the way: a route with `signed_urls` and nothing else that makes
   an action (only `to`) never checked signatures; it does now.
7. Transparent proxying: a `tcp` listener taking connections redirected by
   iptables/nftables (`SO_ORIGINAL_DST`) or TPROXY, and sending them to
   their original destination, for sidecars and middleboxes. **Done
   2026-12-04** (src/l4/tproxy.inc, tests/l4/transparent.py, nft REDIRECT
   in the suite's namespace): a hidden pool "(original)" of one server the
   balancer never picks; session_connect (both engines) forces it for such
   a listener's sessions and connects to a per-session copy of it holding
   SO_ORIGINAL_DST (IPv4, then IPv6; v4-mapped made IPv4) or, with tproxy,
   getsockname; the listener's own address and port refused (a loop).
   Other listeners pay one compare a connect. getsockopt allowed in the
   io_uring workers' seccomp filters.
8. Addons: request validation against an OpenAPI document, and an LLM
   gateway (token budgets per key read from the providers' usage, streamed
   answers included). OpenAPI: **done 2026-12-04** (addons/openapi,
   tests/gateway/openapi.py): YAML or JSON, a JSON Schema validator of its
   own (no module past yaml.v3, built with GOPROXY=off), problem+json
   refusals, -report-only. LLM gateway: waits for a core change, as an
   addon's `response_body` holds the whole response before the client
   gets a byte, which a streamed completion cannot take: a phase that is
   given a copy of the response's body as it passes, never waited for
   (beside the zero-copy paths, where its bytes never come to user space),
   then the addon on it. **Done 2026-12-04**: the core's `log_body`
   (src/addon/logbody.inc, tests/gateway/logbody.py; 351e66a) gives log
   calls the response's decoded first and last halves, copied beside the
   relay (cache_tee's place), routes with it off the zero-copy relay; and
   addons/llm (tests/gateway/llm.py): budgets held while requests run then
   settled with the providers' usage (OpenAI chat and Responses, Anthropic,
   Gemini; JSON and SSE), model allow lists and routing, max_tokens
   bounds, include_usage asked of streams, Prometheus metrics, state kept.
   Found on the way: okena's stop killed addons at once (the launcher and
   they die with the supervisor, PDEATHSIG SIGKILL), so none could keep
   its state; the supervisor now asks the launcher to stop them (SIGTERM,
   2 s, then SIGKILL) and waits, 3 s at most.

Not in this phase: xDS (Envoy's control-plane protocol; okena's
control planes are the Gateway API, Ingress and its own route API).

## Phase 19 — What is left

A fourth audit (2026-12-04), after phase 18, of what people still reach for
in nginx, HAProxy, Envoy, Traefik and Kong. Same rules: tests on both
engines, routes that do not use an item unchanged.

1. The client's certificate, told: `${tls.client.subject}`, `issuer`,
   `serial`, `fingerprint`, `san`, `not_after` and `${tls.version}` /
   `${tls.cipher}` for headers, logs and `match`; the whole certificate to
   the backend (`client_cert forward=pem|xfcc`, as nginx's
   `$ssl_client_escaped_cert`, Envoy's XFCC, Traefik's passTLSClientCert);
   client certificates on TLS 1.2 and on `tcp` listeners. **Done
   2026-12-04** (src/tls/ccinfo.inc, src/l4/pptls.inc,
   tests/gateway/mtlsvars.py), as variables rather than a directive
   (`header set x-forwarded-client-cert ${tls.client.xfcc}`,
   `${tls.client.cert}`), so `match` and access log fields read them too:
   a 16-byte record a session for the version and suite (taken when its
   handshake is done), a 4 KiB one for the leaf's DER and SHA-256 (taken
   after it was verified), both mapped only when the configuration reads
   them; values made when a request reads them (RFC 4514 names, SANs, PEM,
   Envoy's XFCC). A resumption: the tickets of a `client_ca` listener name
   the certificate by its SHA-256 (TKP_FP, TK12P_FP), a store the workers
   share gives it back, and a ticket whose certificate is gone is not
   taken. TLS 1.2 already asked for certificates. `tcp` listeners take
   `client_ca`; with `proxy_protocol send v2`, the TLVs of HAProxy's
   send-proxy-v2-ssl-cn (authority, SSL: client flags, verify, version,
   CN, cipher), added to the header once the handshake is done (PXT_*, a
   table of their own). Found on the way: a TLS 1.3 hello built the PSK
   over its ticket's client name (HL_PSK 96 bytes into a 160-byte ticket):
   a resumed client with a name past 16 bytes reached the backend with
   bytes of the PSK in x-user-id (86d0bad); and a `tcp` listener that ends
   TLS closed with a bare FIN (kTLS sends no close_notify), so clients
   dropped their sessions: a close_notify alert record now goes first.
   HTTP/3 with `client_ca`: **done 2026-12-05** (tests/h3/mtls.py with
   aioquic): a QUIC connection takes the listener's client_ca as a TCP one
   does, tls_hello's CertificateRequest goes in its flight, its client's
   Handshake messages go through cc_flight as TCP's (quic_client_flight;
   the Handshake CRYPTO buffer 8 KiB, from 2), the certificate and the
   version kept with the connection's session (cci_quic_done) and its
   streams read them (cci_owner, mtls_check: H_H3C). Its tickets: cc_ticket
   after the client's flight as over TCP, sent as the 1-RTT CRYPTO data
   (qc_cca_ticket), the certificate kept in the store for them (ccs_keep)
   and taken at the resuming hello; no early_data in them, no 0-RTT.
2. Request buffering: `buffer request max=SIZE` on a route takes the whole
   body from the client before a backend is asked (nginx's
   `proxy_request_buffering`), for backends with a few synchronous workers
   that a slow upload would hold. **Done 2026-12-04** (src/http/rqbuf.inc,
   tests/httpproxy/rqbuf.py): after the route is chosen (auth, limits,
   ACLs passed), a spool of the worker's (64, address space until used,
   pages given back past 256 KiB) takes what came with the head and reads
   the rest (HS_RQBODY); Content-Length's bytes, or the last chunk and its
   trailers (scanned once each, RQ_SCAN), then the request again with its
   body from the spool (ADREP_R in h_recv, before HTTP/2 and HTTP/3
   streams'), chunks undone in place and Transfer-Encoding made
   Content-Length (HTTP/2 and 3 bodies without a length too). Past max=,
   or with no spool free, the body goes on as it came: buffering never
   refuses a client. A 100 Continue is sent first (FastCGI's way), and not
   again when the request comes back. Found on the way: RA_POW sat at
   280 unlisted in compile.inc's RA_* (noted there now).
3. Bans: `ban` counts what clients get (statuses, refusals) in a window and
   refuses a client past a threshold for a while (HAProxy's stick tables,
   fail2ban), against brute force and scanners; listed and lifted through
   the admin socket. **Done 2026-12-04** (src/gw/ban.inc, tests/gateway/ban.py): `ban
   N in WINDOW for TIME [on=] [key=] [status=] [except=]` on a route, a host
   block or a listener (routes without their own take it); a table every
   process shares (64K keys of 64 bytes, kept across reloads): the window
   and its count one word moved on with lock cmpxchg (so that two workers
   that see a window end at once keep each other's counts), the
   ban's end, who it is for `okena bans` and `okena unban`. Checked before
   the ACL (a banned client costs a lookup), counted in http_count from a
   key kept a session with its request (the head is gone by the answer);
   its refusals count for nothing. (g_qnow is now only after qs_clock: a
   worker that serves no QUIC reads 0 otherwise.)
4. AWS Signature V4 to backends: a pool's `sign aws` signs each request
   (S3, R2, MinIO and other S3-compatible stores, Lambda function URLs),
   with keys from a file or the environment. **Done 2026-12-04** (src/gw/sigv4.inc,
   tests/gateway/sigv4.py, checked by a SigV4 of the test's own): the
   fields written last in http_write_request_head, over the request line
   as it goes (path and query decoded then encoded as SigV4 does, the
   query sorted), the pool's `host` (required), X-Amz-Content-Sha256 and
   X-Amz-Date (and the session token); the client's Authorization and
   X-Amz-* dropped; a body's SHA-256 when `buffer request` holds it all,
   else UNSIGNED-PAYLOAD; the signing key made once a day a worker. Keys
   from keys=FILE (env lines or a credentials file) or the environment.
5. Cache conditions: `cache ... bypass=cookie:NAME,header:NAME` (fetched
   fresh, still stored), `no_store=` (not stored), and `key=` fields beyond
   `vary` (nginx's `proxy_cache_bypass`, `proxy_no_cache`,
   `proxy_cache_key`). **Done 2026-12-04** (src/gw/cachecond.inc,
   tests/gateway/cachecond.py): `key=`, `bypass=`, `no_store=`, each up to
   4 of cookie:/header:/query:; key= values hashed after vary='s in
   ck_make; no_store= goes the way a Cookie does (CST_BYPASS); bypass=
   finds no entry (the miss of a Vary that differs: its answer takes the
   old one's place). As the cache is, a request with a Cookie stays away
   unless shared=on.
6. `map`: a table, inline or from a file, from one value (host, header,
   cookie, path, client) to another, read as `${map.NAME}` in headers,
   limit keys and `match` (nginx's `map`, HAProxy's map files). **Done 2026-12-04**
   (src/gw/map.inc, tests/gateway/map.py): `map NAME ${SOURCE} [file=]
   [default=] [KEY=VALUE...]` at the top; exact keys in an open-addressing
   table built at load (FNV-1a, case aside), *.suffix and prefix* scanned in
   order, CIDRs for ${client.ip} by the longest range; read as ${map.NAME}
   (any header value, redirect) and `match map.NAME=`. Not as a limit key:
   `header set` runs after limits, and `key=header:` covers what a map
   would add there.
7. STARTTLS on `tcp` listeners: TLS terminated after PostgreSQL's
   SSLRequest and SMTP's, IMAP's and POP3's STARTTLS, so those servers get
   okena's certificates and ACME like any other. **Done for PostgreSQL 2026-12-04**
   (src/l4/pgssl.inc, tests/l4/pgssl.py with psql and openssl s_client):
   `tls { ... starttls postgres }` on a tcp listener reads the SSLRequest
   (HS_PG_REQ), answers 'S' (a GSSENCRequest 'N'), then the handshake as any
   tcp listener's; a ClientHello at once is direct TLS, with ALPN
   postgresql answered (TF_ALPN_PG). SMTP, IMAP and POP3 left out: there the
   server speaks first, so after the handshake the backend's own greeting
   would have to be read and dropped before the relay (the client sends
   EHLO or a command next, and a second greeting would answer it), and mail
   servers do STARTTLS themselves (okena passes them as plain tcp).
8. SOCKS5 in the forward proxy: `tunnel socks5` beside CONNECT, with the
   same ports, private address and user rules. **Not done yet**: it is a protocol of
   its own on a tcp listener (a greeting, a method, an optional login, a
   request naming an address or a name to resolve) before the relay, where
   CONNECT runs on the http machinery that tunnels already have; HTTP
   CONNECT covers the forward proxy's use, so it waits for someone who
   needs SOCKS clients (browsers' and SSH's) specifically.
9. A CAPTCHA addon: Cloudflare Turnstile, hCaptcha and reCAPTCHA checked
   server side, a signed cookie after, beside `challenge`'s proof of work. **Done
   2026-12-04** (addons/captcha, tests/gateway/captcha.py against a
   siteverify of the test's own): the request phase alone (the solved page
   asks PATH?token=..&return=.. with GET), a pass of an expiry and an HMAC
   of it and the client's address, return= to this site's paths only, the
   page's script strings JSON-escaped.
10. Around okena: syntax highlighting for its configuration (Vim, VS Code /
    TextMate) and a Grafana dashboard for its metrics in contrib/. **Done
    2026-12-04** (contrib/vim, contrib/vscode, contrib/grafana): the
    directives listed from the schema itself (Vim's `syn keyword` takes
    `transparent` for one of its own options: matched apart); the
    dashboard's every metric and label checked against a scrape.

## Phase 20 — Proof of safety

Tests that make memory errors, leaks and exploitable bugs hard to miss, on
top of the ~40 s `make test`, which stays as it is (only the replay of
corpora found by fuzzing joins it). Planned 2026-12-05; in this order, the
long fuzzing runs last.

| Tier | Command | Time | When |
|---|---|---|---|
| T0 | `make test` | ~40 s | every commit |
| T1 | `make test-sec` | 5-10 min | every push, in CI |
| T2 | `make fuzz-cov` | hours | nightly or on a machine of its own |
| T3 | `make soak`, `make chaos` | minutes to days | nightly, before a release |

**A. Seeing memory errors and leaks.**

1. A check build (`build/okena-check`): a guard page after each pool slot
   (sessions, buffers, h2/h3 streams, QUIC connections, spools), freed
   blocks poisoned and checked when taken again (use after free, double
   free), canaries at buffer ends checked on release, bound asserts in the
   copies whose length comes from the wire. Nothing of it in the release
   binary.
2. A leak oracle: each worker's pools in use (sessions, buffers, streams,
   QUIC connections, upstream slots, spools, timers, descriptors) on its
   stats page, read by `okena debug pools`; after a scenario every pool is
   back where it started.
3. Growth checks: one flow run N times, RSS, descriptors and pools flat.
4. CI runs `make test`, and T1 on every push.

**B. An attack catalog (tests/security/).** Each case names its class or
the CVE it comes from in another proxy, and runs against the check build
with the leak oracle on: request smuggling (CL.TE, TE.CL, obfuscated TE,
h2/h3 to h1 downgrades, Upgrade, Expect) against real backends; CRLF and
header injection through `${...}` variables, log and metric label
injection; path traversal in `files` and route bypass by normalisation;
auth bypass (JWT alg none and HS/RS confusion, kid, signed URLs, forged
X-Forwarded-For, IPv4-mapped addresses); cache poisoning and deception;
SSRF through CONNECT and MASQUE, open redirects; h2 rapid reset,
CONTINUATION flood, HPACK bomb, SETTINGS/PING floods, slowloris, QUIC
amplification and ACK ranges, hash flooding of limit and ban tables;
tlsfuzzer in full, X.509 path validation against x509-limbo; each process
kind killed by its own seccomp filter, no W+X mapping, credentials after
the privilege drop, Landlock refusals.

**D. Real flows (tests/flows/).** ACME against Pebble (HTTP-01,
TLS-ALPN-01, DNS-01, renewal), SigV4 against MinIO, php-fpm, gRPC
(unary, streams, deadlines, gRPC-Web), WebSocket over h1/h2/h3, OIDC
against Dex, psql through STARTTLS and mTLS, a caching edge, Kubernetes
with kind (nightly), each with reloads in the middle; correct answers,
leak oracle and check build.

**E. Constant time and review.** dudect-style timing tests (HMAC, API
key and Basic compares, P-256, X25519, RSA, ML-KEM); every copy whose
length comes from the wire reviewed for its bound, guided by coverage.

**C. Coverage-guided fuzzing (last).** A harness per wire parser in the
way of tests/http/harness.asm (TLS records, ClientHello, X.509/DER, OCSP,
QUIC packets, frames and transport parameters, HPACK, QPACK, h2 frames,
HTTP/1 and chunked, JSON, JWT, JWKS, PROXY v1/v2, FastCGI, WebSocket,
MASQUE capsules, DNS and ACME answers, the configuration) under AFL++ in
QEMU or Frida mode on the check build; differential against hpack,
pylsqpack, cryptography and json; compressed output decompressed and
compared; corpora in tests/fuzz/corpus, replayed by T0; coverage per
source file.

**Done when** each harness has run its agreed CPU-hours without a crash,
wire parsers reach the agreed coverage, every pool is back to its baseline
after every flow and attack, RSS and descriptors are flat over a million
requests per flow, and every bug found has a regression test in T0 or T1.

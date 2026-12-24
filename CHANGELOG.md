# Changelog

okena follows [semantic versioning](https://semver.org). Until 1.0 the
configuration language may still change between minor versions; each change
is listed here, with what to write instead.

## 0.6.0 — 2026-12-24

A release of speed, mostly on io_uring: HTTP/1 and HTTP/2 connections read
in the ring (HTTP/1 by one multishot receive between requests), HTTP/2
answers written right after each read from one hot buffer of the worker,
held requests answered on time, and light load kept on fewer workers. Two
new settings decide how a worker takes connections (`accept_queue`,
`consolidate`); neither changes anything unless set. Nothing to change in
an existing configuration.

### Install

```sh
curl -fsSL https://raw.githubusercontent.com/Lu4nScr1pt1ng/okena/v0.6.0/scripts/install.sh | sh
docker run -p 8080:8080 ghcr.io/lu4nscr1pt1ng/okena:0.6.0
```

Or download `okena-0.6.0-linux-x86_64.tar.gz` below and check it against its
`.sha256`.

### New

- **`accept_queue shared|worker`** (in `okena { }`): `worker` gives each
  io_uring worker a listening socket of its own (SO_REUSEPORT, as epoll
  always did). With connections opened and closed at a high rate, one shared
  queue woke a busy worker's accept while idle ones slept. `shared` stays
  the default.
- **`consolidate on|off`** (default off): below one CPU's worth of work, all
  workers summed, only as many workers as it needs keep working; the others
  stop accepting and hand their connections over between two requests, and
  all work again past one and a half CPUs or one worker past 75%. About a
  tenth less CPU a request at 10,000 requests a second. A connection may
  then change workers, and with it whose circuit breaker and limits it
  meets.
- **`quic_qpack off`**: no QPACK dynamic table offered to clients for their
  requests, so they send no encoder instructions and okena acknowledges no
  field section. Answers still use okena's own table.
- **Busy connections move to idle workers** (HTTP/1.1 in the clear, both
  engines) when the load stays uneven two ticks running.
- **WebSocket messages larger than the connection's buffer**, up to 1 MiB,
  in a spool of the worker's.

### Faster

- io_uring: an HTTP/1 client is read in the ring, into a provided buffer,
  and between requests by one multishot receive instead of one armed per
  request; an HTTP/2 connection is read in the ring too.
- io_uring: a worker holding requests reads all its deferred completions,
  not twenty a turn (held requests were answered in clumps); the loop's wake
  timer is armed only when sooner than the one already there; the QUIC tick
  runs on the loop's clock.
- HTTP/2: a read's answers are written right after it, from one hot buffer
  of the worker's, in sends of up to 64 KiB (32 KiB on user-space TLS);
  each connection keeps its last eight request and answer header blocks,
  and repeats skip the HPACK work.
- HTTP/3: QPACK values go without Huffman coding (the client's decoding cost
  more than the bytes saved); a STREAM frame's header is counted as it is
  written; on a path under a millisecond, no more than 256 KiB in flight.
- AES-GCM: GHASH reduced by two carry-less folds, the stitched loop's
  counters by vector additions, a block hashed in three products
  (Karatsuba).
- Brotli: literals coded by the class of the byte before them, a five-byte
  hash, the LZ77 loop in registers.
- An HTTP/1.1 head the same as the connection's last one is not parsed
  again; a request skips ACME's look, QUIC's flush and the idle trim's clock
  when they have nothing to do; an HTTP/1.1-only TLS connection holds 0.6 KB
  between requests, not 2.4.

### Fixed

- **HTTP/2 MadeYouReset:** resets a client makes okena send count against
  its reset budget, and no stream opens while one waits for a window the
  client never gives.
- **WebSocket fragment floods:** past 16 messages closed for size, no spool
  is lent until it cools; new connections no longer wait behind 1 MiB reads.
- A request body of over 1024 tiny chunks is refused and reset.
- Handlers: a request with `Expect: 100-continue` gets its 100 before okena
  waits for the body.
- io_uring: a held request is answered on time; a worker's sessions are
  capped so its descriptor table fits the kernel's 2^20 entries; an idle
  connection holds no buffer and no poll under light load.
- QUIC: the control and encoder streams count against MAX_DATA.
- Near the cgroup's memory limit, HTTP/1.1 and WebSocket connections are
  reset mid-request too.
- A lingering connection's receive buffer is fixed small; idle keep-alive
  connections arm their trim clock again.

## 0.5.0 — 2026-12-05

A release of tests and of what they found: a check build that poisons freed
state, a leak oracle, an attack catalog, real servers to run against, and
constant-time checks, all in CI now; and the bugs they caught, among them
cross-session state in reused slots, an HTTP/3 rapid-reset bypass, a
tunnel bypass through NAT64 addresses, cache poisoning through forwarding
fields, rate-limit keys that could be made to collide, and backends whose
names were never verified. Two changes of behaviour, both toward safety:
read **Changed** before upgrading.

### Install

```sh
curl -fsSL https://raw.githubusercontent.com/Lu4nScr1pt1ng/okena/v0.5.0/scripts/install.sh | sh
docker run -p 8080:8080 ghcr.io/lu4nscr1pt1ng/okena:0.5.0
```

Or download `okena-0.5.0-linux-x86_64.tar.gz` below and check it against its
`.sha256`.

### New

- **`make test-sec`**, a slower tier beside `make test` (which stays under
  40 s): leaks on the pool census, request smuggling and injection on the
  way from HTTP/2 and HTTP/3 to HTTP/1.1, client values in heads and logs,
  cache poisoning, rate-limit and ban floods, the sandbox (each kind of
  process killed by what its seccomp filter refuses), certificates for
  addresses, constant time of the crypto primitives (dudect), and
  real servers: Pebble (ACME), grpcio both ends, an S3 server that checks
  every SigV4 signature. **`make test-check`** runs every suite on a check
  build that poisons freed sessions; `tests/security/poison_bisect.py` names
  the field a failing suite read before writing it.
- **`OKENA_DEBUG_POOLS=1`** puts every worker's pools in use on `/metrics`
  (`okena_debug_pool_in_use`), and counts a free list longer than its pool.
- **CI runs everything:** `make test`, `make test-sec` and `make test-check`
  on every push, in openSUSE Tumbleweed.


### Changed

- **The X-Forwarded-* family from clients:** besides `X-Forwarded-For`,
  `-Proto` and `-Host`, every other `X-Forwarded-*` field (`-Port`,
  `-Prefix`, `-Server`, `-Scheme` ...) and `X-Host` and `X-Original-Host`
  are dropped when the peer is not in `trusted_proxies`, as the others were:
  a backend that built links from them took the client's word, and a cached
  answer kept it for everyone. Behind a balancer, list it in
  `trusted_proxies` and they pass as before.
- **Method overrides and the cache:** a request with `X-HTTP-Method-Override`,
  `X-Method-Override` or `X-HTTP-Method` is neither served from the cache
  nor kept.

- **TLS to a backend with no `sni` and no `host`:** its certificate is now
  verified for the server's address as the pool writes it (an iPAddress
  entry for an IP, a dNSName for a name). Before, only the chain was: any
  certificate the trusted CA had signed passed for any such server. A
  backend whose certificate names something else needs `sni NAME` (or
  `verify off` on a network you trust).

### Fixed

- **QUIC on the epoll engine:** a pacing gap was waited as long as the
  worker's clock was old, so on a busy host downloads over a lossy path took
  20 to 40 seconds instead of one; the clock is read before such a wait.
- **Timeouts in seconds are never early:** the one-second tick was due a
  second after the previous one was due, so a late tick was followed by a
  short second, and an idle timeout of 1 s could close a connection at
  0.99 s. Each tick is a second after the last one ran.

- **Certificates for an address:** an iPAddress entry of a certificate is
  matched when okena reaches an ACME CA, a JWKS endpoint or a backend by its
  IP (RFC 6125); before, only names were, and such a certificate never
  verified.

- Fields a reused connection or stream slot read from its earlier session
  (found by the new check build): an HTTP/1 request could write its parse
  into the HTTP/2 head memo of another connection; an answer okena gave
  itself over HTTP/2 or HTTP/3 could carry the trailers of the slot's
  earlier answer; the access log could name the slot's earlier client for
  an answer given before the client was resolved; `limit_rate` paced a
  stream by an earlier exchange's bytes; a pass left by an exchange skipped
  the cache for the slot's next session.
- **HTTP/3 rapid reset:** a client that put STOP_SENDING before the HEADERS
  that open a request, in one packet, cancelled requests without counting
  against the limit (300 of 300 reached the backend, the connection stayed);
  such cancels count now, and the connection closes with H3_EXCESSIVE_LOAD
  as for any other.
- **Transparent huge pages** are off for every okena process: the shared
  tables (rate limits, bans, statistics) are large and touched sparsely, and
  only the private pools were marked against huge pages before.
- **Memory on reloads:** each reload left the previous generation's
  statistics table mapped in the supervisor, and in the processes forked
  after it, with the pages its workers had written: a table more for every
  reload. It is unmapped once that generation is gone, and no child gets it.
- The split's random choice read the TSC, whose low bits make a pattern
  when requests come at a steady pace (a 1:3 split once gave 73 of 200); it
  takes the worker's random generator.
- `auth forward` never gave the service its `X-Forwarded-Host`.
- **Rate limit and ban keys:** their hash let anyone make two values that
  collide whatever the random seed (a word's top bit and its echo flipped),
  so a client could share the bucket, or the ban, of a key it knows but may
  not send (a user name). Keys go through a keyed folded multiply now.
- HTTP/3 request trailers are decoded: a section that used the dynamic
  table is acknowledged (the client's encoder waited for it), and a
  pseudo-field in them is H3_MESSAGE_ERROR, as HTTP/2 resets such a stream.
- Tunnels (CONNECT, CONNECT-UDP) judge IPv4-compatible (`::a.b.c.d`) and
  NAT64 (`64:ff9b::/96`) addresses by the IPv4 they carry, and refuse
  `64:ff9b:1::/48`: loopback and cloud metadata are no longer reachable that
  way on a network with NAT64.

## 0.4.0 — 2026-12-03

HTTP/3 to backends, MASQUE both ways, response priorities, request bodies
that flow beside the response, and a TLS 1.2 stack hardened by a full
tlsfuzzer run. No configuration from 0.3.0 has to change.

### Install

```sh
curl -fsSL https://raw.githubusercontent.com/Lu4nScr1pt1ng/okena/v0.4.0/scripts/install.sh | sh
docker run -p 8080:8080 ghcr.io/lu4nscr1pt1ng/okena:0.4.0
```

Or download `okena-0.4.0-linux-x86_64.tar.gz` below and check it against its
`.sha256`.

### New

- **HTTP/3 to backends:** `protocol h3` on a pool makes okena an HTTP/3 client
  of its servers, on connections it shares between requests
  (`connections=N`, 2 by default). Loss recovery, Retry, Version
  Negotiation, health checks over QUIC, an idle rule of its own, session
  resumption, 0-RTT for safe requests (GET, HEAD, OPTIONS without a body),
  QUIC v2 by compatible negotiation (`version=v2`), ECN, migration to a
  server's preferred address, key updates (`key_update=N`), ChaCha20 alone
  (`tls { ciphers chacha20 }`). `protocol hq` speaks HTTP/0.9 over QUIC
  (hq-interop). `okena { keylog FILE }` writes the TLS secrets for
  Wireshark.
- **MASQUE (CONNECT-UDP, RFC 9298):** `tunnel udp` on a route proxies UDP
  for clients over HTTP/1.1 (Upgrade), HTTP/2 and HTTP/3 (extended CONNECT),
  with datagrams in capsules or, over HTTP/3, in QUIC DATAGRAM frames. And
  the other way: `masque POOL` on a `udp` listener's pool sends its flows
  through a MASQUE proxy, over okena's own QUIC client. Datagrams too large
  for a packet travel as capsules, up to UDP's largest, both ways.
- **Response priorities (RFC 9218):** over HTTP/2 and HTTP/3, the
  `priority` request field and PRIORITY_UPDATE frames decide which answers
  go first; nothing to configure.
- **Request bodies beside the response:** from an HTTP/2 or HTTP/3 client to
  an HTTP/1.1 backend (as already between HTTP/2 ends), a body, sized or
  chunked, goes up while the answer comes back: a backend that answers early
  (a 413, a streamed echo) is heard at once.
- **QUIC Interop Runner:** okena runs there as a client too
  (`tests/interop`).
- **Compression memo:** `compress ... memo=on` sends a body seen before, byte
  for byte, as it was compressed then.
- **Handler modules** can answer WebSocket upgrades (RFC 6455).

### Faster

- **io_uring:** clients are read the way epoll reads them (a poll first,
  into lent buffers), answers written at once, sends batched up to 128 KiB,
  the next completion's session prefetched: lower latency at every load.
- **epoll:** two system calls less a proxied request; new connections
  accepted in batches under floods, with a backlog of 65535; 14 MiB less a
  worker.
- **HTTP:** pipelined requests from 6.60 M to 7.23 M a second; paths routed
  by vector compares; no divide or `rep` string instruction on a request's
  way.
- **Compression:** gzip with Huffman codes made for each block and CRC-32 by
  PCLMUL, lazy matching; brotli finds better copies and codes them cheaper.
- **Crypto:** RSA-2048 signs in 419 µs (AWS-LC 456, OpenSSL 460), ML-KEM-768
  encapsulates in 8.9 µs (AWS-LC 10.1), constant-time inversion for X25519
  and P-256.
- **Timers:** okena's processes run with a timer slack of 1 ns, so timed
  wakeups are not late by up to 50 µs: p99.9 86 → 81 µs and p99.99 197 →
  145 µs at 10,000 requests/s.

### Fixed

- **TLS 1.2** (found by running all of tlsfuzzer's scripts): a record with a
  bad tag drew a meaningless alert (now bad_record_mac); `ec_point_formats`
  was neither checked nor echoed; a ClientKeyExchange with a badly encoded
  or off-curve key, or a record of the wrong type before the Finished,
  closed silently or waited for the timeout instead of an alert; a
  ClientHello version above 1.2 was refused instead of answered with 1.2.
- **TLS to backends:** a TLS 1.2 server's ServerKeyExchange signature was
  checked against a length read as 8 bytes instead of 4, and a refused
  handshake waited for the timeout instead of a 502. ECDSA signatures in DER
  are parsed strictly everywhere (Wycheproof's DER cases run in the tests).
- **QUIC client:** its ClientHello now follows RFC 9001 (TLS 1.3 only, no
  legacy session id, psk_key_exchange_modes), which quic-go, aioquic and
  picoquic required; it offers spare connection IDs so a server can follow
  it to a new address, and keeps probing before its handshake is confirmed,
  so a server held by its amplification limit hears from it.
- **QUIC:** a connection ID the peer retires is replaced (both roles), so a
  peer that moves between IDs always has one left for a new path.
- **HTTP/2:** a WINDOW_UPDATE of 0 draws RST_STREAM even on a stream that
  just closed.
- **io_uring:** a backend's read that completed after the exchange let it go
  (a hedge won) could be taken as the client's next request and close its
  connection.
- **HTTP/3:** a request stream on a slot an HTTP/2 stream had used could
  read that stream's leftover state and never reach its backend.
- **UDP:** a flow waiting for an answer kept a draining worker alive past
  the drain timeout.
- **Supervisor:** helper processes are reaped before it exits, so an okena
  started right after an upgrade can bind the metrics address.
- **Limits:** a worker holds 16,384 requests, not 1,024.

## 0.3.0 — 2026-11-21

Faster HTTP/2 and HTTP/3 for clients that repeat their requests, HTTP/3
clients that no longer stall, short-lived connections on many cores, gzip
twice as fast, and fixes for request bodies and mirrors. No configuration
from 0.2.0 has to change.

### Install

```sh
curl -fsSL https://raw.githubusercontent.com/Lu4nScr1pt1ng/okena/v0.3.0/scripts/install.sh | sh
docker run -p 8080:8080 ghcr.io/lu4nscr1pt1ng/okena:0.3.0
```

Or download `okena-0.3.0-linux-x86_64.tar.gz` below and check it against its
`.sha256`.

### Faster

- **HTTP/2 and HTTP/3:** each connection keeps what its last request head
  turned into at each step (the header block's fields, the HTTP/1.1 head
  made of them, its parse) and what its last answer head was encoded to; the
  same input again gets the kept result, made by the same checks. Nothing
  is kept from a block that changed a compression table or a head that
  failed its checks. A repeated request costs 44% less of the server on
  HTTP/2 (below h2o's) and 30% less on HTTP/3.
- **HTTP/3:** a client's Initial is acknowledged at once, before the
  handshake's signature (RFC 9000 13.2.1): its first RTT sample no longer
  holds its pacing at our signing time for the whole connection (ngtcp2
  clients stalled ~1 ms at a time when handshakes waited for one worker);
  MAX_STREAMS counts a stream done when its answer is complete, as HTTP/2
  does, so a client never waits for the acknowledgement of answers it has
  (256 stream entries a connection). baseline-h3: 1.29M -> 1.47M req/s on
  8 cores.
- **HTTP/2, HTTP/3:** a request's path 16% shorter in instructions; a
  repeated Huffman string (a client's :path, which encoders never index)
  copied, not decoded; static tables looked up by hash.
- **HTTP/1.1:** the strict parser checks the method, the target and field
  names 32 bytes at a time.
- **epoll:** a listening socket for each worker (SO_REUSEPORT): on 64 cores
  short-lived connections had every worker try one contended accept queue;
  a read of the client that came short is not followed by one that can only
  say EAGAIN; held requests (handler holds, `fault delay=`) answered on time,
  waits to the microsecond with epoll_pwait2 (Linux 5.11+).
- **gzip:** about twice as fast for the same output: the hash is no longer
  cleared for each answer, matches are compared eight bytes at a time, codes
  come from tables and go out in one write, CRC-32 eight bytes a step.

### Fixed

- **epoll:** a request body that came while its backend was connecting was
  never read: the request hung until the client gave up.
- **mirror:** a copy whose shadow was still connecting lost the body that
  came meanwhile.
- **QUIC:** answers batched with a path MTU probe larger than the path were
  lost until the loss timer found them (a 10 ms stall a few times a second);
  timers to the microsecond.

## 0.2.0 — 2026-11-20

Much faster over TLS, HTTP/2 and HTTP/3, handler modules, files kept in
memory, and the fixes the external conformance suites (tlsfuzzer, h2spec,
h3spec, RFC 9111 cache tests) asked for. No configuration from 0.1.0 has to
change.

### Install

```sh
curl -fsSL https://raw.githubusercontent.com/Lu4nScr1pt1ng/okena/v0.2.0/scripts/install.sh | sh
docker run -p 8080:8080 ghcr.io/lu4nscr1pt1ng/okena:0.2.0
```

Or download `okena-0.2.0-linux-x86_64.tar.gz` below and check it against its
`.sha256`.

### New

- **Handler modules:** code assembled into okena itself
  (`make MODULES="a.inc b.inc"`, `route ... { handler NAME }`), as nginx's
  modules are compiled into nginx: request bodies up to 1 MiB over HTTP/1.1,
  HTTP/2 and HTTP/3, answers held on okena's timers, the route's compression,
  head lines and trailers of the handler's own (gRPC's `grpc-status`).
- **`files ... memory=SIZE`:** the files a route serves kept in memory, one
  store shared by every worker (one copy however many CPUs), sent from there
  without a copy, a small file in the same TLS record as its head.
- **`okena { date on|off }`:** the Date field okena writes (on by default, as
  RFC 9110 asks).
- **Cache:** a stale copy with a validator is revalidated (304 freshens it);
  `Vary` on fields `vary=` does not name keeps one variant; Age, Date and
  Expires as RFC 9111 counts them; invalidation; `CDN-Cache-Control`.
- **TLS:** `cert ... missing=skip` (a listener opened only when its files are
  there); `reload on-change` watches certificates and keys too.
- **Memory guard:** near the cgroup's memory limit, new streams are refused
  and idle connections closed before the kernel's OOM killer acts.

### Faster

- **HTTP/1.1:** answers to pipelined requests go out together, one write
  (16 at a time: 6x); a read is handled right after its event, while its
  bytes are in the cache.
- **epoll:** a new connection wakes one worker instead of every idle one (64
  workers: short-lived connections were at a third of their rate); sockets
  written with send, past the files' layer.
- **io_uring:** what a completion delivers is taken at once, not after the
  whole batch (HTTP/2: up to 19% more).
- **HTTP/2:** HPACK's dynamic table on the way out; END_STREAM on the body's
  last DATA frame; a batch's HEADERS first, then its DATA (a client decodes
  them in one run: 6% fewer of its cycles an answer); a small body okena
  answers itself goes without content-length (RFC 9113 8.1.1), kept for a
  HEAD, a larger body and a backend's answer; on epoll a full connection
  buffer is written at once and the stream goes on; handler answers written
  in a per-worker area.
- **HTTP/3:** QPACK's dynamic table on the way out; the answers in the
  datagram that carries the ACK (half the datagrams); frame lengths in as
  few bytes as they take; many answers in a datagram; large datagrams where the path takes them (path MTU probing up
  to 60000 bytes), segmented sends of one size; a send batch's datagrams one
  after another; a stream's send state kept with its connection; bodies from
  the memory store not copied into the send ring.
- **TLS:** RSA signatures by CRT with a fixed window (4x); records sealed in
  a per-worker area and written at once on epoll; AES-GCM sealing in one
  pass (AES and GHASH interleaved) on CPUs without VAES.

### Fixed

- **QUIC:** a worker could crash under load when loss detection followed an
  ACK; CONNECTION_CLOSE sent again to a packet that comes while closing;
  a lost packet of the QPACK decoder stream sent again (after one loss the
  client stopped using its table for the rest of the connection); a
  client's unidirectional stream opened after a higher one is read (its
  QPACK inserts were dropped); transport parameters, frames and TLS messages checked as RFC 9000 and
  9001 ask; HTTP/3 control, QPACK and request stream rules (h3spec 85/85).
- **TLS:** alerts where RFC 8446 asks for them (protocol_version,
  missing_extension, illegal_parameter...), a client's KeyUpdate,
  compress_certificate checked, 0-RTT before a HelloRetryRequest skipped, a
  Finished arriving in pieces, P-256 key shares checked (tlsfuzzer).
- **HTTP:** Date on okena's own heads, strict chunk extensions, 400 for
  request content codings; WebSocket over an https listener; a broken h2c
  preface closed.

### License

okena is now under the **Apache License 2.0** (`Apache-2.0`), from AGPL-3.0-only:
use, modify and embed it anywhere, commercially too, with an explicit patent
grant. 0.1.0 stays as it was published (AGPL-3.0-only).

## 0.1.0 — 2026-11-19

The first release: one static binary of about 1 MB for Linux on x86-64, no
libc and no dependencies, and a container image built `FROM scratch`.

### Install

```sh
curl -fsSL https://raw.githubusercontent.com/Lu4nScr1pt1ng/okena/v0.1.0/scripts/install.sh | sh
docker run -p 8080:8080 ghcr.io/lu4nscr1pt1ng/okena:0.1.0
```

Or download `okena-0.1.0-linux-x86_64.tar.gz` below and check it against its
`.sha256`. Linux 6.1 or later (6.12 LTS for every feature); io_uring is used
when the kernel allows it, epoll otherwise.

### What it does

- **Load balancing (L4 and L7):** TCP and UDP proxying; least-request (the
  default), peak-EWMA, round-robin, least-connections, random, Maglev, ring
  hash and source hash; weights, backups, slow start, bounded loads;
  zone-aware balancing (`okena { zone }`, endpoints' zones from Kubernetes);
  active health checks (TCP, HTTP, gRPC, UDP, with `send=` and `match=`),
  outlier ejection, retry budgets, adaptive concurrency, sticky sessions;
  PROXY protocol v1/v2 in and out; XDP balancing with direct server return.
- **Reverse proxy:** HTTP/1.1, HTTP/2 and HTTP/3 to clients; HTTP/1.1, HTTP/2
  and FastCGI to backends; routing by host, path, regular expression, method,
  header, query, cookie, client address, country, ASN or TLS fingerprint
  (JA4); rewrites, redirects, static files with sendfile (and directory
  listings with `browse=on`), PHP-FPM, WebSocket, gRPC and gRPC-Web,
  gzip/Brotli/zstd compression, caching in memory and on disk.
- **API gateway:** JWT (ES256/384, RS256/384/512, PS256/384/512, EdDSA,
  HS256; JWKS by URL), API keys, Basic (bcrypt files too), mTLS, forward
  auth with login redirects; rate limits and quotas (per client, key, user
  or claim; shared across a fleet; `RateLimit-*` headers); CORS; idempotency
  keys; signed URLs; traffic splitting, mirroring, hedging, fault injection;
  addons in any language (Python, Go, Rust, C SDKs), proxy-wasm plugins,
  Envoy's ext_authz/ext_proc, a Coraza WAF, OIDC login, gRPC-JSON
  transcoding.
- **Forward proxy:** CONNECT tunnels to the destinations a route lists, with
  `Proxy-Authorization`; private and link-local addresses refused unless
  allowed.
- **TLS:** TLS 1.3 and 1.2 of its own, post-quantum key exchange
  (X25519MLKEM768), automatic certificates over ACME (HTTP-01, TLS-ALPN-01,
  DNS-01 with Cloudflare, Route 53 or RFC 2136), OCSP stapling, Encrypted
  Client Hello, SNI routing without decrypting, kTLS, TLS to backends.
- **Kubernetes:** Gateway API (HTTPRoute, GRPCRoute, TLSRoute, TCPRoute,
  UDPRoute) and Ingress, with ingress-nginx's common annotations (canary,
  auth-url, rewrite-target, ssl-redirect, CORS, limits...); a Helm chart.
- **Operations:** reloads and binary upgrades without dropping a connection;
  routes changed at runtime (CLI and HTTP API); service discovery (DNS, SRV,
  files, Docker, Kubernetes, Consul); Prometheus metrics and metrics pushed
  over OTLP; JSON access logs to files, syslog or OTLP; OpenTelemetry tracing
  (W3C Trace Context and B3); a live dashboard; alerts to webhooks, Slack and
  Telegram; systemd notify and socket activation.
- **Safety:** each kind of process under its own seccomp filter (no
  `execve`, no executable memory), privileges dropped, Landlock around files,
  strict HTTP parsing, a watchdog and a quarantine for requests that crash a
  worker.

See [docs/BENCHMARK.md](docs/BENCHMARK.md) for how it compares with HAProxy,
nginx, Envoy, Traefik and Caddy.

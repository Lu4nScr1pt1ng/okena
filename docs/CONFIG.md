# Configuring okena

okena reads one file, `/etc/okena/okena.conf` unless you pass `-c FILE`. The
language is small and strict: every directive is checked before anything
runs, an unknown word is an error with a suggestion, and a value always
carries its unit. Everything has a default, so you write only what you want
to change.

This page starts with a working config and builds up from there. The second
half is a reference, ordered by what you are trying to do.

**Contents**

1. [A first configuration](#a-first-configuration)
2. [How a configuration is shaped](#how-a-configuration-is-shaped)
3. [Syntax](#syntax)
4. [Listeners: `http`, `tcp`, `udp`](#listeners)
5. [TLS](#tls)
6. [Hosts and routes](#hosts-and-routes)
7. [What a route can do](#what-a-route-can-do)
8. [Pools and backends](#pools-and-backends)
9. [Protocols: HTTP/2, HTTP/3, gRPC, WebSocket](#protocols)
10. [The `okena` block](#the-okena-block)
11. [Metrics, logs, traces and alerts](#metrics-logs-traces-and-alerts)
12. [The edge: XDP, VRRP, anycast, Kubernetes](#the-edge)
13. [Running okena](#running-okena)
14. [Recipes](#recipes)
15. [Limits at a glance](#limits-at-a-glance)

---

## A first configuration

A reverse proxy for an app on port 3000:

```nginx
http :80 {
    route /* { to 127.0.0.1:3000 }
}
```

Check it, see it with every default filled in, then run it:

```sh
okena check okena.conf        # exit 0 when it is valid
okena explain okena.conf      # the config as okena will run it
okena -c okena.conf
```

`okena explain` shows the main settings as okena will run them, with every
default filled in: the `okena` block, pools, listener limits and timeouts, TLS
versions, and each route's target and retries. It's a view, not a file to
copy: route filters, certificates and the like aren't shown, and inline pools
appear as `pool (inline 0)`, `pool (inline 1)` and so on (routes using them
say `to pool (inline)`).

The same with HTTPS, a certificate from Let's Encrypt renewed by okena, and
HTTP redirected to HTTPS:

```nginx
http :80 { route /* { respond 404 } }   # see below

http :443 {
    tls { auto }
    host example.com www.example.com {
        route /* { to 127.0.0.1:3000 }
    }
}
```

The `:80` listener is needed for two things okena does on its own, before any
route: answering Let's Encrypt's HTTP-01 challenge, and redirecting every name
it has a certificate for to `https://` with a 308. Its route only sees what is
left: requests for other names.

A TCP load balancer in front of two database replicas:

```nginx
tcp :5432 {
    to 10.0.0.11:5432 10.0.0.12:5432
}
```

Each of these already has health tracking, keep-alive pools, retries for
safe requests, timeouts and graceful reloads. The rest of this page is about
changing what they do.

---

## How a configuration is shaped

A connection travels from left to right. HTTP goes through hosts and routes;
`tcp` and `udp` go straight to a pool:

```
            ┌───────────────────── okena ──────────────────────┐
client ───▶ │ http listener ──▶ host ──▶ route ──▶ pool ───────┼──▶ server
client ───▶ │ tcp / udp listener ────────────────▶ pool ───────┼──▶ server
            └──────────────────────────────────────────────────┘
```

| Block | What it is | Example |
|---|---|---|
| `okena { }` | the process: workers, I/O engine, metrics, caches | `okena { workers 4 }` |
| `http ADDR { }` | an L7 listener: HTTP/1.1, HTTP/2, HTTP/3, with or without TLS | `http :443 { ... }` |
| `tcp ADDR { }` | an L4 stream listener, optionally ending or routing TLS | `tcp :5432 { ... }` |
| `udp ADDR { }` | an L4 datagram listener | `udp :53 { ... }` |
| `host NAME { }` | inside `http`: the routes for some host names | `host api.example.com { ... }` |
| `route PATH { }` | inside `http` or `host`: what to do with matching requests | `route /api/* { ... }` |
| `pool NAME { }` | a named set of backends and how to use them | `pool api { server 10.0.0.1:8080 }` |

`host` is optional: routes written straight in the listener serve any name.
Two more blocks stand alone at the top, `policy` (reusable route settings) and
`alerts`, plus the one-line `vrrp` directive.

**A setting lives in the block of the layer it acts on.** Connection limits
and idle timeouts are on the listener. Certificates are always in a `tls { }`
block, whether the listener is `http` or `tcp`. Header rules and auth are on
routes. How to connect to backends is on the pool. A TCP listener has no
routes and a route has no TCP options: most misplaced settings are errors
rather than settings that silently do nothing.

`to` takes either `pool NAME` or addresses. Addresses written inline become
a pool of their own with the default settings:

```nginx
route /app/* { to 127.0.0.1:3000 127.0.0.1:3001 }  # an inline pool
route /api/* { to pool api }                        # a named one
```

---

## Syntax

```nginx
directive argument argument key=value {
    nested directive
}
```

* A directive ends at a newline or at `;`. Blocks open with `{` on the
  directive's line. After a closing `}`, start a new line or write `;` before
  the next directive.
* `#` starts a comment.
* Quote a value when it has spaces, `{`, `}` or `;` in it, or starts with `#`:
  `respond 200 "all good"`, `header set x-color "#fff"`. Inside quotes, `\"`,
  `\\`, `\n` and `\t` work. Single quotes are not quotes.
* Options are `key=value` on the line. Many directives with options
  (for example `connect`, `queue`, `outlier`, `health`, `sticky`, a pool's
  `tls`, a route's `timeout`, `hedge`, `cors`, `limit`, `fault`,
  `idempotency`, `drain`) can also be written as a block, one option per line;
  flags without `=` stay on the line (`cors credentials { ... }`). These two are
  the same:

  ```nginx
  connect timeout=1s warm=4 max=256
  connect {
      timeout 1s
      warm 4
      max 256
  }
  ```

* `include "conf.d/*.conf"` inserts files in sorted order, as if written
  there. It goes at the top level only; the path is relative to the file that
  includes it; `*` and `?` work in the last part of the path, and a pattern that
  matches nothing is fine. Includes can nest up to 16 deep.
* `${env:NAME}` in any value (a word, a quoted string, `key=value`) is the
  environment variable NAME; `${env:NAME:-DEFAULT}` gives DEFAULT when NAME
  isn't set, and a name that isn't set without one is an error at its place.
  Values come from okena's own environment as it started: a reload compiles
  with it, not with the shell that runs `okena reload`, while `okena check`
  and `okena explain` use their own. `okena fmt` and `last_good`'s copy keep
  `${env:...}` as written, so a secret passed this way doesn't land in a file.
  Other `$` text is left alone; `include` paths don't expand.

  ```nginx
  http :${env:PORT:-8080} {
      route /api/* { header set x-api-key ${env:API_KEY}; to pool api }
  }
  ```

### Units

Every number that has a unit says it:

| Kind | Written as |
|---|---|
| time | `250ms`, `30s`, `5m`, `2h`, `1d`; `50us` where microseconds make sense |
| size | `512B`, `16KiB`, `4MiB`, `2GiB`, `1TiB` (binary units, the unit is required) |
| rate | `100/s`, `3000/m`, `10000/h` (`limit` also takes `/d`) |
| share | `20%` |

### The command line and `OKENA_CONFIG`

The same language works without a file. On the command line and in
`OKENA_CONFIG` (not in a file), a listener with a single directive may drop
its braces, and blocks may follow each other on one line:

```sh
okena tcp :5432 to db1:5432 db2:5432
okena 'okena { workers 2 } tcp :5432 to db1:5432'
okena 'http :80 { route /* { to app:3000 } }'
OKENA_CONFIG='http :80 { route /* { to app:3000 } }' okena
docker run --network host okena tcp :5432 to db:5432
```

### When something is wrong

`okena check` reports syntax and schema errors like a compiler: file, line,
column, the line itself, and a suggestion when there is a close match. Some
checks on values (a directory that doesn't exist, an option out of range)
print only the message, naming the directive.

```
okena.conf:3:9: error: unknown directive `timout`
     3 |         timout { idle 30s }
       |         ^^^^^^
       = help: did you mean `timeout`?
```

A reload whose config does not check never replaces the running one.
`okena fmt -w okena.conf` rewrites a file with canonical indentation and
spacing, and leaves comments where they are.

---

## Listeners

A listener is a keyword (`http`, `tcp`, `udp`) followed by up to 256
addresses:

```nginx
http :80 { ... }                    # port 80 on every address, IPv4 and IPv6
http :80 :8080 { ... }              # two ports, one set of routes
tcp 10.0.0.5:5432 { ... }           # one address
tcp 0.0.0.0:6379 [::1]:6379 { ... } # IPv4 everywhere, IPv6 loopback only
```

`:PORT` listens on every address, both families.

### Limits and timeouts

```nginx
limits {
    connections 100000      # open at once, shared out among the workers (default: auto, as many as the file limit allows)
    per_source 256          # per client address (tcp and http only)
}
timeout {
    idle 60s                # http 60s, tcp 1h, udp 30s
}
mss 1400                    # tcp and http: clamp TCP segments (tunnels that drop ICMP)
```

`connections` is divided evenly among the workers (rounded up): each worker
refuses past its share. See [Per worker or per
instance](#per-worker-or-per-instance) for every limit.

### `http`

```nginx
http :443 {
    tls { auto }
    http2 on                         # off by default
    http3 on                         # off by default; needs tls
    trusted_proxies 10.0.0.0/8       # whose X-Forwarded-For to believe
    access_log /var/log/okena/access.log
    limits { body_size 10MiB }
    timeout { header 10s; body_idle 30s; response 30s; idle 60s }

    route /api/* { to pool api }
    route /* { files /srv/site }
}
```

| Timeout | Default | What happens when it runs out |
|---|---|---|
| `header` | 10s | the request head did not arrive in time: 408 (a connection that sent nothing is just closed) |
| `body_idle` | 30s | a body stalled in either direction: 408 for a request body; a client that stops reading is let go |
| `response` | 30s | the backend sent no response head: 504, or another try if the route's `retry` allows |
| `idle` | 60s | a keep-alive connection waited this long for its next request |

`header`, `body_idle` and `response` take fractions of a second
(`response 400ms`) and are kept to the millisecond. A timeout in whole
seconds is checked once a second, so it runs out up to a second late,
never early; one with a fraction wakes the worker at its millisecond. On a
`tcp` listener, `header` bounds its TLS handshake and its PROXY header.

`limits { body_size SIZE }` caps request bodies (no cap by default; larger
values are cut to 4 GiB). A route or a host block can say its own with
`body_size SIZE` (or `body_size off`), the route's over the host's over the
listener's, so uploads get room without the rest of the API getting it:
`route /upload/* { body_size 2GiB; to pool files }`. A `Content-Length` over it is a 413 before anything reaches a
backend, and a chunked body gets the 413 once it grows past it. A request
head is at most 16 KiB (431 past that, 414 when the request line alone is too
long).

**Client addresses.** By default the client is the TCP peer, and any
`X-Forwarded-*` field (`-For`, `-Proto`, `-Host`, `-Port`, `-Prefix` and the
rest of the family), `Forwarded`, `X-Real-IP`, `True-Client-IP`,
`CF-Connecting-IP`, `X-Host`, `X-Original-Host`, `X-Original-URL` and
`X-Rewrite-URL` the client sent are dropped: a backend that builds its links
or picks its path from them would take the client's word, and a cache keyed
on the target would keep that answer for everyone. okena writes its own `X-Forwarded-For`, `X-Forwarded-Proto` and
`X-Request-Id`. With `trusted_proxies`, a peer in that list has its
`X-Forwarded-For` kept and extended, and the client becomes the rightmost
address in the chain that is not itself trusted. Logs, limits, `allow`/`deny`
and `client.ip` all use that address.

```nginx
trusted_proxies cloudflare                    # Cloudflare's published ranges, built in
trusted_proxies 10.0.0.0/8 file:/etc/okena/lb-ranges.txt
```

`okena ranges cloudflare` prints the built-in list.
`contrib/ranges/update.sh PATH` fetches the current one into a file, for
cron.

**Headers for every route.** `header`, `response header`, `compress` and
`headers preset=` can stand on the listener or a `host` block and then apply
to every route below. The listener's rules run first, then the host's, then
the route's, so the route has the last word.

**One canonical name.** `canonical example.com` sends `www.example.com` to
`example.com` with a 301, keeping scheme, port and path (`canonical
www.example.com` goes the other way). Other names and requests by IP address
are left alone.

### `tcp`

```nginx
tcp :5432 {
    to pool db
    limits { connections 20000; per_source 100 }
    timeout { idle 1h }
    proxy_protocol send v2           # tell the backend who the client is (v1 or v2)
}
```

Bytes are relayed in both directions with backpressure, half-close and
graceful drain.

**Who may connect.** `allow` and `deny` work on `tcp` and `udp` listeners as
on routes (ranges, `file:`, `cloudflare`, `country:` with GeoIP): a refused
TCP client is closed before a backend is asked, a refused UDP datagram is
dropped (judged once per flow, not per datagram). Behind `proxy_protocol
accept`, the header's client is the one judged. Refusals show in
`okena_listener_refused_total{reason="denied"}`.

```nginx
tcp :5432 {
    allow 10.0.0.0/8
    deny 10.66.0.0/16
    to pool db
}
```

**Behind another balancer.** `proxy_protocol accept` reads the PROXY header
(v1 or v2) that a balancer in front writes before the connection's first byte
(AWS NLB, HAProxy, Cloudflare Spectrum, another okena), on `tcp` and `http`
listeners. The client it names is the client everywhere: logs,
`X-Forwarded-For`, `allow`/`deny`, limits, `per_source`, `source-hash`, and the
header okena sends on with `proxy_protocol send`.

```nginx
tcp :5432 {
    proxy_protocol accept 10.0.0.0/8          # only these peers send one
    proxy_protocol send v2                    # and the backend learns it too
    to pool db
}
http :80 {
    proxy_protocol accept                     # every peer must send one
    route /* { to pool web }
}
```

With addresses (the same forms as `trusted_proxies`: ranges, `cloudflare`,
`file:PATH`), only those peers may send a header and anyone else is served as
a direct client; without them every connection must start with one. A
connection whose first bytes are not a valid header, or that does not finish
it within the header timeout, is closed. `LOCAL` (v2) and `UNKNOWN` (v1), what
balancers send for their own health checks, keep the connection's addresses.
A v2 header's TLVs are kept for the connection (and its HTTP/2 streams) and
given to routes and logs:

| Name | TLV |
|---|---|
| `proxy.authority` | the host name the client asked for (its SNI) |
| `proxy.unique_id` | the balancer's id of the connection, in hex |
| `proxy.alpn` | the protocol the client chose |
| `proxy.ssl_version` | the TLS the client spoke to the balancer |
| `proxy.aws_vpce` | the AWS VPC endpoint (PrivateLink) it came by |
| `proxy.azure_linkid` | Azure Private Link's LinkID |
| `proxy.gcp_psc` | GCP Private Service Connect's connection ID |

```nginx
route /api/* {
    match proxy.aws_vpce=vpce-0a1b2c3d { to pool partner-a }  # by the endpoint a customer uses
    header set x-lb-conn "${proxy.unique_id}"
    to pool api
}
```

The access logs (http and tcp) carry them as a `"proxy"` object. A text TLV
with a byte that is not printable ASCII is dropped, so a header never gets a
line break from the network; v1 and `LOCAL` headers have none. Only what the
header covers is taken from the
socket, so a request, a TLS handshake or an L4 stream sent with it goes on
untouched. HTTP/3 has no PROXY protocol (it is UDP). A `tcp` listener can also end TLS or route it by name without
decrypting it, see [TLS on a `tcp` listener](#tls-on-a-tcp-listener). With
`mode xdp` it runs in the kernel, see [XDP](#xdp-load-balancing-in-the-kernel).

**Transparent proxying.** A `tcp` listener with `transparent` takes the
connections a firewall rule sends it and relays each to where its client
meant it to go, as a sidecar or a middlebox does; everything else a `tcp`
listener does (allow/deny, limits, limit_rate, access logs, TLS) applies:

```nginx
tcp :15001 { transparent }          # REDIRECT/DNAT: the destination is SO_ORIGINAL_DST
tcp :15002 { transparent tproxy }   # TPROXY: the address it was accepted on
```

```sh
# outbound traffic of a host or a pod, except okena's own (its user)
nft add rule ip nat output meta skuid != okena tcp dport != 15001 redirect to :15001
```

A listener with `transparent` takes no `to`. A connection that was not sent
by such a rule (it has no original destination, or it is the listener's
own) is closed: it would loop. Exclude okena's own connections from the rule
(by its user, as above), or they come back to it. `tproxy` needs
CAP_NET_ADMIN at start (IP_TRANSPARENT on the listening socket) and the
usual `ip rule`/`ip route local` set-up. The access log names `original`
as the upstream.

### `udp`

```nginx
udp :53    { to pool dns;  responses 1; timeout { idle 5s } }    # one answer per query
udp :514   { to pool logs; responses 0 }                          # no answers expected
udp :27015 { to pool game; timeout { idle 2m } }                  # a long-lived flow
```

Each client is a *flow*, kept on the server it was given until it goes quiet
for `timeout { idle }` (30 s by default). `limits { connections N }` is the
number of flows; when it is full, an idle flow makes room, and flows in use
are never pushed out.

* `responses N` ends a flow at its Nth answer (DNS: `responses 1`).
  `responses 0` expects none, and such flows don't use a socket each.
* A flow that expects answers has its own connected socket, so only its
  backend can answer it. An ICMP "port unreachable" counts as a failed
  connect.
* When its server goes down, a flow moves on its next datagram.
* A listener bound to every address answers from the address the client
  wrote to.
* A reload hands the sockets over with their queued datagrams.

The same port can be both `tcp` and `udp`, but not `udp` and `http3`.

---

## TLS

TLS is always a `tls { }` block. On an `http` listener it makes HTTPS (and
allows HTTP/2 by ALPN and HTTP/3). On a `tcp` listener it ends TLS and sends
plaintext to the backend, or, with `tls passthrough`, routes by name without
decrypting.

okena has its own TLS 1.3 and 1.2, both directions, with no OpenSSL.

### Certificates from files

```nginx
tls {
    cert /etc/okena/example.pem key=/etc/okena/example.key
    cert /etc/okena/other.pem   key=/etc/okena/other.key
}
```

The PEM holds the chain, leaf first. Keys may be EC P-256, RSA or Ed25519
(Ed25519 only goes to clients that ask for it, which browsers don't, so pair
it with an EC certificate). With several certificates, the client's SNI picks
the one whose subjectAltName names the host, exact first, then `*.parent`.
The first one is the default. When the client sent SNI, a request whose
`Host` the chosen certificate doesn't cover gets 421, which stops domain
fronting.

With a single certificate you can also write the key on its own line:
`cert FILE` and `key FILE`. When a name has both an ECDSA and an RSA
certificate, clients that only take RSA get the RSA one.

### Automatic HTTPS

`tls { auto }` gets a certificate from an ACME CA for every name in the
listener's `host` blocks, and renews it. Without an `okena { acme ... }`
line, the CA is Let's Encrypt and certificates live in `/var/lib/okena/acme`.
Each name is one certificate, and an instance holds 4096 configured ACME
certificates at most (for more names, or names not known in advance, use
`on_demand`). Wildcard names (`*.example.com`) need `challenge=dns-01`; with HTTP-01
they are skipped. Without any `host` block, `auto` has no name to ask for.

```nginx
http :80  { route /* { respond 404 } }        # challenge and redirect; 404 for anything else

http :443 {
    tls { auto }
    host example.com www.example.com { route /* { to pool web } }
    host api.example.com             { route /* { to pool api } }
}
```

To name the certificates yourself, or to use a CA other than Let's Encrypt,
declare the CA in the `okena` block (with no such line, `auto` uses Let's
Encrypt; once you write it, `ca=` is required) and list names with `acme
NAME...` (each line is one certificate, up to 15 names):

```nginx
okena { acme /var/lib/okena/acme ca=https://acme-v02.api.letsencrypt.org/directory }

http :443 {
    tls {
        acme example.com www.example.com
        acme api.example.com
    }
    route /* { to pool web }
}
```

Until the first certificate arrives, the listener serves one it signs itself
for 7 days, so it is up from the start. Every name okena gets a certificate
for is redirected from plain HTTP to HTTPS with a 308. `redirect off` in the
`tls` block turns that off. An `http :80` listener must exist for HTTP-01 and
for the redirect; okena answers the challenge before any route. okena doesn't
check that it exists: without it, HTTP-01 orders fail and nothing is
redirected.

**Choosing the CA and the challenge** is done once, in the `okena` block:

```nginx
okena {
    acme /var/lib/okena/acme ca=https://acme-v02.api.letsencrypt.org/directory email=ops@example.com
}
```

| Option | Meaning |
|---|---|
| `ca=URL` | the CA's directory URL (required on this line, even for Let's Encrypt) |
| `email=ADDR` | the account contact |
| `trust=FILE` | the CA's anchor, for a private CA (otherwise the system's roots) |
| `challenge=` | `http-01` (default), `tls-alpn-01` (port 443 only, no port 80) or `dns-01` (nothing needs to be reachable; required for wildcards) |
| `eab=FILE` | external account binding, `KID:HMAC_KEY` on one line (ZeroSSL, Google, most private CAs) |
| `fallback=URL` `fallback_trust=` `fallback_eab=` | a second CA, used at once when an order with the first fails |
| `staging=URL\|off` | after a failure, the next order is tried on a staging CA first, so a broken name doesn't burn production rate limits: Let's Encrypt's staging when `ca=` is Let's Encrypt, otherwise only the one you name |
| `shared=on` | several instances share the directory (a volume, NFS): one orders, the others pick it up |

DNS-01 talks to your DNS provider:

```nginx
okena { acme /var/lib/okena/acme ca=https://acme-v02.api.letsencrypt.org/directory challenge=dns-01 dns=cloudflare dns_token=/etc/okena/cf.token }
```

| `dns=` | Credentials | Notes |
|---|---|---|
| `cloudflare` | `dns_token=FILE`: an API token with Zone.DNS edit | `dns_api=` for another endpoint |
| `rfc2136` | `dns_server=HOST:PORT dns_key=FILE`, the key as `nsupdate -y` takes it | BIND, Knot, PowerDNS; TSIG HMAC-SHA256 over TCP |
| `route53` | `dns_key=FILE`: `ACCESS_KEY_ID:SECRET[:SESSION_TOKEN]` | needs ListHostedZonesByName, ChangeResourceRecordSets, GetChange |
| `digitalocean` | `dns_token=FILE`: a token with domain write | |
| `gandi` | `dns_token=FILE`: a personal access token (LiveDNS) | a wildcard and its parent share one record set: both values go in it |
| `desec` | `dns_token=FILE` | records at deSEC's least TTL (3600 s); `dns_wait` 60 s by default |
| `porkbun` | `dns_key=FILE`: `APIKEY:SECRETKEY` | API access on for the domain |
| `acme-dns` | `dns_api=URL dns_key=FILE`: the JSON its `/register` answered | each `_acme-challenge.NAME` a CNAME to that account's `fulldomain`; it keeps two values, so one account proves a name and its wildcard |
| `httpreq` | `dns_api=URL`, and `dns_key=FILE` with `USER:PASSWORD` if it asks | lego's protocol: `POST URL/present` and `URL/cleanup` with `{"fqdn":"_acme-challenge.NAME.","value":"..."}`; a small hook of yours reaches any DNS (Google Cloud DNS, Azure, Hetzner...) |

`dns_wait=` (20 s by default) is how long to wait for the record to spread,
and `dns_trust=FILE` the provider API's CA, when it isn't a public one.

**Renewal.** A certificate is renewed when two thirds of its life has passed,
with some jitter, or inside the window the CA asks for when it supports ARI
(RFC 9773). Failed orders back off from a minute up to six hours, and the old
certificate is served meanwhile. okena reloads itself to pick up a new
certificate (a reload: see [Reloads](#reloads-drains-and-upgrades)).

**On demand.** For platforms where customers bring their own domains,
`on_demand` gets a certificate the first time a client asks for a name:

```nginx
okena { acme /var/lib/okena/acme ca=https://acme-v02.api.letsencrypt.org/directory }

http :443 {
    tls { on_demand *.customers.example.com ask=http://127.0.0.1:9000/allowed max=64 }
    route /* { to pool tenants }
}
```

It needs the CA declared with `okena { acme ... }`, and a pattern, an `ask=`
URL, or both, so that strangers can't make okena spend the CA's limits.
`ask=` (an `http://` URL, usually a local service of yours) receives `GET
URL?domain=NAME`, and only a 200 allows the order. `max=` caps how many names
it will get certificates for (262144 at most, the default). Certificates are
kept in a table shared by the workers and found by the name's hash: a
handshake looks at one slot or a few, however many names there are, and
memory is used only as certificates are stored (about 8 KiB each). The
handshake waits up to 15 s for the certificate; past that it goes on with the
listener's default certificate.

### Certificates for development

`local NAME...` signs certificates with a CA of okena's own, kept in
`/var/lib/okena/ca` (or `okena { local_ca DIR }`):

```nginx
http :443 {
    tls { local localhost app.test *.app.test 127.0.0.1 }
    route /* { to 127.0.0.1:3000 }
}
```

`okena trust` adds that CA to the system trust store (Debian, Ubuntu, Alpine,
Fedora, RHEL, openSUSE, Arch). `okena trust remove` takes it out. Firefox has
its own store and the command tells you how to add it there. For a one-off
certificate: `okena cert selfsigned DIR a.test b.test days=30`, and for a CSR
to send to a CA: `okena cert csr DIR a.example.com`.

### Versions, ALPN and kTLS

```nginx
tls {
    cert /etc/okena/site.pem key=/etc/okena/site.key
    versions 1.3                 # default: 1.2 1.3
    alpn h2 http/1.1             # in order of preference; h2 here turns HTTP/2 on
    ktls on                      # hand records to the kernel (default off on http)
}
```

* `cert FILE key=FILE missing=skip`: when the files aren't there, that
  listener isn't opened (okena says so) instead of okena refusing to start;
  with `reload on-change` it opens once they come (a pair only some
  deployments mount).
* `versions 1.3` refuses TLS 1.2 clients. HTTP/3 needs 1.3.
* `alpn h2` offers HTTP/2 and so turns it on; with `http2 off` written, it's
  an error. `alpn h2` alone refuses clients that offer only HTTP/1.1 (one that
  offers no ALPN at all still speaks HTTP/1.1).
* TLS 1.3 suites: AES-128-GCM, ChaCha20-Poly1305 (when the client puts it
  first) and AES-256-GCM. TLS 1.2: ECDHE with ECDSA or RSA, the same AEADs,
  extended master secret. No CBC, no RSA key exchange, no SHA-1, no
  renegotiation.
* Key exchange: X25519MLKEM768 (post-quantum hybrid), X25519 and P-256.
* By default okena seals records itself, which costs about 1.5% against
  plaintext. `ktls on` moves them to the kernel (`modprobe tls`), which
  enables zero-copy file and cache bodies over TLS but costs more per
  request. A `tcp` listener that ends TLS always uses kTLS, so it needs the
`tls` kernel module.
* Certificate compression (RFC 8879, brotli and zlib) needs no
  configuration.
* Session tickets are on. Without a file, okena makes its own key, rotates it
  every hour and still accepts the previous one. For a fleet, share keys with
  `okena { ticket_keys FILE }`: base64 32-byte keys (`openssl rand -base64
  32`), the first line sealing new tickets and the second, if any, still
  opening old ones. With a file okena doesn't rotate: you rewrite it (it is
  read again each second).

### OCSP stapling

Stapling is on for any certificate that names an OCSP responder. okena fetches
and verifies the response, refreshes it halfway to its `nextUpdate`, and never
staples a stale one. A revoked ACME certificate is renewed at once. `ocsp off`
in a `tls` block turns it off.

### Client fingerprints (JA4)

okena can fingerprint each TLS client by its first ClientHello, with
[JA4](https://github.com/FoxIO-LLC/ja4): `t13d1516h2_8daaf6152771_e5627efa2ab1`
is TCP, TLS 1.3, SNI sent, 15 cipher suites, 16 extensions, ALPN h2, then a
hash of the cipher suites and one of the extensions and signature
algorithms. The extensions' order isn't part of it, so a browser that
shuffles them keeps one fingerprint. Over HTTP/3 it starts with `q`. Each
HTTP/2 or HTTP/3 stream has its connection's.

```nginx
route /* {
    match tls.ja4=t13d190900_9dc949149365_97f8aa674fd9 { respond 403 }   # a known scraper
    limit 50/s key=tls.ja4                    # one bucket per client build
    header set x-ja4 "${tls.ja4}"             # tell the backend
    to pool app
}
```

It's computed only when the configuration uses it (`match tls.ja4`,
`key=tls.ja4`, `${tls.ja4}`), or with `okena { ja4 on }` for the access log
alone; then each log line has `ja4`. A plain-HTTP request has none (an empty
value).

### Client certificates (mTLS)

```nginx
http :443 {
    tls {
        cert /etc/okena/server.pem key=/etc/okena/server.key
        client_ca /etc/okena/clients.pem required crl=/etc/okena/clients.crl
    }
    route /admin/* { auth mtls identity=x-admin; to pool admin }
}
```

`required` (the default) refuses a handshake without a valid certificate.
`optional` lets it through, and routes with `auth mtls` answer 401. Chains
are verified against the CAs in the file, with dates, key usage and the
`crl=` revocation lists. The certificate's commonName goes to the backend in
`x-user-id` (or `identity=`). TLS 1.3 and 1.2 both ask for one, and so does
HTTP/3's QUIC handshake; a resumption on any of them is the same client
again, without a certificate (none is asked). Such a listener takes no 0-RTT.

**What the certificate says.** Header values, redirects, `match` and the
access log read it through variables:

```nginx
route /api/* {
    header set x-forwarded-client-cert ${tls.client.xfcc}   # Envoy's format
    header set x-ssl-client-s-dn "${tls.client.subject}"
    header set x-ssl-client-cert ${tls.client.cert}         # nginx's $ssl_client_escaped_cert
    match tls.client.uri=spiffe://example.com/ns/billing/* { to pool billing }
    to pool api
}
```

| Variable | Value |
|---|---|
| `${tls.client.verify}` | `SUCCESS` when a certificate was verified, else `NONE` |
| `${tls.client.subject}`, `${tls.client.issuer}` | the names as RFC 4514 writes them: `CN=alice,OU=ops,O=Acme\, Inc,C=BR` |
| `${tls.client.cn}` | the subject's commonName |
| `${tls.client.serial}` | the serial number in hex, whole bytes (`0EE1...`) |
| `${tls.client.fingerprint}` | SHA-256 of the certificate, lower-case hex |
| `${tls.client.not_before}`, `${tls.client.not_after}` | `2026-12-04T10:00:00Z` |
| `${tls.client.san}` | every subject alternative name with its kind: `DNS:a.example,URI:spiffe://x/y,email:a@b.example,IP:10.0.0.1` |
| `${tls.client.dns}`, `${tls.client.uri}`, `${tls.client.email}` | the names of one kind, comma-separated |
| `${tls.client.cert}` | the certificate in PEM, URL-encoded |
| `${tls.client.xfcc}` | an `x-forwarded-client-cert` element: `Hash=...;Subject="...";URI=...;DNS=...` |
| `${tls.version}`, `${tls.cipher}` | `TLSv1.3`, `TLS_AES_128_GCM_SHA256` (any TLS listener, client certificate or not) |

What is not there is empty. `header set` replaces what a client sent under
the same name, so a client cannot hand the backend a certificate of its own
making. A resumed session (a ticket) says the same as its first handshake:
the workers keep the certificates their tickets name, and a ticket whose
certificate is gone is not taken (the client shows its certificate again).
Values are made when a request reads them, from the certificate kept for the
connection; a configuration that reads none keeps nothing. Certificates
larger than 4 KiB are verified as any other but not kept: their variables are
empty.

### Encrypted Client Hello

```nginx
okena { ech public.example.com /etc/okena/ech.key }
```

Clients that have okena's ECH config (published in DNS) show only the public
name in the clear; the real name and the rest of the hello travel encrypted.
`okena ech new FILE` makes a key and `okena ech print` prints the value for
the `ech=` parameter of your HTTPS DNS record. List older keys after the
first to keep them working during a rotation.

### TLS on a `tcp` listener

End TLS and pass plaintext (IMAP, a database, anything over TCP):

```nginx
tcp :993 {
    tls { cert /etc/okena/mail.pem key=/etc/okena/mail.key }
    to 10.0.0.30:143
}
```

With `client_ca` the client shows a certificate here too, and with
`proxy_protocol send v2` the backend learns about the TLS from the header's
TLVs, as HAProxy's `send-proxy-v2-ssl-cn` writes them (and okena's own
`proxy_protocol accept` reads them): `PP2_TYPE_AUTHORITY` the name asked
for, `PP2_TYPE_SSL` with its client flags (SSL, a certificate in this
connection, in this session) and verify (0: a certificate verified), and the
sub-TLVs for the version, the certificate's commonName and the suite:

```nginx
tcp :5432 {
    tls { cert /etc/okena/db.pem key=/etc/okena/db.key; client_ca /etc/okena/clients.pem }
    proxy_protocol send v2
    to pool postgres
}
```

**PostgreSQL.** Its clients ask for TLS inside the protocol (an
SSLRequest) rather than starting with a handshake; `starttls postgres` answers
it, so a database gets okena's certificates (ACME included), TLS 1.3 and
`client_ca` without configuring them on the server:

```nginx
tcp :5432 {
    tls { auto; starttls postgres }
    to pool postgres
}
```

The backend gets the plaintext protocol from the StartupMessage on. A
GSSENCRequest gets `N` (the client asks for TLS next); PostgreSQL 17's
`sslnegotiation=direct` (a handshake at once, ALPN `postgresql`) works too.
A client that asks for no TLS (or an old libpq's CancelRequest in the clear)
is closed: such a listener speaks TLS only.

When the backend is done, the client gets a `close_notify` before the end
of the connection, so that it can tell the end from a cut (and keeps its
session for a resumption).

Or route by the name the client asks for, without decrypting:

```nginx
tcp :443 {
    tls passthrough {
        sni api.example.com *.api.example.com to pool api-tls
        sni internal.example.com to pool internal
        default reject                 # or: default to pool fallback
    }
}
```

The ClientHello is read for its SNI and then forwarded untouched, after a
PROXY header when `proxy_protocol send` is set.

Or the other way: clients in plaintext, the backend over TLS (a managed
database or cache that only takes TLS, a service in another network):

```nginx
pool redis-tls { server redis.internal:6380; tls { trust system; sni redis.internal } }
tcp :6379 { to pool redis-tls }
```

okena runs the TLS client handshake with each connection's server (its
certificate checked against the pool's `trust`, the name against `sni`, as
for http listeners), then relays over the kernel's TLS: the bytes move as
on a plain backend. A server that fails the check gets no byte of the
client, and the connection closes. With `proxy_protocol send`, the header
goes first, in the clear, then the handshake. A pool's `tls` and a tcp
listener's own `tls` work together (TLS on both sides). Needs the kernel's
`tls` module, as a tcp listener's own TLS does.

---

## Hosts and routes

### Host blocks

```nginx
http :443 {
    tls { auto }
    host example.com www.example.com {
        route /* { to pool site }
    }
    host *.example.com {               # with tls { auto }: needs challenge=dns-01
        route /* { to pool tenants }
    }
    route /* { respond 404 }           # any other host
}
```

An exact name wins over a wildcard, and a wildcard over the listener's own
routes. Lookup is a hash table probe, so a thousand hosts cost the same as
one.

### Route matching

```nginx
route /healthz { respond 200 "ok" }           # exact
route /api/* { to pool api }                  # prefix
route /api/admin/* GET POST { to pool admin } # a longer prefix, two methods
route ~^/u/(\d+)$ { to pool users }           # a regular expression
route /* { to pool site }                     # everything else
```

For a request, okena looks at:

1. an exact path;
2. regular expressions, in the order written;
3. prefixes, longest first.

A route may list up to 256 paths and methods. When a route matches the path
but not the method, the next shorter prefix is tried. Two routes that could
match the same request the same way are an error at load time.

**Paths are normalized before matching**: `%XX` of unreserved characters
decoded, other escapes upper-cased, `//` folded. Requests that can't be
normalized safely get a 400: `.` and `..` segments, encoded `/` or `\`, raw
`\`, encoded control bytes. The backend gets the path as the client sent it.

**Regular expressions** use a PCRE subset: `.`, classes, `\d \w \s`, anchors,
groups (9 captures), `(?: )`, alternation, `* + ? {n,m}` (lazy too) and `(?i)`.
They compile to an automaton that runs in linear time, so no pattern can make
a worker backtrack. Quote a pattern that has braces, spaces or `;`:
`route "~^/a{2}$"`. To try one out: `okena regex '^/u/(\d+)$' /u/42`.

### `match` blocks

Inside a route, `match` picks a variant by method, header, query, cookie,
client address, country or autonomous system. The first block that fits
wins; a route has at most 1024.

```nginx
route /api/* {
    match header:x-canary=yes {
        to pool api-canary
    }
    match method=POST header:content-type=application/json {
        limit 20/s key=client.ip
    }
    limit 200/s key=client.ip
    to pool api
}
```

| Condition | Meaning |
|---|---|
| `NAME=VALUE` | exact value |
| `NAME=VALUE*` | prefix |
| `NAME=~REGEX` | regular expression |
| `NAME` | present |
| `method=GET,HEAD` | one of the methods |
| `client.ip=10.0.0.0/8` | the client (after `trusted_proxies`) in a range |
| `client.country=BR,PT` | with `okena { geoip FILE }` |
| `client.asn=13335,AS15169` | the client's autonomous system, with `okena { geoip_asn FILE }` |
| `tls.ja4=t13d1516h2_8daaf6152771_e5627efa2ab1` | the client's [JA4](#client-fingerprints-ja4) (`~` for a pattern) |
| `tls.sni=api.example.com` | the name the TLS client asked for (SNI, lower case; `*` and `~` as for headers) |
| `tls.client.uri=spiffe://example.com/*`, `tls.version=TLSv1.3` | the TLS and the client's certificate: any of the [`${tls.client.*}`](#client-certificates-mtls) by its name (`*` and `~` as for headers) |
| `jwt.scope=admin`, `jwt.groups=ops,dev` | a claim of the bearer token, read as `require` reads it (a string's words, an array's elements, a number as written; a dotted path into objects): on a route whose `auth jwt` checks that token |
| `proxy.aws_vpce=vpce-0a1b` | a TLV of the PROXY v2 header (`proxy.authority`, `proxy.unique_id`, ...; `=`, `*`, `~` as for headers) |
| `path=~REGEX` | the normalized path |

NAME is `header:X`, `query:X` or `cookie:X`. Conditions in one block are ANDed.
Any condition is negated with `!`: `match !header:x-key { respond 401 }`,
`match !client.ip=10.0.0.0/8 { ... }`, `match !method=GET,HEAD { respond 405 }`.

`jwt.CLAIM=` reads the claims before `auth` has checked the signature, so
it is taken only where the block's variant has `auth jwt` (the route's, or
its own): a token that is not genuine is refused with a 401 before it goes
anywhere, whichever block its claims picked.
A block replaces what the route says under the same directive name, so an
`auth` on the route still applies in every block. `to`, `redirect` and `split`
count as one name. `limit` is the exception: a block's limits are *added* to
the route's, so a block can't loosen a limit by accident.

### Policies

A `policy` is a named set of route directives, applied with `use`:

```nginx
policy authenticated {
    auth jwt {
        jwks https://auth.example.com/.well-known/jwks.json trust=/etc/okena/idp-ca.pem
        issuer https://auth.example.com
        audience api
        claims sub -> x-user-id
    }
    limit 50/s key=jwt.sub
}

http :443 {
    tls { auto }
    host api.example.com {
        route /v1/* { use authenticated; to pool api }
        route /admin/* { use authenticated; allow 10.0.0.0/8; to pool admin }
    }
}
```

Directives written in the route override the policy's under the same name.
That includes `limit`: unlike in a `match` block, a route's own `limit`
replaces all of the policy's. With two `use` lines, the first wins. A policy
can't use another.

### Where does this request go?

```sh
okena route 'GET https://api.example.com/v1/users/42 x-canary:yes' -c okena.conf
```

prints the listener, route, `match` block, filters and pool (blank for an
inline pool) that would handle
it, using the same code that routes real traffic.

---

## What a route can do

A route does one of three things with a request: forwards it (`to`,
`split`), answers it itself (`respond`, `redirect`, `files`, `php` with
FastCGI), or refuses it (auth, limits, `allow`/`deny`). Everything else
adjusts how that happens.

### Forward

```nginx
to pool api                                  # a named pool
to 10.0.0.1:8080 10.0.0.2:8080               # an inline pool
split stable=95% canary=5% sticky=cookie:okena_split
mirror pool shadow 10%                       # copy 10% of requests, ignore the answers
```

**`split`** shares traffic between 2 to 256 pools, adding up to 100%, in
hundredths of a percent (`stable=99.95% canary=0.05%`). The pool is found by
halves, so 256 cost about what 2 do. Without `sticky=` each request is drawn.
With `sticky=cookie:NAME` a client gets a number from 0000 to 9999 in a cookie
and keeps its pool, so raising a canary from 5% to 10% moves only the next 5%
of clients (a cookie of one or two digits, as older okena gave, is read as a
percent: its client stays where it was). `sticky=header:NAME` hashes a
header. A client can set its own cookie, so use this for releases, not
security.

**`mirror`** sends a copy of a share of requests (all of them without `N%`)
to another pool and discards what it answers. The client never waits for the
shadow. If the shadow falls 64 KiB behind on a body, that copy is cut. At most
256 copies run at once per worker. Don't mirror requests that change things
to a backend that would act on them.

### Answer directly

```nginx
respond 200 "ok"                              # a body (text/plain unless type=)
respond 204
respond 200 "{\"status\":\"up\"}" type=application/json
redirect 301 /new/{*}                         # {*}: the rest of the path after the route's prefix
redirect 308 https://{host}{path}             # {host}: requested name; {path}: the whole path
redirects /etc/okena/old-urls.txt code=301    # thousands of redirects, one lookup;
to pool site                                  # what isn't in the file goes on
```

A redirect keeps the query unless the target has its own. The redirect file
holds `/old /new` or `/old https://elsewhere/ 302` per line; paths not in it
continue through the route.

### Serve files

```nginx
route /assets/* { files /srv/site precompressed=br,zst,gz cache=immutable }
route /*        { files /srv/site fallback=/index.html }     # a single-page app
```

The request's whole path is looked up under the directory:
`/assets/app.js` → `/srv/site/assets/app.js`.

| Option | Meaning |
|---|---|
| `index=NAME` | what a directory answers with (`index.html`); a directory without its slash is redirected |
| `browse=on` | a directory without its index answers with a listing of its entries (dotfiles left out, directories first, 16 KiB of it at most) |
| `fallback=/PATH` | served instead of a 404 |
| `precompressed=br,zst,gz` | serve `file.br`, `.zst` or `.gz` next to the file when the client accepts it |
| `cache=T` or `cache=immutable` | `Cache-Control: public, max-age=...` |
| `memory=SIZE` | each worker keeps the files it serves here (up to 4 MiB each) in memory, up to SIZE (2 GiB at most): no open, read or close per request; a file is looked at again once a second and read again when it changed |

GET and HEAD, ETag and Last-Modified, conditional requests and single byte
ranges are handled. Dotfiles are not served, except `.well-known`. Symlinks
can't escape the directory (`openat2` with `RESOLVE_BENEATH`), and workers are
confined by Landlock to reading only the directories they serve. Bodies of
64 KiB or more go from the page cache to the socket with sendfile, without a
copy, over plain HTTP/1.1 or kTLS.

### Forward proxy: CONNECT tunnels

`tunnel` lets a route open TCP tunnels for HTTP/1.1 `CONNECT` requests, the
way clients use an egress proxy (`curl -x`, `HTTPS_PROXY`, a JVM's
`https.proxyHost`):

```nginx
http 10.0.0.1:3128 {
    host api.github.com *.amazonaws.com {
        route /* {
            tunnel                            # port 443 only, by default
            auth basic users=/etc/okena/proxy.users
            allow 10.0.0.0/8
        }
    }
    host db.internal {
        route /* { tunnel ports=5432 private=on }
    }
}
```

A CONNECT is routed as a request for `/` on the host it names (its `Host`
must be that host, with or without the port), so host blocks are the list of
destinations, and the route's `allow`, `deny`, `auth`, `limit` and logs apply.
A target no host block names goes to the listener's own routes: a
`route /* { tunnel }` there lets clients reach any public name or address.
`ports=` lists the ports allowed (443 by default). On a CONNECT, `auth basic`
reads `Proxy-Authorization` and refuses with 407 and `Proxy-Authenticate`.

Names are looked up by okena-resolve, a process of its own (`/etc/hosts`,
then `/etc/resolv.conf`), and kept for their TTL. The address is checked
after the lookup, so a name can't be pointed somewhere it shouldn't go:
loopback, link-local (cloud metadata at 169.254.169.254), unspecified and
multicast addresses are always refused, and private ones (10/8, 172.16/12,
192.168/16, 100.64/10, fc00::/7) unless `private=on`. A name that doesn't
exist is a 502, a lookup that doesn't finish in 5 seconds a 504.

Once connected, the client gets `200 Connection established` and the bytes
go both ways as in a `tcp` listener (TLS included: okena doesn't see inside).
The access log has one line per tunnel: method `CONNECT`, the target, and the
target as its `upstream`. Other methods on a route with `tunnel` go to its
`to`, or get 405 when it has none; a CONNECT on any other route gets 405.

### MASQUE: UDP through HTTP (CONNECT-UDP)

`tunnel udp` on a route proxies UDP the way RFC 9298 says (MASQUE): a client
asks for `/.well-known/masque/udp/{host}/{port}/` with an upgrade to
`connect-udp` (HTTP/1.1 `Upgrade: connect-udp`; HTTP/2's and HTTP/3's
extended CONNECT with `:protocol connect-udp`), and its datagrams go to that
target and back:

```nginx
http :443 {
    http3 on
    tls { cert /etc/okena/proxy.pem; key /etc/okena/proxy.key }
    route /.well-known/masque/udp/* {
        tunnel udp ports=443,53           # QUIC and DNS, say; 443 alone by default
        auth basic users=/etc/okena/proxy.users
    }
}
```

The target is checked as a `tunnel`'s: its port one of `ports=`, a name looked
up by okena-resolve, loopback, link-local, unspecified and multicast addresses
refused, private ones unless `private=on` (an IPv6 literal comes with `%3A` for
its colons). The answer is `101` (HTTP/1.1) or `200` with `Capsule-Protocol:
?1`; then each datagram travels as a DATAGRAM capsule on the stream (RFC
9297), and over HTTP/3, when the client takes them (`SETTINGS_H3_DATAGRAM`,
`max_datagram_frame_size`), as a QUIC DATAGRAM frame: no head-of-line
blocking, no retransmission, as UDP is. A datagram too large for the path's
packets goes as a capsule instead of being lost. Other requests on the route
go to its `to`, or get 405.

The other way round, okena can send a `udp` listener's traffic through a
MASQUE proxy: `masque POOL` on the listener's pool names a `protocol h3`
pool, the proxy.

```nginx
pool dns   { server 9.9.9.9:53; masque relay }
pool relay { server proxy.example:443; protocol h3; tls { sni proxy.example } }
udp :53    { to pool dns; responses 1 }
```

Each flow gets an extended CONNECT (`:protocol connect-udp`) on a QUIC
connection to the proxy, for the server the pool picked, at
`/.well-known/masque/udp/{target_host}/{target_port}/` (`masque relay
path=/my/{target_host}/{target_port}/` for another template; an IPv6
address's colons as `%3A`). Its `:authority` is the relay pool's `host`, else
its `sni`, else its server's name. The first datagrams wait for the proxy's
2xx (four at most); then they travel as QUIC DATAGRAM frames (as DATAGRAM
capsules on the stream when too large for a packet, up to UDP's largest),
and the proxy's, either way, come back to the client from the listening
socket, counting as the backend's answers (`responses N`). A flow's end
resets its stream; a stream refused or reset, or its connection lost, makes
the next datagram open another. The pool's health checks still probe its
servers directly.

### Handler modules: code of your own, in okena

For an answer no configuration can give (computed from the request, from data
read at the start), okena takes modules the way nginx does: assembled into the
binary, not run beside it.

```sh
make MODULES="/src/mymodule.inc"          # build/okena, with it
```

```nginx
route /sum/* { handler sum }
route /api/* { handler lookup /var/lib/mymodule/table.json }   # an ARG it is given
```

A module is a file of okena's own assembly (fasm2), included after the rest
of okena, so it can call any of its functions. It declares what it offers:

```nasm
okena_handler 'sum', my_sum         ; `handler sum` on a route
okena_init my_load                  ; run before the workers start, and on each reload
```

An init function runs in the supervisor and reads what the module needs into
its own memory, which the workers inherit; returning CF stops okena (after it
says why), and on a reload keeps what it read last. A handler runs in a
worker for each request of its routes, over HTTP/1.1, HTTP/2 or HTTP/3: it
gets the request (`g_hm`: method, target, fields), its body read whole
(Content-Length or chunked, decoded; DATA frames on HTTP/2 and 3), the route's ARG and a buffer
of `MOD_OUT_CAP` bytes, and returns a status, a body length and a
Content-Type; or a pointer to a body of its own (the request's, say, up to
1 MiB). It must not block: an answer that must wait (a timer, an outside
event) returns status 0 and the microseconds to wait, and okena calls it
again then, the request held without a thread (requests without a body). A
body past 1 MiB is refused with 413. On a route with `compress`, its answer
is compressed as any other. Keep-alive and pipelining go on after it, the
body used up. The register contract is at the top of
[src/core/modules.inc](../src/core/modules.inc), and
[tests/modules/test.inc](../tests/modules/test.inc) is a small example. A
binary without the module refuses `handler NAME`, saying which modules it has.

**Direct answers over HTTP/2.** A handler that reads nothing of the request
but its method, target and body, never holds it, never upgrades it, and can be
called for any request without a side effect to fear, says so:

```nasm
okena_direct my_sum
```

Then a GET over HTTP/2, to a route that is only `handler NAME`
(no response headers, limits, compression, auth...), on a listener with no
access log, tracing, host blocks, maintenance or canonical name, is answered
from the connection's own frames: routed from its decoded fields, the handler
writing into the worker's scratch, HEADERS and DATA straight into the
connection's output. No stream session, no HTTP/1.1 head written and parsed
again, no copy through a stream buffer: a few hot functions and lines a
request instead of the whole exchange (json-h2c: 27% more answers a second
on the same CPUs, a fifth of the instruction-cache misses). What it cannot
send at once (the window or the output too small, lines of the handler's own)
goes to a stream made as usual with the answer it made: the handler is never
called twice. Anything else (a body, another method, a field the exchange
would act on, addons, bans, ACME, a drain) takes the exchange's path; over TLS, :authority passes the same SNI check.
See [src/http/h2d.inc](../src/http/h2d.inc).

**WebSocket.** A handler that puts a message function in `g_mod_wsfn` and
returns 101 turns its request into a WebSocket (RFC 6455): okena checks the
upgrade (GET over HTTP/1.1, `Upgrade: websocket`, `Connection: upgrade`,
`Sec-WebSocket-Version: 13`, a 16-byte key; else 426 with the version it
speaks, or 400), answers 101 with its `Sec-WebSocket-Accept`, and from then
on takes the framing: frames unmasked, fragments put together, pings answered,
pongs dropped, the close handshake, text checked as UTF-8. The function gets
each whole message (text or binary, up to 1 MiB) and returns the answer's
opcode, length and bytes (written where okena said, or a pointer), or none.
A message larger than the connection's 16 KiB buffer is read into one of the
worker's 32 spools and answered from there (an answer that points into the
message is sent where it lies, with no copy). What breaks the protocol is
closed with 1002, text that is not UTF-8 with 1007, a message past 1 MiB (or
a large one when every spool is busy) with 1009. Every frame that came whole
in one read is answered in one write, and a WebSocket waiting for its next
message holds no buffer. See [src/http/ws.inc](../src/http/ws.inc).

### PHP and FastCGI

```nginx
pool fpm { server unix:/run/php-fpm/www.sock; protocol fastcgi }

http :443 {
    tls { auto }
    host example.com {
        route /* { php /srv/www; to pool fpm }
    }
}
```

A path with a segment ending in `.php` runs that script, with the rest as
`PATH_INFO`. A directory runs its `index.php` (`index=` to change it). A file
that exists and isn't PHP is served as a static file and never given to PHP,
so `/uploads/x.php.jpg` stays an image. Anything else goes to the front
controller, which is what Laravel, Symfony and WordPress expect. PHP needs
a body's length (`CONTENT_LENGTH`), so a chunked request body is read whole
first, up to 8 MiB (and the route's `body_size`; past it 413), and goes on
with its length, as nginx does (a client that sends `Expect: 100-continue`
is told to go on at once). Without
`php`, a `protocol fastcgi` pool works with any FastCGI responder.

### Change requests and responses

```nginx
header set   x-env prod                      # replace what the client sent
header add   x-via okena                     # add another
header drop  x-internal-*                    # a name, or a prefix with *
response header set strict-transport-security "max-age=63072000"
response header drop server
rewrite path /v1/{*} -> /{*}                 # the backend sees /users for /v1/users
rewrite path ~^/u/(\d+)$ -> /users/$1        # with a regex and groups
headers preset=secure                        # HSTS, nosniff, frame and referrer policy
compress zstd br gzip min=1KiB               # on a listener, a host or a route
early_hints /assets/app.css /assets/app.js   # 103 with preload links, for GET
```

**What a backend says of itself.** A backend behind a `rewrite path`, a pool
`host` or TLS here writes its own idea of its URLs into its answers;
`response rewrite` puts them the way the client sees them:

```nginx
response rewrite location auto                         # Location, Content-Location
response rewrite location http://10.0.0.5:8080/ -> /   # a prefix, as nginx's proxy_redirect
response rewrite cookie_domain internal.test -> example.com
response rewrite cookie_path /app -> /v1/app
```

`auto` turns an absolute URL that names the backend (the pool's `host`, the
server as written, or the client's own Host on the wrong scheme, as an app
behind TLS here writes `http://`) into the client's scheme and Host, and
undoes the route's `rewrite path` on the path (`/login` from a route that
strips `/v1` becomes `/v1/login`). Cookie lines change the `Domain` and
`Path` of `Set-Cookie`. The lines stand on a route, a host block or the
listener; a route's are tried first, and the first that applies is used.

* Header values may use variables: `header set x-request-start "t=${time.us}"`,
  `header set x-original-host ${host}`, `response header set x-user ${auth.user}`.

  | Variable | Value |
  |---|---|
  | `${client.ip}` | the client (after `trusted_proxies`) |
  | `${client.country}`, `${client.asn}` | its country and autonomous system, with `okena { geoip }` and `geoip_asn` |
  | `${request.id}` | the X-Request-Id sent to the backend |
  | `${time.us}`, `${time.s}` | the wall clock, in microseconds or seconds since 1970 |
  | `${scheme}` | `http` or `https` |
  | `${method}` | the request's method |
  | `${host}` | its Host without the port (`[::1]` keeps its brackets) |
  | `${target}` | the target as the client sent it, `${path}` and `${query}` its halves (without the `?`) |
  | `${query.NAME}`, `${header.NAME}`, `${cookie.NAME}` | one query parameter, request field or cookie |
  | `${auth.user}` | who the route's `auth` proved |
  | `${tls.sni}` | the name the TLS client asked for (lower case) |
  | `${tls.ja4}` | the client's [TLS fingerprint](#client-fingerprints-ja4) |
  | `${tls.version}`, `${tls.cipher}`, `${tls.client.*}` | the TLS, and the [client's certificate](#client-certificates-mtls) |
  | `${proxy.NAME}` | behind a balancer that sends PROXY v2, one of its TLVs (below) |

  What is not there is empty. A `response header` value can't read the
  request's fields or cookies (`${header.NAME}`, `${cookie.NAME}`: they are gone
  when the response comes); everything else it can, on okena's own answers too.
  A value that grows past the room of the head (a long field copied three
  times) makes a 502, never a write past it.
* **Maps.** `map NAME ${SOURCE} ...` at the top of the file makes
  `${map.NAME}` (and `match map.NAME=VALUE`) from one value of the request,
  as nginx's `map` and `geo` and HAProxy's map files do:

  ```nginx
  map tenant ${host} file=/etc/okena/tenants.map default=public
  map office ${client.ip} 10.0.0.0/8=corp 10.1.0.0/16=lab default=remote
  map channel ${cookie.beta} on=beta yes=beta
  route /* { header set x-tenant ${map.tenant}; to pool app }
  ```

  The file holds `KEY VALUE` lines (`#` comments, a `default VALUE` line);
  `KEY=VALUE` after SOURCE adds to it. A key is a value exactly (one lookup
  however many, 64K in all), `*.example.com` (that name and the names under
  it) or `prefix*` (the first that fits, in their order), or, when SOURCE is
  `${client.ip}`, a CIDR (the longest that holds). Keys are compared without
  case; what fits none gets the default, empty when there is none. SOURCE is
  any variable of the table above, but another map.
* Names okena owns can't be changed: `host`, framing, hop-by-hop fields,
  `x-forwarded-*`, `forwarded`, `x-request-id`. Values can't contain CR, LF or
  NUL.
* `response header` rules apply to okena's own answers too (redirects,
  `respond`), so an HSTS rule on the listener covers everything.
* A route undoes what it inherits with `compress off` and `headers
  preset=none`.
* `compress` handles 200 answers of text, JSON, JavaScript, XML and SVG from `min` up (256
  bytes by default). It takes `zstd`, `br` and `gzip`, one or more; the client
  gets the first in that order its `Accept-Encoding` allows. It skips content
  that is already encoded, `no-transform`, HEAD and HTTP/1.0, and streams as it
  goes, so server-sent events aren't held back. zstd compresses best and
  fastest of the three (on JSON about 5.8:1 at 200 MiB/s per core, HTML
  about 2.2:1 at 95 MiB/s; gzip 3.8:1 and 2:1 at 155 and 86); browsers
  that don't take it get br or gzip. Leave routes that mix secrets with user
  input out of it (BREACH).
* `compress ... memo=on` compresses a whole answer once per worker: an answer
  whose body is byte for byte one sent before in the same encoding gets what
  went out then (64 kept a worker, bodies up to 24 KiB). For handlers and
  backends that give the same few answers over and over; off by default.

### Retries, timeouts and the tail

```nginx
retry 2 on=reset,timeout,503
timeout try=2s total=5s
hedge after=p95
hold 10s
priority critical
```

| Directive | Meaning |
|---|---|
| `retry N on=LIST` | up to N more tries (0 to 5) on another server, on `reset`, `timeout`, `5xx`, `500`, `502`, `503`, `504`. Default: `retry 1 on=reset,502,503,504`. Only GET, HEAD, PUT, DELETE and OPTIONS without a body are retried; `retry 0` never sends a request twice |
| `timeout try=T total=T` | `try` replaces the listener's `response` timeout for each try; `total` is how late a retry may still start. 1ms to 1h (`try=250ms`) |
| `hedge after=50ms` | if an idempotent request without a body has no answer by then, send a copy to another server and take the first good answer. Needs a pool of two or more servers. `after=p95` uses that percentile of the pool's recent answers, once the worker has seen 64 |
| `hold 10s` | when no server accepts connections (a pool restarting), wait up to 10 s instead of a 502. Safe for POSTs: nothing was sent yet |
| `priority critical\|normal\|bulk` | under overload, `bulk` routes are refused first (503), then `normal`, and `critical` goes on |

Retries and hedges spend the pool's `retry_budget`, so an outage can't turn
into a retry storm. A failed connect moves to another server (up to 3
attempts, each on a different server) without needing `retry`, because nothing
was sent.

**Overload.** Each worker checks, every second, how full its fullest
listener is (`limits { connections }`) and how late its own loop is running,
and answers in steps:

| Level | Listener full | Loop late | What changes |
|---|---|---|---|
| 1 | 80% | 50 ms | idle connections are closed sooner |
| 2 | 85% | 100 ms | responses say `Connection: close`, to free slots |
| 3 | 90% | 250 ms | `priority bulk` routes answer 503 with `Retry-After: 1` |
| 4 | 97% | 1 s | so do `normal` routes (the default); only `critical` gets through |

A level rises at once and falls one step at a time, after 3 quiet seconds, so
it doesn't flap around a threshold.

### Access control

```nginx
allow 10.0.0.0/8 2001:db8::/32 file:/etc/okena/partners.txt
deny  203.0.113.0/24
allow cloudflare                       # only Cloudflare may reach this origin
allow country:BR,PT                    # with okena { geoip FILE }
deny  asn:AS64496,14061                # with okena { geoip_asn FILE }
```

`allow` and `deny` look at the client after `trusted_proxies` and answer 403.
A deny wins; with any `allow`, everything not allowed is refused. The same lines work on `tcp` and `udp` listeners. Lists of
thousands of entries cost one lookup. `okena { geoip /path/GeoLite2-Country.mmdb }`
loads a MaxMind country database for `country:`, and `okena { geoip_asn
/path/GeoLite2-ASN.mmdb }` an ASN one for `asn:` (numbers, `AS` before them
or not, 64 a line): hosting providers and VPN networks are often easier to
name by their autonomous system than by their ranges.

### Authentication

| Method | Directive |
|---|---|
| API keys | `auth api_key header=x-api-key keys=/etc/okena/keys` |
| HTTP Basic | `auth basic users=/etc/okena/users realm=admin` |
| JWT | `auth jwt { jwks ...; issuer ...; audience ... }` |
| Client certificates | `auth mtls` (with the listener's `client_ca`) |
| An external service | `auth forward pool=sso path=/verify copy=x-user-id` |
| OpenID Connect login | the `oidc` addon ([addons/oidc](../addons/oidc/README.md)) |

On success the backend gets the identity in `x-user-id` (or `identity=NAME`;
for JWT, in the headers `claims` names),
and a client-sent header with that name is dropped, so nobody can claim to be
someone else. The credential itself is not forwarded unless `forward=on`. On
failure, `api_key`, `basic`, `jwt` and `mtls` answer 401 with
`WWW-Authenticate` (forward auth: below), and the backend is never asked. `limit key=auth.user` gives each identity its own limit.

**Key and user files.** A keys file has `name:key` lines. A users file has
`name:SALT:SHA256HEX` lines, the hash taken over salt and password:

```sh
salt=$(openssl rand -hex 8); printf '%s:%s:%s\n' alice "$salt" "$(printf '%s%s' "$salt" "$password" | sha256sum | cut -d' ' -f1)"
```

A users file may also have htpasswd's bcrypt lines (`htpasswd -B`:
`name:$2y$10$...`, `$2a$` and `$2b$` too, costs 04 to 16), so an existing
htpasswd file works as it is. A worker never runs bcrypt, which takes tens
of milliseconds a check: a process of its own, okena-bcrypt, does, while the
request waits without holding up anything else. Answers are kept in a table
the workers share, a yes for 5 minutes and a no for 10 seconds, so a user's
next requests cost a lookup. A flood of guesses keeps okena-bcrypt busy, not
the workers: past 256 waiting checks, or 8 seconds, the answer is 503.
Unknown names get 401 at once.

**JWT.**

```nginx
auth jwt {
    jwks https://auth.example.com/.well-known/jwks.json trust=/etc/okena/idp-ca.pem refresh=10m stale=24h
    issuer https://auth.example.com
    audience api
    leeway 30s
    claims sub -> x-user-id, scope -> x-user-scope
}
```

ES256, ES384, RS256, RS384, RS512, PS256, PS384, PS512, EdDSA and HS256 (HS256 keys only from a `jwks` file: a
set fetched by URL never contributes a shared secret). Tokens must have `exp`; `issuer` and
`audience` are checked when given. A key whose JWK names an `alg` verifies only that one (one named for encryption, `RSA-OAEP`, none). `alg: none`, a `crit` header and malformed
JSON are refused.

`jwks` takes a file or an HTTPS URL. An HTTPS URL needs `trust=FILE`, the
anchor its certificate must chain to (plain `http://` only for localhost). A
separate process fetches it every `refresh` (10m) and at once when a token
names an unknown `kid`; keys stay valid for `stale` (24h) after the last good
fetch. Verified tokens are cached per worker until they expire or the keys
change. A refetch for an unknown `kid` happens at most every 10 s.

**Authorization.** `require CLAIM VALUE[,VALUE]` lets through only tokens whose
claim holds one of the values; with several `require` lines, every one must
hold. A token that is valid but fails one gets **403** (401 stays for a
missing or bad token), and the backend never hears of it:

```nginx
auth jwt {
    jwks https://auth.example.com/.well-known/jwks.json trust=/etc/okena/idp-ca.pem
    require scope orders:write              # OAuth scopes: space-separated words
    require realm_access.roles admin,ops    # a dotted path into objects; arrays: any element
    require https://example.com/tier gold   # a name with dots of its own is tried whole first
    require email_verified true             # numbers and booleans as written
}
```

A string claim is matched by its words (OAuth's `scope`), an array by its
elements. The decision is kept with the verified token, so it costs nothing
after the first request.

Each claim named in `claims` goes to the backend in its header, and whatever
the client sent under those names is dropped. The first claim listed is the
user's identity, what `key=jwt.sub` and `key=auth.user` count by. Without a
`claims` line there is no identity, and such a limit puts every request in
one shared bucket.

**Forward auth.** The request waits while okena asks the `pool` with `GET
path`, passing Cookie, Authorization and `X-Forwarded-Method/Uri/Host`. A 2xx
lets the request through and copies the `copy=` headers to it. A 3xx or 4xx is
the client's answer. Anything else, or no answer within `timeout=` (2s by
default), is a 503:
when the decision can't be made, nobody gets in. `cache=30s` keeps positive
answers per worker, for requests that carry Cookie or Authorization.

`signin=URL` turns the service's 401 into a 302 to a login page, as nginx's
`auth-signin` does (oauth2-proxy's `/oauth2/start`, for one). The URL may use
`${host}`, `${scheme}`, `${request.uri}` and `${request.uri.escaped}`; unless
it has its own `rd=`, okena adds one: where the client was going, escaped.
The service's `Set-Cookie` lines go with the redirect. A 3xx or 403 is still
passed on as it came:

```nginx
route /* {
    auth forward pool=oauth2 path=/oauth2/auth copy=x-auth-request-user signin=https://${host}/oauth2/start
    to pool app
}
```

### Rate limits and quotas

```nginx
limit 100/s burst=200 key=client.ip
limit 10000/m key=header:x-api-key
limit 10000/d burst=10000 key=auth.user      # up to 10000 a day, refilled gradually
limit 3000/s key=client.ip instances=4       # a quarter each, for a fleet of 4
limit 3000/s key=client.ip fleet=on          # 3000/s for the fleet, told between its instances
```

A refused request gets 429 with `Retry-After` on a connection that stays
open. With `headers=on`, the route's answers (the 429 too) say how much is
left: `RateLimit-Limit` (the burst), `RateLimit-Remaining` and
`RateLimit-Reset` (seconds until the bucket is full again), as the IETF draft
has them, and the same as `X-RateLimit-*`; with several such limits, the one
with least left. Without `key=`, all clients share one bucket. `key=` is `client.ip`, `method`, `header:NAME`, `query:NAME`,
`cookie:NAME`, `auth.user`, `jwt.sub` or `tls.ja4`. Requests without that field share
one key, so dropping a header doesn't escape the limit. `burst` defaults to
one second of the rate (at least 1): set it for hourly and daily quotas, or
a `10000/d` limit allows one request every 8.6 seconds. A route may have several limits, and each one must
pass. The table holds 1M keys by default (`okena { rate_limit_keys N }`, up
to 256M, 64 bytes each, memory used as keys come) and survives reloads; it
is sized at start.

**A fleet's limits.** `instances=N` splits a limit evenly, which is exact only
when the balancer in front spreads each client evenly too. With `fleet=on`,
the instances tell each other what their clients took, so one key's limit
holds across the fleet whichever instance its requests reach:

```nginx
okena {
    fleet_limits bind=10.0.0.1:9465 peers=10.0.0.2:9465,10.0.0.3:9465 key=/etc/okena/fleet.key interval=50ms
}
route /api/* { limit 100/s key=jwt.sub fleet=on; to pool api }
```

Each instance keeps its own buckets and answers without waiting on the
network; a process of its own, okena-fleet, sends what was taken every
`interval` in UDP datagrams sealed with HMAC-SHA256 under the first line of
`key=` (16 to 64 bytes, the same on every instance; datagrams that are not
sealed with it, are older than 30 s or were seen before are dropped), and takes
from its own buckets what the others report. A key may get, over the fleet,
one `interval` of the others' share past its limit before they hear of it.
The instances need the same `limit` lines on the same routes and hosts (a limit
is known by them; the listener's addresses may differ).

### Request buffering

```nginx
route /upload/* { buffer request max=64MiB; to pool app }
```

`buffer request` takes the whole body from the client before a backend is
asked, as nginx's `proxy_request_buffering` does: a slow upload holds one of
okena's buffers, not one of the few workers of a backend that serves one
request at a time (gunicorn's sync workers, Puma, Unicorn, PHP-FPM). A chunked
body, and an HTTP/2 or HTTP/3 one sent without a length, reaches the backend
with a `Content-Length`, its chunks undone (backends that take no chunked
bodies work too). A client that waits for `100 Continue` is told at once.

`max=` (8 MiB when not said, from 64 KiB to 1 GiB) is the most kept in
memory: past it, the backend is asked with what is in and the rest follows
as it comes. Each worker has 64 such buffers, its memory taken as bodies
come and given back after a large one; with none free, a request goes on
unbuffered: buffering spares a backend, it never refuses a client
(`limits { body_size }` does that).

### Bans

```nginx
http :443 {
    ban 30 in 10s for 1h on=404            # a scanner, on every route of the listener
    route /login {
        ban 5 in 1m for 15m on=401,403 except=10.0.0.0/8
        to pool app
    }
}
```

`ban N in WINDOW for TIME` refuses a client whose requests got N answers of
the statuses `on=` names (401 and 403 when not said; classes too, `4xx`)
within WINDOW, for TIME, before anything else is asked: no auth, no
backend, a lookup in a table. What fail2ban does reading a log, and HAProxy
with a stick table's counters, against password guessing and scanners. A
`ban` on a listener or a host block covers its routes that have none of
their own; a route's covers that route. The refusal is 403 with
`Retry-After` (`status=429` or another), counted as
`okena_http_refused_total{reason="banned"}`, and counts for nothing (a ban
does not grow while it is refused); each ban is said in the log.

| Option | Meaning |
|---|---|
| `on=401,403,4xx` | the statuses that count (okena's own answers too: a 401 of `auth`) |
| `key=client.ip` | who is counted: `client.ip` (after `trusted_proxies`, the default), `header:NAME`, `cookie:NAME`, `query:NAME` or `tls.ja4` |
| `status=403` | the answer of a banned client |
| `except=10.0.0.0/8,...` | never counted nor banned (8 ranges at most) |

Every worker and process shares the table (64K keys, memory used as they
come), and it outlives reloads. With the admin socket:

```sh
okena bans                 # 203.0.113.9 812s line 5: who, the time left, the ban's line
okena unban 203.0.113.9    # or: okena unban all
```

### Bandwidth: limit_rate

```nginx
route /downloads/* { limit_rate 512KiB after=4MiB; files /srv/dl }
tcp :9000 { limit_rate 1MiB upload=256KiB; to pool media }
```

On a route, `limit_rate RATE` sends each answer at RATE bytes a second,
the first `after=` bytes at once (nginx's `limit_rate` and
`limit_rate_after`). The rate is a connection's (an HTTP/2 stream's), not the
route's: twenty downloads at once each get it. Proxied answers, files and
cached ones are all paced; they go through okena's buffers rather than
sendfile or splice. On a `tcp` listener, `limit_rate RATE` paces the
upstream's bytes to the client and `upload=RATE` the client's to the upstream
(each direction is free without its rate); `after=` lets each direction's
first bytes through at once. A connection that sat idle does not save up time
to burst later.

Waiting answers sit on a timing wheel of 1 ms slots, so parking and waking
one costs the same however many are paced. A worker with no `limit_rate`
anywhere pays nothing, and a route without it pays one compare per piece.

### CORS

```nginx
cors origins=https://app.example.com,https://*.example.com methods=GET,POST headers=content-type,authorization max_age=10m credentials
```

okena answers preflights itself with 204 (the route must accept OPTIONS) and
adds the headers to every answer of the route, its own errors included.
`expose=` lists response headers the browser may read. The
backend's `Access-Control-*` headers are replaced. `origins=*` can't be used
with `credentials`.

### Idempotency keys

```nginx
idempotency header=idempotency-key ttl=24h lock=60s
```

A POST (or any non-safe request) sent twice with the same key reaches the
backend once. The second gets the first answer with `Idempotency-Replayed:
true`. While the first is running, a repeat gets 409; the same key with a
different method, target, length or type gets 422. The key is scoped by route
and authenticated user. After a 502, 503, 504 or a failed connect the key is
released, so a repeat reaches the backend again (the work may not have been
done). Keys live in memory shared by the workers and survive reloads, not
restarts.

The store is sized in the `okena` block:

```nginx
okena { idempotency_store keys=4000000 size=16KiB }
```

`keys=` (65536 by default, up to 64M, rounded up to a power of two) is how
many keys are held at once: plan for your non-safe requests per `ttl`, with
room. `size=` (64 KiB by default, 8 KiB to 16 MiB) is the room for one answer,
head and body; a larger answer is not kept, and its repeats get 409 until
`ttl`. The address space is reserved at start (`keys` times `size`, at most
1 TiB) and memory is used only as answers are written. When the store has no
room left for a new key, okena answers 503 rather than drop a key before its
`ttl`. It is sized once: a reload keeps it (and its size); a restart or
`okena upgrade` makes it anew, empty.

### Challenge: a proof of work for bots

```nginx
route /* {
    challenge                          # difficulty=16 (bits) ttl=1h by default
    to pool site
}
route /api/* {
    match client.asn=14061,16509 { challenge difficulty=18 }   # only from clouds
    match !header:accept-language { challenge }               # or from what no browser sends
    to pool api
}
```

A client without a pass gets a small 403 page, and a seed in a cookie. Its
script finds a nonce for which SHA-256 of `SEED.NONCE` starts with as many
zero bits as `difficulty=` says, sends it on the same URL, gets the pass in a
cookie (`okena_pow`, for `ttl=`, from a minute to 30 days) and loads the page
again: a fraction of a second for a person at 16 bits (each bit more doubles
it), a cost per page for a scraper, a wall for a client that runs no
JavaScript. A pass is the expiry and a MAC of it and the client's address
(`trusted_proxies` apply), so it is good only from where it was earned, for
this instance; checking one costs an HMAC, and nothing is kept per client.
Use it in a `match` block to ask only the requests that look automated (an
ASN, a country, a JA4, a missing header). Refusals count in
`okena_http_refused_total{reason="challenge"}`. API clients can't solve it:
keep it off the routes they use, or pick them out with `match`.

For a CAPTCHA a person solves (Cloudflare Turnstile, hCaptcha, reCAPTCHA)
in place of a proof of work, see the [captcha addon](../addons/captcha/README.md).

### Signed URLs

```nginx
route /video/* { signed_urls key=/etc/okena/url.key key2=/etc/okena/url.old; to pool media }
```

Only links signed with the shared key are served, until they expire:

```sh
okena sign /etc/okena/url.key /video/a.mp4 1h                        # one file
okena sign /etc/okena/url.key /live/x/0.ts 6h prefix=/live/x/        # a whole HLS stream
okena sign /etc/okena/url.key /dl/f.zip 10m ip=203.0.113.7           # one client
```

The signature is HMAC-SHA256, keyed with the first line of the key file, of
`PATH\nEXPIRES\nIP`, where PATH is `prefix=` when one is given and IP is empty
without `ip=`. It goes base64url in `sig=`, next to `expires=` (and `prefix=`,
`ip=`), so your own backend can sign links too. Anything wrong is a
403. `key2` keeps old links working while you rotate.

### Caching

```nginx
okena { cache_memory 256MiB; cache_disk /var/cache/okena size=200GiB }

http :443 {
    tls { auto }
    route /api/* { to pool api }
    route /* { cache 10m stale-while-revalidate=1m stale-if-error=1h; to pool site }
}
```

`cache TIME` keeps answers for TIME unless the backend's `s-maxage` or
`max-age` says otherwise. Memory is per worker (`cache_memory`, 64 MiB by
default). `cache_disk` adds a shared second tier that all workers and
processes on the machine use, and that survives reloads, upgrades and clean
restarts. In each worker, concurrent misses for the same object make one
backend request; the others wait for it (5 s at most). A request with a
method override (`X-HTTP-Method-Override`, `X-Method-Override`,
`X-HTTP-Method`) goes to the backend and is not kept: a backend that honours
it answers another method than the GET the cache would file it under.

| Option | Meaning |
|---|---|
| `stale-while-revalidate=T` | serve a stale answer for up to T while fetching a fresh one |
| `stale-if-error=T` | serve a stale answer for up to T when the backend fails (5xx or unreachable) |
| `vary=accept-encoding,accept-language` | up to 4 request headers in the key |
| `query=all\|none\|a,b` | which query parameters are part of the key (all by default) |
| `host=off` | one entry for every host name the listener serves |
| `max=SIZE` | the largest answer kept (1 MiB) |
| `slice=4MiB` | keep large objects in slices fetched with Range requests (video, downloads) |
| `shared=on` | cache even requests with Cookie or Authorization: the answer is the same for everyone |
| `key=cookie:lang,header:x-tenant` | those values in the key too (up to 4; `cookie:`, `header:`, `query:`) |
| `bypass=cookie:preview,query:fresh` | a request that has one of them (not empty) goes to the backend without looking; its answer is kept for the others (nginx's `proxy_cache_bypass`) |
| `no_store=header:x-debug` | such a request goes to the backend and nothing kept changes (`Cache-Status` says bypass; nginx's `proxy_no_cache`) |

What is cached: GET answers of 200, 301, 308, 404 and 410 whose end is known
(a `Content-Length` or chunked).
`no-store`, `private`, `no-cache` and `Set-Cookie` are respected. Requests
with Cookie or Authorization, or on a route with `auth`, bypass the cache
unless `shared=on`. Conditional requests get 304, single ranges get 206.
Every answer says what happened in `Cache-Status` (RFC 9211), for example
`okena; hit; ttl=42` or `okena; fwd=miss; stored`.

**Purging** takes effect at once in every worker, on disk, and on the other
instances listed in `okena { fleet ... }`:

```sh
okena purge url https://shop.example/p/a?x=1
okena purge prefix shop.example/assets/
okena purge tag product-42              # tags from the origin's Cache-Tag or Surrogate-Key
curl -X POST -H "Authorization: Bearer $TOKEN" 'http://10.0.0.1:9464/purge?tag=product-42'
```

There is no limit on purges by URL or tag: each sets the time of two cells of
a 1M-cell table (8 MiB, shared, in the store with `cache_disk`), and an
answer is purged when both cells of its URL or of one of its tags are newer
than its fetch. A purge never misses what it names; two names that share
cells only make an answer of the other fetched again (about 1% of older
answers after 100 000 purges since they were fetched). Purges by prefix are
kept as rules, the last 4096; past that, what was fetched before the oldest
one dropped is fetched again.

**A shield tier.** Put a pool of okenas between edges and the origin and
hash by URL, so each object is fetched from the origin once:

```nginx
okena { cdn_loop examplecdn }              # 508 when a request comes back around
pool shields {
    balance maglev key=url
    server shield-1.internal:80
    server shield-2.internal:80
}
http :443 {
    tls { auto }
    route /* { cache 1h stale-if-error=1h; to pool shields }
}
```

### Error pages and maintenance

```nginx
errors 502 503 504 file=/srv/errors/down.html          # on a listener or a route
route /api/* { errors 5xx backend file=/srv/errors/api.json; to pool api }
maintenance file=/srv/maint.html retry=2m allow=10.0.0.0/8 except=/healthz
```

`errors` (on a listener or a route) replaces okena's own error answers with
your page; with `backend`,
the backend's errors too (the status stays, its body never reaches the
client). `{status}`, `{reason}` and `{request_id}` are filled in. Pages are
read with the config, up to 1 MiB each (64 MiB in all). A page up to 8 KiB is
written with the head; a larger one has its placeholders filled in its first
8 KiB (a placeholder past that is refused) and the rest goes out straight
from the loaded page, with no copy.

The `maintenance` line, on an `http` listener, only describes the page: `retry=` for its
`Retry-After` (30s by default), `allow=` clients that are still served (your
team), `except=` paths that are still served, exact or `prefix*` (the load
balancer's health check). Maintenance itself is switched at runtime, through
the admin socket (`okena { admin ... }`), and survives reloads:

```sh
okena maintenance on              # every request: 503 with Retry-After and the page
okena maintenance on /api/*       # only this route
okena maintenance off
```

### Fault injection

```nginx
fault abort=503 percent=5            # 5% of requests get a 503 from okena
```

One `fault` per route. `abort=` (400 to 599) answers in place of the backend;
`delay=` (up to 10m) holds the request first and then lets it go on, or, with
`abort=` too, answers late: `fault delay=2s percent=10`, `fault delay=1s
abort=504`. It shows how clients cope with errors and slowness.

### Addons

```nginx
addon waf {
    run /usr/local/bin/coraza-okena -rules /etc/crs
    timeout 50ms
    on_error allow                 # or deny (the default): 503
}

route /api/* {
    addon waf
    to pool api
}
```

An addon is a program okena starts and keeps running, called for each
request of the routes that name it: it lets the request go on (with fields
set, added or removed, or its target changed) or answers it itself. It runs
apart, in any language; a crash or a hang costs only its own routes what
their `on_error` says. `concurrency` (default 1024) and `breaker errors=5
open=1s` bound what a slow or failing addon may hold; `phases` adds the
request's body, the backend's response (`response_headers`,
`response_body`) and a `log` of each exchange. Everything about them,
the protocol included: [ADDONS.md](ADDONS.md).

---

## Pools and backends

```nginx
pool api {
    server 10.0.1.10:8080 weight=2
    server 10.0.1.11:8080 max=500
    server api-3.internal:8080           # a name: resolved, re-resolved by TTL
    server unix:/run/api.sock
    server 10.0.1.99:8080 backup         # only when no other server is up

    balance least-request
    health http GET /healthz every=2s expect=200..299
    connect timeout=1s warm=4
}
```

### Servers

`server ADDR [weight=N] [max=N] [backup]`. Addresses are IPv4, IPv6
(`[2001:db8::1]:80`), `unix:PATH` or names. A name is resolved from
`/etc/hosts` and DNS (with search domains, A and AAAA), up to 8 addresses
used, re-resolved by TTL (at least once a minute) and immediately when a
connect fails. When DNS fails, the
last known addresses are kept.

`max=N` caps connections in use to that server across the instance. When all
servers are full, HTTP requests wait in line for `queue timeout=` (the
connect timeout by default) and then get a 503. TCP connections are closed.

### Balancing

| `balance` | How a server is picked |
|---|---|
| `least-request` | **default.** Two at random, the one with fewer requests in flight (power of two choices) |
| `peak-ewma` | the lowest moving average of latency × load: slow servers get less |
| `round-robin` | in turn, by weight |
| `least-conn` | the fewest open connections |
| `random` | at random, by weight |
| `maglev key=K` | consistent hashing, even spread, one-step lookup |
| `ring-hash key=K` | consistent hashing that moves the fewest keys when servers change |
| `source-hash` | maglev keyed on the client address; the hash to use on `tcp` and `udp`, where there are no headers |
| `first` | the first server in file order until it is full (`max=`), then the next |

Hash keys: `source` (default), `header:NAME`, `cookie:NAME`, `query:NAME`,
`path`, `url`. The same key goes to the same server in every worker, after
reloads and on every instance with the same servers. With `maglev` and
`ring-hash`, add `bound=125%` to cap
any server at that share of the average load: a hot key spills over to the
next server its hash gives, and comes back when load drops.

### Zones

In a cloud, traffic between zones costs money and latency. Give okena its
zone and the servers theirs, and each request goes to a server of okena's
zone while one is up:

```nginx
okena { zone us-east-1a }                # or ${env:ZONE}
pool api {
    server 10.0.1.10:8080 zone=us-east-1a
    server 10.0.1.11:8080 zone=us-east-1a
    server 10.0.2.10:8080 zone=us-east-1b
    zone prefer min=2                    # spread as soon as fewer than 2 here are up
}
```

The balancing (least-request, round robin, ...) runs among the servers of
that zone. When none is up (failing health checks, ejected, drained), or
fewer than `min=` (1 by default), every zone's servers take the traffic, and
it comes back as they recover. `zone off` in a pool spreads it always. A
`discover kubernetes` pool takes each endpoint's zone from its EndpointSlice,
so Services are topology-aware with no more configuration. The hashing
balancers (`maglev`, `ring-hash`, `source-hash`) and backups ignore zones:
a key stays on its server.

### Health

```nginx
health tcp every=2s timeout=1s rise=2 fall=3
health http GET /healthz every=2s expect=200..299 host=api.internal
health grpc my.Service every=2s
```

**Looking at the answer.** `match=TEXT` passes only when the answer holds
TEXT: an HTTP check's body (after its status passes `expect`), or what a TCP
server writes. `send=TEXT` writes TEXT first on a `tcp` or `udp` check.
Strings take `\r`, `\n`, `\t` and `\xHH`. A UDP check sends one datagram and
passes on an answer (one holding `match=`, when it is given); an ICMP refusal
or silence fails it.

```nginx
health tcp send="INFO replication\r\n" match="role:master"   # the Redis primary, not its replicas
health tcp match="220 "                                    # a server that speaks first (SMTP)
health http GET /health match="\"status\":\"ok\""             # 200 is not enough: the body says so
health udp send="\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01"   # a DNS query (the root, A)
```

Defaults: `every=2s timeout=1s rise=2 fall=3`, and servers start as up.
Active checks run once per instance, in a process of their own, not once per
worker. `rise` successes bring a server up, `fall` failures take it down.
`expect` defaults to 200..399. The gRPC check calls
`grpc.health.v1.Health/Check` and passes on `SERVING`.

Passive checks are always on, per worker:

```nginx
outlier errors=5 eject=10s max_ejected=50%        # the defaults
```

A server that gives 5 failing answers in a row (5xx, closing without an
answer, or no answer within the `response` timeout),
or 3 failed connects, is left out for `eject`. For failing answers, never
more than `max_ejected` of the pool is out at once; failed connects eject
regardless, since a server that can't be reached can't serve either. `errors=0` ignores answers (for APIs whose 503s
are deliberate). When every server is down, okena uses them all anyway (panic
mode) rather than refuse everything.

### Connections to backends

```nginx
connect timeout=2s max=512 idle=50s warm=0 rate=200/s
```

| Option | Default | Meaning |
|---|---|---|
| `timeout` | 2s | connect timeout; past it, the next server |
| `max` | 512 | idle keep-alive connections kept per server, per worker (not the same as `server ... max=`, which caps connections in use) |
| `idle` | 50s | how long an idle connection is kept (below common backend keep-alive values, so okena closes first) |
| `warm` | 0 | connections opened ahead of need per server, so the first requests after a quiet spell find one |
| `rate` | none | new connections per second per server, so a cold start can't open thousands at once |

### Protecting backends

```nginx
concurrency adaptive                  # or: concurrency 256
retry_budget 20% min=10/s             # the default
slow_start 30s
sticky cookie=srv ttl=1h samesite=lax
source 10.0.0.2 10.0.0.3
```

* **`concurrency N`** caps requests in flight to the pool; past it, a 503 at
  once instead of piling onto a saturated backend. `concurrency adaptive
  [min=4] [max=1024]` finds the cap from response times (gradient method, as
  Netflix's concurrency-limits and Envoy do).
* **`retry_budget`** caps retries and hedges at that share of requests plus
  `min` per second, in each worker (with 8 workers, `min=10/s` allows up to
  80 a second).
* **`slow_start 30s`** ramps up the share of a server that comes back, over
  that window.
* **`sticky cookie=NAME`** keeps an HTTP client on the server it got, by a
  cookie naming a hash of the server. Clients that already have a
  drained server's cookie keep going to it (until the cookie's `ttl`); new
  clients go elsewhere. WebSocket upgrades follow
  the cookie.
* **`source ADDR...`** spreads outgoing connections over up to 256 local
  addresses, each adding about 28 000 ports per backend (256 of them: about 7
  million connections to one backend), for proxies that run
  out of ephemeral ports.

### Per worker or per instance

Counted across the whole instance: `per_source`, rate limits (`limit`), a
server's `max=`, idempotency keys. Divided among the workers, each refusing
past its share (at least 1 each): a listener's `connections`, a pool's
`concurrency`, `connect rate=`. Per worker: the memory cache, retry budgets,
passive health (`outlier`), JWT and forward-auth caches, idle connections to
backends (`connect max=`).

### Talking to backends: protocol and TLS

```nginx
pool grpc {
    server 10.0.2.10:9000
    protocol h2                         # h1 (default) | h2 | h3 | hq | fastcgi
    tls {
        trust /etc/okena/internal-ca.pem
        sni api.internal
        cert /etc/okena/edge.pem        # shown to backends that ask (origin pulls)
        key /etc/okena/edge.key
    }
}
```

TLS to backends (a pool's `tls`) needs the kernel's TLS module: okena makes
the handshake and hands the keys to the kernel. Without it (`modprobe tls`
on the host; some containers and minimal kernels lack it) okena says so
once at the start, and each connection to such a pool fails (502); a `tcp`
listener with `tls { }` refuses to start. `ktls on` listeners seal their
records in user space instead, and `protocol h3` pools need nothing.

**The Host backends get.** By default a backend gets the client's `Host`.
`host NAME` in a pool sends `NAME` instead (`:authority` to an HTTP/2 pool),
which an origin behind its own virtual hosts needs: object storage, a PaaS, a
SaaS API, another company's CDN. The client's `Host` then goes on in
`X-Forwarded-Host` (a trusted proxy's own `X-Forwarded-Host` is kept instead).
`host` is also the name the pool's `tls` asks for and verifies when there is
no `sni`, and the `Host` of its HTTP health check when there is no `host=`:

```nginx
pool origin {
    server origin.example.net:443
    host origin.example.net                 # Host, SNI and the name verified
    tls { trust /etc/okena/origin-root.pem }
}
```

`protocol h2` multiplexes requests over a few connections per server (at
most 4 in each worker), with prior knowledge on plaintext or ALPN under `tls`. Clients may
speak any protocol; a backend's trailers reach HTTP/2 clients as trailers and
HTTP/1.1 clients after the last chunk.

`protocol h3` speaks HTTP/3 over QUIC to the servers (UDP, same port
numbers as written): 2 connections a server in each worker (`protocol h3
connections=N`, 1 to 8), each carrying as many requests at once as the
server allows; past that, requests wait their turn on the least loaded one.
`protocol hq` is the same with hq-interop (HTTP/0.9: GET only, the answer
200 with its bytes), for QUIC test servers. `key_update=N` on the same line
updates the connection's keys every N packets of ours (by default before
AES-GCM's limit, 2^22); `tls { ciphers chacha20 }` offers only
TLS_CHACHA20_POLY1305_SHA256 (QUIC pools only); `version=v2` starts in
QUIC v1 offering v2, which the server may move the connection to (compatible
negotiation, RFC 9368). A server's preferred address is taken once the
handshake is confirmed: the connection moves there from another local port,
under the connection ID it gave, and goes back if the new path does not
answer. Marks of ECN (ECT(0)) go on every packet and the server's are
reported. It needs `tls`
(QUIC is always encrypted; the certificate is checked as for any TLS
pool, `verify off` included), and the pool's connect timeout bounds the
handshake. A server's Retry is followed (its token taken); a Version
Negotiation with no version in common fails the requests at once. A
connection with no request on it closes after the pool's `idle=` (or the
server's idle timeout, or 30 s, whichever is least), before the server
would; one carrying requests to a quiet server is kept alive with PINGs.
The next connection to a server resumes with the ticket the last one got
(TLS 1.3 PSK with a fresh key exchange: no certificate sent again); when
the server allows early data, GET, HEAD and OPTIONS requests with no body
go in 0-RTT, before the handshake is over (the server tells its backend
with `Early-Data: 1`, RFC 8470); the rest waits for it, and what the
server refuses goes again at once. Health
checks of an `h3` pool are QUIC probes, whatever kind is written: an
Initial with a ClientHello to the server's UDP port, passed when the server
answers it (then closed at once), failed on silence, an ICMP refusal or a
Version Negotiation. Worth it towards an origin far away or over a lossy
path (no head-of-line blocking across requests); inside a datacenter `h2`
is as good.

A pool's `tls` is spoken by `http` and `tcp` listeners (a `tcp` listener
runs the handshake, then relays over kTLS; see [TLS on a `tcp`
listener](#tls-on-a-tcp-listener)). A `udp` listener can't encrypt to a pool,
and `okena check` refuses one that points at a pool with `tls`.

`tls` verifies the backend's chain and its name (`sni`, else the pool's
`host`, else the server as written: an address matches only an iPAddress
entry of the certificate, a name a dNSName one). The chain must go up to one of the certificates in `trust FILE`: a
single private CA or a whole bundle (1024 anchors over all pools; the one
that applies is found by name, so a bundle costs what one root does).
`trust system` takes the system's roots (`$SSL_CERT_FILE`, else the
distribution's bundle), for public origins and APIs. `verify off` encrypts
without checking who answers: only for a backend on a network you trust,
such as a container's self-signed certificate.

### Signed requests: AWS Signature V4

```nginx
pool bucket {
    server my-bucket.s3.eu-west-1.amazonaws.com:443
    host my-bucket.s3.eu-west-1.amazonaws.com
    tls { trust system; sni my-bucket.s3.eu-west-1.amazonaws.com }
    sign aws region=eu-west-1 service=s3 keys=/etc/okena/aws.keys
}
http :443 {
    tls { auto }
    route /assets/* { cache 1h; to pool bucket }     # a private bucket, served
}
```

`sign aws` signs every request to the pool with AWS Signature Version 4:
S3 and the stores that speak its API (Cloudflare R2 with `region=auto`,
MinIO, Backblaze B2, Wasabi, DigitalOcean Spaces...), Lambda function URLs
(`service=lambda`) and other AWS HTTP APIs. The request gets `X-Amz-Date`,
`X-Amz-Content-Sha256`, `X-Amz-Security-Token` (with a session token) and
`Authorization`, over its method, its path and query as they go (after
`rewrite path`), its Host (the pool's `host`, which `sign` needs) and those
fields; the client's own `Authorization` and `X-Amz-*` fields never reach the
backend. A body is signed by its SHA-256 when it is all here (`buffer
request` on the route), else as `UNSIGNED-PAYLOAD`, which S3 and its kind
take; other services want such bodies buffered.

`keys=FILE` holds `AWS_ACCESS_KEY_ID=`, `AWS_SECRET_ACCESS_KEY=` and, for
temporary credentials, `AWS_SESSION_TOKEN=` lines, or is an AWS credentials
file (`aws_access_key_id = ...`); without `keys=`, those environment
variables are read. They are read with the configuration: `okena reload`
takes new ones.

### Discovery

Servers can come from outside the file. Any of these can sit next to
`server` lines:

```nginx
pool users {
    discover file /etc/okena/users.list port=8080
    discover srv _users._tcp.service.consul
    discover docker label=okena.pool=users port=8080
    discover kubernetes service=shop/users port=http
    discover consul service=users tag=v2
}
```

| Source | Where servers come from | Checked |
|---|---|---|
| `file PATH` | one `ADDRESS[:PORT] [weight=N]` per line | every second |
| `srv NAME` | DNS SRV records; higher priorities are backups | by TTL (1-60 s) |
| `docker label=K[=V]` | running containers with the label, via the Docker socket; containers with a health check join when healthy | every second |
| `kubernetes service=NS/NAME` | the Service's EndpointSlices, ready endpoints (terminating ones only if none are ready) | every second |
| `consul service=NAME` | Consul's catalog, instances whose checks pass | every second |

`max=N` caps how many servers a source may add. Without it, a source that
more than doubles is picked up by an automatic reload, at most every 10 s. Changes reach the workers within two seconds, and a server that stays keeps
its health and connections. A source that fails or returns garbage changes
nothing: DNS or an API going away never empties a pool.

`share=N` weighs whole sources against each other: `discover kubernetes
service=a/x share=1` and `discover kubernetes service=a/y share=3` send three
times more to y, whatever the number of pods on each side.

Docker options: `port=`, `network=`, `socket=` (a read-only socket proxy is
a good idea), per-container `okena.port` and `okena.weight` labels.
Kubernetes options (all defaulted inside a pod): `port=`, `api=`, `token=`,
`ca=`, `name=`; the service account needs `get` and `list` on
`endpointslices`. Consul options: `dc=`, `tag=`, `token=FILE`, `api=`,
`port=`.

### Changing backends at runtime

With `okena { admin unix:/run/okena/admin.sock }`:

```sh
okena backend list
okena backend drain api 10.0.1.10:8080     # no new requests; the ones in flight finish
okena backend up api 10.0.1.10:8080
okena backend weight api 10.0.1.11:8080 3
```

Drains and weights survive reloads.

### Changing routes at runtime

A `routes FILE` line in an `http` listener or a `host` keeps routes in FILE,
which `okena routes` changes while okena runs, without editing the
configuration:

```nginx
http :443 {
    routes /var/lib/okena/api.conf          # need not exist yet
    route /static/* { files /srv/site }
}
```

```sh
okena routes                                            # names and files: api /var/lib/okena/api.conf
okena routes api put 'route /v2/* { to pool v2 }'       # added, or replaces the route of that head
okena routes api                                        # what it holds
okena routes api delete '/v2/*'                         # out
```

FILE's routes are read right after the `routes` line, at the start and on
every reload. A route's head is what comes before its `{`: putting a route
whose head is there replaces it. Each change is checked before anything
runs it: the command writes FILE anew (to a temporary file, renamed over
it), compiles the whole configuration and prints its errors as `okena
check` does, then reloads the running okena through the admin socket, as
`okena reload` does. When the configuration or the reload does not take
it, FILE is put back as it was and the command fails. The command runs as
the user who calls it, who needs to be able to write FILE; okena's admin
process has no part in it beyond the reload, so nothing that reaches the
metrics address can change what okena serves.

The name is the file's last part, less `.conf`, and must be unique. okena
writes FILE a route a line; one edited by hand is read the same, but routes
split over lines are not changed by these commands. `last_good` keeps the
`routes` line in its copy, not the routes: FILE stays the one read.

**Over HTTP.** `okena routes-api` serves the same commands as an HTTP API,
as a process of its own, run as the user who may change the files (a
systemd unit of its own, say). The admin process still gets no right to
rewrite the configuration:

```sh
openssl rand -hex 32 > /etc/okena/routes-token
okena routes-api unix:/run/okena/routes.sock token=/etc/okena/routes-token -c /etc/okena/okena.conf
```

| Request | Does |
|---|---|
| `GET /routes` | the names and their files |
| `GET /routes/NAME` | what NAME holds |
| `PUT /routes/NAME` | the body (one route, one line) put in, as `okena routes NAME put` |
| `DELETE /routes/NAME` | the route whose head is the body taken out |

Every request needs `Authorization: Bearer TOKEN` (32 to 512 printable
characters from the file, compared in constant time). Each change runs
`okena routes` itself, with no shell in between, so it's checked, written
and reloaded or put back exactly as above. The answers: 200 with what it
said, 422 with the configuration's errors when the change wasn't taken,
404 for a name or a head that isn't there, 401 without the token. The
address is a `unix:` path (made 0600) or a loopback `HOST:PORT`: a token
sent over plain HTTP goes nowhere else. To reach it from other machines,
put a route of okena itself in front, which brings TLS, allow lists and
limits:

```nginx
route /api/routes/* {
    allow 10.0.0.0/8
    limit 10/s key=client.ip
    rewrite path /api/routes/{*} -> /routes/{*}
    to unix:/run/okena/routes.sock
}
```

It answers one request at a time (changes go one at a time anyway), and
each request has 5 s to arrive whole. A body is one line of at most 16 KiB.
Each request is logged with its method, target and status.

---

## Protocols

### HTTP/2

`http2 on` on an `http` listener serves HTTP/2 by ALPN on TLS and by prior
knowledge on plaintext (h2c). Up to 100 streams per connection with flow
control; clients that reset more than 200 streams a second get GOAWAY. Every
route feature works the same; backends get HTTP/1.1 unless their pool says
`protocol h2`. A request body goes up beside the response: a backend that
answers before reading all of it (an early 413, a streamed echo) is heard at
once, over `protocol h2` and to an HTTP/1.1 backend, sized or chunked
(HTTP/3 clients too; `body_size` still answers 413). User-space upstream
TLS, FastCGI, gRPC-Web, mirrored and hedged requests go in turn.

#### Response priorities (RFC 9218)

Over HTTP/2 and HTTP/3 a client may say how urgent each answer is: the
`priority` request field (`u=0` to `u=7`, 3 by default, the lower the sooner;
`i` for an incremental one) or later a PRIORITY_UPDATE frame (HTTP/2's on
stream 0, HTTP/3's on the control stream, even before the request itself).
Nothing to configure. Over HTTP/3 the sender picks, among the streams with
something to send, the most urgent; among those the incremental ones take
turns and the others go one after another, in the order they came. Over
HTTP/2, streams waiting for window or room are taken by urgency.
A connection where no request says anything is sent as before, in turn.
okena's SETTINGS say NO_RFC7540_PRIORITIES; the old PRIORITY frames are
checked and ignored. The field also reaches the backend unchanged.

### HTTP/3 and QUIC

```nginx
http :443 {
    tls { auto }
    http2 on
    http3 on                       # one of: on | retry | v2 | off
    early_data on                  # 0-RTT for GET, HEAD, OPTIONS
    route /* { to pool web }
}
```

`http3 on` adds QUIC v1 and v2 on the same port over UDP and advertises it
with `Alt-Svc`. To be found on the first visit, publish a DNS HTTPS record:
`example.com. 3600 IN HTTPS 1 . alpn="h3,h2"`.

| Setting | Meaning |
|---|---|
| `http3 retry` | validate every new client's address with a Retry (by default only under load: past 64 unvalidated connections per worker) |
| `http3 v2` | move v1 clients that offer v2 to it |
| `early_data on` | accept 0-RTT; only GET, HEAD and OPTIONS proceed, marked `Early-Data: 1` (HTTP/3 only) |
| `preferred_address ADDR:PORT [ADDR:PORT]` | an address clients move to after the handshake (HTTP/3 only) |
| `okena { quic_cc bbr }` | congestion control (CUBIC by default) |
| `okena { quic_qpack off }` | offer clients no QPACK dynamic table for their requests (SETTINGS_QPACK_MAX_TABLE_CAPACITY 0): requests come in static references and literals, okena acknowledges no field sections and keeps no table for them. Answers still use okena's own table. On by default |
| `okena { quic_server_id HEX key=HEX rotation=N }` | QUIC-LB connection IDs, so a load balancer in front can route by connection ID |


### gRPC and gRPC-Web

```nginx
pool greeter { server 10.0.3.10:50051; protocol h2; health grpc }
http :443 {
    tls { auto }
    http2 on
    route /* { to pool greeter }
}
```

Trailers carry `grpc-status` through. When okena itself can't serve a gRPC
call (no server, timeout), it answers as gRPC: 14 UNAVAILABLE, 4
DEADLINE_EXCEEDED and so on. gRPC-Web (binary and text) from browsers is
translated to gRPC for a `protocol h2` pool with no configuration; add the
route's `cors` for pages on other origins. JSON clients of a gRPC service
(gRPC-JSON transcoding, by its `google.api.http` rules) go through the
`grpcjson` addon ([addons/grpcjson](../addons/grpcjson/README.md)).

### WebSocket and other upgrades

Nothing to configure. An `Upgrade` request answered with 101 turns the
connection into a tunnel with the backend. Over HTTP/2 and HTTP/3, clients
use extended CONNECT (RFC 8441, RFC 9220: okena's SETTINGS allow it) and the
backend still gets an HTTP/1.1 upgrade, with a key of okena's own; its 101
is the stream's 200, and the bytes go both ways as the stream's DATA until
the backend closes.

---

## The `okena` block

Settings for the process as a whole. All are optional.

```nginx
okena {
    workers auto
    profile balanced
    metrics :9464 token=/etc/okena/metrics.token
    admin unix:/run/okena/admin.sock
    user okena
    reload on-change
    last_good on
}
```

| Directive | Default | Meaning |
|---|---|---|
| `workers N\|auto` | auto | one per CPU allowed by the affinity mask and the cgroup quota (at most 1024) |
| `io_engine auto\|io_uring\|epoll` | auto | io_uring when the kernel and seccomp allow it, otherwise epoll (okena logs why) |
| `consolidate on\|off` | off | light load on fewer workers: below one CPU's worth of work, all workers summed, only as many as it needs at about 40% each keep working, and the others stop accepting and hand their connections (HTTP/1.1 in the clear) to them between two requests; past one and a half CPUs, or one worker past 75%, all work again. A request that wakes a sleeping worker pays the scheduler's wake on an idle CPU; a few awake ones take it for less (10,000 requests a second: about a tenth less CPU each). A connection may then change workers, and with it whose circuit breaker and limits it meets |
| `accept_queue shared\|worker` | shared | io_uring: `shared` puts every worker's accepts on one queue a listener (connections go round the workers, few clients spread evenly); `worker` gives each worker a queue of its own (SO_REUSEPORT, as epoll always does): with connections opened and closed at a high rate, a shared queue's arrival wakes one accept, a busy worker's, while idle ones sleep |
| `profile` | balanced | `latency` (busy-poll), `throughput` (never poll), `memory-lean` (fewer idle connections, smaller cache) |
| `pin_workers auto\|on\|off` | auto | `auto` pins a worker past half a core of load and unpins it under a fifth |
| `busy_poll auto\|saturated\|DURATION` | auto | poll instead of sleeping: `auto` polls only while events arrive within 50 µs of each other, and only on a pinned worker; `saturated` polls up to 50 µs only on a pinned worker busy all but a ninth of its time of late (a closed loop's throughput gets the CPU a sleep would leave idle, while a worker with time to spare sleeps as with `0us`, its CPU a request unchanged); `200us` always polls that long; `0us` never |
| `watchdog DURATION` | 2s | a worker stuck this long is replaced |
| `drain delay=T timeout=T` | 0s, 8s | on stop, reload and upgrade: wait `delay` (for load balancers to notice), then let connections finish for `timeout`; what is still open after that is closed |
| `reload on-change\|signal` | signal | `on-change` reloads when the file, an included one, or a certificate or key it names changes (renewed in place: served without a restart) |
| `last_good on\|off` | off | keep the last config that ran as `FILE.good` and start from it if `FILE` is broken |
| `date on\|off` | on | the Date field okena writes in its own answers and adds to a backend's that has none (RFC 9110 6.6.1); `off` when something in front stamps it, or a benchmark compares against servers that send none |
| `overload on\|off` | on | the overload manager: under pressure (full listeners, a loop that falls behind) idle connections go sooner, answers say `Connection: close`, then `priority bulk` and `normal` routes get 503. `off` when a balancer in front sheds load itself |
| `user NAME\|UID[:GROUP]` | | drop to this user for everything that faces the network |
| `metrics ADDR [token=FILE]` | | Prometheus, health probes, status, dashboard |
| `metrics_push URL [every=T]` | 15s | the same metrics pushed over OTLP |
| `zone NAME` | | this instance's zone, for [zone-aware balancing](#zones) |
| `ja4 on` | off | compute [JA4](#client-fingerprints-ja4) for the access log alone |
| `admin unix:PATH` | | the socket `okena reload`, `backend`, `drain`, `top`, `purge` use |
| `upgrade unix:PATH` | | binary upgrades without dropping connections (`okena upgrade`) |
| `handshake_budget T wait=T` | 100us, 1s | TLS crypto per loop turn, so a handshake flood can't starve requests in flight; hellos waiting longer than `wait` are closed |
| `ticket_keys FILE` | | shared TLS session ticket keys for a fleet |
| `cache_memory SIZE` | 64MiB | the response cache in memory, per worker |
| `cache_disk DIR size=SIZE` | | a shared disk tier |
| `geoip FILE` | | a MaxMind country database, for `country:` and `client.country` |
| `geoip_asn FILE` | | a MaxMind ASN database (GeoLite2-ASN), for `asn:` and `client.asn` |
| `acme DIR ca=URL ...` | | the ACME CA, see [TLS](#automatic-https) |
| `local_ca DIR` | /var/lib/okena/ca | the development CA |
| `ech NAME KEYFILE...` | | Encrypted Client Hello |
| `quic_cc cubic\|bbr` | cubic | QUIC congestion control |
| `keylog FILE` | | TLS secrets of okena's own QUIC client connections (`protocol h3`/`hq` pools), NSS key log lines (Wireshark reads them); opened at start, for debugging only |
| `quic_server_id HEX` | | QUIC-LB server ID |
| `fleet ADDR...` | | other instances' metrics addresses, for `okena purge` (they must share the metrics token) |
| `cdn_loop NAME [max=N]` | | loop detection between caches (RFC 8586) |
| `bird PATH protocol=P [pool=]` | | announce an anycast route through BIRD while healthy |
| `gateway kubernetes dir=DIR` | | act as a Kubernetes Gateway API implementation |
| `xdp IFACE...` `drop` `syn_rate` | | the in-kernel packet path, see [XDP](#xdp-load-balancing-in-the-kernel) |

**Security model.** Each kind of process (workers, health checker, logger,
admin, ACME, cache keeper...) runs under its own seccomp filter: no `execve`,
no `ptrace`, no executable memory, and an io_uring worker is allowed only a
handful of system calls. With `user`, everything that touches the network
drops to that user with no capabilities. The supervisor stays as started so
it can bind low ports and read private keys on reload, and the config
compiler it uses for that is confined to reading by seccomp and Landlock.

---

## Metrics, logs, traces and alerts

### The metrics address

`okena { metrics :9464 }` serves:

| Path | What |
|---|---|
| `/metrics` | Prometheus metrics |
| `/live` | 200 while the process runs |
| `/ready` | 200 while it serves; 503 while starting or draining |
| `/status` | the instance as JSON |
| `/dashboard`, `/` | a live page of listeners, routes, pools and servers |
| `POST /purge` | cache purge (needs `token=`) |

With `token=FILE`, everything except `/live` and `/ready` needs the token, as
`Authorization: Bearer` or as a Basic password, so Prometheus and a browser
both work. Use it on a trusted network or behind TLS.

Notable metrics: requests, bytes and responses by status class per listener;
`okena_http_request_duration_seconds`; `okena_tls_handshakes_total` by
version and result; `okena_cache_hits_total`; `okena_http_retries_total`;
`okena_udp_dropped_total`; and `okena_tls_certificate_not_after_seconds` for
expiry alerts:

```
(okena_tls_certificate_not_after_seconds - time()) / 86400 < 14
```

Per server, `okena_backend_responses_total{pool,server,class}` counts its
answers by status class and `okena_backend_response_seconds` (`_sum`,
`_count`) their time, so error rates and latency are seen per server, not
only per listener. `okena_http_refused_total{listener,reason}` counts what was
answered before any backend: `auth` (401), `forbidden` (`jwt require`), `acl`,
`limit` (429), `overload`, `body_size` (413), `signed`.

A route that says `metrics NAME` gets `okena_route_requests_total{route,class}`
and a histogram, `okena_route_request_duration_seconds`; routes that share a
name share the counts. It is asked for, route by route, to keep the number of
series what you choose:

```nginx
route /v1/orders/* { metrics orders; to pool orders }
```

`okena top` shows the same as a table in the terminal, refreshed every
second.

### Access logs

On an `http` listener (and on `tcp` and `udp` ones, below):

```nginx
access_log /var/log/okena/access.log         # or stdout, stderr, off (default)
access_log syslog://10.0.0.5                 # UDP 514
access_log syslog+tcp://logs:601
access_log syslog+tls://logs:6514 trust=/etc/okena/logs-ca.pem
access_log otlp://collector:4318             # OpenTelemetry logs over OTLP/HTTP
```

One JSON line per request: `time`, `listener`, `client`, `peer`, `method`,
`host`, `target`, `status`, `bytes`, `duration_ms`, `upstream`, `source`
(`backend` or `okena`), `user_agent`, `referer`, `tls` (`"1.3"`, `"1.2"` or
`null`), `upstream_ms` (from the request to the backend's answer head;
`null` when okena answered), `bytes_in` (the request's head and body),
`retried`, `request_id`, with tracing, `trace_id` and `span_id`, behind a PROXY v2
header with TLVs, `proxy` (an object of those it had), and when JA4 is
computed, `ja4`.

**Fields and formats of one's choosing.** `fields=` adds to each line, after
those above, what the list names (16 at most):

```nginx
access_log /var/log/okena/access.log fields=header:x-user,response_header:content-type,cookie:sess,query:page,user,protocol,sni,cache,country,asn
access_log /var/log/okena/access.log format=combined    # or common
access_log /var/log/okena/access.log fields=tls.version,tls.cipher,tls.client.subject,tls.client.fingerprint
```

| Item | The field |
|---|---|
| `header:NAME`, `response_header:NAME` | `"header.NAME"`: the request's field; `"response_header.NAME"`: the backend's |
| `cookie:NAME`, `query:NAME` | `"cookie.NAME"`, `"query.NAME"` |
| `user` | who the route's `auth` proved |
| `protocol` | `"HTTP/1.0"`, `"HTTP/1.1"`, `"HTTP/2"`, `"HTTP/3"` |
| `sni` | the name the TLS client asked for |
| `tls.version`, `tls.cipher`, `tls.client.subject`... | the TLS and the client's certificate: any of the [`${tls.client.*}`](#client-certificates-mtls) by its name |
| `cache` | on a route with `cache`: `hit`, `miss`, `stored`, `bypass`, `method` |
| `country`, `asn` | the client's, with `okena { geoip }` and `geoip_asn` |

What is not there is `null`; values are cut to 240 bytes. `format=combined`
writes NCSA's combined lines instead of JSON (Apache's, nginx's default:
what GoAccess, fail2ban and AWStats read), `format=common` the same without
referer and user agent:

```
203.0.113.9 - ann [04/Dec/2026:13:10:01 +0000] "GET /a?b=1 HTTP/1.1" 200 1234 "https://r.test/" "curl/8.5"
```

The client is the one `trusted_proxies` say, the time UTC, the size the
bytes sent (head and body, as the JSON line's `bytes`), `"` `\` and bytes
that are not printable written `\xHH`, `-` for what is missing. An
`otlp://` destination takes JSON lines only (their fields become its
attributes); `fields=` and `format=` are for `http` listeners.

A route chooses its share: `log off` writes no line for it (a health check
polled every second), `log sample=5%` one in twenty. Metrics count every
request either way. Workers never write files or wait for the network: they pass lines
to a logger process and drop them (counted in
`okena_access_log_dropped_total`) rather than slow down a request.
`SIGUSR1` or a reload reopens files, which is all logrotate needs.

On a `tcp` or `udp` listener, `access_log` (the same destinations) writes
one line per connection when it closes, or per flow when it ends: `time`,
`listener`, `proto`, `client`, `client_port`, `upstream` (`null` when it
never reached one: refused, or no server up), `bytes_in`, `bytes_out`,
`duration_ms`.

### Tracing

On an `http` listener:

```nginx
tracing otlp://collector:4318 sample=5%
```

Each request becomes an OpenTelemetry server span (W3C Trace Context). A
valid incoming `traceparent` is continued; otherwise okena starts a trace.
The backend always gets okena's span as parent. Sampling is parent-based, and
`sample=` applies to new traces. For `otlp+https://`, `trust=FILE` names the
collector's CA.

**Metrics pushed over OTLP.** Beside the pull from `metrics`, okena can push
the same families to an OpenTelemetry collector (Datadog, Grafana Cloud,
New Relic and the others take OTLP):

```nginx
okena { metrics_push otlp://collector:4318 every=15s }
```

Every `every=` (15 s by default) the logger sends one snapshot to
`/v1/metrics` (or the URL's path) as OTLP JSON: counters and histograms as
cumulative monotonic sums (a histogram's `_bucket`, `_sum` and `_count` each
a metric, `le` an attribute), the rest as gauges, labels as attributes. A
collector that is down gets the next snapshot when it is back (one not taken
is replaced, never piled up). `otlp+https://` with `trust=FILE` as for
`tracing`.

**B3.** Services traced with Zipkin's headers (Brave, older Envoy and Istio
meshes) can keep theirs: `propagate=` lists what the backend gets, `w3c`
(`traceparent`, the default), `b3` (one `b3` field) and `b3multi`
(`X-B3-TraceId`, `-SpanId`, `-ParentSpanId`, `-Sampled`):

```nginx
tracing otlp://collector:4318 propagate=w3c,b3multi
```

With B3 in the list, a request without a valid `traceparent` continues the
trace of its `b3` field or `X-B3-*` fields (a 64-bit trace id is the low
half of okena's; `X-B3-Flags: 1` samples it; no decision: `sample=`
decides), and the client's B3 fields are replaced by okena's.

### Alerts

```nginx
alerts {
    webhook https://hooks.example.com/okena
    slack https://hooks.slack.com/services/T/B/X
    telegram token=123:ABC chat=-100123
    on backend reload worker discovery certificate
    every 10s
    name edge-1
}
```

Backends down or unreachable and back (health checks, failed connects;
ejection for failing answers is logged but not alerted), workers restarted, reloads refused, discovery
failing, certificates within 14 days of expiry. Repeats from several workers
are grouped into one message per `every` window. HTTPS targets are verified
against the system roots, or `trust=FILE`; Telegram takes `api=` for a Bot API
other than Telegram's.

---

## The edge

### XDP: load balancing in the kernel

```nginx
okena { xdp eth0 }

pool web {
    server 10.0.0.21:80
    server 10.0.0.22:80
    health tcp every=200ms
}

tcp 203.0.113.10:80 { mode xdp; to pool web }
tcp [2001:db8::10]:443 { mode xdp encap=gue; to pool web }
```

A `mode xdp` listener isn't a socket. Its packets are handled in the NIC
driver before the kernel's network stack, wrapped in an outer header and
sent to a server, which answers the client directly (direct server return).
The flow table keeps a flow on its server, and new flows go through a maglev
table that is the same on every instance, so ECMP between balancers is safe.
IPv4 and IPv6 in any mix, IP-in-IP or GUE (`encap=gue port=6080`, which lets
the servers' NICs spread flows by RSS). Path MTU discovery works through it.
`udp` listeners take `mode xdp` too. It needs `okena { xdp IFACE }` naming the
interfaces (`okena check` says so when it's missing), and CAP_BPF and
CAP_NET_ADMIN; without the capabilities okena serves everything else and says
why.

On the servers: the VIP on `lo`, the tunnel device up (`tunl0`, `sit0`,
`ip6tnl0`, or `ip fou add port 6080 gue`), `rp_filter` off on it, and
`arp_ignore=1`, `arp_announce=2`.

**A packet filter for everything.** The same program can drop traffic for
every listener, whatever its engine:

```nginx
okena {
    xdp eth0
    drop 192.0.2.0/24 2001:db8:bad::/48 file:/etc/okena/drop.txt
    syn_rate 100/s burst=200          # new TCP connections per source (IPv4 address or IPv6 /64)
}
```

Lists of a million prefixes per family; a dropped packet costs about 40 ns.

### A floating address with VRRP

```nginx
vrrp eth0 vrid=51 priority=150 address=203.0.113.10/24 advert=1s track=web
# on the other node: priority=100
```

VRRP v3 (RFC 9568), IPv4 or IPv6. The node with the highest priority holds
the address, and takes it back when it returns (`preempt=off` to leave it
where it is). An okena that can't take traffic (draining, stopping, or its
`track` pool with no server up) gives it up immediately.

### Anycast with BIRD

```nginx
okena { bird /run/bird/bird.ctl protocol=anycast pool=web }
```

okena enables BIRD's `anycast` protocol only while it can serve (and `pool`
has a server up), so an unhealthy node withdraws its route. Pair it with
`drain delay=` of a few seconds.

### Kubernetes Gateway API

```nginx
okena { gateway kubernetes dir=/var/lib/okena/gateway }
include "/var/lib/okena/gateway/*.conf"
```

okena watches Gateways, HTTPRoutes, GRPCRoutes, TLSRoutes, TCPRoutes and
UDPRoutes of its GatewayClass (`controllerName: okena.dev/gateway-controller`),
writes them as okena config, reloads when they change, and reports status
back. Inside a pod nothing else is needed; elsewhere give `api=`, `token=`,
`ca=` and `name=`, as for `discover kubernetes`. `class=` picks another
GatewayClass name. A generated config that doesn't check is refused whole, and the running
one stays.

**Ingress.** `ingress=CLASS` serves the cluster's `Ingress` resources of that
class too (`spec.ingressClassName`, or the older `kubernetes.io/ingress.class`
annotation; `ingress_default=on` adds those that name no class), with or
without the Gateway API installed:

```nginx
okena { gateway kubernetes dir=/var/lib/okena/gateway ingress=okena http=8080 https=8443 }
include "/var/lib/okena/gateway/*.conf"
```

Rules' hosts and paths (`Prefix` and `ImplementationSpecific` match by path
element, `Exact` the path itself), Services by port number or name (their
EndpointSlices followed), `spec.tls` Secrets as HTTPS on `https=`, and the
default backend for what no rule takes. Each Ingress goes through the same
translation and checks as the Gateway API's resources (it is turned into a
Gateway and HTTPRoutes of its own namespace), so what an Ingress's author
writes cannot reach okena's configuration as anything but a value. The service
account needs `list` on `ingresses` (networking.k8s.io).

nginx's annotations (`nginx.ingress.kubernetes.io/...`) that okena takes:

| Annotation | In okena |
|---|---|
| `rewrite-target` | paths become regular expressions (anchored at their start, any case, as nginx) and the path is rewritten; `$1`..`$9` are their groups (`/something(/\|$)(.*)` with `/$2`) |
| `use-regex: "true"` | paths as regular expressions, no rewrite |
| `ssl-redirect` | **on by default** for a rule whose host `spec.tls` covers: HTTP answers 308 to `https://`; `"false"` turns it off |
| `force-ssl-redirect: "true"` | the same for every rule, TLS or not |
| `backend-protocol` | `HTTPS` (TLS to the Service, not verified, as nginx), `GRPC` (HTTP/2), `GRPCS` |
| `permanent-redirect`, `temporal-redirect` (and `-code`) | every path redirected to that URL |
| `app-root` | `/` alone redirected (302) there |
| `whitelist-source-range`, `allowlist-source-range`, `denylist-source-range` | `allow`, `deny` |
| `proxy-body-size` | `body_size` (`8m`, `1g`; `0`: no cap) |
| `enable-cors` and `cors-allow-origin`, `-methods`, `-headers`, `-credentials`, `cors-expose-headers`, `cors-max-age` | `cors`, with nginx's defaults (an origin of `*` goes without credentials) |
| `proxy-read-timeout`, `proxy-send-timeout` | `timeout try=`, rounded up to 1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 1800 or 3600 s |
| `limit-rps`, `limit-rpm` | `limit N/s` per client, a burst of five times that |
| `affinity: cookie`, `session-cookie-name`, `session-cookie-max-age` | the pool's `sticky cookie=` |
| `auth-url` | `auth forward` to that URL: a Service's pool when its host is `NAME` (the Ingress's namespace) or `NAME.NAMESPACE.svc[.DOMAIN]` (`https`: TLS, not verified, as nginx), else a pool by that name (`https`: verified against the system's roots); `$host` in it is the rule's host. A URL okena can't ask, or a Service that isn't there, makes the rule answer 500: it never lets anyone in unasked |
| `auth-signin` | `signin=`; nginx's `$host`, `$http_host`, `$best_http_host`, `$scheme`, `$pass_access_scheme`, `$request_uri` and `$escaped_request_uri` become okena's; one with another variable is left out (a 401 instead of the redirect) |
| `auth-response-headers` | `copy=` |
| `auth-cache-key` (with `auth-cache-duration`, `5m` by default) | `cache=`: okena's key is always the method, host, target, Cookie and Authorization |
| `canary: "true"` | the Ingress isn't served on its own; each of its paths joins the rule of the same host, path and path type in another Ingress of its namespace (none: it isn't served at all). In nginx's order: `canary-by-header` (`always` to the canary, `never` not), or with `canary-by-header-value` that value, or `canary-by-header-pattern` a value it matches; then `canary-by-cookie` (`always`, `never`); then `canary-weight` out of `canary-weight-total` (100) as a `split` |

Each value is checked before it is written, and one that doesn't pass is left
out: an allowlist none of whose entries pass lets nobody in, and an `auth-url`
that doesn't pass closes the rule. Snippets
(`configuration-snippet`, `server-snippet`) are never taken.

**Status.** With `address=IP,NAME,...` (what clients reach okena at) or
`publish_service=NAMESPACE/SERVICE` (that Service's load balancer, looked up
each second), okena writes each Ingress's `status.loadBalancer.ingress` and
each Gateway's `status.addresses`, so `kubectl get ingress` shows the address
and external-dns can follow it. That needs `patch` on `ingresses/status`.

**Helm.** `contrib/helm/okena` installs okena as the cluster's Ingress controller
(and GatewayClass, with `gatewayClass.create=true`): RBAC, the IngressClass, a
Deployment or a DaemonSet running as a user without privileges, readiness on
`/ready`, a drain before the pod stops, and a LoadBalancer Service.

```sh
helm install edge contrib/helm/okena --namespace ingress --create-namespace
```

---

## Running okena

### Commands

| Command | What it does |
|---|---|
| `okena [run] [-c FILE]` | serve (default `/etc/okena/okena.conf`) |
| `okena check [FILE]` | validate; exit 0 when valid |
| `okena check --diff [FILE]` | what a reload with FILE would change in the running instance |
| `okena check --host [FILE]` | host settings that would hold okena back (a stateful firewall on its traffic, conntrack, somaxconn, ports, file limits, kTLS, io_uring) |
| `okena explain [FILE]` | the effective config, defaults written out |
| `okena fmt [-w] FILE` | canonical layout |
| `okena route 'METHOD URL [name:value...]'` | which route and pool a request would take |
| `okena regex PATTERN TEXT...` | test a route regex |
| `okena reload` | reload and report the result |
| `okena upgrade -c FILE` | replace the binary without refusing a connection |
| `okena drain [wait]` / `okena resume` | take the instance out of rotation (`/ready` 503) and back |
| `okena backend list\|drain\|up\|weight` | change servers at runtime |
| `okena routes [NAME [put ROUTE \| delete HEAD]]` | change the routes of a `routes FILE` at runtime |
| `okena routes-api ADDR token=FILE [-c CONF]` | the same over HTTP, token-authenticated, as a process of its own |
| `okena maintenance [on\|off [ROUTE]]` | maintenance mode |
| `okena bans` / `okena unban ADDRESS\|all` | the clients `ban` refuses, and lifting them |
| `okena top [once]` | live view of listeners, pools and servers |
| `okena purge url\|prefix\|tag VALUE` | purge the cache (and the fleet's) |
| `okena health` | exit 0 when the running instance is ready (for Docker HEALTHCHECK; needs `metrics`) |
| `okena certs` | certificates served, expiry, ACME state |
| `okena cert selfsigned\|csr DIR NAME...` | make a key and a certificate or CSR |
| `okena trust [remove]` | install the development CA |
| `okena sign KEYFILE PATH TTL` | a signed URL |
| `okena ech new FILE` / `okena ech print` | ECH keys and their DNS value |
| `okena ranges cloudflare` | a built-in provider range list |
| `okena bench URL [rate=N] ...` | open-loop load generator with coordinated-omission correction |

Commands that talk to a running instance find its admin socket through the
config, so they take `-c FILE` too.

### Reloads, drains and upgrades

* **Reload** (`SIGHUP`, `okena reload`, or `reload on-change`): the new config
  is compiled in a separate process; if anything is wrong, nothing changes.
  New workers take over the listening sockets, so no new connection is
  refused, and the old workers finish the requests they have. A connection
  still open when the drain timeout runs out (8 s by default, plus a 5 s
  margin) is closed: raise `okena { drain timeout= }` if you carry long
  `tcp` streams, WebSockets or downloads you don't want cut on reload.
* **Drain** (`okena drain`): `/ready` turns 503 so the load balancer in front
  stops sending, HTTP/1 connections close after their current response,
  HTTP/2 and HTTP/3 get GOAWAY. `okena drain wait` returns when nothing is
  left open.
* **Upgrade** (`okena upgrade -c FILE`, with `okena { upgrade unix:PATH }`):
  the new binary takes the sockets from the running one and starts its
  workers; only then does the old one drain, as on a reload, and exit. If the
  new one can't start, the old one carries on. HTTP/3 connections don't
  survive an upgrade: QUIC sockets are opened anew, and clients reconnect.
* An HTTP/1.x request that crashes a worker twice is quarantined for 10
  minutes (503 before parsing), and a stuck worker is replaced by the watchdog.

### systemd

`contrib/systemd` has a service and a socket unit. okena speaks the notify
protocol (`Type=notify-reload`: `READY=1`, `RELOADING=1`, `STOPPING=1`,
`WATCHDOG=1`) and accepts socket activation, without libsystemd. With systemd
holding the sockets, even a restart refuses no new connection.

### Docker

The image is built `FROM scratch`, under 1 MB, runs as non-root (65532), and reads
`/etc/okena/okena.conf`:

```yaml
services:
  okena:
    image: okena
    network_mode: host                     # no docker-proxy in the path
    cpuset: "0-3"
    security_opt:
      - seccomp=docker/okena.seccomp.json  # Docker's default profile plus io_uring
    volumes:
      - ./okena.conf:/etc/okena/okena.conf:ro
    stop_grace_period: 10s
```

The image runs as an unprivileged user, so with host networking it can't bind
ports below 1024 as it is. Either lower the host's limit (`sysctl
net.ipv4.ip_unprivileged_port_start=80`), or start the container as root
(`user: "0:0"`) and let okena drop privileges itself with `okena { user 65532 }`:
only the supervisor keeps root, to bind ports and read keys on reload.

Without the seccomp profile okena runs on epoll and says so. Without host
networking, disable the daemon's userland proxy and raise
`net.core.somaxconn` and `net.ipv4.ip_local_port_range` with `sysctls:`.
`okena check --host` lists what to change.

**The host's firewall costs more than okena does.** Every packet okena sends
and receives runs the host's netfilter rules. With firewalld (its zones'
nftables chains, interface name matches and conntrack), HTTP/1.1 through
okena on two workers did 160k requests a second on loopback, and 232k in a
network namespace without rules: the firewall took about a quarter of the
workers' CPU, more than okena's own code (7%). On a host that only balances,
keep the rules on okena's ports few and stateless (`notrack` in a raw chain)
or filter in front of it. `okena check --host` warns when connections in its
namespace are tracked.

---

## Recipes

Complete configurations for common jobs. Each one passes `okena check`.

### A website and its API, on one domain

```nginx
okena { metrics 127.0.0.1:9464 }

pool api {
    server 10.0.1.10:8080
    server 10.0.1.11:8080
    health http GET /healthz
}

http :80 { route /* { respond 404 } }

http :443 {
    tls { auto }
    http2 on
    http3 on
    headers preset=secure
    compress br gzip

    host example.com www.example.com {
        route /api/* { to pool api }
        route /assets/* { files /srv/site precompressed=br,gz cache=immutable }
        route /* { files /srv/site fallback=/index.html }
    }
}
```

### An API gateway: JWT, per-user limits, CORS

```nginx
policy signed_in {
    auth jwt {
        jwks https://auth.example.com/.well-known/jwks.json trust=/etc/okena/idp-ca.pem
        issuer https://auth.example.com
        audience api
        claims sub -> x-user-id
    }
    limit 100/s key=jwt.sub
    cors origins=https://app.example.com methods=GET,POST,PUT,DELETE headers=authorization,content-type
}

pool orders { server 10.0.2.10:8080; server 10.0.2.11:8080 }
pool users  { server 10.0.3.10:8080 }

http :443 {
    tls { auto }
    http2 on
    trusted_proxies 10.0.0.0/8
    access_log stdout

    host api.example.com {
        route /v1/orders/* GET POST OPTIONS {
            use signed_in
            idempotency header=idempotency-key ttl=24h
            to pool orders
        }
        route /v1/users/* GET PUT OPTIONS { use signed_in; to pool users }
        route /healthz { respond 200 "ok" }
    }
}
```

### A canary release

```nginx
pool stable { server 10.0.4.10:8080; server 10.0.4.11:8080 }
pool canary { server 10.0.4.20:8080 }

http :443 {
    tls { auto }
    host shop.example.com {
        route /* {
            match header:x-canary=yes {
                to pool canary                      # testers opt in
            }
            split stable=95% canary=5% sticky=cookie:release
        }
    }
}
```

### A PostgreSQL primary with a standby

Everything goes to the primary; the standby gets connections only while the
primary is down.

```nginx
pool pg {
    server 10.0.0.11:5432
    server 10.0.0.12:5432 backup
    health tcp every=1s fall=2
}

tcp :5432 {
    to pool pg
    limits { per_source 200 }
    timeout { idle 1h }
}
```

### A caching edge in front of an origin

```nginx
okena { cache_memory 1GiB; cache_disk /var/cache/okena size=200GiB }

pool origin {
    server origin.example.net:443
    host origin.example.net                  # the Host it serves, and its TLS name
    tls { trust /etc/okena/origin-root.pem } # the root the origin's chain ends at
}

http :443 {
    tls { auto }
    http2 on
    http3 on
    trusted_proxies cloudflare
    host cdn.example.com {
        route /* { cache 1h stale-while-revalidate=5m stale-if-error=1d; to pool origin }
    }
}
```

### Containers that register themselves

```nginx
pool web { discover docker label=okena.pool=web port=8080 }

http :80 {
    route /* { to pool web }
}
```

Start a container with `--label okena.pool=web` and it receives traffic within
two seconds, or once its Docker health check passes if it has one. Stop it and
it leaves the pool just as fast.

---

## Limits at a glance

| What | Limit |
|---|---|
| addresses per listener | 256 (1024 listener addresses in all) |
| paths and methods per route | 256 |
| `match` blocks per route | 1024 |
| request head | 16 KiB |
| request body | unlimited by default, `limits { body_size }` up to 4 GiB; per route or host with `body_size` |
| chunks under 16 bytes in a request body | 1024 (past them: 400 and the connection reset; a backend's answer has no such limit) |
| HTTP/2 streams per connection | 100 |
| `split` pools | 2 to 256 per split (65536 in all), shares to 0.01% |
| `retry` | 0 to 5 |
| `source` addresses | 256 per pool, 65536 in all |
| ACME certificates | 4096 configured per instance (each `acme` line is one, up to 15 names; with `auto`, each name is one), plus 262144 `on_demand` |
| error page | 1 MiB (64 MiB in all) |
| `respond` body | 1 MiB (past 4 KiB, sent from the loaded config with no copy) |
| rate limit keys | 1M by default, `rate_limit_keys` up to 256M, kept across reloads |
| idempotency keys | `idempotency_store`: 65536 by default, up to 64M; answers up to 16 MiB |
| cache purges | by URL and tag: no limit (a shared table of times); by prefix: the last 4096, older answers fetched again past that |
| include depth | 16 |
| workers | 1024 |

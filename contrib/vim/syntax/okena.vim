" Vim syntax file
" Language: okena configuration (okena.conf)
" Maintainer: the okena project
" Install: copy syntax/ and ftdetect/ into ~/.vim (or ~/.config/nvim)

if exists("b:current_syntax")
  finish
endif

syn case match
syn keyword okenaBlock okena http tcp udp pool route host tls match limits timeout alerts addon health connect auth cors idempotency_store fleet_limits gateway xdp acme
syn keyword okenaDirective access_log admin allow alpn audience auto balance ban bird body body_idle body_size breaker buffer busy_poll cache cache_disk cache_memory canonical cdn_loop cert challenge claims client_ca compress concurrency connections date default deny discover drain drop early_data early_hints ech errors every fault files fleet geoip geoip_asn handler handshake_budget header headers hedge hold http2 http3 idempotency idle io_engine issuer ja4 jwks key keylog ktls last_good leeway limit limit_rate local local_ca log log_body maintenance map masque metrics metrics_push mirror mode mss name ocsp on on_demand on_error outlier overload per_source phases php pin_workers policy poll preferred_address priority profile protocol proxy_protocol queue quic_cc quic_server_id rate_limit_keys redirect redirects reload require respond response responses retry retry_budget rewrite routes run server sign signed_urls slack slow_start sni source split starttls sticky syn_rate telegram ticket_keys to tracing trusted_proxies tunnel upgrade use user versions vrrp watchdog webhook workers zone
syn match okenaDirective "\<transparent\>"
syn keyword okenaValue on off auto none required optional passthrough request aws postgres
syn match okenaComment "#.*$" contains=okenaTodo
syn keyword okenaTodo TODO FIXME XXX contained
syn region okenaString start=+"+ skip=+\\\\\|\\"+ end=+"+ contains=okenaVariable
syn match okenaVariable "\${[a-z0-9_.:-]\+}"
syn match okenaKey "\<[a-z_][a-z0-9_-]*=" contains=okenaKeyEq
syn match okenaKeyEq "=" contained
syn match okenaNumber "\<[0-9]\+\(\.[0-9]\+\)\?\(ms\|us\|s\|m\|h\|d\|B\|KiB\|MiB\|GiB\|TiB\|%\|/s\|/m\|/h\|/d\)\?\>"
syn match okenaAddress "\<\([0-9]\{1,3}\.\)\{3}[0-9]\{1,3}\(/[0-9]\{1,2}\)\?\(:[0-9]\+\)\?"
syn match okenaAddress "\[[0-9a-fA-F:]\+\]\(:[0-9]\+\)\?"
syn match okenaAddress "\s\zs:[0-9]\+\>"
syn match okenaPath "\s\zs/[^ \t;{}]*"
syn match okenaRegex "\~[^ \t;{}]\+"
syn match okenaBrace "[{};]"

hi def link okenaBlock Structure
hi def link okenaDirective Statement
hi def link okenaValue Constant
hi def link okenaComment Comment
hi def link okenaTodo Todo
hi def link okenaString String
hi def link okenaVariable Identifier
hi def link okenaKey Type
hi def link okenaNumber Number
hi def link okenaAddress Special
hi def link okenaPath Directory
hi def link okenaRegex Special
hi def link okenaBrace Delimiter

let b:current_syntax = "okena"

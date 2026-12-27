; HTTP/1.1 reverse proxy: the exchange state machine (docs/ARCHITECTURE.md, Request path).
;
; Written once for both engines. It talks to them through four
; primitives each engine implements:
;   h_recv   ebx = session, ecx = side (0 client, 1 upstream), rdi = buffer,
;            esi = room. Later: http_recv_done(ebx, ecx, rax = bytes,
;            0 at the end of the stream, negative on an error).
;   h_send   ebx, ecx, rdi = bytes, esi = how many. Later:
;            http_send_done(ebx, ecx, rax = 0, or negative on an error).
;   h_connect  ebx: connect to a server of S_POOL. Later: http_connected
;            or http_connect_failed.
;   h_upclose  ebx: close the upstream connection (nothing in flight on it).
; One operation of a session is in flight at a time, so a slow side
; stops the other (backpressure), and every buffer has one owner.
;
; This first version opens one upstream connection per request; pooling
; comes next.

; A session's state is 512 bytes in a dense array (8 to a page): what an
; idle keep-alive connection keeps. Its buffers are 64 KiB of address
; space of their own, touched only as far as an exchange uses them, and
; given back whole when the connection is idle (PH_TRIM).
H_SHIFT		:= 9		; state
HB_SHIFT	:= 19		; buffers: 64 KiB for HTTP, the TLS area, the upstream TLS area...
HB_LOW		:= 1 shl 18	; (... all in the first 256 KiB; the rest is an HTTP/3 stream's send
			; ring alone, HB_H3RING: address space, its pages touched as it is used)
H_STATE		:= 0
H_INLEN		:= 4		; bytes in IN
H_INOFF		:= 8		; first unconsumed byte of IN
H_OUTLEN	:= 12
H_UPLEN		:= 16
H_UPOFF		:= 20
H_BODY		:= 24		; BK_* of the request body
H_RBODY		:= 28		; BK_* of the response body
H_REMAIN	:= 32		; q: request body bytes left (BK_LENGTH)
H_RREMAIN	:= 40		; q: response body bytes left
H_FLAGS		:= 48		; HX_*
H_STATUS	:= 52
H_SPTR		:= 56		; q: what an engine still has to send
H_SLEN		:= 64		; d
H_CK		:= 72		; request chunked decoder (CK_SIZE)
H_RCK		:= 104		; response chunked decoder
; buffers, from H_BUF
HB_IN		:= 0		; client bytes: the request head, then its body
H_IN_CAP	:= 16384
HB_OUT		:= HB_IN + H_IN_CAP	; heads okena writes, chunk framing
H_OUT_CAP	:= 20480
HB_UP		:= HB_OUT + H_OUT_CAP	; upstream bytes: the response
H_UP_CAP	:= 16384
; access log: the request as it was, and its exchange's counters
H_LT0		:= 184		; q: TSC when the request head was parsed, 0 = none
H_XBYTES	:= 192		; q: bytes sent to the client in this exchange
H_LMLEN		:= 200		; d
H_LHLEN		:= 204		; d
H_LTLEN		:= 208		; d
H_CKIND		:= 212		; d: 4 or 6
H_CLIENT	:= 216		; 16 bytes: the client (the peer, or what trusted proxies say)
H_RIDLEN	:= 232		; d: request id length, 0 = none yet
H_RID		:= 236		; the request id (RID_MAX bytes)
RID_MAX		:= 128
H_BUF		:= 368		; q: this session's buffers
H_ACT		:= 376		; d: the route's action + 1 (redirect, header changes), 0 = none
H_UPT0		:= 384		; q: peak-ewma: TSC when the request was sent, 0 = none
; TLS records sealed and opened here, when the kernel cannot (src/http/tls.inc)
H_UTLS		:= 396		; d: 1 = user-space records on the client side
H_RXC		:= 400		; d: ciphertext bytes held at HB_RXC
H_PTOFF		:= 404		; d: plaintext of an opened record not yet handed over
H_PTLEN		:= 408		; d
H_PTEND		:= 412		; d: that record's end in HB_RXC
H_UDST		:= 416		; q: where the waiting receive goes
H_UROOM		:= 424		; d: its room
H_TXLEN		:= 428		; d: plaintext still to seal
H_TXP		:= 432		; q: and where it is
H_SNICERT	:= 440		; q: the certificate the client's SNI chose, 0 = no SNI
H_ULPERR	:= 448		; d: io_uring: what setting the TLS ULP returned
H_UHLEN		:= 452		; d: upstream TLS handshake message length to send
H_UPKTLS	:= 456		; d: 1 when the upstream is a kTLS TLS socket
H_URBUF		:= 460		; q: last upstream recv buffer (to retry after a drain)
H_URROOM	:= 468		; d: its room
H_RETRIES	:= 364		; d: times this request was sent again (after H_RID)
H_TSENT		:= 164		; d: g_now_ms when it was first sent (`timeout total=`)
; H_HEADN	:= 380		  d: the head being parsed's length (quarantine.inc)
assert H_ULPERR + 4 <= 1 shl H_SHIFT
assert H_BUF + 8 <= 1 shl H_SHIFT
assert H_RID + RID_MAX <= H_RETRIES & H_RETRIES + 4 <= H_BUF
HB_LTEXT_M	:= HB_UP + H_UP_CAP	; access log: method
H_LTEXT_M_CAP	:= 16
HB_LTEXT_H	:= HB_LTEXT_M + 16	; host
H_LTEXT_H_CAP	:= 255
HB_LTEXT_T	:= HB_LTEXT_H + 256	; target
H_LTEXT_T_CAP	:= 1024 - TRC_SIZE
HB_TRC		:= HB_LTEXT_T + H_LTEXT_T_CAP	; the request's trace (TRC_*, http/trace.inc)
HB_TRAIL	:= HB_TRC + TRC_SIZE		; a chunked response's trailer lines
assert HB_TRAIL + CK_TRAIL_MAX <= 1 shl 16

HS_HEAD		:= 1		; reading a request head
HS_CONTINUE	:= 2		; writing our 100 Continue
HS_CONNECT	:= 3
HS_SEND_HEAD	:= 4
HS_REQ_SEND	:= 5		; writing request body bytes upstream
HS_REQ_READ	:= 6		; reading request body bytes
HS_RESP_HEAD	:= 7		; reading a response head
HS_RESP_SEND	:= 8		; writing response head or body to the client
HS_RESP_READ	:= 9
HS_ERROR_SEND	:= 10		; writing an error, then closing
HS_LINGER	:= 45		; an error sent, its writing side shut: what still comes is read and dropped
HS_TUNNEL_UP	:= 11		; 101 sent: bytes the backend sent early go to the client
HS_TUNNEL_IN	:= 12		; then bytes the client sent early go to the backend
HS_INTERIM_SEND	:= 13		; writing a 1xx (103 Early Hints...) before the final response
HS_SELF_SEND	:= 14		; writing okena's own answer (a redirect), connection kept
HS_SELF_TAIL	:= 52		; its head out, a body from the plan next (HB_TAIL says which)
HS_PIPE_FLUSH	:= 57		; the answers held for pipelined requests going out, then a read
HS_PIPE_CHAIN	:= 58		; those held going out before a send that did not fit with them
; Pipelined requests (RFC 9112 9.3): okena's own answer to a request with
; another already read behind it is held, not written: the answers go out
; together, in one write, when no whole request is left to read (or before
; a send that is not held). h_pipe_send; H_PIPEN, the bytes held (an HTTP/1
; client session's: a stream's H_H2BL is never one of them).
PIPE_CAP	:= 16384
H_PIPEN		:= 508		; d
HB_PIPE		:= HB_LOW - PIPE_CAP - 64
HB_PIPECP	:= HB_PIPE		; q: the send that waits for those held: its bytes
HB_PIPECL	:= HB_PIPE + 8		; d: how many
HB_PIPECS	:= HB_PIPE + 12		; d: and its state
HB_PIPED	:= HB_PIPE + 64		; the bytes held
HB_TAIL		:= HB_OUT + H_OUT_CAP - 16	; q: the bytes, d: how many, d: the state after
HS_HEDGED	:= 43		; its copy won: what it writes goes through here
HS_FAULT	:= 42		; held by fault delay=: its head waits in IN, nothing reads
HS_H2TUN	:= 41		; WebSocket over an HTTP/2 stream (http_h2tun_*)

BK_NONE		:= 0
BK_LENGTH	:= 1
BK_CHUNKED	:= 2
BK_CLOSE	:= 3		; until the backend closes

HX_CLOSE	:= 1		; close the client connection after this response
HX_HEAD		:= 2		; a HEAD request
HX_STARTED	:= 4		; response bytes reached the client
HX_CHUNKOUT	:= 8		; the response goes out chunked (re-framed)
HX_CONTINUE	:= 16		; the client waits for 100 Continue
HX_LASTCHUNK	:= 32		; the last chunk is being written
HX_REUSED	:= 64		; the upstream connection came from the pool
HX_NOBODY	:= 128		; the request has no body (safe to send twice)
HX_NOPOOL	:= 256		; connect afresh (a reused one just failed)
HX_UPKEEP	:= 512		; the upstream connection may go back to the pool
HX_UPGRADE	:= 1024		; the client asks to switch protocols (WebSocket...)
HX_IDEMPOTENT	:= 2048		; GET, HEAD, PUT, DELETE, OPTIONS: may be sent twice
HX_RETRIED	:= 4096		; this request was sent again, to another server
HX_AVOID	:= 8192		; the next connect avoids S_SERVER
HX_TRUSTED	:= 16384		; the peer is in trusted_proxies: its X-Forwarded-* count
HX_XFPROTO	:= 32768		; and it sent X-Forwarded-Proto (forwarded as is)
HX_RIDKEPT	:= 65536		; the request id is the one a trusted proxy sent
HX_HTTP10	:= 131072	; the client speaks HTTP/1.0 (no 1xx for it)
HX_INTERIM	:= 262144	; the head being written is an interim (1xx) one
HX_SELF		:= 524288	; okena answers this request itself (a redirect)
HX_GRPC		:= 1048576	; a gRPC request: okena's own errors answer as gRPC
HX_DUPLEX	:= 2097152	; HTTP/2 both ends: the body goes on beside the response
HX_H2TUN	:= 4194304	; WebSocket over an HTTP/2 stream: bytes both ways
HX_HWON		:= 536870912	; a copy that hedges: its answer goes to the client
HX_HEDGE	:= 1073741824	; a copy that hedges: its answer may count
HX_HEDGEW	:= 0x80000000	; its hedge's time is set; its answer ends the race
HX_TEE		:= 268435456	; its body goes to a copy too: HB_MIRS
HX_MIRROR	:= 134217728	; a copy (`mirror`): its pool in HB_SPLIT, no filters
HX_SPLIT	:= 67108864	; `split`: this response gives the client its cookie
HX_CORS		:= 33554432	; its Origin was let in: HB_CORS
HX_FAULTED	:= 16777216	; fault: this request was picked, and has waited
HX_TSEND	:= 8388608	; its bytes to the backend: a send in flight, or the
				; socket full (epoll: EPOLLOUT resumes it)

SIDE_CLIENT	:= 0
SIDE_UP		:= 1

bss
	align 8
end bss
hot
	align 8
	g_http_base	dq ?		; the states
end hot
bss
end bss
hot
	align 8
	g_hbuf_base	dq ?		; the buffers
end hot
bss
	g_hr_base	dq ?		; freed sessions whose buffers go back (hbuf_tick)
	g_hr_cap	dd ?
	g_hr_head	dd ?
	g_hr_tail	dd ?
end bss
hot
	align 8
	g_lend_base	dq ?		; epoll: buffers lent to plain HTTP/1 clients (lend_get)
end hot
bss
end bss
hot
	align 8
	g_lend_stk	dq ?		; the free ones' indexes, a stack (the last given back
end hot
bss
end bss
hot
	align 4
	g_lend_top	dd ?		; is the next lent: its pages are warm)
end hot
bss
end bss
hot
	align 4
	g_lend_hw	dd ?		; indexes ever lent: [0, hw)
end hot
bss
end bss
hot
	align 4
	g_lend_low	dd ?		; the stack's lowest top this tick
end hot
bss
end bss
hot
	align 4
	g_lend_cold	dd ?		; entries below this given back to the kernel
end hot
bss
end bss
hot
	align 8
	g_tlsc_base	dq ?		; TLS 1.3 sessions' record state while they hold
end hot
bss
					; no buffer (TLSC_SIZE each: tlsc_save, tlsc_load)
	g_hm:		rb HM_SIZE		; the message being parsed
end bss

; Worker: the session states and buffers (address space only; pages
; come with use). eax = 0 or -errno.
http_worker_init:
	call	fcgi_worker_init
	call	rqb_worker_init			; (`buffer request`'s spools: rqbuf.inc)
	call	wsb_worker_init			; (WebSocket messages past IN: ws.inc)
	call	ban_worker_init			; (`ban`: the sessions' keys, ban.inc)
	call	txa_init			; (io_uring's send arena, tls.inc)
	mov	ecx,H_SHIFT
	call	.reserve
	cmp	rax,-4096
	ja	.done
	mov	[g_http_base],rax
	mov	ecx,HB_SHIFT
	call	.reserve
	cmp	rax,-4096
	ja	.done
	mov	[g_hbuf_base],rax
	mov	ecx,QFX_SHIFT			; HTTP/3: the stream frames past a packet's first
	call	.reserve
	cmp	rax,-4096
	ja	.done
	mov	[g_qfx_base],rax
	mov	ecx,QSP_SHIFT			; and its sent packets' records
	call	.reserve
	cmp	rax,-4096
	ja	.done
	mov	[g_qsp_base],rax
	mov	ecx,3				; the queue of freed sessions, 8 bytes each
	call	.reserve
	cmp	rax,-4096
	ja	.done
	mov	[g_hr_base],rax
	mov	qword [g_lend_base],0
	mov	ecx,HB_SHIFT			; buffers lent for an exchange (both engines:
						; io_uring reads a plain client as epoll does)
	call	.reserve
	cmp	rax,-4096
	ja	.done
	push	rax
	mov	ecx,2				; and the stack of the free ones
	call	.reserve
	pop	rcx
	cmp	rax,-4096
	ja	.done
	mov	[g_lend_stk],rax
	mov	[g_lend_base],rcx
	xor	edi,edi				; and the TLS sessions' compact state
	mov	esi,[g_sessions]
	imul	rsi,rsi,TLSC_SIZE
	add	rsi,4095
	and	rsi,not 4095
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	ja	.done
	mov	[g_tlsc_base],rax
	mov	rdi,rax				; (a session's 1.2 KiB at a time: no
	mov	esi,[g_sessions]		; 2 MiB pages)
	imul	rsi,rsi,TLSC_SIZE
	mov	edx,MADV_NOHUGEPAGE
	mov	eax,SYS_madvise
	syscall
	xor	eax,eax
	mov	[g_lend_top],eax
	mov	[g_lend_hw],eax
	mov	[g_lend_low],eax
	mov	[g_lend_cold],eax
@@:
	mov	eax,[g_sessions]
	mov	[g_hr_cap],eax
	mov	dword [g_hr_head],0
	mov	dword [g_hr_tail],0
	call	retry_budget_tick		; budgets start at their floor, not empty
	mov	dword [g_hready_head],NIL	; deliveries (epoll, user-space TLS)
	mov	dword [g_hready_tail],NIL
	mov	dword [g_hlater_head],NIL
	mov	dword [g_hlater_tail],NIL
	xor	eax,eax
.done:
	ret
; ecx = shift of one session's share. rax = the region or -errno.
.reserve:
	xor	edi,edi
	mov	esi,[g_sessions]
	shl	rsi,cl
	push	rsi
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	pop	rsi
	cmp	rax,-4096
	ja	@f
	push	rax
	mov	rdi,rax
	mov	edx,MADV_NOHUGEPAGE
	mov	eax,SYS_madvise
	syscall
	pop	rax
@@:
	ret

; Buffers lent (epoll). A plain HTTP/1 client connection holds no buffers
; while it waits for its next request: it takes one when its bytes come
; (hep_recv, hep_event) and gives it back when a read finds nothing and the
; exchange is over (hep_try_recv). Lent buffers are reused last in, first
; out, so the few a worker needs at once stay in its caches, and an idle
; connection costs its records only, whatever how many are held (a million
; connections: no page each). One that turns into something that keeps state
; in its own slot (HTTP/2) moves there (lend_unlend); TLS borrows only where
; it can only be HTTP/1.1 with its records here (http_start).

; rax = a lent buffer, its exchange state reset. Keeps everything but rax,
; rcx, rdx.
lend_get:
	mov	ecx,[g_lend_top]
	test	ecx,ecx
	jz	.new
	dec	ecx
	mov	[g_lend_top],ecx
	cmp	ecx,[g_lend_low]
	jae	@f
	mov	[g_lend_low],ecx
@@:
	cmp	ecx,[g_lend_cold]
	jae	@f
	mov	[g_lend_cold],ecx		; (that one comes back cold: fine)
@@:
	mov	rdx,[g_lend_stk]
	mov	eax,[rdx+rcx*4]
	jmp	.got
.new:
	mov	eax,[g_lend_hw]			; at most one a session: never past them
	inc	dword [g_lend_hw]
.got:
	shl	rax,HB_SHIFT
	add	rax,[g_lend_base]
	mov	ecx,[g_plan_caches]		; (only caches and idempotency read them:
	or	ecx,[g_plan_idems]		; without, a line far in the buffer left
	jz	@f				; cold, a store a message: lend_get 11% of
	mov	qword [rax+HB_CW],0		; echo-ws; HB_CPASS too: no pass left by
@@:						; the slot's last)
	ret

; rdi = a buffer: given back when it is a lent one (CF), else NC. Keeps
; everything but rax, rcx, rdx.
lend_put:
	mov	rax,rdi
	sub	rax,[g_lend_base]
	jb	.not
	shr	rax,HB_SHIFT
	cmp	eax,[g_lend_hw]
	jae	.not
	mov	ecx,[g_lend_top]
	mov	rdx,[g_lend_stk]
	mov	[rdx+rcx*4],eax
	inc	dword [g_lend_top]
	stc
	ret
.not:
	clc
	ret

; ebx = session, r15 = its record, holding no buffer: one lent, with a TLS
; session's record state back in it. rax = the buffer. Keeps everything but
; rax, rcx, rdx.
lend_acquire:
	call	lend_get
	mov	[r15+H_BUF],rax
	cmp	dword [r15+H_UTLS],0
	je	.out
	push	rdi
	push	rsi
	push	rax
	call	tlsc_ptr
	mov	rsi,rax
	mov	rdi,[rsp]
	add	rdi,HB_TS
	call	tlsc_copy
	pop	rax
	pop	rsi
	pop	rdi
.out:
	ret

; A TLS 1.3 session between requests keeps only what its records need (the
; keys and IVs, the sequence numbers, its suite; the traffic secrets for a
; KeyUpdate, who a client certificate said) here, not its buffers' page. The
; AEAD contexts made from the keys (round keys, the powers of H: 800 bytes)
; are made again when it takes a buffer (tls_records: a few hundred cycles),
; not kept: a million TLS connections between requests, 0.8 GB less.
TLSC_A0		:= TS_RX_KEY			; TS[TS_RX_KEY, TS_RX_GCM): keys, IVs, sequences,
TLSC_A		:= TS_RX_GCM - TS_RX_KEY	; flags, suite, key length
TLSC_B		:= MTLS_NAME_MAX + 8		; TS_PEERL, TS_PEER
TLSC_C		:= 96				; TS_RXSEC, TS_TXSEC
TLSC_SIZE		:= (TLSC_A + TLSC_B + TLSC_C + 63) and not 63
assert TS_TXSEC = TS_RXSEC + 48
assert TS_PEER = TS_PEERL + 4
assert TS_TX_KEY > TS_RX_KEY & TS_KEYLEN < TS_RX_GCM & TS_FLAGS < TS_RX_GCM & TS_TX_SEQ < TS_RX_GCM

; ebx = session: rax = its compact TLS state. Keeps all but rax.
tlsc_ptr:
	mov	eax,ebx
	imul	rax,rax,TLSC_SIZE
	add	rax,[g_tlsc_base]
	ret

; rsi = compact state, rdi = a TS: copied into it, its AEAD contexts made.
; Keeps rbx, r8-r15.
tlsc_copy:
	push	r8
	push	r9
	push	r10
	push	r11
	push	rdi
	add	rdi,TLSC_A0
	mov	ecx,TLSC_A
	rep	movsb
	mov	rdi,[rsp]
	add	rdi,TS_PEERL
	mov	ecx,TLSC_B
	rep	movsb
	mov	rdi,[rsp]
	add	rdi,TS_RXSEC
	mov	ecx,TLSC_C
	rep	movsb
	pop	rdi
	call	tls_records
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	ret

; rdi = a TS: copied into session ebx's compact state. Keeps rbx, r8-r15.
tlsc_save:
	mov	rsi,rdi
	call	tlsc_ptr
	mov	rdi,rax
	push	rsi
	add	rsi,TLSC_A0
	mov	ecx,TLSC_A
	rep	movsb
	mov	rsi,[rsp]
	add	rsi,TS_PEERL
	mov	ecx,TLSC_B
	rep	movsb
	pop	rsi
	add	rsi,TS_RXSEC
	mov	ecx,TLSC_C
	rep	movsb
	ret

; ebx = session, r15 = its record: when its buffer is a lent one, what it
; read moves to its own slot, which it keeps from now on. Keeps rbx, r12-r15.
lend_unlend:
	mov	rdi,[r15+H_BUF]
	mov	eax,ebx
	shl	rax,HB_SHIFT
	add	rax,[g_hbuf_base]
	cmp	rdi,rax
	je	.out
	mov	[r15+H_BUF],rax
	mov	qword [rax+HB_CW],0		; (HB_CPASS too: no pass left by the slot's last)
	test	rdi,rdi
	jz	.out
	push	rdi
	mov	ecx,[r15+H_INLEN]
	lea	rsi,[rdi+HB_IN]
	lea	rdi,[rax+HB_IN]
	rep	movsb
	pop	rdi
	call	lend_put
.out:
	ret

; once a tick: lent buffers that waited in the stack the whole tick go back
; to the kernel, a bounded number at a time (a burst's buffers do not stay)
lend_tick:
	cmp	qword [g_lend_base],0
	je	.out
	push	rbx
	push	r12
	mov	r12d,HR_MADV
	mov	ebx,[g_lend_cold]
.next:
	cmp	ebx,[g_lend_low]
	jae	.done
	dec	r12d
	js	.done
	mov	rdx,[g_lend_stk]
	mov	edi,[rdx+rbx*4]
	shl	rdi,HB_SHIFT
	add	rdi,[g_lend_base]
	mov	esi,1 shl HB_SHIFT
	mov	edx,MADV_DONTNEED
	mov	eax,SYS_madvise
	syscall
	inc	ebx
	jmp	.next
.done:
	mov	[g_lend_cold],ebx
	mov	eax,[g_lend_top]
	mov	[g_lend_low],eax
	pop	r12
	pop	rbx
.out:
	ret

; A session's buffers when it is freed: an idle connection gives its back
; 2 s after its last exchange (PH_TRIM), a closed one kept them, so the
; memory of a burst stayed (50000 connections come and gone: 290 MB). A
; freed session of an http listener goes into a queue, without a system
; call; each tick the oldest past HR_SLACK give their buffers back, those
; freed last stay (the free list hands them out first: they would fault
; back in at once). One taken again meanwhile is skipped: its state, or its
; generation (each free moves it on), says so.
HR_SLACK	:= 1024
HR_MADV		:= 8192				; buffers given back a tick, at most
HR_LOOK		:= 65536			; entries looked at a tick, at most

; ebx = a session just freed (its generation moved on), r12 = it. Keeps
; rbx, r12-r15.
hbuf_freed:
	cmp	qword [g_hr_base],0
	je	.out
	cmp	qword [g_lend_base],0
	je	.own
	mov	eax,[r12+S_LST]
	imul	rax,rax,LS_SIZE
	cmp	dword [g_listeners+rax+LS_KIND],LK_HTTP
	jne	.own
	mov	eax,ebx
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	rdi,[rax+H_BUF]
	test	rdi,rdi
	jz	.out				; (lent all along: its own slot untouched)
	push	rax
	call	lend_put
	pop	rax
	jnc	.own
	mov	qword [rax+H_BUF],0
	jmp	.out
.own:
	cmp	dword [g_mg_tight],0		; near the memory limit: back now, not
	jne	.now				; queued (memguard.inc)
	mov	eax,[r12+S_LST]
	imul	rax,rax,LS_SIZE
	cmp	dword [g_listeners+rax+LS_KIND],LK_HTTP
	jne	.out
	mov	ecx,[g_hr_tail]
	lea	eax,[rcx+1]
	cmp	eax,[g_hr_cap]
	jb	@f
	xor	eax,eax
@@:
	cmp	eax,[g_hr_head]
	je	.out				; (full: this one keeps its pages)
	mov	r8d,[r12+S_GEN]
	shl	r8,32
	or	r8,rbx
	mov	rdx,[g_hr_base]
	mov	[rdx+rcx*8],r8
	mov	[g_hr_tail],eax
.out:
	ret
.now:
	push	rcx
	push	r11
	mov	rdi,rbx
	shl	rdi,HB_SHIFT
	add	rdi,[g_hbuf_base]
	mov	esi,1 shl HB_SHIFT
	mov	edx,MADV_DONTNEED
	mov	eax,SYS_madvise
	syscall
	pop	r11
	pop	rcx
	ret

; once a tick
hbuf_tick:
	call	lend_tick
	cmp	qword [g_hr_base],0
	je	.none
	push	rbx
	push	r12
	push	r13
	mov	r12d,HR_MADV
	mov	r13d,HR_LOOK
.next:
	mov	eax,[g_hr_tail]
	sub	eax,[g_hr_head]
	jns	@f
	add	eax,[g_hr_cap]
@@:
	cmp	eax,HR_SLACK
	jbe	.done
	dec	r13d
	js	.done
	mov	ecx,[g_hr_head]
	mov	rdx,[g_hr_base]
	mov	r8,[rdx+rcx*8]
	inc	ecx
	cmp	ecx,[g_hr_cap]
	jb	@f
	xor	ecx,ecx
@@:
	mov	[g_hr_head],ecx
	mov	ebx,r8d
	shr	r8,32
	sess_ptr
	cmp	dword [rax+S_STATE],ST_FREE
	jne	.next				; taken again
	cmp	[rax+S_GEN],r8d
	jne	.next				; (and freed again since: a later entry)
	mov	rdi,rbx
	shl	rdi,HB_SHIFT
	add	rdi,[g_hbuf_base]
	mov	esi,1 shl HB_SHIFT
	mov	edx,MADV_DONTNEED
	mov	eax,SYS_madvise
	syscall
	dec	r12d
	jnz	.next
.done:
	pop	r13
	pop	r12
	pop	rbx
.none:
	ret

; Append literal text at rdi (rdi = after it).
macro memit_x text&
	local s
	cstring s, text,0
	lea	rsi,[s]
	call	fmt_cstr
end macro

; memit_x for the heads every request writes: copied inline (memcopy_const)
macro memit_hot text&
	local s
	cstring s, text,0
	memcopy_const s, s.len - 1
end macro

; ebx = session. r15 = its record. Keeps everything else.
macro h_rec
	mov	r15d,ebx
	shl	r15,H_SHIFT
	add	r15,[g_http_base]
end macro

; A new client connection: wait for its first request.
http_start:
	mov	eax,ebx				; (no multishot read for its first head:
	shl	rax,4				; HTTP/2's preface may be it)
	mov	byte [g_hms+rax+HMS_FL],0
	call	mg_new_h1			; (memguard.inc: a look every so many)
	call	alx_conn_start			; (access log: no TLS seen yet)
	sess_ptr
	mov	dword [rax+S_STATE],ST_OPEN	; no upstream yet: reading the request
	h_rec
	mov	qword [r15+H_BUF],0		; epoll: lent when its bytes come (lend_get)
	cmp	qword [g_lend_base],0
	jne	@f
	mov	eax,ebx				; this slot's buffers
	shl	rax,HB_SHIFT
	add	rax,[g_hbuf_base]
	mov	[r15+H_BUF],rax
	mov	qword [rax+HB_CW],0		; (HB_CPASS too: no pass left by the slot's last)
@@:
	call	h_conn_reset
	mov	edi,ebx
	mov	esi,PH_HEAD
	call	ph_arm
	call	http_tls_cred
	h_rec
	test	rax,rax
	jz	http_next_request
	; HTTPS, the handshake first. A connection that can only be HTTP/1.1 with
	; its records here runs it in a lent buffer, which goes back between
	; requests with the record state kept apart (hep_lend_back): its own slot
	; is never touched (a million such connections: no page, nor the page
	; tables a page in each slot needs). HTTP/2 and kTLS keep their state in
	; their own slot: there from the start.
	cmp	qword [g_lend_base],0
	je	.own
	sess_ptr
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	test	dword [g_listeners+rax+LS_FLAGS],LSF_H2 or LSF_KTLS
	jnz	.own
	call	lend_acquire
	jmp	http_tls_start
.own:
	call	lend_unlend
	jmp	http_tls_start

; r14 = a field whose name is not in hnames: CF when it is one a client may
; not send (h_fields, .untrusted): x-forwarded-* (whatever follows), x-host,
; x-original-host. Keeps all but rax, rcx, rdx, rsi, r8.
h_fwd_family:
	mov	ecx,[r14+HF_NLEN]
	mov	rsi,[r14+HF_NAME]
	cmp	ecx,6
	jb	.no
	movzx	eax,byte [rsi]
	or	eax,0x20
	cmp	eax,'x'				; (most names are not: one compare)
	jne	.no
	cmp	ecx,12
	jb	.short
	push	rdi
	mov	rdi,rsi
	lea	rsi,[.fwd]
	mov	edx,12
	call	mem_eq_nocase
	pop	rdi
	test	eax,eax
	jnz	.yes
	mov	ecx,[r14+HF_NLEN]
	mov	rsi,[r14+HF_NAME]
.short:
	cmp	ecx,6
	jne	@f
	push	rdi
	mov	rdi,rsi
	lea	rsi,[.host]
	mov	edx,6
	call	mem_eq_nocase
	pop	rdi
	test	eax,eax
	jnz	.yes
	ret					; (NC: not)
@@:
	cmp	ecx,15
	jne	.no
	push	rdi
	mov	rdi,rsi
	lea	rsi,[.ohost]
	mov	edx,15
	call	mem_eq_nocase
	pop	rdi
	test	eax,eax
	jnz	.yes
.no:
	clc
	ret
.yes:
	stc
	ret
.fwd	db 'x-forwarded-'
.host	db 'x-host'
.ohost	db 'x-original-host'

; r15 = a new connection's or stream's record: what an earlier session of
; this slot left that this one reads before it writes (http_start,
; tcp_tls_start, h2_stream_new, h3's streams: one list, where each kept its
; own and they drifted apart; the check build found the gaps). H_READY and
; the ready queue's fields stay: the slot may still be queued (engine.inc).
; Keeps all but eax.
h_conn_reset:
	xor	eax,eax
	mov	[r15+H_XBYTES],rax		; (limit_rate paces by it; logs count it)
	mov	[r15+H_LT0],rax
	mov	[r15+H_PIPEN],eax
	mov	[r15+H_INLEN],eax
	mov	[r15+H_INOFF],eax
	mov	[r15+H_FLAGS],eax
	mov	[r15+H_RETRIES],eax
	mov	[r15+H_UTLS],eax
	mov	[r15+H_SNICERT],rax
	mov	[r15+H_EPPEEK],eax		; (HEP_DRY: another connection's last read)
	mov	[r15+H_EPOP],eax
	ret

; ----------------------------------------------------------- requests

; Take the next request from IN, reading more when the head is not all
; there. ebx = session.
http_next_request:
	h_rec
	mov	dword [r15+H_STATE],HS_HEAD
	and	dword [r15+H_FLAGS],HX_CLOSE
	mov	dword [r15+H_RIDLEN],0
	mov	dword [r15+H_ACT],0
	mov	dword [r15+H_LHLEN],0		; (the Host kept for `response rewrite`: this
						; request's, not a slot's earlier one)
	mov	dword [r15+H_LMLEN],0		; the access log's, and the client, this
	mov	dword [r15+H_LTLEN],0		; exchange's: an answer okena gives before
	mov	dword [r15+H_CKIND],0		; they are set logs the peer, not a slot's
						; earlier client (found by the check build)
	mov	dword [r15+H_RCK+CK_TLEN],0	; no trailers but this answer's (an answer of
						; okena's own sent an earlier one's on h2/h3)
	; the unconsumed bytes (a pipelined request) move to the front
	mov	ecx,[r15+H_INLEN]
	mov	eax,[r15+H_INOFF]
	sub	ecx,eax
	jz	.empty
	test	eax,eax
	jz	.parse
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_IN+rax]
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	mov	[r15+H_INLEN],ecx
	cmp	ecx,H_IN_CAP - 32		; (move_down writes up to 31 past the end)
	ja	.rep
	call	move_down			; (a pipelined batch: no rep movsb start-up
	jmp	@f				; for every request of it)
.rep:
	rep	movsb
@@:
	mov	dword [r15+H_INOFF],0
	; a pipelined request whose head is all here goes on at once: its
	; header clock would be stopped (http_request) before it could run
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	cmp	word [rdi],0x0A0D
	je	.pipe_clock			; (empty lines first: the long way)
	mov	esi,[r15+H_INLEN]
	call	h1_head_end
	test	eax,eax
	jg	http_request
.pipe_clock:
	mov	edi,ebx				; else its clock starts now
	mov	esi,PH_HEAD
	call	ph_arm
	h_rec
	jmp	.parse
.empty:
	mov	dword [r15+H_INLEN],0
	mov	dword [r15+H_INOFF],0
	call	mig_mark			; counted busy; or handed to another worker
	jc	.gone				; (migrate.inc)
	sess_ptr
	cmp	dword [rax+S_PH_KIND],0
	je	@f
	cmp	dword [rax+S_PH_KIND],PH_BODY	; (the answer's own clock: it is all sent)
	jne	.read				; a new connection: its header clock runs
@@:
	mov	byte [g_h_pf],1			; (after an answer: the client's next
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S	; bytes are rarely there yet)
	jnz	.read				; (a stream: one exchange, its head queued
	mov	edi,ebx				; whole, its connection's own clocks)
	mov	esi,PH_TRIM
	call	ph_arm
	h_rec
	jmp	.read
.parse:
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	mov	esi,[r15+H_INLEN]
	; empty lines before a request line are dropped (RFC 9112 2.2: a client
	; may send a CRLF after a body)
	xor	ecx,ecx
@@:
	lea	eax,[rcx+2]
	cmp	eax,esi
	ja	@f
	cmp	word [rdi+rcx],0x0A0D
	jne	@f
	mov	ecx,eax
	jmp	@b
@@:
	test	ecx,ecx
	jz	.lines_kept
	sub	esi,ecx
	mov	[r15+H_INLEN],esi
	push	rsi
	lea	rsi,[rdi+rcx]
	mov	ecx,[rsp]
	rep	movsb				; (forwards: the source is ahead)
	pop	rsi
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	test	esi,esi
	jz	.head_clock
.lines_kept:
	call	h1_head_end
	cmp	eax,-1
	je	.bad
	test	eax,eax
	jnz	http_request
	call	http_line_one		; its first line whole: HTTP/0.9, or too long?
	cmp	eax,1
	je	.bad
	cmp	dword [r15+H_INLEN],H_IN_CAP
	jae	.too_large
.head_clock:
	; a request begun, its head not whole: its clock runs from now (the same
	; turn as its first bytes). One whole in its first bytes never starts it
	; (http_request would stop it at once): its connection stays where it
	; is on the idle clock's list, not unlinked and linked again a request
	sess_ptr
	cmp	dword [rax+S_PH_KIND],PH_HEAD
	je	.read
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S
	jnz	.read				; (a stream's head comes whole)
	mov	edi,ebx
	mov	esi,PH_HEAD
	call	ph_arm
	h_rec
.read:
	cmp	dword [r15+H_PIPEN],0		; answers held for pipelined requests: out
	jne	.pipe_flush			; first, the read after them
	mov	ecx,SIDE_CLIENT
	mov	edi,[r15+H_INLEN]
	lea	rdi,[rdi+HB_IN]
	add	rdi,[r15+H_BUF]
	mov	esi,H_IN_CAP
	sub	esi,[r15+H_INLEN]
	jmp	h_recv
.gone:
	ret
.pipe_flush:
	mov	dword [r15+H_STATE],HS_PIPE_FLUSH
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_PIPED
	xor	esi,esi
	xchg	esi,[r15+H_PIPEN]
	mov	ecx,SIDE_CLIENT
	jmp	h_send_sock
.bad:
	mov	edi,400
	jmp	http_error
.too_large:
	mov	edi,431
	cmp	eax,2
	jb	http_error
	mov	edi,414				; the request line alone fills it
	je	http_error
	mov	edi,400				; and no space in it: a method that long is
	jmp	http_error			; not one (no target to be too long)

; ebx, r15: OPTIONS * (RFC 9110 9.3.7), which no route has: 200, the methods.
options_star:
	or	dword [r15+H_FLAGS],HX_SELF or HX_STARTED
	mov	dword [r15+H_STATUS],200
	mov	edi,200
	mov	esi,5
	call	http_count
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	eax,200
	call	status_line
	memit_x 'Allow: GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS',13,10,'Content-Length: 0',13,10
	test	dword [r15+H_FLAGS],HX_CLOSE
	jz	@f
	memit_x 'Connection: close',13,10
@@:
	memit_x 13,10
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_OUT]
	sub	rdi,rsi
	mov	dword [r15+H_STATE],HS_SELF_SEND
	mov	ecx,SIDE_CLIENT
	xchg	rsi,rdi
	jmp	h_send

; ebx, r15: a head not yet whole. eax = 1 when its first line has ended with no
; version after the target (HTTP/0.9, "GET /": nothing more will come to make a
; head of it), 2 when it has not ended at all (3: with no space yet), 0
; otherwise.
http_line_one:
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	mov	esi,[r15+H_INLEN]
	xor	ecx,ecx
	xor	edx,edx				; spaces
.next:
	cmp	ecx,esi
	jae	.open
	movzx	eax,byte [rdi+rcx]
	inc	ecx
	cmp	al,' '
	jne	@f
	inc	edx
@@:
	cmp	al,10
	jne	.next
	xor	eax,eax
	cmp	edx,2
	jae	@f
	mov	eax,1
@@:
	ret
.open:
	mov	eax,2
	test	edx,edx
	jnz	@f
	mov	eax,3				; (not even the method has ended)
@@:
	ret

; fault delay=: requests held, a table a worker, looked through when one is
; due (few, and only on routes that ask for this). Their heads wait where they
; were read, so they are parsed again; no read is posted meanwhile: a client
; that goes is seen after.
FD_MAX		:= 16384			; (32000 clients each held 10 ms: 4000 a worker)
FD_GRAIN	:= 200				; µs: looks through the table no more often
FD_AT		:= 0				; q: µs
FD_SESS		:= 8				; d
FD_GEN		:= 12				; d
FD_SIZE		:= 16
bss
end bss
hot
	align 4
	g_fd_n		dd ?
end hot
bss
	align 8
	g_fd_armed	dq ?			; µs the io_uring timer wakes us, 0 none
end bss
hot
	align 8
	g_fd_next	dq ?			; µs the earliest is due, 0 none
end hot
bss
	g_fd_ts		rq 2
	g_fd:		rb FD_MAX * FD_SIZE
end bss

; ebx = session, r15 = its record, rax = µs: it waits
fault_hold:
	push	rax
	call	qs_clock
	pop	rax
	add	rax,[g_qnow]
	mov	ecx,[g_fd_n]
	inc	dword [g_fd_n]
	shl	rcx,4
	mov	[g_fd+rcx+FD_AT],rax
	mov	[g_fd+rcx+FD_SESS],ebx
	mov	rdx,[g_fd_next]
	test	rdx,rdx
	jz	.first
	cmp	rax,rdx
	jae	.kept
.first:
	mov	[g_fd_next],rax
.kept:
	push	rcx
	sess_ptr
	pop	rcx
	mov	eax,[rax+S_GEN]
	mov	[g_fd+rcx+FD_GEN],eax
	or	dword [r15+H_FLAGS],HX_FAULTED
	mov	dword [r15+H_STATE],HS_FAULT
	ret

; every turn of the loop: those whose time has come go on
fault_flush:
	cmp	dword [g_fd_n],0
	je	.none
	call	qs_clock
	mov	rax,[g_fd_next]
	cmp	rax,[g_qnow]
	ja	.timer
	push	rbx
	push	r12
	push	r13
	push	qword [g_cq_batch]		; (answers a timer made are no batch of
	mov	dword [g_cq_batch],0		; completions: io_uring writes them now)
	xor	r12d,r12d			; i
	xor	r13d,r13d			; the earliest left
	mov	qword [g_fd_next],0		; (what is made due meanwhile says so here)
.next:
	cmp	r12d,[g_fd_n]
	jae	.looked
	mov	rcx,r12
	shl	rcx,4
	mov	rax,[g_fd+rcx+FD_AT]
	cmp	rax,[g_qnow]
	jbe	.due
	inc	r12d
	test	r13,r13
	jz	.earliest
	cmp	rax,r13
	jae	.next
.earliest:
	mov	r13,rax
	jmp	.next
.due:
	mov	ebx,[g_fd+rcx+FD_SESS]
	mov	r8d,[g_fd+rcx+FD_GEN]
	mov	r9,rax				; its time
	dec	dword [g_fd_n]			; the last takes its place
	mov	edx,[g_fd_n]
	shl	rdx,4
	mov	rax,[g_fd+rdx+FD_AT]
	mov	[g_fd+rcx+FD_AT],rax
	mov	rax,[g_fd+rdx+FD_SESS]
	mov	[g_fd+rcx+FD_SESS],rax
	cmp	ebx,QPOLL_SESS
	jne	@f
	call	queue_poll			; the queue's clock: no session
	jmp	.next
@@:
	mov	r10d,ebx
	and	ebx,not (FD_HEDGE or FD_FWD or FD_CACHE or FD_HOLD or FD_SLICE or FD_ADDON)
	push	r8
	push	r9
	push	r10
	sess_ptr
	pop	r10
	pop	r9
	pop	r8
	cmp	[rax+S_GEN],r8d
	jne	.next				; it went meanwhile
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.next
	h_rec
	test	r10d,FD_HEDGE
	jz	.not_hedge
	call	hedge_fire
	jmp	.next
.not_hedge:
	test	r10d,FD_FWD
	jz	.not_fwd
	call	fwd_timeout
	jmp	.next
.not_fwd:
	test	r10d,FD_ADDON
	jz	.not_addon
	call	addon_resume
	jmp	.next
.not_addon:
	test	r10d,FD_CACHE
	jz	.not_cache
	call	cache_poll
	jmp	.next
.not_cache:
	test	r10d,FD_SLICE
	jz	.not_slice
	call	slice_poll
	jmp	.next
.not_slice:
	test	r10d,FD_HOLD
	jz	.held
	call	hold_again
	jmp	.next
.held:
	cmp	dword [r15+H_STATE],HS_FAULT
	jne	.next
	mov	eax,[r15+H_INOFF]
	call	http_request
	jmp	.next
.looked:
	; the earliest of those left, and of what was made due or added meanwhile
	; (an entry made due behind i is not looked at again in this turn). The
	; next look is FD_GRAIN away at least: the table is looked through whole,
	; and with many held (a thousand requests each waiting 10 ms) a look every
	; turn of the loop was most of the work; one now and then takes all that
	; came due meanwhile, late by FD_GRAIN at most, never early. What is made
	; due at once (a time of 1) still goes on the next turn.
	test	r13,r13
	jz	@f
	mov	rax,[g_qnow]
	add	rax,FD_GRAIN
	cmp	r13,rax
	jae	@f
	mov	r13,rax
@@:
	mov	rax,[g_fd_next]
	test	rax,rax
	jz	@f
	test	r13,r13
	jz	.keep
	cmp	rax,r13
	jb	.keep
@@:
	mov	[g_fd_next],r13
.keep:
	pop	qword [g_cq_batch]
	pop	r13
	pop	r12
	pop	rbx
	cmp	dword [g_fd_n],0
	je	.none
.timer:
	; io_uring: a timer for the next (epoll's wait takes it: ep_wait_timeout)
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.none
	mov	rax,[g_fd_next]
	mov	rcx,[g_fd_armed]		; (one set for later is no use: another)
	test	rcx,rcx
	jz	.arm
	cmp	rcx,rax
	jbe	.none
.arm:
	mov	[g_fd_armed],rax
	push	rax				; (the clock now: the flush above may have
	call	qs_clock			; taken a while, and a timer set from its
	pop	rax				; start would come that much late)
	sub	rax,[g_qnow]
	cmp	rax,100
	jge	@f
	mov	eax,100
@@:
	imul	rax,rax,1000			; ns
	xor	edx,edx
	mov	ecx,1000000000
	div	rcx
	mov	[g_fd_ts],rax
	mov	[g_fd_ts+8],rdx
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_TIMEOUT
	lea	rcx,[g_fd_ts]
	mov	[rax+SQE_ADDR],rcx
	mov	dword [rax+SQE_LEN],1
	mov	dword [rax+SQE_OP_FLAGS],0
	mov	rcx,OP_FDELAY shl 56
	mov	[rax+SQE_USER_DATA],rcx
.none:
	ret

; io_uring: fault_flush's timer; the turn of the loop does the rest
on_fdelay:
	mov	qword [g_fd_armed],0
	ret

; ebx = session, eax = length of the head at the start of IN.
http_request:
	cmp	eax,18				; "PRI * HTTP/2.0\r\n\r\n": HTTP/2 by prior
	jne	.h1				; knowledge, where the listener takes it
	sess_ptr
	mov	ecx,[rax+S_LST]
	imul	rcx,rcx,LS_SIZE
	test	dword [g_listeners+rcx+LS_FLAGS],LSF_H2
	jz	.h1_len
	cmp	dword [g_listeners+rcx+LS_TLS],0
	jne	.h1_len				; over TLS only ALPN says h2
	h_rec
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_IN]
	lea	rdi,[h2_preface]
	mov	edx,18
	call	mem_eq
	test	eax,eax
	jz	.h1_len
	h_rec
	mov	qword [g_h1m_hit],0		; (no parse: h1_head_end's match unused)
	mov	dword [r15+H_INOFF],18
	mov	edi,18
	jmp	h2_start
.h1_len:
	mov	eax,18
.h1:
	push	rax
	mov	edi,ebx
	call	ph_rest				; the head is all here
	h_rec
	mov	esi,[rsp]
	mov	[r15+H_HEADN],esi		; what a crash from here on is put down to
	mov	rax,[g_qz]
	test	rax,rax
	jz	@f
	cmp	dword [rax+QZ_LIVE],0
	je	@f
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	call	qz_hit
	jnc	@f
	add	rsp,8
	h_rec
	mov	qword [g_h1m_hit],0		; (not parsed: h1_head_end's match unused)
	or	dword [r15+H_FLAGS],HX_CLOSE
	mov	edi,503				; it crashed workers twice: never parsed again
	jmp	http_error
@@:
	h_rec
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	mov	esi,[rsp]
	lea	rdx,[g_hm]
	call	http_parse_head			; (an HTTP/2 stream's: maybe as parsed before)
	pop	rcx
	test	eax,eax
	jnz	.parse_error
	mov	[r15+H_INOFF],ecx		; the body (or the next request) follows
	; what this exchange has to do
	lea	r14,[g_hm]
	mov	rdi,[r14+HM_METHOD]
	mov	esi,[r14+HM_MLEN]
	call	method_bit
	test	eax,RM_GET or RM_HEAD or RM_PUT or RM_DELETE or RM_OPTIONS
	jz	@f
	or	dword [r15+H_FLAGS],HX_IDEMPOTENT
@@:
	call	h1d_ok				; a direct route's, maybe (h2d.inc): no log,
	jnc	.h1d_parsed			; trace, addon or CONNECT to keep
	test	dword [r15+H_FLAGS],HX_FAULTED	; (its clock started before it waited)
	jnz	@f
	call	alog_request
	call	alx_request			; (access log: user agent, referer)
	call	addon_fresh			; (through no addon yet)
@@:
	call	tun_parsed			; a CONNECT: its target kept, / routed (tunnel.inc)
	jc	http_error
.h1d_parsed:
	h_rec
	lea	r14,[g_hm]
	mov	eax,[r14+HM_FLAGS]
	test	eax,HMF_CLOSE
	jz	@f
	or	dword [r15+H_FLAGS],HX_CLOSE
@@:
	cmp	dword [g_overload],2		; pressed: slots come back
	jb	@f
	or	dword [r15+H_FLAGS],HX_CLOSE
@@:
	mov	rax,[g_api_ov]			; `okena drain`: clients go elsewhere
	cmp	dword [rax+AP_DRAIN],0
	je	@f
	or	dword [r15+H_FLAGS],HX_CLOSE
@@:
	cmp	dword [g_draining],0		; a reload, an upgrade or a stop replaced
	je	@f				; this worker: its clients go to the new one
	or	dword [r15+H_FLAGS],HX_CLOSE
@@:
	cmp	dword [r14+HM_VERSION],10
	jne	@f
	or	dword [r15+H_FLAGS],HX_CLOSE or HX_HTTP10	; HTTP/1.0 clients: one exchange
@@:
	cmp	dword [r14+HM_MLEN],4
	jne	@f
	mov	rdx,[r14+HM_METHOD]
	cmp	dword [rdx],'HEAD'
	jne	@f
	or	dword [r15+H_FLAGS],HX_HEAD
@@:
	call	http_grpc_mark			; content-type: application/grpc...
	h_rec
	lea	r14,[g_hm]
	mov	eax,[r14+HM_FLAGS]
	test	eax,HMF_UPGRADE
	jz	@f
	or	dword [r15+H_FLAGS],HX_UPGRADE
@@:
	; TRACE would echo the request (cookies, auth) back: refused
	cmp	dword [r14+HM_MLEN],5
	jne	@f
	mov	rsi,[r14+HM_METHOD]
	cmp	dword [rsi],'TRAC'
	jne	@f
	cmp	byte [rsi+4],'E'
	jne	@f
	mov	edi,405
	jmp	http_error
@@:
	; body
	mov	dword [r15+H_BODY],BK_NONE
	test	eax,HMF_CHUNKED
	jz	.length
	mov	dword [r15+H_BODY],BK_CHUNKED
	vpxor	xmm15,xmm15,xmm15		; the decoder zeroed: two stores, not a
	vmovdqu	[r15+H_CK],xmm15		; rep stosb's start-up
	vmovdqu	[r15+H_CK+16],xmm15
	assert CK_SIZE = 32
	; chunked: H_REMAIN is what the body may still bring (body_size, set
	; once the route is known)
	mov	rax,0x7FFFFFFFFFFFFFFF
	mov	[r15+H_REMAIN],rax
	jmp	.route
.length:
	mov	rax,[r14+HM_LENGTH]
	cmp	rax,-1
	je	.route
	test	rax,rax
	jz	.route
	mov	dword [r15+H_BODY],BK_LENGTH
	mov	[r15+H_REMAIN],rax		; (body_size: once the route is known)
.route:
	cmp	dword [r15+H_BODY],BK_NONE
	jne	@f
	or	dword [r15+H_FLAGS],HX_NOBODY
	jmp	.framed
@@:
	test	dword [r15+H_FLAGS],HX_UPGRADE
	jz	.framed
	mov	edi,400				; an upgrade carrying a body: ambiguous
	jmp	http_error
.framed:
	test	dword [r14+HM_FLAGS],HMF_CONTINUE
	jz	@f
	cmp	dword [r15+H_BODY],BK_NONE
	je	@f
	or	dword [r15+H_FLAGS],HX_CONTINUE
@@:
	call	http_sni_host_check
	jc	.misdirected
	cmp	byte [g_h1d],0			; the direct way (h2d.inc): routed, and
	je	@f				; on to the handler
	call	h1d_route
	jc	@f
	mov	eax,[g_acts+rdx+RA_BODYMAX]	; (0: the listener's body_size)
	call	http_body_limit
	jc	.too_large
	jmp	mod_request
@@:
	test	dword [r15+H_FLAGS],HX_MIRROR	; `auth forward` asks: not a route's
	jz	.routing
	sess_ptr
	test	dword [rax+S_FLAGS],SF_FWD
	jz	.routing
	mov	dword [r15+H_ACT],0
	mov	rax,[r15+H_BUF]
	mov	r13d,[rax+HB_MIRS]
	jmp	.pool_chosen
.routing:
	cmp	dword [g_acme_any],0		; (no ACME: neither, without a look at its
	je	@f				; plan, a cache line a request)
	call	acme_challenge			; /.well-known/acme-challenge/: okena's own
	test	rax,rax
	jnz	acme_answer
	call	acme_redirect			; then a name from the CA: to https (acmeauto.inc)
@@:
	call	canonical_redirect		; www and the apex: one (canonical.inc)
	call	http_route			; eax = route entry, -1 none, -2 unsafe path
	cmp	eax,-1
	je	.no_route
	cmp	eax,-2
	je	.parse_error_400
	imul	rcx,rax,RT_SIZE
	lea	rcx,[g_routes+rcx]
	cmp	dword [rcx+RT_MATCH],0
	je	@f
	call	match_pick
	h_rec
@@:
	mov	edx,[rcx+RT_ACT]
	mov	[r15+H_ACT],edx
	call	hv_keep				; (what its response headers' ${host}... read)
	test	dword [r15+H_FLAGS],HX_MIRROR
	jz	.not_copy
	mov	rax,[r15+H_BUF]
	mov	r13d,[rax+HB_MIRS]
	sess_ptr
	test	dword [rax+S_FLAGS],SF_CREF
	jz	.pool_chosen
	call	cache_refetch
	jmp	.pool_chosen
.not_copy:
	push	rax				; (RFC 8586: round in circles)
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r8
	push	r9
	call	cdnloop_check
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
	jc	.loop
	call	maint_check			; `okena maintenance on`: 503, unless let through
	jc	.maintenance
	cmp	dword [g_hm_conn],0		; a CONNECT: only to a route with `tunnel`
	je	.not_connect
	test	edx,edx
	jz	.no_tunnel
	lea	eax,[rdx-1]
	imul	rax,rax,RA_SIZE
	cmp	dword [g_acts+rax+RA_TUN],0
	jne	.not_connect
.no_tunnel:
	mov	edi,405
	jmp	http_error
.not_connect:
	test	edx,edx
	jnz	.has_action
	cmp	dword [g_overload],3		; no action: normal
	jb	.no_action
	mov	r9,rcx
	xor	edx,edx
	call	overload_refuses
	mov	rcx,r9
	jc	.shed
.no_action:
	xor	eax,eax				; (the listener's body_size)
	call	http_body_limit
	jc	.too_large
	jmp	.chosen_none
.too_large:
	refused REF_BODY
	mov	edi,413				; more than it takes: said before a byte
	jmp	http_error			; goes on (Expect: 100-continue too)
.maintenance:
	mov	edi,503
	jmp	http_error
.loop:
	mov	edi,508
	jmp	http_error
.shed:
	mov	qword [g_lim_retry],1
	mov	dword [g_lim_status],503
	jmp	limit_refuse
.has_action:
	dec	edx
	imul	rdx,rdx,RA_SIZE
	mov	eax,[g_acts+rdx+RA_BODYMAX]	; body_size: the route's, its host's,
	call	http_body_limit			; or the listener's
	jc	.too_large
	call	ban_check			; `ban`: a client banned costs nothing more
	jc	ban_refuse			; (ban.inc)
	mov	eax,[g_acts+rdx+RA_ACL]		; who may ask at all
	test	eax,eax
	jz	.no_acl
	call	acl_check
	jnc	.no_acl
	refused REF_ACL
	mov	edi,403
	jmp	http_error
.no_acl:
	cmp	dword [g_acts+rdx+RA_CORS],0	; cors: a preflight costs nobody anything
	je	.no_cors
	push	rax
	push	rcx
	push	rdx
	mov	edi,[g_acts+rdx+RA_CORS]
	dec	edi
	call	cors_request
	mov	edi,eax
	pop	rdx
	pop	rcx
	pop	rax
	test	edi,edi
	jnz	cors_preflight
	h_rec
.no_cors:
	cmp	dword [g_acts+rdx+RA_POW],0	; challenge: the client's work shown (pow.inc)
	je	.no_pow
	call	pow_check
	jc	http_redirect			; (rdx: its page, or the 204 with the pass)
.no_pow:
	mov	eax,[g_acts+rdx+RA_SIGNED]	; signed_urls: a link the origin signed
	test	eax,eax
	jz	.no_signed
	call	signed_check
	jnc	.no_signed
	refused REF_SIGNED
	mov	edi,403
	jmp	http_error
.no_signed:
	cmp	dword [g_acts+rdx+RA_AUTH],0	; auth: who it is
	je	.no_auth
	push	rax
	push	rcx
	push	rdx
	mov	edi,[g_acts+rdx+RA_AUTH]
	dec	edi
	call	auth_check
	pop	rdx
	pop	rcx
	pop	rax
	jc	auth_refuse
	h_rec
.no_auth:
	cmp	dword [g_overload],3		; (a route with no action: below)
	jb	.not_shed
	mov	r8,rdx
	mov	r9,rcx
	mov	edx,[r15+H_ACT]
	call	overload_refuses
	mov	rdx,r8
	mov	rcx,r9
	jc	.shed
.not_shed:
	cmp	dword [g_acts+rdx+RA_LCOUNT],0	; rate limits: the cheapest refusal first
	je	.limited
	test	dword [r15+H_FLAGS],HX_FAULTED	; (counted before it waited)
	jnz	.limited
	push	rax
	push	rcx
	push	rdx
	mov	edi,[g_acts+rdx+RA_LFIRST]
	mov	esi,[g_acts+rdx+RA_LCOUNT]
	call	limit_request
	pop	rdx
	pop	rcx
	pop	rax
	jc	limit_over
	h_rec
.limited:
	mov	edi,[g_acts+rdx+RA_ADDONS]	; addons: what they say of it
	test	edi,edi
	jz	.no_addons
	push	rax
	push	rcx
	push	rdx
	call	addon_stage
	pop	rdx
	pop	rcx
	pop	rax
	jnc	.addons_through
	test	r8d,r8d
	jz	.addon_held
	cmp	r8d,1
	je	addon_respond
	mov	edi,r8d
	jmp	http_error
.addon_held:
	ret
.addons_through:
	h_rec
.no_addons:
	cmp	dword [g_acts+rdx+RA_RMAP],0
	je	@f
	call	rm_check
	jc	http_redirect
@@:
	cmp	dword [g_acts+rdx+RA_CODE],0
	jne	http_redirect
	cmp	qword [g_acts+rdx+RA_MOD],0	; `handler`: a module answers (modules.inc)
	jne	mod_request
	cmp	dword [g_acts+rdx+RA_TUN],0	; `tunnel`: a CONNECT's (tunnel.inc)
	je	@f
	mov	eax,[g_acts+rdx+RA_TUN]		; `tunnel udp`: a connect-udp upgrade's
	dec	eax				; (masque.inc); a CONNECT there: 405
	imul	rax,rax,TNL_SIZE
	cmp	dword [g_tuns+rax+TNL_UDP],0
	je	.tcp_tunnel
	cmp	dword [g_hm_conn],0
	jne	.tun_405
	call	mq_is_request
	jnc	mq_request
	cmp	dword [rcx+RT_POOL],-1
	jne	@f
.tun_405:
	mov	edi,405
	jmp	http_error
.tcp_tunnel:
	cmp	dword [g_hm_conn],0
	jne	tun_request
	cmp	dword [rcx+RT_POOL],-1		; anything else: its `to`, or 405
	jne	@f
	mov	edi,405
	jmp	http_error
@@:
	cmp	dword [g_acts+rdx+RA_FPCT],0	; fault: this share of the requests
	je	@f
	mov	r8,rdx
	mov	r9,rcx
	test	dword [r15+H_FLAGS],HX_FAULTED
	jnz	.fault_answer			; (it is back from waiting)
	rdtsc
	imul	eax,eax,0x9E3779B1
	mov	ecx,100
	mul	ecx				; edx: 0 .. 99
	mov	rcx,r9
	cmp	edx,[g_acts+r8+RA_FPCT]
	jae	@f
	mov	rax,[g_acts+r8+RA_FDELAY]
	test	rax,rax
	jz	.fault_answer
	cmp	dword [g_fd_n],FD_MAX
	jb	fault_hold			; (all held already: it goes on at once)
.fault_answer:
	mov	rcx,r9
	mov	edi,[g_acts+r8+RA_FCODE]
	test	edi,edi
	jnz	http_error
.chosen_none:
@@:
	mov	r13d,[rcx+RT_POOL]
	mov	[g_c_pool],r13d
	push	rcx
	call	zip_request
	call	hints_request
	mov	dword [r15+H_RETRIES],0
	pop	rcx
	push	rcx
	call	idem_check
	pop	rcx
	test	eax,eax
	jz	@f
	ret
@@:
	push	rcx
	call	cache_check
	pop	rcx
	test	eax,eax
	jz	@f
	ret
@@:
	push	rcx
	call	files_check
	pop	rcx
	test	eax,eax
	jz	@f
	ret
@@:
	call	rqb_mark			; `buffer request`: the body whole first (rqbuf.inc)
	mov	eax,[r15+H_ACT]			; split: another pool, perhaps
	test	eax,eax
	jz	.its_pool
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	edi,[g_acts+rax+RA_SPLIT]
	test	edi,edi
	jz	.its_pool
	call	split_pick
	mov	r13d,eax
.its_pool:
	call	addon_pool			; an addon chose another: that one
	jnc	@f
	mov	r13d,eax
	mov	[g_c_pool],eax
@@:
	mov	eax,[r15+H_ACT]			; mirror: a copy to another pool
	test	eax,eax
	jz	.pool_chosen
	dec	eax
	imul	rax,rax,RA_SIZE
	cmp	dword [g_acts+rax+RA_MPCT],0
	je	.pool_chosen
	lea	rdi,[g_acts+rax]
	call	mirror_spawn
	h_rec
.pool_chosen:
	test	dword [r15+H_FLAGS],HX_MIRROR	; hedge: a time for the second try
	jnz	.not_hedged
	mov	edi,r13d			; `concurrency`: room at the pool?
	call	cc_admit
	jc	@f
	or	dword [r15+H_FLAGS],HX_CLOSE	; (its body, if any, is not read)
	mov	edi,503
	jmp	http_error
@@:
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.not_hedged
	dec	eax
	imul	rax,rax,RA_SIZE
	lea	rdi,[g_acts+rax]
	mov	rcx,[rdi+RA_HAFTER]
	or	ecx,[rdi+RA_HPCT]
	jz	.not_hedged
	call	hedge_arm
	h_rec
.not_hedged:
	imul	rax,r13,PL_SIZE			; the pool's budget grows with its traffic
	mov	ecx,[g_pools+rax+PL_RBPCT]
	add	ecx,[g_retry_tokens+r13*4]
	cmp	ecx,[g_pools+rax+PL_RBCAP]
	jbe	@f
	mov	ecx,[g_pools+rax+PL_RBCAP]
@@:
	mov	[g_retry_tokens+r13*4],ecx
	mov	eax,r13d			; FastCGI: HB_FCGI (fastcgi.inc)
	call	fcgi_mark
	sess_ptr
	mov	[rax+S_POOL],r13d
	mov	dword [rax+S_TRIES],0
	test	dword [r15+H_FLAGS],HX_HEDGE	; (a hedge: S_SERVER, the one to avoid)
	jnz	@f
	mov	dword [rax+S_SERVER],NIL
@@:
	h_rec
	call	http_write_request_head
	jc	.head_too_large
	call	fcgi_active
	test	eax,eax
	jz	@f
	call	fcgi_head			; its records, in place of the head
	jc	.head_too_large
@@:
	test	dword [r15+H_FLAGS],HX_CONTINUE
	jz	.connect
	; the client waits for 100 Continue before sending its body: say it
	; now (the Expect field is not forwarded)
	mov	dword [r15+H_STATE],HS_CONTINUE
	cstring str_100, 'HTTP/1.1 100 Continue',13,10,13,10
	mov	ecx,SIDE_CLIENT
	lea	rdi,[str_100]
	mov	esi,str_100.len
	jmp	h_send
.connect:
	mov	dword [r15+H_STATE],HS_CONNECT
	jmp	h_connect
.parse_error:
	mov	edi,eax
	cmp	eax,400
	jne	http_error
	; a cleartext listener that takes HTTP/2 by prior knowledge: a first line
	; with no HTTP version is no HTTP/1.1 either (a broken preface): closed,
	; as RFC 9113 3.4 asks, not answered in a protocol it did not speak
	sess_ptr
	mov	ecx,[rax+S_LST]
	imul	rcx,rcx,LS_SIZE
	test	dword [g_listeners+rcx+LS_FLAGS],LSF_H2
	jz	.parse_400
	cmp	dword [g_listeners+rcx+LS_TLS],0
	jne	.parse_400
	h_rec
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_IN]
	mov	ecx,[r15+H_INLEN]
	xor	edx,edx
.line:
	cmp	edx,ecx				; " HTTP/" before the line's end?
	jae	.no_version
	cmp	byte [rsi+rdx],10
	je	.no_version
	lea	eax,[rdx+6]
	cmp	eax,ecx
	ja	.no_version
	cmp	dword [rsi+rdx],' HTT'
	jne	@f
	cmp	word [rsi+rdx+4],'P/'
	je	.parse_400
@@:
	inc	edx
	jmp	.line
.no_version:
	mov	edi,ebx
	jmp	session_close
.parse_400:
	mov	edi,400
	cmp	dword [g_hm+HM_MLEN],7		; CONNECT: no tunnels here (forward proxy is
	jne	http_error			; a route's), not a malformed request
	mov	rax,[g_hm+HM_METHOD]
	cmp	dword [rax],'CONN'
	jne	http_error
	cmp	dword [rax+3],'NECT'
	jne	http_error
	mov	edi,405
	jmp	http_error
.no_route:
	cmp	dword [g_hm+HM_TLEN],1		; OPTIONS *: the server's, not a route's
	jne	@f
	mov	rax,[g_hm+HM_TARGET]
	cmp	byte [rax],'*'
	jne	@f
	cmp	dword [g_hm+HM_MLEN],7
	jne	@f
	mov	rax,[g_hm+HM_METHOD]
	cmp	dword [rax],'OPTI'
	jne	@f
	cmp	dword [rax+3],'IONS'
	je	options_star
@@:
	mov	edi,404
	jmp	http_error
.misdirected:
	mov	edi,421				; this connection's certificate is another host's
	jmp	http_error
.parse_error_400:
	mov	edi,400
	jmp	http_error
.head_too_large:
	mov	edi,431
	jmp	http_error

; The route for g_hm on the session's listener: an exact path beats a
; prefix, a longer prefix beats a shorter one, methods must match.
; ebx = session. eax = pool or -1.
http_route:
	sess_ptr
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	lea	rax,[g_listeners+rax]
; rax = the listener (okena route has no session)
http_route_on:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12,rax
	; the path: the target up to '?', after "http://host" in absolute form
	lea	r13,[g_hm]
	mov	rsi,[r13+HM_TARGET]
	mov	edx,[r13+HM_PLEN]
	cmp	byte [rsi],'/'
	je	.path
	cmp	byte [rsi],'*'
	je	.path
	add	rsi,7				; "http://"
	sub	edx,7
@@:
	test	edx,edx
	jz	.root
	cmp	byte [rsi],'/'
	je	.path
	inc	rsi
	dec	edx
	jmp	@b
.root:
	cstring str_slash, '/'
	lea	rsi,[str_slash]
	mov	edx,1
.path:
	mov	dword [g_npath_len],0		; (a "*" target has no path to keep)
	cmp	byte [rsi],'/'
	jne	@f				; "*" (OPTIONS *): nothing to normalize
	mov	rdi,rsi
	mov	esi,edx
	call	path_normalize			; routes match the normalized path
	mov	[g_npath_len],edx
	jnc	@f
	mov	eax,-2
	jmp	.done
@@:
	mov	r14,rsi				; path
	mov	r15d,edx
	call	http_route_set			; ecx/r9d = the routes of the host
	mov	rdi,[r13+HM_METHOD]
	mov	esi,[r13+HM_MLEN]
	call	method_bit
	mov	r13d,eax			; method bit
	; the last answer again: the same route set, method and path (up to 64
	; bytes) find the same route (a worker's routes never change; regexes
	; set captures, so not with any)
	xor	r12d,r12d
	cmp	dword [g_plan_rxroutes],0
	jne	.lookup
	cmp	r15d,64
	ja	.lookup
	inc	r12d				; (kept once found)
	cmp	r15d,[g_rm_len]
	jne	.lookup
	mov	eax,[g_rset_first]
	cmp	eax,[g_rm_first]
	jne	.lookup
	cmp	r13d,[g_rm_method]
	jne	.lookup
	vmovdqu	ymm14,[r14]			; (r14 = g_npath: room past the path)
	vpcmpeqb ymm14,ymm14,yword [g_rm_path]
	vmovdqu	ymm15,[r14+32]
	vpcmpeqb ymm15,ymm15,yword [g_rm_path+32]
	vpmovmskb eax,ymm14
	vpmovmskb edx,ymm15
	vzeroupper
	shl	rdx,32
	or	rax,rdx
	not	rax				; the bytes that differ
	mov	ecx,r15d
	mov	rdx,-1
	cmp	ecx,64
	je	@f
	mov	edx,1
	shl	rdx,cl
	dec	rdx
@@:
	test	rax,rdx				; among the path's own
	jnz	.lookup
	mov	eax,[g_rm_route]
	jmp	.done
.lookup:
	; one pass over the path: the hash state after each '/' is the hash
	; of that prefix; the exact path is the full one
	mov	edi,[g_rset_first]
	call	rhash_seed
	xor	ecx,ecx
	xor	r10d,r10d			; prefixes seen
.walk:
	cmp	ecx,r15d
	jae	.walked
	movzx	edx,byte [r14+rcx]
	xor	eax,edx
	imul	eax,eax,16777619
	inc	ecx
	cmp	dl,'/'
	jne	.walk
	cmp	r10d,PFX_MAX
	jae	.walk				; (deeper prefixes than any route can name)
	mov	[g_pfx_hash+r10*4],eax
	mov	[g_pfx_len+r10*4],ecx
	inc	r10d
	jmp	.walk
.walked:
	xor	ecx,ecx				; the exact path first: nothing beats it
	mov	edx,r15d
	push	r10
	call	route_lookup
	pop	r10
	cmp	eax,-1
	jne	.found
	cmp	dword [g_plan_rxroutes],0	; then regexes, in the order written
	je	.pfx
	push	r10
	call	route_regex
	pop	r10
	cmp	eax,-1
	jne	.found
.pfx:
	dec	r10d				; then prefixes, the longest first
	js	.none
	mov	eax,[g_pfx_hash+r10*4]
	mov	edx,[g_pfx_len+r10*4]
	mov	ecx,1
	push	r10
	call	route_lookup
	pop	r10
	cmp	eax,-1
	je	.pfx
	jmp	.found
.none:
	mov	eax,-1
.found:
	test	r12d,r12d			; kept for the next request
	jz	.done
	mov	[g_rm_route],eax
	mov	[g_rm_len],r15d
	mov	[g_rm_method],r13d
	mov	edx,[g_rset_first]
	mov	[g_rm_first],edx
	vmovdqu	ymm14,[r14]
	vmovdqu	ymm15,[r14+32]
	vmovdqu	yword [g_rm_path],ymm14
	vmovdqu	yword [g_rm_path+32],ymm15
	vzeroupper
.done:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

bss
	align 32
end bss
hot
	align 8
	g_rm_path	rb 64			; http_route_on: the last path looked up,
end hot
bss
end bss
hot
	align 4
	g_rm_len	dd ?			; its length (0: none: a path has its '/'),
end hot
bss
end bss
hot
	align 4
	g_rm_first	dd ?			; route set, method bit
end hot
bss
end bss
hot
	align 4
	g_rm_method	dd ?
end hot
bss
end bss
hot
	align 4
	g_rm_route	dd ?			; and what it found
end hot
bss
end bss

; In http_route_on: the first route of the set whose regex (~) matches the
; normalized path and whose methods the request's are; r13d = the method bit.
; eax = it, or -1. Its captures in g_rx_cap.
route_regex:
	push	rbx
	push	r12
	mov	ebx,[g_rset_first]
	mov	r12d,ebx
	add	r12d,[g_rset_count]
.route:
	cmp	ebx,r12d
	jae	.none
	imul	rcx,rbx,RT_SIZE
	lea	rcx,[g_routes+rcx]
	movzx	eax,byte [rcx+RT_PREFIX]
	cmp	eax,2
	jne	.next
	mov	eax,[rcx+RT_METHODS]
	test	eax,eax
	jz	@f
	test	eax,r13d
	jz	.next
@@:
	mov	eax,[rcx+RT_PREFIX]		; (2 | the regex << 8)
	shr	eax,8
	lea	rsi,[g_npath]
	mov	ecx,[g_npath_len]
	call	rx_match
	test	eax,eax
	jnz	.found
.next:
	inc	ebx
	jmp	.route
.found:
	mov	eax,ebx
	jmp	.out
.none:
	mov	eax,-1
.out:
	pop	r12
	pop	rbx
	ret

; rdi/esi = path (starts with '/'). rsi/edx = the form routes are
; matched on, in g_npath; CF when the path cannot be normalized safely.
;   %XX of an unreserved character (A-Z a-z 0-9 - . _ ~) is decoded,
;   other %XX kept with upper-case hex; %XX of '/', '\' or a control
;   byte is refused (the backend could split or join segments on it);
;   a raw '\' is refused; "//" is one '/'; a "." or ".." segment
;   (decoded ones included) is refused, so /public/../admin can never
;   match /public/* while the backend serves /admin;
;   a segment's parameters (";..." up to the next '/') are not part of it,
;   as servlet containers drop them: /admin;x/y is /admin/y, "..;" is "..";
;   overlong UTF-8 (%C0%AE is a '.' to a careless decoder) is refused.
; The target forwarded is still the original one.
; A path of up to 32 bytes with none of '%', '\', ';', "//", "/." is its own
; form: looked at all at once (one load, inside its page), then copied.
path_normalize:
	cmp	esi,64				; (64 bytes, two vectors: a gRPC method's
	ja	.slow				; path is past 32)
	mov	eax,edi
	and	eax,4095
	cmp	eax,4096-64
	ja	.slow
	vmovdqu	ymm0,[rdi]
	vmovdqu	ymm1,[rdi+32]
	vpbroadcastb ymm2,byte [.c_pct]
	vpcmpeqb ymm3,ymm0,ymm2
	vpcmpeqb ymm4,ymm1,ymm2
	vpbroadcastb ymm2,byte [.c_bsl]
	vpcmpeqb ymm5,ymm0,ymm2
	vpor	ymm3,ymm3,ymm5
	vpcmpeqb ymm5,ymm1,ymm2
	vpor	ymm4,ymm4,ymm5
	vpbroadcastb ymm2,byte [.c_semi]
	vpcmpeqb ymm5,ymm0,ymm2
	vpor	ymm3,ymm3,ymm5
	vpcmpeqb ymm5,ymm1,ymm2
	vpor	ymm4,ymm4,ymm5
	vpmovmskb r10d,ymm3			; bytes that change or refuse it
	vpmovmskb eax,ymm4
	shl	rax,32
	or	r10,rax
	vpbroadcastb ymm2,byte [.c_slash]
	vpcmpeqb ymm3,ymm0,ymm2
	vpcmpeqb ymm4,ymm1,ymm2
	vpmovmskb r11d,ymm3			; '/'
	vpmovmskb eax,ymm4
	shl	rax,32
	or	r11,rax
	vpbroadcastb ymm2,byte [.c_dot]
	vpcmpeqb ymm3,ymm0,ymm2
	vpcmpeqb ymm4,ymm1,ymm2
	vpmovmskb edx,ymm3			; '.'
	vpmovmskb eax,ymm4
	shl	rax,32
	or	rax,rdx
	vzeroupper
	mov	ecx,esi				; (only the path's own bytes)
	mov	rdx,-1
	cmp	ecx,64
	je	@f
	mov	edx,1
	shl	rdx,cl
	dec	rdx
@@:
	and	r10,rdx
	and	r11,rdx
	and	rax,rdx
	or	rax,r11
	shr	rax,1				; the byte after is a '/' or a '.'
	and	rax,r11				; ... after a '/'
	or	rax,r10
	jnz	.slow
	mov	r9d,esi
	mov	ecx,esi
	mov	rsi,rdi
	lea	rdi,[g_npath]
	call	copy_small
	lea	r8,[g_npath]
	jmp	.ok
.c_pct	db '%'
.c_bsl	db '\'
.c_semi	db ';'
.c_slash db '/'
.c_dot	db '.'
.slow:
	lea	r8,[g_npath]
	xor	ecx,ecx				; input index
	xor	r9d,r9d				; output length
.byte:
	cmp	ecx,esi
	jae	.segments
	movzx	eax,byte [rdi+rcx]
	inc	ecx
	cmp	al,'\'
	je	.bad
	cmp	al,'/'
	je	.slash
	cmp	al,';'
	je	.params
	cmp	al,'%'
	jne	.put
	; %XX
	lea	edx,[rcx+2]
	cmp	edx,esi
	ja	.bad
	movzx	eax,byte [rdi+rcx]
	call	.hex
	jc	.bad
	mov	r10d,eax
	movzx	eax,byte [rdi+rcx+1]
	call	.hex
	jc	.bad
	shl	r10d,4
	or	eax,r10d
	add	ecx,2
	cmp	al,0xC0
	jb	.not_overlong
	cmp	al,0xC1
	jbe	.bad				; a 2-byte form of an ASCII byte
	cmp	al,0xE0
	je	.lead3
	cmp	al,0xF0
	jne	.not_overlong
	mov	r11d,0x90			; F0 then under 90: a 3-byte one in 4
	jmp	.lead
.lead3:
	mov	r11d,0xA0			; E0 then under A0: a 2-byte one in 3
.lead:
	push	rax
	call	.next_hex
	jc	@f
	cmp	eax,r11d
	jb	.bad_pop
@@:
	pop	rax
.not_overlong:
	cmp	al,'/'
	je	.bad
	cmp	al,'\'
	je	.bad
	cmp	al,0x20
	jb	.bad
	cmp	al,0x7F
	je	.bad
	call	.unreserved
	jnc	.put				; decoded
	mov	byte [r8+r9],'%'		; kept encoded, canonical case
	mov	edx,eax
	shr	edx,4
	mov	dl,[hex_upper+rdx]
	mov	[r8+r9+1],dl
	and	eax,15
	mov	al,[hex_upper+rax]
	mov	[r8+r9+2],al
	add	r9d,3
	jmp	.byte
.params:
	; ";..." to the next '/': not part of the segment
	cmp	ecx,esi
	jae	.segments
	cmp	byte [rdi+rcx],'/'
	je	.byte
	inc	ecx
	jmp	.params
.bad_pop:
	pop	rax
	jmp	.bad
; the %XX at ecx, if there is one: eax = its value, CF when none
.next_hex:
	lea	edx,[rcx+3]
	cmp	edx,esi
	ja	.none
	cmp	byte [rdi+rcx],'%'
	jne	.none
	movzx	eax,byte [rdi+rcx+1]
	call	.hex
	jc	.none
	mov	edx,eax
	shl	edx,4
	movzx	eax,byte [rdi+rcx+2]
	call	.hex
	jc	.none
	or	eax,edx
	clc
	ret
.none:
	stc
	ret
.slash:
	test	r9d,r9d
	jz	.put
	cmp	byte [r8+r9-1],'/'
	je	.byte				; "//" -> "/"
.put:
	mov	[r8+r9],al
	inc	r9d
	jmp	.byte
.segments:
	; refuse "." and ".." segments
	xor	ecx,ecx
.seg:
	cmp	ecx,r9d
	jae	.ok
	cmp	byte [r8+rcx],'/'
	jne	.seg_next
	lea	edx,[rcx+1]			; segment start
	cmp	edx,r9d
	jae	.ok
	cmp	byte [r8+rdx],'.'
	jne	.seg_next
	inc	edx
	cmp	edx,r9d
	jae	.bad				; "/." at the end
	cmp	byte [r8+rdx],'/'
	je	.bad				; "/./"
	cmp	byte [r8+rdx],'.'
	jne	.seg_next
	inc	edx
	cmp	edx,r9d
	jae	.bad				; "/.." at the end
	cmp	byte [r8+rdx],'/'
	je	.bad				; "/../"
.seg_next:
	inc	ecx
	jmp	.seg
.ok:
	mov	rsi,r8
	mov	edx,r9d
	clc
	ret
.bad:
	stc
	ret
; al = hex digit -> eax = value, CF when not one
.hex:
	cmp	al,'0'
	jb	.nothex
	cmp	al,'9'
	jbe	.digit
	or	al,0x20
	cmp	al,'a'
	jb	.nothex
	cmp	al,'f'
	ja	.nothex
	sub	al,'a'-10
	clc
	ret
.digit:
	sub	al,'0'
	clc
	ret
.nothex:
	stc
	ret
; al: CF clear when unreserved
.unreserved:
	cmp	al,'-'
	je	.yes
	cmp	al,'.'
	je	.yes
	cmp	al,'_'
	je	.yes
	cmp	al,'~'
	je	.yes
	cmp	al,'0'
	jb	.no
	cmp	al,'9'
	jbe	.yes
	cmp	al,'A'
	jb	.no
	cmp	al,'Z'
	jbe	.yes
	cmp	al,'a'
	jb	.no
	cmp	al,'z'
	jbe	.yes
.no:
	stc
	ret
.yes:
	clc
	ret

rodata
	hex_upper	db '0123456789ABCDEF'
end rodata

; eax = hash state of the path's first edx bytes, ecx = 1 prefix / 0
; exact, r14 = path, r13d = the request's method bit, g_rset_* = the
; route set. eax = the pool of the route it names, or -1.
route_lookup:
	push	rdx
	call	rhash_final
	pop	rdx
	mov	r11d,eax
.probe:
	and	eax,[g_plan_rhmask]
	mov	r10,[g_rhash+rax*8]
	test	r10,r10
	jz	.miss
	cmp	r10d,r11d
	jne	.next
	shr	r10,32
	dec	r10d				; route entry
	mov	r9d,r10d
	sub	r9d,[g_rset_first]
	cmp	r9d,[g_rset_count]
	jae	.next				; another set's
	imul	r8,r10,RT_SIZE
	lea	r8,[g_routes+r8]
	cmp	[r8+RT_PREFIX],ecx
	jne	.next
	cmp	[r8+RT_PLEN],edx
	jne	.next
	mov	r9d,[r8+RT_METHODS]
	test	r9d,r9d
	jz	@f
	test	r9d,r13d
	jz	.next				; another method's: the chain goes on
@@:
	push	rax
	push	rcx
	push	rdx
	push	r8
	push	r11
	mov	rdi,[r8+RT_PATH]
	mov	rsi,r14
	call	mem_eq
	pop	r11
	pop	r8
	pop	rdx
	pop	rcx
	test	eax,eax
	pop	rax
	jz	.next
	mov	eax,r10d			; the route entry
	ret
.next:
	inc	eax
	jmp	.probe
.miss:
	mov	eax,-1
	ret

PFX_MAX		:= 256
bss
	g_pfx_hash	rd PFX_MAX
	g_pfx_len	rd PFX_MAX
end bss
hot
	align 4
	g_npath_len	dd ?
end hot
bss
	g_npath		rb H_IN_CAP
end bss
hot
	align 4
	g_rset_first	dd ?
end hot
bss
end bss
hot
	align 4
	g_rset_count	dd ?
end hot
bss
end bss

; The route set for g_hm's Host on listener r12: an exact host name,
; else the longest wildcard suffix, else the listener's own routes.
; Sets g_rset_first/count. Keeps r12-r15.
http_route_set:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	eax,[r12+LS_RFIRST]
	mov	[g_rset_first],eax
	mov	eax,[r12+LS_RCOUNT]
	mov	[g_rset_count],eax
	cmp	dword [r12+LS_HCOUNT],0
	je	.done
	lea	rax,[g_hm]
	mov	ecx,[rax+HM_HOST]
	cmp	ecx,-1
	je	.done
	imul	rcx,rcx,HF_SIZE
	lea	rcx,[rax+HM_HDRS+rcx]
	mov	r13,[rcx+HF_VALUE]
	mov	r14d,[rcx+HF_VLEN]
	; without its port ("[::1]:80" keeps its brackets)
	mov	ecx,r14d
@@:
	test	ecx,ecx
	jz	.portless
	dec	ecx
	cmp	byte [r13+rcx],']'
	je	.portless
	cmp	byte [r13+rcx],':'
	jne	@b
	mov	r14d,ecx
.portless:
	; a trailing dot names the same host
	test	r14d,r14d
	jz	.done
	cmp	byte [r13+r14-1],'.'
	jne	@f
	dec	r14d
@@:
	; the exact name: one lookup
	mov	rsi,r13
	mov	edx,r14d
	xor	ecx,ecx
	call	host_find
	test	rcx,rcx
	jnz	.use
	; ".example.com" matches "a.example.com" and "b.a.example.com", not
	; "example.com": one lookup per label, the longest suffix first
	xor	ebx,ebx
.dot:
	inc	ebx				; a label before the dot
	cmp	ebx,r14d
	jae	.wild_done
	cmp	byte [r13+rbx],'.'
	jne	.dot
	lea	rsi,[r13+rbx]
	mov	edx,r14d
	sub	edx,ebx
	mov	ecx,1
	call	host_find
	test	rcx,rcx
	jz	.dot
.use:
	mov	eax,[rcx+HO_RFIRST]
	mov	[g_rset_first],eax
	mov	eax,[rcx+HO_RCOUNT]
	mov	[g_rset_count],eax
.wild_done:
.done:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; r12 = listener, rsi/edx = name, ecx = 1 for a wildcard suffix. rcx =
; its host entry, or 0. Keeps rbx, r12-r15.
host_find:
	push	rsi
	push	rdx
	push	rcx
	mov	edi,[r12+LS_HFIRST]
	call	host_hash
	mov	r11d,eax			; hash
	pop	rcx
	pop	rdx
	pop	rsi
.probe:
	and	eax,[g_plan_hhmask]
	mov	r10,[g_hhash+rax*8]
	test	r10,r10
	jz	.none
	cmp	r10d,r11d
	jne	.next
	mov	r9,r10
	shr	r9,32
	dec	r9d				; host entry
	mov	r8d,r9d
	sub	r8d,[r12+LS_HFIRST]
	cmp	r8d,[r12+LS_HCOUNT]
	jae	.next				; another listener's
	imul	r9,r9,HO_SIZE
	lea	r9,[g_hosts+r9]
	cmp	[r9+HO_WILD],ecx
	jne	.next
	cmp	[r9+HO_NLEN],edx
	jne	.next
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	r9
	push	r11
	mov	rdi,[r9+HO_NAME]
	call	mem_eq_nocase
	pop	r11
	pop	r9
	pop	rsi
	pop	rdx
	pop	rcx
	test	eax,eax
	pop	rax
	jz	.next
	mov	rcx,r9
	ret
.next:
	inc	eax
	jmp	.probe
.none:
	xor	ecx,ecx
	ret

; eax = session: rsi/ecx = its pool's `host` (the Host its backends get),
; ecx = 0 for none. Keeps everything else.
http_pool_host:
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	eax,[rax+S_POOL]
	xor	ecx,ecx
	cmp	eax,-1
	je	.none
	imul	rax,rax,PL_SIZE
	mov	rsi,[g_pools+rax+PL_HOSTN]
	mov	ecx,[g_pools+rax+PL_HOSTL]
.none:
	ret

; g_hm: CF when the request has an X-Forwarded-Host. Keeps all but rax, rcx, rsi.
http_has_xfh:
	push	rdi
	push	rbx
	xor	ebx,ebx
.field:
	cmp	ebx,[g_hm+HM_NHDR]
	jae	.no
	imul	rdi,rbx,HF_SIZE
	lea	rdi,[g_hm+HM_HDRS+rdi]
	inc	ebx
	lea	rsi,[hn_x_forwarded_host]
	call	hf_is
	jnz	.field
	stc
	jmp	.out
.no:
	clc
.out:
	pop	rbx
	pop	rdi
	ret

bss
	g_hw_fwd	db ?		; http_write_request_head: an auth forward question's
end bss

; OUT = the request head okena sends upstream. ebx = session, r15 =
; record, g_hm = the parsed request. CF when it does not fit.
http_write_request_head:
	push	rbx
	push	r12
	push	r13
	push	r14
	call	gweb_pool			; (gRPC-Web to an HTTP/2 pool: gRPC)
	lea	r12,[g_hm]
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	r13,[r15+H_BUF]	; room kept for what okena adds
	lea	r13,[r13+HB_OUT+H_OUT_CAP-448]	; (B3's fields: up to 192 of it)
	mov	rsi,[r12+HM_METHOD]
	mov	ecx,[r12+HM_MLEN]
	call	copy_small
	mov	byte [rdi],' '
	inc	rdi
	; origin form towards the backend
	mov	rsi,[r12+HM_TARGET]
	mov	ecx,[r12+HM_TLEN]
	cmp	byte [rsi],'/'
	je	.target
	cmp	byte [rsi],'*'
	je	.target
	add	rsi,7
	sub	ecx,7
@@:
	test	ecx,ecx
	jz	.slash
	cmp	byte [rsi],'/'
	je	.target
	inc	rsi
	dec	ecx
	jmp	@b
.slash:
	mov	byte [rdi],'/'
	inc	rdi
	jmp	.version
.target:
	call	http_rewrite_target		; the route's rewrite, if it applies
	jnc	.version
	call	copy_small
.version:
	mov	rax,' HTTP/1.'
	mov	[rdi],rax
	mov	dword [rdi+8],0x0A0D31		; "1\r\n"
	add	rdi,11
	push	rdi
	call	http_client_resolve
	call	resp_rewrite_keep_host		; (response rewrite location auto)
	pop	rdi
	sess_ptr				; (ebx counts fields below: asked here)
	test	dword [rax+S_FLAGS],SF_FWD
	setnz	byte [g_hw_fwd]
	; fields, except hop-by-hop ones and those okena writes itself
	xor	ebx,ebx
.field:
	cmp	ebx,[r12+HM_NHDR]
	jae	.own
	imul	r14,rbx,HF_SIZE
	lea	r14,[r12+HM_HDRS+r14]
	test	dword [r14+HF_FLAGS],HFF_HOP
	jz	.end_to_end
	; hop-by-hop, but an upgrade carries its Upgrade field to the backend
	test	dword [r15+H_FLAGS],HX_UPGRADE
	jz	.skip
	push	rdi
	mov	rdi,r14
	lea	rsi,[hn_upgrade]
	call	hf_is
	pop	rdi
	jnz	.skip
	jmp	.copy
.end_to_end:
	cmp	ebx,[r12+HM_HOST]
	jne	.not_host
	mov	eax,[rsp+24]			; the session (pushed rbx)
	call	http_pool_host
	test	ecx,ecx
	jz	.not_host
	; the pool's `host`: its name to the backend, the client's in
	; X-Forwarded-Host (unless a trusted proxy's comes through)
	lea	rax,[rdi+rcx+8]
	mov	edx,[r14+HF_VLEN]
	lea	rax,[rax+rdx+20]
	cmp	rax,r13
	ja	.full
	mov	dword [rdi],'Host'
	mov	word [rdi+4],': '
	add	rdi,6
	call	copy_small
	mov	word [rdi],0x0A0D
	add	rdi,2
	test	dword [r15+H_FLAGS],HX_TRUSTED
	jz	@f
	call	http_has_xfh
	jc	.skip
@@:
	memit_hot 'X-Forwarded-Host: '
	mov	rsi,[r14+HF_VALUE]
	mov	ecx,[r14+HF_VLEN]
	call	copy_small
	mov	word [rdi],0x0A0D
	add	rdi,2
	jmp	.skip
.not_host:
	call	sig_drops			; (a signing pool: the client's Authorization, X-Amz-*)
	jc	.skip
	call	trace_drops			; (the client's traceparent: ours goes)
	je	.skip
	push	rdi				; (what `auth` keeps from the backend)
	mov	rdi,r14
	call	auth_hides
	pop	rdi
	je	.skip
	push	rdi				; (a slice's copy: the client's Range)
	call	slice_drops
	pop	rdi
	je	.skip
	; the route's header changes: a field it sets or drops is not copied
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	@f
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	esi,[g_acts+rax+RA_QFIRST]
	mov	edx,[g_acts+rax+RA_QCOUNT]
	test	edx,edx
	jz	@f
	push	rdi
	mov	rdi,r14
	call	hdrop_skip
	pop	rdi
	jc	.skip
@@:
	; auth forward's question (SF_FWD): okena wrote its head (fwd_head), its
	; X-Forwarded-Host, -Method and -Uri are okena's, not a client's
	cmp	byte [g_hw_fwd],0
	jne	.copy
	; from a trusted proxy, its X-Forwarded-Proto and -Host stand (its
	; X-Forwarded-For is merged below)
	test	dword [r15+H_FLAGS],HX_TRUSTED
	jz	.untrusted
	cmp	byte [r14+HF_ID],HID_NONE	; (all the names below are in hnames)
	je	.copy
	push	rdi
	mov	rdi,r14
	lea	rsi,[hn_x_forwarded_proto]
	call	hf_is
	pop	rdi
	jnz	@f
	or	dword [r15+H_FLAGS],HX_XFPROTO
	jmp	.copy
@@:
	push	rdi
	mov	rdi,r14
	lea	rsi,[hn_x_forwarded_host]
	call	hf_is
	pop	rdi
	jz	.copy
	push	rdi				; so do its Forwarded and the fields that name
	irp name, hn_forwarded, hn_x_real_ip, hn_true_client_ip, hn_cf_connecting_ip, hn_x_original_url, hn_x_rewrite_url
		mov	rdi,r14			; the client
		lea	rsi,[name]
		call	hf_is
		jz	.copy_pop
	end irp
	pop	rdi
	push	rdi
	mov	rdi,r14
	lea	rsi,[hn_x_request_id]
	call	hf_is
	pop	rdi
	jnz	.untrusted
	test	dword [r15+H_FLAGS],HX_RIDKEPT
	jnz	.skip				; one id: the first valid one
	mov	rsi,[r14+HF_VALUE]
	mov	edx,[r14+HF_VLEN]
	call	rid_valid
	jc	.skip				; not an id we can carry: ours instead
	or	dword [r15+H_FLAGS],HX_RIDKEPT
	push	rdi
	lea	rdi,[r15+H_RID]
	mov	[r15+H_RIDLEN],edx
	mov	ecx,edx
	rep	movsb
	pop	rdi
	jmp	.copy
.untrusted:
	; from anyone else, nothing that claims to say who the client is (a backend
	; that reads X-Real-IP would take the client's word for its own address)
	cmp	byte [r14+HF_ID],HID_NONE	; (all the names below are in hnames)
	jne	.known
	; nor the rest of the X-Forwarded-* family, X-Host, X-Original-Host: a
	; backend that builds its links from X-Forwarded-Prefix or -Port, and a
	; cache keyed on the target, would keep the attacker's links for everyone
	call	h_fwd_family
	jc	.skip
	jmp	.copy
.known:
	push	rdi
	; nor what makes a server serve another path than the target (X-Original-URL,
	; X-Rewrite-URL: a cache keyed on the target would keep that answer for it)
	irp name, hn_x_forwarded_for, hn_x_forwarded_proto, hn_x_forwarded_host, hn_forwarded, hn_expect, hn_x_request_id, \
		hn_x_real_ip, hn_true_client_ip, hn_cf_connecting_ip, hn_x_original_url, hn_x_rewrite_url
		mov	rdi,r14
		lea	rsi,[name]
		call	hf_is
		jz	.skip_pop
	end irp
	pop	rdi
	jmp	.copy
.copy_pop:
	pop	rdi
.copy:
	xor	edx,edx				; gRPC-Web: its content-type as gRPC's
	call	gweb_field
	jc	.skip
	mov	eax,[r14+HF_NLEN]
	add	eax,[r14+HF_VLEN]
	add	eax,4
	lea	rcx,[rdi+rax]
	cmp	rcx,r13
	ja	.full
	mov	rsi,[r14+HF_NAME]
	mov	ecx,[r14+HF_NLEN]
	call	copy_small
	mov	word [rdi],': '
	add	rdi,2
	mov	rsi,[r14+HF_VALUE]
	mov	ecx,[r14+HF_VLEN]
	call	copy_small
	mov	word [rdi],0x0A0D
	add	rdi,2
	jmp	.skip
.skip_pop:
	pop	rdi
.skip:
	inc	ebx
	jmp	.field
.own:
	cmp	dword [r12+HM_HOST],-1
	jne	.has_host
	; HTTP/1.0 without Host goes on as HTTP/1.1, which needs one: the pool's
	; `host`, else the address the client reached (as nginx sends the
	; upstream's own name)
	memit_hot 'Host: '
	mov	eax,ebx
	call	http_pool_host
	test	ecx,ecx
	jz	@f
	call	copy_small
	jmp	.host_done
@@:
	sess_ptr
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	mov	rsi,[g_listeners+rax+LS_TEXT]
	mov	ecx,[g_listeners+rax+LS_TLEN]
	cmp	ecx,5
	jb	.host_name
	cmp	dword [rsi],'unix'
	je	.host_local
.host_name:
	test	ecx,ecx
	jz	.host_local
	cmp	byte [rsi],':'			; ":8080": every address
	jne	.host_copy
	memit_hot 'localhost'
.host_copy:
	call	copy_small
	jmp	.host_done
.host_local:
	memit_hot 'localhost'
.host_done:
	memit_hot 13,10
.has_host:
	call	auth_emit
	call	slice_range_emit
	call	cache_reval_emit
	call	cdnloop_emit
	call	trace_emit
	test	dword [r15+H_FLAGS],HX_RIDKEPT
	jnz	@f
	push	rdi
	call	rid_new
	pop	rdi
	memit_hot 'X-Request-Id: '
	lea	rsi,[r15+H_RID]
	mov	ecx,[r15+H_RIDLEN]
	call	copy_small
	memit_hot 13,10
@@:
	mov	eax,[r15+H_ACT]			; the route's set and add
	test	eax,eax
	jz	@f
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	esi,[g_acts+rax+RA_QFIRST]
	mov	edx,[g_acts+rax+RA_QCOUNT]
	call	hdrop_emit
	jc	.full
@@:
	; X-Forwarded-For: what trusted proxies said, then the peer; from
	; anyone else, only the peer, never what the client claims
	memit_hot 'X-Forwarded-For: '
	test	dword [r15+H_FLAGS],HX_TRUSTED
	jz	.xff_peer
	xor	ebx,ebx
.xff:
	cmp	ebx,[r12+HM_NHDR]
	jae	.xff_peer
	imul	r14,rbx,HF_SIZE
	lea	r14,[r12+HM_HDRS+r14]
	push	rdi
	mov	rdi,r14
	lea	rsi,[hn_x_forwarded_for]
	call	hf_is
	pop	rdi
	jnz	.xff_next
	mov	ecx,[r14+HF_VLEN]
	test	ecx,ecx
	jz	.xff_next
	lea	rax,[rdi+rcx+2]
	cmp	rax,r13
	ja	.full
	mov	rsi,[r14+HF_VALUE]
	call	copy_small
	mov	word [rdi],', '
	add	rdi,2
.xff_next:
	inc	ebx
	jmp	.xff
.xff_peer:
	mov	rbx,[rsp+24]			; the session (pushed rbx)
	call	peer_ptr
	push	rdi
	lea	rdi,[g_ip_a]
	lea	rsi,[rax+P_PEER]
	call	peer_normalize
	pop	rdi
	lea	rsi,[g_ip_a]
	mov	edx,eax
	call	fmt_ip
	memit_hot 13,10
	h_rec
	test	dword [r15+H_FLAGS],HX_XFPROTO
	jnz	@f
	memit_hot 'X-Forwarded-Proto: http'
	call	http_tls_cred
	test	rax,rax
	jz	.xfp_end
	mov	byte [rdi],'s'
	inc	rdi
.xfp_end:
	memit_hot 13,10
@@:
	mov	rax,[r15+H_BUF]			; gRPC-Web text: its length changes (decoded)
	cmp	byte [r15+H_GWEB],4
	je	.conn
	mov	eax,[r15+H_BODY]
	cmp	eax,BK_LENGTH
	jne	@f
	memit_hot 'Content-Length: '
	mov	rax,[r15+H_REMAIN]
	call	fmt_u64
	memit_hot 13,10
	jmp	.conn
@@:
	cmp	eax,BK_CHUNKED
	jne	.conn
	memit_hot 'Transfer-Encoding: chunked',13,10
.conn:
	test	dword [r15+H_FLAGS],HX_UPGRADE
	jz	@f
	memit_hot 'Connection: upgrade',13,10
@@:
	call	sig_emit			; `sign aws`: its fields last (sigv4.inc)
	jc	.full
	memit_hot 13,10				; HTTP/1.1 keep-alive towards the backend
	mov	rax,[r15+H_BUF]
	lea	rax,[rax+HB_OUT]
	sub	rdi,rax
	mov	[r15+H_OUTLEN],edi
	clc
	jmp	.out
.full:
	stc
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret


; Request ids: a random 64-bit base per worker plus a counter, as 16 hex
; digits. No system call, unique in practice across workers and
; restarts.
bss
	g_rid_next	dq ?
end bss

; r15 = record: a fresh id in H_RID, 16 hex digits (the nibbles side by
; side, each looked up in hex_digits at once). Keeps all but rax, xmm14 and
; xmm15.
rid_new:
	mov	rax,[g_rid_next]
	inc	qword [g_rid_next]
	bswap	rax				; (the high byte first)
	vmovq	xmm14,rax
	vpsrlw	xmm15,xmm14,4			; each byte's high nibble, low
	vpunpcklbw xmm14,xmm15,xmm14		; high, low, high, low ...
	vpand	xmm14,xmm14,xword [http_cls_lo4]
	vmovdqu	xmm15,xword [hex_digits]
	vpshufb	xmm14,xmm15,xmm14
	vmovdqu	xword [r15+H_RID],xmm14
	mov	dword [r15+H_RIDLEN],16
	ret

; rsi/edx = a client's id: CF unless 1 .. RID_MAX bytes of
; A-Z a-z 0-9 - _ . : (nothing a log or a header could be split on).
rid_valid:
	test	edx,edx
	jz	.bad
	cmp	edx,RID_MAX
	ja	.bad
	xor	ecx,ecx
.next:
	cmp	ecx,edx
	jae	.ok
	movzx	eax,byte [rsi+rcx]
	inc	ecx
	cmp	al,':'
	je	.next
	call	path_normalize.unreserved	; - . _ ~ and alphanumerics
	jnc	.next
.bad:
	stc
	ret
.ok:
	clc
	ret


; ------------------------------------------------------------- engine

; The upstream is connected: send the request head.
http_connected:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2U
	jnz	h2u_ready			; an upstream HTTP/2 connection is up
	call	tun_connected			; a CONNECT's: 200, then the tunnel
	h_rec
	mov	dword [r15+H_STATE],HS_SEND_HEAD
	mov	ecx,SIDE_UP
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	esi,[r15+H_OUTLEN]
	jmp	h_send

; A pooled connection failed before any response byte: the backend
; closed it as okena reused it. A request without a body is sent again
; on a new connection; anything else is a 502. Does not return when it
; retries.
http_retry_fresh:
	h_rec
	test	dword [r15+H_FLAGS],HX_REUSED
	jz	.no
	test	dword [r15+H_FLAGS],HX_NOBODY
	jz	.no
	add	rsp,8				; we do not return
	and	dword [r15+H_FLAGS],not HX_REUSED
	or	dword [r15+H_FLAGS],HX_NOPOOL
	call	h_upclose
	h_rec
	mov	dword [r15+H_STATE],HS_CONNECT
	jmp	h_connect
.no:
	ret

; No server could be reached.
http_connect_failed:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_TLS_HS	; a tcp session's upstream TLS: no HTTP
	jz	@f				; to answer with, the connection goes
	mov	edi,ebx
	cmp	dword [g_engine],ENGINE_EPOLL
	je	ep_close
	jmp	session_close
@@:
	test	dword [rax+S_FLAGS],SF_H2U
	jnz	h2u_failed			; an upstream HTTP/2 connection: its requests fail over
	call	tun_release			; (a CONNECT's slot: free again)
	call	hold_wait
	jnc	@f
	ret
@@:
	sess_ptr			; no connect under way any more: the client's
	mov	dword [rax+S_STATE],ST_OPEN	; events are its again (epoll drops a
	h_rec					; connecting session's)
	call	idem_release			; nothing reached a backend
	mov	edi,503				; there are servers, all full
	cmp	dword [g_pick_full],0
	jne	http_error
	sess_ptr			; health says every server is down (they were
	mov	eax,[rax+S_POOL]		; tried anyway): 503 and when to come back; a
	call	pool_all_down			; server that refused, by itself, is a 502
	mov	edi,502
	jnc	http_error
	mov	dword [g_ep_retry],1
	mov	edi,503
	jmp	http_error

; eax = pool: CF when it has active health checks and none of its servers is up.
pool_all_down:
	cmp	eax,NIL
	je	.no
	imul	rax,rax,PL_SIZE
	lea	rdx,[g_pools+rax]
	cmp	dword [rdx+PL_HEALTH],0
	je	.no
	mov	ecx,[rdx+PL_FIRST]
	mov	r8d,ecx
	add	r8d,[rdx+PL_COUNT]
	mov	rdx,[g_health_tbl]
.server:
	cmp	ecx,r8d
	jae	.down
	cmp	dword [rdx+rcx*8],HC_UP
	je	.no
	inc	ecx
	jmp	.server
.down:
	stc
	ret
.no:
	clc
	ret

; ebx = session, ecx = side, rax = bytes read (0 = end, < 0 = error).
http_recv_done:
	h_rec
	test	ecx,ecx
	jz	@f
	push	rax
	call	fcgi_active
	test	eax,eax
	pop	rax
	jnz	fcgi_rx_done			; FastCGI records arrived
	jmp	http_recv_plain
@@:
	cmp	dword [r15+H_UTLS],0
	jne	utls_rx_done			; ciphertext arrived
; the same, with plaintext (or no TLS)
http_recv_plain:
	h_rec
	mov	edx,[r15+H_STATE]
	cmp	edx,HS_HEDGED
	je	.dropped			; (its old backend, late)
	cmp	edx,HS_HEAD
	je	.head
	cmp	edx,HS_REQ_READ
	je	.body
	cmp	edx,HS_ADBODY
	je	addon_body_in			; (a body an addon waits for)
	cmp	edx,HS_FCBODY
	je	fcgi_body_in			; (a chunked body FastCGI waits for)
	cmp	edx,HS_MBODY
	je	mod_body_in			; (a body a handler waits for)
	cmp	edx,HS_RQBODY
	je	rqb_body_in			; (a body read whole first: rqbuf.inc)
	cmp	edx,HS_WS
	je	ws_in				; a WebSocket's frames (ws.inc)
	cmp	edx,HS_WS_BIG
	je	ws_big_in			; (a large message, into its spool)
	cmp	edx,HS_MQ
	je	mq_in				; a UDP tunnel's capsules (masque.inc)
	cmp	edx,HS_ADRBODY
	je	addon_rbody_in			; (a response's body, the same)
	cmp	edx,HS_RESP_HEAD
	je	.resp_head
	cmp	edx,HS_RESP_READ
	je	.resp_body
	cmp	edx,HS_TLS_HELLO
	je	http_tls_hello_in
	cmp	edx,HS_TLS_FIN
	je	http_tls_fin_peeked
	cmp	edx,HS_TLS_TAKE
	je	http_tls_fin_in
	cmp	edx,HS_PT_HELLO
	je	http_pt_in
	cmp	edx,HS_PG_REQ
	je	pg_in				; PostgreSQL's SSLRequest (l4/pgssl.inc)
	cmp	edx,HS_PP_IN
	je	pp_in_recv			; a PROXY header (l4/ppin.inc)
	jmp	.past_pt
.dropped:
	ret
.past_pt:
	cmp	edx,HS_UTLS_FLIGHT
	je	http_uptls_flight_in
	cmp	edx,HS_UTLS12_RX
	je	http_uptls12_rx
	cmp	edx,HS_TLS12_FIN
	je	http_tls12_fin
	cmp	edx,HS_TLS12_RFIN
	je	http_tls_fin_peeked
	cmp	edx,HS_TLS12_RTAKE
	je	http_tls12_fin
	cmp	edx,HS_H2TUN
	je	http_h2tun_recv
	cmp	edx,HS_LINGER
	je	.linger
	ret
.linger:
	test	rax,rax
	jg	http_linger_read
	mov	edi,ebx				; the client is done too
	jmp	session_close
.head:
	test	rax,rax
	jle	.client_gone			; the client is done
	add	[r15+H_INLEN],eax
	mov	edi,ebx
	call	idle_touch
	h_rec
	jmp	http_next_request.parse		; (its header clock there, if it is not whole)
.body:
	test	rax,rax
	jle	.client_gone			; went away in the middle of its body
	add	[r15+H_INLEN],eax
	test	dword [r15+H_FLAGS],HX_TEE
	jz	.body_kept
	mov	ecx,eax
	mov	esi,[r15+H_INLEN]
	sub	esi,eax
	add	rsi,[r15+H_BUF]
	add	rsi,HB_IN
	call	mirror_tee
.body_kept:
	mov	edi,ebx
	call	idle_touch
	jmp	http_req_pump
.resp_head:
	test	rax,rax
	jg	@f
	cmp	dword [r15+H_UPLEN],0
	jne	.bad_gateway
	call	http_retry_fresh		; returns only when it may not retry
	call	http_gateway_failed		; or elsewhere, within the budget
	jmp	.bad_gateway
@@:
	add	[r15+H_UPLEN],eax
	mov	edi,ebx
	call	idle_touch
	jmp	http_resp_head
.resp_body:
	test	rax,rax
	jz	.upstream_end
	js	.abort
	add	[r15+H_UPLEN],eax
	mov	edi,ebx
	call	idle_touch
	jmp	http_resp_pump
.upstream_end:
	; the end of a body delimited by close is fine; any other is not
	cmp	dword [r15+H_RBODY],BK_CLOSE
	jne	.abort
	mov	dword [r15+H_RBODY],BK_NONE
	sess_ptr
	test	dword [rax+S_FLAGS],SF_ZIP
	jnz	http_last_chunk
	test	dword [r15+H_FLAGS],HX_CHUNKOUT
	jz	http_exchange_done
	jmp	http_last_chunk
.client_gone:
.abort:
	mov	edi,ebx
	jmp	session_close
.bad_gateway:
	mov	edi,502
	jmp	http_error

; ebx = session, ecx = side, rax = 0 or negative (the send failed).
http_send_done:
	h_rec
	test	ecx,ecx
	jnz	http_send_plain
	cmp	dword [r15+H_UTLS],0
	jne	utls_tx_done			; records went out
http_send_plain:
	h_rec
	test	rax,rax
	js	.failed
	mov	edx,[r15+H_STATE]
	cmp	edx,HS_HEDGED
	je	.hedged
	cmp	edx,HS_CONTINUE
	je	.continued
	cmp	edx,HS_ADCONT
	je	addon_cont_sent			; (our 100 Continue, for an addon that wants the body)
	cmp	edx,HS_ADSEND
	je	addon_rbb_send			; (an addon's own answer: its body after its head)
	cmp	edx,HS_SEND_HEAD
	je	.head_sent
	cmp	edx,HS_REQ_SEND
	je	http_req_pump
	cmp	edx,HS_RESP_SEND
	je	.resp
	cmp	edx,HS_ERROR_SEND
	je	.error_sent
	cmp	edx,HS_TUNNEL_UP
	je	http_tunnel_in
	cmp	edx,HS_TUNNEL_IN
	je	http_tunnel_start
	cmp	edx,HS_INTERIM_SEND
	je	.interim_sent
	cmp	edx,HS_SELF_SEND
	je	.self_sent
	cmp	edx,HS_PIPE_FLUSH
	je	http_next_request		; (now the read)
	cmp	edx,HS_WS_SEND
	je	ws_sent				; WebSocket (ws.inc)
	cmp	edx,HS_MQ
	je	mq_sent				; a UDP tunnel (masque.inc)
	cmp	edx,HS_MQ_UP
	je	mq_upgraded
	cmp	edx,HS_WS_UP
	je	ws_upgraded
	cmp	edx,HS_WS_CLOSE
	je	ws_closed
	cmp	edx,HS_PIPE_CHAIN
	je	.pipe_chained
	cmp	edx,HS_SELF_TAIL
	je	.self_tail
	cmp	edx,HS_PG_ANS
	je	pg_sent
	cmp	edx,HS_TLS_FLIGHT
	je	http_tls_flight_sent
	cmp	edx,HS_TLS_RETRY
	je	http_tls_retry_sent
	cmp	edx,HS_TLS_ALERT
	je	.close
	cmp	edx,HS_TLS_NST
	je	http_tls_fin_keys		; client_ca's ticket out: the keys now
	cmp	edx,HS_FC_END
	je	http_start_response		; (FastCGI: the body's end is out)
	cmp	edx,HS_UTLS_HELLO
	je	http_uptls_hello_sent
	cmp	edx,HS_UTLS_FIN
	je	http_uptls_fin_sent
	cmp	edx,HS_UTLS12_FIN
	je	http_uptls12_fin_sent
	cmp	edx,HS_TLS12_FLIGHT
	je	http_tls12_flight_sent
	cmp	edx,HS_TLS12_FIN2
	je	http_tls12_fin2_sent
	cmp	edx,HS_H2TUN
	je	http_h2tun_read			; (its sends to the client: the next read)
	ret
.head_sent:
	cmp	byte [g_up_peek+rbx],UPK_BAD	; its pooled connection was closed or
	jne	http_req_pump			; dirty before it went (on_h_peek):
	mov	byte [g_up_peek+rbx],0		; again, on another (a request without
	call	http_retry_fresh		; a body, from a reused connection)
	jmp	http_req_pump
.hedged:
	test	ecx,ecx
	jz	hedge_sent			; (its old backend: nothing to it now)
	ret
.self_tail:
	; okena's own answer, its head out: the body, as the plan holds it (this
	; worker's plan stays as long as the worker)
	mov	rax,[r15+H_BUF]
	mov	rdi,[rax+HB_TAIL]
	mov	esi,[rax+HB_TAIL+8]
	mov	edx,[rax+HB_TAIL+12]
	mov	[r15+H_STATE],edx
	mov	ecx,SIDE_CLIENT
	jmp	h_send
.pipe_chained:
	mov	rax,[r15+H_BUF]			; the send that waited for them, now
	mov	edx,[rax+HB_PIPECS]
	mov	[r15+H_STATE],edx
	mov	rdi,[rax+HB_PIPECP]
	mov	esi,[rax+HB_PIPECL]
	mov	ecx,SIDE_CLIENT
	jmp	h_send_raw
.self_sent:
	test	dword [r15+H_FLAGS],HX_CLOSE
	jnz	.error_sent			; logged, then closed
	jmp	http_exchange_done
.interim_sent:
	mov	dword [r15+H_STATE],HS_RESP_HEAD
	jmp	http_resp_head			; the next head may be in UP already
.continued:
	mov	dword [r15+H_STATE],HS_CONNECT
	jmp	h_connect
.resp:
	test	dword [r15+H_FLAGS],HX_LASTCHUNK
	jnz	http_exchange_done
	test	dword [r15+H_FLAGS],HX_UPGRADE
	jnz	http_tunnel_up
	jmp	http_resp_pump
.failed:
	cmp	ecx,SIDE_UP
	jne	.close
	cmp	dword [r15+H_STATE],HS_SEND_HEAD
	jne	@f
	call	http_retry_fresh		; returns only when it may not retry
@@:
	mov	edi,502				; the backend went away under the request
	jmp	http_error
.error_sent:
	mov	esi,1
	call	alog_exchange
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H3S
	jnz	h3s_finish
	test	dword [rax+S_FLAGS],SF_H2S
	jnz	h2s_finish			; the error is the stream's whole answer
	jmp	http_close_notify
.close:
	mov	edi,ebx
	jmp	session_close

; ------------------------------------------------------- request body

; Move the request body upstream, a piece at a time. ebx = session.
http_req_pump:
	h_rec
	cmp	dword [r15+H_STATE],HS_SEND_HEAD
	jne	.pump
	cmp	dword [r15+H_BODY],BK_NONE
	je	.pump
	sess_ptr			; the head went: HTTP/2 both ends?
	mov	eax,[rax+S_FLAGS]
	and	eax,SF_H2S or SF_UPH2
	cmp	eax,SF_H2S or SF_UPH2
	je	.duplex
	call	http_body1_ok			; or a stream to an HTTP/1.1 backend
	jnc	.pump
.duplex:
	or	dword [r15+H_FLAGS],HX_DUPLEX	; then the response is read at once
	mov	byte [g_b1_fail],0
	call	http_duplex_pump
	cmp	byte [g_b1_fail],0		; (past body_size already: its 413 went)
	jne	.failed
	jmp	http_start_response
.failed:
	mov	byte [g_b1_fail],0
	ret
.pump:
	h_rec
	mov	eax,[r15+H_BODY]
	cmp	eax,BK_LENGTH
	je	.length
	cmp	eax,BK_CHUNKED
	je	.chunked
	jmp	http_start_response
.length:
	cmp	qword [r15+H_REMAIN],0
	je	.done
	mov	ecx,[r15+H_INLEN]
	sub	ecx,[r15+H_INOFF]
	jz	.read
	mov	rax,[r15+H_REMAIN]
	cmp	rax,rcx
	jae	@f
	mov	ecx,eax
@@:
	sub	[r15+H_REMAIN],rcx
	mov	eax,[r15+H_INOFF]
	add	[r15+H_INOFF],ecx
	mov	dword [r15+H_STATE],HS_REQ_SEND
	mov	esi,ecx
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN+rax]
	mov	ecx,SIDE_UP
	jmp	h_send
.done:
	mov	dword [r15+H_BODY],BK_NONE
	jmp	http_start_response
.read:
	mov	dword [r15+H_INLEN],0
	mov	dword [r15+H_INOFF],0
	mov	dword [r15+H_STATE],HS_REQ_READ
	mov	edi,ebx				; more of the body: its clock starts again
	mov	esi,PH_BODY
	call	ph_arm
	h_rec
	mov	ecx,SIDE_CLIENT
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	mov	esi,H_IN_CAP
	jmp	h_recv
.chunked:
	lea	rdi,[r15+H_CK]
	mov	eax,[r15+H_INOFF]
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_IN+rax]
	mov	edx,[r15+H_INLEN]
	sub	edx,eax
	call	chunk_step_req
	add	[r15+H_INOFF],ecx
	cmp	eax,CK_DATAOUT
	je	.chunk_data
	cmp	eax,CK_END
	je	.chunk_end
	cmp	eax,CK_MORE
	je	.read
	mov	edi,400				; a broken chunked body
	jmp	http_error
.chunk_data:
	mov	eax,r9d				; within body_size?
	sub	[r15+H_REMAIN],rax
	jns	@f
	mov	edi,413
	test	dword [r15+H_FLAGS],HX_STARTED
	jz	http_error			; (the backend gets a cut body: it fails)
	mov	edi,ebx				; the answer has begun: only a close is left
	jmp	session_close
@@:
	cmp	byte [g_uph3+rbx],0		; (an HTTP/3 stream too)
	jne	.stream_body
	sess_ptr
	test	dword [rax+S_FLAGS],SF_UPH2
	jz	@f
.stream_body:
	mov	dword [r15+H_STATE],HS_REQ_SEND	; a stream: DATA carries it as it is
	mov	ecx,SIDE_UP
	mov	rdi,r8
	mov	esi,r9d
	jmp	h_send
@@:
	call	http_frame_chunk		; r8/r9d: OUT = framed chunk
	mov	dword [r15+H_STATE],HS_REQ_SEND
	mov	ecx,SIDE_UP
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	esi,[r15+H_OUTLEN]
	jmp	h_send
.chunk_end:
	mov	dword [r15+H_BODY],BK_NONE
	cmp	byte [g_uph3+rbx],0
	jne	http_start_response		; (an HTTP/3 stream: FIN instead)
	sess_ptr
	test	dword [rax+S_FLAGS],SF_UPH2
	jnz	http_start_response		; a stream: END_STREAM instead
	mov	dword [r15+H_STATE],HS_REQ_SEND
	cstring str_last_chunk, '0',13,10,13,10
	mov	ecx,SIDE_UP
	lea	rdi,[str_last_chunk]
	mov	esi,str_last_chunk.len
	jmp	h_send

; HTTP/2 at both ends (a stream from the client, a stream to the backend):
; the request body goes on beside the response, as gRPC's bidirectional
; streams need (the backend answers messages before the request ends).
; The exchange reads the response; this moves the body from the client
; stream's queue to the upstream stream, decoded as http_req_pump decodes
; it, whenever either can take more: DATA from the client (h2q_serve), the
; upstream window opening (h2u_kick). Its end is END_STREAM upstream.
; ebx = session; keeps every register but rax, rcx, rdx, rsi, rdi, r8-r11.
http_duplex_pump:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_UPH2
	jz	http_body1_pump			; (an HTTP/1.1 backend: a socket)
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.out
	test	dword [rax+S_FLAGS],SF_UPH2
	jz	.out
	h_rec
	test	dword [r15+H_FLAGS],HX_DUPLEX
	jz	.out
	u2_at	r12, ebx
	test	dword [r12+U2_F],U2F_DPUMP
	jnz	.out
	or	dword [r12+U2_F],U2F_DPUMP
.next:
	h_rec
	test	dword [r12+U2_F],U2F_SENDING
	jnz	.wait				; until the window lets the rest go
	test	dword [r12+U2_F],U2F_RST
	jnz	.stop
	mov	eax,[r15+H_BODY]
	cmp	eax,BK_LENGTH
	je	.length
	cmp	eax,BK_CHUNKED
	jne	.stop
	lea	rdi,[r15+H_CK]
	mov	eax,[r15+H_INOFF]
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_IN+rax]
	mov	edx,[r15+H_INLEN]
	sub	edx,eax
	call	chunk_step_req
	h_rec
	add	[r15+H_INOFF],ecx
	cmp	eax,CK_DATAOUT
	je	.data
	cmp	eax,CK_MORE
	je	.refill
	jmp	.ended				; the end (the framing is okena's own)
.length:
	cmp	qword [r15+H_REMAIN],0
	je	.ended
	mov	ecx,[r15+H_INLEN]
	sub	ecx,[r15+H_INOFF]
	jz	.refill
	mov	rax,[r15+H_REMAIN]
	cmp	rax,rcx
	jae	@f
	mov	ecx,eax
@@:
	sub	[r15+H_REMAIN],rcx
	mov	eax,[r15+H_INOFF]
	add	[r15+H_INOFF],ecx
	mov	r8,[r15+H_BUF]
	lea	r8,[r8+HB_IN+rax]
	mov	r9d,ecx
.data:
	mov	rax,[r15+H_BUF]			; gRPC-Web text: decoded first
	cmp	byte [r15+H_GWEB],4
	jne	@f
	call	gweb_decode
	jnc	@f
	call	gweb_fail			; not base64: the exchange fails
	jmp	.stop
@@:
	mov	[r12+U2_PP],r8
	mov	[r12+U2_PL],r9d
	or	dword [r12+U2_F],U2F_SENDING
	call	h2u_kick
	test	dword [r12+U2_F],U2F_SENDING
	jnz	.wait
	cmp	dword [r12+U2_PL],0
	jne	.stop				; nowhere to go (its connection went)
	jmp	.next
.refill:
	; IN is all taken (and sent): the stream's queue next
	mov	dword [r15+H_INLEN],0
	mov	dword [r15+H_INOFF],0
	mov	r14,[r15+H_BUF]
	add	r14,HB_H2Q
	mov	ecx,[r14+Q_LEN]
	cmp	ecx,[r14+Q_OFF]
	je	.wait				; more when the client sends it
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	mov	esi,H_IN_CAP
	call	h2s_copy
	h_rec
	add	[r15+H_INLEN],eax
	jmp	.next
.ended:
	mov	dword [r15+H_BODY],BK_NONE
	or	dword [r12+U2_F],U2F_FINISH
	call	h2u_kick
.stop:
	h_rec
	and	dword [r15+H_FLAGS],not HX_DUPLEX
.wait:
	and	dword [r12+U2_F],not U2F_DPUMP
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

; r8 = data, r9d = length, r15 = record: OUT = "<hex>\r\n<data>\r\n".
http_frame_chunk:
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	eax,r9d
	call	fmt_hex32
	mov	word [rdi],0x0A0D
	add	rdi,2
	mov	rsi,r8
	mov	ecx,r9d
	rep	movsb
	mov	word [rdi],0x0A0D
	add	rdi,2
	mov	rax,[r15+H_BUF]
	lea	rax,[rax+HB_OUT]
	sub	rdi,rax
	mov	[r15+H_OUTLEN],edi
	ret

; rdi = output, eax = value: lowercase hex, no leading zeros.
fmt_hex32:
	mov	ecx,28
	xor	edx,edx
.digit:
	mov	r10d,eax
	shr	r10d,cl
	and	r10d,15
	test	edx,edx
	jnz	.emit
	test	r10d,r10d
	jnz	.emit
	test	ecx,ecx
	jnz	.skip
.emit:
	mov	edx,1
	cmp	r10d,10
	jb	@f
	add	r10d,'a' - '0' - 10
@@:
	add	r10d,'0'
	mov	[rdi],r10b
	inc	rdi
.skip:
	sub	ecx,4
	jns	.digit
	ret

; ----------------------------------------------------------- response

http_start_response:
	h_rec
	call	fcgi_active
	test	eax,eax
	jz	@f
	call	fcgi_body_end			; (FastCGI: an empty FCGI_STDIN, once)
@@:
	sess_ptr			; a stream upstream: the request ends
	test	dword [rax+S_FLAGS],SF_UPH2
	jz	@f
	h_rec
	test	dword [r15+H_FLAGS],HX_DUPLEX
	jnz	@f				; (unless its body goes on beside)
	call	h2u_req_end
@@:
	cmp	byte [g_uph3+rbx],0		; an HTTP/3 stream upstream: FIN
	je	@f
	call	h3u_req_end
@@:
	h_rec
	mov	qword [r15+H_UPT0],0
	sess_ptr
	mov	eax,[rax+S_POOL]
	imul	rax,rax,PL_SIZE
	cmp	dword [g_pools+rax+PL_BALANCE],BAL_PEAK_EWMA
	je	.timed
	cmp	dword [g_pools+rax+PL_CCMODE],CC_ADAPTIVE
	jne	@f
.timed:
	rdtsc					; the backend's latency starts now
	shl	rdx,32
	or	rax,rdx
	mov	[r15+H_UPT0],rax
@@:
	mov	dword [r15+H_UPLEN],0
	mov	dword [r15+H_UPOFF],0
	mov	dword [r15+H_STATE],HS_RESP_HEAD
	test	dword [r15+H_FLAGS],HX_DUPLEX	; a body beside it waiting for the
	jz	.resp_clock			; client: its clock stays
	sess_ptr
	cmp	dword [rax+S_PH_KIND],PH_BODY
	je	.resp_clocked
.resp_clock:
	mov	edi,ebx
	mov	esi,PH_RESPONSE
	call	ph_arm
.resp_clocked:
	h_rec
	call	hints_inject
	test	eax,eax
	jnz	http_resp_head
	mov	dword [g_up_first],1		; (its answer's first read: h_recv_up)
	call	ad_resp_room			; (an addon's response phase: room kept for its fields)
	mov	esi,H_UP_CAP
	sub	esi,eax
	mov	ecx,SIDE_UP
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_UP]
	jmp	h_recv

; A response head may be complete in UP. ebx = session.
http_resp_head:
	h_rec
	mov	eax,[r15+H_UPOFF]
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_UP+rax]
	mov	esi,[r15+H_UPLEN]
	sub	esi,eax
	call	http_head_end
	cmp	eax,-1
	je	.bad
	test	eax,eax
	jnz	.parse
	cmp	dword [r15+H_UPLEN],H_UP_CAP
	jae	.bad				; a response head that large: refused
	call	ad_resp_room			; (room for a response phase's fields, while
	mov	esi,H_UP_CAP			; the head leaves it some)
	sub	esi,eax
	sub	esi,[r15+H_UPLEN]
	jg	@f
	mov	esi,H_UP_CAP
	sub	esi,[r15+H_UPLEN]
@@:
	mov	ecx,SIDE_UP
	mov	edi,[r15+H_UPLEN]
	lea	rdi,[rdi+HB_UP]
	add	rdi,[r15+H_BUF]
	jmp	h_recv
.parse:
	push	rax
	mov	ecx,[r15+H_UPOFF]
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_UP+rcx]
	mov	esi,eax
	lea	rdx,[g_hm]
	call	http_parse_response
	pop	rcx
	test	eax,eax
	jnz	.bad
	add	[r15+H_UPOFF],ecx
	lea	r14,[g_hm]
	mov	eax,[r14+HM_STATUS]
	cmp	eax,200
	jae	.final
	; 1xx: 100 Continue was ours already; 101 is an upgrade; others (103
	; Early Hints...) go to the client before the final response, unless
	; it speaks HTTP/1.0
	cmp	eax,101
	je	.switching
	cmp	eax,100
	je	http_resp_head
	test	dword [r15+H_FLAGS],HX_HTTP10
	jnz	http_resp_head
	or	dword [r15+H_FLAGS],HX_INTERIM
	call	http_write_response_head
	pushf
	and	dword [r15+H_FLAGS],not HX_INTERIM
	popf
	jc	http_resp_head			; too large to pass on: dropped
	mov	dword [r15+H_STATE],HS_INTERIM_SEND
	mov	ecx,SIDE_CLIENT
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	esi,[r15+H_OUTLEN]
	jmp	h_send
.switching:
	test	dword [r15+H_FLAGS],HX_UPGRADE
	jz	.bad				; switching protocols nobody asked for
	push	rax
	mov	edi,ebx
	call	ph_disarm
	pop	rax
	h_rec
	lea	r14,[g_hm]
	mov	edi,eax
	xor	esi,esi
	call	http_count
	mov	[r15+H_STATUS],eax
	mov	dword [r15+H_RBODY],BK_NONE
	and	dword [r15+H_FLAGS],not HX_CHUNKOUT
	jmp	.write
.final:
	push	rax
	mov	edi,ebx
	call	ph_disarm
	call	hedge_answer
	mov	eax,[rsp]
	call	fwd_answer
	call	http_latency_sample
	pop	rax
	mov	edi,eax
	call	http_backend_status		; may send the request elsewhere
	h_rec
	push	rax				; a failure, with a stale copy kept for it?
	call	cache_sie_ok
	pop	rax
	jnc	cache_sie_serve
.addons:
	push	rax				; addons with a response phase: theirs to say
	call	addon_resp_stage
	pop	rax
	jnc	.addons_through
	test	r8d,r8d
	jz	.addon_held
	cmp	r8d,1
	jne	.addon_error
	call	h_upclose			; their own answer: the backend's goes
	jmp	addon_respond
.addon_error:
	mov	edi,r8d
	jmp	http_error
.addon_held:
	ret
.addons_through:
	h_rec
	lea	r14,[g_hm]
	mov	edi,eax
	xor	esi,esi
	call	http_count
	and	dword [r15+H_FLAGS],not HX_UPGRADE	; the backend did not switch
	mov	[r15+H_STATUS],eax
	call	alx_resp_head			; (access log: upstream_ms)
	call	adlb_start			; (an addon's log_body: logbody.inc)
	; an error of the backend's, with a page of one's own for it (`errors
	; ... backend`): its status stays, its body goes
	cmp	eax,400
	jb	@f
	test	dword [r15+H_FLAGS],HX_GRPC
	jnz	@f
	mov	ecx,1
	call	errpage_find
	test	rsi,rsi
	jnz	http_error_backend
@@:
	cmp	dword [r14+HM_VERSION],11
	jne	@f
	test	dword [r14+HM_FLAGS],HMF_CLOSE
	jnz	@f
	or	dword [r15+H_FLAGS],HX_UPKEEP
@@:
	; the response body
	mov	dword [r15+H_RCK+CK_TLEN],0	; (no trailers unless it is chunked)
	mov	dword [r15+H_RBODY],BK_NONE
	test	dword [r15+H_FLAGS],HX_HEAD
	jnz	.write
	cmp	eax,204
	je	.write
	cmp	eax,304
	je	.write
	test	dword [r14+HM_FLAGS],HMF_CHUNKED
	jz	@f
	mov	dword [r15+H_RBODY],BK_CHUNKED
	call	h_chunkout
	lea	rdi,[r15+H_RCK]
	xor	eax,eax
	mov	ecx,CK_SIZE
	rep	stosb
	mov	rax,[r15+H_BUF]			; its trailers are kept, to pass on
	add	rax,HB_TRAIL
	mov	[r15+H_RCK+CK_TBUF],rax
	jmp	.write
@@:
	mov	rax,[r14+HM_LENGTH]
	cmp	rax,-1
	je	.close_delimited
	mov	[r15+H_RREMAIN],rax
	mov	dword [r15+H_RBODY],BK_LENGTH
	jmp	.write
.close_delimited:
	and	dword [r15+H_FLAGS],not HX_UPKEEP	; the end is the close
	mov	dword [r15+H_RBODY],BK_CLOSE
	call	h_chunkout			; framed for the client
.write:
	call	cache_head
	call	idem_head
	call	zip_head
	call	gweb_text_head
	call	http_write_response_head
	mov	dword [g_zh],0
	jc	.bad
	or	dword [r15+H_FLAGS],HX_STARTED
	cmp	dword [r15+H_RBODY],BK_LENGTH
	jne	.send_head
	mov	rax,[r15+H_BUF]			; (gRPC-Web text: the pump encodes it)
	cmp	byte [r15+H_GWEB],4
	je	.send_head
	sess_ptr
	test	dword [rax+S_FLAGS],SF_ZIP
	jnz	.zip_whole			; (else http_resp_pump takes it from UP)
	mov	ecx,[r15+H_UPLEN]
	sub	ecx,[r15+H_UPOFF]
	jz	.mem_body
	mov	rax,[r15+H_RREMAIN]
	cmp	rax,rcx
	jae	@f
	mov	ecx,eax
@@:
	mov	eax,H_OUT_CAP
	sub	eax,[r15+H_OUTLEN]
	cmp	ecx,eax
	jbe	@f
	mov	ecx,eax
@@:
	test	ecx,ecx
	jz	.send_head
	mov	rdi,[r15+H_BUF]
	mov	eax,[r15+H_OUTLEN]		; a dword: a qword add would pull H_UPLEN in
	lea	rdi,[rdi+rax+HB_OUT]
	mov	eax,[r15+H_UPOFF]
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+rax+HB_UP]
	call	cache_tee
	add	[r15+H_UPOFF],ecx
	sub	[r15+H_RREMAIN],rcx
	add	[r15+H_OUTLEN],ecx
	rep	movsb
	jmp	.send_head
.mem_body:
	call	fm_head_body			; a file kept in memory: its start with the head
	jnc	.send_head
	mov	dword [r15+H_STATE],HS_RESP_SEND	; (from the worker's scratch)
	mov	ecx,SIDE_CLIENT
	jmp	h_send
.send_head:
	mov	dword [r15+H_STATE],HS_RESP_SEND
	mov	ecx,SIDE_CLIENT
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	esi,[r15+H_OUTLEN]
	jmp	h_send
.bad:
	mov	edi,502
	jmp	http_error
.zip_whole:
	; compressed, and the whole body is here (a module's answer, a short one
	; from a backend): head, body and the last chunk go out in one write, not
	; three (each its own packet)
	test	dword [r15+H_FLAGS],HX_CHUNKOUT
	jz	.send_head			; (a stream frames its own)
	call	pace_route
	jc	.send_head
	mov	ecx,[r15+H_UPLEN]
	sub	ecx,[r15+H_UPOFF]
	mov	rax,[r15+H_RREMAIN]
	test	rax,rax
	jz	.send_head
	cmp	rax,rcx
	ja	.send_head			; more to come
	mov	edx,eax				; room in OUT for it, at its worst (stored
	shr	edx,3				; blocks), with the chunks' lines and the end
	add	edx,eax
	add	edx,128
	add	edx,[r15+H_OUTLEN]
	cmp	edx,H_OUT_CAP
	ja	.send_head
	mov	ecx,eax
	mov	eax,[r15+H_UPOFF]
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_UP+rax]
	call	cache_tee
	add	[r15+H_UPOFF],ecx
	mov	qword [r15+H_RREMAIN],0
	; all of it here: no chunks, its length said in the head once it is known
	and	dword [r15+H_FLAGS],not HX_CHUNKOUT
	mov	eax,[r15+H_OUTLEN]
	mov	[g_zw_start],eax
	call	zmemo_find			; compressed before: what went out then
	jnc	.zip_memo
	push	rax
	push	rsi
	push	rcx
	mov	eax,[r15+H_OUTLEN]
	push	rax
	mov	r8,rsi
	mov	r9d,ecx
	call	zip_feed
	call	.out_append
	call	zip_finish
	call	.out_append
	pop	rax				; where its bytes start in OUT
	mov	edx,[r15+H_OUTLEN]
	sub	edx,eax
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+rax+HB_OUT]
	pop	rcx
	pop	rsi
	pop	rax
	call	zmemo_put
	jmp	.zipped
.zip_memo:
	lea	rdi,[rax+ZM_OUT]
	mov	esi,[rax+ZM_OLEN]
	call	.out_append
.zipped:
	call	.zip_length
	mov	dword [r15+H_RBODY],BK_NONE	; (sent, the exchange is over)
	call	zip_done			; its context back now, not when the send
	jmp	.send_head			; completes (io_uring): the next answer
						; takes it while it is in the cache
; the head written for chunks: its Transfer-Encoding line becomes the
; Content-Length of what was appended since g_zw_start (never longer: what
; follows moves back)
.zip_length:
	mov	r8,[r15+H_BUF]
	lea	r8,[r8+HB_OUT]
	mov	r9d,[g_zw_start]		; the head's end
	xor	ecx,ecx
.zl_find:
	lea	eax,[rcx+28]
	cmp	eax,r9d
	ja	.zl_out				; (not there: as it was)
	cmp	dword [r8+rcx],'Tran'
	jne	.zl_next
	push	rcx
	lea	rdi,[r8+rcx]
	lea	rsi,[.zl_te]
	mov	edx,28
	call	mem_eq
	pop	rcx
	test	eax,eax
	jnz	.zl_found
.zl_next:
	inc	ecx
	jmp	.zl_find
.zl_found:
	push	r8
	push	rcx
	mov	eax,[r15+H_OUTLEN]
	sub	eax,r9d				; the body's length
	push	rax
	lea	rdi,[r8+rcx]
	memit_hot 'Content-Length: '
	pop	rax
	call	fmt_u64
	memit_hot 13,10
	pop	r10
	pop	r8
	lea	rsi,[r8+r10+28]			; what followed the old line
	mov	ecx,[r15+H_OUTLEN]
	sub	ecx,r10d
	sub	ecx,28
	mov	eax,esi
	sub	eax,edi				; how much shorter
	sub	[r15+H_OUTLEN],eax
	rep	movsb
.zl_out:
	ret
.zl_te	db 'Transfer-Encoding: chunked',13,10

; rdi/esi: after what OUT holds
.out_append:
	mov	ecx,esi
	mov	rsi,rdi
	mov	rdi,[r15+H_BUF]
	mov	eax,[r15+H_OUTLEN]
	lea	rdi,[rdi+rax+HB_OUT]
	add	[r15+H_OUTLEN],ecx
	rep	movsb
	ret

bss
	g_zw_start	dd ?		; .zip_whole: where its body starts in OUT
end bss

; OUT = the response head okena sends the client. CF when it does not fit.
http_write_response_head:
	push	rbx
	push	r12
	push	r13
	push	r14
	lea	r12,[g_hm]
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	r13,[r15+H_BUF]
	lea	r13,[r13+HB_OUT+H_OUT_CAP-256]
	memit_hot 'HTTP/1.1 '
	mov	eax,[r12+HM_STATUS]
	status3
	mov	byte [rdi],' '
	inc	rdi
	mov	rsi,[r12+HM_TARGET]		; the reason phrase
	mov	ecx,[r12+HM_TLEN]
	call	copy_rep
	mov	word [rdi],0x0A0D
	add	rdi,2
	xor	ebx,ebx
	mov	dword [g_date_saw],0
.field:
	cmp	ebx,[r12+HM_NHDR]
	jae	.own
	imul	r14,rbx,HF_SIZE
	lea	r14,[r12+HM_HDRS+r14]
	cmp	dword [r14+HF_NLEN],4		; a Date of its own? (else okena's)
	jne	@f
	mov	rax,[r14+HF_NAME]
	mov	eax,[rax]
	or	eax,0x20202020
	cmp	eax,'date'
	jne	@f
	mov	dword [g_date_saw],1
@@:
	test	dword [r14+HF_FLAGS],HFF_HOP
	jz	.e2e
	test	dword [r15+H_FLAGS],HX_UPGRADE	; a 101 keeps its Upgrade field
	jz	.skip
	push	rdi
	mov	rdi,r14
	lea	rsi,[hn_upgrade]
	call	hf_is
	pop	rdi
	jnz	.skip
.e2e:
	cmp	dword [g_zh],0
	je	.not_zipped
	; compressed: its length is unknown, ranges are of something else
	push	rdi
	mov	rdi,r14
	lea	rsi,[hn_content_length]
	call	hf_is
	pop	rdi
	jz	.skip
	push	rdi
	mov	rdi,r14
	lea	rsi,[hn_accept_ranges]
	call	hf_is
	pop	rdi
	jz	.skip
	push	rdi
	mov	rdi,r14
	lea	rsi,[hn_etag]
	call	hf_is
	pop	rdi
	jz	.skip				; (of the bytes it had: these are others)
.not_zipped:
	; the route's response header changes (final heads only)
	test	dword [r15+H_FLAGS],HX_INTERIM
	jnz	.copy
	cors_of_h				; cors here: the backend's say nothing
	jz	.no_cors_fields
	cmp	dword [r14+HF_NLEN],15
	jb	.no_cors_fields
	push	rdi
	mov	rdi,[r14+HF_NAME]
	cstring str_acf, 'access-control-'
	lea	rsi,[str_acf]
	mov	edx,15
	call	mem_eq_nocase
	pop	rdi
	test	eax,eax
	jnz	.skip
.no_cors_fields:
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.copy
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	esi,[g_acts+rax+RA_PFIRST]
	mov	edx,[g_acts+rax+RA_PCOUNT]
	test	edx,edx
	jz	.copy
	push	rdi
	mov	rdi,r14
	call	hdrop_skip
	pop	rdi
	jc	.skip
.copy:
	mov	edx,1				; gRPC-Web's content-type (grpcweb.inc)
	call	gweb_field
	jc	.skip
	mov	eax,[r15+H_ACT]			; response rewrite: Location, Set-Cookie
	test	eax,eax
	jz	.as_is
	dec	eax
	imul	rax,rax,RA_SIZE
	cmp	dword [g_acts+rax+RA_WRN],0
	je	.as_is
	mov	rcx,[rsp+24]			; (the session: pushed rbx)
	call	resp_rewrite_field		; rdi past the line it wrote, or CF
	jnc	.skip
.as_is:
	mov	eax,[r14+HF_NLEN]
	add	eax,[r14+HF_VLEN]
	add	eax,4
	lea	rcx,[rdi+rax]
	cmp	rcx,r13
	ja	.full
	mov	rsi,[r14+HF_NAME]
	mov	ecx,[r14+HF_NLEN]
	call	copy_rep
	mov	word [rdi],': '
	add	rdi,2
	mov	rsi,[r14+HF_VALUE]
	mov	ecx,[r14+HF_VLEN]
	call	copy_rep
	mov	word [rdi],0x0A0D
	add	rdi,2
.skip:
	inc	ebx
	jmp	.field
.own:
	cmp	dword [g_date_saw],0
	jne	@f
	cmp	dword [r12+HM_STATUS],200
	jb	@f
	date_emit
@@:
	cmp	dword [g_zh],0
	je	.own_plain
	cmp	dword [g_zh],2
	je	.own_br
	cmp	dword [g_zh],3
	je	.own_zstd
	memit_hot 'Content-Encoding: gzip',13,10,'Vary: Accept-Encoding',13,10
	jmp	.own_plain
.own_zstd:
	memit_hot 'Content-Encoding: zstd',13,10,'Vary: Accept-Encoding',13,10
	jmp	.own_plain
.own_br:
	memit_hot 'Content-Encoding: br',13,10,'Vary: Accept-Encoding',13,10
.own_plain:
	test	dword [r15+H_FLAGS],HX_INTERIM
	jz	@f
	memit_hot 13,10				; an interim head: no framing of its own
	jmp	.done
@@:
	test	dword [r15+H_FLAGS],HX_UPGRADE
	jz	@f
	mov	eax,[rsp+24]			; a WebSocket that only upgrades is kept too
	call	sticky_emit_for
	memit_hot 'Connection: upgrade',13,10,13,10
	jmp	.done
@@:
	mov	eax,[r15+H_ACT]			; the route's response set and add
	test	eax,eax
	jz	@f
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	esi,[g_acts+rax+RA_PFIRST]
	mov	edx,[g_acts+rax+RA_PCOUNT]
	call	hdrop_emit
	jc	.full
@@:
	test	dword [r15+H_FLAGS],HX_INTERIM
	jnz	@f
	push	rbx
	mov	ebx,[rsp+32]			; (the session: pushed rbx, then this)
	call	rlh_emit			; RateLimit-*
	pop	rbx
	call	cors_emit
	call	split_emit
	call	cache_status_emit
	mov	eax,[rsp+24]			; the session
	call	sticky_emit_for
@@:
	; `http3 on`: HTTP/3 on the same port (RFC 7838), but on HTTP/3 itself
	mov	eax,[rsp+24]			; the session
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	test	dword [rax+S_FLAGS],SF_H3S
	jnz	@f
	mov	ecx,[rax+S_LST]
	imul	rcx,rcx,LS_SIZE
	test	dword [g_listeners+rcx+LS_FLAGS],LSF_H3
	jz	@f
	push	rcx
	memit_hot 'Alt-Svc: h3=":'
	pop	rcx
	mov	eax,[g_listeners+rcx+LS_PORT]
	call	fmt_u64
	memit_hot '"; ma=86400',13,10
@@:
	mov	eax,[r15+H_RBODY]
	test	dword [r15+H_FLAGS],HX_CHUNKOUT
	jz	@f
	memit_hot 'Transfer-Encoding: chunked',13,10
	jmp	.conn
@@:
	mov	rcx,[r15+H_BUF]			; gRPC-Web text: its DATA say how long
	cmp	byte [r15+H_GWEB],4
	je	.conn
	cmp	dword [g_zh],0			; compressed (HTTP/2, 3: not chunked): its
	jne	.conn			; length is not known
	cmp	eax,BK_LENGTH
	je	.length
	; no body: a HEAD response keeps the length it announces
	test	dword [r15+H_FLAGS],HX_HEAD
	jz	.conn
	mov	rax,[r12+HM_LENGTH]
	cmp	rax,-1
	je	.conn
	memit_hot 'Content-Length: '
	mov	rax,[r12+HM_LENGTH]
	call	fmt_u64
	memit_hot 13,10
	jmp	.conn
.length:
	memit_hot 'Content-Length: '
	mov	rax,[r15+H_RREMAIN]
	call	fmt_u64
	memit_hot 13,10
.conn:
	test	dword [r15+H_FLAGS],HX_CLOSE
	jz	@f
	memit_hot 'Connection: close',13,10
@@:
	mov	word [rdi],0x0A0D
	add	rdi,2
.done:
	mov	rax,[r15+H_BUF]
	lea	rax,[rax+HB_OUT]
	sub	rdi,rax
	mov	[r15+H_OUTLEN],edi
	clc
	jmp	.out
.full:
	stc
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; Move the response body to the client. ebx = session.
http_resp_pump:
	h_rec
	mov	eax,[r15+H_RBODY]
	cmp	eax,BK_LENGTH
	je	.length
	cmp	eax,BK_CHUNKED
	je	.chunked
	cmp	eax,BK_CLOSE
	je	.close
	jmp	http_exchange_done
.length:
	cmp	qword [r15+H_RREMAIN],0
	je	.length_done
	mov	ecx,[r15+H_UPLEN]
	sub	ecx,[r15+H_UPOFF]
	jnz	@f
	mov	rax,[r15+H_BUF]
	cmp	byte [r15+H_GWEB],4
	je	.read				; (gRPC-Web text: through the encoder)
	call	pace_route			; (paced: through here, not without copies)
	jc	.read
	call	fm_direct			; a file kept in memory: sent from there
	jnc	.sent_direct
	call	zc_ok				; from a file or the disk cache: without copies?
	jnc	zc_send
	jmp	.read
.sent_direct:
	ret
@@:
	mov	rax,[r15+H_RREMAIN]
	cmp	rax,rcx
	jae	@f
	mov	ecx,eax
@@:
	sub	[r15+H_RREMAIN],rcx
	mov	eax,[r15+H_UPOFF]
	add	[r15+H_UPOFF],ecx
	mov	rdi,[r15+H_BUF]
	lea	rsi,[rdi+HB_UP+rax]
	call	cache_tee
	mov	rdi,rsi
	mov	esi,ecx
	mov	rax,[r15+H_BUF]
	cmp	byte [r15+H_GWEB],4
	jne	@f
	mov	r8,rdi
	mov	r9d,esi
	jmp	.gweb_text
@@:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_ZIP
	jz	.send
	mov	r8,rdi
	mov	r9d,esi
	jmp	.squeeze
.send:
	call	pace_check			; limit_rate: CF, it waits on the wheel
	jc	.paced
	mov	dword [r15+H_STATE],HS_RESP_SEND
	mov	ecx,SIDE_CLIENT
	jmp	h_send
.paced:
	ret
.length_done:
	mov	dword [r15+H_RBODY],BK_NONE
	mov	rax,[r15+H_BUF]
	cmp	byte [r15+H_GWEB],4
	je	http_last_chunk			; (gRPC-Web text: its padding, its end)
	sess_ptr
	test	dword [rax+S_FLAGS],SF_ZIP
	jnz	http_last_chunk
	jmp	http_exchange_done
.read:
	mov	dword [r15+H_UPLEN],0
	mov	dword [r15+H_UPOFF],0
	call	pace_route
	jc	@f				; (paced: not by the relay either)
	call	http_counted_try		; a large plain body: by the L4 relay
	jnc	.counted
@@:
	mov	dword [r15+H_STATE],HS_RESP_READ
	mov	ecx,SIDE_UP
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_UP]
	mov	esi,H_UP_CAP
	jmp	h_recv
.counted:
	ret
.chunked:
	lea	rdi,[r15+H_RCK]
	mov	eax,[r15+H_UPOFF]
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_UP+rax]
	mov	edx,[r15+H_UPLEN]
	sub	edx,eax
	call	chunk_step
	add	[r15+H_UPOFF],ecx
	cmp	eax,CK_DATAOUT
	je	.framed
	cmp	eax,CK_END
	je	.chunk_end
	cmp	eax,CK_MORE
	je	.read
	mov	edi,ebx				; a broken body from the backend
	jmp	session_close
.chunk_end:
	mov	dword [r15+H_RBODY],BK_NONE
	call	cache_commit
	h_rec
	sess_ptr
	test	dword [rax+S_FLAGS],SF_IDEMF
	jz	@f
	call	idem_commit
	h_rec
@@:
	jmp	http_last_chunk
.close:
	; until the backend closes, each piece framed as a chunk
	mov	ecx,[r15+H_UPLEN]
	sub	ecx,[r15+H_UPOFF]
	jz	.read
	mov	eax,[r15+H_UPOFF]
	mov	r8,[r15+H_BUF]
	lea	r8,[r8+HB_UP+rax]
	mov	r9d,ecx
	add	[r15+H_UPOFF],ecx
.framed:
	push	rcx
	mov	rsi,r8
	mov	ecx,r9d
	call	cache_tee
	pop	rcx
	mov	rax,[r15+H_BUF]			; gRPC-Web text: in base64
	cmp	byte [r15+H_GWEB],4
	jne	@f
.gweb_text:
	call	gweb_text_feed
	jnc	.send
	jmp	http_resp_pump
@@:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_ZIP
	jz	.plain
.squeeze:
	call	zip_feed
	test	esi,esi
	jnz	.send
	jmp	http_resp_pump
.plain:
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S or SF_HSTRM
	jz	@f
	mov	rdi,r8				; a stream: the bytes as they are, in DATA
	mov	esi,r9d
	jmp	.send
@@:
	call	http_frame_chunk
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	esi,[r15+H_OUTLEN]
	jmp	.send

; ebx = session, r15 = record: the response goes out chunk-framed, except
; to an HTTP/2 stream (DATA frames carry the length). Keeps everything but
; rax.
h_chunkout:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S or SF_HSTRM
	jnz	@f
	or	dword [r15+H_FLAGS],HX_CHUNKOUT
@@:
	ret

; The final chunk to the client, then the exchange is over.
http_last_chunk:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_ZIP
	jz	.not_zip
	; the rest of it, the last chunk with it: what comes after the send is the end
	h_rec
	call	zip_finish
	mov	dword [r15+H_STATE],HS_RESP_SEND
	mov	ecx,SIDE_CLIENT
	jmp	h_send
.not_zip:
	h_rec
	mov	rax,[r15+H_BUF]			; gRPC-Web: its trailers as its last message
	cmp	byte [r15+H_GWEB],4
	je	gweb_text_end			; (text: base64, and padded)
	cmp	byte [r15+H_GWEB],2
	jne	@f
	cmp	dword [r15+H_RCK+CK_TLEN],0
	jne	gweb_trailers
@@:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S or SF_HSTRM
	jnz	http_exchange_done		; a stream ends with END_STREAM (and its trailers)
	h_rec
	or	dword [r15+H_FLAGS],HX_LASTCHUNK
	mov	dword [r15+H_STATE],HS_RESP_SEND
	mov	ecx,SIDE_CLIENT
	mov	edx,[r15+H_RCK+CK_TLEN]
	test	edx,edx
	jnz	.trailers
	lea	rdi,[str_last_chunk]
	mov	esi,str_last_chunk.len
	jmp	h_send
.trailers:
	; "0\r\n", the backend's trailer lines, "\r\n"
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	dword [rdi],0x000A0D30
	add	rdi,3
	mov	rsi,[r15+H_BUF]
	add	rsi,HB_TRAIL
	mov	ecx,edx
	rep	movsb
	mov	word [rdi],0x0A0D
	add	rdi,2
	mov	rax,[r15+H_BUF]
	lea	rax,[rax+HB_OUT]
	mov	esi,edi
	sub	esi,eax
	mov	rdi,rax
	mov	ecx,SIDE_CLIENT
	jmp	h_send

; ebx = session, r15 = state, its final response head just parsed: the
; time since the request was sent is its server's latency sample.
http_latency_sample:
	mov	rcx,[r15+H_UPT0]
	test	rcx,rcx
	jz	.out
	mov	qword [r15+H_UPT0],0
	rdtsc
	shl	rdx,32
	or	rax,rdx
	sub	rax,rcx
	tsc_us
	mov	rsi,rax
	sess_ptr
	push	rsi
	mov	edi,[rax+S_POOL]		; `concurrency adaptive`: the pool's time
	call	cc_observe
	pop	rsi
	sess_ptr
	mov	edi,[rax+S_SERVER]
	cmp	edi,NIL
	je	.out
	call	sv_ewma_observe
.out:
	ret

; ------------------------------------------------- retries and outliers

; Outlier ejection (per worker, like the connect failures): a server that
; answers its pool's `outlier errors=` 5xx in a row (5; or times out) is
; ejected for `eject=` (10 s), never more than `max_ejected=` of the pool
; (50%); any other answer resets its count.
;
; Retries: a request that is idempotent and has no body goes once more
; to another server when the backend answers 502, 503 or 504 or closes
; before any response byte; a route's `retry N on=` says how many times, and
; on what (RON_*). A budget keeps retries from multiplying a
; failure: per worker, `retry_budget` (a fifth) of the requests plus `min=`
; (10) a second, in tokens of 1/10000 of a retry.
RETRY_COST	:= 10000

bss
	g_sv_5xx	rd MAX_SERVERS
	g_retry_tokens	rd MAX_POOLS		; per pool, 1/10000 of a retry
end bss

; Tick: the budget's floor.
retry_budget_tick:
	xor	ecx,ecx
.pool:
	cmp	ecx,[g_plan_pools]
	jae	.done
	imul	rax,rcx,PL_SIZE
	mov	eax,[g_pools+rax+PL_RBMIN]
	cmp	[g_retry_tokens+rcx*4],eax
	jae	@f
	mov	[g_retry_tokens+rcx*4],eax
@@:
	inc	ecx
	jmp	.pool
.done:
	ret

; edi = server: one more failing answer. Keeps rax, rbx.
server_5xx:
	cmp	edi,NIL
	je	.done
	mov	ecx,[g_sv_pool+rdi*4]
	imul	rcx,rcx,PL_SIZE
	mov	ecx,[g_pools+rcx+PL_OERR]
	test	ecx,ecx
	jz	.done				; (errors=0: answers never eject)
	inc	dword [g_sv_5xx+rdi*4]
	cmp	[g_sv_5xx+rdi*4],ecx
	jb	.done
	mov	dword [g_sv_5xx+rdi*4],0
	mov	ecx,[g_sv_down+rdi*4]
	cmp	ecx,[g_tick]
	ja	.done				; already ejected
	call	eject_share_full		; never more than max_ejected of a pool
	jc	.done
	push	rax
	push	rdi
	call	sv_eject_secs
	add	eax,[g_tick]
	mov	rdi,[rsp]
	mov	[g_sv_down+rdi*4],eax
	call	log_begin
	out_lit 'backend '
	mov	rdi,[rsp]
	call	log_server
	out_lit ' ejected for '
	mov	rdi,[rsp]
	call	sv_eject_secs
	call	out_u64
	out_lit ' s after '
	mov	rdi,[rsp]
	mov	eax,[g_sv_pool+rdi*4]
	imul	rax,rax,PL_SIZE
	mov	eax,[g_pools+rax+PL_OERR]
	call	out_u64
	out_lit ' failing answers in a row'
	call	log_end
	pop	rdi
	pop	rax
.done:
	ret

; edi = server: eax = its pool's `outlier eject=`, seconds. Keeps all but rax.
sv_eject_secs:
	mov	eax,[g_sv_pool+rdi*4]
	imul	rax,rax,PL_SIZE
	mov	eax,[g_pools+rax+PL_OEJECT]
	ret

; ebx = session (its S_POOL), edi = server about to be ejected. CF when
; half of the pool's servers are out already: a bad signal (a broken
; health endpoint, a shared dependency failing) must not empty a pool.
; Runs on the rare ejection only. Keeps rax, rdi.
eject_share_full:
	push	rax
	push	rdi
	sess_ptr
	mov	eax,[rax+S_POOL]
	imul	rax,rax,PL_SIZE
	lea	r8,[g_pools+rax]
	mov	ecx,[r8+PL_FIRST]
	mov	r9d,ecx
	add	r9d,[r8+PL_COUNT]
	xor	edx,edx				; ejected now
	mov	r10d,[g_tick]
@@:
	cmp	ecx,r9d
	jae	@f
	cmp	[g_sv_down+rcx*4],r10d
	jbe	.next
	inc	edx
.next:
	inc	ecx
	jmp	@b
@@:
	inc	edx				; with this one: past max_ejected?
	imul	edx,edx,10000
	mov	eax,[r8+PL_COUNT]
	imul	eax,[r8+PL_OMAX]
	cmp	edx,eax
	pop	rdi
	pop	rax
	ja	.full
	clc
	ret
.full:
	stc
	ret

; ebx = session, edi = status of the backend's final answer. Keeps rax.
; Does not return when the request goes to another server.
http_backend_status:
	push	rax
	sess_ptr
	mov	ecx,[rax+S_SERVER]
	cmp	edi,500
	jae	.failing
	cmp	ecx,NIL
	je	.done
	mov	dword [g_sv_5xx+rcx*4],0
.done:
	pop	rax
	ret
.failing:
	push	rdi
	mov	edi,ecx
	call	server_5xx
	pop	rdi
	mov	esi,edi
	call	http_may_retry
	jnc	.done
	add	rsp,16				; rax, and we do not return
	jmp	http_retry_other

; ebx = session: the backend closed before answering. Returns when the
; request may not go elsewhere.
http_gateway_failed:
	sess_ptr
	mov	edi,[rax+S_SERVER]
	call	server_5xx
	xor	esi,esi				; (reset)
	call	http_may_retry
	jnc	.no
	add	rsp,8
	jmp	http_retry_other
.no:
	ret

; ebx = session, esi = why: 0 the backend closed, 1 no answer in time, else
; its status. CF when its request may be sent once more (and the budget is
; charged): the route's `retry` allows it.
http_may_retry:
	h_rec
	mov	eax,[r15+H_FLAGS]
	and	eax,HX_NOBODY or HX_IDEMPOTENT or HX_STARTED or HX_UPGRADE
	cmp	eax,HX_NOBODY or HX_IDEMPOTENT
	jne	.no
	mov	ecx,1				; the default: once, RON_DEFAULT
	mov	edx,RON_DEFAULT
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.policy
	dec	eax
	imul	rax,rax,RA_SIZE
	cmp	dword [g_acts+rax+RA_RTRY],0
	je	.policy
	mov	ecx,[g_acts+rax+RA_RTRY]
	dec	ecx
	mov	edx,[g_acts+rax+RA_RON]
.policy:
	cmp	[r15+H_RETRIES],ecx
	jae	.no
	mov	eax,[r15+H_ACT]			; `timeout total=`: no retry starts past it
	test	eax,eax
	jz	@f
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_TOTAL]
	test	eax,eax
	jz	@f
	push	rcx
	mov	ecx,dword [g_now_ms]
	sub	ecx,[r15+H_TSENT]
	cmp	ecx,eax
	pop	rcx
	jae	.no
@@:
	mov	eax,RON_RESET
	test	esi,esi
	jz	.why
	mov	eax,RON_TIMEOUT
	cmp	esi,1
	je	.why
	cmp	esi,500
	jb	.no
	cmp	esi,599
	ja	.no
	mov	eax,RON_5XX
	test	edx,eax
	jnz	.why
	mov	eax,RON_500
	cmp	esi,500
	je	.why
	mov	eax,RON_502
	cmp	esi,502
	je	.why
	mov	eax,RON_503
	cmp	esi,503
	je	.why
	mov	eax,RON_504
	cmp	esi,504
	jne	.no
.why:
	test	edx,eax
	jz	.no
	sess_ptr
	mov	eax,[rax+S_POOL]
	cmp	dword [g_retry_tokens+rax*4],RETRY_COST
	jb	.no
	sub	dword [g_retry_tokens+rax*4],RETRY_COST
	stc
	ret
.no:
	clc
	ret

; ebx = session: send the request (its head is still in OUT) to another
; server, on a new or pooled connection.
http_retry_other:
	h_rec
	inc	dword [r15+H_RETRIES]
	or	dword [r15+H_FLAGS],HX_RETRIED or HX_AVOID
	and	dword [r15+H_FLAGS],not (HX_REUSED or HX_UPKEEP)
	sess_ptr
	mov	eax,[rax+S_LST]
	inc	qword [g_st_l_retries+rax*8]
	call	h_upclose
	h_rec
	mov	dword [r15+H_STATE],HS_CONNECT
	jmp	h_connect

; ---------------------------------------------------- trusted proxies

; ebx = session, r15 = record, g_hm = the request. H_CLIENT/H_CKIND =
; the client: the peer, unless the peer is a trusted proxy; then the
; rightmost address of X-Forwarded-For that is not trusted (the hop a
; trusted proxy saw), or the leftmost when all are. An entry that is not
; an address stops the walk at the last trusted hop. Sets HX_TRUSTED.
http_client_resolve:
	push	rbx
	push	r12
	push	r13
	push	r14
	call	peer_ptr
	lea	rdi,[r15+H_CLIENT]
	lea	rsi,[rax+P_PEER]
	call	peer_normalize
	mov	[r15+H_CKIND],eax
	sess_ptr
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	lea	r14,[g_listeners+rax]
	cmp	dword [r14+LS_TCOUNT],0
	je	.done
	lea	rsi,[r15+H_CLIENT]
	mov	edx,[r15+H_CKIND]
	call	trust_match
	jnc	.done
	or	dword [r15+H_FLAGS],HX_TRUSTED
	lea	r12,[g_hm]
	mov	ebx,[r12+HM_NHDR]
.header:
	dec	ebx
	js	.done
	imul	rdi,rbx,HF_SIZE
	lea	rdi,[r12+HM_HDRS+rdi]
	lea	rsi,[hn_x_forwarded_for]
	call	hf_is
	jnz	.header
	imul	rax,rbx,HF_SIZE
	lea	rax,[r12+HM_HDRS+rax]
	mov	r13,[rax+HF_VALUE]
	mov	ecx,[rax+HF_VLEN]		; entries end here, right to left
.entry:
	test	ecx,ecx
	jz	.header
	mov	edx,ecx				; end
@@:
	dec	ecx
	js	.first
	cmp	byte [r13+rcx],','
	jne	@b
	jmp	.found
.first:
	mov	rcx,-1				; the entry starts at 0 (64-bit: rcx indexes)
.found:
	; entry = [ecx+1, edx)
	push	rcx
	lea	rdi,[r13+rcx+1]
	mov	esi,edx
	sub	esi,ecx
	dec	esi
	sub	rsp,16
	mov	rdx,rsp
	call	parse_xff_ip			; eax = 4 or 6, CF when not an address
	jc	.not_address
	mov	[r15+H_CKIND],eax
	mov	rcx,[rsp]
	mov	[r15+H_CLIENT],rcx
	mov	rcx,[rsp+8]
	mov	[r15+H_CLIENT+8],rcx
	add	rsp,16
	lea	rsi,[r15+H_CLIENT]
	mov	edx,eax
	call	trust_match
	pop	rcx
	jnc	.done				; not trusted: this is the client
	cmp	ecx,-1
	je	.header
	jmp	.entry
.not_address:
	add	rsp,24
.done:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; r14 = listener, rsi = 16 address bytes, edx = 4 or 6. CF when the
; address is in one of the listener's trusted_proxies ranges. Keeps
; rbx and r12-r15.
trust_match:
	mov	r8d,[r14+LS_TFIRST]
	mov	r9d,r8d
	add	r9d,[r14+LS_TCOUNT]
; the same over ranges [r8d, r9d) of g_trust
trust_match_range:
.range:
	cmp	r8d,r9d
	jae	.no
	imul	r10,r8,TR_SIZE
	lea	r10,[g_trust+r10]
	inc	r8d
	cmp	[r10+TR_KIND],edx
	jne	.range
	mov	ecx,[r10+TR_BITS]
	xor	r11d,r11d			; byte index
.byte:
	cmp	ecx,8
	jb	.partial
	mov	al,[rsi+r11]
	cmp	al,[r10+TR_IP+r11]
	jne	.range
	inc	r11d
	sub	ecx,8
	jmp	.byte
.partial:
	test	ecx,ecx
	jz	.yes
	movzx	eax,byte [rsi+r11]
	xor	al,[r10+TR_IP+r11]
	neg	ecx
	add	ecx,8
	shr	eax,cl				; only the top (prefix) bits may differ: none
	test	eax,eax
	jnz	.range
.yes:
	stc
	ret
.no:
	clc
	ret

; rdi/esi = an X-Forwarded-For entry ("1.2.3.4", " 2001:db8::1",
; "1.2.3.4:5678", "[2001:db8::1]:443"), rdx = 16-byte output. eax = 4
; or 6, CF when it is not an address.
parse_xff_ip:
	push	rbx
	push	r12
	mov	r12,rdx
	xor	eax,eax
	mov	[r12],rax
	mov	[r12+8],rax
	; trim
@@:
	test	esi,esi
	jz	.bad
	cmp	byte [rdi],' '
	je	.lead
	cmp	byte [rdi],9
	jne	@f
.lead:
	inc	rdi
	dec	esi
	jmp	@b
@@:
	cmp	byte [rdi+rsi-1],' '
	je	.trail
	cmp	byte [rdi+rsi-1],9
	jne	@f
.trail:
	dec	esi
	jmp	@b
@@:
	cmp	byte [rdi],'['
	jne	.colons
	inc	rdi				; [v6] or [v6]:port
	dec	esi
	xor	ecx,ecx
@@:
	cmp	ecx,esi
	jae	.bad
	cmp	byte [rdi+rcx],']'
	je	@f
	inc	ecx
	jmp	@b
@@:
	mov	esi,ecx
	jmp	.v6
.colons:
	xor	ecx,ecx
	xor	ebx,ebx				; ':' count
	xor	edx,edx				; position of the last one
@@:
	cmp	ecx,esi
	jae	@f
	cmp	byte [rdi+rcx],':'
	jne	.nc
	inc	ebx
	mov	edx,ecx
.nc:
	inc	ecx
	jmp	@b
@@:
	test	ebx,ebx
	jz	.v4
	cmp	ebx,1
	jne	.v6
	mov	esi,edx				; a.b.c.d:port
.v4:
	call	parse_ipv4_text
	jc	.bad
	mov	[r12],eax
	mov	eax,4
	jmp	.ok
.v6:
	mov	rdx,r12
	call	parse_ipv6_text
	jc	.bad
	; ::ffff:a.b.c.d is an IPv4 client
	cmp	qword [r12],0
	jne	.six
	cmp	dword [r12+8],0xFFFF0000
	jne	.six
	mov	eax,[r12+12]
	mov	[r12],eax
	xor	eax,eax
	mov	[r12+4],eax
	mov	[r12+8],rax
	mov	eax,4
	jmp	.ok
.six:
	mov	eax,6
.ok:
	clc
	jmp	.out
.bad:
	stc
.out:
	pop	r12
	pop	rbx
	ret

; ------------------------------------------------------------ metrics

; edi = status, esi = 0 when the backend's, 5 when okena's own. ebx =
; session. Keeps everything but rcx, rdx.
http_count:
	push	rax
	sess_ptr
	test	dword [rax+S_FLAGS],SF_MIR	; (a copy answers nobody)
	pop	rax
	jz	.counted
	ret
.counted:
	call	ban_note			; (`ban`: its count, ban.inc)
	push	rax
	push	rdx
	mov	ecx,ebx
	shl	rcx,S_SHIFT
	add	rcx,[g_sess_base]
	mov	edx,[rcx+S_FLAGS]
	mov	ecx,[rcx+S_LST]
	jmp	http_count_ls.in

; edi = status, esi = 0 or 5 (as http_count), ecx = listener, edx = the
; session flags that name its protocol (SF_H2S, SF_H3S, SF_CACHED): the same
; counters, for an answer with no session of its own (h2d.inc). Keeps
; everything but rcx, rdx.
http_count_ls:
	push	rax
	push	rdx
.in:
	mov	eax,edi				; / 100 as (x 41) >> 12: exact below 1099,
	imul	rax,rax,41			; and above it past 4 either way
	shr	rax,12
	dec	eax				; 1xx -> 0 ... 5xx -> 4
	cmp	eax,4
	jbe	@f
	mov	eax,4
@@:
	add	eax,esi
	push	rcx
	imul	ecx,ecx,10
	add	eax,ecx
	inc	qword [g_st_l_http+rax*8]
	pop	rcx				; the listener
	; its protocol: an HTTP/2 stream, an HTTP/3 one, or HTTP/1
	lea	eax,[rcx*2+rcx]
	test	edx,SF_H2S
	jz	@f
	inc	eax
@@:
	test	edx,SF_H3S
	jz	@f
	add	eax,2
@@:
	inc	qword [g_st_l_proto+rax*8]
	test	edx,SF_CACHED
	jz	@f
	inc	qword [g_st_l_cache+rcx*8]
@@:
	; statuses that say something of their own
	cmp	edi,101
	jne	@f
	inc	qword [g_st_l_ws+rcx*8]
@@:
	lea	eax,[rcx*4]
	cmp	edi,401
	je	.code
	inc	eax
	cmp	edi,403
	je	.code
	inc	eax
	cmp	edi,404
	je	.code
	inc	eax
	cmp	edi,429
	jne	.codes_done
.code:
	inc	qword [g_st_l_codes+rax*8]
.codes_done:
	pop	rdx
	pop	rax
	ret

; --------------------------------------------------------- route actions

; rdi = field (HF_*), esi/edx = first and count of header changes. CF
; when the field is not to be copied: a drop names it (or a prefix of
; it), or a set replaces it. Keeps rbx, r12-r15.
hdrop_skip:
	test	edx,edx
	jz	.keep
	imul	r8,rsi,HD_SIZE
	lea	r8,[g_hdrops+r8]
	mov	r9d,edx
.op:
	cmp	dword [r8+HD_KIND],HOP_ADD
	je	.next				; add keeps what the message had
	mov	ecx,[r8+HD_NLEN]
	mov	eax,[rdi+HF_NLEN]
	cmp	dword [r8+HD_PREFIX],0
	jne	.prefix
	cmp	eax,ecx
	jne	.next
	jmp	.compare
.prefix:
	cmp	eax,ecx
	jb	.next
.compare:
	push	rdi
	push	r8
	push	r9
	mov	edx,ecx
	mov	rsi,[rdi+HF_NAME]
	mov	rdi,[r8+HD_NAME]
	call	mem_eq_nocase
	pop	r9
	pop	r8
	pop	rdi
	test	eax,eax
	jnz	.drop
.next:
	add	r8,HD_SIZE
	dec	r9d
	jnz	.op
.keep:
	clc
	ret
.drop:
	stc
	ret

; rdi = output, esi/edx = first and count of header changes, r13 = the
; limit. Writes the set and add ones; CF when they do not fit. Keeps
; rbx, r12-r15.
hdrop_emit:
	test	edx,edx
	jz	.done
	imul	r8,rsi,HD_SIZE
	lea	r8,[g_hdrops+r8]
	mov	r9d,edx
.op:
	cmp	dword [r8+HD_KIND],HOP_DROP
	je	.next
	mov	eax,[r8+HD_NLEN]		; (with variables: the value's room is
	cmp	dword [r8+HD_VARS],0		; hvar_expand's to check)
	jne	@f
	add	eax,[r8+HD_VLEN]
@@:
	lea	rax,[rdi+rax+4]
	cmp	rax,r13
	ja	.full
	mov	rsi,[r8+HD_NAME]
	mov	ecx,[r8+HD_NLEN]
	rep	movsb
	mov	word [rdi],': '
	add	rdi,2
	mov	rsi,[r8+HD_VAL]
	mov	ecx,[r8+HD_VLEN]
	cmp	dword [r8+HD_VARS],0
	jne	.vars
	rep	movsb
	jmp	.eol
.vars:
	mov	edx,[r8+HD_RESP]
	call	hvar_expand
	jc	.full
.eol:
	mov	word [rdi],0x0A0D
	add	rdi,2
.next:
	add	r8,HD_SIZE
	dec	r9d
	jnz	.op
.done:
	clc
	ret
.full:
	stc
	ret

; rdi = output, rsi/ecx = the request's target (origin form). When the
; route rewrites and the path starts with its prefix: TO is written with
; {*} = the rest of the (normalized) path, then the request's query; CF
; clear. Otherwise CF set and nothing is written. Keeps rsi, rcx when it
; does not apply; r12-r15, rbx always.
http_rewrite_target:
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.no
	dec	eax
	imul	rax,rax,RA_SIZE
	lea	r8,[g_acts+rax]
	mov	r9,[r8+RA_WFROM]
	test	r9,r9
	jz	.no
	cmp	dword [r8+RA_WRX],0
	jne	.regex
	mov	edx,[r8+RA_WFLEN]
	cmp	[g_npath_len],edx
	jb	.no
	push	rsi
	push	rcx
	push	rdi
	lea	rdi,[g_npath]
	mov	rsi,r9
	mov	ecx,edx
	repe	cmpsb
	pop	rdi
	pop	rcx
	pop	rsi
	jne	.no
	; the query: from the first '?' of the original target
	mov	r10,rsi
	mov	r11d,ecx
@@:
	test	r11d,r11d
	jz	@f
	cmp	byte [r10],'?'
	je	@f
	inc	r10
	dec	r11d
	jmp	@b
@@:
	; TO, with {*} = the normalized path after the prefix
	mov	rsi,[r8+RA_WTO]
	mov	ecx,[r8+RA_WTLEN]
.to:
	test	ecx,ecx
	jz	.query
	mov	al,[rsi]
	cmp	al,'{'
	jne	.byte
	cmp	ecx,3
	jb	.byte
	cmp	word [rsi+1],'*}'
	jne	.byte
	push	rsi
	push	rcx
	mov	ecx,[g_npath_len]
	sub	ecx,edx
	lea	rsi,[g_npath+rdx]
	rep	movsb
	pop	rcx
	pop	rsi
	add	rsi,3
	sub	ecx,3
	jmp	.to
.byte:
	mov	[rdi],al
	inc	rdi
	inc	rsi
	dec	ecx
	jmp	.to
.query:
	mov	rsi,r10
	mov	ecx,r11d
	rep	movsb
	clc
	ret
.no:
	stc
	ret
.regex:
	; ~REGEX -> TO: TO, with $1-$9 the groups of its match (of the normalized
	; path), then the request's query; no match, no rewrite
	push	rsi
	push	rcx
	push	rdi
	push	r8
	mov	eax,[r8+RA_WRX]
	dec	eax
	lea	rsi,[g_npath]
	mov	ecx,[g_npath_len]
	call	rx_match
	pop	r8
	pop	rdi
	pop	rcx
	pop	rsi
	test	eax,eax
	jz	.no
	mov	r10,rsi				; the query: from the first '?'
	mov	r11d,ecx
@@:
	test	r11d,r11d
	jz	@f
	cmp	byte [r10],'?'
	je	@f
	inc	r10
	dec	r11d
	jmp	@b
@@:
	lea	r9,[rdi+8192]			; (a bound on what the groups make it)
	mov	rsi,[r8+RA_WTO]
	mov	ecx,[r8+RA_WTLEN]
.rx_to:
	test	ecx,ecx
	jz	.query
	mov	al,[rsi]
	cmp	al,'$'
	jne	.rx_byte
	cmp	ecx,2
	jb	.rx_byte
	movzx	edx,byte [rsi+2-1]
	sub	edx,'1'
	cmp	edx,8
	ja	.rx_byte
	push	rsi
	push	rcx
	inc	edx				; the group
	mov	eax,[g_rx_cap+rdx*8]		; its start, its end
	mov	ecx,[g_rx_cap+rdx*8+4]
	cmp	eax,-1
	je	.rx_none
	sub	ecx,eax
	jbe	.rx_none
	lea	rsi,[g_npath+rax]
	lea	rax,[rdi+rcx]
	cmp	rax,r9
	ja	.rx_long
	rep	movsb
.rx_none:
	pop	rcx
	pop	rsi
	add	rsi,2
	sub	ecx,2
	jmp	.rx_to
.rx_byte:
	cmp	rdi,r9
	jae	.no
	mov	[rdi],al
	inc	rdi
	inc	rsi
	dec	ecx
	jmp	.rx_to
.rx_long:
	pop	rcx
	pop	rsi
	stc
	ret

; A route that redirects: okena answers it, the connection goes on (or
; closes when the request has a body okena would have to read away).
; ebx = session, r15 = state, rcx = the matched route entry, rdx = its
; action's offset in g_acts, g_hm = the request.
http_redirect:
	push	r12
	push	r13
	lea	r12,[g_acts+rdx]
	mov	r13,rcx
	or	dword [r15+H_FLAGS],HX_SELF or HX_STARTED
	test	dword [r15+H_FLAGS],HX_NOBODY
	jnz	@f
	or	dword [r15+H_FLAGS],HX_CLOSE	; its body is not read: close after
@@:
	cmp	dword [r15+H_RIDLEN],0
	jne	@f
	call	rid_new
@@:
	mov	eax,[r12+RA_CODE]
	mov	[r15+H_STATUS],eax
	mov	edi,eax
	mov	esi,5
	call	http_count
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	eax,[r12+RA_CODE]
	call	status_line
	cmp	dword [r12+RA_TLEN],0
	je	.headers_crlf			; `respond`: no target
	memit_hot 'Location: '
	; the target, {*} = the rest of the path after the route's prefix, {host}
	; the request's host name
	mov	rsi,[r12+RA_TGT]
	mov	ecx,[r12+RA_TLEN]
	xor	r8d,r8d				; '?' in the target
.tgt:
	test	ecx,ecx
	jz	.query
	mov	al,[rsi]
	cmp	al,'?'
	jne	@f
	inc	r8d
@@:
	cmp	al,'{'
	jne	.tgt_byte
	cmp	ecx,6
	jb	@f
	cmp	dword [rsi+1],'host'
	jne	.not_host
	cmp	byte [rsi+5],'}'
	jne	.not_host
	call	.host
	add	rsi,6
	sub	ecx,6
	jmp	.tgt
.not_host:
	cmp	dword [rsi+1],'path'		; {path}: the whole (normalized) path
	jne	@f
	cmp	byte [rsi+5],'}'
	jne	@f
	push	rsi
	push	rcx
	lea	rsi,[g_npath]
	mov	ecx,[g_npath_len]
	rep	movsb
	pop	rcx
	pop	rsi
	add	rsi,6
	sub	ecx,6
	jmp	.tgt
@@:
	cmp	ecx,3
	jb	.tgt_byte
	cmp	word [rsi+1],'*}'
	jne	.tgt_byte
	push	rsi
	push	rcx
	cmp	dword [r13+RT_PREFIX],1
	jne	.rest_done			; an exact route has no rest (nor a regex's)
	mov	ecx,[g_npath_len]
	sub	ecx,[r13+RT_PLEN]
	jbe	.rest_done
	mov	eax,[r13+RT_PLEN]
	lea	rsi,[g_npath+rax]
	rep	movsb
.rest_done:
	pop	rcx
	pop	rsi
	add	rsi,3
	sub	ecx,3
	jmp	.tgt
.tgt_byte:
	mov	[rdi],al
	inc	rdi
	inc	rsi
	dec	ecx
	jmp	.tgt
.query:
	; the request's query goes along, unless the target has its own
	test	r8d,r8d
	jnz	.headers
	lea	rax,[g_hm]
	mov	rsi,[rax+HM_TARGET]
	mov	ecx,[rax+HM_TLEN]
.find_q:
	test	ecx,ecx
	jz	.headers
	cmp	byte [rsi],'?'
	je	.copy_q
	inc	rsi
	dec	ecx
	jmp	.find_q
.copy_q:
	rep	movsb
.headers:
	memit_hot 13,10
.headers_crlf:
	mov	eax,[r15+H_ACT]			; the route's response set and add (HSTS on a
	test	eax,eax				; redirect too)
	jz	@f
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	esi,[g_acts+rax+RA_PFIRST]
	mov	edx,[g_acts+rax+RA_PCOUNT]
	push	r13
	mov	r13,[r15+H_BUF]			; (room kept for a respond body)
	lea	r13,[r13+HB_OUT+H_OUT_CAP-RESPOND_INLINE-512]
	call	hdrop_emit
	pop	r13
@@:
	call	cors_emit
	call	pow_emit			; (challenge: its cookie)
	cmp	dword [r12+RA_RBLEN],0
	je	.no_body
	memit_hot 'Content-Type: '		; `respond CODE BODY [type=]`
	mov	ecx,[r12+RA_RTLEN]
	test	ecx,ecx
	jz	@f
	mov	rsi,[r12+RA_RTYPE]
	call	copy_small
	jmp	.typed
@@:
	memit_hot 'text/plain; charset=utf-8'
.typed:
	memit_hot 13,10,'Content-Length: '
	mov	eax,[r12+RA_RBLEN]
	call	fmt_u64
	memit_hot 13,10,'X-Request-Id: '
	jmp	.rid
.no_body:
	cmp	dword [r12+RA_CODE],204
	je	@f				; (a 204 has no Content-Length: RFC 9110 8.6)
	memit_hot 'Content-Length: 0',13,10
@@:
	memit_hot 'X-Request-Id: '
.rid:
	lea	rsi,[r15+H_RID]
	mov	ecx,[r15+H_RIDLEN]
	call	copy_small
	memit_hot 13,10
	test	dword [r15+H_FLAGS],HX_CLOSE
	jz	@f
	memit_hot 'Connection: close',13,10
@@:
	memit_hot 13,10
	mov	edx,HS_SELF_SEND
	test	dword [r15+H_FLAGS],HX_HEAD
	jnz	@f				; (HEAD: its length, no body)
	mov	ecx,[r12+RA_RBLEN]
	mov	rsi,[r12+RA_RBODY]
	cmp	ecx,RESPOND_INLINE
	ja	.tail
	call	copy_small
@@:
.sendit:
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_OUT]
	sub	rdi,rsi
	mov	[r15+H_STATE],edx
	mov	ecx,SIDE_CLIENT
	xchg	rsi,rdi				; rdi = OUT, esi = its length
	pop	r13
	pop	r12
	jmp	h_send
.tail:
	; a large body: sent from the plan, after the head
	mov	rax,[r15+H_BUF]
	mov	[rax+HB_TAIL],rsi
	mov	[rax+HB_TAIL+8],ecx
	mov	dword [rax+HB_TAIL+12],HS_SELF_SEND
	mov	edx,HS_SELF_TAIL
	jmp	.sendit
; rdi = out: the Host's name, without its port; only what a name or an
; address is made of ([v6] kept whole)
.host:
	push	rsi
	push	rcx
	mov	eax,[g_hm+HM_HOST]
	cmp	eax,-1
	je	.host_done
	imul	rax,rax,HF_SIZE
	lea	rax,[g_hm+HM_HDRS+rax]
	mov	rsi,[rax+HF_VALUE]
	mov	ecx,[rax+HF_VLEN]
	xor	edx,edx				; in brackets
.host_char:
	test	ecx,ecx
	jz	.host_done
	movzx	eax,byte [rsi]
	cmp	al,'['
	jne	@f
	mov	edx,1
	jmp	.host_put
@@:
	cmp	al,']'
	jne	@f
	xor	edx,edx
	jmp	.host_put
@@:
	cmp	al,':'
	jne	@f
	test	edx,edx
	jz	.host_done			; its port
	jmp	.host_put
@@:
	cmp	al,'-'
	je	.host_put
	cmp	al,'.'
	je	.host_put
	mov	r9d,eax
	sub	r9d,'0'
	cmp	r9d,9
	jbe	.host_put
	mov	r9d,eax
	or	r9d,0x20
	sub	r9d,'a'
	cmp	r9d,25
	ja	.host_done			; not of a name: it ends there
.host_put:
	mov	[rdi],al
	inc	rdi
	inc	rsi
	dec	ecx
	jmp	.host_char
.host_done:
	pop	rcx
	pop	rsi
	ret

; ------------------------------------------------------ phase timeouts

; Two clocks besides the idle one, per listener, each a FIFO list (all
; its sessions share one limit, so the oldest is always at the head and
; a tick looks only at what expires):
;   PH_HEAD      a request head must arrive whole within `header`
;                (slowloris); 408, or a silent close when nothing came;
;   PH_RESPONSE  the backend must start its response within `response`
;                once the request is sent; 504.
; While a session waits on its backend it is not idle (idle_expire).

PH_HEAD		:= 1
PH_RESPONSE	:= 2
PH_TRIM		:= 3		; idle keep-alive: give the record's buffers back
PH_BODY		:= 4		; the request body must keep coming: `body_idle`
PH_KINDS	:= 4
TRIM_SECS	:= 2

PH_CLASSES	:= MAX_LISTENERS * PH_KINDS	; then a route's `timeout try=` lists, by class

bss
	g_ph_head	rd PH_CLASSES + MAX_TRYC
	g_ph_tail	rd PH_CLASSES + MAX_TRYC
end bss

; edi = session, esi = S_PH_KIND (PH_* | class << 8): ecx = its list. Keeps
; all but rcx.
ph_list:
	mov	ecx,esi
	shr	ecx,8
	jz	@f
	add	ecx,PH_CLASSES - 1		; a route's try= class
	ret
@@:
	push	rax
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	ecx,[rax+S_LST]
	lea	ecx,[rcx*4+rsi-1]
	pop	rax
	ret

; edi = session, esi = PH_*: start that clock now. The response clock of a
; request whose route says `timeout try=` is on its class's list.
ph_arm:
	cmp	esi,PH_RESPONSE
	jne	.kind
	mov	eax,edi
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	cmp	dword [rax+H_RETRIES],0
	jne	@f
	mov	ecx,dword [g_now_ms]		; (first sent: `timeout total=` counts from here)
	mov	[rax+H_TSENT],ecx
@@:
	mov	ecx,[rax+H_ACT]
	test	ecx,ecx
	jz	.kind
	dec	ecx
	imul	rcx,rcx,RA_SIZE
	mov	ecx,[g_acts+rcx+RA_TRYC]
	shl	ecx,8
	or	esi,ecx
.kind:
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	[rax+S_PH_KIND],esi
	mov	ecx,dword [g_now_ms]
	mov	[rax+S_PH_AT],ecx
	call	ph_list
	; still on that list (a clock stopped by ph_rest, or running): it stays
	; where it is, its start moved on; one that is not the newest there is
	; marked, and the expiry sends it to the end when it comes to it
	mov	edx,[g_ph_in+rdi*4]
	test	edx,edx
	jz	ph_link
	and	edx,not PH_IN_LATE
	dec	edx
	cmp	edx,ecx
	jne	.other
	cmp	dword [rax+S_PH_NEXT],NIL
	je	.in_place
	or	dword [g_ph_in+rdi*4],PH_IN_LATE
.in_place:
	ret
.other:
	push	rcx
	push	rsi
	push	rdi
	call	ph_unlink
	pop	rdi
	pop	rsi
	pop	rcx
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
; session edi (rax its record) onto list ecx, as its newest
ph_link:
	lea	edx,[rcx+1]
	mov	[g_ph_in+rdi*4],edx
	mov	edx,[g_ph_tail+rcx*4]
	mov	[rax+S_PH_PREV],edx
	mov	dword [rax+S_PH_NEXT],NIL
	mov	[g_ph_tail+rcx*4],edi
	cmp	edx,NIL
	je	.first
	shl	rdx,S_SHIFT
	add	rdx,[g_sess_base]
	mov	[rdx+S_PH_NEXT],edi
	ret
.first:
	; the list was empty: this one is its oldest. A clock that is not whole
	; seconds wakes the loop when it runs out (the others wait for a tick).
	mov	[g_ph_head+rcx*4],edi
	push	rax				; (the session, as ph_arm leaves it)
	call	ph_list_ms
	push	rax				; (whole seconds? ms mod 1000, by the
	mov	edx,eax				; exact 32-bit reciprocal: no divide)
	imul	rdx,rdx,0x10624DD3
	shr	rdx,38
	imul	edx,edx,1000
	neg	edx
	add	edx,eax
	pop	rax
	test	edx,edx
	jz	.whole
	mov	rdx,[g_now_ms]
	add	rdx,rax
	inc	rdx				; (never early)
	mov	rax,[g_ph_due]
	test	rax,rax
	jz	@f
	cmp	rdx,rax
	jae	.whole
@@:
	mov	[g_ph_due],rdx
.whole:
	pop	rax
	ret

; ecx = a phase list: eax = its clock, ms. Keeps all but rax.
ph_list_ms:
	cmp	ecx,PH_CLASSES
	jb	@f
	mov	eax,[g_try_ms+rcx*4-PH_CLASSES*4]
	ret
@@:
	push	rcx
	push	rdx
	mov	eax,ecx
	shr	eax,2				; the listener
	and	ecx,3				; PH_* - 1
	imul	rax,rax,LS_SIZE
	cmp	ecx,PH_HEAD - 1
	jne	@f
	mov	eax,[g_listeners+rax+LS_TMS_HEADER]
	jmp	.got
@@:
	cmp	ecx,PH_RESPONSE - 1
	jne	@f
	mov	eax,[g_listeners+rax+LS_TMS_RESPONSE]
	jmp	.got
@@:
	cmp	ecx,PH_BODY - 1
	jne	@f
	mov	eax,[g_listeners+rax+LS_TMS_BODY]
	jmp	.got
@@:
	mov	eax,TRIM_SECS * 1000
.got:
	pop	rdx
	pop	rcx
	ret

bss
	align 8
end bss
hot
	align 8
	g_ph_due	dq ?			; g_now_ms a clock that is not whole seconds runs out, 0 none
end hot
bss
end bss

; Every turn of the loop (both engines): clocks of a fraction of a second
; that ran out. Keeps rbx, r12-r15.
ph_fine:
	mov	rax,[g_ph_due]
	test	rax,rax
	jz	.none
	cmp	rax,[g_now_ms]
	ja	.none
	jmp	ph_expire
.none:
	ret

; edi = session: its clock stopped, and off its list (a session closing or
; becoming something else). Keeps rdi.
ph_disarm:
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	dword [rax+S_PH_KIND],0
; (the same, rax = its record)
ph_unlink:
	mov	ecx,[g_ph_in+rdi*4]
	test	ecx,ecx
	jz	.none
	mov	dword [g_ph_in+rdi*4],0
	and	ecx,not PH_IN_LATE
	dec	ecx
	mov	edx,[rax+S_PH_PREV]
	mov	r8d,[rax+S_PH_NEXT]
	cmp	edx,NIL
	je	.head
	mov	r9d,edx
	shl	r9,S_SHIFT
	add	r9,[g_sess_base]
	mov	[r9+S_PH_NEXT],r8d
	jmp	.next
.head:
	mov	[g_ph_head+rcx*4],r8d
.next:
	cmp	r8d,NIL
	je	.tail
	mov	r9d,r8d
	shl	r9,S_SHIFT
	add	r9,[g_sess_base]
	mov	[r9+S_PH_PREV],edx
	ret
.tail:
	mov	[g_ph_tail+rcx*4],edx
.none:
	ret

; edi = session: its clock stopped, the session left on its list (the
; request's head came; the next one's clock starts on the same list when it
; is answered, ph_arm, and a session that stays there writes no other's
; record). The expiry passes over it, or takes it off.
ph_rest:
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S or SF_MIR
	jnz	ph_disarm			; (a stream's slot goes its own way: off now)
	mov	dword [rax+S_PH_KIND],0
	ret

PH_IN_LATE	:= 0x80000000		; g_ph_in: its start moved on in place
bss
	align 4
	g_ph_in		rd 1 shl 20	; a session's: the list it is on + 1, 0 none
end bss

; Tick (and ph_fine): answer the sessions whose clock ran out.
ph_expire:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	qword [g_ph_due],0		; (the lists say it again: .fine_due)
	xor	r12d,r12d
.listener:
	cmp	r12d,[g_plan_listeners]
	jae	.done
	imul	rax,r12,LS_SIZE
	cmp	dword [g_listeners+rax+LS_KIND],LK_HTTP
	je	@f
	test	dword [g_listeners+rax+LS_FLAGS],LSF_PP_IN
	jnz	@f				; a tcp listener: its PROXY headers,
	cmp	dword [g_listeners+rax+LS_TLS],0
	je	.next				; and its handshakes
@@:
	mov	r14d,PH_HEAD
.kind:
	lea	ecx,[r12*4+r14-1]
	call	ph_list_ms
	mov	r13d,eax
.oldest:
	lea	ecx,[r12*4+r14-1]
	mov	ebx,[g_ph_head+rcx*4]
	cmp	ebx,NIL
	je	.next_kind
	sess_ptr
	mov	edi,ebx
	cmp	dword [rax+S_PH_KIND],0
	jne	@f
	call	ph_unlink			; stopped (ph_rest): off now
	jmp	.oldest
@@:
	mov	ecx,dword [g_now_ms]
	sub	ecx,[rax+S_PH_AT]
	cmp	ecx,r13d
	ja	@f
	test	dword [g_ph_in+rbx*4],PH_IN_LATE
	jz	.not_yet			; never early
	lea	ecx,[r12*4+r14-1]		; started again in place: to the end
	push	rcx
	call	ph_unlink
	pop	rcx
	mov	edi,ebx
	sess_ptr
	call	ph_link
	jmp	.oldest
@@:
	call	ph_disarm
	push	r12
	push	r13
	push	r14
	push	rbx
	mov	esi,r14d
	call	http_phase_expired
	pop	rbx
	pop	r14
	pop	r13
	pop	r12
	jmp	.oldest
.not_yet:
	call	.fine_due			; (its turn, if a fraction of a second)
.next_kind:
	inc	r14d
	cmp	r14d,PH_KINDS
	jbe	.kind
.next:
	inc	r12d
	jmp	.listener
.done:
	; a route's `timeout try=`: one list a class, its seconds
	xor	r12d,r12d
.class:
	cmp	r12d,[g_plan_tryc]
	jae	.classes_done
	mov	r13d,[g_try_ms+r12*4]
.class_oldest:
	lea	ecx,[r12+PH_CLASSES]
	mov	ebx,[g_ph_head+rcx*4]
	cmp	ebx,NIL
	je	.class_next
	sess_ptr
	mov	edi,ebx
	cmp	dword [rax+S_PH_KIND],0
	jne	@f
	call	ph_unlink			; stopped (ph_rest): off now
	jmp	.class_oldest
@@:
	mov	ecx,dword [g_now_ms]
	sub	ecx,[rax+S_PH_AT]
	cmp	ecx,r13d
	ja	@f
	test	dword [g_ph_in+rbx*4],PH_IN_LATE
	jz	.class_not_yet			; never early
	lea	ecx,[r12+PH_CLASSES]		; started again in place: to the end
	push	rcx
	call	ph_unlink
	pop	rcx
	mov	edi,ebx
	sess_ptr
	call	ph_link
	jmp	.class_oldest
@@:
	call	ph_disarm
	push	r12
	push	r13
	push	rbx
	push	rbx
	mov	esi,PH_RESPONSE
	call	http_phase_expired
	pop	rbx
	pop	rbx
	pop	r13
	pop	r12
	jmp	.class_oldest
.class_not_yet:
	call	.fine_due
.class_next:
	inc	r12d
	jmp	.class
.classes_done:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret
; rax = a list's oldest session, r13d = its clock (ms), not run out: when it
; does, if that is not on a whole second (g_ph_due, the earliest)
.fine_due:
	push	rax
	mov	eax,r13d
	xor	edx,edx
	mov	ecx,1000
	div	ecx
	pop	rax
	test	edx,edx
	jz	.fine_out
	mov	ecx,[rax+S_PH_AT]		; its start, as a 64-bit time
	mov	edx,dword [g_now_ms]
	sub	edx,ecx				; how long ago
	mov	rcx,[g_now_ms]
	sub	rcx,rdx
	add	rcx,r13
	inc	rcx
	mov	rax,[g_ph_due]
	test	rax,rax
	jz	@f
	cmp	rcx,rax
	jae	.fine_out
@@:
	mov	[g_ph_due],rcx
.fine_out:
	ret

; ebx = session, esi = the PH_* that ran out.
http_phase_expired:
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.out
	h_rec
	cmp	esi,PH_TRIM
	je	.trim
	cmp	esi,PH_BODY
	je	.body
	cmp	esi,PH_HEAD
	jne	.response
	mov	eax,[r15+H_STATE]
	cmp	eax,HS_TLS_QUEUED
	je	.silent				; waited for the handshake budget
	cmp	eax,HS_TLS_ODWAIT
	je	.silent				; (an on-demand certificate never came)
	cmp	eax,HS_TLS_HELLO
	jb	@f
	cmp	eax,HS_TLS_LAST
	jbe	.silent				; the handshake never finished
@@:
	cmp	eax,HS_PP_IN
	je	.silent				; its PROXY header never came whole
	cmp	eax,HS_PG_REQ
	je	.silent				; (PostgreSQL's SSLRequest never came)
	cmp	eax,HS_PG_ANS
	je	.silent
	cmp	eax,HS_PACED
	je	.out				; (limit_rate: waiting on its own clock)
	cmp	eax,HS_LINGER
	je	.silent				; its error long sent
	cmp	eax,HS_HEAD
	jne	.out
	cmp	dword [r15+H_INLEN],0
	je	.silent				; connected, never asked anything
	mov	edi,408
	jmp	http_error
.silent:
	mov	edi,ebx
	jmp	session_close
.body:
	; the client stopped sending its body (a stall, or slow upload abuse)
	mov	eax,[r15+H_STATE]
	cmp	eax,HS_REQ_READ
	je	.body_408
	cmp	eax,HS_ADBODY
	je	.body_408
	cmp	eax,HS_FCBODY
	je	.body_408
	cmp	eax,HS_MBODY
	je	.body_408
	cmp	eax,HS_RQBODY
	je	.body_408
	cmp	eax,HS_RESP_HEAD		; a body beside the response (http_body1_pump),
	jne	@f				; not all here before the backend's head
	test	dword [r15+H_FLAGS],HX_DUPLEX
	jz	@f
	cmp	dword [r15+H_BODY],BK_NONE
	jne	.body_408
@@:
	; or taking ours: no byte of the answer taken for body_idle (a slow
	; read). Waiting for the backend instead (a stream with long gaps) is not
	; the client's doing: nothing then
	cmp	eax,HS_RESP_SEND
	je	.silent
	cmp	eax,HS_ERROR_SEND
	je	.silent
	cmp	eax,HS_SELF_SEND
	je	.silent
	cmp	eax,HS_SELF_TAIL
	je	.silent
	cmp	eax,HS_ADSEND
	je	.silent
	cmp	eax,HS_INTERIM_SEND
	je	.silent
	jmp	.out
.body_408:
	mov	edi,408
	jmp	http_error
.trim:
	; idle between requests: everything but the first page (the record's
	; fields, and where the next request's first bytes land) goes back to
	; the kernel; a read in flight there just faults a fresh page in
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2S or SF_H2C or SF_H3S or SF_QC
	jnz	.out				; HTTP/2 and 3 keep their queues and tables
	cmp	dword [r15+H_STATE],HS_HEAD
	jne	.out
	cmp	dword [r15+H_INLEN],0
	jne	.out
	mov	rdi,[r15+H_BUF]
	test	rdi,rdi
	jz	.trimmed			; (none held: its lent one went back already)
	mov	esi,1 shl HB_SHIFT
	cmp	dword [r15+H_UTLS],0
	je	@f
	mov	esi,HB_TLS			; user-space records: the keys stay
@@:
	mov	edx,MADV_DONTNEED
	mov	eax,SYS_madvise
	syscall
	cmp	dword [r15+H_UTLS],0
	je	@f
	cmp	dword [r15+H_RXC],0		; ciphertext of the next request waits
	jne	@f
	mov	rdi,[r15+H_BUF]			; the record buffers past the keys' page
	add	rdi,HB_TLS + 4096
	mov	esi,(1 shl HB_SHIFT) - HB_TLS - 4096
	mov	edx,MADV_DONTNEED
	mov	eax,SYS_madvise
	syscall
@@:
.trimmed:
	inc	qword [g_st_http_trimmed]
	ret
.response:
	cmp	dword [r15+H_STATE],HS_ADRBODY	; (its body, read for an addon)
	je	.resp_504
	cmp	dword [r15+H_STATE],HS_RESP_HEAD
	jne	.out
.resp_504:
	sess_ptr
	mov	edi,[rax+S_SERVER]
	call	server_5xx			; a silent backend counts as failing
	mov	esi,1				; `retry on=timeout`: elsewhere
	call	http_may_retry
	jc	http_retry_other
	mov	edi,504
	jmp	http_error
.out:
	ret

; ------------------------------------------------------------- tunnel

; 101 sent. Bytes that arrived after the heads go first: the backend's
; to the client, then the client's to the backend; then the session is a
; plain L4 tunnel (the same relay as tcp listeners).
http_tunnel_up:
	h_rec
	mov	dword [r15+H_STATE],HS_TUNNEL_UP
	mov	esi,[r15+H_UPLEN]
	mov	eax,[r15+H_UPOFF]
	sub	esi,eax
	jz	http_tunnel_in
	mov	[r15+H_UPOFF],esi		; (all taken)
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_UP+rax]
	mov	ecx,SIDE_CLIENT
	jmp	h_send

http_tunnel_in:
	h_rec
	mov	dword [r15+H_STATE],HS_TUNNEL_IN
	mov	esi,[r15+H_INLEN]
	mov	eax,[r15+H_INOFF]
	sub	esi,eax
	jz	http_tunnel_start
	mov	[r15+H_INOFF],esi
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN+rax]
	mov	ecx,SIDE_UP
	jmp	h_send

http_tunnel_start:
	xor	esi,esi
	call	alog_exchange			; the 101 exchange; then bytes, unlogged
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S
	jnz	http_h2tun_start		; a stream: no socket of its own to relay
	or	dword [rax+S_FLAGS],SF_TUNNEL
	h_rec					; a client of user-space TLS: the relay
	cmp	dword [r15+H_UTLS],0		; opens and seals its records (utun.inc)
	setne	byte [g_utun+rbx]
	sess_ptr
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.epoll
	jmp	start_relay
.epoll:
	push	rbx
	mov	edi,ebx
	mov	esi,EK_CLIENT
	call	ep_pump
	pop	rbx
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.out
	mov	edi,ebx
	mov	esi,EK_UPSTREAM
	jmp	ep_pump
.out:
	ret

; WebSocket over an HTTP/2 stream (RFC 8441), after the 101 (the stream's
; 200): the backend's bytes go to the stream by the exchange's own loop
; (h_recv on the upstream side, h_send of them on the stream), the
; client's DATA to the backend beside it (http_h2tun_pump, with sends of
; its own). It ends when the backend closes: END_STREAM. ebx = session.
http_h2tun_start:
	h_rec
	mov	dword [r15+H_STATE],HS_H2TUN
	or	dword [r15+H_FLAGS],HX_H2TUN
	and	dword [r15+H_FLAGS],not HX_TSEND
	mov	dword [r15+H_INLEN],0
	mov	dword [r15+H_INOFF],0
	call	http_h2tun_pump			; what the client sent already
http_h2tun_read:
	h_rec
	mov	ecx,SIDE_UP
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_UP]
	mov	esi,H_UP_CAP
	jmp	h_recv

; rax = the backend's bytes (side 1), or its end
http_h2tun_recv:
	test	rax,rax
	jle	.end
	push	rax
	mov	edi,ebx
	call	idle_touch
	pop	rsi
	h_rec
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_UP]
	mov	ecx,SIDE_CLIENT
	jmp	h_send
.end:
	h_rec
	and	dword [r15+H_FLAGS],not HX_H2TUN
	jmp	http_exchange_done		; END_STREAM, the upstream closed

bss
	g_b1_fail	db ?			; http_body1_pump went to http_error (413)
end bss

; A request from an HTTP/2 or HTTP/3 stream to an HTTP/1.1 backend (a socket,
; plain or kTLS), sized or chunked (the stream's queue holds okena's own
; chunk framing: it goes as it is): it goes up beside the response, as with
; HTTP/2 at both ends (http_duplex_pump), so a backend that answers before
; reading it all (an early 413, an echo) is heard at once. ebx = session,
; r15 = record: CF when it may. User-space TLS, FastCGI, gRPC-Web, copies
; (mirror, hedge), addons and 100-continue stay in turn.
http_body1_ok:
	cmp	dword [r15+H_BODY],BK_LENGTH
	je	@f
	cmp	dword [r15+H_BODY],BK_CHUNKED
	jne	.no
@@:
	sess_ptr
	mov	eax,[rax+S_FLAGS]
	test	eax,SF_H2S or SF_H3S
	jz	.no
	test	eax,SF_UPH2 or SF_CACHED or SF_FILE or SF_IDEMS or SF_MIR or SF_HEDGE
	jnz	.no
	cmp	byte [g_uph3+rbx],0
	jne	.no
	cmp	byte [g_ad_rep+rbx],0
	jne	.no
	cmp	dword [r15+H_UTLS],0
	jne	.no
	cmp	byte [r15+H_GWEB],0
	jne	.no
	test	dword [r15+H_FLAGS],HX_TEE or HX_MIRROR or HX_HEDGE or HX_HEDGEW or HX_HWON or HX_CONTINUE
	jnz	.no
	call	fcgi_active
	test	eax,eax
	jnz	.no
	h_rec
	stc
	ret
.no:
	h_rec
	clc
	ret

; The body's pump for http_body1_ok's exchanges: IN, then the stream's
; queue, to the backend's socket with sends of its own (OP_H2T_SEND on
; io_uring, its end in on_h2t_send; a write on epoll, EPOLLOUT again in
; hep_event), H_REMAIN counting down as they finish. Called when the head
; went, when the client's DATA comes (h2q_serve, h3q_serve) and when a
; send ends. ebx = session; keeps every register but rax, rcx, rdx, rsi,
; rdi, r8-r11.
http_body1_pump:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.out
	mov	r12d,[rax+S_FLAGS]
	h_rec
	test	dword [r15+H_FLAGS],HX_DUPLEX
	jz	.out
	test	dword [r15+H_FLAGS],HX_TSEND
	jnz	.out				; its end calls again
.next:
	cmp	dword [r15+H_BODY],BK_NONE
	je	.out				; all of it went
	mov	r14,[r15+H_BUF]
	add	r14,HB_H2Q
	cmp	dword [r15+H_BODY],BK_CHUNKED	; chunked: body_size counts what came
	jne	@f				; (H_REMAIN, the limit)
	mov	rax,[r14+Q_GOT]
	cmp	rax,[r15+H_REMAIN]
	ja	.too_big
@@:
	mov	ecx,[r15+H_INLEN]
	sub	ecx,[r15+H_INOFF]
	jnz	.send
	mov	dword [r15+H_INLEN],0
	mov	dword [r15+H_INOFF],0
	mov	ecx,[r14+Q_LEN]
	cmp	ecx,[r14+Q_OFF]
	jne	.refill
	cmp	dword [r15+H_BODY],BK_CHUNKED	; chunked, all of it gone (its last
	jne	.waits				; chunk too): over
	cmp	dword [r14+Q_ENDED],0
	je	.waits
	mov	dword [r15+H_BODY],BK_NONE
	jmp	.out
.refill:
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	mov	esi,H_IN_CAP
	test	r12d,SF_H3S
	jnz	.h3
	call	h2s_copy			; (the window goes back as it drains)
	jmp	.copied
.h3:
	call	h3s_copy
.copied:
	h_rec
	add	[r15+H_INLEN],eax
	jmp	.next
.send:
	cmp	dword [r15+H_BODY],BK_LENGTH
	jne	.uncapped
	mov	rax,[r15+H_REMAIN]		; (never past its length)
	cmp	rax,rcx
	jae	.uncapped
	mov	ecx,eax
.uncapped:
	cmp	dword [r15+H_STATE],HS_RESP_HEAD ; it moves: the response's clock again
	jne	.timed
	sess_ptr
	cmp	dword [rax+S_PH_KIND],PH_BODY
	jne	.timed
	push	rcx
	mov	edi,ebx
	mov	esi,PH_RESPONSE
	call	ph_arm
	pop	rcx
	h_rec
.timed:
	mov	edi,ebx
	push	rcx
	call	idle_touch
	pop	rcx
	h_rec
	mov	eax,[r15+H_INOFF]
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_IN+rax]
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.write
	or	dword [r15+H_FLAGS],HX_TSEND
	push	rsi
	push	rcx
	mov	edi,OP_H2T_SEND
	mov	esi,ebx
	call	sess_sqe			; rax = SQE, rdx = session
	pop	rcx
	pop	rsi
	mov	byte [rax+SQE_OPCODE],IORING_OP_SEND
	mov	[rax+SQE_ADDR],rsi
	mov	[rax+SQE_LEN],ecx
	mov	dword [rax+SQE_OP_FLAGS],MSG_NOSIGNAL
	mov	ecx,SIDE_UP
	call	h_sqe_fd
	jmp	.out
.write:
	push	rsi
	push	rcx
	sess_ptr
	mov	edi,[rax+S_UPFD]
	pop	rdx
	pop	rsi
	mov	eax,SYS_write
	syscall
	cmp	rax,-EINTR
	je	.next
	cmp	rax,-EAGAIN
	je	.full
	test	rax,rax
	js	.stop				; (the response's side ends it)
	h_rec
	add	[r15+H_INOFF],eax
	cmp	dword [r15+H_BODY],BK_LENGTH
	jne	.next
	sub	[r15+H_REMAIN],rax
	jnz	.next
	mov	dword [r15+H_BODY],BK_NONE
	jmp	.out
.full:
	h_rec
	or	dword [r15+H_FLAGS],HX_TSEND	; until EPOLLOUT (hep_event)
	jmp	.out
.waits:
	; the client's turn: before the backend's head, its body clock runs
	; (body_idle: a body that stops gets 408, as in turn)
	cmp	dword [r15+H_STATE],HS_RESP_HEAD
	je	@f
	cmp	dword [r15+H_STATE],HS_SEND_HEAD ; (the first pass: before the response)
	jne	.out
@@:
	sess_ptr
	cmp	dword [rax+S_PH_KIND],PH_BODY
	je	.out
	mov	edi,ebx
	mov	esi,PH_BODY
	call	ph_arm
	jmp	.out
.stop:
	h_rec
	or	dword [r15+H_FLAGS],HX_TSEND	; nothing more goes
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret
.too_big:
	; past body_size: as in turn, a 413 while the answer has not begun
	; (http_error, as body_idle's 408 does in this state), else the
	; exchange closes. g_b1_fail tells http_req_pump the error took over.
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	h_rec
	or	dword [r15+H_FLAGS],HX_TSEND	; (nothing more goes)
	mov	byte [g_b1_fail],1
	mov	edi,ebx
	test	dword [r15+H_FLAGS],HX_STARTED
	jnz	session_close
	mov	edi,413
	jmp	http_error

; The client's bytes to the backend: what IN holds, then the stream's
; queue, a send at a time (io_uring: OP_H2T_SEND; epoll: written at once,
; EPOLLOUT when the socket is full). The client's END_STREAM sends
; nothing: the backend ends the tunnel. ebx = session; keeps every
; register but rax, rcx, rdx, rsi, rdi, r8-r11.
http_h2tun_pump:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.out
	h_rec
	test	dword [r15+H_FLAGS],HX_DUPLEX	; (its sends' ends come here: a body)
	jz	@f
	call	http_body1_pump
	jmp	.out
@@:
	test	dword [r15+H_FLAGS],HX_H2TUN
	jz	.out
	test	dword [r15+H_FLAGS],HX_TSEND
	jnz	.out				; its end calls again
.next:
	mov	ecx,[r15+H_INLEN]
	sub	ecx,[r15+H_INOFF]
	jnz	.send
	mov	dword [r15+H_INLEN],0
	mov	dword [r15+H_INOFF],0
	mov	r14,[r15+H_BUF]
	add	r14,HB_H2Q
	mov	ecx,[r14+Q_LEN]
	cmp	ecx,[r14+Q_OFF]
	je	.out				; nothing more yet
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	mov	esi,H_IN_CAP
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H3S
	jnz	.h3
	call	h2s_copy			; (the window goes back as it drains)
	jmp	.copied
.h3:
	call	h3s_copy			; (MAX_STREAM_DATA as it drains)
.copied:
	h_rec
	add	[r15+H_INLEN],eax
	jmp	.next
.send:
	mov	edi,ebx
	push	rcx
	call	idle_touch
	pop	rcx
	h_rec
	mov	eax,[r15+H_INOFF]
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_IN+rax]
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.write
	or	dword [r15+H_FLAGS],HX_TSEND
	push	rsi
	push	rcx
	mov	edi,OP_H2T_SEND
	mov	esi,ebx
	call	sess_sqe			; rax = SQE, rdx = session
	pop	rcx
	pop	rsi
	mov	byte [rax+SQE_OPCODE],IORING_OP_SEND
	mov	[rax+SQE_ADDR],rsi
	mov	[rax+SQE_LEN],ecx
	mov	dword [rax+SQE_OP_FLAGS],MSG_NOSIGNAL
	mov	ecx,SIDE_UP
	call	h_sqe_fd
	jmp	.out
.write:
	push	rsi
	push	rcx
	sess_ptr
	mov	edi,[rax+S_UPFD]
	pop	rdx
	pop	rsi
	mov	eax,SYS_write
	syscall
	cmp	rax,-EINTR
	je	.send
	cmp	rax,-EAGAIN
	je	.full
	test	rax,rax
	js	.stop				; (the backend's side ends it)
	h_rec
	add	[r15+H_INOFF],eax
	jmp	.next
.full:
	h_rec
	or	dword [r15+H_FLAGS],HX_TSEND	; until EPOLLOUT (hep_event)
	jmp	.out
.stop:
	h_rec
	or	dword [r15+H_FLAGS],HX_TSEND	; nothing more goes
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

; io_uring: a send of the pump finished (ebx, r12d = generation, r14 = res)
on_h2t_send:
	call	sess_complete
	jc	.out
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	h_rec
	test	r14,r14
	js	.out				; the backend's side ends it (HX_TSEND stays)
	add	[r15+H_INOFF],r14d
	test	dword [r15+H_FLAGS],HX_DUPLEX
	jz	@f
	cmp	dword [r15+H_BODY],BK_LENGTH	; a sized body's: what is left of it
	jne	@f
	sub	[r15+H_REMAIN],r14
	jnz	@f
	mov	dword [r15+H_BODY],BK_NONE
@@:
	and	dword [r15+H_FLAGS],not HX_TSEND
	jmp	http_h2tun_pump
.closing:
	mov	edi,ebx
	jmp	session_maybe_free
.out:
	ret

; One exchange is over: drop the upstream connection, then the next
; request on the client connection, or close it.
http_exchange_done:
	call	arn_release			; (its answer's bytes in the arena: back)
	mov	eax,ebx				; (an exchange over: the connection's
	shl	rax,4				; next heads may be read multishot,
	or	byte [g_hms+rax+HMS_FL],HMF_OK	; mshot.inc)
	h_rec
	; a file or the cache answered: okena's own (cache_finish forgets which)
	sess_ptr
	test	dword [rax+S_FLAGS],SF_FILE or SF_CACHED
	jz	@f
	or	dword [r15+H_FLAGS],HX_SELF
@@:
	call	cache_finish
	h_rec
	test	dword [r15+H_FLAGS],HX_DUPLEX	; a body beside an HTTP/1.1 response not
	jz	.dup_kept			; all sent (it answered first): that
	sess_ptr			; connection is not reused
	test	dword [rax+S_FLAGS],SF_UPH2
	jnz	.dup_kept
	h_rec
	cmp	dword [r15+H_BODY],BK_NONE
	jne	.dup_cut
	test	dword [r15+H_FLAGS],HX_TSEND
	jz	.dup_kept
.dup_cut:
	and	dword [r15+H_FLAGS],not HX_UPKEEP
.dup_kept:
	h_rec
	and	dword [r15+H_FLAGS],not (HX_DUPLEX or HX_H2TUN)
	test	dword [r15+H_FLAGS],HX_MIRROR	; (a copy is nobody's request: not logged)
	jnz	.logged
	xor	esi,esi
	test	dword [r15+H_FLAGS],HX_SELF
	setnz	sil				; okena's own answer, or the backend's
	call	alog_exchange
.logged:
	h_rec
	call	addon_log			; addons with the log phase: what came of it
	and	dword [r15+H_FLAGS],not HX_LASTCHUNK
	test	dword [r15+H_FLAGS],HX_UPKEEP
	jz	.drop
	call	h_park				; back to the pool, or closed when full
	jmp	.next
.drop:
	call	h_upclose
.next:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_HEDGE
	jnz	hedge_done
	test	dword [rax+S_FLAGS],SF_MIR
	jnz	.close				; a copy: nothing comes after it
	test	dword [rax+S_FLAGS],SF_H3S
	jnz	h3s_finish			; an HTTP/3 stream: FIN, then it goes
	test	dword [rax+S_FLAGS],SF_H2S
	jnz	h2s_finish			; an HTTP/2 stream: END_STREAM, then it goes
	h_rec
	test	dword [r15+H_FLAGS],HX_CLOSE
	jnz	http_close_notify		; (a TLS client is told: tls.inc)
	jmp	http_next_request
.close:
	mov	edi,ebx
	jmp	session_close

; r15 = record, g_hm = the request: HX_GRPC when its content-type is
; application/grpc (or application/grpc+proto, ...). Keeps rbx, r12-r15.
http_grpc_mark:
	push	rbx
	push	r12
	mov	rax,[r15+H_BUF]			; (grpcweb.inc: none, until said)
	mov	byte [r15+H_GWEB],0
	lea	r12,[g_hm]
	xor	ebx,ebx
.field:
	cmp	ebx,[r12+HM_NHDR]
	jae	.out
	imul	rdi,rbx,HF_SIZE
	lea	rdi,[r12+HM_HDRS+rdi]
	inc	ebx
	push	rdi
	lea	rsi,[hn_content_type]
	call	hf_is
	pop	rdi
	jnz	.field
	cmp	dword [rdi+HF_VLEN],16
	jb	.out
	push	rdi
	mov	rdi,[rdi+HF_VALUE]
	lea	rsi,[.grpc]
	mov	edx,16
	call	mem_eq_nocase
	pop	rdi
	test	eax,eax
	jz	.out
	or	dword [r15+H_FLAGS],HX_GRPC
	call	gweb_mark			; and gRPC-Web? (grpcweb.inc)
.out:
	pop	r12
	pop	rbx
	ret
.grpc	db 'application/grpc'

; http_head_end for a client's request (rdi = HB_IN, esi = its bytes, r15):
; a head the worker parsed last (http_parse_head's memos, g_h1m) when
; the bytes start with it, whole: its length, with no looking for its end.
; Clobbers what http_head_end does.
h1_head_end:
	call	h1m_prefix
	jc	http_head_end
	mov	eax,ecx
	ret

; ------------------------------------------------------------- errors

; edi = status: answer it and close. Once the response has started there
; is nothing honest to send: just close.
http_error:
	cmp	byte [g_ck_tiny],0		; a tiny-chunk flood (chunk.inc): the 400,
	je	@f				; then a reset, not a linger reading the
	mov	byte [g_ck_tiny],0		; rest of it at the network's speed
	or	byte [g_sbig+rbx],SX_RST_C
@@:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2U
	jnz	h2u_failed			; (its TLS handshake failed: nobody to answer)
	h_rec
	and	dword [r15+H_FLAGS],not HX_DUPLEX
	test	dword [r15+H_FLAGS],HX_STARTED
	jnz	.close
	mov	eax,edi				; a stale copy kept for this?
	push	rdi
	call	cache_sie_ok
	pop	rdi
	jnc	cache_sie_serve
	push	rdi
	call	h_upclose
	pop	rax
	h_rec
	or	dword [r15+H_FLAGS],HX_CLOSE or HX_STARTED
	mov	dword [r15+H_STATE],HS_ERROR_SEND
	mov	[r15+H_STATUS],eax
	mov	edi,eax
	mov	esi,5
	call	http_count
	cmp	dword [r15+H_RIDLEN],0
	jne	@f
	push	rax
	call	rid_new
	pop	rax
@@:
	test	dword [r15+H_FLAGS],HX_GRPC
	jnz	http_error_grpc
	xor	ecx,ecx				; a page of one's own for it?
	call	errpage_find
	test	rsi,rsi
	jnz	http_error_page
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	push	rax
	memit_x 'HTTP/1.1 '
	mov	rax,[rsp]
	call	fmt_u64
	mov	byte [rdi],' '
	inc	rdi
	mov	eax,[rsp]
	call	http_reason			; rsi = text
	push	rsi
	call	fmt_cstr
	memit_x 13,10
	date_emit
	memit_x 'Content-Type: text/plain',13,10,'Connection: close',13,10,'X-Request-Id: '
	lea	rsi,[r15+H_RID]
	mov	ecx,[r15+H_RIDLEN]
	rep	movsb
	memit_x 13,10
	call	cors_emit
	mov	eax,[g_ep_retry]		; (a pool with every server down: when to come back)
	test	eax,eax
	jz	@f
	push	rax
	memit_x 'Retry-After: '
	pop	rax
	call	fmt_u64
	memit_x 13,10
	mov	dword [g_ep_retry],0
@@:
	memit_x 'Content-Length: '
	mov	rsi,[rsp]
	xor	eax,eax
@@:
	cmp	byte [rsi+rax],0
	je	@f
	inc	eax
	jmp	@b
@@:
	add	eax,[r15+H_RIDLEN]
	add	eax,14				; newline, "request id: ", newline
	call	fmt_u64
	memit_x 13,10,13,10
	pop	rsi
	call	fmt_cstr
	memit_x 10,'request id: '
	lea	rsi,[r15+H_RID]
	mov	ecx,[r15+H_RIDLEN]
	rep	movsb
	mov	byte [rdi],10
	inc	rdi
	add	rsp,8
	mov	rax,[r15+H_BUF]
	lea	rax,[rax+HB_OUT]
	sub	rdi,rax
	mov	esi,edi
	mov	ecx,SIDE_CLIENT
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	jmp	h_send
.close:
	mov	edi,ebx
	jmp	session_close

; A backend's error answered with a page: eax = its status, rsi = the page.
; The upstream connection goes (its body is not read), the client's closes
; after the page as with okena's own errors.
http_error_backend:
	push	rsi
	push	rax
	call	h_upclose
	h_rec
	or	dword [r15+H_FLAGS],HX_CLOSE or HX_STARTED
	mov	dword [r15+H_STATE],HS_ERROR_SEND
	cmp	dword [r15+H_RIDLEN],0
	jne	@f
	call	rid_new
@@:
	pop	rax
	pop	rsi
	jmp	http_error_page

; http_error for a gRPC request, eax = the HTTP status: a "Trailers-Only"
; answer (gRPC over HTTP/2: status 200, no body, grpc-status in the head),
; the code from the HTTP status as gRPC maps it (502 and 503 UNAVAILABLE,
; 504 and 408 DEADLINE_EXCEEDED, ...). The log and the counters keep the
; HTTP status.
http_error_grpc:
	mov	qword [g_ep_force],0		; (no page for gRPC: maintenance's is let go)
	mov	dword [g_ep_retry],0
	push	rax
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	memit_x 'HTTP/1.1 200 OK',13,10,'content-type: application/grpc'
	mov	rax,[r15+H_BUF]			; gRPC-Web: what its client asked in
	movzx	eax,byte [r15+H_GWEB]
	test	eax,eax
	jz	.ct_end
	push	rax
	memit_x '-web'
	pop	rax
	cmp	eax,4
	jb	.ct_end
	memit_x '-text'
.ct_end:
	memit_x 13,10,'grpc-status: '
	mov	eax,[rsp]
	lea	rsi,[.map]
@@:
	mov	ecx,[rsi]
	test	ecx,ecx
	jz	@f
	cmp	ecx,eax
	je	@f
	add	rsi,8
	jmp	@b
@@:
	mov	eax,[rsi+4]
	call	fmt_u64
	memit_x 13,10,'grpc-message: '
	mov	eax,[rsp]
	call	http_reason			; rsi = text
	call	fmt_cstr
	memit_x 13,10,'x-request-id: '
	lea	rsi,[r15+H_RID]
	mov	ecx,[r15+H_RIDLEN]
	rep	movsb
	memit_x 13,10,'content-length: 0',13,10,'connection: close',13,10,13,10
	add	rsp,8
	mov	rax,[r15+H_BUF]
	lea	rax,[rax+HB_OUT]
	sub	rdi,rax
	mov	esi,edi
	mov	ecx,SIDE_CLIENT
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	jmp	h_send
.map	dd 400,13, 401,16, 403,7, 404,12, 408,4, 421,14, 429,14, 431,13
	dd 501,12, 502,14, 503,14, 504,4, 505,12, 0,2

; eax = status. rsi = reason phrase.
macro reasons pairs&
	rodata
		align 8
		http_reasons:
		iterate <code,text>, pairs
			dq code, http_reason_text.%
		end iterate
		dq 0, 0
		iterate <code,text>, pairs
			http_reason_text.%:
			db text,0
		end iterate
	end rodata
end macro
reasons 200,'OK', 201,'Created', 202,'Accepted', 204,'No Content', 409,'Conflict', 422,'Unprocessable Content', 301,'Moved Permanently', 302,'Found', 303,'See Other', 307,'Temporary Redirect', \
	308,'Permanent Redirect', 400,'Bad Request', 429,'Too Many Requests', 403,'Forbidden', 401,'Unauthorized', 404,'Not Found', 405,'Method Not Allowed', 408,'Request Timeout', \
	421,'Misdirected Request', \
	410,'Gone', 411,'Length Required', 413,'Content Too Large', 414,'URI Too Long', 415,'Unsupported Media Type', \
	431,'Request Header Fields Too Large', 500,'Internal Server Error', 501,'Not Implemented', 502,'Bad Gateway', \
	503,'Service Unavailable', 504,'Gateway Timeout', 505,'HTTP Version Not Supported', 508,'Loop Detected'

; eax = a status code (100 to 999, as the parser takes them), rdi = where:
; its three digits; rdi after them. Clobbers rax, rcx, rdx.
macro status3
	mov	ecx,100
	xor	edx,edx
	div	ecx				; (one division by a constant: cheaper than
	add	al,'0'				; fmt_u64's loop, and no branches)
	mov	[rdi],al
	mov	eax,edx
	mov	cl,10
	div	cl
	add	ax,'00'
	mov	[rdi+1],ax
	add	rdi,3
end macro

; the heads okena writes (its own answers, and a backend's that has none)
; carry "Date: <IMF-fixdate>" (RFC 9110 6.6.1), formatted once a second
DATE_LEN	:= 37
bss
	align 8
	g_date_line	rb 40
	g_date_saw	dd ?			; the head being copied has one
end bss
hot
	align 4
	g_plan_date_off	dd ?			; `date off`: none written
end hot
bss
end bss

; at rdi (40 bytes of room), rdi after it; rdx. Nothing under `date off`
; (okena { date off }: a cache or a benchmark in front of a clock it trusts
; more; RFC 9110 6.6.1 asks an origin with a clock for one)
macro date_emit
	local skip
	cmp	dword [g_plan_date_off],0
	jne	skip
	mov	rdx,qword [g_date_line]
	mov	[rdi],rdx
	mov	rdx,qword [g_date_line+8]
	mov	[rdi+8],rdx
	mov	rdx,qword [g_date_line+16]
	mov	[rdi+16],rdx
	mov	rdx,qword [g_date_line+24]
	mov	[rdi+24],rdx
	mov	rdx,qword [g_date_line+32]
	mov	[rdi+32],rdx
	add	rdi,DATE_LEN
skip:
end macro

; tick, and a worker's start: g_date_line from the wall clock. Keeps rbx,
; r12-r15.
date_tick:
	sub	rsp,16
	mov	edi,CLOCK_REALTIME
	mov	rsi,rsp
	mov	eax,SYS_clock_gettime
	syscall
	mov	rax,[rsp]
	add	rsp,16
	mov	dword [g_date_line],'Date'
	mov	word [g_date_line+4],': '
	lea	rdi,[g_date_line+6]
	call	fmt_http_date
	mov	word [g_date_line+35],0x0A0D
	ret

; eax = a status code (100 to 599), rdi = where: "HTTP/1.1 CODE REASON\r\n",
; made once for each code and copied after (an answer okena makes itself:
; `respond`, a redirect, its own errors), and from 200 the Date line. rdi
; after it. Clobbers rcx, rdx, rsi, r8 (rax: the status still).
STL_MAX		:= 48
bss
	align 8
	g_sl		rb 500 * STL_MAX
	g_sl_len	rb 500
end bss
status_line:
	cmp	eax,100
	jb	.slow
	cmp	eax,600
	jae	.slow
	lea	r8d,[rax-100]
	movzx	ecx,byte [g_sl_len+r8]
	test	ecx,ecx
	jz	.make
.copy:
	imul	rsi,r8,STL_MAX
	lea	rsi,[g_sl+rsi]
	repeat STL_MAX / 8, q:0
		mov	rdx,[rsi+q*8]
		mov	[rdi+q*8],rdx
	end repeat
	add	rdi,rcx
	cmp	eax,200
	jb	@f
	date_emit
@@:
	ret
.make:
	push	rdi
	imul	rdi,r8,STL_MAX
	lea	rdi,[g_sl+rdi]
	push	rdi
	push	r8
	push	rax
	memit_x 'HTTP/1.1 '
	mov	eax,[rsp]
	status3
	mov	byte [rdi],' '
	inc	rdi
	mov	eax,[rsp]
	call	http_reason
	mov	rdx,[rsp+16]
	lea	rcx,[rdx+STL_MAX-2]
@@:
	mov	al,[rsi]			; (a reason too long for the room: cut)
	test	al,al
	jz	@f
	cmp	rdi,rcx
	jae	@f
	mov	[rdi],al
	inc	rdi
	inc	rsi
	jmp	@b
@@:
	mov	word [rdi],0x0A0D
	add	rdi,2
	pop	rax
	pop	r8
	pop	rdx
	sub	rdi,rdx
	mov	ecx,edi
	mov	[g_sl_len+r8],cl
	pop	rdi
	jmp	.copy
.slow:
	push	rax
	memit_x 'HTTP/1.1 '
	mov	eax,[rsp]
	call	fmt_u64
	mov	byte [rdi],' '
	inc	rdi
	pop	rax
	push	rax
	call	http_reason
	call	fmt_cstr
	memit_x 13,10
	pop	rax
	cmp	eax,200
	jb	@f
	date_emit
@@:
	ret

http_reason:
	lea	rcx,[http_reasons]
.next:
	mov	rdx,[rcx]
	test	rdx,rdx
	jz	.other
	cmp	rdx,rax
	je	.found
	add	rcx,16
	jmp	.next
.found:
	mov	rsi,[rcx+8]
	ret
.other:
	cstring str_reason_other, 'Error',0
	cstring str_reason_ok, 'OK',0
	lea	rsi,[str_reason_other]
	cmp	eax,400
	jae	@f
	lea	rsi,[str_reason_ok]
@@:
	ret

; An error, or okena's own answer to a request whose body it does not read
; (`respond`, a redirect), on a connection in the clear (HTTP/1.1): close only once the
; client has stopped sending. Closed with bytes of its unread (a body, a head too
; large, what it pipelined), the socket sends a reset, and a client still sending
; may lose the answer with it. So the writing side is shut (the client reads the
; end of the answer), what comes is read and dropped until the client closes or
; the header timeout passes. Its receive buffer is first fixed at
; LINGER_RCVBUF: drained as fast as it comes, the kernel would grow it towards
; tcp_rmem's maximum, and a client that keeps sending would hold that much of
; the box per connection in the socket's queue. ebx = session.
LINGER_RCVBUF	:= 4096		; (the kernel doubles it)

http_linger:
	sess_ptr			; (whatever the backend side was doing is over:
	cmp	dword [rax+S_STATE],ST_CONNECTING ; the client's events are wanted, and
	jne	@f				; epoll drops a connecting session's)
	mov	dword [rax+S_STATE],ST_OPEN
@@:
	h_rec
	mov	dword [r15+H_STATE],HS_LINGER
	cmp	dword [g_engine],ENGINE_EPOLL
	jne	.ring
	xor	ecx,ecx
	call	hep_fd
	push	rax
	mov	edi,eax
	mov	esi,SOL_SOCKET
	mov	edx,SO_RCVBUF
	lea	r10,[linger_rcvbuf]
	mov	r8d,4
	mov	eax,SYS_setsockopt
	syscall
	pop	rdi
	mov	esi,SHUT_WR
	mov	eax,SYS_shutdown
	syscall
	jmp	.armed
.ring:
	mov	edi,OP_S_OPT			; (not linked: an old kernel without socket
	mov	esi,ebx				; commands still shuts the writing side)
	call	sess_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_URING_CMD
	mov	byte [rax+SQE_FLAGS],IOSQE_FIXED_FILE
	mov	ecx,[rdx+S_CLIENT]
	mov	[rax+SQE_FD],ecx
	client_sqe rdx
	mov	dword [rax+SQE_CMD_OP],SOCKET_URING_OP_SETSOCKOPT
	mov	dword [rax+SQE_LEVEL],SOL_SOCKET
	mov	dword [rax+SQE_OPTNAME],SO_RCVBUF
	mov	dword [rax+SQE_OPTLEN],4
	lea	rcx,[linger_rcvbuf]
	mov	[rax+SQE_OPTVAL],rcx
	; the session's own operation: io_uring runs a SHUTDOWN on a thread of io-wq,
	; later, and finds a direct descriptor's file only then. Uncounted, the session
	; could close first and its slot go to a new connection, which the shutdown
	; would then cut. Counted, the slot is closed only after it (or its cancel).
	mov	edi,OP_S_SHUT
	mov	esi,ebx
	call	sess_sqe			; (rdx = the session)
	mov	byte [rax+SQE_OPCODE],IORING_OP_SHUTDOWN
	mov	ecx,[rdx+S_CLIENT]
	mov	[rax+SQE_FD],ecx
	mov	byte [rax+SQE_FLAGS],IOSQE_FIXED_FILE
	client_sqe rdx
	mov	dword [rax+SQE_LEN],SHUT_WR
.armed:
	mov	edi,ebx
	mov	esi,PH_HEAD
	call	ph_arm
rodata
	align 4
	linger_rcvbuf	dd LINGER_RCVBUF
end rodata

; what the client sends next, into nothing
http_linger_read:
	h_rec
	mov	dword [r15+H_INLEN],0
	mov	dword [r15+H_INOFF],0
	mov	ecx,SIDE_CLIENT
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN]
	mov	esi,H_IN_CAP
	jmp	h_recv

; ebx = session, r15 = record, eax = the route's RA_BODYMAX (0: the
; listener's, -1: none): a body with a length past it is CF (413 before a byte
; of it is read), a chunked one may bring that much and no more. Keeps all
; but rax.
http_body_limit:
	test	eax,eax
	jnz	@f
	call	http_body_max			; (rax, 0 = no limit)
	test	eax,eax
	jz	.none
	jmp	.max
@@:
	cmp	eax,-1
	je	.none
	mov	eax,eax
.max:
	cmp	dword [r15+H_BODY],BK_CHUNKED
	je	.chunked
	cmp	dword [r15+H_BODY],BK_LENGTH
	jne	.fits
	cmp	[r15+H_REMAIN],rax
	ja	.over
.fits:
	call	alx_body			; (access log: bytes_in)
	clc
	ret
.chunked:
	mov	[r15+H_REMAIN],rax
	jmp	.fits
.none:
	cmp	dword [r15+H_BODY],BK_CHUNKED
	jne	.fits
	mov	rax,0x7FFFFFFFFFFFFFFF
	mov	[r15+H_REMAIN],rax
	jmp	.fits
.over:
	stc
	ret

; ebx = session: its listener's body_size in rax, 0 = no limit. Keeps the others
; but rax.
http_body_max:
	push	rcx
	sess_ptr
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	mov	eax,[g_listeners+rax+LS_BODYMAX]
	pop	rcx
	ret

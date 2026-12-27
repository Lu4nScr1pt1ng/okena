; The four HTTP primitives (src/http/proxy.inc) on both engines.

; ---------------------------------------------------------------- io_uring

; h_recv, but the bytes stay in the socket (MSG_PEEK).
h_recv_peek:
	mov	dword [g_h_peek],MSG_PEEK

; ebx = session, ecx = side, rdi = buffer, esi = room.
h_recv:
	test	ecx,ecx
	jnz	h_recv_up
	test	byte [g_ad_rep+rbx],ADREP_Q
	jnz	addon_replay			; (a body an addon held: from its buffer first)
	test	byte [g_ad_rep+rbx],ADREP_F
	jnz	fcgi_replay			; (a chunked body for FastCGI: from its spool)
	test	byte [g_ad_rep+rbx],ADREP_R
	jnz	rqb_replay			; (a body read whole first: rqbuf.inc)
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2S
	jnz	h2s_recv			; an HTTP/2 stream: its connection serves it
	test	dword [rax+S_FLAGS],SF_H3S
	jnz	h3s_recv			; an HTTP/3 stream
	test	dword [rax+S_FLAGS],SF_MIR
	jnz	mirror_recv			; a copy: what the request's body tees
	mov	eax,ebx
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	cmp	dword [rax+H_UTLS],0
	jne	utls_recv
	jmp	h_recv_raw
; the upstream side: a socket, or a stream on an HTTP/2 connection
h_recv_up:
	mov	eax,[g_up_first]		; an answer's first read (g_up_first),
	mov	dword [g_up_first],0		; taken here whatever reads it
	mov	[g_up_cur],eax
	test	byte [g_ad_rep+rbx],ADREP_P
	jnz	addon_replay
	sess_ptr
	test	dword [rax+S_FLAGS],SF_CACHED
	jnz	cache_recv			; the backend is a block of memory
	test	dword [rax+S_FLAGS],SF_FILE
	jnz	file_recv			; or a file
	test	dword [rax+S_FLAGS],SF_IDEMS
	jnz	idem_recv			; or a kept answer
	test	dword [rax+S_FLAGS],SF_UPH2
	jnz	h2u_recv
	cmp	byte [g_uph3+rbx],0
	jne	h3u_recv			; or a stream on an HTTP/3 connection
	call	fcgi_active
	test	eax,eax
	jnz	fcgi_recv			; FastCGI: records, read back as HTTP/1.1
	; from the socket: on epoll, an answer's first read waits for its event
	; (the request has just gone: a read now would say EAGAIN)
	cmp	dword [g_up_cur],0
	je	h_recv_raw
	cmp	dword [g_engine],ENGINE_EPOLL
	jne	h_recv_raw
	mov	eax,ebx
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	or	dword [rax+H_EPPEEK],HEP_UPWAIT
; the socket itself, whatever TLS is above it
h_recv_raw:
	cmp	dword [g_engine],ENGINE_EPOLL
	je	hep_recv
	; io_uring, an HTTP/1 client on a normal descriptor (plain or TLS): read
	; as epoll does, into a lent buffer (hot, last in first out) when its
	; bytes are there, a poll of the ring standing for epoll's event
	; (h_poll_arm)
	test	ecx,ecx
	jnz	.ring
	cmp	qword [g_lend_base],0
	je	.ring
	push	rax
	sess_ptr
	test	dword [rax+S_FLAGS],SF_RAW
	pop	rax
	jnz	hur_recv
.ring:
	test	ecx,ecx				; remember an upstream recv, for a kTLS drain retry
	jz	@f
	mov	eax,ebx
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	[rax+H_URBUF],rdi
	mov	[rax+H_URROOM],esi
@@:
	push	rdi
	push	rsi
	push	rcx
	mov	edi,OP_H_RECV_C
	test	ecx,ecx
	jz	@f
	mov	edi,OP_H_RECV_U
@@:
	mov	esi,ebx
	call	sess_sqe			; rax = SQE, rdx = session
	pop	rcx
	pop	rsi
	pop	rdi
	mov	byte [rax+SQE_OPCODE],IORING_OP_RECV
	mov	[rax+SQE_ADDR],rdi
	mov	[rax+SQE_LEN],esi
	mov	r8d,[g_h_peek]
	mov	[rax+SQE_OP_FLAGS],r8d
	cmp	byte [g_h_pf],0			; the client's next bytes after our
	je	@f				; answer: rarely there yet, so the poll
	mov	byte [g_h_pf],0			; first, not a read that only says
	test	ecx,ecx				; EAGAIN (a new connection's request is
	jnz	@f				; there already: read at once; a peek
	test	r8d,r8d				; reads what is there)
	jnz	@f
	mov	word [rax+SQE_IOPRIO],IORING_RECVSEND_POLL_FIRST
@@:
	mov	dword [g_h_peek],0
	jmp	h_sqe_fd

; io_uring, an HTTP/1 client (plain, or its TLS records) read in the ring.
; Between requests it holds no buffer (as on epoll: hep_lend_back) and its
; read takes one of the ring's provided buffers (group 0, 16 KiB: a head's
; most) when the bytes come; the completion copies them into a lent buffer
; and gives that one back. So the reads of a turn are done by the kernel
; in one go, with the turn's sends, and not one system call each (a poll's
; event, then a recvfrom), and an idle connection costs no buffer. A read
; under way (the rest of a head, a body) goes into the buffer it holds.
; ebx = session, rdi = where (an offset when it holds none), esi = room.
LEND_KEEP	:= 256		; buffers out in a worker below which a connection keeps its own
HUR_KEEP_LOAD	:= 16		; ... in a batch of that many completions at least
hur_recv:
	h_rec
	cmp	dword [g_h_peek],0
	jne	hep_recv			; (a peek: as epoll does)
	call	h_poll_disarm			; (the handshake's: not left armed)
	mov	dword [r15+H_EPPEEK],0
	mov	dword [r15+H_EPOP],1
	mov	dword [r15+H_EPSIDE],SIDE_CLIENT
	mov	[r15+H_EPBUF],rdi
	mov	[r15+H_EPLEN],esi
	cmp	qword [r15+H_BUF],0
	je	hur_submit
	call	hms_ws_armed			; a WebSocket read multishot: its buffer
	jnc	.back				; back always (its receive fills the ring's)
	; between requests: its buffer back, unless the worker is loaded (this
	; batch of completions HUR_KEEP_LOAD at least) and has few out: a busy
	; connection's next request soon takes one again, and the buffers that
	; go round sixty-four connections are out of the caches when their turn
	; comes. A light load (a million connections, a request each now and
	; then) keeps none: an idle connection holds no buffer
	cmp	dword [g_cq_batch],HUR_KEEP_LOAD
	jb	.back
	mov	eax,[g_lend_hw]
	sub	eax,[g_lend_top]
	cmp	eax,LEND_KEEP
	jb	hur_submit
.back:
	call	hep_lend_back
; the read of session ebx, as hur_recv left it (H_EP*)
hur_submit:
	h_rec
	call	hms_want			; (a multishot read: mshot.inc)
	jc	.taken
	cmp	qword [r15+H_BUF],0
	jne	.held
	mov	edi,OP_H_RECV_B
	mov	esi,ebx
	call	sess_sqe			; rax = SQE, rdx = the session
	mov	byte [rax+SQE_OPCODE],IORING_OP_RECV
	mov	qword [rax+SQE_ADDR],0
	h_rec
	mov	ecx,[r15+H_EPLEN]
	cmp	ecx,BUF_SIZE
	jbe	@f
	mov	ecx,BUF_SIZE
@@:
	mov	[rax+SQE_LEN],ecx
	mov	dword [rax+SQE_OP_FLAGS],0
	mov	word [rax+SQE_BUF_GROUP],0
	cmp	byte [g_h_pf],0			; (after an answer: the next request is
	je	@f				; rarely there yet, the poll first)
	mov	byte [g_h_pf],0
	mov	word [rax+SQE_IOPRIO],IORING_RECVSEND_POLL_FIRST
@@:
	xor	ecx,ecx
	call	h_sqe_fd
	or	byte [rax+SQE_FLAGS],IOSQE_BUFFER_SELECT
.taken:
	ret
.held:
	; a buffer kept (a request under way, kTLS records): into it
	mov	dword [r15+H_EPOP],0
	mov	rdi,[r15+H_EPBUF]
	mov	esi,[r15+H_EPLEN]
	xor	ecx,ecx
	jmp	h_recv_raw.ring

; its completion: r14 = bytes or -errno, r15d = the CQE's flags (the buffer)
on_h_recv_b:
	pbuf_taken
	mov	r13d,r15d
	mov	[g_cur_sess],ebx		; (for quarantine.inc, should it crash)
	call	sess_complete
	jc	.drop
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	h_rec
	cmp	r14,-ENOBUFS
	je	.no_buffer
	cmp	qword [r15+H_BUF],0		; its bytes came: a buffer for them
	jne	@f				; (its TLS record state back in it)
	call	lend_acquire
@@:
	test	r14,r14
	jle	.deliver
	test	r13d,IORING_CQE_F_BUFFER
	jz	.deliver
	call	.dest
	mov	esi,r13d
	shr	esi,IORING_CQE_BUFFER_SHIFT
	push	rsi
	sub	esi,[g_pbg+PG_BID0]
	mov	ecx,[g_pbg+PG_SHIFT]
	shl	rsi,cl
	add	rsi,[g_pbg+PG_BASE]
	mov	rcx,r14
	rep	movsb
	pop	rdi
	push	rbx
	call	buf_release
	pop	rbx
.deliver:
	h_rec
	mov	dword [r15+H_EPOP],0
	mov	rax,r14
	mov	edx,1
	xor	ecx,ecx
	jmp	hep_queue
.no_buffer:
	; the ring's buffers all out: more in it, else a lent buffer of its own
	lea	r9,[g_pbg]
	call	pbuf_grow
	jnc	hur_submit
	h_rec
	cmp	qword [r15+H_BUF],0
	jne	@f
	call	lend_acquire
@@:
	call	.dest
	mov	[r15+H_EPBUF],rdi
	jmp	hur_submit
; rdi = where the bytes go in its buffer (as hep_event: TLS records in their
; area, the plaintext's place kept). r15 = its record.
.dest:
	mov	rax,[r15+H_BUF]
	mov	ecx,[r15+H_INLEN]
	lea	rdi,[rax+rcx+HB_IN]
	cmp	dword [r15+H_UTLS],0
	je	@f
	mov	[r15+H_UDST],rdi
	mov	ecx,[r15+H_RXC]
	lea	rdi,[rax+rcx+HB_RXC]
@@:
	ret
.closing:
	call	.drop
	mov	edi,ebx
	jmp	session_maybe_free
.drop:
	mov	r15d,r13d
	jmp	release_cqe_buffer

; ebx = session, ecx = side, rdi = bytes, esi = length.
h_send:
	test	ecx,ecx
	jnz	h_send_up
	mov	eax,ebx				; bytes towards the client (access log)
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	r8d,esi
	add	[rax+H_XBYTES],r8
	call	h_send_clock			; (HTTP/2 and 3 streams too: their windows)
	push	rax
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H3S
	jnz	.h3
	test	dword [rax+S_FLAGS],SF_MIR
	jnz	.copy
	test	dword [rax+S_FLAGS],SF_H2S
	pop	rax
	jnz	h2s_send			; an HTTP/2 stream: frames on its connection
	cmp	dword [rax+H_UTLS],0
	jne	utls_send
	jmp	h_send_raw

.h3:
	pop	rax
	jmp	h3s_send			; an HTTP/3 stream: frames on its connection
.copy:
	pop	rax				; a copy's answer: as if sent
	sess_ptr
	test	dword [rax+S_FLAGS],SF_HEDGE
	jnz	hedge_send			; (or to the client, if it wins)
	xor	eax,eax
	mov	edx,2
	xor	ecx,ecx
	jmp	hep_queue
; rax = record (HS_SELF_SEND), ebx = its session, esi = the answer's
; length: CF when h_pipe_send will hold it (an HTTP/1 client's, another
; request read behind it, room). Keeps all but rdx.
h_pipe_holds:
	cmp	dword [rax+H_UTLS],0
	jne	.no
	test	dword [rax+H_FLAGS],HX_CLOSE
	jnz	.no
	mov	edx,[rax+H_INLEN]
	cmp	edx,[rax+H_INOFF]
	jbe	.no
	mov	edx,[rax+H_PIPEN]
	add	edx,esi
	cmp	edx,PIPE_CAP
	ja	.no
	push	rax
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H3S or SF_MIR or SF_H2S
	pop	rax
	jnz	.no
	stc
	ret
.no:
	clc
	ret

; ebx = an HTTP/1 client session, rdi = bytes, esi = how many: okena's own
; answer, with another request read behind it and room, is held at HB_PIPED
; and its send completes at once (CF). Else the bytes held go first: with
; these when they fit, rdi/esi then being all of it (NC), or alone, these
; sent when they are out (HS_PIPE_CHAIN, NC). Keeps rbx, ecx when NC.
h_pipe_send:
	h_rec
	mov	eax,[r15+H_PIPEN]
	cmp	dword [r15+H_UTLS],0		; (records: tls.inc writes its own)
	jne	.as_is
	cmp	dword [r15+H_STATE],HS_SELF_SEND
	jne	.not_held
	test	dword [r15+H_FLAGS],HX_CLOSE
	jnz	.not_held
	mov	edx,[r15+H_INLEN]
	cmp	edx,[r15+H_INOFF]
	jbe	.not_held			; nothing read behind it
	lea	edx,[rax+rsi]
	cmp	edx,PIPE_CAP
	ja	.not_held
	push	rsi
	mov	ecx,esi
	mov	rsi,rdi
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_PIPED+rax]
	call	copy_small
	pop	rax
	add	[r15+H_PIPEN],eax		; held: as if sent
	mov	edx,2
	xor	ecx,ecx
	call	hep_queue
	stc
	ret
.not_held:
	test	eax,eax
	jz	.as_is
	lea	edx,[rax+rsi]
	cmp	edx,PIPE_CAP
	ja	.chain
	push	rcx				; these after those held, all at once
	mov	ecx,esi
	mov	rsi,rdi
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_PIPED+rax]
	call	copy_small
	pop	rcx
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_PIPED
	mov	esi,edx
	mov	dword [r15+H_PIPEN],0
	clc
	ret
.chain:
	mov	rdx,[r15+H_BUF]			; those held first, these when they are out
	mov	[rdx+HB_PIPECP],rdi
	mov	[rdx+HB_PIPECL],esi
	mov	esi,[r15+H_STATE]
	mov	[rdx+HB_PIPECS],esi
	mov	dword [r15+H_STATE],HS_PIPE_CHAIN
	lea	rdi,[rdx+HB_PIPED]
	mov	esi,eax
	mov	dword [r15+H_PIPEN],0
.as_is:
	clc
	ret

; the upstream side: a socket, or a stream on an HTTP/2 connection
h_send_up:
	cmp	byte [g_uph3+rbx],0
	jne	h3u_send			; (a stream on an HTTP/3 connection)
	sess_ptr
	test	dword [rax+S_FLAGS],SF_UPH2
	jz	@f
	mov	eax,ebx				; gRPC-Web text: its body decoded first
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	cmp	dword [rax+H_STATE],HS_SEND_HEAD
	je	h2u_send
	cmp	byte [rax+H_GWEB],4
	je	gweb_send_up
	jmp	h2u_send
@@:
	call	fcgi_active
	test	eax,eax
	jnz	fcgi_send			; FastCGI: in records
; the socket itself (to the client, through h_pipe_send: answers held for
; pipelined requests)
h_send_raw:
	test	ecx,ecx
	jnz	h_send_sock
	call	h_pipe_send
	jnc	h_send_sock
	ret
H_SEND_NOW	:= 1024
h_send_sock:
	cmp	dword [g_engine],ENGINE_EPOLL
	je	hep_send
	mov	eax,ebx
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	[rax+H_SPTR],rdi
	mov	[rax+H_SLEN],esi
	mov	[rax+H_SSIDE],ecx
	; io_uring, a client's normal descriptor: written now while the bytes
	; are hot, the completion queued as on epoll; what the socket will not
	; take yet goes to the ring
	test	ecx,ecx
	jnz	h_send_more
	cmp	esi,H_SEND_NOW			; (a short one: the ring's batch is
	jae	@f				; cheaper than a call of its own, when
	cmp	dword [g_cq_batch],2		; there is a batch: a light load's
	ja	h_send_more			; answer goes now)
@@:
	mov	r8,rax
	mov	rax,[r8+H_BUF]			; (a request with a hedge alive: its
	cmp	dword [rax+HB_HLIVE],0		; copy's answer goes its own way)
	jne	h_send_more
	sess_ptr
	test	dword [rax+S_FLAGS],SF_RAW
	jz	h_send_more
	mov	edi,[rax+S_CLIENT]
.try:
	push	rdi
	push	r8
	mov	rsi,[r8+H_SPTR]
	mov	edx,[r8+H_SLEN]
	mov	r10d,MSG_NOSIGNAL or MSG_DONTWAIT
	xor	r9d,r9d
	push	r8
	xor	r8d,r8d
	mov	eax,SYS_sendto
	syscall
	pop	r8
	pop	r8
	pop	rdi
	cmp	rax,-EAGAIN
	je	h_send_more			; (the ring sends the rest)
	cmp	rax,-EINTR
	je	.try
	test	rax,rax
	jle	.failed
	add	[r8+H_SPTR],rax
	sub	[r8+H_SLEN],eax
	jnz	.try
	xor	eax,eax
	jmp	.queue
.failed:
	mov	rax,-1
.queue:
	mov	edx,2
	xor	ecx,ecx
	jmp	hep_queue

; post (the rest of) the session's pending send
h_send_more:
	mov	r8d,ebx
	shl	r8,H_SHIFT
	add	r8,[g_http_base]
	mov	ecx,[r8+H_SSIDE]
	push	r8
	push	rcx
	mov	edi,OP_H_SEND_C
	test	ecx,ecx
	jz	@f
	mov	edi,OP_H_SEND_U
@@:
	mov	esi,ebx
	call	sess_sqe
	pop	rcx
	pop	r8
	mov	byte [rax+SQE_OPCODE],IORING_OP_SEND
	mov	rsi,[r8+H_SPTR]
	mov	[rax+SQE_ADDR],rsi
	mov	esi,[r8+H_SLEN]
	mov	[rax+SQE_LEN],esi
	add	[g_sq_sbytes],rsi		; (ring_get_sqe: submitted while hot)
	mov	dword [rax+SQE_OP_FLAGS],MSG_NOSIGNAL
	mov	rsi,[r8+H_SPTR]			; from the answer arena: never left waiting
	lea	rdi,[g_arn]			; in the kernel on a full socket (its bytes
	sub	rsi,rdi				; would hold the arena's oldest): what it
	cmp	rsi,ARN_SIZE			; does not take at once moves to OUT
	jae	h_sqe_fd			; (on_h_send_c)
	mov	dword [rax+SQE_OP_FLAGS],MSG_NOSIGNAL or MSG_DONTWAIT

; rax = SQE, rdx = session, ecx = side: the descriptor and its flags.
h_sqe_fd:
	test	ecx,ecx
	jnz	.upstream
	mov	ecx,[rdx+S_CLIENT]
	mov	[rax+SQE_FD],ecx
	mov	byte [rax+SQE_FLAGS],IOSQE_FIXED_FILE
	client_sqe rdx
	ret
.upstream:
	mov	ecx,[g_upslot+rbx*4]
	mov	[rax+SQE_FD],ecx
	mov	byte [rax+SQE_FLAGS],IOSQE_FIXED_FILE
	ret

; ebx = session: a connection to a server of its pool, an idle one from
; that server's pool when there is one.
h_connect:
	mov	byte [g_up_peek+rbx],0
	sess_ptr
	mov	ecx,[rax+S_POOL]
	imul	rcx,rcx,PL_SIZE
	lea	rdx,[g_pools]
	cmp	dword [rdx+rcx+PL_H2],0
	je	@f
	mov	dword [rax+S_STATE],ST_CONNECTING
	jmp	h2u_connect			; `protocol h2`: a stream on a shared connection
@@:
	cmp	dword [rdx+rcx+PL_H3],0
	je	@f
	mov	dword [rax+S_STATE],ST_CONNECTING
	jmp	h3u_connect			; `protocol h3`: a stream on a QUIC connection
@@:
	push	r12
	push	r13
	sess_ptr
	mov	r12,rax
	mov	dword [r12+S_STATE],ST_CONNECTING
	h_rec
	mov	dword [r15+H_UPKTLS],0
	call	pick_key_http
	call	sticky_pick			; a client kept on its server
	cmp	eax,NIL
	je	.balanced
	test	dword [r15+H_FLAGS],HX_NOPOOL
	jz	.picked
	mov	[g_force_server],eax		; (an upgrade, say: its own connection)
	jmp	.connect
.balanced:
	test	dword [r15+H_FLAGS],HX_NOPOOL
	jnz	.connect
	mov	edi,[r12+S_POOL]
	mov	esi,NIL
	test	dword [r15+H_FLAGS],HX_AVOID
	jz	@f
	and	dword [r15+H_FLAGS],not HX_AVOID
	mov	esi,[r12+S_SERVER]		; a retry: another server if there is one
@@:
	call	server_pick
.picked:
	cmp	eax,NIL
	je	.none
	mov	r13d,eax
	mov	edi,eax
	call	sv_claim			; full since chosen: it waits its turn
	jc	.claimed
.none:
	cmp	dword [g_pick_full],0
	je	.connect			; (no address yet: the connect path says why)
	pop	r13				; full, or others wait first: in line
	pop	r12
	jmp	http_connect_failed
.claimed:
	mov	edi,r13d
	call	pool_take
	cmp	eax,NIL
	jne	.reuse
	mov	edi,r13d
	call	sv_unclaim			; a new connection claims its own
	jmp	.fresh
.reuse:
	mov	[r12+S_SERVER],r13d
	call	h_stamp_gen
	or	dword [r12+S_FLAGS],SF_COUNTED or SF_UP_OPEN
	mov	dword [r12+S_STATE],ST_OPEN
	h_rec
	or	dword [r15+H_FLAGS],HX_REUSED
	mov	r8d,[r12+S_POOL]		; a reused TLS upstream is already a kTLS socket
	imul	r8,r8,PL_SIZE
	lea	rcx,[g_pools]
	cmp	dword [rcx+r8+PL_TLS],0
	je	@f
	mov	dword [r15+H_UPKTLS],1
@@:
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.epoll_reuse
	mov	[g_upslot+rbx*4],eax
	pop	r13
	pop	r12
	cmp	byte [g_take_peek],0
	je	http_connected
	; parked since the last tick, so not watched: whether the backend
	; closed it or wrote to it meanwhile (on_h_peek). A request without a
	; body goes in the same submission, right behind the peek (it may be
	; sent again: http_send_plain); one with a body waits for it.
	h_rec
	mov	byte [g_up_peek+rbx],UPK_WAIT
	test	dword [r15+H_FLAGS],HX_NOBODY
	jz	@f
	mov	byte [g_up_peek+rbx],UPK_BESIDE
	call	.peek
	jmp	http_connected
@@:
.peek:
	mov	edi,OP_H_PEEK
	mov	esi,ebx
	call	sess_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_RECV
	lea	rcx,[g_peek_byte]
	mov	[rax+SQE_ADDR],rcx
	mov	dword [rax+SQE_LEN],1
	mov	dword [rax+SQE_OP_FLAGS],MSG_PEEK or MSG_DONTWAIT
	mov	ecx,SIDE_UP
	jmp	h_sqe_fd
.epoll_reuse:
	mov	[r12+S_UPFD],eax
	; its owner, in memory (registered once: EK_UPFD)
	mov	edi,eax
	call	upfd_own_session
	pop	r13
	pop	r12
	jmp	http_connected
.fresh:
	mov	[g_force_server],r13d		; the server just picked, not another
	call	h_stamp_gen
.connect:
	h_rec
	and	dword [r15+H_FLAGS],not HX_REUSED
	pop	r13
	pop	r12
	cmp	dword [g_engine],ENGINE_EPOLL
	je	hep_connect
	mov	edi,ebx
	jmp	session_connect

; ebx = session: its upstream connection goes to its server's pool (or
; is closed when the pool is full). Keeps rbx.
h_park:
	cmp	byte [g_uph3+rbx],0
	jne	h3u_detach			; an HTTP/3 stream: it leaves its connection
	sess_ptr
	test	dword [rax+S_FLAGS],SF_UPH2
	jnz	h2u_detach			; a stream: it leaves its connection
	push	r12
	sess_ptr
	mov	r12,rax
	test	dword [r12+S_FLAGS],SF_UP_OPEN
	jz	.done
	mov	esi,[g_upslot+rbx*4]
	cmp	dword [g_engine],ENGINE_EPOLL
	jne	@f
	mov	esi,[r12+S_UPFD]
@@:
	mov	edi,[r12+S_SERVER]
	mov	eax,ebx
	shl	rax,HB_SHIFT
	add	rax,[g_hbuf_base]
	mov	eax,[rax+HB_SVGEN]
	cmp	eax,[g_sv_gen+rdi*4]
	jne	.full				; its slot has another address now: not kept
	call	pool_put
	jc	.full
	and	dword [r12+S_FLAGS],not SF_UP_OPEN
	call	session_uncount
.done:
	pop	r12
	ret
.full:
	pop	r12
	jmp	h_upclose

; ebx = session, r13d = the server its upstream is for: the slot's
; generation, so that a connection made for an address its slot no longer has
; is never kept for reuse. Keeps all.
h_stamp_gen:
	push	rcx
	push	rdx
	mov	ecx,[g_sv_gen+r13*4]
	mov	edx,ebx
	shl	rdx,HB_SHIFT
	add	rdx,[g_hbuf_base]
	mov	[rdx+HB_SVGEN],ecx
	pop	rdx
	pop	rcx
	ret

; ebx = session: close its upstream connection (nothing in flight on it).
; Keeps rbx.
h_upclose:
	cmp	byte [g_uph3+rbx],0
	jne	h3u_detach			; an HTTP/3 stream: it leaves its connection
	sess_ptr
	test	dword [rax+S_FLAGS],SF_UPH2
	jnz	h2u_detach
	push	r12
	sess_ptr
	mov	r12,rax
	test	dword [r12+S_FLAGS],SF_UP_OPEN
	jz	.done
	and	dword [r12+S_FLAGS],not SF_UP_OPEN
	call	session_uncount
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.epoll
	; a read may still wait on it (a timeout): cancel it, then close;
	; a close alone would leave that read hanging on the socket. Not
	; linked: a cancel runs at submission, while a linked close would wait
	; for task work, after the slot (freed below) may hold a new socket.
	; (by user_data, the upstream's ops in flight, the kernel finds them at
	; once; by descriptor, it looks at every request of the ring, only when
	; the session has more in flight than it knows of)
	mov	rdx,SOPS_UP
	mov	ecx,OP_IGNORE
	call	sess_cancel_ops
	jnc	.cancelled
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_ASYNC_CANCEL
	mov	ecx,[g_upslot+rbx*4]
	mov	[rax+SQE_FD],ecx
	mov	dword [rax+SQE_OP_FLAGS],IORING_ASYNC_CANCEL_FD or IORING_ASYNC_CANCEL_FD_FIXED or IORING_ASYNC_CANCEL_ALL
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
.cancelled:
	mov	edi,OP_S_CLOSE
	mov	esi,ebx
	call	sess_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_CLOSE
	mov	ecx,[g_upslot+rbx*4]
	inc	ecx
	mov	[rax+SQE_FILE_INDEX],ecx
	mov	edi,[g_upslot+rbx*4]
	call	upslot_free
	jmp	.done
.epoll:
	mov	edi,[r12+S_UPFD]
	mov	eax,SYS_close
	syscall
.done:
	pop	r12
	ret

bss
	g_peek_byte	db ?
	g_up_peek	rb 1 shl 20	; a session's peek of its pooled connection: UPK_*
end bss
UPK_WAIT	:= 1		; the request waits for it
UPK_BESIDE	:= 2		; the request went right behind it
UPK_BAD		:= 3		; and the connection was closed or dirty: send it again

; A pooled connection's peek (h_connect): -EAGAIN, nothing there, and the
; request goes (or went); a FIN, an error or bytes the backend had no reason
; to send, and it is closed and another one found (for a request already
; sent behind the peek: when that send is done, http_send_plain).
on_h_peek:
	mov	[g_cur_sess],ebx
	call	sess_complete
	jc	.out
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	movzx	eax,byte [g_up_peek+rbx]
	mov	byte [g_up_peek+rbx],0
	cmp	r14,-EAGAIN
	je	.clean
	cmp	eax,UPK_BESIDE
	jne	.another
	mov	byte [g_up_peek+rbx],UPK_BAD
	ret
.clean:
	cmp	eax,UPK_WAIT
	je	http_connected
	ret
.another:
	cmp	eax,UPK_WAIT
	jne	.out
	call	h_upclose
	h_rec
	and	dword [r15+H_FLAGS],not HX_REUSED
	mov	dword [r15+H_STATE],HS_CONNECT
	jmp	h_connect
.closing:
	mov	edi,ebx
	jmp	session_maybe_free
.out:
	ret

; completions: ebx = session, r12d = generation, r14 = res
on_h_recv_c:
	xor	ecx,ecx
	jmp	on_h_recv
on_h_recv_u:
	mov	ecx,SIDE_UP
on_h_recv:
	mov	[g_cur_sess],ebx		; (for quarantine.inc, should it crash)
	push	rcx
	call	sess_complete
	pop	rcx
	jc	.out
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	test	ecx,ecx
	jz	.deliver
	; a read of a backend let go meanwhile (h_upclose: a hedge won, say),
	; completed before its cancel: not this exchange's, nor the next's (it
	; read as the client's next request)
	test	dword [rax+S_FLAGS],SF_UP_OPEN or SF_CACHED or SF_FILE or SF_IDEMS
	jz	.out
	cmp	r14,-5				; -EIO: a kTLS control record is next
	jne	.deliver
	h_rec
	cmp	dword [r15+H_UPKTLS],0
	je	.deliver
	jmp	http_updrain
.deliver:
	mov	rax,r14
	jmp	http_recv_done
.closing:
	mov	edi,ebx
	jmp	session_maybe_free
.out:
	ret

on_h_send_u:
	mov	[g_cur_sess],ebx		; (for quarantine.inc, should it crash)
	call	sess_complete
	jc	on_h_send_c.out
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	on_h_send_c.closing
	test	dword [rax+S_FLAGS],SF_UP_OPEN	; (a send to a backend let go: its
	jz	on_h_send_c.out			; end is nobody's, as on_h_recv's)
	jmp	on_h_send_c.sent
on_h_send_c:
	mov	[g_cur_sess],ebx		; (for quarantine.inc, should it crash)
	call	sess_complete
	jc	.out
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	mov	ecx,ebx			; (its buffer given back while it went:
	shl	ecx,4				; one again, h2d.inc)
	test	byte [g_hms+rcx+HMS_FL],HMF_DET
	jz	.sent
	call	h1d_attach
.sent:
	mov	r8d,ebx
	shl	r8,H_SHIFT
	add	r8,[g_http_base]
	mov	ecx,[r8+H_SSIDE]
	cmp	r14,-EAGAIN
	je	.arena_wait
	test	r14,r14
	jle	.failed
	add	[r8+H_SPTR],r14
	sub	[r8+H_SLEN],r14d
	jnz	.more				; partly sent: the rest
	xor	eax,eax
	jmp	http_send_done
.arena_wait:
	call	.arena_out			; (only an arena's send says EAGAIN)
	jc	.failed
	jmp	.clocked
.more:
	call	.arena_out
	jc	h_send_more
.clocked:
	mov	eax,ebx				; (the rest from OUT waits on the client:
	shl	rax,H_SHIFT			; its clock now, h_send_clock's)
	add	rax,[g_http_base]
	call	h_send_clock.arm
	jmp	h_send_more
; r8 = record: the rest of an answer sent from the arena, when it is one,
; into OUT (a client that does not read holds its own buffer, not the
; arena's oldest bytes), its arena share given back. CF: not the arena's.
.arena_out:
	mov	rsi,[r8+H_SPTR]
	lea	rdi,[g_arn]
	mov	rax,rsi
	sub	rax,rdi
	cmp	rax,ARN_SIZE
	jae	.not_arena
	push	rcx
	mov	rdi,[r8+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	mov	[r8+H_SPTR],rdi
	mov	ecx,[r8+H_SLEN]
	rep	movsb
	pop	rcx
	call	arn_release			; (keeps all but rax, rdx)
	clc
	ret
.not_arena:
	stc
	ret
.failed:
	mov	rax,-1
	jmp	http_send_done
.closing:
	mov	eax,ebx
	shl	eax,4
	and	byte [g_hms+rax+HMS_FL],not HMF_DET
	mov	r8d,ebx				; a TLS send in flight: its arena slot
	shl	r8,H_SHIFT			; (H_SPTR names one only while its send
	add	r8,[g_http_base]		; runs: utls_tx_done clears it)
	cmp	dword [r8+H_SSIDE],SIDE_CLIENT
	jne	@f
	cmp	dword [r8+H_UTLS],0
	je	@f
	mov	rdi,[r8+H_SPTR]
	call	txa_release
	mov	qword [r8+H_SPTR],0
@@:
	mov	edi,ebx
	jmp	session_maybe_free
.out:
	ret

; ------------------------------------------------------------------ epoll
;
; An operation is tried at once; when the socket is not ready it waits
; for the event. A result available at once is queued and delivered by
; the main loop (ep_http_ready), never from inside the call, so a long
; body does not turn into deep recursion.

H_SSIDE		:= 68		; d: side of the pending send
H_EPOP		:= 136		; d: 0 none, 1 recv waiting, 2 send waiting, 3 sendfile waiting (zc.inc)
H_EPSIDE	:= 140
H_EPBUF		:= 144		; q: receive buffer
H_EPLEN		:= 152		; d: its room
H_READY		:= 156		; d: queued result's kind (1 recv, 2 send), 0 none
H_RSIDE		:= 160
H_RESULT	:= 168		; q
H_RNEXT		:= 176		; d: ready queue link
H_EPPEEK	:= 392		; d: MSG_PEEK for the waiting receive, or 0; HEP_DRY
HEP_DRY		:= 0x80000000	; H_EPPEEK: the client's last read came short (hep_recv)
HEP_UPWAIT	:= 1 shl 30	; H_EPPEEK: the request has just gone: its answer cannot be
				; there yet; its first bytes bring an event (registered once,
				; edge-triggered) and that reads (hep_event)
H_RGEN		:= 180		; d: generation when queued
assert H_RCK + CK_SIZE <= H_EPOP

bss
end bss
hot
	align 4
	g_hready_head	dd ?
end hot
bss
end bss
hot
	align 4
	g_hready_tail	dd ?
end hot
bss
end bss
hot
	align 4
	g_hsd_head	dd ?			; hep_send while g_hs_defer: answers to write at
end hot
bss
end bss
hot
	align 4
	g_hsd_tail	dd ?			; the phase's end (hep_flush), NIL = none
end hot
bss
end bss
hot
	align 1
	g_hs_defer	db ?
end hot
bss
	align 8
	g_hs_link	rq 1 shl 20		; a session's: d next, d generation
end bss
hot
	align 4
	g_hlater_head	dd ?			; hep_later: for the next turn
end hot
bss
end bss
hot
	align 4
	g_hlater_tail	dd ?
end hot
bss
end bss
hot
	align 4
	g_hr_left	dd ?			; ep_http_ready: deliveries left this turn
end hot
bss
end bss
hot
	align 1
	g_hr_nolater	db ?			; (h2_process_all's: the later list stays for the next turn)
end hot
bss
end bss
hot
	align 4
	g_hq_later	dd ?			; 1: hep_queue delivers on the next turn of the
end hot
bss
						; loop, not in this one's ep_http_ready: a body
						; sent a share at a time (zero copy with epoll) to
						; a client that keeps up would otherwise keep the
						; loop from its events and its tick for as long as
						; it goes (ticks 250 ms late, the overload manager
						; shedding)
	g_force_server	dd ?		; NIL, or the server the next connect uses
end bss
hot
	align 4
	g_h_peek	dd ?		; MSG_PEEK for the next h_recv, once
end hot
bss
end bss
hot
	align 1
	g_h_pf		db ?		; the next h_recv follows an answer (http_next_request)
end hot
bss
	g_up_first	dd ?		; the next h_recv_up is an answer's first read
	g_up_cur	dd ?		; (h_recv_up: this one is)
end bss

; edi = fd, esi = events, rdx = data: change a registration.
ep_mod:
	sub	rsp,16
	mov	[rsp],esi
	mov	[rsp+4],rdx
	mov	r10,rsp
	mov	edx,edi
	mov	edi,[g_epfd]
	mov	esi,3				; EPOLL_CTL_MOD
	mov	eax,SYS_epoll_ctl
	syscall
	add	rsp,16
	ret

; ebx = session, ecx = side: the socket.
hep_fd:
	sess_ptr
	test	ecx,ecx
	jnz	@f
	mov	eax,[rax+S_CLIENT]
	ret
@@:
	mov	eax,[rax+S_UPFD]
	ret

hep_recv:
	h_rec
	mov	eax,[g_h_peek]
	test	eax,eax
	jnz	.try
	test	ecx,ecx				; (SIDE_CLIENT)
	jz	@f
	btr	dword [r15+H_EPPEEK],30		; HEP_UPWAIT: the answer, once it comes
	jc	.wait_event
	jmp	.try
@@:
	test	dword [r15+H_EPPEEK],HEP_DRY
	jz	.try
.wait_event:
	; the client's last read took all there was (it came short): this one
	; would only say EAGAIN - the next bytes bring an event (edge-triggered),
	; and that tries it (hep_event). One call less a request.
	mov	dword [r15+H_EPPEEK],0
	mov	dword [r15+H_EPOP],1
	mov	[r15+H_EPSIDE],ecx
	mov	[r15+H_EPBUF],rdi
	mov	[r15+H_EPLEN],esi
	call	h_poll_arm
	jmp	hep_lend_back
.try:
	test	ecx,ecx				; a client with no buffer (lent ones,
	jnz	@f				; proxy.inc lend_get): one for this read
	cmp	qword [r15+H_BUF],0
	jne	@f
	push	rax
	push	rcx
	call	lend_acquire
	add	rdi,rax
	pop	rcx
	pop	rax
@@:
	mov	[r15+H_EPPEEK],eax
	mov	dword [g_h_peek],0
	mov	dword [r15+H_EPOP],1
	mov	[r15+H_EPSIDE],ecx
	mov	[r15+H_EPBUF],rdi
	mov	[r15+H_EPLEN],esi
	jmp	hep_try_recv

; Try the waiting receive of session ebx. Queues the result unless the
; socket has nothing yet.
hep_try_recv:
	h_rec
	mov	ecx,[r15+H_EPSIDE]
	call	hep_fd
	mov	edi,eax
	mov	rsi,[r15+H_EPBUF]
	mov	edx,[r15+H_EPLEN]
	mov	r10d,[r15+H_EPPEEK]
	and	r10d,not (HEP_DRY or HEP_UPWAIT)
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_recvfrom		; a read, or a peek
	syscall
	cmp	rax,-EAGAIN
	je	.wait
	cmp	rax,-EINTR
	je	hep_try_recv
	cmp	rax,-5				; -EIO: a kTLS control record is next
	je	.control
	; a client's read that came short took all the socket had (hep_recv)
	and	dword [r15+H_EPPEEK],not HEP_DRY
	test	rax,rax
	jle	.result
	cmp	dword [r15+H_EPSIDE],SIDE_CLIENT
	jne	.result
	cmp	dword [r15+H_EPPEEK],0
	jne	.result
	cmp	eax,[r15+H_EPLEN]
	jae	.result
	mov	dword [r15+H_EPPEEK],HEP_DRY
.result:
	mov	dword [r15+H_EPOP],0
	mov	edx,1
	mov	ecx,[r15+H_EPSIDE]
	jmp	hep_queue
.wait:
	call	h_poll_arm
	jmp	hep_lend_back
; on a kTLS upstream, a NewSessionTicket: consume it with recvmsg (a
; control buffer makes the kernel hand the record over), discard it and
; read again (as http_updrain on io_uring)
.control:
	cmp	dword [r15+H_EPSIDE],0
	je	.result
	cmp	dword [r15+H_UPKTLS],0
	je	.result
	sess_ptr
	mov	edi,[rax+S_UPFD]
	mov	r8,[r15+H_BUF]
	lea	rax,[r8+HB_UDISC]		; iovec -> the discard buffer
	mov	[r8+HB_UIOV],rax
	mov	qword [r8+HB_UIOV+8],4096
	mov	qword [r8+HB_UMSG],0		; msg_name
	mov	qword [r8+HB_UMSG+8],0		; msg_namelen
	lea	rax,[r8+HB_UIOV]
	mov	[r8+HB_UMSG+16],rax		; msg_iov
	mov	qword [r8+HB_UMSG+24],1		; msg_iovlen
	lea	rax,[r8+HB_UCTL]
	mov	[r8+HB_UMSG+32],rax		; msg_control
	mov	qword [r8+HB_UMSG+40],64	; msg_controllen
	mov	dword [r8+HB_UMSG+48],0		; msg_flags
	lea	rsi,[r8+HB_UMSG]
	mov	edx,MSG_DONTWAIT
	mov	eax,SYS_recvmsg
	syscall
	cmp	rax,-EAGAIN
	je	.wait
	cmp	rax,-EINTR
	je	.control
	test	rax,rax
	jns	hep_try_recv			; consumed: the read the proxy wanted
	mov	rax,-5
	jmp	.result

; io_uring: a client's read waits (hep_recv, hep_try_recv): a poll on its
; socket brings hep_event as epoll's event would. Multishot, armed once and
; left armed (as an epoll registration is): each arrival of bytes completes
; it again, ignored when no read waits (the next read tries at once, as on
; epoll). ebx, r15. Keeps all but rax, rdx, r8.
h_poll_arm:
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.out
	cmp	dword [r15+H_EPSIDE],SIDE_CLIENT
	jne	.out
	bt	qword [g_sops+rbx*8],OP_H_POLL
	jc	.out
	push	rdi
	push	rsi
	push	rcx
	mov	edi,OP_H_POLL
	mov	esi,ebx
	call	sess_sqe			; (rdx = the session)
	mov	byte [rax+SQE_OPCODE],IORING_OP_POLL_ADD
	mov	ecx,[rdx+S_CLIENT]		; (a normal descriptor: SF_RAW)
	mov	[rax+SQE_FD],ecx
	mov	dword [rax+SQE_OP_FLAGS],POLLIN or EPOLLRDHUP
	mov	dword [rax+SQE_LEN],IORING_POLL_ADD_MULTI
	pop	rcx
	pop	rsi
	pop	rdi
.out:
	ret

; ebx = session: its poll (h_poll_arm, a TLS handshake's peeks) cancelled
; when armed: the ring reads it from now on (hur_recv), and a poll left armed
; held a request in the kernel a connection, and completed again at each of
; its requests for nothing. Its completion says -ECANCELED (on_h_poll).
; Keeps all but rax, rcx, rdx, r8.
h_poll_disarm:
	bt	qword [g_sops+rbx*8],OP_H_POLL
	jnc	.out
	push	rdi
	push	rsi
	call	ring_get_sqe
	mov	r8,rax
	mov	edi,OP_H_POLL
	mov	esi,ebx
	call	sess_user_data			; what it was armed as
	mov	byte [r8+SQE_OPCODE],IORING_OP_ASYNC_CANCEL
	mov	[r8+SQE_ADDR],rax
	mov	dword [r8+SQE_OP_FLAGS],0
	mov	rax,OP_IGNORE shl 56
	mov	[r8+SQE_USER_DATA],rax
	pop	rsi
	pop	rdi
.out:
	ret

; its completion: r14 = the events or -errno, r15d = the CQE's flags (more
; to come: it is still armed, nothing in flight changes)
on_h_poll:
	test	r15d,IORING_CQE_F_MORE
	jz	.last
	sess_ptr
	mov	ecx,[rax+S_GEN]
	and	ecx,0xFFFFFF
	cmp	ecx,r12d
	jne	.out
	jmp	.got
.last:
	call	sess_complete
	jc	.out
.got:
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	cmp	dword [rax+S_STATE],ST_FREE
	je	.out
	mov	edi,r14d
	test	r14,r14
	jns	@f
	cmp	r14,-ECANCELED			; (cancelled: nothing to tell)
	je	.out
	mov	edi,EPOLLERR			; (failed: the read says why)
@@:
	xor	r8d,r8d
	jmp	hep_event			; (HTTP/2: h2_ep_event, from there)
.closing:
	test	r15d,IORING_CQE_F_MORE
	jnz	.out				; (its last completion frees it)
	mov	edi,ebx
	jmp	session_maybe_free
.out:
	ret

; nothing yet: a client between requests gives its lent buffer back (the
; event lends one again, hep_event). r15 = its record.
hep_lend_back:
	cmp	dword [r15+H_EPSIDE],SIDE_CLIENT
	jne	.out
	cmp	dword [r15+H_STATE],HS_HEAD
	je	@f
	cmp	dword [r15+H_STATE],HS_WS	; (a WebSocket between messages too)
	jne	.out
@@:
	cmp	dword [r15+H_INLEN],0
	jne	.out
	cmp	dword [r15+H_PIPEN],0
	jne	.out
	test	dword [r15+H_EPPEEK],not HEP_DRY
	jnz	.out
	cmp	dword [r15+H_UTLS],0
	jne	.tls
	sess_ptr			; (TLS with the kernel's records, 1.2 among them:
	mov	eax,[rax+S_LST]			; its state stays where it is)
	imul	rax,rax,LS_SIZE
	cmp	dword [g_listeners+rax+LS_TLS],0
	jne	.out
	mov	rdi,[r15+H_BUF]
	call	lend_put
	jnc	.out
	mov	qword [r15+H_BUF],0
.out:
	ret
.tls:
	; TLS 1.3 records here: its record state kept apart, the buffer given
	; back (its own slot, after the handshake, once and for all)
	cmp	qword [g_lend_base],0
	je	.out
	cmp	dword [r15+H_RXC],0
	jne	.out
	cmp	dword [r15+H_PTLEN],0
	jne	.out
	cmp	dword [r15+H_TXLEN],0
	jne	.out
	mov	rdi,[r15+H_BUF]
	test	dword [rdi+HB_TS+TS_FLAGS],TF_T12 or TF_KTLS
	jnz	.out
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2C or SF_TUNNEL
	jnz	.out
	add	rdi,HB_TS
	call	tlsc_save
	mov	rdi,[r15+H_BUF]
	call	lend_put
	jc	.given
	mov	esi,1 shl HB_SHIFT		; its own slot: the handshake's pages back
	mov	edx,MADV_DONTNEED
	mov	eax,SYS_madvise
	syscall
.given:
	mov	qword [r15+H_BUF],0
	ret

hep_send:
	h_rec
	mov	[r15+H_SPTR],rdi
	mov	[r15+H_SLEN],esi
	mov	[r15+H_SSIDE],ecx
	mov	dword [r15+H_EPOP],2
	mov	[r15+H_EPSIDE],ecx
	; requests taken in a row (ep_main): their answers written after them all,
	; so the kernel's sends do not come between them (each put out of the
	; cache what the next request uses: okena's own state, its tables)
	cmp	byte [g_hs_defer],0
	je	hep_try_send
	cmp	ecx,SIDE_CLIENT
	jne	hep_try_send
	mov	eax,[r15+H_INOFF]		; (pipelined requests behind it: they come
	cmp	eax,[r15+H_INLEN]		; once this is written, so it goes now)
	jb	hep_try_send
	sess_ptr
	mov	eax,[rax+S_GEN]
	shl	rax,32
	mov	edx,NIL
	or	rax,rdx
	mov	[g_hs_link+rbx*8],rax
	mov	eax,[g_hsd_tail]
	cmp	dword [g_hsd_head],NIL
	jne	@f
	mov	[g_hsd_head],ebx
	mov	[g_hsd_tail],ebx
	ret
@@:
	mov	dword [g_hs_link+rax*8],ebx
	mov	[g_hsd_tail],ebx
	ret

; the answers hep_send kept: written now, in the order they came (a session
; gone, or whose send was taken some other way, is passed over)
hep_flush:
	cmp	dword [g_hsd_head],NIL
	je	.out
	push	rbx
	push	r15
.next:
	mov	ebx,[g_hsd_head]
	cmp	ebx,NIL
	je	.done
	mov	rcx,[g_hs_link+rbx*8]
	mov	[g_hsd_head],ecx
	shr	rcx,32
	sess_ptr
	cmp	ecx,[rax+S_GEN]
	jne	.next
	cmp	dword [rax+S_STATE],ST_FREE
	je	.next
	h_rec
	cmp	dword [r15+H_EPOP],2
	jne	.next
	call	hep_try_send
	jmp	.next
.done:
	mov	dword [g_hsd_tail],NIL
	pop	r15
	pop	rbx
.out:
	ret

; Write what is pending; queue the result once all is written or on an
; error.
hep_try_send:
	h_rec
.again:
	cmp	dword [r15+H_SLEN],0
	je	.done
	mov	ecx,[r15+H_EPSIDE]
	call	hep_fd
	mov	edi,eax
	mov	rsi,[r15+H_SPTR]
	mov	edx,[r15+H_SLEN]
	mov	r10d,MSG_NOSIGNAL		; send, not write: a socket's own call,
	xor	r8d,r8d				; past the files' layer (its position lock,
	xor	r9d,r9d				; its permission checks)
	mov	eax,SYS_sendto
	syscall
	cmp	rax,-ENOTSOCK
	jne	@f
	mov	edx,[r15+H_SLEN]		; (a pipe, a file: written)
	mov	eax,SYS_write
	syscall
@@:
	cmp	rax,-EAGAIN
	je	.wait
	cmp	rax,-EINTR
	je	.again
	test	rax,rax
	jle	.failed
	add	[r15+H_SPTR],rax
	sub	[r15+H_SLEN],eax
	jmp	.again
.done:
	xor	eax,eax
	jmp	.queue
.failed:
	mov	rax,-1
.queue:
	mov	dword [r15+H_EPOP],0
	mov	edx,2
	mov	ecx,[r15+H_EPSIDE]
	jmp	hep_queue
.wait:
	ret

; Queue a result: ebx = session, edx = kind, ecx = side, rax = result.
hep_queue:
	; the HTTP/2 stream h2_stream_new is starting: a head read or an answer
	; taken is kept for it, made when the exchange returns to it
	mov	r8d,[g_h2_now]
	test	r8d,r8d
	jz	.queue
	dec	r8d
	cmp	r8d,ebx
	jne	.queue
	cmp	edx,2
	ja	.queue
	cmp	dword [g_h2_pk],0
	jne	.queue
	cmp	dword [g_hq_later],0
	jne	.queue
	h_rec
	cmp	dword [r15+H_READY],0
	jne	.queue
	lea	r8d,[rdx+1]			; (the kind + 1: 0 and 1 a read, 2 sent)
	mov	[g_h2_pk],r8d
	mov	[g_h2_ps],ecx
	mov	[g_h2_pr],rax
	ret
.queue:
	h_rec
	mov	r8d,[r15+H_READY]		; queued already (a slot freed and reused
	mov	[r15+H_READY],edx		; before its delivery): it carries this one
	mov	[r15+H_RSIDE],ecx
	mov	[r15+H_RESULT],rax
	sess_ptr
	mov	eax,[rax+S_GEN]
	mov	[r15+H_RGEN],eax
	mov	r9d,[g_hq_later]		; for the next turn (hep_later); one
	mov	dword [g_hq_later],0		; thread: no locked exchange
	test	r8d,r8d
	jnz	.queued
	mov	dword [r15+H_RNEXT],NIL
	test	r9d,r9d
	jz	@f
	mov	eax,[g_hlater_tail]
	cmp	dword [g_hlater_head],NIL
	jne	.later
	mov	[g_hlater_head],ebx
	mov	[g_hlater_tail],ebx
	ret
.later:
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	[rax+H_RNEXT],ebx
	mov	[g_hlater_tail],ebx
	ret
@@:
	mov	eax,[g_hready_tail]
	cmp	dword [g_hready_head],NIL
	jne	@f
	mov	[g_hready_head],ebx
	mov	[g_hready_tail],ebx
	ret
@@:
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	[rax+H_RNEXT],ebx
	mov	[g_hready_tail],ebx
.queued:
	ret

; edi = a stream whose start just returned (h2_stream_new, h3_request_new),
; g_h2_now = it + 1 while it ran: the deliveries hep_queue kept for it made
; now, as they come (each may keep the next), H2_INLINE at most, the rest
; queued as usual. g_h2_now is 0 after.
hep_inline:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	[g_h2_isess],edi
	mov	dword [g_h2_left],H2_INLINE
.next:
	mov	edx,[g_h2_pk]
	test	edx,edx
	jz	.done
	mov	dword [g_h2_pk],0
	mov	ebx,[g_h2_isess]
	mov	ecx,[g_h2_ps]
	mov	rax,[g_h2_pr]
	dec	dword [g_h2_left]
	js	.queue				; (enough: the rest as usual)
	push	rax
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	pop	rax
	jne	.done
	h_rec
	cmp	edx,3				; (the kind + 1)
	je	.sent
	call	http_recv_done
	jmp	.next
.sent:
	call	http_send_done
	jmp	.next
.queue:
	mov	dword [g_h2_now],0
	dec	edx
	h_rec
	call	hep_queue
.done:
	mov	dword [g_h2_now],0
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; Main loop: deliver the queued results, and what they queue in turn, up to
; HR_BUDGET of them: the rest on the next turn of the loop (which does not sleep
; then). A body copied to a client that keeps up is a delivery for each piece, each
; queueing the next: without a bound the loop kept from its events and its tick for
; as long as it went (ticks 250 ms late, the overload manager shedding).
HR_BUDGET	:= 1024
HR_EVENT	:= 32		; (ep_http_ready_ev)

ep_http_ready:
	mov	eax,HR_BUDGET
	jmp	ep_http_ready_n
; after one event: what it read, while in the cache, and a few others; the
; rest at the turn's end (a turn that took up to HR_BUDGET deliveries after
; each of its events ran for a second under a flood of pipelined requests:
; a new connection waited that long for its accept)
ep_http_ready_ev:
	mov	eax,HR_EVENT
ep_http_ready_n:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	[g_hr_left],eax
.next:
	mov	ebx,[g_hready_head]
	cmp	ebx,NIL
	je	.done
	dec	dword [g_hr_left]
	js	.done
	h_rec
	mov	eax,[r15+H_RNEXT]
	mov	[g_hready_head],eax
	cmp	eax,NIL
	jne	@f
	mov	[g_hready_tail],eax
@@:
	mov	edx,[r15+H_READY]
	mov	dword [r15+H_READY],0
	sess_ptr
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r15+H_RGEN]
	jne	.next				; that session is gone
	cmp	dword [rax+S_STATE],ST_FREE
	je	.next
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.next
	mov	ecx,[r15+H_RSIDE]
	mov	rax,[r15+H_RESULT]
	cmp	edx,2
	je	.send
	cmp	edx,3
	je	.plain_recv
	cmp	edx,4
	je	.plain_send
	cmp	edx,5
	je	.counted
	call	http_recv_done
	jmp	.next
.counted:					; a body by splice: on, or done
	test	rax,rax
	jz	.counted_on
	call	http_counted_done
	jmp	.next
.counted_on:
	call	hep_counted_pump
	jmp	.next
.send:
	call	http_send_done
	jmp	.next
.plain_recv:					; user-space TLS: plaintext
	call	http_recv_plain
	jmp	.next
.plain_send:
	call	http_send_plain
	jmp	.next
.done:
	cmp	byte [g_hr_nolater],0
	jne	.none_later			; (h2_process_all's: the turn goes on)
	mov	eax,[g_hlater_head]		; what waited for this turn: the next one's
	cmp	eax,NIL
	je	.none_later
	mov	ecx,[g_hready_tail]
	cmp	dword [g_hready_head],NIL
	jne	@f
	mov	[g_hready_head],eax
	jmp	.joined
@@:
	shl	rcx,H_SHIFT
	add	rcx,[g_http_base]
	mov	[rcx+H_RNEXT],eax
.joined:
	mov	eax,[g_hlater_tail]
	mov	[g_hready_tail],eax
	mov	dword [g_hlater_head],NIL
	mov	dword [g_hlater_tail],NIL
.none_later:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; ep_dispatch, for a session of an http listener: edi = events, r8d = side.
hep_event:
	h_rec
	test	r8d,r8d				; the client's bytes came: its last read
	jnz	@f				; being short says nothing now (hep_recv)
	test	edi,EPOLLIN or EPOLLRDHUP or EPOLLHUP or EPOLLERR
	jz	@f
	and	dword [r15+H_EPPEEK],not HEP_DRY
@@:
	cmp	dword [r15+H_STATE],HS_H2
	je	h2_ep_event			; an HTTP/2 connection reads and writes at once
	test	dword [r15+H_FLAGS],HX_TSEND	; WebSocket over a stream: the backend's
	jz	@f				; socket has room again
	cmp	r8d,SIDE_UP
	jne	@f
	test	edi,EPOLLOUT or EPOLLERR or EPOLLHUP
	jz	@f
	push	rdi
	push	r8
	and	dword [r15+H_FLAGS],not HX_TSEND
	call	http_h2tun_pump
	pop	r8
	pop	rdi
	h_rec
@@:
	cmp	dword [r15+H_EPOP],0
	je	.out
	cmp	[r15+H_EPSIDE],r8d
	jne	.out
	cmp	dword [r15+H_EPOP],1
	je	.recv
	cmp	dword [r15+H_EPOP],4
	je	.counted
	test	edi,EPOLLOUT or EPOLLERR or EPOLLHUP
	jz	.out
	cmp	dword [r15+H_EPOP],3
	je	zc_ep_try			; zero copy: sendfile on (zc.inc)
	jmp	hep_try_send
.recv:
	test	edi,EPOLLIN or EPOLLRDHUP or EPOLLHUP or EPOLLERR
	jz	.out
	test	r8d,r8d
	jnz	hep_try_recv
	cmp	qword [r15+H_BUF],0
	jne	hep_try_recv
	call	lend_acquire			; its bytes came: a buffer for them
	mov	ecx,[r15+H_INLEN]
	lea	rdx,[rax+rcx+HB_IN]
	cmp	dword [r15+H_UTLS],0
	je	@f
	mov	[r15+H_UDST],rdx		; TLS: plaintext there, the records in
	mov	ecx,[r15+H_RXC]			; its record area
	lea	rdx,[rax+rcx+HB_RXC]
@@:
	mov	[r15+H_EPBUF],rdx
	jmp	hep_try_recv
.counted:					; the body by splice (counted.inc)
	mov	dword [r15+H_EPOP],0
	jmp	hep_counted_pump
.out:
	ret

; ebx = session: connect (state set by h_connect).
hep_connect:
	mov	edi,ebx
	jmp	ep_connect

; rax = record of a client (HTTP/1.1, or a stream of 2 or 3): writing an answer,
; each piece starts the clock of body_idle again: a client that takes no byte
; (or gives no window) for that long is closed, or its stream (a slow read holds
; the connection and its backend's). Keeps the registers.
h_send_clock:
	push	rax				; an HTTP/2 or 3 stream: armed only if
	sess_ptr				; its answer has to wait (h2s_send,
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S	; h3s_send); nearly
	pop	rax				; always it all goes at once
	jnz	.out
	mov	edx,[rax+H_STATE]
	cmp	edx,HS_RESP_SEND
	je	.arm
	cmp	edx,HS_ERROR_SEND
	je	.arm
	cmp	edx,HS_SELF_SEND
	je	.self
	cmp	edx,HS_ADSEND
	je	.arm
	cmp	edx,HS_SELF_TAIL
	je	.arm
	cmp	edx,HS_INTERIM_SEND
	jne	.out
	jmp	.arm
.self:
	call	h_pipe_holds			; held for pipelined requests: done at once,
	jc	.out				; no clock (the next request's stops it)
	push	rdx				; from the arena: it never waits in the
	mov	rdx,rdi				; kernel (MSG_DONTWAIT), its completion is
	sub	rdx,g_arn			; there at once: no clock unless its rest
	cmp	rdx,ARN_SIZE			; moves to OUT (on_h_send_c.arena_out),
	pop	rdx				; and the connection stays where it is on
	jb	.out				; the idle clock's list
.arm:
	push	rax
	push	rcx
	push	rsi
	push	rdi
	push	r8
	mov	edi,ebx
	mov	esi,PH_BODY
	call	ph_arm
	pop	r8
	pop	rdi
	pop	rsi
	pop	rcx
	pop	rax
.out:
	ret

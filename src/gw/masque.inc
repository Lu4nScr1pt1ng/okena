; MASQUE: UDP proxying in HTTP (CONNECT-UDP, RFC 9298), on a route with
; `tunnel udp [ports=] [private=on]`.
;
; A client asks for /.well-known/masque/udp/{host}/{port}/ (the default URI
; template: the target in the path, percent-encoded, an IPv6 literal with
; %3A for its colons) as an upgrade to "connect-udp": HTTP/1.1 GET with
; Upgrade: connect-udp, or HTTP/2's (and HTTP/3's) extended CONNECT with
; :protocol connect-udp, which their layers turn into the same. The target
; is checked as a TCP tunnel's (tunnel.inc): its port one of `ports=` (443 by
; default), its name looked up by okena-resolve, its address not the host's
; own nor nobody's, a private one only with `private=on`; the route's allow,
; deny, auth, limits and logs apply as to any request.
;
; Accepted, the session gets a connected UDP socket of its own to the target
; (on the worker's MASQUE epoll, which both engines watch as one thing) and
; answers 101 (200 over HTTP/2 and 3) with Capsule-Protocol: ?1. From then on
; its stream carries capsules (RFC 9297): each DATAGRAM capsule of context 0
; is one datagram to the target, each datagram from the target one such
; capsule back; capsules of other types are skipped. Datagrams that find no
; room (a client that does not read) are dropped, as a network would. The
; tunnel lasts as long as the client keeps its stream open.

HS_MQ_UP	:= 63		; the 101 (200) going out
HS_MQ		:= 64		; the tunnel: reads from the client, sends to it
H_MQFD		:= H_REMAIN	; q: the UDP socket (+1: 0 none)
H_MQSEND	:= H_RBODY	; d: bytes of OUT a send has in flight, 0 none
H_MQOUT		:= H_UPLEN	; d: bytes queued for the client (capsules, HB_MQX)
H_MQGL		:= H_RREMAIN	; q: a capsule too large for IN: its bytes still to come, 0 none
H_MQGN		:= H_UPOFF	; d: and those gathered (HB_MQG), -1 when read past
; a tunnel's own room past IN and OUT (in its buffers: the area upstream
; protocols take, unused by a tunnel): capsules for the client, staged; one
; from it too large for IN, gathered. A datagram up to UDP's largest either
; way. (HB_PIPE, pipelined answers held, is past the staging: it may still go
; out while the 101 does; the gathering only starts after that.)
HB_MQX		:= 1 shl 17
MQ_OUT_CAP	:= 65536
HB_MQG		:= HB_MQX + MQ_OUT_CAP
MQ_GCAP		:= (1 shl HB_SHIFT) - HB_MQG - 8
assert HB_MQX + MQ_OUT_CAP <= HB_PIPE
assert MQ_GCAP >= 65527 + 1
MQ_RX		:= 65536	; a datagram's room
MQ_BATCH	:= 64		; datagrams read from a target at a time
TNL_UDP		:= 40		; d (tunnel.inc's entry): `tunnel udp`
EK_MQ		:= 9		; epoll data: the MASQUE epoll
MQE_KIND	:= 3		; (in that epoll's data: session | generation << 32)

bss
	align 8
	g_mq_ep		dd ?			; the worker's MASQUE epoll, -1 none
	g_plan_mq	dd ?			; routes with `tunnel udp`
	g_mqs		rb 1 shl 20		; a session's: 1 while it is a UDP tunnel
	g_mq_ev		rb EPOLL_EVENT * 64
	g_mq_auth	rb 300			; host:port of the target, for tun_*
	align 16
	g_mq_buf	rb MQ_RX
end bss

cstring mq_n_upgrade, 'upgrade'
cstring mq_n_conn, 'connection'
cstring mq_prefix, '/.well-known/masque/udp/'
cstring mq_101, 'HTTP/1.1 101 Switching Protocols',13,10,'Upgrade: connect-udp',13,10,'Connection: Upgrade',13,10,'Capsule-Protocol: ?1',13,10

; ------------------------------------------------------------ the worker

; worker start: the epoll, watched by the engine, when a route has a tunnel
mq_worker_init:
	mov	dword [g_mq_ep],-1
	cmp	dword [g_plan_mq],0
	je	.out
	mov	edi,EPOLL_CLOEXEC
	mov	eax,SYS_epoll_create1
	syscall
	test	eax,eax
	js	.out
	mov	[g_mq_ep],eax
	jmp	mq_watch
.out:
	ret

; the engine watches that epoll
mq_watch:
	cmp	dword [g_engine],ENGINE_EPOLL
	jne	.ring
	mov	edi,[g_mq_ep]
	mov	esi,EPOLLIN
	mov	rdx,EK_MQ shl 56
	jmp	ep_add
.ring:
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_POLL_ADD
	mov	ecx,[g_mq_ep]
	mov	[rax+SQE_FD],ecx
	mov	dword [rax+SQE_OP_FLAGS],EPOLLIN
	mov	dword [rax+SQE_LEN],IORING_POLL_ADD_MULTI
	mov	rcx,OP_MPOLL shl 56
	mov	[rax+SQE_USER_DATA],rcx
	ret

on_mpoll:
	push	r15
	call	mq_ready
	pop	r15
	test	r15d,IORING_CQE_F_MORE
	jnz	.out
	jmp	mq_watch
.out:
	ret

; ------------------------------------------------------------ the request

; after routing, a route with `tunnel udp`: CF unless the request is a
; connect-udp upgrade (then it goes to the route's `to`, or 405). Keeps rbx,
; rcx, rdx, r12-r15.
mq_is_request:
	push	rcx
	push	rdx
	test	dword [r15+H_FLAGS],HX_HTTP10
	jnz	.no
	cmp	dword [g_hm+HM_MLEN],3		; GET (HTTP/2's and 3's CONNECT become it)
	jne	.no
	mov	rax,[g_hm+HM_METHOD]
	cmp	word [rax],'GE'
	jne	.no
	cmp	byte [rax+2],'T'
	jne	.no
	lea	rdi,[mq_n_upgrade]
	mov	esi,mq_n_upgrade.len
	call	limit_find
	test	ecx,ecx
	jz	.no
	lea	rdi,[.token]
	mov	edx,11
	call	ws_has_token
	jne	.no
	pop	rdx
	pop	rcx
	clc
	ret
.no:
	pop	rdx
	pop	rcx
	stc
	ret
.token	db 'connect-udp'

; ebx = session, r15 = record, rdx = its action's offset in g_acts: the
; connect-udp request's tunnel, or a refusal. Returns only to wait (held
; for its name).
mq_request:
	mov	eax,[g_acts+rdx+RA_TUN]
	dec	eax
	imul	rax,rax,TNL_SIZE
	lea	rax,[g_tuns+rax]
	mov	[g_tun_ent],rax
	; the target from the path: /.well-known/masque/udp/{host}/{port}/
	mov	rsi,[g_hm+HM_TARGET]
	mov	ecx,[g_hm+HM_PLEN]
	mov	edi,400
	cmp	ecx,mq_prefix.len + 4
	jb	http_error
	lea	rdi,[mq_prefix]
	mov	edx,mq_prefix.len
	push	rsi
	push	rcx
	xchg	rdi,rsi
	call	mem_eq_nocase			; (rdi, rsi, edx)
	pop	rcx
	pop	rsi
	test	eax,eax
	mov	edi,404
	jz	http_error
	add	rsi,mq_prefix.len
	sub	ecx,mq_prefix.len
	lea	r8,[rsi+rcx]			; the path's end
	lea	rdi,[g_mq_auth+1]		; the host, decoded (room for a '[')
	lea	r9,[g_mq_auth+256]
	xor	r10d,r10d			; a ':' in it: IPv6
.host:
	cmp	rsi,r8
	jae	.bad
	lodsb
	cmp	al,'/'
	je	.host_end
	cmp	al,'%'
	jne	.host_put
	call	.pct
	jc	.bad
.host_put:
	cmp	rdi,r9
	jae	.bad
	cmp	al,':'
	jne	@f
	inc	r10d
@@:
	cmp	al,'/'				; (decoded: not in a name)
	je	.bad
	stosb
	jmp	.host
.host_end:
	lea	rax,[g_mq_auth+1]
	cmp	rdi,rax
	je	.bad				; (empty)
	test	r10d,r10d			; [v6]:port, as parse_address takes it
	jz	.v4name
	mov	byte [g_mq_auth],'['
	mov	byte [rdi],']'
	inc	rdi
	lea	rax,[g_mq_auth]
	jmp	@f
.v4name:
	lea	rax,[g_mq_auth+1]
@@:
	mov	[g_tun_auth],rax
	mov	byte [rdi],':'
	inc	rdi
	xor	edx,edx				; the port's digits
.port:
	cmp	rsi,r8
	jae	.port_end
	lodsb
	cmp	al,'/'
	je	.port_end
	cmp	al,'0'
	jb	.bad
	cmp	al,'9'
	ja	.bad
	cmp	edx,5
	jae	.bad
	inc	edx
	stosb
	jmp	.port
.port_end:
	test	edx,edx
	jz	.bad
	cmp	rsi,r8				; (nothing past "{port}/")
	jb	.bad
	mov	rax,rdi
	sub	rax,[g_tun_auth]
	mov	[g_tun_alen],eax
	mov	rdi,[g_tun_auth]
	mov	esi,eax
	lea	rdx,[g_tun_ad]
	mov	ecx,1
	call	parse_address
	jc	.bad
	cmp	dword [g_tun_ad+AD_KIND],ADDR_UNIX
	je	.bad
	; its port, one listed (443 by default)
	mov	eax,[g_tun_ad+AD_PORT]
	mov	rcx,[g_tun_ent]
	mov	edx,[rcx+TNL_NP]
	test	edx,edx
	jnz	.ports
	cmp	eax,443
	je	.port_ok
	jmp	.forbidden
.ports:
	dec	edx
	movzx	r8d,word [rcx+TNL_PORTS+rdx*2]
	cmp	eax,r8d
	je	.port_ok
	test	edx,edx
	jnz	.ports
.forbidden:
	refused REF_FORBID
	mov	edi,403
	jmp	http_error
.bad:
	mov	edi,400
	jmp	http_error
.port_ok:
	cmp	dword [g_tun_ad+AD_KIND],ADDR_NAME
	jne	.address
	call	tun_resolve			; eax: 1 an answer, 2 held, 3 no such name, 4 none
	cmp	eax,2
	jne	@f
	ret
@@:
	cmp	eax,1
	je	.address
	mov	edi,502
	cmp	eax,3
	je	http_error
	mov	edi,504
	jmp	http_error
.address:
	call	tun_address_ok
	jc	.forbidden
	; its socket, connected to the target
	sub	rsp,32
	mov	rdi,rsp
	lea	rsi,[g_tun_ad]
	call	sockaddr_build			; eax = its length, edx = family
	push	rax
	mov	edi,edx
	mov	esi,SOCK_DGRAM or SOCK_NONBLOCK or SOCK_CLOEXEC
	xor	edx,edx
	mov	eax,SYS_socket
	syscall
	pop	rdx
	test	eax,eax
	js	.no_socket
	mov	r8d,eax
	mov	edi,eax
	mov	rsi,rsp
	mov	eax,SYS_connect
	syscall
	test	eax,eax
	jnz	.connect_failed
	add	rsp,32
	sess_ptr				; on the epoll: this session, its generation
	mov	edx,[rax+S_GEN]
	and	edx,0x3FFFFFFF
	shl	rdx,32
	or	rdx,rbx
	mov	rax,MQE_KIND shl 62
	or	rdx,rax
	push	r8
	sub	rsp,16
	mov	dword [rsp],EPOLLIN
	mov	[rsp+4],rdx
	mov	r10,rsp
	mov	edx,r8d
	mov	esi,EPOLL_CTL_ADD
	mov	edi,[g_mq_ep]
	mov	eax,SYS_epoll_ctl
	syscall
	add	rsp,16
	pop	r8
	test	eax,eax
	jnz	.watch_failed
	h_rec
	lea	rax,[r8+1]
	mov	[r15+H_MQFD],rax
	mov	dword [r15+H_MQSEND],0
	mov	dword [r15+H_MQOUT],0
	mov	qword [r15+H_MQGL],0
	mov	byte [g_mqs+rbx],1
	call	tun_held_done
	; the answer: 101 (the HTTP/2 and 3 layers make it 200)
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	lea	rsi,[mq_101]
	mov	ecx,mq_101.len
	rep	movsb
	mov	word [rdi],0x0A0D
	add	rdi,2
	push	rdi
	or	dword [r15+H_FLAGS],HX_SELF or HX_STARTED
	mov	dword [r15+H_STATUS],101
	mov	edi,101
	mov	esi,5
	call	http_count
	mov	edi,ebx
	call	ph_disarm			; (a tunnel waits as long as it likes)
	pop	rsi
	h_rec
	mov	dword [r15+H_STATE],HS_MQ_UP
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_OUT
	sub	rsi,rdi
	mov	ecx,SIDE_CLIENT
	jmp	h_send
.watch_failed:
	mov	edi,r8d
	mov	eax,SYS_close
	syscall
	mov	edi,503
	jmp	http_error
.connect_failed:
	push	rax
	mov	edi,r8d
	mov	eax,SYS_close
	syscall
	pop	rax
	add	rsp,32
	mov	edi,502
	jmp	http_error
.no_socket:
	add	rsp,32
	mov	edi,503
	jmp	http_error
; a %XX at rsi (past the %): al = its byte, CF when it is not one
.pct:
	lea	rax,[rsi+2]
	cmp	rax,r8
	ja	.pct_bad
	movzx	eax,byte [rsi]
	call	.hex
	jc	.pct_bad
	mov	edx,eax
	movzx	eax,byte [rsi+1]
	call	.hex
	jc	.pct_bad
	shl	edx,4
	or	eax,edx
	add	rsi,2
	clc
	ret
.pct_bad:
	stc
	ret
.hex:
	sub	eax,'0'
	cmp	eax,9
	jbe	.hex_ok
	or	eax,0x20
	sub	eax,'a' - '0'
	cmp	eax,5
	ja	.hex_bad
	add	eax,10
.hex_ok:
	clc
	ret
.hex_bad:
	stc
	ret

; ------------------------------------------------------------ HTTP/3

; qc_app_frame, a DATAGRAM (r15 = the connection, ebx its session): rsi..rdx
; its payload, the quarter stream ID first (RFC 9297): to the tunnel of that
; request stream, its context 0 the datagram; anything else dropped
mq_h3_dgram:
	test	dword [r15+QC_FLAGS],QF_CLIENT
	jnz	mqc_h3_dgram			; (a proxy's answer to a flow of ours)
	push	rbx
	push	r15
	call	qv_read				; quarter stream ID
	jc	.out
	shl	rax,2
	push	rsi
	push	rdx
	call	qst_find
	pop	rdx
	pop	rsi
	test	r8,r8
	jz	.out
	cmp	dword [r8+QST_KIND],QSK_REQ
	jne	.out
	mov	ebx,[r8+QST_SESS]
	cmp	ebx,NIL
	je	.out
	sess_ptr
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r8+QST_SGEN]
	jne	.out
	cmp	byte [g_mqs+rbx],0
	je	.out
	call	qv_read				; its context
	jc	.out
	test	rax,rax
	jnz	.out
	h_rec
	mov	rax,[r15+H_MQFD]
	test	rax,rax
	jz	.out
	lea	rdi,[rax-1]
	sub	rdx,rsi
	mov	r10d,MSG_DONTWAIT
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_sendto
	syscall
.out:
	pop	r15
	pop	rbx
	ret

; ebx = a tunnel's session, r15 = its record, g_mq_buf/r8 = a datagram from
; its target: CF unless it went into its HTTP/3 connection's DATAGRAM queue
; (the client takes them: SETTINGS_H3_DATAGRAM, max_datagram_frame_size;
; room in the queue). Keeps rbx, r8, r12-r15.
mq_h3_queue:
	push	r14
	push	rbx
	push	r15
	push	r8
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H3S
	jz	.no
	mov	r9d,[r15+H_H3SID]		; (its stream: the quarter ID)
	mov	ebx,[r15+H_H3C]
	sess_ptr
	mov	ecx,[r15+H_H3CG]
	cmp	[rax+S_GEN],ecx
	jne	.no
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.no
	qc_regs
	cmp	dword [r15+QC_H3DGP],0
	je	.no
	mov	r8,[rsp]
	lea	rax,[r8+1+8]			; its frame's payload at most
	cmp	rax,[r15+QC_DGMAX]
	ja	.no
	mov	ecx,[r15+QC_MTU]		; and in a packet of this path (its header,
	sub	ecx,64				; the frame's, the tag): else a capsule,
	cmp	rax,rcx				; not lost for its size
	ja	.no
	cmp	rax,DGQ_SZ
	ja	.no
	cmp	dword [r15+QC_DGN],DGQ_N
	jae	.no				; (full: a capsule on the stream)
	mov	eax,[r15+QC_DGH]
	add	eax,[r15+QC_DGN]
	and	eax,DGQ_N - 1
	push	rax
	imul	edi,eax,DGQ_SZ
	lea	rdi,[r15+QC_DGQ+rdi]
	mov	rcx,rdi
	mov	eax,r9d
	shr	rax,2
	call	qv_write
	mov	byte [rdi],0			; context 0
	inc	rdi
	lea	rsi,[g_mq_buf]
	push	rcx
	mov	rcx,r8
	rep	movsb
	pop	rcx
	sub	rdi,rcx
	pop	rax
	mov	[r15+QC_DGLEN+rax*4],edi
	inc	dword [r15+QC_DGN]
	call	qc_dirty
	pop	r8
	pop	r15
	pop	rbx
	pop	r14
	clc
	ret
.no:
	pop	r8
	pop	r15
	pop	rbx
	pop	r14
	stc
	ret

; ------------------------------------------------------------ the tunnel

; the 101 is out: one log line for the exchange, then capsules both ways
mq_upgraded:
	h_rec
	mov	esi,1
	call	alog_exchange
	h_rec
	and	dword [r15+H_FLAGS],not (HX_SELF or HX_STARTED)
	mov	dword [r15+H_STATE],HS_MQ
	mov	dword [r15+H_MQSEND],0
	mov	eax,[r15+H_INLEN]		; (capsules that came with the request)
	cmp	eax,[r15+H_INOFF]
	jne	mq_capsules
	mov	dword [r15+H_INLEN],0
	mov	dword [r15+H_INOFF],0
	call	mq_flush			; (datagrams that came meanwhile)
	jmp	mq_read

; ebx = session, r15 = record: the next read from the client
mq_read:
	h_rec
	mov	eax,[r15+H_INLEN]
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN+rax]
	mov	esi,H_IN_CAP
	sub	esi,eax
	mov	ecx,SIDE_CLIENT
	jmp	h_recv

; bytes came from the client (rax: how many, 0 its end, negative an error)
mq_in:
	h_rec
	test	rax,rax
	jle	mq_end
	add	[r15+H_INLEN],eax
; its whole capsules: DATAGRAMs (context 0) to the target, the rest skipped
mq_capsules:
	h_rec
	push	r12
	push	r13
	mov	r12,[r15+H_BUF]
	add	r12,HB_IN
.next:
	cmp	qword [r15+H_MQGL],0		; one too large for IN, being gathered
	jne	.gather
	mov	eax,[r15+H_INOFF]
	mov	ecx,[r15+H_INLEN]
	lea	rsi,[r12+rax]
	lea	rdx,[r12+rcx]			; what came
	cmp	rsi,rdx
	jae	.all
	call	qv_read				; its type
	jc	.partial
	mov	r13,rax
	call	qv_read				; its length
	jc	.partial
	mov	rcx,rdx
	sub	rcx,rsi
	cmp	rax,rcx
	jbe	.whole
	lea	r8,[rsi+rax]			; not all here: past what IN takes? (its
	sub	r8,r12				; header and value from IN's start)
	cmp	r8,H_IN_CAP
	jbe	.partial			; (no: more to come into IN)
	mov	[r15+H_MQGL],rax		; gathered past IN as it comes: a DATAGRAM
	mov	dword [r15+H_MQGN],0		; up to UDP's largest, others read past
	test	r13,r13
	jnz	.past
	cmp	rax,MQ_GCAP
	jbe	.taken
.past:
	mov	dword [r15+H_MQGN],-1
.taken:
	sub	rsi,r12
	mov	[r15+H_INOFF],esi
	jmp	.next
.whole:
	lea	r8,[rsi+rax]			; its end
	test	r13,r13
	jnz	.skip				; (not a DATAGRAM)
	mov	rdx,r8
	call	qv_read				; its context
	jc	.skip
	test	rax,rax
	jnz	.skip				; (an extension's: none here)
	push	r8
	mov	rdx,r8
	sub	rdx,rsi
	mov	rax,[r15+H_MQFD]		; to the target: a datagram, or dropped
	lea	rdi,[rax-1]			; (a full socket loses it, as a network)
	mov	r10d,MSG_DONTWAIT
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_sendto
	syscall
	pop	r8
.skip:
	sub	r8,r12
	mov	[r15+H_INOFF],r8d
	jmp	.next
.gather:
	mov	eax,[r15+H_INOFF]
	mov	ecx,[r15+H_INLEN]
	sub	ecx,eax
	jz	.all
	cmp	rcx,[r15+H_MQGL]
	jbe	@f
	mov	rcx,[r15+H_MQGL]
@@:
	sub	[r15+H_MQGL],rcx
	add	[r15+H_INOFF],ecx
	mov	edx,[r15+H_MQGN]
	cmp	edx,-1
	je	.gathered
	lea	rsi,[r12+rax]
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_MQG+rdx]
	add	[r15+H_MQGN],ecx
	rep	movsb
.gathered:
	cmp	qword [r15+H_MQGL],0
	jne	.next
	mov	ecx,[r15+H_MQGN]		; whole: its context, then to the target
	cmp	ecx,-1
	je	.next
	mov	rsi,[r15+H_BUF]
	add	rsi,HB_MQG
	lea	rdx,[rsi+rcx]
	call	qv_read
	jc	.next
	test	rax,rax
	jnz	.next
	sub	rdx,rsi
	mov	rax,[r15+H_MQFD]
	lea	rdi,[rax-1]
	mov	r10d,MSG_DONTWAIT
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_sendto
	syscall
	h_rec
	jmp	.next
.partial:
	mov	eax,[r15+H_INOFF]		; not all here: to the front
	mov	ecx,[r15+H_INLEN]
	sub	ecx,eax
	jz	.all
	test	eax,eax
	jnz	.move
	cmp	ecx,H_IN_CAP			; a capsule past what IN takes: the end
	jb	.wait
	pop	r13
	pop	r12
	jmp	mq_end
.move:
	lea	rsi,[r12+rax]
	mov	rdi,r12
	mov	[r15+H_INLEN],ecx
	mov	dword [r15+H_INOFF],0
	rep	movsb
	jmp	.wait
.all:
	mov	dword [r15+H_INLEN],0
	mov	dword [r15+H_INOFF],0
.wait:
	pop	r13
	pop	r12
	jmp	mq_read

; a send to the client is done: what queued meanwhile goes next
mq_sent:
	h_rec
	test	rax,rax
	js	mq_end
	mov	ecx,[r15+H_MQSEND]
	mov	dword [r15+H_MQSEND],0
	mov	eax,[r15+H_MQOUT]
	sub	eax,ecx
	mov	[r15+H_MQOUT],eax
	jz	.out
	mov	rdi,[r15+H_BUF]			; (the rest to the front)
	add	rdi,HB_MQX
	lea	rsi,[rdi+rcx]
	mov	ecx,eax
	rep	movsb
	jmp	mq_flush
.out:
	ret

; ebx = session, r15 = record: what is queued for the client goes, unless
; a send is in flight (it goes after)
mq_flush:
	cmp	dword [r15+H_MQSEND],0
	jne	.out
	mov	esi,[r15+H_MQOUT]
	test	esi,esi
	jz	.out
	mov	[r15+H_MQSEND],esi
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_MQX
	mov	ecx,SIDE_CLIENT
	jmp	h_send
.out:
	ret

; the client is gone (or broke the stream): the tunnel ends
mq_end:
	call	mq_detach
	mov	edi,ebx
	jmp	session_close

; ebx = session: its socket, if it is a tunnel, closed (session_close's
; paths: the client gone, a timeout, a reload's end). Keeps rbx.
mq_detach:
	cmp	byte [g_mqs+rbx],0
	je	.out
	mov	byte [g_mqs+rbx],0
	push	r15
	h_rec
	mov	rdi,[r15+H_MQFD]
	mov	qword [r15+H_MQFD],0
	pop	r15
	test	rdi,rdi
	jz	.out
	dec	rdi
	mov	eax,SYS_close			; (it leaves the epoll with it)
	syscall
.out:
	ret

; the MASQUE epoll is readable: each tunnel's datagrams from its target,
; capsules to its client
mq_ready:
	push	rbx
	push	r12
	push	r13
	push	r15
	mov	edi,[g_mq_ep]
	lea	rsi,[g_mq_ev]
	mov	edx,64
	xor	r10d,r10d
	mov	eax,SYS_epoll_wait
	syscall
	test	eax,eax
	jle	.out
	mov	r12d,eax
	xor	r13d,r13d
.event:
	cmp	r13d,r12d
	jae	.out
	imul	rax,r13,EPOLL_EVENT
	mov	rsi,qword [g_mq_ev+rax+4]
	inc	r13d
	mov	ebx,esi
	cmp	ebx,[g_sessions]
	jae	.event
	mov	rcx,rsi
	shr	rcx,32
	and	ecx,0x3FFFFFFF
	sess_ptr
	mov	edx,[rax+S_GEN]
	and	edx,0x3FFFFFFF
	cmp	ecx,edx
	jne	.event				; (closed, the slot taken again)
	cmp	byte [g_mqs+rbx],0
	je	.event
	h_rec
	mov	[g_cur_sess],ebx
	call	mq_udp
	jmp	.event
.out:
	pop	r15
	pop	r13
	pop	r12
	pop	rbx
	ret

; ebx = session, r15 = record: its target's datagrams, read and queued as
; DATAGRAM capsules (type 0, length, context 0, the payload); then a send
mq_udp:
	push	r12
	mov	r12d,MQ_BATCH
.datagram:
	mov	rax,[r15+H_MQFD]
	lea	rdi,[rax-1]
	lea	rsi,[g_mq_buf]
	mov	edx,MQ_RX
	mov	r10d,MSG_DONTWAIT
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_recvfrom
	syscall
	test	rax,rax
	js	.done				; (EAGAIN: all read; an ICMP error: dropped)
	mov	r8,rax
	cmp	dword [r15+H_STATE],HS_MQ	; over HTTP/3: a QUIC DATAGRAM when it can
	jne	@f
	call	mq_h3_queue
	jnc	.next
@@:
	; its capsule: 0x00, length (1 + payload, a varint), 0x00, the payload
	lea	rax,[r8+1]
	lea	rcx,[r8+1+8+1]			; room it needs at most
	mov	edx,[r15+H_MQOUT]
	add	rcx,rdx
	cmp	rcx,MQ_OUT_CAP
	ja	.next				; (no room: dropped)
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_MQX+rdx]
	mov	byte [rdi],0
	inc	rdi
	call	qv_write			; rax: the length
	mov	byte [rdi],0
	inc	rdi
	lea	rsi,[g_mq_buf]
	mov	rcx,r8
	rep	movsb
	mov	rax,[r15+H_BUF]
	add	rax,HB_MQX
	sub	rdi,rax
	mov	[r15+H_MQOUT],edi
.next:
	dec	r12d
	jnz	.datagram
.done:
	pop	r12
	cmp	dword [r15+H_STATE],HS_MQ	; (the 101 still going: after it)
	jne	.out
	jmp	mq_flush
.out:
	ret

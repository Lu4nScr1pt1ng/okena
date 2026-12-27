; Multishot reads for HTTP/1 clients (io_uring).
;
; A client between requests waited on a one-shot receive armed again after
; every answer: each request cost a submission, a poll armed and hashed for
; cancellation, the file looked up, and its removal, in the kernel as in
; okena. One multishot receive per connection stays armed instead (as an
; epoll registration does): each arrival of bytes completes it again, into
; a buffer of the provided ring. 8 workers: baseline 866K -> 892K a second,
; 125K held connections at 31K requests a second 16.0 -> 15.4 us each.
;
; Bytes that come while no read waits (a request held, an answer going, a
; pipelined client) are kept in their buffers, in order, on the session's
; list (linked by buffer id: as many as the ring has buffers, never more),
; and the next read takes them first. Its receive is cancelled then, and
; it is read one-shot from then on: a client that sends without reading is
; read no further ahead than before (the socket holds the rest). An end or
; an error that comes after kept bytes waits behind them.
;
; Only where nothing else reads the socket: a plain listener (no TLS, no
; PROXY header) whose routes all answer in okena (handlers, `respond`,
; files, redirects: no backend, no tunnel, no mirror, no `match`), and
; from a connection's second request on (its first may be HTTP/2's
; preface), for request heads; and for a WebSocket's messages once they
; are small single frames (hms_ws_seen). A connection handed to another worker (migrate.inc) has its
; receive cancelled first, and goes when the last completion is in.

HMS_HEAD	:= 0		; d: the first kept buffer's id + 1, 0 none
HMS_TAIL	:= 4		; d: the last's + 1
HMS_N		:= 8		; d: buffers kept
HMS_FL		:= 12		; b: HMF_*
HMS_SIZE	:= 16
HMF_OK		:= 1		; it has had a request: a multishot read may be armed
HMF_CX		:= 2		; its receive cancelled: the last completion is to come
HMF_EOF		:= 4		; the end (or an error, g_hms_eres) after the kept bytes
HMF_MIG		:= 8		; handed to another worker when the last completion is in
HMF_ONE		:= 16		; bytes came unasked: one-shot reads from now on
HMF_H1DX	:= 32		; its exchange went the direct way (h2d.inc)
HMF_DET		:= 64		; its lent buffer given back while its answer goes (h2d.inc)

bss
	align 8
	g_hms		rb HMS_SIZE shl 20
	g_hms_eres	rd 1 shl 20
	g_hmn_next	rd BUF_MAX	; a kept buffer's: the next one's id + 1, 0 last
	g_hmn_off	rd BUF_MAX	; bytes of it already read
	g_hmn_len	rd BUF_MAX	; bytes of it left
	g_ls_hms	rb MAX_LISTENERS ; 1: the listener's clients may be read multishot
	g_hms_off	db ?		; 1: the kernel refused one (EINVAL): none
end bss

macro hms_rec reg*
	mov	reg,rbx
	shl	reg,4
	lea	reg,[g_hms+reg]
end macro

; Worker start: the listeners whose clients may be read multishot.
hms_plan:
	xor	ecx,ecx
.listener:
	cmp	ecx,[g_plan_listeners]
	jae	.done
	mov	byte [g_ls_hms+rcx],0
	imul	rdx,rcx,LS_SIZE
	lea	r8,[g_listeners+rdx]
	cmp	dword [r8+LS_KIND],LK_HTTP
	jne	.next
	cmp	dword [r8+LS_TLS],0
	jne	.next
	test	dword [r8+LS_FLAGS],LSF_PP_IN
	jnz	.next
	mov	eax,[r8+LS_RFIRST]
	mov	edx,[r8+LS_RCOUNT]
	call	.routes
	jc	.next
	mov	r9d,[r8+LS_HFIRST]
	mov	r10d,[r8+LS_HCOUNT]
.host:
	test	r10d,r10d
	jz	.yes
	imul	r11,r9,HO_SIZE
	mov	eax,[g_hosts+r11+HO_RFIRST]
	mov	edx,[g_hosts+r11+HO_RCOUNT]
	call	.routes
	jc	.next
	inc	r9d
	dec	r10d
	jmp	.host
.yes:
	mov	byte [g_ls_hms+rcx],1
.next:
	inc	ecx
	jmp	.listener
.done:
	ret
; eax = a first route, edx = how many: CF when one of them may send the
; request elsewhere. Keeps rcx, r8-r10.
.routes:
	test	edx,edx
	jz	.local
	imul	r11,rax,RT_SIZE
	cmp	dword [g_routes+r11+RT_POOL],-1
	jne	.elsewhere
	cmp	dword [g_routes+r11+RT_MATCH],0
	jne	.elsewhere
	mov	r11d,[g_routes+r11+RT_ACT]
	test	r11d,r11d
	jz	.route_next
	dec	r11d
	imul	r11,r11,RA_SIZE
	cmp	dword [g_acts+r11+RA_TUN],0
	jne	.elsewhere
	cmp	dword [g_acts+r11+RA_MPCT],0
	jne	.elsewhere
.route_next:
	inc	eax
	dec	edx
	jmp	.routes
.local:
	clc
	ret
.elsewhere:
	stc
	ret

; hur_submit: ebx = session, r15 = its record, the read set (H_EP*). CF when
; this takes it: from the kept bytes (or the end kept), or the multishot
; receive's next completion (armed now when it may be). NC: hur_submit
; reads as before. Keeps rbx.
hms_want:
	hms_rec	r8
	cmp	dword [r8+HMS_HEAD],0
	jne	.serve
	test	byte [r8+HMS_FL],HMF_EOF
	jnz	.end
	bt	qword [g_sops+rbx*8],OP_H_RECV_M
	jc	.wait				; (armed: its next completion is this read's)
	cmp	byte [g_hms_off],0
	jne	.not
	cmp	qword [r15+H_BUF],0		; a read into a buffer kept (a body, the
	jne	.not			; rest of a head): one-shot, as before
	mov	al,[r8+HMS_FL]
	and	al,HMF_OK or HMF_ONE
	cmp	al,HMF_OK
	jne	.not
	cmp	dword [r15+H_STATE],HS_HEAD	; a request's head, or a WebSocket's
	je	@f				; next message
	cmp	dword [r15+H_STATE],HS_WS
	jne	.not
@@:
	sess_ptr
	mov	ecx,[rax+S_LST]
	cmp	byte [g_ls_hms+rcx],0
	je	.not
	mov	edi,OP_H_RECV_M
	mov	esi,ebx
	call	sess_sqe			; rax = SQE, rdx = the session
	mov	byte [rax+SQE_OPCODE],IORING_OP_RECV
	mov	qword [rax+SQE_ADDR],0
	mov	dword [rax+SQE_LEN],0
	mov	dword [rax+SQE_OP_FLAGS],0
	mov	word [rax+SQE_BUF_GROUP],0
	mov	word [rax+SQE_IOPRIO],IORING_RECV_MULTISHOT
	cmp	byte [g_h_pf],0			; (after an answer: the poll first)
	je	@f
	mov	word [rax+SQE_IOPRIO],IORING_RECV_MULTISHOT or IORING_RECVSEND_POLL_FIRST
@@:
	mov	byte [g_h_pf],0
	xor	ecx,ecx
	call	h_sqe_fd
	or	byte [rax+SQE_FLAGS],IOSQE_BUFFER_SELECT
.wait:
	stc
	ret
.serve:
	call	hms_serve
	stc
	ret
.end:
	and	byte [r8+HMS_FL],not HMF_EOF
	movsxd	rax,dword [g_hms_eres+rbx*4]
	mov	dword [r15+H_EPOP],0
	mov	edx,1
	xor	ecx,ecx
	call	hep_queue
	stc
	ret
.not:
	clc
	ret

; ebx = session, r15 = its record, a read waiting (H_EP*), bytes kept: the
; first buffer's into it, as much as fits. Clobbers what hep_queue does.
hms_serve:
	cmp	qword [r15+H_BUF],0
	jne	.held
	call	lend_acquire			; (between requests: a buffer for them)
	call	on_h_recv_b.dest
	jmp	.copy
.held:
	mov	rdi,[r15+H_EPBUF]
.copy:
	hms_rec	r8
	mov	edx,[r8+HMS_HEAD]
	dec	edx				; its buffer id
	mov	ecx,[g_hmn_len+rdx*4]
	cmp	ecx,[r15+H_EPLEN]
	jbe	@f
	mov	ecx,[r15+H_EPLEN]
@@:
	push	rcx
	mov	esi,edx
	sub	esi,[g_pbg+PG_BID0]
	push	rcx
	mov	ecx,[g_pbg+PG_SHIFT]
	shl	rsi,cl
	pop	rcx
	add	rsi,[g_pbg+PG_BASE]
	mov	eax,[g_hmn_off+rdx*4]
	add	rsi,rax
	add	[g_hmn_off+rdx*4],ecx
	sub	[g_hmn_len+rdx*4],ecx
	call	copy_small			; (a head: tens of bytes)
	cmp	dword [g_hmn_len+rdx*4],0
	jne	.deliver
	mov	eax,[g_hmn_next+rdx*4]		; read whole: off the list, back to the ring
	mov	[r8+HMS_HEAD],eax
	test	eax,eax
	jnz	@f
	mov	[r8+HMS_TAIL],eax
@@:
	dec	dword [r8+HMS_N]
	mov	edi,edx
	push	rbx
	call	buf_release
	pop	rbx
.deliver:
	h_rec
	mov	dword [r15+H_EPOP],0
	pop	rax
	mov	edx,1
	xor	ecx,ecx
	jmp	hep_queue

; The multishot receive's completion: r14 = bytes or -errno, r15d = the
; CQE's flags (the buffer; more to come while armed).
on_h_recv_m:
	pbuf_taken
	mov	r13d,r15d
	test	r15d,IORING_CQE_F_MORE
	jnz	.more
	call	sess_complete			; (the last: counted, its bit already off)
	jc	.drop
	jmp	.got
.more:
	sess_ptr
	mov	ecx,[rax+S_GEN]
	and	ecx,0xFFFFFF
	cmp	ecx,r12d
	jne	.drop
.got:
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	cmp	dword [rax+S_STATE],ST_FREE
	je	.drop
	h_rec
	hms_rec	r8
	test	r13d,IORING_CQE_F_MORE
	jnz	@f
	and	byte [r8+HMS_FL],not HMF_CX
@@:
	test	r14,r14
	jle	.no_bytes
	test	r13d,IORING_CQE_F_BUFFER
	jz	.no_bytes
	; kept, at the end of its list
	mov	edx,r13d
	shr	edx,IORING_CQE_BUFFER_SHIFT
	mov	dword [g_hmn_next+rdx*4],0
	mov	dword [g_hmn_off+rdx*4],0
	mov	[g_hmn_len+rdx*4],r14d
	lea	eax,[rdx+1]
	mov	ecx,[r8+HMS_TAIL]
	test	ecx,ecx
	jz	.first
	mov	[g_hmn_next+rcx*4-4],eax
	jmp	.linked
.first:
	mov	[r8+HMS_HEAD],eax
.linked:
	mov	[r8+HMS_TAIL],eax
	inc	dword [r8+HMS_N]
	and	byte [r8+HMS_FL],not HMF_MIG	; (bytes came: it stays)
	cmp	dword [r15+H_EPOP],1		; a read waiting: it takes them now
	jne	.backlog
	cmp	dword [r15+H_EPSIDE],SIDE_CLIENT
	jne	.backlog
	jmp	hms_serve
.backlog:
	; a WebSocket's frames while its echoes go (a client that pipelines its
	; messages): kept, the receive armed, up to WS_KEEP buffers; past
	; them, as below
	cmp	dword [r15+H_STATE],HS_WS_SEND
	je	@f
	cmp	dword [r15+H_STATE],HS_WS
	jne	.stop_ahead
@@:
	cmp	dword [r8+HMS_N],WS_KEEP
	jbe	.out
.stop_ahead:
	; nobody reading: kept, and the receive stops. A client that sends
	; before its answers are read (pipelining, a flood) is read one-shot
	; from now on, as before: a receive armed would read it ahead into the
	; ring's buffers, a connection's two or three at a time (32768 clients
	; flooding: 4 GiB of the box's 4)
	or	byte [r8+HMS_FL],HMF_ONE
	test	r13d,IORING_CQE_F_MORE
	jz	.out
	jmp	hms_cancel
.no_bytes:
	cmp	r14,-ECANCELED
	je	.ended
	cmp	r14,-EINVAL			; a kernel without multishot receives:
	jne	@f				; one-shot reads, for every connection
	mov	byte [g_hms_off],1
	or	byte [r8+HMS_FL],HMF_ONE
	jmp	.ended
@@:
	cmp	r14,-ENOBUFS
	je	.no_buffer
	test	r13d,IORING_CQE_F_MORE		; (a completion of no bytes that says
	jnz	.out				; more: nothing to tell)
	; the end, or an error: after what is kept
	cmp	dword [r8+HMS_HEAD],0
	jne	.end_later
	cmp	dword [r15+H_EPOP],1
	jne	.end_later
	cmp	dword [r15+H_EPSIDE],SIDE_CLIENT
	jne	.end_later
	mov	dword [r15+H_EPOP],0
	mov	rax,r14
	mov	edx,1
	xor	ecx,ecx
	jmp	hep_queue
.end_later:
	or	byte [r8+HMS_FL],HMF_EOF
	mov	[g_hms_eres+rbx*4],r14d
	ret
.no_buffer:
	lea	r9,[g_pbg]			; the ring's buffers all out: more in it
	call	pbuf_grow
	jnc	.grown
	h_rec
	cmp	dword [r15+H_EPOP],1		; none: a read waiting gets a lent
	jne	.out				; buffer of its own (on_h_recv_b's way)
	cmp	dword [r15+H_EPSIDE],SIDE_CLIENT
	jne	.out
	cmp	qword [r15+H_BUF],0
	jne	@f
	call	lend_acquire
@@:
	call	on_h_recv_b.dest
	mov	[r15+H_EPBUF],rdi
	jmp	hur_submit
.grown:
	h_rec
.ended:
	; it is no longer armed: handed over now (migrate.inc), or a read
	; waiting with nothing kept arms it again
	hms_rec	r8
	test	byte [r8+HMS_FL],HMF_MIG
	jz	.rearm
	and	byte [r8+HMS_FL],not HMF_MIG
	cmp	dword [r8+HMS_HEAD],0
	jne	.rearm
	test	byte [r8+HMS_FL],HMF_EOF
	jnz	.rearm
	cmp	dword [g_mig_quota],0
	je	.rearm
	cmp	dword [r15+H_STATE],HS_HEAD
	jne	.rearm
	cmp	dword [r15+H_INLEN],0
	jne	.rearm
	call	mig_give
	jc	.out				; (gone: its socket lives on there)
	h_rec
.rearm:
	cmp	dword [r15+H_EPOP],1
	jne	.out
	cmp	dword [r15+H_EPSIDE],SIDE_CLIENT
	jne	.out
	jmp	hur_submit
.closing:
	mov	r15d,r13d
	call	release_cqe_buffer
	test	r13d,IORING_CQE_F_MORE
	jnz	.out
	mov	edi,ebx
	jmp	session_maybe_free
.drop:
	mov	r15d,r13d
	jmp	release_cqe_buffer
.out:
	ret

; ebx = session: its multishot receive cancelled, unless it is already (the
; last completion clears HMF_CX). Keeps rbx, r12-r15.
hms_cancel:
	hms_rec	r8
	test	byte [r8+HMS_FL],HMF_CX
	jnz	.out
	or	byte [r8+HMS_FL],HMF_CX
	call	ring_get_sqe
	push	rax
	mov	edi,OP_H_RECV_M
	mov	esi,ebx
	call	sess_user_data
	pop	rcx
	mov	byte [rcx+SQE_OPCODE],IORING_OP_ASYNC_CANCEL
	mov	[rcx+SQE_ADDR],rax		; (its user_data; no flags: that one)
	mov	dword [rcx+SQE_OP_FLAGS],0
	mov	rax,OP_IGNORE shl 56
	mov	[rcx+SQE_USER_DATA],rax
.out:
	ret

; ebx = a connection upgraded (WebSocket): read one-shot from now on, its
; multishot receive cancelled when armed (what it brought meanwhile is kept
; and read first). Keeps all but rax, rcx, rdx, rsi, rdi, r8.
hms_upgrade:
	hms_rec	r8
	and	byte [r8+HMS_FL],not HMF_OK
	bt	qword [g_sops+rbx*8],OP_H_RECV_M
	jc	hms_cancel
	ret

; ws_frames, a whole message in IN: al = its first byte, ecx = its bytes
; (frames and all). A WebSocket is read multishot (one receive armed, as an
; HTTP/1 head is: no submission, poll or cancel a message; echo-ws at 4096
; connections 535K -> 567K a second) only once it has sent a message of one
; frame, unfragmented, uncompressed, text or binary, of WS_MS_MAX bytes at
; most, and from its first that is not one (a fragment, a compressed or
; large one, a control frame) one-shot for good: a receive armed reads
; ahead into the ring's buffers, and a flood of fragments or of large frames
; (ws-fragment-bomb, ws-deflate-bomb: 32768 connections) would hold them all,
; every new connection's head waiting for one. Keeps all but rax, r8.
; hur_recv, a read between a WebSocket's messages (r15 = its record): CF
; clear when it reads multishot (its kept buffer goes back: a read into it
; would be one-shot). Keeps all but rax, rcx, r8.
hms_ws_armed:
	cmp	dword [r15+H_STATE],HS_WS
	je	@f
	cmp	dword [r15+H_STATE],HS_HEAD
	jne	.no
@@:
	cmp	dword [r15+H_INLEN],0
	jne	.no
	cmp	byte [g_hms_off],0
	jne	.no
	hms_rec	r8
	mov	al,[r8+HMS_FL]
	and	al,HMF_OK or HMF_ONE
	cmp	al,HMF_OK
	jne	.no
	sess_ptr
	mov	ecx,[rax+S_LST]
	cmp	byte [g_ls_hms+rcx],0
	je	.no
	clc
	ret
.no:
	stc
	ret

WS_MS_MAX	:= 4096
WS_KEEP		:= 2		; buffers a WebSocket's receive may fill ahead of its reads
hms_ws_seen:
	hms_rec	r8
	test	byte [r8+HMS_FL],HMF_ONE
	jnz	.out
	cmp	al,0x81				; text or binary, FIN, no RSV
	je	@f
	cmp	al,0x82
	jne	.stop
@@:
	cmp	ecx,WS_MS_MAX
	ja	.stop
	or	byte [r8+HMS_FL],HMF_OK
.out:
	ret
.stop:
	or	byte [r8+HMS_FL],HMF_ONE
	bt	qword [g_sops+rbx*8],OP_H_RECV_M
	jnc	.out
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	call	hms_cancel
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	ret

; migrate.inc, a connection about to go: CF when it may go now. With its
; receive armed, that is cancelled first and it goes when the last
; completion is in (on_h_recv_m); with bytes kept, it stays. Keeps rbx,
; r12-r15.
hms_may_go:
	hms_rec	r8
	cmp	dword [r8+HMS_HEAD],0
	jne	.stay
	test	byte [r8+HMS_FL],HMF_EOF
	jnz	.stay
	bt	qword [g_sops+rbx*8],OP_H_RECV_M
	jnc	.go
	or	byte [r8+HMS_FL],HMF_MIG
	call	hms_cancel
.stay:
	clc
	ret
.go:
	stc
	ret

; ebx = a session freed: its kept buffers back to the ring, its record
; cleared. Keeps rbx, r12-r15.
hms_drop:
	hms_rec	r8
	mov	edi,[r8+HMS_HEAD]
.next:
	test	edi,edi
	jz	.clear
	dec	edi
	mov	eax,[g_hmn_next+rdi*4]
	push	rax
	push	r8
	push	rbx
	call	buf_release
	pop	rbx
	pop	r8
	pop	rdi
	jmp	.next
.clear:
	xor	eax,eax
	mov	[r8],rax
	mov	[r8+8],rax
	ret

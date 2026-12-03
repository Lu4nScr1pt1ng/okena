; HTTP/3 towards backends: pools with `protocol h3` (quic/client.inc makes
; the connections).
;
; An upstream connection (UC) is a client QUIC connection (SF_QC with
; QF_CLIENT) to one server, carrying many requests as streams; at most
; H3U_PER of them a server, each taking requests up to what the server
; allows (initial_max_streams_bidi, then MAX_STREAMS).
;
; A session whose pool speaks HTTP/3 (g_uph3) attaches to one instead of
; taking a socket, the mirror of h2u.inc:
;
;   h_send on its upstream side (h3u_send) gives the request: its HTTP/1.1
;       head becomes a HEADERS frame (QPACK: the static table, literals, no
;       inserts), its body DATA frames, all in the stream's send ring (in
;       its own buffers: an h3 pool has no TCP upstream TLS nor HTTP/2), FIN
;       at the end of the request (h3u_req_end);
;   h_recv on its upstream side (h3u_recv) reads the response written as
;       HTTP/1.1 from the HEADERS and DATA (h3u_resp_bytes): chunk-framed
;       when the server gave no content-length, trailers after the last
;       chunk. The stream's window opens as the response is read.
;
; Its stream entry (QSK_UREQ) is the connection's, its owner the session;
; the entry goes once the request is all acknowledged and the response
; ended (or the session left: RESET_STREAM, STOP_SENDING).

H3U_PER		:= 8				; connections a server at most (the pool's
						; connections=, 2 by default)
H3U_WAIT_MAX	:= 128				; requests waiting for one to connect
QSK_UREQ	:= 8				; a stream entry: one of our requests (client.inc)

; a requesting session's state, in its buffers
HB_U3		:= 1 shl 17
U3_UC		:= 0				; d: its UC
U3_UCG		:= 4				; d: that UC's generation
U3_F		:= 8				; d: U3F_*
U3_PL		:= 12				; d: request bytes waiting for room
U3_PP		:= 16				; q
U3_BL		:= 24				; d: next in the UC's waiting list (+ 1)
U3_HBN		:= 28				; d: a header block's bytes gathered (U3HB)
U3_ENT		:= 32				; q: its stream entry, 0 none yet
U3_TXH		:= 40				; q: the entry's send ring header
U3_SID		:= 48				; q: the stream's id
HB_U3Q		:= HB_U3 + 64			; the response queue (Q_* layout of h2.inc)
U3TX_CAP	:= 32768
HB_U3TX		:= (1 shl HB_SHIFT) - U3TX_CAP	; the request's send ring
U3HB_CAP	:= 8192
HB_U3HB		:= HB_U3TX - U3HB_CAP		; a header block: the request's encoded, a
						; response's gathered
U3Q_CAP		:= HB_U3HB - HB_U3Q - Q_DATA
U3_WIN		:= 65536			; the stream's window (initial_max_stream_data_bidi_local):
assert U3Q_CAP >= U3_WIN + U3_WIN / 8		; the queue holds it, chunk framing and all
assert HB_U3 >= HB_UPTLS
U3F_HEAD	:= 1				; HEADERS went into the ring
U3F_END		:= 2				; and FIN
U3F_RST		:= 4				; the stream failed (reset, or its connection went)
U3F_WAITING	:= 8				; in the UC's waiting list
U3F_SENDING	:= 16				; an h_send is pending
U3F_RHEAD	:= 32				; the final response head came
U3F_REND	:= 64				; the response ended
U3F_FINISH	:= 128				; the request is to end (FIN)
U3F_CHUNKED	:= 256				; the response goes chunk-framed
U3F_TRAIL	:= 512				; its trailers went (the last chunk with them)
U3F_CREDIT	:= 1024				; window to give back (MAX_STREAM_DATA)

; a UC's waiting state, in its client areas (client.inc's QC_TLSOUT room)
QCC_W		:= (QCC_TC + TC_FULL + 63) and not 63
W3_N		:= 0				; d: waiting for it to connect
W3_READY	:= 4				; d: 1 once its 1-RTT keys are in
W3_LOAD		:= 8				; d: attached requests
W3_BLKH		:= 12				; d: requests waiting for room (+ 1)
W3_BLKT		:= 16				; d
W3_SLOT		:= 20				; d: its registry slot + 1
W3_DEADLINE	:= 24				; q: µs (g_qnow) its handshake must be done by:
						; the pool's connect timeout
W3_ENT		:= 64				; (session, generation) each
assert QCC_W + W3_ENT + H3U_WAIT_MAX * 8 <= QCC_RTRY

bss
	g_uph3		rb 1 shl 20		; a session's upstream is an HTTP/3 stream
	align 4
	g_h3u		rd MAX_SERVERS * H3U_PER	; UC session + 1, a server's slots
	g_h3ug		rd MAX_SERVERS * H3U_PER	; their generations
	g_h3ulim	dd ?			; the pool's connections= (h3u_connect)
end bss

; reg = a requesting session's U3 area (session in sreg, its low 32 bits),
; in the buffers it holds (H_BUF: a lent one stays lent while its exchange
; runs). Clobbers rax.
macro u3_at reg*, sreg*
	mov	rax,sreg
	mov	eax,eax
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	reg,[rax+H_BUF]
	add	reg,HB_U3
end macro

; ebx = session, its pool's `protocol h3`: a server, then a stream on one of
; its UCs (http_connected now when it runs, else when it connects)
h3u_connect:
	push	r12
	push	r13
	sess_ptr
	mov	r12,rax
	h_rec
	call	pick_key_http
	call	sticky_pick
	cmp	eax,NIL
	jne	.picked
	mov	edi,[r12+S_POOL]
	mov	esi,NIL
	h_rec
	test	dword [r15+H_FLAGS],HX_AVOID
	jz	@f
	and	dword [r15+H_FLAGS],not HX_AVOID
	mov	esi,[r12+S_SERVER]		; a retry: another server if there is one
@@:
	call	server_pick
.picked:
	cmp	eax,NIL
	je	.failed
	mov	edi,eax
	call	sv_claim
	jnc	.failed
	mov	r13d,eax
	mov	[r12+S_SERVER],eax
	or	dword [r12+S_FLAGS],SF_COUNTED
	mov	byte [g_uph3+rbx],1
	h_rec
	and	dword [r15+H_FLAGS],not HX_REUSED
	mov	rdi,[r15+H_BUF]			; a fresh upstream state
	add	rdi,HB_U3
	xor	eax,eax
	mov	ecx,(64 + Q_DATA) / 8
	rep	stosq
	mov	rax,[r15+H_BUF]
	mov	qword [rax+HB_U3Q+Q_CLEN],-1
	mov	eax,[r12+S_POOL]
	imul	rax,rax,PL_SIZE
	mov	eax,[g_pools+rax+PL_QCONNS]
	mov	[g_h3ulim],eax
	mov	edi,r13d
	xor	esi,esi
	call	h3u_find			; one with room
	cmp	edi,NIL
	jne	.attach
	mov	edi,r13d
	mov	esi,[r12+S_LST]
	mov	edx,[r12+S_POOL]
	call	h3u_new				; another, up to connections=
	cmp	edi,NIL
	jne	.attach
	mov	edi,r13d
	mov	esi,1
	call	h3u_find			; the least loaded: waits for a stream there
	cmp	edi,NIL
	je	.no_uc
.attach:
	mov	r13d,edi
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	ecx,[rax+S_GEN]
	h_rec
	mov	rdx,[r15+H_BUF]
	mov	[rdx+HB_U3+U3_UC],r13d
	mov	[rdx+HB_U3+U3_UCG],ecx
	mov	edx,r13d			; the UC's buffers
	shl	rdx,HB_SHIFT
	add	rdx,[g_hbuf_base]
	inc	dword [rdx+QCC_W+W3_LOAD]
	cmp	dword [rdx+QCC_W+W3_READY],0
	jne	.go
	test	dword [rdx+QC_FLAGS],QF_C0	; 0-RTT: a request safe to replay (no
	jz	.wait				; body, idempotent; the method checked
	h_rec					; again as it goes: h3u_stream_out)
	mov	eax,[r15+H_FLAGS]
	and	eax,HX_NOBODY or HX_IDEMPOTENT
	cmp	eax,HX_NOBODY or HX_IDEMPOTENT
	jne	.wait
.go:
	mov	dword [r12+S_STATE],ST_OPEN	; it runs: the request goes now
	pop	r13
	pop	r12
	jmp	http_connected
.wait:
	mov	eax,[rdx+QCC_W+W3_N]		; until it connects
	inc	dword [rdx+QCC_W+W3_N]
	mov	[rdx+QCC_W+W3_ENT+rax*8],ebx
	mov	ecx,[r12+S_GEN]
	mov	[rdx+QCC_W+W3_ENT+rax*8+4],ecx
	pop	r13
	pop	r12
	ret
.no_uc:
	mov	byte [g_uph3+rbx],0
	call	session_uncount
.failed:
	pop	r13
	pop	r12
	jmp	http_connect_failed

; edi = server, esi = 0: edi = one of its UCs with room for another
; request, or NIL; esi = 1: the least loaded of those alive (its requests
; take turns for its streams), or NIL
h3u_find:
	push	rbx
	push	r12
	push	r13
	push	rbp
	push	r14
	mov	ebp,esi
	mov	r14d,NIL			; (the least loaded so far, its load in
	mov	dword [rsp-8],-1		; the red zone)
	imul	r12d,edi,H3U_PER
	mov	r13d,H3U_PER
.slot:
	mov	ebx,[g_h3u+r12*4]
	test	ebx,ebx
	jz	.next
	dec	ebx
	sess_ptr
	mov	ecx,[g_h3ug+r12*4]
	cmp	[rax+S_GEN],ecx
	jne	.stale
	test	dword [rax+S_FLAGS],SF_QC
	jz	.stale
	mov	ecx,[rax+S_STATE]
	cmp	ecx,ST_CLOSING
	je	.next
	cmp	ecx,ST_FREE
	je	.stale
	mov	edx,ebx
	shl	rdx,HB_SHIFT
	add	rdx,[g_hbuf_base]
	test	dword [rdx+QC_FLAGS],QF_CLOSE
	jnz	.next
	cmp	dword [rdx+QC_STATE],QCS_CLOSING
	je	.next
	mov	r8d,[rdx+QCC_W+W3_LOAD]
	test	ebp,ebp
	jz	.room
	cmp	r8d,[rsp-8]			; any: the least loaded
	jae	.next
	mov	[rsp-8],r8d
	mov	r14d,ebx
	jmp	.next
.room:
	cmp	dword [rdx+QCC_W+W3_READY],0
	je	.connecting
	mov	rax,[rdx+QC_MAXS_PEER]		; its streams at most (those it allows past
	sub	rax,[rdx+QC_NEXTBIDI]		; the ones opened: the waiting take turns)
	jbe	.next
	cmp	r8d,H3_MAXS
	jae	.next
	jmp	.found
.connecting:
	cmp	dword [rdx+QCC_W+W3_N],H3U_WAIT_MAX
	jae	.next
.found:
	mov	edi,ebx
	jmp	.out
.stale:
	mov	dword [g_h3u+r12*4],0
.next:
	inc	r12d
	dec	r13d
	jnz	.slot
	mov	edi,r14d			; (NIL unless any)
.out:
	pop	r14
	pop	rbp
	pop	r13
	pop	r12
	pop	rbx
	ret

; edi = server, esi = the listener it is counted on, edx = its pool: edi =
; a new UC to it (connecting), or NIL (no slot, no session, no socket).
; Requests (h3u_connect) and MASQUE flows (masquec.inc) take them.
h3u_new:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	rbp
	mov	r13d,edi
	mov	r14d,esi
	mov	ebp,edx
	imul	r12d,edi,H3U_PER
	mov	ecx,[g_h3ulim]			; (the pool's connections=)
	test	ecx,ecx
	jz	.none
.slot:
	mov	eax,[g_h3u+r12*4]		; free, or its connection going (closing,
	test	eax,eax				; gone): taken over
	jz	.free
	dec	eax
	mov	edx,eax
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	r8d,[g_h3ug+r12*4]
	cmp	[rax+S_GEN],r8d
	jne	.free
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.free
	shl	rdx,HB_SHIFT
	add	rdx,[g_hbuf_base]
	cmp	dword [rdx+QC_STATE],QCS_CLOSING
	je	.free
	test	dword [rdx+QC_FLAGS],QF_CLOSE
	jnz	.free
	inc	r12d
	dec	ecx
	jnz	.slot
	jmp	.none
.free:
	mov	edi,r14d
	mov	esi,r13d
	mov	edx,ebp
	call	qcc_new
	cmp	eax,NIL
	je	.none
	mov	ebx,eax
	sess_ptr
	mov	ecx,[rax+S_GEN]
	lea	edx,[rbx+1]
	mov	[g_h3u+r12*4],edx
	mov	[g_h3ug+r12*4],ecx
	qc_regs
	lea	rdi,[r15+QCC_W]			; its waiting state
	mov	ecx,W3_ENT / 8
	xor	eax,eax
	rep	stosq
	lea	eax,[r12+1]
	mov	[r15+QCC_W+W3_SLOT],eax
	call	qs_clock			; (g_qnow moves with QUIC traffic only)
	mov	eax,ebp				; its deadline: the pool's connect timeout
	imul	rax,rax,PL_SIZE
	lea	rcx,[g_pools+rax]
	imul	rax,[rcx+PL_TIMEOUT],1000000
	mov	r8,rax
	mov	rax,[rcx+PL_TIMEOUT+8]
	xor	edx,edx
	mov	ecx,1000
	div	rcx
	add	rax,r8
	add	rax,[g_qnow]
	mov	[r15+QCC_W+W3_DEADLINE],rax
	mov	edi,ebx
	jmp	.out
.none:
	mov	edi,NIL
.out:
	pop	rbp
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; qs_tick, a client connection (ebx, r15): CF when its handshake is past
; the pool's connect timeout (it goes: its waiting requests fail, a retry
; may pick another server)
h3u_late:
	test	dword [r15+QC_FLAGS],QF_CAPP
	jnz	.no
	mov	rax,[r15+QCC_W+W3_DEADLINE]
	cmp	rax,[g_qnow]
	jae	.no
	stc
	ret
.no:
	clc
	ret

; qs_tick, a client connection (ebx, r15), established: idle for its
; limit (the pool's `idle=`, the server's max_idle_timeout, our 30 s: the
; least, less a second, so ours ends it first) with no request on it, it
; closes (CONNECTION_CLOSE H3_NO_ERROR); with requests waiting on a quiet
; server, a PING at half of it keeps it alive.
h3u_idle:
	cmp	dword [r15+QCC_W+W3_READY],0
	je	.out
	cmp	dword [r15+QC_STATE],QCS_CLOSING
	je	.out
	mov	ecx,30
	sess_ptr
	mov	eax,[rax+S_POOL]
	imul	rax,rax,PL_SIZE
	mov	eax,[g_pools+rax+PL_CIDLE]
	test	eax,eax
	jz	@f
	cmp	eax,ecx
	jae	@f
	mov	ecx,eax
@@:
	mov	eax,[r15+QCC_PIDLE]
	test	eax,eax
	jz	@f
	cmp	eax,ecx
	jae	@f
	mov	ecx,eax
@@:
	dec	ecx				; (a second short: a tick may be late)
	jg	@f
	mov	ecx,1
@@:
	mov	eax,[g_tick]
	mov	edx,[r15+QCC_LASTRX]
	test	edx,edx
	jnz	@f
	mov	[r15+QCC_LASTRX],eax		; (none yet: from now)
	jmp	.out
@@:
	sub	eax,edx				; seconds quiet
	cmp	dword [r15+QCC_W+W3_LOAD],0
	jne	.busy
	cmp	eax,ecx
	jb	.out
	mov	qword [r15+QC_ERR],H3E_NO_ERROR	; done with: closed, said so
	or	dword [r15+QC_FLAGS],QF_APP_ERR
	jmp	qc_fail
.busy:
	add	eax,eax
	cmp	eax,ecx
	jb	.out
	cmp	dword [r15+QC_PROBE+QL_APP*4],0
	jne	.out
	mov	dword [r15+QC_PROBE+QL_APP*4],1	; PING
	jmp	qc_dirty
.out:
	ret

; a UC's 1-RTT keys are in (client.inc, after qc_established): the requests
; waiting for it go. ebx, r15 = it.
h3u_ready:
	push	r12
	push	r13
	mov	dword [r15+QCC_W+W3_READY],1
	xor	r12d,r12d
.waiter:
	cmp	r12d,[r15+QCC_W+W3_N]
	jae	.waited
	mov	edi,[r15+QCC_W+W3_ENT+r12*8]
	mov	ecx,[r15+QCC_W+W3_ENT+r12*8+4]
	inc	r12d
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	cmp	[rax+S_GEN],ecx
	jne	.waiter
	cmp	byte [g_uph3+rdi],0
	je	.waiter
	cmp	dword [rax+S_STATE],ST_CONNECTING
	jne	.waiter
	mov	dword [rax+S_STATE],ST_OPEN
	push	rbx
	push	r15
	mov	ebx,edi
	call	http_connected			; its head goes out as HEADERS
	pop	r15
	pop	rbx
	jmp	.waiter
.waited:
	mov	dword [r15+QCC_W+W3_N],0
	call	h3u_unblock			; (those 0-RTT held back)
	pop	r13
	pop	r12
	jmp	qc_dirty

; a UC goes (qc_closing, client.inc's or not): the requests waiting for it
; fail to connect, those on it see their streams fail. ebx, r15 = it.
h3u_gone:
	test	dword [r15+QC_FLAGS],QF_CLIENT
	jz	.out
	call	mqc_uc_gone			; (its MASQUE flows' streams too)
	push	r12
	push	r13
	mov	eax,[r15+QCC_W+W3_SLOT]		; out of the registry (unless its slot
	test	eax,eax				; went to another already)
	jz	@f
	lea	ecx,[rbx+1]
	cmp	[g_h3u+rax*4-4],ecx
	jne	.slot_gone
	mov	dword [g_h3u+rax*4-4],0
.slot_gone:
	mov	dword [r15+QCC_W+W3_SLOT],0
@@:
	xor	r12d,r12d
.waiter:
	cmp	r12d,[r15+QCC_W+W3_N]
	jae	.streams
	mov	edi,[r15+QCC_W+W3_ENT+r12*8]
	mov	ecx,[r15+QCC_W+W3_ENT+r12*8+4]
	inc	r12d
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	cmp	[rax+S_GEN],ecx
	jne	.waiter
	cmp	byte [g_uph3+rdi],0
	je	.waiter
	cmp	dword [rax+S_STATE],ST_CONNECTING
	jne	.waiter
	mov	byte [g_uph3+rdi],0
	push	rbx
	push	r15
	push	r12
	mov	ebx,edi
	mov	r12,rax				; (session_uncount: r12 the session)
	call	session_uncount
	call	http_connect_failed
	pop	r12
	pop	r15
	pop	rbx
	jmp	.waiter
.streams:
	mov	dword [r15+QCC_W+W3_N],0
	lea	r12,[r15+QC_QST]		; its requests: failed
	mov	r13d,QST_N
.entry:
	cmp	dword [r12+QST_KIND],QSK_UREQ
	jne	.skip
	mov	dword [r12+QST_KIND],QSK_FREE
	qst_bit	btr, r12, QC_QSTM
	mov	edi,[r12+QST_SESS]
	cmp	edi,NIL
	je	.skip
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r12+QST_SGEN]
	jne	.skip
	cmp	byte [g_uph3+rdi],0
	je	.skip
	push	rbx
	push	r15
	call	h3u_fail
	pop	r15
	pop	rbx
.skip:
	add	r12,QST_SIZE
	dec	r13d
	jnz	.entry
	pop	r13
	pop	r12
.out:
	ret

; ebx = requesting session: it leaves its UC (its exchange is over, it is
; closing): its stream, unless ended both ways, is cancelled. Keeps rbx.
h3u_detach:
	cmp	byte [g_uph3+rbx],0
	je	.out
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	byte [g_uph3+rbx],0
	mov	r13d,ebx
	u3_at	r12, rbx
	mov	ebx,[r12+U3_UC]
	sess_ptr
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r12+U3_UCG]
	jne	.done
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.done
	qc_regs
	dec	dword [r15+QCC_W+W3_LOAD]
	jns	@f
	mov	dword [r15+QCC_W+W3_LOAD],0
@@:
	mov	r8,[r12+U3_ENT]			; its stream
	test	r8,r8
	jz	.done
	cmp	dword [r8+QST_KIND],QSK_UREQ
	jne	.done
	cmp	[r8+QST_SESS],r13d
	jne	.done
	mov	eax,[r12+U3_F]
	and	eax,U3F_REND or U3F_END
	cmp	eax,U3F_REND or U3F_END
	je	.ended
	mov	rax,[r8+QST_ID]			; cut short: what is still open of it
	test	dword [r12+U3_F],U3F_REND	; reset
	jnz	@f
	mov	rdx,H3E_REQ_CANCELLED or QRST_STOP
	call	qc_rst_add
@@:
	test	dword [r12+U3_F],U3F_END
	jnz	.ended
	call	h3u_final			; rdx: its final size
	or	rdx,H3E_REQ_CANCELLED
	mov	rax,[r8+QST_ID]
	call	qc_rst_add
.ended:
	call	h3u_entry_free
	call	h3u_unblock			; (a stream less: the waiting may go)
	call	qc_dirty
.done:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
.out:
	ret

; r8 = a request's stream entry, r15 = its UC: free (its owner told no more)
h3u_entry_free:
	mov	dword [r8+QST_KIND],QSK_FREE
	mov	dword [r8+QST_SESS],NIL
	qst_bit	btr, r8, QC_QSTM
	inc	qword [r15+QC_SDONE]
	ret

; edi = requesting session: its stream failed (reset by the server, its
; connection gone): what it waits for ends in an error
h3u_fail:
	push	rbx
	push	r14
	mov	ebx,edi
	u3_at	r14, rbx
	or	dword [r14+U3_F],U3F_RST
	mov	qword [r14+U3_ENT],0
	test	dword [r14+U3_F],U3F_SENDING
	jz	@f
	and	dword [r14+U3_F],not U3F_SENDING
	mov	rax,-1
	mov	edx,2
	mov	ecx,SIDE_UP
	call	hep_queue
@@:
	add	r14,HB_U3Q - HB_U3
	call	h3u_serve_k
	pop	r14
	pop	rbx
	ret

; r8 = a request's stream entry, r15 = its UC: the server reset it
; (RESET_STREAM): unless its response came whole, the session sees it fail.
; The entry goes. Keeps rsi, rdx.
h3u_peer_reset:
	push	rsi
	push	rdx
	push	rbx
	push	r15
	mov	edi,[r8+QST_SESS]
	call	h3u_entry_free
	call	qc_maxs_check
	cmp	edi,NIL
	je	.out
	call	h3u_owner			; ZF: edi is still its owner
	jne	.out
	u3_at	rax, rdi
	mov	qword [rax+U3_ENT],0
	test	dword [rax+U3_F],U3F_REND
	jnz	.out
	call	h3u_fail
.out:
	pop	r15
	pop	rbx
	pop	rdx
	pop	rsi
	ret

; r8 = a request's stream entry, r9 = the error, r15 = its UC: the server
; wants no more of the request (STOP_SENDING; after a whole response, as RFC
; 9114 4.1 allows): what is left of the body is dropped, a send waiting
; completes, the stream's sending part is reset; the response goes on.
; Keeps rsi, rdx.
h3u_peer_stop:
	push	rsi
	push	rdx
	push	rbx
	push	r12
	push	r15
	mov	edi,[r8+QST_SESS]
	cmp	edi,NIL
	je	.out
	call	h3u_owner
	jne	.out
	u3_at	r12, rdi
	test	dword [r12+U3_F],U3F_END	; (its FIN went already: nothing to stop)
	jnz	.out
	or	dword [r12+U3_F],U3F_END
	and	dword [r12+U3_F],not U3F_FINISH
	mov	dword [r12+U3_PL],0
	mov	rax,[r12+U3_TXH]		; no more of it sent (nor again)
	test	rax,rax
	jz	@f
	mov	rcx,[rax+TX_HIGH]
	mov	[rax+TX_SENT],rcx
	mov	[rax+TX_END],rcx
	mov	[rax+TX_BASE],rcx
	mov	dword [rax+TX_NACK],0
@@:
	call	h3u_final
	or	rdx,H3E_NO_ERROR		; RESET_STREAM (RFC 9114 4.1: H3_NO_ERROR
	mov	rax,[r8+QST_ID]			; after a whole response)
	call	qc_rst_add
	test	dword [r12+U3_F],U3F_SENDING
	jz	.dirty
	and	dword [r12+U3_F],not U3F_SENDING
	mov	ebx,edi
	xor	eax,eax
	mov	edx,2
	mov	ecx,SIDE_UP
	call	hep_queue
	mov	r15,[rsp]
.dirty:
	mov	rbx,[rsp+16]			; (the connection)
	call	qc_dirty
.out:
	pop	r15
	pop	r12
	pop	rbx
	pop	rdx
	pop	rsi
	ret

; r12 = a requesting session's U3 area: rdx = its stream's final size (the
; bytes that went on it) shl QRST_FSHIFT
h3u_final:
	xor	edx,edx
	mov	rcx,[r12+U3_TXH]
	test	rcx,rcx
	jz	@f
	mov	rdx,[rcx+TX_HIGH]
	shl	rdx,QRST_FSHIFT
@@:
	ret

; r8 = a request's stream entry, edi = its session: ZF when the session is
; still the one that opened it, its upstream still HTTP/3
h3u_owner:
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r8+QST_SGEN]
	jne	.no
	cmp	byte [g_uph3+rdi],0
	je	.no_nz
	cmp	eax,eax
	ret
.no_nz:
	or	ecx,1
	test	ecx,ecx
.no:
	ret

; ------------------------------------------------------------- request

; ebx = requesting session, rdi = bytes, esi = how many: its request's next
; (the head first, then the body), on its stream
h3u_send:
	u3_at	rax, rbx
	mov	[rax+U3_PP],rdi
	mov	[rax+U3_PL],esi
	or	dword [rax+U3_F],U3F_SENDING
	jmp	h3u_kick

; http_start_response of a requesting session: the request is all sent, FIN
; goes if it has not (keeps the registers proxy.inc needs)
h3u_req_end:
	push	rax
	u3_at	rax, rbx
	test	dword [rax+U3_F],U3F_END
	jnz	@f
	or	dword [rax+U3_F],U3F_FINISH
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	call	h3u_kick
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
@@:
	pop	rax
	ret

; ebx = requesting session: its UC takes what it has (the request, FIN,
; credit), or it waits in the UC's list
h3u_kick:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12d,ebx
	u3_at	rdx, rbx
	mov	edi,[rdx+U3_UC]
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[rdx+U3_UCG]
	jne	.orphan
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.orphan
	mov	ebx,edi
	qc_regs
	mov	edi,r12d
	call	h3u_stream_out
	jnc	.out_dirty
	u3_at	rdx, r12			; waiting: into the list once
	test	dword [rdx+U3_F],U3F_WAITING
	jnz	.out_dirty
	or	dword [rdx+U3_F],U3F_WAITING
	mov	dword [rdx+U3_BL],0
	lea	eax,[r12+1]
	mov	ecx,[r15+QCC_W+W3_BLKT]
	mov	[r15+QCC_W+W3_BLKT],eax
	test	ecx,ecx
	jz	.first
	dec	ecx
	u3_at	rdx, rcx
	lea	eax,[r12+1]
	mov	[rdx+U3_BL],eax
	jmp	.out_dirty
.first:
	mov	[r15+QCC_W+W3_BLKH],eax
.out_dirty:
	call	qc_dirty
	jmp	.out
.orphan:
	mov	ebx,r12d			; no connection: a pending send fails
	u3_at	rdx, rbx
	test	dword [rdx+U3_F],U3F_SENDING
	jz	.out
	and	dword [rdx+U3_F],not U3F_SENDING
	mov	rax,-1
	mov	edx,2
	mov	ecx,SIDE_UP
	call	hep_queue
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; a UC has room again (a stream less, MAX_STREAMS, its ring emptied): the
; requests waiting in its list go, in turn, until one waits again. ebx,
; r15 = it. Keeps rbx, r12-r15.
h3u_unblock:
	push	r12
	push	r13
.next:
	mov	eax,[r15+QCC_W+W3_BLKH]
	test	eax,eax
	jz	.done
	lea	r12d,[rax-1]
	u3_at	r13, r12
	mov	eax,[r13+U3_BL]
	mov	[r15+QCC_W+W3_BLKH],eax
	test	eax,eax
	jnz	@f
	mov	dword [r15+QCC_W+W3_BLKT],0
@@:
	and	dword [r13+U3_F],not U3F_WAITING
	cmp	byte [g_uph3+r12],0
	je	.next
	mov	edi,r12d
	call	h3u_stream_out
	jnc	.next
	or	dword [r13+U3_F],U3F_WAITING	; waits again: back first
	mov	eax,[r15+QCC_W+W3_BLKH]
	mov	[r13+U3_BL],eax
	lea	eax,[r12+1]
	mov	[r15+QCC_W+W3_BLKH],eax
	cmp	dword [r15+QCC_W+W3_BLKT],0
	jne	.done
	mov	[r15+QCC_W+W3_BLKT],eax
.done:
	pop	r13
	pop	r12
	ret

; edi = requesting session, r15 = its UC (ebx it): what it has goes into its
; stream's ring (opening the stream first). CF: it must wait (no stream
; allowed yet, the ring full). Keeps rbx, r15.
h3u_stream_out:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	mov	ebp,edi
	u3_at	r12, rbp			; r12 = its U3 area
	mov	eax,ebp
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	r14,rax				; its record
	test	dword [r12+U3_F],U3F_RST
	jnz	.failed_send
	test	dword [r12+U3_F],U3F_CREDIT	; window for the response it read
	jz	.request
	mov	r8,[r12+U3_ENT]
	test	r8,r8
	jz	.request
	and	dword [r12+U3_F],not U3F_CREDIT
	mov	eax,[r12+HB_U3Q-HB_U3+Q_PEND]
	mov	dword [r12+HB_U3Q-HB_U3+Q_PEND],0
	add	[r8+QST_MSD],rax
	mov	dword [r8+QST_MSDPEND],1
	or	dword [r15+QC_FL2],QF2_MSD
.request:
	test	dword [r12+U3_F],U3F_SENDING
	jz	.finish
	test	dword [r12+U3_F],U3F_END	; the server stopped it: the rest is
	jz	.chunk				; dropped
	mov	dword [r12+U3_PL],0
.chunk:
	cmp	dword [r12+U3_PL],0
	je	.sent
	test	dword [r12+U3_F],U3F_HEAD
	jz	.head
	; DATA, as much as the ring takes
	mov	r13,[r12+U3_TXH]
	mov	rax,[r13+TX_END]
	sub	rax,[r13+TX_BASE]
	mov	ecx,[r13+TX_CAPV]
	sub	rcx,rax
	sub	rcx,9				; (its frame header)
	jle	.wait
	mov	eax,[r12+U3_PL]
	cmp	rax,rcx
	jbe	@f
	mov	eax,ecx
@@:
	cmp	eax,16384
	jbe	@f
	mov	eax,16384
@@:
	mov	ebx,eax
	sub	rsp,16				; type 0, its length
	mov	byte [rsp],0
	lea	rdi,[rsp+1]
	call	qv_write
	lea	rsi,[rsp]
	mov	rcx,rdi
	sub	rcx,rsi
	call	h3tx_put
	add	rsp,16
	mov	rsi,[r12+U3_PP]
	mov	ecx,ebx
	call	h3tx_put
	add	[r12+U3_PP],rbx
	sub	[r12+U3_PL],ebx
	call	.sendable
	jmp	.chunk
.head:
	test	dword [r15+QC_FLAGS],QF_CLOSE
	jnz	.failed_send
	test	dword [r15+QC_FLAGS],QF_CAPP	; 0-RTT: GET, HEAD, OPTIONS only (RFC
	jnz	.method_ok			; 8470); the rest waits for 1-RTT
	mov	rsi,[r12+U3_PP]
	mov	ecx,[r12+U3_PL]
	cmp	ecx,8
	jb	.wait
	cmp	dword [rsi],'GET '
	je	.method_ok
	cmp	dword [rsi],'HEAD'
	jne	@f
	cmp	byte [rsi+4],' '
	je	.method_ok
@@:
	cmp	dword [rsi],'OPTI'
	jne	.wait
	cmp	dword [rsi+4],'ONS '
	jne	.wait
.method_ok:
	mov	rax,[r15+QC_NEXTBIDI]		; a stream the server allows?
	shr	rax,2
	cmp	rax,[r15+QC_MAXS_PEER]
	jae	.wait
	mov	rax,[r15+QC_NEXTBIDI]
	call	qst_new
	test	r8,r8
	jz	.wait				; (no entry free: one goes before)
	add	qword [r15+QC_NEXTBIDI],4
	mov	dword [r8+QST_KIND],QSK_UREQ
	qst_bit	bts, r8, QC_QSTM
	mov	[r8+QST_SESS],ebp
	push	rbx
	mov	ebx,ebp
	sess_ptr
	pop	rbx
	mov	eax,[rax+S_GEN]
	mov	[r8+QST_SGEN],eax
	mov	qword [r8+QST_MSD],U3_WIN
	mov	qword [r8+QST_FTYPE],-1
	mov	ecx,[g_tick]
	mov	[r8+QST_OPENED],ecx
	mov	[r12+U3_ENT],r8
	mov	rax,[r8+QST_ID]
	mov	[r12+U3_SID],rax
	call	qth_of				; its send ring: the header with the
	mov	r13,rax				; connection, the ring in its buffers
	mov	[r12+U3_TXH],rax
	mov	[rax+TX_OWN],ebp
	mov	ecx,[r8+QST_SGEN]
	mov	[rax+TX_OWNG],ecx
	mov	rdi,rax
	xor	eax,eax
	repeat TX_ACK / 8, k:0
		mov	[rdi+k*8],rax
	end repeat
	mov	[rdi+TX_XLO],rax
	mov	[rdi+TX_XHI],rax
	mov	dword [rdi+TX_CAPV],U3TX_CAP
	mov	rax,[r15+QC_PSD_BIDI]
	mov	[rdi+TX_MAXSD],rax
	lea	rax,[r12+HB_U3TX-HB_U3]
	mov	[rdi+TX_RING],rax
	cmp	dword [r15+QC_HQ],0		; hq-interop: "GET /path" and FIN
	jne	.hq_request
	; HEADERS: the request's head encoded (QPACK) after a room for its frame
	; header
	mov	rsi,[r12+U3_PP]
	mov	ecx,[r12+U3_PL]
	lea	rdi,[r12+HB_U3HB-HB_U3+16]
	call	h3u_encode			; ecx = the head's length in the text
	jc	.failed_send
	mov	r9d,ecx
	lea	rax,[r12+HB_U3HB-HB_U3+16]
	sub	rdi,rax
	mov	ecx,edi				; the section's length
	lea	rdi,[r12+HB_U3HB-HB_U3+16]
	mov	dl,1				; HEADERS
	call	h3_fhdr				; rsi = the frame's start, eax = its header's length
	add	ecx,eax
	call	h3tx_put
	mov	eax,r9d
	add	[r12+U3_PP],rax
	sub	[r12+U3_PL],eax
	or	dword [r12+U3_F],U3F_HEAD
	call	.sendable
	jmp	.chunk
.hq_request:
	mov	rsi,[r12+U3_PP]			; the request line's target: between
	mov	ecx,[r12+U3_PL]			; its first two spaces
	xor	edx,edx
@@:
	cmp	edx,ecx
	jae	.failed_send
	cmp	byte [rsi+rdx],' '
	je	@f
	inc	edx
	jmp	@b
@@:
	inc	edx
	mov	r9d,edx				; the target's start
@@:
	cmp	edx,ecx
	jae	.failed_send
	cmp	byte [rsi+rdx],' '
	je	@f
	inc	edx
	jmp	@b
@@:
	sub	edx,r9d
	jz	.failed_send
	cmp	edx,U3HB_CAP - 16
	ja	.failed_send
	lea	rdi,[r12+HB_U3HB-HB_U3]
	mov	dword [rdi],'GET '
	add	rdi,4
	push	rsi
	lea	rsi,[rsi+r9]
	mov	ecx,edx
	rep	movsb
	pop	rsi
	mov	word [rdi],0x0A0D
	add	rdi,2
	lea	rsi,[r12+HB_U3HB-HB_U3]
	mov	rcx,rdi
	sub	rcx,rsi
	call	h3tx_put
	mov	dword [r12+U3_PL],0		; (all of it said: a body has no place in
	or	dword [r12+U3_F],U3F_HEAD or U3F_FINISH	; HTTP/0.9)
	call	.sendable
	jmp	.chunk
.failed_send:
	mov	dword [r12+U3_PL],0
	test	dword [r12+U3_F],U3F_SENDING
	jz	.done
	and	dword [r12+U3_F],not U3F_SENDING
	push	rbx
	mov	ebx,ebp
	mov	rax,-1
	mov	edx,2
	mov	ecx,SIDE_UP
	push	r15
	call	hep_queue
	pop	r15
	pop	rbx
	jmp	.done
.sent:
	and	dword [r12+U3_F],not U3F_SENDING
	push	rbx
	mov	ebx,ebp
	xor	eax,eax
	mov	edx,2
	mov	ecx,SIDE_UP
	push	r15
	call	hep_queue
	pop	r15
	pop	rbx
.finish:
	test	dword [r12+U3_F],U3F_FINISH
	jz	.done
	test	dword [r12+U3_F],U3F_HEAD
	jz	.done				; (the head first: FIN after it)
	test	dword [r12+U3_F],U3F_END or U3F_RST
	jnz	.finished
	mov	r13,[r12+U3_TXH]
	mov	dword [r13+TX_FIN],1
	or	dword [r12+U3_F],U3F_END
	call	.sendable
.finished:
	and	dword [r12+U3_F],not U3F_FINISH
.done:
	clc
	jmp	.out
.wait:
	stc
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret
; its entry may send: the send loop looks at it (QE_QSEND)
.sendable:
	mov	r8,[r12+U3_ENT]
	test	r8,r8
	jz	.sendable_out
	mov	rax,r8
	lea	rcx,[r15+QC_QST]
	sub	rax,rcx
	xor	edx,edx
	mov	ecx,QST_SIZE
	div	rcx
	mov	ecx,eax
	call	qe_ptr
	bts	[rax+QE_QSEND],rcx
.sendable_out:
	ret

; rsi = the request's text from its head ("METHOD target HTTP/1.1\r\n"
; fields "\r\n"), ecx = what is there, rdi = out: a QPACK field section of
; it (Required Insert Count 0, base 0; :method, :scheme https, :authority
; from Host, :path, then the fields but those of the connection, names in
; lower case). rdi past it, ecx = the head's length in the text. CF: no
; whole head, or not one.
h3u_encode:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12,rsi
	mov	r13d,ecx
	mov	rbp,rdi
	; the head's end
	xor	ecx,ecx
.end:
	lea	eax,[rcx+4]
	cmp	eax,r13d
	ja	.bad
	cmp	dword [r12+rcx],0x0A0D0A0D
	je	.ended
	inc	ecx
	jmp	.end
.ended:
	lea	r13d,[rcx+4]			; the head's length
	; the request line
	xor	ecx,ecx
@@:
	cmp	ecx,r13d
	jae	.bad
	cmp	byte [r12+rcx],' '
	je	@f
	inc	ecx
	jmp	@b
@@:
	test	ecx,ecx
	jz	.bad
	mov	r14d,ecx			; the method's length
	lea	r15,[r12+rcx+1]			; the target
	lea	ebx,[rcx+1]
@@:
	cmp	ebx,r13d
	jae	.bad
	cmp	byte [r12+rbx],' '
	je	@f
	inc	ebx
	jmp	@b
@@:
	lea	rax,[r12+rbx]
	sub	rax,r15
	jz	.bad
	mov	rbx,rax				; the target's length
	mov	rdi,rbp
	mov	word [rdi],0			; Required Insert Count 0, Delta Base 0
	add	rdi,2
	; :method
	mov	rsi,r12
	mov	ecx,r14d
	call	.method_index			; eax = a static index, 0 none
	test	eax,eax
	jz	.method_lit
	or	al,0xC0				; indexed, static
	stosb
	jmp	.scheme
.method_lit:
	mov	eax,17				; literal, the name of index 17 (:method)
	mov	cl,4
	mov	dl,0x50
	call	hp_put_int
	mov	eax,r14d
	mov	cl,7
	xor	edx,edx
	call	hp_put_int
	mov	rsi,r12
	mov	ecx,r14d
	rep	movsb
.scheme:
	mov	byte [rdi],0xC0 or 23		; :scheme https
	inc	rdi
	; :authority, from Host
	push	rdi
	mov	rsi,r12
	mov	ecx,r13d
	call	.host				; rsi/ecx = its value, CF none
	pop	rdi
	jc	.path
	push	rsi
	push	rcx
	mov	byte [rdi],0x50			; literal, the name of index 0 (:authority)
	inc	rdi
	pop	rcx
	push	rcx
	mov	eax,ecx
	mov	cl,7
	xor	edx,edx
	call	hp_put_int
	pop	rcx
	pop	rsi
	rep	movsb
.path:
	cmp	rbx,1
	jne	.path_lit
	cmp	byte [r15],'/'
	jne	.path_lit
	mov	byte [rdi],0xC1			; :path /
	inc	rdi
	jmp	.fields
.path_lit:
	mov	byte [rdi],0x51			; literal, the name of index 1 (:path)
	inc	rdi
	mov	eax,ebx
	mov	cl,7
	xor	edx,edx
	call	hp_put_int
	mov	rsi,r15
	mov	ecx,ebx
	rep	movsb
.fields:
	; the lines after the request line
	xor	ecx,ecx
@@:
	cmp	word [r12+rcx],0x0A0D
	je	@f
	inc	ecx
	jmp	@b
@@:
	add	ecx,2
.line:
	lea	eax,[rcx+2]
	cmp	eax,r13d
	ja	.done
	cmp	word [r12+rcx],0x0A0D
	je	.done				; the empty line
	mov	ebx,ecx				; the name's start
@@:
	cmp	ecx,r13d
	jae	.bad
	cmp	byte [r12+rcx],':'
	je	@f
	movzx	eax,byte [r12+rcx]
	sub	eax,'A'
	cmp	eax,25
	ja	.lc
	or	byte [r12+rcx],0x20		; (lower case: the text's own, for HTTP/3)
.lc:
	inc	ecx
	jmp	@b
@@:
	mov	r14d,ecx
	sub	r14d,ebx			; the name's length
	inc	ecx
@@:
	cmp	byte [r12+rcx],' '
	jne	@f
	inc	ecx
	jmp	@b
@@:
	mov	r9d,ecx				; the value's start
@@:
	cmp	word [r12+rcx],0x0A0D
	je	@f
	inc	ecx
	jmp	@b
@@:
	push	rcx
	lea	rsi,[r12+rbx]
	mov	edx,r14d
	push	rdi
	call	.skip_name			; ZF: one of the connection's
	pop	rdi
	je	.next_line
	lea	rsi,[r12+rbx]
	mov	ecx,r14d
	lea	r8,[r12+r9]
	mov	eax,[rsp]
	sub	eax,r9d
	mov	r9d,eax
	call	h3_lit
.next_line:
	pop	rcx
	add	ecx,2
	jmp	.line
.done:
	mov	ecx,r13d
	clc
	jmp	.out
.bad:
	stc
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret
; rsi/ecx = a method: eax = its static index (RFC 9204 A), 0 none
.method_index:
	xor	eax,eax
	cmp	ecx,3
	jne	@f
	cmp	word [rsi],'GE'
	jne	.mi_put
	cmp	byte [rsi+2],'T'
	jne	.mi_out
	mov	eax,17
	ret
.mi_put:
	cmp	word [rsi],'PU'
	jne	.mi_out
	cmp	byte [rsi+2],'T'
	jne	.mi_out
	mov	eax,21
	ret
@@:
	cmp	ecx,4
	jne	@f
	cmp	dword [rsi],'POST'
	jne	.mi_head
	mov	eax,20
	ret
.mi_head:
	cmp	dword [rsi],'HEAD'
	jne	.mi_out
	mov	eax,18
	ret
@@:
	cmp	ecx,6
	jne	@f
	cmp	dword [rsi],'DELE'
	jne	.mi_out
	cmp	word [rsi+4],'TE'
	jne	.mi_out
	mov	eax,16
	ret
@@:
	cmp	ecx,7
	jne	.mi_out
	cmp	dword [rsi],'OPTI'
	jne	.mi_out
	cmp	word [rsi+4],'ON'
	jne	.mi_out
	cmp	byte [rsi+6],'S'
	jne	.mi_out
	mov	eax,19
.mi_out:
	ret
; rsi/ecx = the head: rsi/ecx = its Host's value. CF: none
.host:
	push	rbx
	xor	ebx,ebx
.h_line:
	lea	eax,[rbx+8]
	cmp	eax,ecx
	ja	.h_none
	cmp	word [rsi+rbx],0x0A0D
	jne	.h_next
	mov	eax,dword [rsi+rbx+2]
	or	eax,0x20202020
	cmp	eax,'host'
	jne	.h_next
	cmp	byte [rsi+rbx+6],':'
	jne	.h_next
	lea	edx,[rbx+7]
@@:
	cmp	byte [rsi+rdx],' '
	jne	@f
	inc	edx
	jmp	@b
@@:
	mov	ebx,edx
@@:
	cmp	edx,ecx
	jae	.h_none
	cmp	word [rsi+rdx],0x0A0D
	je	@f
	inc	edx
	jmp	@b
@@:
	sub	edx,ebx
	add	rsi,rbx
	mov	ecx,edx
	pop	rbx
	clc
	ret
.h_next:
	inc	ebx
	jmp	.h_line
.h_none:
	pop	rbx
	stc
	ret
; rsi/edx = a field's name (lower case): ZF when it is not one HTTP/3 carries
; (the connection's own, and Host: :authority says it)
.skip_name:
	push	rdi
	mov	rdi,rsi
	mov	esi,edx
	lea	rdx,[.n_conn3]
	call	h2_name_in			; CF clear: in the list
	pop	rdi
	jc	@f
	xor	eax,eax				; ZF
	ret
@@:
	or	eax,1				; NZ
	ret
.n_conn3 db 4,'host',10,'connection',10,'keep-alive',16,'proxy-connection',17,'transfer-encoding',7,'upgrade',2,'te',0

; ------------------------------------------------------------ response

; rdi = a request's stream entry (QSK_UREQ), rsi = new bytes in order, rcx
; = how many (qc_stream_one): its frames into the session's response. CF:
; a connection error (QC_ERR set). r15 = the UC.
h3u_resp_bytes:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	mov	r12,rdi
	mov	r13,rsi
	mov	rbp,rcx
	mov	ebx,[r12+QST_SESS]		; its session, if still there
	cmp	ebx,NIL
	je	.ok				; (left: read, not kept)
	sess_ptr
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r12+QST_SGEN]
	jne	.ok
	cmp	byte [g_uph3+rbx],0
	je	.ok
	u3_at	r14, rbx
	cmp	dword [r15+QC_HQ],0		; hq-interop: the bytes are the body
	jne	.hq
.byte:
	test	rbp,rbp
	jz	.ok
	cmp	qword [r12+QST_FTYPE],-1
	jne	.payload
	; a frame's header: type and length, varints
	mov	eax,[r12+QST_FHAVE]
	cmp	eax,16
	jae	.frame_error
	movzx	ecx,byte [r13]
	mov	[r12+QST_FHDR+rax],cl
	inc	dword [r12+QST_FHAVE]
	inc	r13
	dec	rbp
	lea	rsi,[r12+QST_FHDR]		; whole?
	mov	edx,[r12+QST_FHAVE]
	add	rdx,rsi
	call	qv_read
	jc	.byte
	mov	r8,rax
	call	qv_read
	jc	.byte
	mov	[r12+QST_FTYPE],r8
	mov	[r12+QST_FLEFT],rax
	mov	dword [r12+QST_FHAVE],0
	mov	dword [r14+U3_HBN],0
	cmp	r8,1				; HEADERS: gathered whole
	jne	.data_check
	cmp	rax,U3HB_CAP
	ja	.excessive
	test	rax,rax
	jz	.frame_error
	jmp	.byte
.data_check:
	test	r8,r8
	jnz	.byte
	cmp	dword [r12+QST_PHASE],1		; DATA before the head, or after
	jne	.frame_unexpected		; the trailers
	jmp	.byte
.payload:
	mov	rcx,[r12+QST_FLEFT]
	cmp	rcx,rbp
	jbe	@f
	mov	rcx,rbp
@@:
	sub	[r12+QST_FLEFT],rcx
	sub	rbp,rcx
	mov	rax,[r12+QST_FTYPE]
	cmp	rax,1
	je	.hb
	test	rax,rax
	jz	.data
	add	r13,rcx				; another frame: skipped (RFC 9114 9)
	jmp	.frame_done
.data:
	; a body's bytes: to the queue, chunk-framed when it has no length
	push	rcx
	call	h3u_body			; r13/ecx: the bytes
	pop	rcx
	jc	.excessive
	add	[r14+HB_U3Q-HB_U3+Q_PEND],ecx	; (stream bytes: the window, when read)
	add	r13,rcx
	jmp	.frame_done
.hb:
	mov	eax,[r14+U3_HBN]
	lea	rdi,[r14+HB_U3HB-HB_U3+rax]
	add	[r14+U3_HBN],ecx
	mov	rsi,r13
	add	r13,rcx
	rep	movsb
	cmp	qword [r12+QST_FLEFT],0
	jne	.byte
	call	h3u_head			; the head, or the trailers
	jc	.message_error
.frame_done:
	cmp	qword [r12+QST_FLEFT],0
	jne	.byte
	mov	qword [r12+QST_FTYPE],-1
	jmp	.byte
.hq:
	call	h3u_hq_head
	mov	r13,r13
	mov	ecx,ebp
	call	h3u_body
	jc	.excessive
	add	[r14+HB_U3Q-HB_U3+Q_PEND],ebp
	jmp	.ok
.excessive:
	mov	qword [r15+QC_ERR],H3E_EXCESSIVE
	jmp	.app_error
.message_error:
	mov	qword [r15+QC_ERR],H3E_MESSAGE
	jmp	.app_error
.frame_unexpected:
	mov	qword [r15+QC_ERR],H3E_FRAME_UNEXPECTED
	jmp	.app_error
.frame_error:
	mov	qword [r15+QC_ERR],H3E_FRAME_ERROR
.app_error:
	or	dword [r15+QC_FLAGS],QF_APP_ERR
	stc
	jmp	.out
.ok:
	clc
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

; rdi = a request's stream entry: its FIN came (after all its bytes): the
; response ends. CF: none came whole (QC_ERR set). r15 = the UC.
h3u_resp_end:
	push	rbx
	push	r12
	push	r14
	mov	r12,rdi
	mov	ebx,[r12+QST_SESS]
	cmp	ebx,NIL
	je	.ok
	sess_ptr
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r12+QST_SGEN]
	jne	.ok
	cmp	byte [g_uph3+rbx],0
	je	.ok
	u3_at	r14, rbx
	cmp	dword [r15+QC_HQ],0		; (hq-interop: a head even for nothing)
	je	@f
	call	h3u_hq_head
@@:
	cmp	qword [r12+QST_FTYPE],-1	; ended within a frame, or with no head
	jne	.error
	test	dword [r14+U3_F],U3F_RHEAD
	jz	.error
	test	dword [r14+U3_F],U3F_CHUNKED	; the last chunk (unless its trailers
	jz	.ended				; went with it)
	test	dword [r14+U3_F],U3F_TRAIL
	jnz	.ended
	lea	rsi,[.last]
	mov	ecx,5
	add	r14,HB_U3Q - HB_U3
	call	h3u_q_put
	sub	r14,HB_U3Q - HB_U3
.ended:
	or	dword [r14+U3_F],U3F_REND
	add	r14,HB_U3Q - HB_U3
	mov	dword [r14+Q_ENDED],1
	call	h3u_serve_k
	jmp	.ok
.error:
	mov	qword [r15+QC_ERR],H3E_MESSAGE
	or	dword [r15+QC_FLAGS],QF_APP_ERR
	stc
	jmp	.out
.ok:
	clc
.out:
	pop	r14
	pop	r12
	pop	rbx
	ret
.last	db '0',13,10,13,10

; r12 = a request's stream entry, r14 = its session's U3 area: an
; hq-interop response's head, once (HTTP/0.9 has none: 200, its length
; unknown, chunk-framed)
h3u_hq_head:
	test	dword [r14+U3_F],U3F_RHEAD
	jnz	.out
	or	dword [r14+U3_F],U3F_RHEAD or U3F_CHUNKED
	mov	dword [r12+QST_PHASE],1
	push	rsi
	push	rcx
	push	r14
	add	r14,HB_U3Q - HB_U3
	lea	rsi,[.head]
	mov	ecx,.head_len
	call	h3u_q_put
	pop	r14
	pop	rcx
	pop	rsi
.out:
	ret
.head	db 'HTTP/1.1 200 OK',13,10,'transfer-encoding: chunked',13,10,13,10
.head_len = $ - .head

; r14 = a requesting session's U3 area, r13/ecx = body bytes: to its queue
; (a chunk of them when it goes chunk-framed); the receive parked there gets
; them. CF: no room (the window should have kept it).
h3u_body:
	test	ecx,ecx
	jz	.out_ok
	push	r14
	add	r14,HB_U3Q - HB_U3
	test	dword [r14+U3_F-(HB_U3Q-HB_U3)],U3F_CHUNKED
	jz	.plain
	push	rcx
	sub	rsp,24				; its size, in hex, and CR LF
	lea	rdi,[rsp+16]
	mov	eax,ecx
@@:
	dec	rdi
	mov	edx,eax
	and	edx,15
	movzx	edx,byte [fs_validators.digits+rdx]
	mov	[rdi],dl
	shr	eax,4
	jnz	@b
	lea	rcx,[rsp+16]
	mov	word [rcx],0x0A0D
	sub	rcx,rdi
	add	ecx,2
	mov	rsi,rdi
	call	h3u_q_put
	add	rsp,24
	pop	rcx
	jc	.full
	mov	rsi,r13
	call	h3u_q_put
	jc	.full
	lea	rsi,[.crlf]
	mov	ecx,2
	call	h3u_q_put
	jc	.full
	jmp	.served
.plain:
	mov	rsi,r13
	call	h3u_q_put
	jc	.full
.served:
	call	h3u_serve_k
	pop	r14
.out_ok:
	clc
	ret
.full:
	pop	r14
	stc
	ret
.crlf	db 13,10

; r14 = a response queue, rsi/ecx = bytes: appended. CF: no room. Keeps
; r12-r15, rbx.
h3u_q_put:
	mov	eax,[r14+Q_LEN]
	lea	edx,[rax+rcx]
	cmp	edx,U3Q_CAP
	ja	.full
	mov	[r14+Q_LEN],edx
	lea	rdi,[r14+Q_DATA+rax]
	rep	movsb
	clc
	ret
.full:
	stc
	ret

; r12 = a request's stream entry, r14 = its session's U3 area, the header
; block gathered at U3HB: the response head as HTTP/1.1 into its queue
; (or, after the head, its trailers). CF: not one (a decoding error, no
; :status). ebx = the session, r15 = the UC.
h3u_head:
	push	rbx
	push	rbp
	push	r13
	lea	rsi,[r14+HB_U3HB-HB_U3]
	mov	edx,[r14+U3_HBN]
	call	qpack_decode			; g_h3f: eax fields, < 0 an error
	test	eax,eax
	js	.bad
	mov	ebp,eax
	cmp	dword [r12+QST_PHASE],1
	je	.trailers
	cmp	dword [r12+QST_PHASE],0
	jne	.bad				; (headers after the trailers)
	; :status, first
	test	ebp,ebp
	jz	.bad
	lea	r13,[g_h3f]
	cmp	dword [r13+HP_NLEN],7
	jne	.bad
	mov	rsi,[r13+HP_NAME]
	cmp	dword [rsi],':sta'
	jne	.bad
	cmp	dword [r13+HP_VLEN],3
	jne	.bad
	mov	rsi,[r13+HP_VALUE]
	xor	eax,eax				; its value
	xor	ecx,ecx
@@:
	movzx	edx,byte [rsi+rcx]
	sub	edx,'0'
	cmp	edx,9
	ja	.bad
	imul	eax,eax,10
	add	eax,edx
	inc	ecx
	cmp	ecx,3
	jb	@b
	cmp	eax,100
	jb	.bad
	push	rax
	; "HTTP/1.1 nnn reason\r\n"
	lea	rdi,[g_h3tmp]
	mov	rax,'HTTP/1.1'
	mov	[rdi],rax
	mov	byte [rdi+8],' '
	mov	eax,[rsi]
	mov	[rdi+9],ax
	mov	al,[rsi+2]
	mov	[rdi+11],al
	mov	byte [rdi+12],' '
	add	rdi,13
	mov	eax,[rsp]
	push	rdi
	call	http_reason			; rsi = the text
	pop	rdi
@@:
	lodsb
	test	al,al
	jz	@f
	stosb
	jmp	@b
@@:
	mov	word [rdi],0x0A0D
	add	rdi,2
	; the fields but pseudo ones; a content-length seen?
	xor	r8d,r8d				; content-length seen
	mov	ecx,1
.field:
	cmp	ecx,ebp
	jae	.fields_done
	imul	eax,ecx,HP_SIZE
	lea	r13,[g_h3f+rax]
	inc	ecx
	mov	rsi,[r13+HP_NAME]
	mov	edx,[r13+HP_NLEN]
	test	edx,edx
	jz	.field
	cmp	byte [rsi],':'
	je	.pop_bad			; a pseudo-field after the regular ones
	cmp	edx,14
	jne	@f
	cmp	dword [rsi],'cont'
	jne	@f
	cmp	dword [rsi+4],'ent-'
	jne	@f
	cmp	dword [rsi+10],'ngth'
	jne	@f
	mov	r8d,1
@@:
	lea	rax,[g_h3tmp+H3TMP_CAP-512]	; (room kept: a head that would not fit)
	cmp	rdi,rax
	jae	.pop_bad
	push	rcx
	mov	ecx,edx
	rep	movsb
	mov	word [rdi],0x203A		; ": "
	add	rdi,2
	mov	rsi,[r13+HP_VALUE]
	mov	ecx,[r13+HP_VLEN]
	rep	movsb
	mov	word [rdi],0x0A0D
	add	rdi,2
	pop	rcx
	jmp	.field
.fields_done:
	pop	rax				; the status
	cmp	eax,200
	jae	.final
	cmp	eax,101
	je	.pop_bad_nopop			; (no upgrade over HTTP/3)
	jmp	.end_head			; 1xx: an interim head, the final one after
.final:
	or	dword [r14+U3_F],U3F_RHEAD
	mov	dword [r12+QST_PHASE],1
	test	r8d,r8d
	jnz	.end_head
	cmp	eax,204				; no body: no framing
	je	.end_head
	cmp	eax,304
	je	.end_head
	push	rax
	mov	eax,ebx
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	test	dword [rax+H_FLAGS],HX_HEAD
	pop	rax
	jnz	.end_head
	or	dword [r14+U3_F],U3F_CHUNKED
	lea	rsi,[.te]
	mov	ecx,.te_len
	rep	movsb
.end_head:
	mov	word [rdi],0x0A0D
	add	rdi,2
	lea	rsi,[g_h3tmp]
	mov	rcx,rdi
	sub	rcx,rsi
	push	r14
	add	r14,HB_U3Q - HB_U3
	call	h3u_q_put
	jc	.full
	call	h3u_serve_k
	pop	r14
	clc
	jmp	.out
.full:
	pop	r14
	jmp	.bad
.trailers:
	; after the body: the last chunk with them (chunk-framed only)
	mov	dword [r12+QST_PHASE],2
	test	dword [r14+U3_F],U3F_CHUNKED
	jz	.ok
	lea	rdi,[g_h3tmp]
	mov	dword [rdi],0x0A0D30		; "0\r\n"
	add	rdi,3
	xor	ecx,ecx
.trailer:
	cmp	ecx,ebp
	jae	.trailers_done
	imul	eax,ecx,HP_SIZE
	lea	r13,[g_h3f+rax]
	inc	ecx
	mov	rsi,[r13+HP_NAME]
	mov	edx,[r13+HP_NLEN]
	test	edx,edx
	jz	.trailer
	cmp	byte [rsi],':'
	je	.bad
	lea	rax,[g_h3tmp+H3TMP_CAP-512]
	cmp	rdi,rax
	jae	.bad
	push	rcx
	mov	ecx,edx
	rep	movsb
	mov	word [rdi],0x203A
	add	rdi,2
	mov	rsi,[r13+HP_VALUE]
	mov	ecx,[r13+HP_VLEN]
	rep	movsb
	mov	word [rdi],0x0A0D
	add	rdi,2
	pop	rcx
	jmp	.trailer
.trailers_done:
	mov	word [rdi],0x0A0D
	add	rdi,2
	or	dword [r14+U3_F],U3F_TRAIL
	lea	rsi,[g_h3tmp]
	mov	rcx,rdi
	sub	rcx,rsi
	push	r14
	add	r14,HB_U3Q - HB_U3
	call	h3u_q_put
	jc	.full
	call	h3u_serve_k
	pop	r14
.ok:
	clc
	jmp	.out
.pop_bad:
	add	rsp,8
	jmp	.bad
.pop_bad_nopop:
.bad:
	stc
.out:
	pop	r13
	pop	rbp
	pop	rbx
	ret
.te	db 'transfer-encoding: chunked',13,10
.te_len = $ - .te

; ebx = requesting session, rdi = buffer, esi = room: its response's next
; bytes, or a wait for them
h3u_recv:
	push	r14
	u3_at	r14, rbx
	add	r14,HB_U3Q - HB_U3
	mov	ecx,[r14+Q_LEN]
	sub	ecx,[r14+Q_OFF]
	jnz	.take
	u3_at	rax, rbx
	test	dword [rax+U3_F],U3F_RST or U3F_REND
	jnz	.end
	mov	[r14+Q_DST],rdi
	mov	[r14+Q_ROOM],esi
	mov	dword [r14+Q_WAIT],1
	pop	r14
	ret
.take:
	call	h3u_take
	pop	r14
	ret
.end:
	xor	ecx,ecx				; drained: its end, or an error
	test	dword [rax+U3_F],U3F_RST
	jz	@f
	test	dword [rax+U3_F],U3F_REND
	jnz	@f
	mov	rcx,-1
@@:
	mov	rax,rcx
	h_rec
	mov	edx,1
	mov	ecx,SIDE_UP
	pop	r14
	jmp	hep_queue

; ebx = request, r14 = its response queue, rdi = buffer, esi = room
h3u_take:
	mov	ecx,[r14+Q_LEN]
	mov	eax,[r14+Q_OFF]
	sub	ecx,eax
	cmp	ecx,esi
	jbe	@f
	mov	ecx,esi
@@:
	push	rcx
	lea	rsi,[r14+Q_DATA+rax]
	add	[r14+Q_OFF],ecx
	rep	movsb
	mov	eax,[r14+Q_OFF]
	cmp	eax,[r14+Q_LEN]
	jne	.deliver
	mov	dword [r14+Q_OFF],0
	mov	dword [r14+Q_LEN],0
	cmp	dword [r14+Q_PEND],0
	je	.deliver
	u3_at	rax, rbx
	test	dword [rax+U3_F],U3F_REND or U3F_RST
	jnz	.deliver			; no window for a finished stream
	or	dword [rax+U3_F],U3F_CREDIT
	call	h3u_kick
.deliver:
	pop	rax
	h_rec
	mov	edx,1
	mov	ecx,SIDE_UP
	jmp	hep_queue

; h3u_serve from the connection's side (its frames, its end, its failure):
; keeps r15 (the connection: hep_queue takes it for the record) and the
; registers its parsing holds
h3u_serve_k:
	push	rcx
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	push	r15
	call	h3u_serve
	pop	r15
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rcx
	ret

; ebx = request, r14 = queue: a receive parked there gets what it holds (or
; its end)
h3u_serve:
	cmp	dword [r14+Q_WAIT],0
	je	.out
	mov	dword [r14+Q_WAIT],0
	mov	rdi,[r14+Q_DST]
	mov	esi,[r14+Q_ROOM]
	mov	ecx,[r14+Q_LEN]
	sub	ecx,[r14+Q_OFF]
	jnz	h3u_take
	push	r14
	jmp	h3u_recv.end			; (pops r14)
.out:
	ret

; ----------------------------------------------- acknowledgements, loss

; qc_fr_acked for a client connection: r12 = the record (SP_S*), its
; session's stream bytes delivered; r13 = the ring's header (sp_stream_ring),
; tx_acked done. The waiting send goes on; once the request is all delivered
; and its response ended, the entry goes. ebx = the session.
h3u_acked:
	push	r12
	push	r14
	u3_at	r14, rbx
	test	dword [r14+U3_F],U3F_SENDING	; room again
	jz	@f
	push	r13
	call	h3u_unblock			; (r15: the UC)
	pop	r13
@@:
	test	dword [r14+U3_F],U3F_REND
	jz	.out
	cmp	dword [r13+TX_FINACKED],0
	je	.out
	mov	rax,[r13+TX_BASE]
	cmp	rax,[r13+TX_END]
	jne	.out
	mov	r8,[r14+U3_ENT]			; all of it both ways: the entry goes
	test	r8,r8
	jz	.out
	cmp	dword [r8+QST_KIND],QSK_UREQ
	jne	.out
	mov	qword [r14+U3_ENT],0
	call	h3u_entry_free
	call	h3u_unblock
.out:
	pop	r14
	pop	r12
	ret

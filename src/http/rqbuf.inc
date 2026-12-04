; `buffer request [max=SIZE]` on a route: the whole request body is taken from
; the client before a backend is asked (nginx's proxy_request_buffering), so a
; slow upload holds a worker's buffer, not one of the few synchronous workers
; of a backend (gunicorn, puma, unicorn, PHP-FPM). A chunked body (and an
; HTTP/2 or HTTP/3 one without content-length) reaches the backend with a
; Content-Length, its chunks undone.
;
; After the route is chosen (its auth, limits and ACLs passed), rqb_mark takes
; a spool of the worker's for the body: what came with the head, then reads
; (HS_RQBODY) until the body is whole: Content-Length's bytes, or the last
; chunk and its trailers. Then the request is run again (http_request, as
; FastCGI's chunked bodies are: HX_FAULTED, nothing counted twice) and its
; body comes from the spool (g_ad_rep ADREP_R: h_recv reads there first).
;
; A body larger than max= is taken up to max= and the rest comes as it comes
; (the backend is asked once max= is in); with no spool free the request goes
; on unbuffered: buffering spares a backend, it never refuses a client.
; body_size still bounds a body. A spool's memory goes back to the kernel
; when a large body is done with.

RQB_N		:= 64				; a worker's spools
RQB_DEF		:= 8 shl 20			; max= when not said
RQB_MIN		:= H_IN_CAP			; (what came with the head always fits)
RQB_MAXCAP	:= 1 shl 30
RQB_GIVE	:= 256 shl 10			; past this, the pages go back when done
RQ_LEN		:= 0				; d: bytes in
RQ_POS		:= 4				; d: bytes given on (rqb_replay)
RQ_SESS		:= 8				; d: whose, -1 free
RQ_GEN		:= 12				; d
RQ_CAP		:= 16				; d: this request's max=
RQ_SCAN		:= 20				; d: chunked: where the next chunk's line begins
RQ_WANT		:= 24				; q: Content-Length's body: its length; -1 chunked
RQ_DATA		:= 64
HS_RQBODY	:= 65				; H_STATE: the request's body read into a spool
ADREP_R		:= 8				; g_ad_rep: the client's next bytes come from a spool

bss
	align 8
	g_rqb_base	dq ?
	g_rqb_slot	dq ?			; a spool's bytes: its head, then max=
	g_plan_rqbcap	dd ?			; the largest max= of the plan, 0 none
	g_rqb_top	dd ?
	g_rqb_free	rd RQB_N
	g_rqb_of	rw 1 shl 20		; a session's spool + 1, 0 none
end bss

; ------------------------------------------------------------ the plan

; r12 = a route's node, r13 = the action: `buffer request [max=SIZE]`
compile_rqbuf:
	mov	rdi,r12
	mov	ecx,DIR_BUFFER
	call	find_child
	test	rax,rax
	jz	.none
	push	rax
	mov	eax,RQB_DEF
	mov	[r13+RA_RQBUF],eax
	mov	rdi,[rsp]
	cstring str_key_rqbmax, 'max',0
	lea	rsi,[str_key_rqbmax]
	call	node_option
	pop	rdi
	test	rax,rax
	jz	.cap
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	call	parse_size
	jc	plan_bad_rqbuf
	cmp	rax,RQB_MIN
	jb	plan_bad_rqbuf
	cmp	rax,RQB_MAXCAP
	ja	plan_bad_rqbuf
	mov	[r13+RA_RQBUF],eax
.cap:
	mov	eax,[r13+RA_RQBUF]
	cmp	eax,[g_plan_rqbcap]
	jbe	.none
	mov	[g_plan_rqbcap],eax
.none:
	ret

plan_bad_rqbuf:
	call	log_begin
	out_lit 'buffer request [max=SIZE]: max= from 64KiB to 1GiB (8MiB when not said)'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

; ------------------------------------------------------------ the spools

; worker start: the spools, address space only until used. Keeps rbx, r12-r15.
rqb_worker_init:
	mov	eax,[g_plan_rqbcap]
	test	eax,eax
	jz	.out
	add	rax,RQ_DATA + 4095
	and	rax,not 4095
	mov	[g_rqb_slot],rax
	imul	rsi,rax,RQB_N
	xor	edi,edi
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	ja	.out				; (none: requests go on unbuffered)
	mov	[g_rqb_base],rax
	mov	ecx,RQB_N
	mov	[g_rqb_top],ecx
.each:
	dec	ecx
	js	.out
	mov	[g_rqb_free+rcx*4],ecx
	mov	rdx,[g_rqb_slot]
	imul	rdx,rcx
	add	rdx,[g_rqb_base]
	mov	dword [rdx+RQ_SESS],-1
	jmp	.each
.out:
	ret

; eax = a spool: rax = its head. Keeps all but rax, flags.
macro rqb_ptr
	push	rdx
	imul	rax,[g_rqb_slot]
	add	rax,[g_rqb_base]
	pop	rdx
end macro

; ebx: eax = a spool of its own, CF none (those of sessions gone are taken
; back first). Keeps rbx, r12-r15.
rqb_take:
	cmp	dword [g_rqb_top],0
	jne	.take
	push	rbx
	xor	r9d,r9d
.each:
	cmp	r9d,RQB_N
	jae	.swept
	mov	eax,r9d
	rqb_ptr
	mov	r8,rax
	mov	ebx,[r8+RQ_SESS]
	cmp	ebx,-1
	je	.next
	sess_ptr
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r8+RQ_GEN]
	jne	.gone
	cmp	dword [rax+S_STATE],ST_OPEN
	je	.next
.gone:
	mov	eax,r9d
	call	rqb_put
.next:
	inc	r9d
	jmp	.each
.swept:
	pop	rbx
	cmp	dword [g_rqb_top],0
	jne	.take
	stc
	ret
.take:
	dec	dword [g_rqb_top]
	mov	ecx,[g_rqb_top]
	mov	ecx,[g_rqb_free+rcx*4]
	mov	eax,ecx
	rqb_ptr
	mov	[rax+RQ_SESS],ebx
	mov	rdx,rax
	sess_ptr
	mov	eax,[rax+S_GEN]
	mov	[rdx+RQ_GEN],eax
	xor	eax,eax
	mov	[rdx+RQ_LEN],eax
	mov	[rdx+RQ_POS],eax
	mov	[rdx+RQ_SCAN],eax
	mov	eax,ecx
	clc
	ret

; eax = a spool: free again (a large one's pages back to the kernel). Keeps
; rbx, r12-r15.
rqb_put:
	mov	ecx,eax
	rqb_ptr
	cmp	dword [rax+RQ_SESS],-1
	je	.out
	mov	edx,[rax+RQ_SESS]
	mov	dword [rax+RQ_SESS],-1
	cmp	edx,1 shl 20
	jae	@f
	cmp	word [g_rqb_of+rdx*2],cx	; (+ 1: only when it still names this one)
	jne	@f
	mov	word [g_rqb_of+rdx*2],0
@@:
	cmp	dword [rax+RQ_LEN],RQB_GIVE
	jbe	.free
	push	rcx
	lea	rdi,[rax+4096]
	mov	rsi,[g_rqb_slot]
	sub	rsi,4096
	mov	edx,MADV_DONTNEED
	mov	eax,SYS_madvise
	syscall
	pop	rcx
.free:
	mov	eax,[g_rqb_top]
	mov	[g_rqb_free+rax*4],ecx
	inc	dword [g_rqb_top]
.out:
	ret

; ebx, r15: its spool given back, if it has one
rqb_drop:
	and	byte [g_ad_rep+rbx],not ADREP_R
	movzx	eax,word [g_rqb_of+rbx*2]
	test	eax,eax
	jz	.out
	mov	word [g_rqb_of+rbx*2],0
	dec	eax
	jmp	rqb_put
.out:
	ret

; ------------------------------------------------------------ the request

; http_route, a route chosen with its pool: when it has `buffer request`
; and a body to read, the body is read whole first (not back here: the
; request comes again). rcx = the route, kept when it goes on.
rqb_mark:
	cmp	qword [g_rqb_base],0
	je	.out
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.out
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	edx,[g_acts+rax+RA_RQBUF]
	test	edx,edx
	jz	.out
	test	byte [g_ad_rep+rbx],ADREP_R or ADREP_Q or ADREP_F
	jnz	.out				; (from a spool already: its second time)
	test	dword [r15+H_FLAGS],HX_UPGRADE
	jnz	.out
	mov	eax,[r15+H_BODY]
	cmp	eax,BK_CHUNKED
	je	.body
	cmp	eax,BK_LENGTH
	jne	.out
	cmp	qword [r15+H_REMAIN],0
	je	.out
.body:
	; a client that waits for 100 Continue: told, then the request again
	test	dword [g_hm+HM_FLAGS],HMF_CONTINUE
	jz	@f
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S
	jnz	@f
	add	rsp,8
	jmp	ad_continue_send
@@:
	push	rcx
	push	rdx
	call	rqb_take
	pop	rdx
	pop	rcx
	jc	.out				; (none free: as it comes)
	add	rsp,8
	jmp	rqb_start
.out:
	ret

; eax = its spool, edx = max=: what came with the head into it, then the rest
rqb_start:
	lea	ecx,[rax+1]
	mov	[g_rqb_of+rbx*2],cx
	rqb_ptr
	mov	r8,rax
	mov	[r8+RQ_CAP],edx
	mov	qword [r8+RQ_WANT],-1
	cmp	dword [r15+H_BODY],BK_LENGTH
	jne	@f
	mov	rax,[r15+H_REMAIN]
	mov	[r8+RQ_WANT],rax
@@:
	mov	esi,[r15+H_INOFF]
	mov	ecx,[r15+H_INLEN]
	sub	ecx,esi
	jbe	.copied
	cmp	qword [r8+RQ_WANT],-1
	je	.copy
	cmp	rcx,[r8+RQ_WANT]		; more than the body: a request after it,
	jbe	.copy				; pipelined (not kept: the connection
	mov	rcx,[r8+RQ_WANT]		; closes after this answer)
	or	dword [r15+H_FLAGS],HX_CLOSE
.copy:
	mov	[r8+RQ_LEN],ecx
	add	rsi,[r15+H_BUF]
	add	rsi,HB_IN
	lea	rdi,[r8+RQ_DATA]
	rep	movsb
.copied:
	mov	eax,[r15+H_INOFF]
	mov	[r15+H_INLEN],eax
	; fall through

; ebx, r15: the body whole, or more read into its spool
rqb_more:
	movzx	eax,word [g_rqb_of+rbx*2]
	dec	eax
	rqb_ptr
	mov	r8,rax
	mov	ecx,[r8+RQ_LEN]
	mov	rax,[r8+RQ_WANT]
	cmp	rax,-1
	je	.chunked
	cmp	rcx,rax
	jae	.whole
	jmp	.room
.chunked:
	call	rqb_chunks
	jnc	rqb_whole
.room:
	mov	esi,[r8+RQ_CAP]
	sub	esi,[r8+RQ_LEN]
	jbe	rqb_partial			; max= reached: the rest as it comes
	mov	rax,[r8+RQ_WANT]
	cmp	rax,-1
	je	.read
	mov	ecx,[r8+RQ_LEN]
	sub	rax,rcx
	cmp	rax,rsi
	jae	.read
	mov	esi,eax
.read:
	mov	edi,[r8+RQ_LEN]
	lea	rdi,[r8+RQ_DATA+rdi]
	mov	dword [r15+H_STATE],HS_RQBODY
	push	rdi
	push	rsi
	mov	edi,ebx
	mov	esi,PH_BODY
	call	ph_arm
	pop	rsi
	pop	rdi
	h_rec
	mov	ecx,SIDE_CLIENT
	jmp	h_recv
.whole:
	jmp	rqb_rerun

; http_recv_plain, HS_RQBODY: rax more bytes of the body in the spool
rqb_body_in:
	test	rax,rax
	jle	.gone
	movzx	ecx,word [g_rqb_of+rbx*2]
	test	ecx,ecx
	jz	.gone
	push	rax
	lea	eax,[rcx-1]
	rqb_ptr
	pop	rcx
	add	[rax+RQ_LEN],ecx
	mov	edi,ebx
	call	idle_touch
	h_rec
	jmp	rqb_more
.gone:
	call	rqb_drop
	mov	edi,ebx				; the client went in the middle of its body
	jmp	session_close

; r8 = a spool holding a chunked body so far: CF while its last chunk and
; trailers are not all in (RQ_SCAN moved past the chunks that are); else eax
; = where the body ends, -1 when it is not well made (given on as it is: the
; request's own reading refuses it). Keeps rbx, r8, r12-r15.
rqb_chunks:
	lea	rsi,[r8+RQ_DATA]
	mov	r9d,[r8+RQ_LEN]			; the end
	mov	r10d,[r8+RQ_SCAN]		; this chunk's line
.chunk:
	call	.line				; r11d = past its LF
	jc	.more
	xor	ecx,ecx				; its size, in hex
	xor	edx,edx				; digits
	mov	eax,r10d
.hex:
	movzx	edi,byte [rsi+rax]
	sub	edi,'0'
	cmp	edi,9
	jbe	.digit
	movzx	edi,byte [rsi+rax]
	or	edi,0x20
	sub	edi,'a'
	cmp	edi,5
	ja	.sized
	add	edi,10
.digit:
	cmp	edx,15
	jae	.bad
	shl	rcx,4
	or	rcx,rdi
	inc	edx
	inc	eax
	jmp	.hex
.sized:
	test	edx,edx
	jz	.bad
	test	rcx,rcx
	jz	.last
	mov	eax,r11d
	add	rax,rcx
	add	rax,2
	cmp	rax,r9
	ja	.more
	lea	rdx,[rax-2]
	cmp	word [rsi+rdx],0x0A0D
	jne	.bad
	mov	r10d,eax
	mov	[r8+RQ_SCAN],eax
	jmp	.chunk
.last:
	; trailers, each a line, to an empty one
	mov	r10d,r11d
.trailer:
	call	.line
	jc	.more_last
	mov	eax,r11d
	sub	eax,r10d
	cmp	eax,2
	ja	.next_trailer
	cmp	byte [rsi+r10],13
	je	.done
	cmp	byte [rsi+r10],10
	je	.done
.next_trailer:
	mov	r10d,r11d
	jmp	.trailer
.done:
	mov	eax,r11d
	clc
	ret
.more_last:
.more:
	stc
	ret
.bad:
	mov	eax,-1
	clc
	ret
; the line at r10d: r11d past its LF. CF: no LF yet (a line past 8 KiB: .bad)
.line:
	mov	r11d,r10d
@@:
	cmp	r11d,r9d
	jae	.no_lf
	cmp	byte [rsi+r11],10
	je	@f
	inc	r11d
	jmp	@b
@@:
	inc	r11d
	clc
	ret
.no_lf:
	mov	eax,r9d
	sub	eax,r10d
	cmp	eax,8192
	ja	.long
	stc
	ret
.long:
	add	rsp,8
	jmp	.bad

; r8 = the spool, eax = where its chunked body ends (-1: not well made): its
; chunks undone in place, its head's Transfer-Encoding a Content-Length;
; then the request again
rqb_whole:
	cmp	eax,-1
	je	rqb_partial
	cmp	eax,[r8+RQ_LEN]
	jae	@f
	or	dword [r15+H_FLAGS],HX_CLOSE	; (a request after it: not kept)
@@:
	mov	r9d,eax
	lea	rsi,[r8+RQ_DATA]
	xor	r10d,r10d			; in
	xor	r11d,r11d			; out
.chunk:
	xor	ecx,ecx
.hex:
	movzx	eax,byte [rsi+r10]
	sub	eax,'0'
	cmp	eax,9
	jbe	.digit
	movzx	eax,byte [rsi+r10]
	or	eax,0x20
	sub	eax,'a'
	cmp	eax,5
	ja	.sized
	add	eax,10
.digit:
	shl	rcx,4
	or	rcx,rax
	inc	r10d
	jmp	.hex
.sized:
	cmp	byte [rsi+r10],10		; to its line's end
	je	@f
	inc	r10d
	jmp	.sized
@@:
	inc	r10d
	test	rcx,rcx
	jz	.done
	push	rsi
	lea	rdi,[rsi+r11]
	lea	rsi,[rsi+r10]
	add	r10d,ecx
	add	r11d,ecx
	rep	movsb				; (out is never ahead of in)
	pop	rsi
	add	r10d,2
	jmp	.chunk
.done:
	mov	[r8+RQ_LEN],r11d
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_IN]
	mov	ecx,[r15+H_INOFF]
	call	fcgi_te_line			; rdi = its line, ecx = its length
	jc	rqb_partial.raw_again		; (none: as it was)
	cmp	ecx,26
	jb	rqb_partial.raw_again
	push	rdi
	mov	al,' '
	rep	stosb
	pop	rdi
	mov	rax,'Content-'
	mov	[rdi],rax
	mov	rax,'Length: '
	mov	[rdi+8],rax
	add	rdi,16
	mov	eax,r11d
	call	fmt_u64
	jmp	rqb_rerun

; the body not whole (max= reached) or not well made: what is in the spool
; goes as it came, then the socket
rqb_partial:
	jmp	rqb_rerun
.raw_again:
	; (de-chunked already, but no Transfer-Encoding line to say so: cannot be)
	or	dword [r15+H_FLAGS],HX_CLOSE
	call	rqb_drop
	mov	edi,400
	jmp	http_error

; the request again, its body from the spool
rqb_rerun:
	or	byte [g_ad_rep+rbx],ADREP_R
	h_rec
	or	dword [r15+H_FLAGS],HX_FAULTED	; (a request back: its limits counted)
	and	dword [r15+H_FLAGS],not HX_CONTINUE	; (its 100 went: the body is here)
	mov	eax,[r15+H_INOFF]
	jmp	http_request

; h_recv on the client's side of a request whose body is in its spool: the
; spool's bytes as if the socket gave them, then (all given) the socket again.
; ebx, ecx = 0, rdi = where, esi = room.
rqb_replay:
	movzx	eax,word [g_rqb_of+rbx*2]
	test	eax,eax
	jz	.off
	dec	eax
	rqb_ptr
	mov	r8,rax
	mov	r10d,[r8+RQ_LEN]
	sub	r10d,[r8+RQ_POS]
	jbe	.empty
	cmp	r10d,esi
	jbe	@f
	mov	r10d,esi
@@:
	mov	eax,[r8+RQ_POS]
	lea	rsi,[r8+RQ_DATA+rax]
	add	[r8+RQ_POS],r10d
	push	rcx
	mov	ecx,r10d
	rep	movsb
	pop	rcx
	mov	eax,[r8+RQ_LEN]
	cmp	eax,[r8+RQ_POS]
	ja	.deliver
	push	rcx
	push	r10
	h_rec
	call	rqb_drop			; (all of it given)
	pop	r10
	pop	rcx
.deliver:
	mov	eax,r10d
	mov	edx,1
	h_rec
	jmp	hep_queue
.empty:
	push	rdi
	push	rsi
	push	rcx
	h_rec
	call	rqb_drop
	pop	rcx
	pop	rsi
	pop	rdi
.off:
	and	byte [g_ad_rep+rbx],not ADREP_R
	jmp	h_recv
assert RA_RQBUF + 4 <= RA_SIZE & RA_RQBUF <> RA_POW

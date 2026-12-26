; HTTP/2 answers made in the connection's own frames (h2.inc's h2_block_done).
;
; A stream is a session of its own that runs the HTTP/1.1 exchange of
; proxy.inc: its request written as an HTTP/1.1 head and parsed again, the
; route's whole pipeline (logs, limits, rules, rewrites), the answer's head
; written as text and turned into HEADERS, its body copied from the stream's
; buffer into the connection's OUT. For a handler that reads only the method,
; the target and the body (`okena_direct`, modules.inc), on a route that is
; only `handler NAME`, none of that has anything to do: a GET that ends with
; its HEADERS is routed from its decoded fields, the handler writes its body
; in the worker's scratch, and HEADERS and DATA go straight into OUT, the
; HPACK encoder's table as h2_head_out keeps it. No session, no table slot,
; no text: the code and the memory a request touches are a few functions and
; a few hot lines, where the exchange spread over the whole binary and over
; the stream's cold buffer (json-h2c, 4096 connections, a Zen 2's small
; caches: the misses were the cost, not the instructions).
;
; What a direct answer cannot take at once (no room in OUT once written out,
; a window smaller than it, lines of the handler's own for its head) goes to
; a stream made as usual, the answer given to it as made (S2F_READY): the
; handler is never called twice.
;
; Over TLS, :authority goes through the exchange's SNI check (421 its way).
; Not direct (the exchange as before): listeners with an access log, tracing, maintenance, a canonical
; name or host blocks; while the plan has addons, bans, ACME, a CDN-Loop
; name, a quarantine entry, overload pressing, a drain, maintenance or a
; reload; a request with a body, any method but GET, a field the exchange
; would look at (host, te, connection's...), a path with bytes outside
; printable ASCII, a route with anything but its handler.

S2F_READY	:= 4096				; H_H2F (and H_H3F): its answer was made already (h2d_try, h3d_try)

bss
	g_h2d_rt	rb MAX_ROUTES		; a route: 0 not judged, 1 direct, 2 not
	g_h2d_ls	rb MAX_LISTENERS	; a listener, the same
end bss
hot
	align 8
	g_h2d_ready	dd ?			; h2_stream_new, a made answer for it:
	g_h2d_st	dd ?			; its status,
	g_h2d_ct	dq ?			; Content-Type (0 text/plain),
	g_h2d_body	dq ?			; body
	g_h2d_len	dd ?			; and its length,
	g_h2d_xhl	dd ?			; the handler's own head lines
	g_h2d_xh	dq ?
	g_h2d_tr	dq ?			; and trailers
	g_h2d_trl	dd ?
	g_h2d_wsfn	dq ?
end hot

; c2 registers: CF clear when this connection's new streams may be answered
; directly (h2d_try): their blocks are then always decoded, never taken from
; the request memos (h2_rq_same, h2_h2c_find), whose answers are a text head.
; Keeps all but rax, rcx.
h2d_conn_ok:
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.no
	cmp	qword [mod_directs],0
	je	.no
	call	h2d_live
	jc	.no
	mov	eax,ebx
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	eax,[rax+S_LST]
	movzx	ecx,byte [g_h2d_ls+rax]
	cmp	ecx,1
	je	.yes
	test	ecx,ecx
	jnz	.no
	call	h2d_ls_judge
	cmp	byte [g_h2d_ls+rax],1
	jne	.no
.yes:
	clc
	ret
.no:
	stc
	ret

; CF when something of the moment (not of the plan) wants the exchange's
; own path. Keeps all but rax, rcx.
h2d_live:
	mov	rax,[g_qz]
	test	rax,rax
	jz	@f
	cmp	dword [rax+QZ_LIVE],0
	jne	.no
@@:
	cmp	dword [g_overload],2
	jae	.no
	mov	rax,[g_api_ov]
	cmp	dword [rax+AP_DRAIN],0
	jne	.no
	mov	ecx,[rax+AP_MAINT]
	or	ecx,[rax+AP_MNUM]
	jnz	.no
	cmp	dword [g_draining],0
	jne	.no
	cmp	dword [g_acme_any],0
	jne	.no
	cmp	qword [g_ban_ss],0
	jne	.no
	cmp	qword [g_ad_side],0
	jne	.no
	cmp	qword [g_plan_cdnl],0
	jne	.no
	clc
	ret
.no:
	stc
	ret

; eax = listener: g_h2d_ls set for it. Keeps all but rcx.
h2d_ls_judge:
	push	rdx
	imul	rcx,rax,LS_SIZE
	lea	rcx,[g_listeners+rcx]
	mov	dl,2
	cmp	dword [rcx+LS_KIND],LK_HTTP
	jne	.set
	cmp	dword [rcx+LS_ALOG],0
	jne	.set
	cmp	dword [rcx+LS_TRACE],0
	jne	.set
	cmp	dword [rcx+LS_MAINT],0
	jne	.set
	cmp	dword [rcx+LS_CANONLEN],0
	jne	.set
	cmp	dword [rcx+LS_HCOUNT],0
	jne	.set
	mov	dl,1
.set:
	mov	[g_h2d_ls+rax],dl
	pop	rdx
	ret

; eax = route: g_h2d_rt set for it. Direct when it matches no `match`, takes
; GET, and its action is a direct handler and nothing else (every other
; word of it 0): 1. With `compress` too: 3, direct over HTTP/1.1 only (its
; answer still goes through mod_answer, which compresses; h2d_try's frames
; do not). Keeps all but rcx.
h2d_rt_judge:
	push	rdx
	push	rsi
	push	rdi
	mov	byte [g_h2d_rt+rax],2
	imul	rcx,rax,RT_SIZE
	lea	rcx,[g_routes+rcx]
	cmp	dword [rcx+RT_MATCH],0
	jne	.out
	mov	edx,[rcx+RT_METHODS]
	test	edx,edx
	jz	@f
	test	edx,RM_GET
	jz	.out
@@:
	mov	ecx,[rcx+RT_ACT]
	test	ecx,ecx
	jz	.out
	dec	ecx
	imul	rcx,rcx,RA_SIZE
	lea	rsi,[g_acts+rcx]
	xor	edx,edx
	xor	edi,edi				; `compress` seen
.word:
	cmp	edx,RA_SIZE
	jae	.words
	cmp	edx,RA_ZMIN
	je	.zip
	cmp	edx,RA_ZENC
	je	.zip
	cmp	edx,RA_MOD
	jb	@f
	cmp	edx,RA_MALEN + 4
	jb	.next
@@:
	cmp	edx,RA_EFIRST			; (where its error pages would start: none
	je	.next				; while RA_ECOUNT is 0)
	cmp	edx,RA_FILES			; (files: judged below)
	je	.next
	cmp	dword [rsi+rdx],0
	jne	.out
.next:
	add	edx,4
	jmp	.word
.zip:
	or	edi,[rsi+rdx]
	jmp	.next
.words:
	mov	ecx,[rsi+RA_FILES]
	test	ecx,ecx
	jnz	.files
	mov	rdx,[rsi+RA_MOD]		; a handler that said it may be (okena_direct)
	mov	rsi,[mod_directs]
.fn:
	test	rsi,rsi
	jz	.out
	cmp	[rsi+8],rdx
	je	.direct
	mov	rsi,[rsi]
	jmp	.fn
.direct:
	mov	byte [g_h2d_rt+rax],1
	test	edi,edi
	jz	.out
	mov	byte [g_h2d_rt+rax],3
	jmp	.out
.files:
	; files and nothing else, from memory, not compressed here, no PHP: 4
	; (h3d_try: over HTTP/3 only)
	cmp	qword [rsi+RA_MOD],0
	jne	.out
	test	edi,edi
	jnz	.out
	dec	ecx
	imul	rcx,rcx,FI_SIZE
	cmp	dword [g_files+rcx+FI_PHP],0
	jne	.out
	cmp	qword [g_files+rcx+FI_MEM],0
	je	.out
	mov	byte [g_h2d_rt+rax],4
.out:
	pop	rdi
	pop	rsi
	pop	rdx
	ret

; A new stream's decoded fields (h2_block_done, c2 registers, h2d_conn_ok
; said yes): edi = how many, esi = its id. CF clear when it was answered
; here (or given to a stream with its answer made); CF set, edi and esi as
; they were, when the exchange is to make it (h2_stream_new). Keeps rbx,
; r12-r15.
H2D_PATH	:= 0				; q
H2D_PLEN	:= 8				; d
H2D_SEEN	:= 12				; d: pseudo fields seen (bits), 16 once a regular one
H2D_NF		:= 16				; d
H2D_SID		:= 20				; d
H2D_ST		:= 24				; d: the answer: status
H2D_LEN		:= 28				; d: its body's length
H2D_CT		:= 32				; q: Content-Type
H2D_BODY	:= 40				; q
H2D_METH	:= 48				; q: :method's value
H2D_BLK		:= 56				; d: the HEADERS block's length
H2D_LST		:= 60				; d: the listener
H2D_DIG		:= 64				; 24: digits
H2D_AUTH	:= 88				; q: :authority, 0 none
H2D_ALEN	:= 96				; d
H2D_SIZE	:= 104
H2D_M_METHOD	:= 1
H2D_M_PATH	:= 2
H2D_M_SCHEME	:= 4
H2D_M_AUTH	:= 8
H2D_M_REG	:= 16
h2d_try:
	cmp	dword [r13+C2_HBEND],0
	je	.no_fast			; a body comes: the exchange's
	push	rbp
	push	r12
	sub	rsp,H2D_SIZE
	mov	[rsp+H2D_NF],edi
	mov	[rsp+H2D_SID],esi
	mov	dword [rsp+H2D_SEEN],0
	mov	qword [rsp+H2D_AUTH],0
	; the fields: what RFC 9113 8.3 asks is checked as h2_stream_new does;
	; anything it would do more with (or refuse) goes its way instead
	xor	ebp,ebp
.field:
	cmp	ebp,[rsp+H2D_NF]
	jae	.fields_done
	imul	eax,ebp,HP_SIZE
	lea	r12,[r14+HB_H2FLD+rax]
	inc	ebp
	mov	rsi,[r12+HP_VALUE]
	mov	ecx,[r12+HP_VLEN]
	call	ctl_scan
	jc	.no
	mov	rsi,[r12+HP_NAME]
	mov	ecx,[r12+HP_NLEN]
	test	ecx,ecx
	jz	.no
	cmp	byte [rsi],':'
	je	.pseudo
	or	dword [rsp+H2D_SEEN],H2D_M_REG
	xor	edx,edx				; a regular name: a-z, 0-9, '-'
.nc:
	movzx	eax,byte [rsi+rdx]
	cmp	al,'-'
	je	.nc_ok
	lea	r8d,[rax-'0']
	cmp	r8d,9
	jbe	.nc_ok
	lea	r8d,[rax-'a']
	cmp	r8d,25
	ja	.no
.nc_ok:
	inc	edx
	cmp	edx,ecx
	jb	.nc
	; names the exchange reads or refuses: its way
	cmp	ecx,2
	jne	@f
	cmp	word [rsi],'te'
	je	.no
@@:
	cmp	ecx,4
	jne	@f
	cmp	dword [rsi],'host'
	je	.no
@@:
	cmp	ecx,6
	jne	@f
	cmp	dword [rsi],'expe'
	je	.no
@@:
	cmp	ecx,7
	jne	@f
	cmp	dword [rsi],'upgr'
	je	.no
@@:
	cmp	ecx,10
	jne	@f
	cmp	dword [rsi],'conn'
	je	.no
	cmp	dword [rsi],'keep'
	je	.no
@@:
	cmp	ecx,12
	jne	@f
	cmp	dword [rsi],'cont'		; content-type: gRPC's mark
	je	.no
@@:
	cmp	ecx,14
	jne	@f
	cmp	dword [rsi],'cont'
	je	.no
@@:
	cmp	ecx,16
	jne	@f
	cmp	dword [rsi],'prox'
	je	.no
@@:
	cmp	ecx,17
	jne	@f
	cmp	dword [rsi],'tran'
	je	.no
@@:
	cmp	ecx,8
	jne	.field
	cmp	dword [rsi],'prio'		; priority (RFC 9218): prio.inc's
	je	.no
	jmp	.field
.pseudo:
	test	dword [rsp+H2D_SEEN],H2D_M_REG
	jnz	.no				; after a regular field: malformed
	mov	rdx,[r12+HP_VALUE]
	mov	r8d,[r12+HP_VLEN]
	cmp	ecx,5
	jne	.not_path
	cmp	dword [rsi+1],'path'
	jne	.no
	mov	eax,H2D_M_PATH
	mov	[rsp+H2D_PATH],rdx
	mov	[rsp+H2D_PLEN],r8d
	jmp	.once
.not_path:
	cmp	ecx,7
	jne	.not_7
	mov	eax,[rsi+1]
	cmp	eax,'meth'
	jne	.not_method
	cmp	word [rsi+5],'od'
	jne	.no
	cmp	r8d,3				; GET, nothing else
	jne	.no
	cmp	word [rdx],'GE'
	jne	.no
	cmp	byte [rdx+2],'T'
	jne	.no
	mov	[rsp+H2D_METH],rdx
	mov	eax,H2D_M_METHOD
	jmp	.once
.not_method:
	cmp	eax,'sche'
	jne	.no
	cmp	word [rsi+5],'me'
	jne	.no
	test	r8d,r8d
	jz	.no
	mov	eax,H2D_M_SCHEME
	jmp	.once
.not_7:
	cmp	ecx,10
	jne	.no				; :protocol, or not one at all
	cmp	dword [rsi+1],'auth'
	jne	.no
	cmp	dword [rsi+5],'orit'
	jne	.no
	cmp	byte [rsi+9],'y'
	jne	.no
	mov	[rsp+H2D_AUTH],rdx
	mov	[rsp+H2D_ALEN],r8d
	mov	eax,H2D_M_AUTH
.once:
	test	[rsp+H2D_SEEN],eax
	jnz	.no				; twice: malformed
	or	[rsp+H2D_SEEN],eax
	jmp	.field
.fields_done:
	mov	eax,[rsp+H2D_SEEN]
	and	eax,H2D_M_METHOD or H2D_M_PATH or H2D_M_SCHEME
	cmp	eax,H2D_M_METHOD or H2D_M_PATH or H2D_M_SCHEME
	jne	.no
	; the path: '/' first, printable ASCII (what http_parse_head takes)
	mov	rsi,[rsp+H2D_PATH]
	mov	ecx,[rsp+H2D_PLEN]
	test	ecx,ecx
	jz	.no
	cmp	byte [rsi],'/'
	jne	.no
	mov	r8d,ecx				; its path part: up to '?'
	xor	edx,edx
.pc:
	movzx	eax,byte [rsi+rdx]
	sub	eax,0x21
	cmp	eax,0x7E - 0x21
	ja	.no
	cmp	r8d,ecx
	jne	@f
	cmp	byte [rsi+rdx],'?'
	jne	@f
	mov	r8d,edx
@@:
	inc	edx
	cmp	edx,ecx
	jb	.pc
	; the request as the parser would have said it
	lea	rax,[g_hm]
	mov	rdx,[rsp+H2D_METH]
	mov	[rax+HM_METHOD],rdx
	mov	dword [rax+HM_MLEN],3
	mov	[rax+HM_TARGET],rsi
	mov	[rax+HM_TLEN],ecx
	mov	[rax+HM_PLEN],r8d
	mov	dword [rax+HM_VERSION],11
	mov	dword [rax+HM_NHDR],0
	mov	dword [rax+HM_FLAGS],0
	mov	qword [rax+HM_LENGTH],-1
	mov	dword [rax+HM_HOST],-1
	mov	dword [rax+HM_HEADLEN],0
	mov	dword [rax+HM_ERROR],0
	; over TLS, the certificate SNI chose must name :authority (421 else:
	; the exchange's way says it), the check the exchange makes on its Host
	mov	rdx,[rsp+H2D_AUTH]
	test	rdx,rdx
	jz	.sni_ok
	mov	[rax+HM_HDRS+HF_VALUE],rdx
	mov	edx,[rsp+H2D_ALEN]
	mov	[rax+HM_HDRS+HF_VLEN],edx
	mov	dword [rax+HM_HOST],0
	call	http_sni_host_check
	lea	rax,[g_hm]
	mov	dword [rax+HM_HOST],-1
	jc	.no
.sni_ok:
	; its route: the exchange's own lookup (normalized path, the memo)
	mov	eax,ebx
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	eax,[rax+S_LST]
	mov	[rsp+H2D_LST],eax
	imul	rax,rax,LS_SIZE
	lea	rax,[g_listeners+rax]
	call	http_route_on
	test	eax,eax
	js	.no				; none, or an unsafe path: its answer
	movzx	ecx,byte [g_h2d_rt+rax]
	test	ecx,ecx
	jnz	@f
	call	h2d_rt_judge
	movzx	ecx,byte [g_h2d_rt+rax]
@@:
	cmp	ecx,1
	jne	.no
	; the handler, called as mod_request calls it, its body in the scratch
	imul	rcx,rax,RT_SIZE
	mov	ecx,[g_routes+rcx+RT_ACT]
	dec	ecx
	imul	rcx,rcx,RA_SIZE
	mov	[g_mod_act],rcx
	lea	rax,[g_acts+rcx]
	xor	ecx,ecx
	mov	[g_mod_blen],ecx
	mov	[g_mod_used],ecx
	mov	[g_mod_src],ecx
	mov	[g_mod_resumed],ecx
	mov	[g_mod_xhlen],ecx
	mov	[g_mod_trlen],ecx
	mov	[g_mod_xh],rcx
	mov	[g_mod_tr],rcx
	mov	[g_mod_wsfn],rcx
	lea	rdx,[g_mod_out]
	mov	[g_mod_bptr],rdx
	mov	r8,[rax+RA_MARG]
	mov	r9d,[rax+RA_MALEN]
	xor	r10d,r10d
	lea	rdi,[g_mod_scr+MOD_HEAD_ROOM]
	mov	[g_mod_base],rdi
	mov	esi,MOD_OUT_CAP
	call	qword [rax+RA_MOD]		; (keeps rbx, rbp, r12-r15)
	mov	[rsp+H2D_ST],eax
	mov	[rsp+H2D_LEN],edx
	mov	[rsp+H2D_CT],rsi
	mov	[rsp+H2D_BODY],rcx
	cmp	eax,200
	jb	.ready				; held (0: edx is a time), an upgrade, not
	cmp	eax,599				; a status: the stream's, mod_request
	ja	.ready				; says what it is (as it always has)
	test	rcx,rcx
	jnz	@f
	cmp	edx,MOD_OUT_CAP
	ja	.odd
	lea	rcx,[g_mod_scr+MOD_HEAD_ROOM]
	mov	[rsp+H2D_BODY],rcx
@@:
	mov	eax,[g_mod_xhlen]
	or	eax,[g_mod_trlen]
	jnz	.ready				; lines of its own: the stream writes them
	; both windows take it whole (a client's are large: nearly always)
	mov	eax,[rsp+H2D_LEN]
	cmp	eax,[r13+C2_SWIN]
	jg	.ready
	cmp	eax,[r13+C2_PINIT]
	ja	.ready
	; HEADERS: :status, date, content-type, content-length past a small
	; body or for none (h2_head_out's fields, in its order), the encoder's
	; table as it was kept to go back to
	mov	eax,[r13+C2_HTINS]
	mov	[g_ht_save],eax
	mov	eax,[r13+C2_HTEV]
	mov	[g_ht_save+4],eax
	mov	eax,[r13+C2_HTSZ]
	mov	[g_ht_save+8],eax
	mov	eax,[r13+C2_HTMAX]
	mov	[g_ht_save+12],eax
	lea	rdi,[g_h2tmp]
	call	ht_block_start
	mov	eax,[rsp+H2D_ST]
	cmp	eax,200
	jne	.status_lit
	mov	byte [rdi],0x88			; static index 8, ":status: 200"
	inc	rdi
	jmp	.status_done
.status_lit:
	lea	rcx,[rsp+H2D_DIG]		; three digits
	xor	edx,edx
	mov	r8d,100
	div	r8d
	add	al,'0'
	mov	[rcx],al
	mov	eax,edx
	xor	edx,edx
	mov	r8d,10
	div	r8d
	add	al,'0'
	mov	[rcx+1],al
	add	dl,'0'
	mov	[rcx+2],dl
	lea	rsi,[h2_head_out.status]
	mov	edx,7
	mov	r8d,3
	call	hpack_encode
	mov	rdi,rax
.status_done:
	cmp	dword [g_plan_date_off],0
	jne	.dated
	lea	rsi,[.n_date]
	mov	edx,4
	lea	rcx,[g_date_line+6]		; "Date: " ... CRLF
	mov	r8d,DATE_LEN - 8
	call	hpack_encode_dyn
	mov	rdi,rax
.dated:
	mov	rcx,[rsp+H2D_CT]
	test	rcx,rcx
	jnz	@f
	lea	rcx,[.text_plain]
@@:
	xor	r8d,r8d				; its length (a NUL-ended string)
@@:
	cmp	byte [rcx+r8],0
	je	@f
	inc	r8d
	jmp	@b
@@:
	lea	rsi,[.n_ct]
	mov	edx,12
	call	hpack_encode_dyn
	mov	rdi,rax
	mov	eax,[rsp+H2D_LEN]
	test	eax,eax
	jz	.cl
	cmp	eax,H2_CL_QUIET
	jbe	.cl_done
.cl:
	push	rdi
	lea	rdi,[rsp+8+H2D_DIG]
	call	fmt_u64
	lea	r8,[rsp+8+H2D_DIG]
	sub	rdi,r8
	mov	r8d,edi
	pop	rdi
	lea	rsi,[h2_head_out.n_cl]
	mov	edx,14
	lea	rcx,[rsp+H2D_DIG]
	call	hpack_encode_dyn
	mov	rdi,rax
.cl_done:
	lea	rax,[g_h2tmp]
	sub	rdi,rax
	mov	[rsp+H2D_BLK],edi
	; room for HEADERS and every DATA frame: else OUT written out now, and
	; still none, the stream's way
	mov	eax,[rsp+H2D_LEN]
	xor	edx,edx
	mov	ecx,[r13+C2_PMAXF]
	add	eax,ecx
	dec	eax
	div	ecx				; DATA frames
	imul	eax,eax,9
	add	eax,[rsp+H2D_LEN]
	add	eax,[rsp+H2D_BLK]
	add	eax,9 + 9 + H2_CTRL
	mov	r12d,eax			; the room it needs
	call	h2_room
	cmp	eax,r12d
	jae	.room
	call	h2_out_now
	jc	.no_room
	call	h2_room
	cmp	eax,r12d
	jb	.no_room
.room:
	; HEADERS (END_STREAM too for an empty body)
	mov	ecx,H2_END_HEADERS
	cmp	dword [rsp+H2D_LEN],0
	jne	@f
	or	ecx,H2_END_STREAM
@@:
	mov	esi,[rsp+H2D_BLK]
	mov	dl,H2F_HEADERS
	mov	r8d,[rsp+H2D_SID]
	call	h2_frame
	lea	rsi,[g_h2tmp]
	mov	ecx,[rsp+H2D_BLK]
	call	copy_small
	; DATA, the last with END_STREAM (small: OUT's tail, as h2_stream_out)
	mov	r12d,[rsp+H2D_LEN]
	sub	[r13+C2_SWIN],r12d
	mov	rbp,[rsp+H2D_BODY]
.data:
	test	r12d,r12d
	jz	.counted
	mov	esi,r12d
	xor	ecx,ecx
	cmp	esi,[r13+C2_PMAXF]
	jbe	.last
	mov	esi,[r13+C2_PMAXF]
	jmp	.frame
.last:
	mov	cl,H2_END_STREAM
	mov	eax,[r13+C2_TAIL]
	lea	eax,[rax+rsi+9]
	cmp	eax,H2_TAILCAP
	ja	.frame
	mov	eax,[r13+C2_OUTLEN]
	cmp	eax,[r13+C2_OT0]
	ja	.frame
	mov	byte [g_h2_totail],1
.frame:
	push	rsi
	mov	dl,H2F_DATA
	mov	r8d,[rsp+8+H2D_SID]
	call	h2_frame
	pop	rcx
	mov	rsi,rbp
	add	rbp,rcx
	sub	r12d,ecx
	call	copy_rep
	jmp	.data
.counted:
	; the counters an exchange keeps: its status, its protocol, its time
	mov	edi,[rsp+H2D_ST]
	mov	esi,5
	mov	ecx,[rsp+H2D_LST]
	mov	edx,SF_H2S
	call	http_count_ls
	cmp	qword [g_tsc_per_us],0
	je	.done
	mov	rcx,[g_turn_tsc]
	test	rcx,rcx
	jz	.done
	rdtsc
	shl	rdx,32
	or	rax,rdx
	sub	rax,rcx
	jb	.done
	tsc_us
	mov	ecx,[rsp+H2D_LST]
	call	lat_add
.done:
	add	rsp,H2D_SIZE
	pop	r12
	pop	rbp
	clc
	ret
.no_room:
	call	ht_rollback
.ready:
	; a stream made as usual, given this answer (mod_request takes it
	; instead of calling the handler again)
	mov	eax,[rsp+H2D_ST]
	mov	[g_h2d_st],eax
	mov	eax,[rsp+H2D_LEN]
	mov	[g_h2d_len],eax
	mov	rax,[rsp+H2D_CT]
	mov	[g_h2d_ct],rax
	mov	rax,[rsp+H2D_BODY]
	mov	[g_h2d_body],rax
	mov	rax,[g_mod_xh]
	mov	[g_h2d_xh],rax
	mov	eax,[g_mod_xhlen]
	mov	[g_h2d_xhl],eax
	mov	rax,[g_mod_tr]
	mov	[g_h2d_tr],rax
	mov	eax,[g_mod_trlen]
	mov	[g_h2d_trl],eax
	mov	rax,[g_mod_wsfn]
	mov	[g_h2d_wsfn],rax
	mov	dword [g_h2d_ready],1
	mov	edi,[rsp+H2D_NF]
	mov	esi,[rsp+H2D_SID]
	call	h2_stream_new
	mov	dword [g_h2d_ready],0
	jmp	.done
.odd:
	; a body past the scratch: no answer (mod_request's 500, as before)
	mov	dword [rsp+H2D_ST],42
	mov	dword [rsp+H2D_LEN],0
	jmp	.ready
.no:
	mov	edi,[rsp+H2D_NF]
	mov	esi,[rsp+H2D_SID]
	add	rsp,H2D_SIZE
	pop	r12
	pop	rbp
.no_fast:
	stc
	ret
.n_date		db 'date'
.n_ct		db 'content-type'
.text_plain	db 'text/plain',0

; h2_stream_new, the session just made for a stream: when its answer was
; made already (h2d_try), it is told so and keeps it in its own buffer: the
; body where mod_request has a handler write it (HB_OUT + MOD_HEAD_ROOM),
; the rest at HB_UP (a handler's route has no backend): status, length,
; type, then the handler's own head lines and trailers. Its exchange may run
; after other answers made here used the scratch and the globals. rax = its
; buffer, r15 = its record. Keeps all but rcx, rsi, rdi.
H2DR_ST		:= 0				; d
H2DR_LEN	:= 4				; d
H2DR_CT		:= 8				; q
H2DR_XHL	:= 16				; d
H2DR_TRL	:= 20				; d
H2DR_BODY	:= 24				; q: where the body is
H2DR_WSFN	:= 32				; q: g_mod_wsfn
H2DR_XH		:= 64				; MOD_XH_MAX
H2DR_TR		:= H2DR_XH + MOD_XH_MAX		; MOD_TR_MAX
assert H2DR_TR + MOD_TR_MAX <= H_UP_CAP
h2d_give:
	cmp	dword [g_h2d_ready],0
	je	.out
	mov	dword [g_h2d_ready],0
	or	dword [r15+H_H2F],S2F_READY
	push	rax
	push	rdx
	mov	rdx,rax
	; a body in the scratch moves here (the next answer writes there); one
	; in the handler's own memory stays where it is (it said it would)
	mov	rsi,[g_h2d_body]
	mov	[rdx+HB_UP+H2DR_BODY],rsi
	lea	rcx,[g_mod_scr+MOD_HEAD_ROOM]
	cmp	rsi,rcx
	jne	@f
	lea	rdi,[rdx+HB_OUT+MOD_HEAD_ROOM]
	mov	[rdx+HB_UP+H2DR_BODY],rdi
	mov	ecx,[g_h2d_len]
	rep	movsb
@@:
	mov	rcx,[g_h2d_wsfn]
	mov	[rdx+HB_UP+H2DR_WSFN],rcx
	mov	ecx,[g_h2d_st]
	mov	[rdx+HB_UP+H2DR_ST],ecx
	mov	ecx,[g_h2d_len]
	mov	[rdx+HB_UP+H2DR_LEN],ecx
	mov	rcx,[g_h2d_ct]
	mov	[rdx+HB_UP+H2DR_CT],rcx
	xor	ecx,ecx
	mov	[rdx+HB_UP+H2DR_XHL],ecx
	mov	[rdx+HB_UP+H2DR_TRL],ecx
	mov	ecx,[g_h2d_xhl]
	cmp	ecx,MOD_XH_MAX
	ja	@f
	mov	[rdx+HB_UP+H2DR_XHL],ecx
	mov	rsi,[g_h2d_xh]
	lea	rdi,[rdx+HB_UP+H2DR_XH]
	rep	movsb
@@:
	mov	ecx,[g_h2d_trl]
	cmp	ecx,MOD_TR_MAX
	ja	@f
	mov	[rdx+HB_UP+H2DR_TRL],ecx
	mov	rsi,[g_h2d_tr]
	lea	rdi,[rdx+HB_UP+H2DR_TR]
	rep	movsb
@@:
	pop	rdx
	pop	rax
.out:
	ret

; mod_request, a stream given its answer (S2F_READY): what the handler said,
; as if just called (r15 = record, ebx = session). Jumps where the handler's
; return goes.
h2d_take:
	and	dword [r15+H_H2F],not S2F_READY
	mov	rdi,[r15+H_BUF]
	lea	rax,[rdi+HB_UP+H2DR_XH]
	mov	[g_mod_xh],rax
	mov	eax,[rdi+HB_UP+H2DR_XHL]
	mov	[g_mod_xhlen],eax
	lea	rax,[rdi+HB_UP+H2DR_TR]
	mov	[g_mod_tr],rax
	mov	eax,[rdi+HB_UP+H2DR_TRL]
	mov	[g_mod_trlen],eax
	mov	rax,[rdi+HB_UP+H2DR_WSFN]
	mov	[g_mod_wsfn],rax
	lea	rcx,[rdi+HB_OUT+MOD_HEAD_ROOM]
	mov	[g_mod_base],rcx
	mov	rcx,[rdi+HB_UP+H2DR_BODY]
	mov	eax,[rdi+HB_UP+H2DR_ST]
	mov	edx,[rdi+HB_UP+H2DR_LEN]
	mov	rsi,[rdi+HB_UP+H2DR_CT]
	jmp	mod_request.called

; ---------------------------------------------------------------- HTTP/1.1
;
; The same routes over HTTP/1.1 (and the streams of HTTP/2 and HTTP/3 that
; run the exchange): the head is parsed as always (http_parse_head and its
; rules: framing, smuggling, Host), then a GET or POST to a direct route goes
; to mod_request from there, past what such a route never has (its access
; log, trace and addons, CONNECT, ACME, the canonical name, CDN-Loop,
; maintenance, bans, ACLs, CORS, challenges, signatures, auth, limits,
; rewrites): each was one more global line or more read a request, and the
; kernel's own work between two requests leaves few of them in L1 (baseline:
; 38 L2 misses a request in user space, zix 16). The listener's body_size and
; a TLS listener's SNI and Host check stay.

bss
	g_h1d_ls	rb MAX_LISTENERS	; a listener: 0 not judged, 1 direct, 2 not
end bss
hot
	g_h1d		db ?			; this exchange went the direct way so far
end hot

; http_request, the head parsed (r15 = record, ebx = session, g_hm): CF clear
; when it may go the direct way (h1d_route decides once routed). Keeps all
; but rax, rcx, rdx.
h1d_ok:
	cmp	qword [mod_directs],0
	je	.no
	test	dword [r15+H_FLAGS],HX_FAULTED or HX_MIRROR
	jnz	.no
	mov	rax,[g_hm+HM_METHOD]
	mov	ecx,[g_hm+HM_MLEN]
	cmp	ecx,3
	jne	@f
	cmp	word [rax],'GE'
	jne	.no
	cmp	byte [rax+2],'T'
	jne	.no
	jmp	.method
@@:
	cmp	ecx,4
	jne	.no
	cmp	dword [rax],'POST'
	jne	.no
.method:
	call	h2d_live
	jc	.no
	sess_ptr
	mov	eax,[rax+S_LST]
	movzx	ecx,byte [g_h1d_ls+rax]
	test	ecx,ecx
	jnz	@f
	push	rdx
	imul	rcx,rax,LS_SIZE
	lea	rcx,[g_listeners+rcx]
	mov	dl,2
	cmp	dword [rcx+LS_KIND],LK_HTTP
	jne	.judged
	cmp	dword [rcx+LS_ALOG],0
	jne	.judged
	cmp	dword [rcx+LS_TRACE],0
	jne	.judged
	cmp	dword [rcx+LS_MAINT],0
	jne	.judged
	cmp	dword [rcx+LS_CANONLEN],0
	jne	.judged
	cmp	dword [rcx+LS_HCOUNT],0
	jne	.judged
	mov	dl,1
.judged:
	mov	[g_h1d_ls+rax],dl
	movzx	ecx,dl
	pop	rdx
@@:
	cmp	ecx,1
	jne	.no
	; what alog_request does that the exchange still reads: its clock
	mov	rax,[g_turn_tsc]
	test	rax,rax
	jnz	@f
	rdtsc
	shl	rdx,32
	or	rax,rdx
@@:
	mov	[r15+H_LT0],rax
	mov	rax,[r15+H_BUF]			; (trace_begin's: no trace)
	mov	dword [rax+HB_TRC+TRC_FLAGS],0
	mov	dword [g_hm_conn],0		; (tun_parsed's: not a CONNECT)
	mov	byte [g_h1d],1
	clc
	ret
.no:
	mov	byte [g_h1d],0
	stc
	ret

; http_request at its routing, the exchange framed (g_h1d set): CF set when
; it is not a direct route's (the exchange goes on its own way from there,
; all it skipped having nothing to do on such a listener); else rdx = its
; action (RA offset), H_ACT set, ready for mod_request. Keeps rbx, r12-r15.
h1d_route:
	mov	byte [g_h1d],0
	mov	ecx,ebx				; (its multishot record's flags: a line
	shl	ecx,4				; every request reads already)
	and	byte [g_hms+rcx+HMS_FL],not HMF_H1DX
	test	dword [r15+H_FLAGS],HX_CONTINUE or HX_UPGRADE
	jnz	.no
	call	http_route			; eax = route entry, -1 none, -2 unsafe path
	test	eax,eax
	js	.no
	movzx	ecx,byte [g_h2d_rt+rax]
	test	ecx,ecx
	jnz	@f
	call	h2d_rt_judge
	movzx	ecx,byte [g_h2d_rt+rax]
@@:
	and	ecx,1				; 1, or 3 (compressed: mod_answer does it)
	jz	.no
	imul	rcx,rax,RT_SIZE
	mov	edx,[g_routes+rcx+RT_ACT]
	mov	[r15+H_ACT],edx
	dec	edx
	imul	rdx,rdx,RA_SIZE
	mov	ecx,ebx
	shl	ecx,4
	or	byte [g_hms+rcx+HMS_FL],HMF_H1DX
	clc
	ret
.no:
	stc
	ret

; mod_answer, a direct exchange's answer about to go from the arena (rdi,
; esi: kept): its lent buffer goes back now, not when the send is in. The
; exchange keeps nothing there from here on (its answer is the arena's,
; its state the record's), and the next request a worker reads, whoever
; sends it, takes the same buffer off the top of the stack: one buffer's
; few lines, hot, for all of them, where a buffer held until its send was
; in was one of as many as the sends in flight, cold by its next turn (the
; kernel's own work between two requests leaves little of L2: baseline,
; its first line past L2 nearly every request). The send's completion
; takes one again (on_h_send_c: h1d_attach) before anything reads it.
; Keeps all but rax, rcx, rdx.
h1d_detach:
	mov	eax,ebx
	shl	eax,4
	test	byte [g_hms+rax+HMS_FL],HMF_H1DX
	jz	.out
	cmp	esi,H_SEND_NOW			; (only one the ring sends, h_send_sock:
	jae	.out				; written at once, its completion goes
	cmp	dword [g_cq_batch],2		; past on_h_send_c)
	jbe	.out
	cmp	dword [r15+H_UTLS],0
	jne	.out
	cmp	dword [r15+H_PIPEN],0
	jne	.out
	test	dword [r15+H_FLAGS],HX_CLOSE
	jnz	.out
	sess_ptr
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	cmp	dword [g_listeners+rax+LS_TLS],0
	jne	.out
	push	rdi
	mov	rdi,[r15+H_BUF]
	call	lend_put
	pop	rdi
	jnc	.out
	mov	qword [r15+H_BUF],0
	mov	eax,ebx
	shl	eax,4
	or	byte [g_hms+rax+HMS_FL],HMF_DET
.out:
	ret

; ebx = session whose send completed: a buffer again when it gave its own
; back (h1d_detach). Keeps all but rax, rcx, rdx.
h1d_attach:
	push	r15
	h_rec
	mov	eax,ebx
	shl	eax,4
	and	byte [g_hms+rax+HMS_FL],not HMF_DET
	call	lend_acquire
	pop	r15
	ret

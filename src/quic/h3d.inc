; HTTP/3 answers made in the stream's own ring (h3_request_new).
;
; A request stream runs the HTTP/1.1 exchange of proxy.inc: its fields
; written as an HTTP/1.1 head and parsed again, the route's whole pipeline,
; the answer's head written as text and turned into a QPACK section
; (h3_head_out). For what h2d.inc answers directly over HTTP/2 (a handler
; that said `okena_direct`, on a route that is only `handler NAME`) and for
; a route that is only `files ... memory=` whose file the store holds, none
; of that has anything to do: a GET that ends with its HEADERS is routed
; from its decoded fields, its answer's section encoded from what the
; handler or the store says, and HEADERS and DATA go into the stream's ring
; (a file's bytes from the store, uncopied: h3tx_put), FIN after them.
; Each request is read from its own bytes: nothing here remembers one.
;
; The stream keeps its session (its ring, its entry's bookkeeping, its end
; once all is acknowledged): only the text and the exchange are not made.
; Not direct (the exchange as before): what h2d_live and h2d_ls_judge
; refuse; a request with a body, in 0-RTT, any method but GET, a field the
; exchange would read (h2d_try's, and for a file range and if-*), a path with
; bytes outside printable ASCII; a handler's answer it cannot take whole (held,
; lines of its own, past 16 KiB: given to the exchange as made, h2d_give); a
; file the store does not hold now, or that fs_path refuses.

H3F_DIRECT	:= 2048				; H_H3F: answered here, FIN once all of it is in
H3D_BODY_MAX	:= 16384			; a handler's body taken here (the ring takes it whole)

bss
	align 8
	g_h3d_fp	dq ?			; h3_request_new's frame (H3N_*)
	g_h3d_rec	dq ?			; the stream's record
	g_h3d_ae	dq ?			; Accept-Encoding's value, 0 none
	g_h3d_ael	dd ?
	g_h3d_cond	dd ?			; a range or a condition asked
	g_h3d_lst	dd ?			; the listener
	g_h3d_st	dd ?			; the answer: status
	g_h3d_len	dd ?			; its body's length
	g_h3d_body	dq ?
	g_h3d_ct	dq ?			; a handler's Content-Type (NUL-ended, 0 text/plain)
	g_h3d_dig	rb 24
	g_h3d_pc	dq ?			; h3d_soon: the connection answered last,
	g_h3d_pb	dq ?			; and its bytes answered since they went
end bss

; h3_request_new, the stream's session and ring made (r14 = its record, r15 =
; connection, ebx = the connection's session, the frame at rsp + 8): CF clear
; when it was answered here; CF set when the exchange is to make it, every
; register as it was. Keeps rbx, rbp, r12-r15.
h3d_try:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	lea	rbp,[rsp+6*8+8]
	mov	[g_h3d_fp],rbp
	mov	[g_h3d_rec],r14
	cmp	dword [r15+QC_HQ],0
	jne	.no
	call	h2d_live
	jc	.no
	mov	eax,ebx
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	eax,[rax+S_LST]
	mov	[g_h3d_lst],eax
	movzx	ecx,byte [g_h2d_ls+rax]
	cmp	ecx,1
	je	.ls_ok
	test	ecx,ecx
	jnz	.no
	call	h2d_ls_judge
	cmp	byte [g_h2d_ls+rax],1
	jne	.no
.ls_ok:
	; the request: a GET that ended with its head, not early, not CONNECT's
	mov	rdi,[rbp+H3N_ENTRY]
	cmp	dword [rdi+QST_FINHERE],0
	je	.no
	cmp	dword [rdi+QST_EARLY],0
	jne	.no
	cmp	qword [rbp+H3N_CLEN],-1
	jne	.no
	cmp	dword [rbp+H3N_CU],0
	jne	.no
	cmp	qword [rbp+H3N_PROTO],0
	jne	.no
	cmp	qword [rbp+H3N_METHOD+8],3
	jne	.no
	mov	rax,[rbp+H3N_METHOD]
	cmp	word [rax],'GE'
	jne	.no
	cmp	byte [rax+2],'T'
	jne	.no
	; the fields (h3_request_new checked them): none the exchange reads
	xor	eax,eax
	mov	[g_h3d_ae],rax
	mov	[g_h3d_ael],eax
	mov	[g_h3d_cond],eax
	xor	r13d,r13d
.field:
	cmp	r13d,[rbp+H3N_N]
	jae	.fields_done
	imul	eax,r13d,HP_SIZE
	lea	r8,[g_h3f+rax]
	inc	r13d
	mov	rsi,[r8+HP_NAME]
	mov	ecx,[r8+HP_NLEN]
	cmp	byte [rsi],':'
	je	.field
	cmp	ecx,3
	jb	.short
	cmp	word [rsi],'if'
	jne	.short
	cmp	byte [rsi+2],'-'
	jne	.short
	mov	dword [g_h3d_cond],1		; if-*: a file's conditions
	jmp	.field
.short:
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
	cmp	ecx,5
	jne	@f
	cmp	dword [rsi],'rang'
	jne	@f
	cmp	byte [rsi+4],'e'
	jne	@f
	mov	dword [g_h3d_cond],1
	jmp	.field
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
	cmp	dword [rsi],'cont'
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
	cmp	ecx,15
	jne	.field
	mov	rax,'accept-e'
	cmp	[rsi],rax
	jne	.field
	mov	rax,'encoding'
	cmp	[rsi+7],rax
	jne	.field
	cmp	qword [g_h3d_ae],0		; (the first, as limit_find takes it)
	jne	.field
	mov	rax,[r8+HP_VALUE]
	mov	[g_h3d_ae],rax
	mov	eax,[r8+HP_VLEN]
	mov	[g_h3d_ael],eax
	jmp	.field
.fields_done:
	; the path: '/' first, printable ASCII (what http_parse_head takes)
	mov	rsi,[rbp+H3N_PATH]
	mov	ecx,[rbp+H3N_PATH+8]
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
	mov	rdx,[rbp+H3N_METHOD]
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
	; the certificate SNI chose must name :authority (421 else: the
	; exchange's way says it)
	mov	rdx,[rbp+H3N_AUTH]
	mov	[rax+HM_HDRS+HF_VALUE],rdx
	mov	edx,[rbp+H3N_AUTH+8]
	mov	[rax+HM_HDRS+HF_VLEN],edx
	mov	dword [rax+HM_HOST],0
	mov	r15,r14
	call	http_sni_host_check
	lea	rax,[g_hm]
	mov	dword [rax+HM_HOST],-1
	jc	.no
	; its route: the exchange's own lookup (normalized path)
	mov	eax,[g_h3d_lst]
	imul	rax,rax,LS_SIZE
	lea	rax,[g_listeners+rax]
	call	http_route_on
	test	eax,eax
	js	.no
	movzx	ecx,byte [g_h2d_rt+rax]
	test	ecx,ecx
	jnz	@f
	call	h2d_rt_judge
	movzx	ecx,byte [g_h2d_rt+rax]
@@:
	imul	rdx,rax,RT_SIZE
	mov	edx,[g_routes+rdx+RT_ACT]
	dec	edx
	imul	rdx,rdx,RA_SIZE
	cmp	ecx,1
	je	.handler
	cmp	ecx,4
	je	.files
	jmp	.no

.handler:
	; called as mod_request calls it, its body in the scratch
	mov	[g_mod_act],rdx
	lea	rax,[g_acts+rdx]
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
	mov	[g_h3d_st],eax
	mov	[g_h3d_len],edx
	mov	[g_h3d_ct],rsi
	mov	[g_h3d_body],rcx
	cmp	eax,200
	jb	.ready				; held, an upgrade, not a status: the
	cmp	eax,599				; exchange's, given it as made
	ja	.ready
	test	rcx,rcx
	jnz	@f
	cmp	edx,MOD_OUT_CAP
	ja	.odd
	lea	rcx,[g_mod_scr+MOD_HEAD_ROOM]
	mov	[g_h3d_body],rcx
@@:
	mov	eax,[g_mod_xhlen]
	or	eax,[g_mod_trlen]
	jnz	.ready
	cmp	dword [g_h3d_len],H3D_BODY_MAX
	ja	.ready
	; the section: :status, date, content-type, content-length past a
	; small body or for none (h3_head_out's fields, as h2d_try's)
	call	h3d_section
	call	h3d_date
	mov	rcx,[g_h3d_ct]
	test	rcx,rcx
	jnz	@f
	lea	rcx,[h2d_try.text_plain]
@@:
	xor	r8d,r8d
@@:
	cmp	byte [rcx+r8],0
	je	@f
	inc	r8d
	jmp	@b
@@:
	lea	rsi,[h2d_try.n_ct]
	mov	edx,12
	call	qp_encode
	mov	eax,[g_h3d_len]
	test	eax,eax
	jz	.h_cl
	cmp	eax,H2_CL_QUIET
	jbe	.emit
.h_cl:
	call	h3d_length
	jmp	.emit
.odd:
	; a body past the scratch: no answer (mod_request's 500, as before)
	mov	dword [g_h3d_st],42
	mov	dword [g_h3d_len],0
.ready:
	; the exchange given this answer (mod_request takes it instead of
	; calling the handler again: h2d_take)
	mov	eax,[g_h3d_st]
	mov	[g_h2d_st],eax
	mov	eax,[g_h3d_len]
	mov	[g_h2d_len],eax
	mov	rax,[g_h3d_ct]
	mov	[g_h2d_ct],rax
	mov	rax,[g_h3d_body]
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
	mov	r15,[g_h3d_rec]
	mov	rax,[r15+H_BUF]
	call	h2d_give
	jmp	.no

.files:
	test	dword [g_h3d_cond],1
	jnz	.no
	mov	eax,[g_acts+rdx+RA_FILES]
	dec	eax
	mov	r13d,eax
	imul	r12,rax,FI_SIZE
	lea	r12,[g_files+r12]
	; Accept-Encoding where limit_find looks (fm_find's key)
	mov	rsi,[g_h3d_ae]
	test	rsi,rsi
	jz	@f
	lea	rax,[g_hm+HM_HDRS]
	lea	rdx,[fs_precompressed.ae]
	mov	[rax+HF_NAME],rdx
	mov	dword [rax+HF_NLEN],15
	mov	[rax+HF_VALUE],rsi
	mov	ecx,[g_h3d_ael]
	mov	[rax+HF_VLEN],ecx
	mov	dword [g_hm+HM_NHDR],1
@@:
	xor	eax,eax
	mov	[g_fs_enc],eax
	mov	[g_fs_range],eax
	mov	[g_fs_mem],eax
	mov	[g_fm_key],eax
	call	fs_path
	jc	.files_no
	call	fm_find
	jc	.files_no
	mov	dword [g_hm+HM_NHDR],0
	call	fs_validators
	mov	eax,[g_fs_mem]
	add	rax,[g_fm_base]
	dec	rax
	mov	[g_h3d_body],rax
	mov	rax,[g_fs_size]
	mov	[g_h3d_len],eax
	mov	dword [g_h3d_st],200
	; the section: fs_serve's head (fs_common's fields), then date and
	; the length
	call	h3d_section
	lea	rsi,[.n_etag]
	mov	edx,4
	lea	rcx,[g_fs_etag]
	mov	r8d,[g_fs_elen]
	call	qp_encode
	lea	rsi,[.n_lm]
	mov	edx,13
	lea	rcx,[g_fs_date]
	mov	r8d,29
	call	qp_encode
	lea	rsi,[.n_ar]
	mov	edx,13
	lea	rcx,[.v_bytes]
	mov	r8d,5
	call	qp_encode
	cmp	dword [r12+FI_PRE],0
	je	@f
	lea	rsi,[.n_vary]
	mov	edx,4
	lea	rcx,[fs_precompressed.ae]	; ("accept-encoding")
	mov	r8d,15
	call	qp_encode
@@:
	mov	eax,[g_fs_enc]
	test	eax,eax
	jz	.f_ct
	lea	rcx,[fs_accepts.br]
	mov	r8d,2
	cmp	eax,FE_BR
	je	.f_enc
	lea	rcx,[fs_accepts.zst]
	mov	r8d,4
	cmp	eax,FE_ZST
	je	.f_enc
	lea	rcx,[fs_accepts.gz]
.f_enc:
	lea	rsi,[.n_ce]
	mov	edx,16
	call	qp_encode
.f_ct:
	mov	r8d,[r12+FI_CCLEN]
	test	r8d,r8d
	jz	@f
	mov	rcx,[r12+FI_CC]
	lea	rsi,[.n_cc]
	mov	edx,13
	call	qp_encode
@@:
	call	fs_type				; (keeps rdi)
	mov	r8d,ecx
	mov	rcx,rsi
	lea	rsi,[h2d_try.n_ct]
	mov	edx,12
	call	qp_encode
	call	h3d_date
	call	h3d_length
	jmp	.emit
.files_no:
	mov	dword [g_hm+HM_NHDR],0
	jmp	.no

.emit:
	; the prefix, once the references are known (the client's table, as
	; h3_head_out uses it); HEADERS into the ring, then the body (h3s_push:
	; DATA as the ring takes it, FIN after it: H3F_DIRECT)
	call	qe_prefix
	mov	qword [g_qe],0
	lea	rax,[g_h3tmp+8]
	mov	rcx,rdi
	sub	rcx,rax
	mov	rdi,rax
	mov	edx,1
	call	h3_fhdr
	add	ecx,eax
	mov	r14,[g_h3d_rec]
	mov	r13,[r14+H_H3TXH]
	call	h3tx_put
	or	dword [r14+H_H3F],H3F_HEAD or H3F_ENDED or H3F_DIRECT or H3F_SENDING
	mov	rax,[g_h3d_body]
	mov	[r14+H_H3PP],rax
	mov	eax,[g_h3d_len]
	mov	[r14+H_H3PL],eax
	; the counters an exchange keeps: its status, its protocol, its time
	mov	edi,[g_h3d_st]
	mov	esi,5
	mov	ecx,[g_h3d_lst]
	mov	edx,SF_H3S
	call	http_count_ls
	cmp	qword [g_tsc_per_us],0
	je	.timed
	mov	rcx,[g_turn_tsc]
	test	rcx,rcx
	jz	.timed
	rdtsc
	shl	rdx,32
	or	rax,rdx
	sub	rax,rcx
	jb	.timed
	tsc_us
	mov	ecx,[g_h3d_lst]
	call	lat_add
.timed:
	mov	rax,[g_h3d_fp]
	mov	ebx,[rax+H3N_SESS]
	call	h3s_push
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	clc
	ret
.no:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	stc
	ret
.n_etag		db 'etag'
.n_lm		db 'last-modified'
.n_ar		db 'accept-ranges'
.v_bytes	db 'bytes'
.n_vary		db 'vary'
.n_ce		db 'content-encoding'
.n_cc		db 'cache-control'

; rdi = the section's start (g_h3tmp + 8, as h3_head_out: two bytes for the
; prefix, the connection's encoder state in g_qe) and :status (g_h3d_st):
; rdi past them
h3d_section:
	lea	rdi,[g_h3tmp+8]
	mov	word [rdi],0			; Required Insert Count 0, Delta Base 0
	add	rdi,2				; (until the table is used: qe_prefix)
	push	r12
	mov	r12,[g_h3d_rec]
	call	qe_section
	pop	r12
	mov	eax,[g_h3d_st]
	lea	rcx,[g_h3d_dig]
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
	lea	rsi,[h3_head_out.n_status]
	mov	edx,7
	mov	r8d,3
	jmp	qp_encode

; rdi = out: date (unless the plan has none), rdi past it
h3d_date:
	cmp	dword [g_plan_date_off],0
	jne	.out
	lea	rsi,[h2d_try.n_date]
	mov	edx,4
	lea	rcx,[g_date_line+6]		; "Date: " ... CRLF
	mov	r8d,DATE_LEN - 8
	jmp	qp_encode
.out:
	ret

; rdi = out: content-length (g_h3d_len), rdi past it
h3d_length:
	push	rdi
	lea	rdi,[g_h3d_dig]
	mov	eax,[g_h3d_len]
	call	fmt_u64
	lea	r8,[g_h3d_dig]
	sub	rdi,r8
	mov	r8d,edi
	pop	rdi
	lea	rsi,[h2_head_out.n_cl]
	mov	edx,14
	lea	rcx,[g_h3d_dig]
	jmp	qp_encode

H3D_SOON	:= 60000			; bytes answered that go at once: a whole
						; GSO message's worth

; h3_request_new, a direct answer made (r15 = connection, ebx its session):
; once its answers since the last went make a whole message, they go now,
; not at the end of the loop's turn: the client reads the first while the
; rest are made (a packet of its requests is a dozen answers; sent as one
; burst at the end, each side waited for the other's whole turn). Keeps
; rbx, rbp, r12-r15.
h3d_soon:
	mov	eax,[g_h3d_len]
	add	eax,200
	cmp	[g_h3d_pc],r15
	je	@f
	mov	[g_h3d_pc],r15
	mov	qword [g_h3d_pb],0
@@:
	add	[g_h3d_pb],rax
	cmp	qword [g_h3d_pb],H3D_SOON
	jb	.out
	mov	qword [g_h3d_pb],0
	push	r12
	push	r13
	push	r14
	push	r15
	push	rbx
	push	rbp
	call	qs_flush
	pop	rbp
	pop	rbx
	pop	r15
	pop	r14
	pop	r13
	pop	r12
.out:
	ret

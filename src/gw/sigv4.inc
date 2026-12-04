; AWS Signature Version 4 towards a pool's backends: `sign aws region=R
; service=S [keys=FILE]` in a pool, for S3 and the stores that speak its API
; (Cloudflare R2, MinIO, Backblaze B2, Wasabi, DigitalOcean Spaces...), Lambda
; function URLs and other AWS HTTP APIs:
;
;   pool bucket {
;       server my-bucket.s3.eu-west-1.amazonaws.com:443
;       host my-bucket.s3.eu-west-1.amazonaws.com
;       tls { trust system }
;       sign aws region=eu-west-1 service=s3 keys=/etc/okena/aws.keys
;   }
;
; Each request gets X-Amz-Date, X-Amz-Content-Sha256, X-Amz-Security-Token
; (with a session token) and Authorization, over the method, the path and
; query as they go to the backend, its Host (the pool's `host`, which signing
; needs) and those fields. The client's Authorization and X-Amz-* fields never
; reach the backend. A body is signed by its SHA-256 when it is all here
; (`buffer request` on the route), else as UNSIGNED-PAYLOAD (which S3 and its
; kind take; other services want the body buffered). The signing key is made
; once a day a worker. keys=FILE holds AWS_ACCESS_KEY_ID=,
; AWS_SECRET_ACCESS_KEY= and AWS_SESSION_TOKEN= lines (or a credentials
; file's aws_access_key_id = ...); without it, the environment's.

A4_REGL		:= 0				; d
A4_REG		:= 4				; 32
A4_SVCL		:= 36				; d
A4_SVC		:= 40				; 32
A4_KIDL		:= 72				; d
A4_KID		:= 76				; 128
A4_SECL		:= 204				; d
A4_SEC		:= 208				; 128
A4_TOKL		:= 336				; d
A4_TOK		:= 340				; A4_TOK_MAX
A4_TOK_MAX	:= 4096
A4_DATE		:= A4_TOK + A4_TOK_MAX		; 8: the day the key below is for (a worker's)
A4_KEY		:= A4_DATE + 8			; 32
A4_SIZE		:= (A4_KEY + 32 + 63) and not 63
MAX_A4	:= 64
A4_CREQ_MAX	:= 16384

bss
	align 8
	g_plan_sigs	dd ?
	g_a4_qn		dd ?			; the query's parameters
	g_a4_date	rb 16			; YYYYMMDDTHHMMSSZ
	g_a4_ph		rb 64			; the payload's hash, hex (or UNSIGNED-PAYLOAD)
	g_a4_phl	dd ?
	g_a4_mac	rb 32
	g_a4_tmp	rb 32
	g_a4_qs		rq 64			; each parameter: its start (encoded)
	g_a4_ql		rq 64			; and its length
	g_a4_qbuf	rb 8192			; the parameters, encoded
	g_a4_creq	rb A4_CREQ_MAX
	g_a4_sts	rb 256
	align 64
	g_sigs:		rb A4_SIZE * MAX_A4
end bss

rodata
	sg_empty	db 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
	sg_unsigned	db 'UNSIGNED-PAYLOAD'
	A4_UNSIGNED_LEN	:= $ - sg_unsigned
	sg_k_id		db 'aws_access_key_id'
	sg_k_sec	db 'aws_secret_access_key'
	sg_k_tok	db 'aws_session_token'
	sg_env_id	db 'AWS_ACCESS_KEY_ID='
	sg_env_sec	db 'AWS_SECRET_ACCESS_KEY='
	sg_env_tok	db 'AWS_SESSION_TOKEN='
end rodata

; ------------------------------------------------------------ the plan

; rbx = a pool's `sign` node, r13 = the pool: its credentials and scope
compile_sign:
	push	r12
	push	r14
	push	r15
	mov	eax,[g_plan_sigs]
	cmp	eax,MAX_A4
	jae	plan_bad_sign
	inc	dword [g_plan_sigs]
	lea	ecx,[rax+1]
	mov	[r13+PL_SIGN],ecx
	imul	r12,rax,A4_SIZE
	lea	r12,[g_sigs+r12]
	mov	rdi,r12
	mov	ecx,A4_SIZE
	xor	eax,eax
	rep	stosb
	; the pool's `host`: what is signed as Host
	mov	rdi,[rbx+N_PARENT]
	mov	ecx,DIR_PHOST
	call	find_child
	test	rax,rax
	jz	plan_bad_sign
	; region=, service=
	mov	rdi,rbx
	cstring str_key_sgreg, 'region',0
	lea	rsi,[str_key_sgreg]
	call	node_option
	test	rax,rax
	jz	plan_bad_sign
	lea	rdi,[r12+A4_REG]
	lea	rdx,[r12+A4_REGL]
	call	.word
	mov	rdi,rbx
	cstring str_key_sgsvc, 'service',0
	lea	rsi,[str_key_sgsvc]
	call	node_option
	test	rax,rax
	jz	plan_bad_sign
	lea	rdi,[r12+A4_SVC]
	lea	rdx,[r12+A4_SVCL]
	call	.word
	; keys=FILE, or the environment
	mov	rdi,rbx
	cstring str_key_sgkeys, 'keys',0
	lea	rsi,[str_key_sgkeys]
	call	node_option
	test	rax,rax
	jz	.env
	call	dx_file				; rax = its text, rdx its length
	jc	plan_bad_sign_keys
	mov	r14,rax
	lea	r15,[rax+rdx]
	call	sg_keys_text
	jmp	.check
.env:
	lea	rdi,[sg_env_id]
	mov	esi,18
	call	getenv
	lea	rdi,[r12+A4_KID]
	lea	rdx,[r12+A4_KIDL]
	mov	ecx,128
	call	.env_value
	lea	rdi,[sg_env_sec]
	mov	esi,22
	call	getenv
	lea	rdi,[r12+A4_SEC]
	lea	rdx,[r12+A4_SECL]
	mov	ecx,128
	call	.env_value
	lea	rdi,[sg_env_tok]
	mov	esi,18
	call	getenv
	lea	rdi,[r12+A4_TOK]
	lea	rdx,[r12+A4_TOKL]
	mov	ecx,A4_TOK_MAX
	call	.env_value
.check:
	cmp	dword [r12+A4_KIDL],0
	je	plan_bad_sign_keys
	cmp	dword [r12+A4_SECL],0
	je	plan_bad_sign_keys
	pop	r15
	pop	r14
	pop	r12
	ret
; rax = an option, rdi = where (32 at most), rdx = its length's place
.word:
	mov	rsi,[rax+A_VAL]
	mov	ecx,[rax+A_VLEN]
	test	ecx,ecx
	jz	plan_bad_sign
	cmp	ecx,32
	ja	plan_bad_sign
	mov	[rdx],ecx
	rep	movsb
	ret
; rax = a value (NUL-ended) or 0, rdi = where, ecx = room, rdx = its length's place
.env_value:
	test	rax,rax
	jz	.ev_out
	mov	rsi,rax
	xor	r8d,r8d
@@:
	cmp	byte [rsi+r8],0
	je	@f
	inc	r8d
	cmp	r8d,ecx
	ja	plan_bad_sign_keys
	jmp	@b
@@:
	mov	[rdx],r8d
	mov	ecx,r8d
	rep	movsb
.ev_out:
	ret

; r14..r15 = a keys file's text, r12 = the signing entry: its lines, NAME=VALUE
; or NAME = VALUE (names as AWS writes them, any case; # and [ lines aside)
sg_keys_text:
	push	rbx
	mov	rsi,r14
.line:
	cmp	rsi,r15
	jae	.out
	; trim the line's start
	cmp	byte [rsi],' '
	je	.skip1
	cmp	byte [rsi],9
	jne	@f
.skip1:
	inc	rsi
	jmp	.line
@@:
	mov	rdi,rsi				; its end
@@:
	cmp	rdi,r15
	jae	@f
	cmp	byte [rdi],10
	je	@f
	inc	rdi
	jmp	@b
@@:
	push	rdi
	cmp	byte [rsi],'#'
	je	.next
	cmp	byte [rsi],'['
	je	.next
	mov	rdx,rsi				; the name: up to = or a blank
@@:
	cmp	rdx,rdi
	jae	.next
	cmp	byte [rdx],'='
	je	@f
	cmp	byte [rdx],' '
	je	@f
	inc	rdx
	jmp	@b
@@:
	mov	r8,rdx
	sub	r8,rsi				; its length
@@:
	cmp	rdx,rdi
	jae	.next
	cmp	byte [rdx],'='
	je	@f
	inc	rdx
	jmp	@b
@@:
	inc	rdx				; the value: past = and blanks, to the
.vlead:						; line's end less CR and blanks
	cmp	rdx,rdi
	jae	.next
	cmp	byte [rdx],' '
	jne	@f
	inc	rdx
	jmp	.vlead
@@:
	mov	r9,rdi
.vtail:
	cmp	r9,rdx
	jbe	.next
	movzx	eax,byte [r9-1]
	cmp	al,13
	je	@f
	cmp	al,' '
	je	@f
	cmp	al,'"'
	jne	.vdone
@@:
	dec	r9
	jmp	.vtail
.vdone:
	cmp	byte [rdx],'"'
	jne	@f
	inc	rdx
@@:
	sub	r9,rdx				; the value's length
	jbe	.next
	lea	rax,[sg_k_id]
	mov	ecx,17
	lea	r10,[r12+A4_KID]
	lea	r11,[r12+A4_KIDL]
	mov	ebx,128
	call	.named
	lea	rax,[sg_k_sec]
	mov	ecx,21
	lea	r10,[r12+A4_SEC]
	lea	r11,[r12+A4_SECL]
	mov	ebx,128
	call	.named
	lea	rax,[sg_k_tok]
	mov	ecx,17
	lea	r10,[r12+A4_TOK]
	lea	r11,[r12+A4_TOKL]
	mov	ebx,A4_TOK_MAX
	call	.named
.next:
	pop	rsi
	inc	rsi
	jmp	.line
.out:
	pop	rbx
	ret
; rsi/r8 = the name, rax/ecx = one we take (lower case), rdx/r9 = the value:
; into r10 (room ebx), its length at r11, when the names are the same
.named:
	cmp	r8,rcx
	jne	.n_out
	push	rsi
	push	rcx
@@:
	movzx	edi,byte [rsi]
	cmp	dil,'A'
	jb	.lc
	cmp	dil,'Z'
	ja	.lc
	or	dil,0x20
.lc:
	cmp	dil,[rax]
	jne	.differ
	inc	rsi
	inc	rax
	dec	ecx
	jnz	@b
	pop	rcx
	pop	rsi
	cmp	r9,rbx
	ja	plan_bad_sign_keys
	mov	[r11],r9d
	push	rsi
	push	rdi
	mov	rsi,rdx
	mov	rdi,r10
	mov	rcx,r9
	rep	movsb
	pop	rdi
	pop	rsi
.n_out:
	ret
.differ:
	pop	rcx
	pop	rsi
	ret

plan_bad_sign:
	call	log_begin
	out_lit 'sign aws region=REGION service=SERVICE [keys=FILE] in a pool that has a `host` (what is signed as Host); 64 at most'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process
plan_bad_sign_keys:
	call	log_begin
	out_lit 'sign aws: no access key and secret (keys=FILE with AWS_ACCESS_KEY_ID= and AWS_SECRET_ACCESS_KEY= lines, or those in the environment; a session token in AWS_SESSION_TOKEN, 4 KiB at most)'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

; ------------------------------------------------------------ requests

; ebx = session: r8 = its pool's signing entry, ZF none. Keeps all but r8.
sg_of:
	push	rax
	sess_ptr
	mov	eax,[rax+S_POOL]
	cmp	eax,-1
	je	.none
	cmp	dword [g_plan_sigs],0
	je	.none
	imul	rax,rax,PL_SIZE
	mov	eax,[g_pools+rax+PL_SIGN]
	test	eax,eax
	jz	.none
	dec	eax
	imul	r8,rax,A4_SIZE
	lea	r8,[g_sigs+r8]
	pop	rax
	test	r8,r8				; (NZ)
	ret
.none:
	pop	rax
	xor	r8d,r8d				; (ZF)
	ret

; http_write_request_head, r14 = a client's field, [rsp+32] = the session: CF
; when the backend is not to get it (its pool signs: Authorization, X-Amz-*).
; Keeps all.
sig_drops:
	cmp	dword [g_plan_sigs],0
	je	.keep
	push	rbx
	push	r8
	mov	rbx,[rsp+48]			; (the head's session: its pushed rbx)
	call	sg_of
	pop	r8
	pop	rbx
	jz	.keep
	push	rax
	push	rsi
	mov	eax,[r14+HF_NLEN]
	mov	rsi,[r14+HF_NAME]
	cmp	eax,13
	jne	.amz
	mov	rax,[rsi]
	or	rax,[sg_lc8]
	cmp	rax,qword [sg_auth8]
	jne	.amz_no
	mov	eax,[rsi+8]
	or	eax,0x20202020
	cmp	eax,'atio'
	jne	.amz_no
	mov	al,[rsi+12]
	or	al,0x20
	cmp	al,'n'
	jne	.amz_no
	jmp	.drop
.amz:
	cmp	eax,6
	jb	.amz_no
	mov	eax,[rsi]
	or	eax,0x20202020
	cmp	eax,'x-am'
	jne	.amz_no
	mov	ax,[rsi+4]
	or	ax,0x2000
	cmp	ax,'z-'
	jne	.amz_no
.drop:
	pop	rsi
	pop	rax
	stc
	ret
.amz_no:
	pop	rsi
	pop	rax
.keep:
	clc
	ret
rodata
	align 8
	sg_lc8		dq 0x2020202020202020
	sg_auth8	db 'authoriz'
end rodata

; http_write_request_head, before its last line: rdi = where its fields go
; on, ebx = session, r15 = record, g_hm = the request: when its pool signs,
; X-Amz-Date, X-Amz-Content-Sha256 (X-Amz-Security-Token) and Authorization,
; rdi after them. CF: no room. Keeps rbx, r12-r15.
sig_emit:
	call	sg_of
	jnz	@f
	clc
	ret
@@:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	rbp
	mov	r12,r8				; the entry
	mov	rbp,rdi				; where the fields go
	; room: the fields, at most
	mov	eax,[r12+A4_TOKL]
	add	eax,512
	mov	rcx,[r15+H_BUF]
	lea	rcx,[rcx+HB_OUT+H_OUT_CAP-64]
	sub	rcx,rbp
	cmp	rcx,rax
	jb	.full
	; now: YYYYMMDDTHHMMSSZ
	call	wall_ns
	xor	edx,edx
	mov	ecx,1000000000
	div	rcx
	call	x5_utctime			; g_x5_time: YYMMDDHHMMSSZ
	lea	rdi,[g_a4_date]
	mov	word [rdi],'20'
	mov	eax,dword [g_x5_time]
	mov	[rdi+2],eax
	mov	ax,word [g_x5_time+4]
	mov	[rdi+6],ax
	mov	byte [rdi+8],'T'
	mov	eax,dword [g_x5_time+6]
	mov	[rdi+9],eax
	mov	ax,word [g_x5_time+10]
	mov	[rdi+13],ax
	mov	byte [rdi+15],'Z'
	; the payload: none, all here (buffer request), or not signed
	call	sg_payload
	; the canonical request
	lea	rdi,[g_a4_creq]
	mov	rsi,[g_hm+HM_METHOD]
	mov	ecx,[g_hm+HM_MLEN]
	rep	movsb
	mov	byte [rdi],10
	inc	rdi
	mov	rsi,[r15+H_BUF]			; the target as it goes: its request line
	add	rsi,HB_OUT
@@:
	lodsb
	cmp	al,' '
	jne	@b
	mov	r13,rsi				; its start
@@:
	cmp	byte [rsi],' '
	je	@f
	inc	rsi
	jmp	@b
@@:
	mov	r14,rsi				; its end
	mov	rsi,r13				; the path: up to ?
	mov	rcx,r14
@@:
	cmp	rsi,r14
	jae	@f
	cmp	byte [rsi],'?'
	je	@f
	inc	rsi
	jmp	@b
@@:
	push	rsi
	mov	rcx,rsi
	sub	rcx,r13
	mov	rsi,r13
	mov	dl,1				; ('/' as it is)
	call	sg_enc
	mov	byte [rdi],10
	inc	rdi
	pop	rsi
	cmp	rsi,r14
	jae	@f
	inc	rsi				; (past ?)
@@:
	mov	rcx,r14
	sub	rcx,rsi
	call	sg_query
	mov	byte [rdi],10
	inc	rdi
	; the fields signed
	mov	dword [rdi],'host'
	mov	byte [rdi+4],':'
	add	rdi,5
	mov	eax,ebx
	call	http_pool_host
	rep	movsb
	mov	byte [rdi],10
	inc	rdi
	lea	rsi,[.n_sha]
	mov	ecx,21
	rep	movsb
	lea	rsi,[g_a4_ph]
	mov	ecx,[g_a4_phl]
	rep	movsb
	mov	byte [rdi],10
	inc	rdi
	lea	rsi,[.n_date]
	mov	ecx,11
	rep	movsb
	lea	rsi,[g_a4_date]
	mov	ecx,16
	rep	movsb
	mov	byte [rdi],10
	inc	rdi
	mov	ecx,[r12+A4_TOKL]
	test	ecx,ecx
	jz	@f
	lea	rsi,[.n_tok]
	mov	ecx,21
	rep	movsb
	lea	rsi,[r12+A4_TOK]
	mov	ecx,[r12+A4_TOKL]
	rep	movsb
	mov	byte [rdi],10
	inc	rdi
@@:
	mov	byte [rdi],10
	inc	rdi
	call	.signed
	mov	byte [rdi],10
	inc	rdi
	lea	rsi,[g_a4_ph]
	mov	ecx,[g_a4_phl]
	rep	movsb
	; the string to sign
	lea	rsi,[g_a4_creq]
	mov	rdx,rdi
	sub	rdx,rsi
	lea	rdi,[g_a4_mac]
	call	sha256
	lea	rdi,[g_a4_sts]
	lea	rsi,[.algo]
	mov	ecx,17
	rep	movsb
	lea	rsi,[g_a4_date]
	mov	ecx,16
	rep	movsb
	mov	byte [rdi],10
	inc	rdi
	call	.scope
	mov	byte [rdi],10
	inc	rdi
	lea	rsi,[g_a4_mac]
	mov	ecx,32
	call	r53_hex
	mov	r13,rdi				; its end
	; the key of the day
	mov	rax,qword [g_a4_date]
	cmp	rax,[r12+A4_DATE]
	je	.keyed
	mov	[r12+A4_DATE],rax
	lea	rdi,[g_a4_creq]			; ("AWS4" and the secret)
	mov	dword [rdi],'AWS4'
	lea	rsi,[r12+A4_SEC]
	mov	ecx,[r12+A4_SECL]
	add	rdi,4
	rep	movsb
	lea	rdi,[r12+A4_KEY]
	lea	rsi,[g_a4_creq]
	mov	edx,[r12+A4_SECL]
	add	edx,4
	lea	rcx,[g_a4_date]
	mov	r8d,8
	call	hmac_sha256
	lea	rcx,[r12+A4_REG]
	mov	r8d,[r12+A4_REGL]
	call	.step
	lea	rcx,[r12+A4_SVC]
	mov	r8d,[r12+A4_SVCL]
	call	.step
	lea	rcx,[.req]
	mov	r8d,12
	call	.step
.keyed:
	lea	rdi,[g_a4_mac]
	lea	rsi,[r12+A4_KEY]
	mov	edx,32
	lea	rcx,[g_a4_sts]
	mov	r8,r13
	sub	r8,rcx
	call	hmac_sha256
	; the fields
	mov	rdi,rbp
	lea	rsi,[.f_date]
	mov	ecx,12
	rep	movsb
	lea	rsi,[g_a4_date]
	mov	ecx,16
	rep	movsb
	mov	word [rdi],0x0A0D
	add	rdi,2
	lea	rsi,[.f_sha]
	mov	ecx,22
	rep	movsb
	lea	rsi,[g_a4_ph]
	mov	ecx,[g_a4_phl]
	rep	movsb
	mov	word [rdi],0x0A0D
	add	rdi,2
	mov	ecx,[r12+A4_TOKL]
	test	ecx,ecx
	jz	@f
	lea	rsi,[.f_tok]
	mov	ecx,22
	rep	movsb
	lea	rsi,[r12+A4_TOK]
	mov	ecx,[r12+A4_TOKL]
	rep	movsb
	mov	word [rdi],0x0A0D
	add	rdi,2
@@:
	lea	rsi,[.f_auth]
	mov	ecx,.f_auth_len
	rep	movsb
	lea	rsi,[r12+A4_KID]
	mov	ecx,[r12+A4_KIDL]
	rep	movsb
	mov	byte [rdi],'/'
	inc	rdi
	call	.scope
	lea	rsi,[.f_sh]
	mov	ecx,16
	rep	movsb
	call	.signed
	lea	rsi,[.f_sig]
	mov	ecx,12
	rep	movsb
	lea	rsi,[g_a4_mac]
	mov	ecx,32
	call	r53_hex
	mov	word [rdi],0x0A0D
	add	rdi,2
	clc
	jmp	.out
.full:
	mov	rdi,rbp
	stc
.out:
	pop	rbp
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret
; rcx/r8 = data: A4_KEY = HMAC(A4_KEY, it)
.step:
	lea	rdi,[g_a4_tmp]
	lea	rsi,[r12+A4_KEY]
	push	rcx
	mov	ecx,32
	rep	movsb
	pop	rcx
	lea	rdi,[r12+A4_KEY]
	lea	rsi,[g_a4_tmp]
	mov	edx,32
	jmp	hmac_sha256
; rdi: DATE/REGION/SERVICE/aws4_request
.scope:
	lea	rsi,[g_a4_date]
	mov	ecx,8
	rep	movsb
	mov	byte [rdi],'/'
	inc	rdi
	lea	rsi,[r12+A4_REG]
	mov	ecx,[r12+A4_REGL]
	rep	movsb
	mov	byte [rdi],'/'
	inc	rdi
	lea	rsi,[r12+A4_SVC]
	mov	ecx,[r12+A4_SVCL]
	rep	movsb
	mov	byte [rdi],'/'
	inc	rdi
	lea	rsi,[.req]
	mov	ecx,12
	rep	movsb
	ret
; rdi: the signed fields' names
.signed:
	lea	rsi,[.signed_t]
	mov	ecx,.signed_t_len
	rep	movsb
	cmp	dword [r12+A4_TOKL],0
	je	@f
	lea	rsi,[.signed_tok]
	mov	ecx,21
	rep	movsb
@@:
	ret
.n_sha		db 'x-amz-content-sha256:'
.n_date		db 'x-amz-date:'
.n_tok		db 'x-amz-security-token:'
.algo		db 'AWS4-HMAC-SHA256',10
.req		db 'aws4_request'
.signed_t	db 'host;x-amz-content-sha256;x-amz-date'
.signed_t_len	= $ - .signed_t
.signed_tok	db ';x-amz-security-token'
.f_date		db 'X-Amz-Date: '
.f_sha		db 'X-Amz-Content-Sha256: '
.f_tok		db 'X-Amz-Security-Token: '
.f_auth		db 'Authorization: AWS4-HMAC-SHA256 Credential='
.f_auth_len	= $ - .f_auth
.f_sh		db ', SignedHeaders='
.f_sig		db ', Signature='

; g_a4_ph: the payload's hash. ebx, r15. Keeps rbx, r12-r15.
sg_payload:
	cmp	dword [r15+H_BODY],BK_NONE
	je	.empty
	cmp	dword [r15+H_BODY],BK_LENGTH
	jne	.unsigned
	cmp	qword [r15+H_REMAIN],0
	je	.empty
	test	byte [g_ad_rep+rbx],ADREP_R	; all of it in a spool (buffer request)?
	jz	.unsigned
	movzx	eax,word [g_rqb_of+rbx*2]
	test	eax,eax
	jz	.unsigned
	dec	eax
	rqb_ptr
	cmp	dword [rax+RQ_POS],0
	jne	.unsigned
	mov	edx,[rax+RQ_LEN]
	cmp	rdx,[r15+H_REMAIN]
	jne	.unsigned
	lea	rsi,[rax+RQ_DATA]
	lea	rdi,[g_a4_mac]
	call	sha256
	lea	rdi,[g_a4_ph]
	lea	rsi,[g_a4_mac]
	mov	ecx,32
	call	r53_hex
	mov	dword [g_a4_phl],64
	ret
.empty:
	lea	rsi,[sg_empty]
	lea	rdi,[g_a4_ph]
	mov	ecx,64
	rep	movsb
	mov	dword [g_a4_phl],64
	ret
.unsigned:
	lea	rsi,[sg_unsigned]
	lea	rdi,[g_a4_ph]
	mov	ecx,A4_UNSIGNED_LEN
	rep	movsb
	mov	dword [g_a4_phl],A4_UNSIGNED_LEN
	ret

; rsi/rcx = URL text, rdi = out, dl = 1 to keep '/': as SigV4 encodes it
; (what is %XX decoded; then A-Z a-z 0-9 - . _ ~ as they are, the rest as
; %XX in upper case). rdi after. Keeps rbx, r12-r15.
sg_enc:
	test	rcx,rcx
	jz	.out
	movzx	eax,byte [rsi]
	inc	rsi
	dec	rcx
	cmp	al,'%'
	jne	.byte
	cmp	rcx,2
	jb	.byte
	movzx	r8d,byte [rsi]
	call	.hexval
	jc	.byte
	mov	r9d,r8d
	movzx	r8d,byte [rsi+1]
	call	.hexval
	jc	.byte
	shl	r9d,4
	or	r9d,r8d
	mov	eax,r9d
	add	rsi,2
	sub	rcx,2
.byte:
	cmp	al,'/'
	jne	@f
	test	dl,dl
	jnz	.plain
@@:
	cmp	al,'A'
	jb	@f
	cmp	al,'Z'
	jbe	.plain
	cmp	al,'a'
	jb	@f
	cmp	al,'z'
	jbe	.plain
@@:
	cmp	al,'0'
	jb	@f
	cmp	al,'9'
	jbe	.plain
@@:
	cmp	al,'-'
	je	.plain
	cmp	al,'.'
	je	.plain
	cmp	al,'_'
	je	.plain
	cmp	al,'~'
	je	.plain
	mov	byte [rdi],'%'
	mov	r8d,eax
	shr	r8d,4
	mov	r8b,[cci_hexu+r8]
	mov	[rdi+1],r8b
	and	eax,15
	mov	al,[cci_hexu+rax]
	mov	[rdi+2],al
	add	rdi,3
	jmp	sg_enc
.plain:
	stosb
	jmp	sg_enc
.out:
	ret
; r8d = a character: its value as a hex digit, CF none
.hexval:
	sub	r8d,'0'
	cmp	r8d,9
	jbe	.hv
	add	r8d,'0'
	or	r8d,0x20
	sub	r8d,'a'
	cmp	r8d,5
	ja	.hvno
	add	r8d,10
.hv:
	clc
	ret
.hvno:
	stc
	ret

; rsi/rcx = a query (without ?), rdi = out: its parameters encoded, sorted,
; joined by & (a name with no = gets one). rdi after. Keeps rbx, r12-r15.
sg_query:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	rdi
	mov	dword [g_a4_qn],0
	lea	r12,[g_a4_qbuf]			; where the encoded ones go
	lea	r13,[rsi+rcx]			; the end
.param:
	cmp	rsi,r13
	jae	.sort
	mov	r14,rsi				; this one: up to & (or the end)
@@:
	cmp	r14,r13
	jae	@f
	cmp	byte [r14],'&'
	je	@f
	inc	r14
	jmp	@b
@@:
	cmp	r14,rsi
	je	.next				; (an empty one)
	cmp	dword [g_a4_qn],64
	jae	.next
	lea	rax,[r12+1024]
	lea	rdx,[g_a4_qbuf+8192]
	cmp	rax,rdx
	ja	.next
	mov	eax,[g_a4_qn]
	inc	dword [g_a4_qn]
	mov	[g_a4_qs+rax*8],r12
	mov	rdi,r12
	mov	rbx,rsi				; its name: up to =
@@:
	cmp	rbx,r14
	jae	@f
	cmp	byte [rbx],'='
	je	@f
	inc	rbx
	jmp	@b
@@:
	push	rbx
	mov	rcx,rbx
	sub	rcx,rsi
	cmp	rcx,300
	jbe	@f
	mov	ecx,300
@@:
	xor	edx,edx
	call	sg_enc
	mov	byte [rdi],'='
	inc	rdi
	pop	rsi
	cmp	rsi,r14
	jae	@f
	inc	rsi
@@:
	mov	rcx,r14
	sub	rcx,rsi
	cmp	rcx,200
	jbe	@f
	mov	ecx,200
@@:
	xor	edx,edx
	call	sg_enc
	mov	eax,[g_a4_qn]
	dec	eax
	mov	rcx,rdi
	sub	rcx,[g_a4_qs+rax*8]
	mov	[g_a4_ql+rax*8],rcx
	mov	r12,rdi
.next:
	lea	rsi,[r14+1]
	jmp	.param
.sort:
	; insertion sort by bytes (name=value: a name's = sorts before its
	; longer names' letters, as SigV4 sorts by name first)
	mov	ecx,1
.outer:
	cmp	ecx,[g_a4_qn]
	jae	.join
	mov	r8,[g_a4_qs+rcx*8]
	mov	r9,[g_a4_ql+rcx*8]
	mov	edx,ecx
.inner:
	test	edx,edx
	jz	.place
	mov	r10,[g_a4_qs+rdx*8-8]
	mov	r11,[g_a4_ql+rdx*8-8]
	call	.less				; r8/r9 < r10/r11?
	jnc	.place
	mov	[g_a4_qs+rdx*8],r10
	mov	[g_a4_ql+rdx*8],r11
	dec	edx
	jmp	.inner
.place:
	mov	[g_a4_qs+rdx*8],r8
	mov	[g_a4_ql+rdx*8],r9
	inc	ecx
	jmp	.outer
.join:
	pop	rdi
	xor	ecx,ecx
.each:
	cmp	ecx,[g_a4_qn]
	jae	.out
	test	ecx,ecx
	jz	@f
	mov	byte [rdi],'&'
	inc	rdi
@@:
	mov	rsi,[g_a4_qs+rcx*8]
	push	rcx
	mov	rcx,[g_a4_ql+rcx*8]
	rep	movsb
	pop	rcx
	inc	ecx
	jmp	.each
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret
; CF when r8/r9 sorts before r10/r11 ('=' as the lowest: the name ends)
.less:
	push	rcx
	push	rsi
	push	rdi
	xor	ecx,ecx
.l_byte:
	cmp	rcx,r9
	jae	.l_shorter
	cmp	rcx,r11
	jae	.l_no
	movzx	esi,byte [r8+rcx]
	movzx	edi,byte [r10+rcx]
	cmp	esi,'='
	jne	@f
	xor	esi,esi
@@:
	cmp	edi,'='
	jne	@f
	xor	edi,edi
@@:
	cmp	esi,edi
	jb	.l_yes
	ja	.l_no
	inc	rcx
	jmp	.l_byte
.l_shorter:
	cmp	rcx,r11
	jb	.l_yes
.l_no:
	pop	rdi
	pop	rsi
	pop	rcx
	clc
	ret
.l_yes:
	pop	rdi
	pop	rsi
	pop	rcx
	stc
	ret

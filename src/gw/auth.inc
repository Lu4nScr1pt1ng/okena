; Authentication on a route, before the backend hears of the request:
;
;   auth api_key header=x-api-key keys=FILE [identity=x-user-id] [forward=on]
;   auth basic users=FILE realm=NAME [identity=x-user-id] [forward=on]
;
; A keys file has a line `name:key`, a users file `name:SALT:SHA256HEX`, where
; the hash is of SALT and the password together, or htpasswd's bcrypt
; `name:$2y$10$...`. Lines starting with # are skipped. The plan keeps hashes
; only: a dump of a process gives no key.
;
; Comparing goes by hash, in constant time, and an unknown name costs what a
; wrong password does. A worker never runs bcrypt (tens of ms a try, and
; nothing would stop the loop): okena-bcrypt does, the request held
; meanwhile (bcrypt.inc).
;
; The client's own `identity` field is never passed on: anyone could say who
; they are otherwise. The name that was proved goes in its place. The credential
; itself stays here unless `forward=on`: no backend, and no mirror, collects it.

AU_KIND		:= 0				; d: AK_*
AU_ID		:= 4				; d: its index
AU_HDR		:= 8				; q: the field that carries it
AU_HLEN		:= 16				; d
AU_ILEN		:= 20				; d
AU_IDENT	:= 24				; q: the field that says who
AU_REALM	:= 32				; q
AU_RLEN		:= 40				; d
AU_FWD		:= 44				; d: the credential goes on to the backend
AU_ISS		:= 48				; q: jwt: the issuer
AU_AUD		:= 56				; q: the audience
AU_ILEN2	:= 64				; d
AU_ALEN		:= 68				; d
AU_LEEWAY	:= 72				; d: seconds
AU_JFIRST	:= 76				; d: its keys
AU_JN		:= 80				; d
AU_CFIRST	:= 84				; d: its claims told
AU_CN		:= 88				; d
AU_JSRC		:= 92				; d: the set by URL + 1, 0 a file
AU_POOL		:= 96				; d: forward: who it asks
AU_TTL		:= 100				; d: seconds a yes is kept, 0 not at all
AU_TIMEOUT	:= 104				; q: µs it is given
AU_PATH		:= 112				; q
AU_PLEN		:= 120				; d
AU_QFIRST	:= 124				; d: jwt `require` lines (g_jreq)
AU_QN		:= 128				; d
AU_SIGNIN	:= 136				; q: forward: where a 401 sends the client (`signin=`)
AU_SLEN		:= 144				; d: 0 none
AU_SRD		:= 148				; d: it names its own rd=
AU_SIZE		:= 152
MAX_AUTHS	:= 16384
AK_APIKEY	:= 1
AK_BASIC	:= 2
AK_JWT		:= 3
AK_MTLS		:= 4
AK_FORWARD	:= 5

; the table of keys and users, all routes': open addressing on the hash
AT_KEY		:= 0				; 32: SHA-256 of the key, or of the name
AT_HASH		:= 32				; 32: Basic: of the salt and the password
AT_SALT		:= 64				; 32: its salt
AT_SLEN		:= 96				; d
AT_AU		:= 100				; d: which auth
AT_NLEN		:= 104				; d: 0 a free slot
AT_NAME		:= 108				; 20: who
AT_SIZE		:= 128
AT_N		:= 8192
AT_MAX		:= 4096
AUTH_NAME_MAX	:= 20
AUTH_B64_MAX	:= 1024

bss
	g_au_digest:	rb 32
	g_au_dummy:	rb AT_SIZE		; what an unknown name is checked against
	g_au_dec:	rb AUTH_B64_MAX
	g_au_path:	rb 1024
end bss

; rsi = a digest (its table's key), edx = the auth: rax = the slot, 0 none.
; Keeps rbx, r12-r15.
auth_slot:
	push	r12
	push	r13
	push	r14
	mov	r12,rsi
	mov	r13d,edx
	mov	r14d,[r12]
	imul	eax,r13d,0x9E3779B1
	add	r14d,eax
.probe:
	and	r14d,AT_N - 1
	mov	eax,r14d
	shl	rax,7				; AT_SIZE
	lea	r8,[g_auth_tab+rax]
	cmp	dword [r8+AT_NLEN],0
	je	.none
	cmp	[r8+AT_AU],r13d
	jne	.next
	mov	rdi,r8
	mov	rsi,r12
	mov	edx,32
	push	r8
	call	ct_equal
	pop	r8
	test	eax,eax
	jnz	.found
.next:
	inc	r14d
	jmp	.probe
.none:
	xor	r8d,r8d
.found:
	mov	rax,r8
	pop	r14
	pop	r13
	pop	r12
	ret

; edi = the auth's index, g_hm = the request, r15 = record: CF when refused;
; otherwise who it is sits in HB_AUTHN. Keeps rbx, r12-r15.
auth_check:
	push	r12
	imul	r12,rdi,AU_SIZE
	lea	r12,[g_auths+r12]
	mov	dword [g_fa_mode],0
	cmp	dword [r12+AU_KIND],AK_FORWARD
	jne	@f
	call	fwd_check
	jmp	.out
@@:
	mov	rax,[r15+H_BUF]
	mov	dword [rax+HB_AUTHL],0
	mov	dword [rax+HB_JHLEN],0
	cmp	dword [r12+AU_KIND],AK_MTLS
	jne	@f
	call	mtls_check
	jmp	.out
@@:
	mov	rdi,[r12+AU_HDR]
	mov	esi,[r12+AU_HLEN]
	cmp	dword [g_hm_conn],0		; a CONNECT: Basic in Proxy-Authorization
	je	@f
	cmp	dword [r12+AU_KIND],AK_BASIC
	jne	@f
	lea	rdi,[str_proxy_authorization]
	mov	esi,19
@@:
	call	limit_find
	test	ecx,ecx
	jz	.refused
	cmp	dword [r12+AU_KIND],AK_JWT
	je	.jwt
	cmp	dword [r12+AU_KIND],AK_BASIC
	je	.basic
	lea	rdi,[g_au_digest]
	mov	edx,ecx
	call	sha256
	lea	rsi,[g_au_digest]
	mov	edx,[r12+AU_ID]
	call	auth_slot
	test	rax,rax
	jz	.refused
	jmp	.who
.jwt:
	call	jwt_check
	jmp	.out
.basic:
	; Basic base64(name:password)
	cmp	ecx,7
	jb	.refused
	mov	eax,[rsi]
	or	eax,0x20202020
	cmp	eax,'basi'
	jne	.refused
	movzx	eax,word [rsi+4]
	or	al,0x20
	cmp	ax,'c '
	jne	.refused
	add	rsi,6
	sub	ecx,6
	cmp	ecx,AUTH_B64_MAX * 4 / 3 - 8
	ja	.refused
	lea	rdi,[g_au_dec]
	mov	edx,ecx
	call	base64_decode
	test	rax,rax
	jle	.refused
	lea	rdi,[g_au_dec]
	mov	ecx,eax
	mov	edx,eax
	mov	al,':'
	mov	r8,rdi
	repne	scasb
	jne	.refused
	mov	r8,rdi				; past the colon
	lea	rcx,[g_au_dec]
	sub	rdi,rcx
	sub	edx,edi				; the password's length
	dec	edi				; the name's
	push	r8
	push	rdx
	mov	edx,edi
	lea	rsi,[g_au_dec]
	lea	rdi,[g_au_digest]
	call	sha256
	lea	rsi,[g_au_digest]
	mov	edx,[r12+AU_ID]
	call	auth_slot
	pop	rdx
	pop	r8
	mov	r9,rax				; its entry, or nothing to compare to:
	test	rax,rax				; an unknown name costs the same
	jnz	@f
	lea	r9,[g_au_dummy]
@@:
	cmp	dword [r9+AT_SLEN],AT_BCRYPT
	jae	.bcrypt
	; SHA-256 of the salt and the password
	push	r9
	mov	ecx,[r9+AT_SLEN]
	lea	rax,[rcx+rdx]
	cmp	rax,AUTH_B64_MAX
	ja	.too_long
	mov	r10,rdx
	mov	rsi,r8
	lea	rdi,[g_au_dec+AUTH_B64_MAX]
	sub	rsp,AUTH_B64_MAX
	mov	rdi,rsp
	lea	rsi,[r9+AT_SALT]
	rep	movsb
	mov	rsi,r8
	mov	rcx,r10
	rep	movsb
	mov	rdx,rdi
	sub	rdx,rsp
	mov	rsi,rsp
	lea	rdi,[g_au_digest]
	call	sha256
	add	rsp,AUTH_B64_MAX
	pop	r9
	mov	rdi,r9
	add	rdi,AT_HASH
	lea	rsi,[g_au_digest]
	mov	edx,32
	push	r9
	call	ct_equal
	pop	r9
	test	eax,eax
	jz	.refused
	mov	rax,r9
	lea	rcx,[g_au_dummy]
	cmp	rax,rcx
	je	.refused
	jmp	.who
.bcrypt:					; checked by okena-bcrypt (bcrypt.inc)
	call	bc_check
	cmp	eax,YS_OK
	jne	.refused
	mov	rax,r9
	jmp	.who
.too_long:
	pop	r9
.refused:
	stc
	jmp	.out
.who:
	mov	ecx,[rax+AT_NLEN]
	lea	rsi,[rax+AT_NAME]
	mov	rdx,[r15+H_BUF]
	mov	[rdx+HB_AUTHL],ecx
	lea	rdi,[rdx+HB_AUTHN]
	rep	movsb
	clc
.out:
	pop	r12
	ret

; r15 = record, rdi = a field of the request (HF_*): ZF when the route's auth
; keeps it from the backend. Keeps rbx, r12-r15, rdi.
auth_hides:
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.no
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_AUTH]
	test	eax,eax
	jz	.no
	dec	eax
	imul	rax,rax,AU_SIZE
	push	r12
	lea	r12,[g_auths+rax]
	push	rdi
	cmp	dword [r12+AU_KIND],AK_JWT
	je	.claims
	cmp	dword [r12+AU_KIND],AK_FORWARD
	jne	.one_name
.claims:
	; what the claims say: only okena says it
	push	r13
	push	r14
	mov	r13d,[r12+AU_CN]
	mov	eax,[r12+AU_CFIRST]
	imul	rax,rax,CM_SIZE
	lea	r14,[g_claims+rax]
.told:
	test	r13d,r13d
	jz	.told_none
	dec	r13d
	mov	rdi,[rsp+16]
	mov	rsi,[r14+CM_HDR]
	mov	edx,[r14+CM_HLEN]
	call	.same
	lea	r14,[r14+CM_SIZE]
	jne	.told
	pop	r14
	pop	r13
	xor	eax,eax
	jmp	.yes
.told_none:
	pop	r14
	pop	r13
	jmp	.credential
.one_name:
	mov	rsi,[r12+AU_IDENT]
	mov	edx,[r12+AU_ILEN]
	call	.same
	je	.yes
.credential:
	cmp	dword [r12+AU_FWD],0
	jne	.other
	mov	rdi,[rsp]
	mov	rsi,[r12+AU_HDR]
	mov	edx,[r12+AU_HLEN]
	call	.same
	je	.yes
.other:
	or	eax,1
.yes:
	pop	rdi
	pop	r12
	ret
.no:
	or	eax,1
	ret
; rdi = field, rsi = name, edx = its length: ZF when the same
.same:
	cmp	[rdi+HF_NLEN],edx
	jne	.differ
	mov	rdi,[rdi+HF_NAME]
	call	mem_eq_nocase
	test	eax,eax
	jnz	.equal
.differ:
	or	eax,1
	ret
.equal:
	xor	eax,eax
	ret

; rdi = where in the head for the backend: who it is. rdi advanced; keeps rbx,
; r12-r15.
auth_emit:
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.out
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_AUTH]
	test	eax,eax
	jz	.out
	dec	eax
	imul	rax,rax,AU_SIZE
	lea	r8,[g_auths+rax]
	mov	rax,[r15+H_BUF]
	cmp	dword [r8+AU_KIND],AK_JWT
	je	.rendered
	cmp	dword [r8+AU_KIND],AK_MTLS
	je	.rendered
	cmp	dword [r8+AU_KIND],AK_FORWARD
	jne	.one
.rendered:
	lea	rsi,[rax+HB_JHDR]		; rendered when it was verified
	mov	ecx,[rax+HB_JHLEN]
	rep	movsb
	ret
.one:
	mov	edx,[rax+HB_AUTHL]
	test	edx,edx
	jz	.out
	mov	rsi,[r8+AU_IDENT]
	mov	ecx,[r8+AU_ILEN]
	rep	movsb
	mov	word [rdi],': '
	add	rdi,2
	lea	rsi,[rax+HB_AUTHN]
	mov	ecx,edx
	rep	movsb
	mov	word [rdi],0x0A0D
	add	rdi,2
.out:
	ret

; r12 = the auth, r15 = record: CF when the connection has no client certificate.
; The head's field carries the whole name; `limit key=auth.user`, with room for
; AUTH_NAME_MAX, a hash of it when it does not fit: two names must not become one.
; Keeps rbx, r12-r15.
mtls_check:
	push	r13
	mov	r13,[r15+H_BUF]
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H3S
	jnz	.h3
	test	dword [rax+S_FLAGS],SF_H2S
	jz	@f
	mov	r13d,[r15+H_H2C]		; a stream: its connection's
	shl	r13,HB_SHIFT
	add	r13,[g_hbuf_base]
@@:
	lea	r13,[r13+HB_TS]
	jmp	.ts
.h3:
	mov	r13d,[r15+H_H3C]		; an HTTP/3 stream: its QUIC connection's TS
	shl	r13,HB_SHIFT
	add	r13,[g_hbuf_base]
	lea	r13,[r13+QC_TS]
.ts:
	cmp	dword [r13+TS_PEERL],0
	je	.none
	mov	rdx,[r15+H_BUF]
	lea	rdi,[rdx+HB_JHDR]
	mov	rsi,[r12+AU_IDENT]
	mov	ecx,[r12+AU_ILEN]
	rep	movsb
	mov	word [rdi],': '
	add	rdi,2
	lea	rsi,[r13+TS_PEER]
	mov	ecx,[r13+TS_PEERL]
	rep	movsb
	mov	word [rdi],0x0A0D
	add	rdi,2
	mov	rax,rdi
	lea	rcx,[rdx+HB_JHDR]
	sub	rax,rcx
	mov	[rdx+HB_JHLEN],eax
	mov	ecx,[r13+TS_PEERL]
	lea	rsi,[r13+TS_PEER]
	call	auth_name
	clc
	jmp	.out
.none:
	stc
.out:
	pop	r13
	ret

; rsi = a name, ecx = its length, rdx = the buffers: it goes in HB_AUTHN, or a hash
; of it when it does not fit. Keeps rbx, r12-r15.
auth_name:
	cmp	ecx,AUTH_NAME_MAX
	ja	.long
	mov	[rdx+HB_AUTHL],ecx
	lea	rdi,[rdx+HB_AUTHN]
	rep	movsb
	ret
.long:
	push	rdx
	lea	rdi,[g_au_digest]
	mov	edx,ecx
	call	sha256
	pop	rdx
	mov	dword [rdx+HB_AUTHL],AUTH_NAME_MAX
	lea	rdi,[rdx+HB_AUTHN]
	lea	rsi,[g_au_digest]
	mov	ecx,AUTH_NAME_MAX / 2
.hex:
	movzx	eax,byte [rsi]
	inc	rsi
	mov	r8d,eax
	shr	eax,4
	and	r8d,15
	add	eax,'0'
	cmp	eax,'9'
	jbe	@f
	add	eax,'a' - '0' - 10
@@:
	stosb
	lea	eax,[r8+'0']
	cmp	eax,'9'
	jbe	@f
	add	eax,'a' - '0' - 10
@@:
	stosb
	dec	ecx
	jnz	.hex
	ret

; refused: 401, and how to prove it. The connection stays, as for a 429.
auth_refuse:
	cmp	dword [g_fa_mode],FA_HELD
	je	.held
	cmp	dword [g_fa_mode],FR_FAIL
	jne	@f
	mov	edi,503				; who decides cannot be asked: nobody gets in
	jmp	http_error
@@:
	cmp	dword [g_fa_mode],FA_FORBID
	jne	@f
	refused REF_FORBID
	mov	edi,403				; who it is is known: not allowed this
	jmp	http_error
@@:
	refused REF_AUTH
	test	dword [r15+H_FLAGS],HX_GRPC
	jz	@f
	mov	edi,401
	jmp	http_error
.held:
	ret
@@:
	or	dword [r15+H_FLAGS],HX_SELF or HX_STARTED
	test	dword [r15+H_FLAGS],HX_NOBODY
	jnz	@f
	or	dword [r15+H_FLAGS],HX_CLOSE
@@:
	cmp	dword [r15+H_RIDLEN],0
	jne	@f
	call	rid_new
@@:
	cmp	dword [g_fa_mode],FR_DENY
	je	.denied
	cmp	dword [g_hm_conn],0		; a CONNECT: the proxy's own challenge
	jne	.proxy_auth
	mov	dword [r15+H_STATUS],401
	mov	edi,401
	mov	esi,5
	call	http_count
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	memit_x 'HTTP/1.1 401 Unauthorized',13,10,'WWW-Authenticate: '
	jmp	.challenge
.proxy_auth:
	mov	dword [r15+H_STATUS],407
	mov	edi,407
	mov	esi,5
	call	http_count
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	memit_x 'HTTP/1.1 407 Proxy Authentication Required',13,10,'Proxy-Authenticate: '
.challenge:
	mov	eax,[r15+H_ACT]
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_AUTH]
	dec	eax
	imul	rax,rax,AU_SIZE
	push	r12
	lea	r12,[g_auths+rax]
	cmp	dword [r12+AU_KIND],AK_BASIC
	je	.basic
	cmp	dword [r12+AU_KIND],AK_JWT
	jne	@f
	memit_x 'Bearer'
	jmp	.challenged
@@:
	cmp	dword [r12+AU_KIND],AK_MTLS
	jne	.key
	memit_x 'Certificate'
	jmp	.challenged
.key:
	memit_x 'ApiKey'
	jmp	.challenged
.basic:
	memit_x 'Basic realm="'
	mov	rsi,[r12+AU_REALM]
	mov	ecx,[r12+AU_RLEN]
	rep	movsb
	memit_x '", charset="UTF-8"'
.challenged:
	pop	r12
	memit_x 13,10
.tail:
	call	cors_emit
	memit_x 'Content-Length: 0',13,10,'X-Request-Id: '
	lea	rsi,[r15+H_RID]
	mov	ecx,[r15+H_RIDLEN]
	rep	movsb
	memit_x 13,10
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
; what the service answered, and what it said for the client
.denied:
	mov	rax,[r15+H_BUF]
	cmp	dword [rax+HB_FSTAT],401
	jne	.denied_as_said
	; a 401 with `signin=`: to the login page instead, with its cookies
	mov	eax,[r15+H_ACT]
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_AUTH]
	dec	eax
	imul	rax,rax,AU_SIZE
	push	r12
	lea	r12,[g_auths+rax]
	cmp	dword [r12+AU_SLEN],0
	je	.signin_none
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	memit_x 'HTTP/1.1 302 Found',13,10
	call	fwd_signin
	jc	.signin_none
	pop	r12
	mov	dword [r15+H_STATUS],302
	push	rdi
	mov	edi,302
	mov	esi,5
	call	http_count
	pop	rdi
	; the service's Set-Cookie lines (fwd_denied kept them, names in lower case)
	mov	rax,[r15+H_BUF]
	lea	rsi,[rax+HB_JHDR]
	mov	edx,[rax+HB_JHLEN]
	lea	rdx,[rsi+rdx]
.cookie_line:
	cmp	rsi,rdx
	jae	.tail
	mov	r8,rsi
@@:
	cmp	rsi,rdx
	jae	.tail
	lodsb
	cmp	al,10
	jne	@b
	cmp	byte [r8],'s'
	jne	.cookie_line
	mov	rcx,rsi
	sub	rcx,r8
	push	rsi
	mov	rsi,r8
	rep	movsb
	pop	rsi
	jmp	.cookie_line
.signin_none:
	pop	r12
	mov	rax,[r15+H_BUF]
.denied_as_said:
	mov	eax,[rax+HB_FSTAT]
	mov	[r15+H_STATUS],eax
	mov	edi,eax
	mov	esi,5
	call	http_count
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	memit_x 'HTTP/1.1 '
	mov	eax,[r15+H_STATUS]
	xor	edx,edx
	mov	ecx,100
	div	ecx
	add	al,'0'
	stosb
	mov	eax,edx
	xor	edx,edx
	mov	ecx,10
	div	ecx
	add	al,'0'
	stosb
	lea	eax,[rdx+'0']
	stosb
	memit_x ' Refused',13,10
	mov	rax,[r15+H_BUF]
	lea	rsi,[rax+HB_JHDR]
	mov	ecx,[rax+HB_JHLEN]
	rep	movsb
	jmp	.tail

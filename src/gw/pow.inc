; `challenge [difficulty=N] [ttl=T]` on a route (or a `match` block of it: by
; ASN, country, JA4, a missing header...): a proof of work before the route
; does anything, as Anubis and the "under attack" modes of CDNs, against
; scrapers and bots that do not run a browser or would pay for each page.
;
; A client without a pass gets a 403 page and a seed cookie (okena_pow_seed,
; five minutes). The page's script finds a nonce for which SHA-256 of
; "SEED.NONCE" starts with N zero bits (16 by default: about 65 000 hashes,
; a fraction of a second; each bit more doubles it), asks the same URL with
; __okena_pow=SEED.NONCE, gets a 204 with the pass (okena_pow, ttl=, an hour
; by default) and loads the page again. Seeds and passes are an expiry and a
; MAC (HMAC-SHA256 under a key the supervisor draws at start, so every worker
; and every reload knows them) of it and the client's address, so a pass is
; good only from where it was earned and only on this instance. Requests that
; carry a valid pass cost one HMAC; nothing is kept per client.

PW_DIFF		:= 0				; d: bits
PW_TTL		:= 4				; d: a pass's seconds
PW_PAGE		:= 8				; d: its page's action (g_acts) offset
PW_PASS		:= 12				; d: its 204's
PW_SIZE		:= 16
MAX_POW		:= 4096
RA_POW		:= 280				; d: the route's challenge + 1, 0 none
assert RA_POW + 4 <= RA_SIZE
POW_SEED_TTL	:= 300

bss
	align 8
	g_pow:		rb PW_SIZE * MAX_POW
	g_plan_pow	dd ?
	g_pow_key	rb 32			; the MACs' key (pow_key_init, the supervisor)
	g_pow_hdrl	dd ?			; a Set-Cookie line for the answer being written
	g_pow_hdr	rb 256
	g_pow_msg	rb 64
	g_pow_mac	rb 32
	g_pow_dig	rb 32
	g_pow_tok	rb 64
end bss

cstring str_pow_type, 'text/html; charset=utf-8'
cstring pow_n_pass, 'okena_pow'
cstring pow_n_seed, 'okena_pow_seed'
cstring pow_n_arg, '__okena_pow'

; the page, its difficulty between the two halves
rodata
pow_page1:
	db '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
	db '<meta name="robots" content="noindex"><title>One moment</title><style>body{font:16px/1.5 system-ui,sans-serif;margin:0;'
	db 'min-height:100vh;display:grid;place-items:center;background:#fafafa;color:#222}@media(prefers-color-scheme:dark){body{'
	db 'background:#161616;color:#ddd}}main{max-width:32rem;padding:1rem;text-align:center}</style></head><body><main>'
	db '<p id="t">Checking that you are a browser before going on&hellip;</p><noscript><p>This page needs JavaScript.</p></noscript>'
	db '</main><script>(()=>{const D='
pow_page1.len = $ - pow_page1
pow_page2:
	db ',t=document.getElementById("t"),m=document.cookie.match(/(?:^|; )okena_pow_seed=([^;]+)/);'
	db 'if(!m){t.textContent="Cookies are needed to go on.";return}const s=m[1],P=Math.pow,M=P(2,32),K=[],I=[],C={};'
	db 'for(let c=2,n=0;n<64;c++){if(!C[c]){for(let i=0;i<313;i+=c)C[i]=c;I[n]=P(c,.5)*M|0;K[n++]=P(c,1/3)*M|0}}'
	db 'const r=(v,a)=>v>>>a|v<<32-a;function H(x){const L=x.length*8,w=[];x+="\x80";while(x.length%64-56)x+="\x00";'
	db 'for(let i=0;i<x.length;i++)w[i>>2]|=x.charCodeAt(i)<<(3-i)%4*8;w.push(L/M|0,L|0);'
	db 'let h=I.slice(0,8);for(let j=0;j<w.length;j+=16){const v=w.slice(j,j+16),o=h;h=h.slice(0,8);for(let i=0;i<64;i++){'
	db 'const a=h[0],e=h[4],q=v[i-15],u=v[i-2],t1=h[7]+(r(e,6)^r(e,11)^r(e,25))+(e&h[5]^~e&h[6])+K[i]+(v[i]=i<16?v[i]|0:'
	db '(v[i-16]+(r(q,7)^r(q,18)^q>>>3)+v[i-7]+(r(u,17)^r(u,19)^u>>>10))|0),t2=(r(a,2)^r(a,13)^r(a,22))+(a&h[1]^a&h[2]^h[1]&h[2]);'
	db 'h=[t1+t2|0].concat(h);h[4]=h[4]+t1|0}for(let i=0;i<8;i++)h[i]=h[i]+o[i]|0}return h}'
	db 'let n=0;function step(){const t0=Date.now();while(Date.now()-t0<50){const h=H(s+"."+n);let z=Math.clz32(h[0]);'
	db 'if(z==32)z+=Math.clz32(h[1]);if(z>=D){const u=new URL(location.href);u.searchParams.set("__okena_pow",s+"."+n);'
	db 'fetch(u,{credentials:"same-origin",cache:"no-store"}).then(x=>{if(x.status==204)location.reload();'
	db 'else t.textContent="It did not work ("+x.status+"): load the page again."});return}n++}setTimeout(step,0)}step()})()'
	db '</script></body></html>'
pow_page2.len = $ - pow_page2
end rodata

; the supervisor, at start: the key (the workers it forks have it)
pow_key_init:
	lea	rdi,[g_pow_key]
	mov	esi,32
	xor	edx,edx
	mov	eax,SYS_getrandom_
	syscall
	ret

; ---------------------------------------------------------------- the plan

; r13 = the route's action, rbx = its challenge node: an entry, and its two
; answers made as actions of their own (a `respond` each)
pow_compile:
	push	r12
	push	r14
	mov	eax,[g_plan_pow]
	cmp	eax,MAX_POW
	jae	plan_bad_pow
	inc	dword [g_plan_pow]
	lea	ecx,[rax+1]
	mov	[r13+RA_POW],ecx
	imul	r12,rax,PW_SIZE
	lea	r12,[g_pow+r12]
	mov	dword [r12+PW_DIFF],16
	mov	dword [r12+PW_TTL],3600
	mov	rdi,rbx
	cstring .k_diff, 'difficulty',0
	lea	rsi,[.k_diff]
	call	node_option
	test	rax,rax
	jz	@f
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	call	parse_decimal
	jc	plan_bad_pow
	test	rax,rax
	jz	plan_bad_pow
	cmp	rax,28
	ja	plan_bad_pow
	mov	[r12+PW_DIFF],eax
@@:
	mov	rdi,rbx
	cstring .k_ttl, 'ttl',0
	lea	rsi,[.k_ttl]
	call	node_option
	test	rax,rax
	jz	@f
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	call	parse_duration
	jc	plan_bad_pow
	xor	edx,edx
	mov	ecx,1000000
	div	rcx				; µs -> s
	cmp	rax,60
	jb	plan_bad_pow
	cmp	rax,30*86400
	ja	plan_bad_pow
	mov	[r12+PW_TTL],eax
@@:
	; the page: its difficulty written in
	lea	rdi,[g_ar_text]
	mov	esi,pow_page1.len + pow_page2.len + 8
	call	arena_alloc
	mov	r14,rax
	mov	rdi,rax
	lea	rsi,[pow_page1]
	mov	ecx,pow_page1.len
	rep	movsb
	mov	eax,[r12+PW_DIFF]
	call	fmt_u64
	lea	rsi,[pow_page2]
	mov	ecx,pow_page2.len
	rep	movsb
	sub	rdi,r14
	push	rdi
	mov	ecx,403
	call	pow_act
	mov	[rax+RA_RBODY],r14
	pop	rdi
	mov	[rax+RA_RBLEN],edi
	lea	rcx,[str_pow_type]
	mov	[rax+RA_RTYPE],rcx
	mov	dword [rax+RA_RTLEN],24
	sub	rax,g_acts
	mov	[r12+PW_PAGE],eax
	mov	ecx,204
	call	pow_act
	sub	rax,g_acts
	mov	[r12+PW_PASS],eax
	pop	r14
	pop	r12
	ret

; ecx = a status: rax = a new action, zeroed, that answers it (`respond`)
pow_act:
	mov	eax,[g_plan_acts]
	too_many	eax,MAX_ACTS,str_tm_max_acts
	inc	dword [g_plan_acts]
	imul	rax,rax,RA_SIZE
	lea	rax,[g_acts+rax]
	push	rax
	push	rcx
	mov	rdi,rax
	mov	ecx,RA_SIZE
	xor	eax,eax
	rep	stosb
	pop	rcx
	pop	rax
	mov	[rax+RA_CODE],ecx
	ret

plan_bad_pow:
	call	log_begin
	out_lit 'challenge: difficulty= is 1 to 28 (bits), ttl= from 1m to 30d; at most 4096 routes have one'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

; ---------------------------------------------------------------- requests

; ebx = session, r15 = record, g_hm = the request, rdx = its action's offset
; (RA_POW set): CF and rdx = the answer's action (its page, or the 204 that
; hands a pass over) when the client has not shown its work; else it goes on.
; Keeps rcx, and rdx when it goes on.
pow_check:
	push	rcx
	push	rdx
	push	r12
	push	r13
	push	r14
	mov	eax,[g_acts+rdx+RA_POW]
	dec	eax
	imul	r12,rax,PW_SIZE
	lea	r12,[g_pow+r12]
	call	http_client_resolve
	mov	dword [g_pow_hdrl],0
	call	pow_now
	mov	r14,rax				; seconds
	; a pass?
	lea	rdi,[pow_n_pass]
	mov	esi,9
	call	pow_cookie
	test	ecx,ecx
	jz	.no_pass
	mov	r13b,'p'
	call	pow_token_ok
	jnc	.through
.no_pass:
	; the work, shown? __okena_pow=SEED.NONCE
	call	pow_arg
	test	ecx,ecx
	jz	.page
	; SEED is EXPIRY.MAC (up to its second dot), NONCE what follows
	xor	edx,edx
	xor	r8d,r8d				; dots
@@:
	cmp	edx,ecx
	jae	.page
	cmp	byte [rsi+rdx],'.'
	jne	.ch
	inc	r8d
	cmp	r8d,2
	je	@f
.ch:
	inc	edx
	jmp	@b
@@:
	push	rsi
	push	rcx
	push	rdx
	mov	ecx,edx
	mov	r13b,'s'
	call	pow_token_ok			; the seed: ours, current, for this client
	pop	rdx
	pop	rcx
	pop	rsi
	jc	.page
	cmp	ecx,55				; (sha256's one block)
	ja	.page
	lea	rdi,[g_pow_dig]			; and the work: SHA-256("SEED.NONCE")
	mov	edx,ecx
	call	sha256
	call	pow_zeros
	cmp	eax,[r12+PW_DIFF]
	jb	.page
	; done: a pass, with the 204
	lea	rdi,[g_pow_hdr]
	memit_x 'Set-Cookie: okena_pow='
	mov	eax,[r12+PW_TTL]
	lea	rax,[r14+rax]
	mov	r13b,'p'
	call	pow_token
	memit_x '; Path=/; Max-Age='
	mov	eax,[r12+PW_TTL]
	call	fmt_u64
	memit_x '; HttpOnly'			; (the seed: the page's script reads it)
	call	.attrs
	mov	eax,[r12+PW_PASS]
	jmp	.answer
.page:
	refused REF_POW
	lea	rdi,[g_pow_hdr]
	memit_x 'Set-Cookie: okena_pow_seed='
	lea	rax,[r14+POW_SEED_TTL]
	mov	r13b,'s'
	call	pow_token
	memit_x '; Path=/; Max-Age=300'
	call	.attrs
	mov	eax,[r12+PW_PAGE]
.answer:
	lea	rcx,[g_pow_hdr]
	sub	rdi,rcx
	mov	[g_pow_hdrl],edi
	mov	edx,eax
	pop	r14
	pop	r13
	pop	r12
	add	rsp,8				; (rdx: the answer's)
	pop	rcx
	stc
	ret
.through:
	pop	r14
	pop	r13
	pop	r12
	pop	rdx
	pop	rcx
	clc
	ret
; rdi = out: the cookie's attributes, to its CRLF
.attrs:
	memit_x '; SameSite=Lax'
	call	http_tls_cred			; (over TLS: Secure)
	test	rax,rax
	jz	@f
	memit_x '; Secure'
@@:
	memit_x 13,10,'Cache-Control: no-store',13,10
	ret

; rax = seconds: the wall clock now
pow_now:
	push	rdi
	call	wall_ns
	pop	rdi
	xor	edx,edx
	mov	ecx,1000000000
	div	rcx
	ret

; rdi/esi = a cookie's name: rsi/ecx = its value in the request, ecx 0 none
pow_cookie:
	push	rdi
	push	rsi
	lea	rdi,[limit_key.cookie_name]
	mov	esi,6
	call	limit_find
	pop	rax				; (the name's length)
	pop	rdi
	test	ecx,ecx
	jz	.out
	lea	rdx,[rsi+rcx]
	mov	ecx,eax
	mov	r8b,';'
	call	limit_field
.out:
	ret

; rsi/ecx = __okena_pow's value, ecx 0 none
pow_arg:
	mov	rsi,[g_hm+HM_TARGET]
	mov	ecx,[g_hm+HM_TLEN]
@@:
	test	ecx,ecx
	jz	.out
	dec	ecx
	lodsb
	cmp	al,'?'
	jne	@b
	lea	rdx,[rsi+rcx]
	lea	rdi,[pow_n_arg]
	mov	ecx,11
	mov	r8b,'&'
	call	limit_field
.out:
	ret

; rax = an expiry (seconds), r13b = 's' (a seed) or 'p' (a pass), r15 =
; record: the MAC of it and the client's address into g_pow_mac
pow_mac:
	push	rdi
	lea	rdi,[g_pow_msg]
	mov	[rdi],r13b
	mov	[rdi+1],rax
	mov	eax,[r15+H_CKIND]
	mov	[rdi+9],al
	mov	rax,[r15+H_CLIENT]
	mov	[rdi+10],rax
	mov	rax,[r15+H_CLIENT+8]
	mov	[rdi+18],rax
	lea	rdi,[g_pow_mac]
	lea	rsi,[g_pow_key]
	mov	edx,32
	lea	rcx,[g_pow_msg]
	mov	r8d,26
	call	hmac_sha256
	pop	rdi
	ret

; rdi = out, rax = an expiry, r13b = its kind: EXPIRY.MAC (decimal, 32 hex
; of the MAC's first half). rdi past it.
pow_token:
	push	rax
	call	pow_mac
	pop	rax
	call	fmt_u64
	mov	byte [rdi],'.'
	inc	rdi
	xor	ecx,ecx
@@:
	movzx	eax,byte [g_pow_mac+rcx]
	mov	edx,eax
	shr	eax,4
	and	edx,15
	movzx	eax,byte [.hex+rax]
	movzx	edx,byte [.hex+rdx]
	mov	[rdi],al
	mov	[rdi+1],dl
	add	rdi,2
	inc	ecx
	cmp	ecx,16
	jb	@b
	ret
.hex	db '0123456789abcdef'

; rsi/ecx = a token, r13b = its kind, r14 = now: CF unless it is one of ours,
; not expired, for this client
pow_token_ok:
	cmp	ecx,64
	ja	.no
	xor	eax,eax				; EXPIRY
	xor	edx,edx
@@:
	cmp	edx,ecx
	jae	.no
	movzx	r8d,byte [rsi+rdx]
	cmp	r8b,'.'
	je	@f
	sub	r8d,'0'
	cmp	r8d,9
	ja	.no
	imul	rax,rax,10
	add	rax,r8
	inc	edx
	cmp	edx,12
	ja	.no
	jmp	@b
@@:
	cmp	rax,r14
	jbe	.no				; expired
	mov	r8d,ecx
	sub	r8d,edx
	cmp	r8d,33				; ".": then 32 hex
	jne	.no
	push	rsi
	push	rdx
	lea	rdi,[g_pow_tok]			; what it should be
	call	pow_token
	pop	rdx
	pop	rsi
	; compare the MACs' hex (the expiry is what made it)
	lea	rdi,[g_pow_tok]
@@:
	cmp	byte [rdi],'.'
	je	@f
	inc	rdi
	jmp	@b
@@:
	inc	rdi
	lea	rsi,[rsi+rdx+1]
	mov	edx,32
	call	ct_equal
	test	eax,eax
	jz	.no
	clc
	ret
.no:
	stc
	ret

; g_pow_dig: eax = its leading zero bits
pow_zeros:
	xor	eax,eax
	xor	ecx,ecx
.byte:
	movzx	edx,byte [g_pow_dig+rcx]
	test	edx,edx
	jnz	.bits
	add	eax,8
	inc	ecx
	cmp	ecx,32
	jb	.byte
	ret
.bits:
	shl	edx,24
	bsr	edx,edx
	neg	edx
	lea	eax,[rax+rdx+31]
	ret

; rdi = the head being written (okena's own answer): the Set-Cookie line
; pow_check made, if any. Keeps all but rax, rcx, rsi.
pow_emit:
	mov	ecx,[g_pow_hdrl]
	test	ecx,ecx
	jz	.out
	lea	rsi,[g_pow_hdr]
	rep	movsb
	mov	dword [g_pow_hdrl],0
.out:
	ret

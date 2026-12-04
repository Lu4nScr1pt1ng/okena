; `cache` conditions: what more goes in the key, and when the cache is gone
; around, as nginx's proxy_cache_key, proxy_cache_bypass and proxy_no_cache:
;
;   cache 10m key=cookie:lang,header:x-tenant bypass=cookie:preview,query:nocache no_store=header:x-debug
;
; key= puts those values in the key (beside vary=, up to 4). bypass= sends a
; request that has one of them (there, not empty) to the backend without
; looking, and keeps its answer for the others; no_store= neither looks nor
; keeps (Cache-Status says bypass). Each is cookie:NAME, header:NAME or
; query:NAME, 4 at most. A Cookie still keeps a request away from a cache
; that is not shared=on: bypass=cookie: is for those that are.

CQ_KIND		:= 0				; d: CQK_*
CQ_LEN		:= 4				; d
CQ_NAME		:= 8				; q
CQ_SIZE		:= 16
CQ_MAX		:= 4
CQK_HEADER	:= 1
CQK_COOKIE	:= 2
CQK_QUERY	:= 3

; rbx = a `cache` node, r13 = its CA record: key=, bypass=, no_store=
cache_cond_compile:
	lea	rsi,[.k_key]
	lea	r8,[r13+CA_K]
	lea	r9,[r13+CA_KN]
	call	.list
	lea	rsi,[.k_bypass]
	lea	r8,[r13+CA_B]
	lea	r9,[r13+CA_BN]
	call	.list
	lea	rsi,[.k_nostore]
	lea	r8,[r13+CA_NS]
	lea	r9,[r13+CA_NN]
	jmp	.list
; rsi = the option, r8 = its entries, r9 = their count's place
.list:
	push	r12
	push	r14
	push	r15
	push	r8
	push	r9
	mov	rdi,rbx
	call	node_option
	pop	r9
	pop	r8
	test	rax,rax
	jz	.l_out
	mov	r12,[rax+A_VAL]
	mov	r14d,[rax+A_VLEN]
.item:
	test	r14d,r14d
	jz	.l_out
	xor	ecx,ecx				; up to a comma
@@:
	cmp	ecx,r14d
	jae	@f
	cmp	byte [r12+rcx],','
	je	@f
	inc	ecx
	jmp	@b
@@:
	mov	eax,[r9]
	cmp	eax,CQ_MAX
	jae	plan_bad_ccond
	inc	dword [r9]
	shl	eax,4
	lea	r15,[r8+rax]
	; kind:name
	xor	edx,edx
@@:
	cmp	edx,ecx
	jae	plan_bad_ccond
	cmp	byte [r12+rdx],':'
	je	@f
	inc	edx
	jmp	@b
@@:
	lea	rax,[r12+rdx+1]
	mov	[r15+CQ_NAME],rax
	mov	eax,ecx
	sub	eax,edx
	dec	eax
	jz	plan_bad_ccond
	mov	[r15+CQ_LEN],eax
	mov	eax,CQK_HEADER
	cmp	edx,6
	jne	.not6
	cmp	dword [r12],'head'
	jne	@f
	cmp	word [r12+4],'er'
	je	.kind
@@:
	mov	eax,CQK_COOKIE
	cmp	dword [r12],'cook'
	jne	plan_bad_ccond
	cmp	word [r12+4],'ie'
	je	.kind
	jmp	plan_bad_ccond
.not6:
	mov	eax,CQK_QUERY
	cmp	edx,5
	jne	plan_bad_ccond
	cmp	dword [r12],'quer'
	jne	plan_bad_ccond
	cmp	byte [r12+4],'y'
	jne	plan_bad_ccond
.kind:
	mov	[r15+CQ_KIND],eax
	add	r12,rcx
	sub	r14d,ecx
	jz	.l_out
	inc	r12
	dec	r14d
	jz	plan_bad_ccond
	jmp	.item
.l_out:
	pop	r15
	pop	r14
	pop	r12
	ret
cstring .k_key, 'key',0
cstring .k_bypass, 'bypass',0
cstring .k_nostore, 'no_store',0

plan_bad_ccond:
	call	log_begin
	out_lit 'cache key=, bypass= and no_store= take up to 4 of cookie:NAME, header:NAME, query:NAME, comma-separated'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

; r9 = an entry, g_hm = the request: rsi/ecx = its value, ecx = 0 none. Keeps
; rbx, r9, r12-r15.
cc_value:
	mov	eax,[r9+CQ_KIND]
	cmp	eax,CQK_HEADER
	je	.header
	cmp	eax,CQK_COOKIE
	je	.cookie
	; query: the target's parameters
	mov	rsi,[g_hm+HM_TARGET]
	mov	ecx,[g_hm+HM_TLEN]
	mov	edx,[g_hm+HM_PLEN]
	sub	ecx,edx
	jbe	.none
	add	rsi,rdx
	inc	rsi
	dec	ecx
	lea	rdx,[rsi+rcx]
	mov	rdi,[r9+CQ_NAME]
	mov	ecx,[r9+CQ_LEN]
	mov	r8b,'&'
	jmp	limit_field
.header:
	mov	rdi,[r9+CQ_NAME]
	mov	esi,[r9+CQ_LEN]
	jmp	limit_find
.cookie:
	lea	rdi,[limit_key.cookie_name]
	mov	esi,6
	call	limit_find
	test	ecx,ecx
	jz	.none
	lea	rdx,[rsi+rcx]
	mov	rdi,[r9+CQ_NAME]
	mov	ecx,[r9+CQ_LEN]
	mov	r8b,';'
	jmp	limit_field
.none:
	xor	ecx,ecx
	ret

; r9 = entries, edx = how many: CF when the request has one of them, not
; empty. Keeps rbx, r12-r15.
cc_any:
	test	edx,edx
	jz	.no
	push	r9
	push	rdx
	call	cc_value
	pop	rdx
	pop	r9
	test	ecx,ecx
	jnz	.yes
	add	r9,CQ_SIZE
	dec	edx
	jmp	cc_any
.yes:
	stc
	ret
.no:
	clc
	ret

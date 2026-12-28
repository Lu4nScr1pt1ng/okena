; Configuration checker: structure against the schema, values against
; their types, then the rules that span directives (pools that exist,
; addresses used once, listeners that send traffic somewhere).

bss
	g_chk_listeners	dd ?
	g_chk_pools	dd ?
	g_chk_servers	dd ?
	g_chk_addr:	rb AD_SIZE
	g_chk_addr2:	rb AD_SIZE
end bss

; Walk the whole tree.
cfg_check:
	call	policies_expand
	mov	rdi,[g_cfg_root]
	mov	esi,CTX_TOP
	call	check_children
	cmp	dword [g_cfg_errors],0
	jne	.done
	call	check_semantics
.done:
	ret

; rdi = parent node, esi = context of its block.
check_children:
	push	rbx
	push	r12
	mov	r12d,esi
	mov	rbx,[rdi+N_CHILD]
.next:
	test	rbx,rbx
	jz	.done
	mov	rdi,rbx
	mov	esi,r12d
	call	check_directive
	mov	rbx,[rbx+N_NEXT]
	jmp	.next
.done:
	pop	r12
	pop	rbx
	ret

; rdi = node, esi = context.
check_directive:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r12,rdi
	mov	r13d,esi
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	ecx,r13d
	mov	edx,1
	shl	edx,cl
	call	dir_lookup
	test	rax,rax
	jz	.unknown
	mov	rbx,rax
	mov	[r12+N_DEF],rbx
	test	dword [rbx+D_FLAGS],F_UNIQUE
	jz	@f
	mov	rdi,r12
	call	check_unique
@@:
	; `tcp :5432 to 10.0.0.1:5432` on the command line: no braces needed
	cmp	dword [g_cfg_inline],0
	je	.block
	cmp	dword [r12+N_BLOCK],0
	jne	.block
	cmp	dword [rbx+D_CHILD],0
	je	.block
	mov	rdi,r12
	call	inline_split
.block:
	mov	rdi,r12
	mov	rsi,rbx
	call	check_args
	cmp	dword [r12+N_BLOCK],0
	je	.no_block
	mov	esi,[rbx+D_CHILD]
	test	esi,esi
	jz	.keys_block
	mov	rdi,r12
	call	check_children
	jmp	.args
.keys_block:
	test	dword [rbx+D_FLAGS],F_KEYS_BLOCK
	jz	.no_block_allowed
	mov	rdi,r12
	call	check_keys_block
	jmp	.args
.no_block_allowed:
	mov	rdi,[r12+N_BRACE]
	mov	esi,1
	mov	edx,[r12+N_BLINE]
	call	cfg_error
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	out_lit ' does not take a block'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.args
.no_block:
	test	dword [rbx+D_FLAGS],F_BLOCK_REQ
	jz	.args
	cmp	dword [r12+N_BLOCK],0
	jne	.args
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	edx,[r12+N_LINE]
	call	cfg_error
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	out_lit ' needs a block'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: write its settings between `{` and `}`'
	call	cfg_note_end
	call	cfg_error_limit
.args:
	jmp	.out
.unknown:
	mov	rdi,r12
	mov	esi,r13d
	call	report_unknown
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = node whose entry is F_UNIQUE. Reports when an earlier sibling has
; the same entry.
check_unique:
	push	rbx
	push	r12
	mov	r12,rdi
	mov	rax,[r12+N_PARENT]
	mov	rbx,[rax+N_CHILD]
.next:
	cmp	rbx,r12
	je	.done
	mov	rax,[rbx+N_DEF]
	cmp	rax,[r12+N_DEF]
	je	.dup
	mov	rbx,[rbx+N_NEXT]
	jmp	.next
.dup:
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	edx,[r12+N_LINE]
	call	cfg_error
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	out_lit ' is set twice in the same block'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'note: first set on line '
	mov	eax,[rbx+N_LINE]
	call	out_u64
	call	cfg_note_end
	call	cfg_error_limit
.done:
	pop	r12
	pop	rbx
	ret

; Command-line form: the first argument that names a directive of the
; block starts a nested directive with the rest of the arguments.
; rdi = node (no block, its entry has a child context).
inline_split:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r12,rdi
	mov	rax,[r12+N_DEF]
	mov	ecx,[rax+D_CHILD]
	mov	r13d,1
	shl	r13d,cl
	xor	r14d,r14d			; index
.scan:
	cmp	r14d,[r12+N_ARGC]
	jae	.done
	imul	rbx,r14,A_SIZE
	add	rbx,[r12+N_ARGS]
	cmp	dword [rbx+A_KIND],ARG_WORD
	jne	.skip
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	mov	edx,r13d
	call	dir_lookup
	test	rax,rax
	jnz	.split
.skip:
	inc	r14d
	jmp	.scan
.split:
	lea	rdi,[g_ar_nodes]
	mov	esi,N_SIZE
	call	arena_alloc
	mov	rcx,[rbx+A_VAL]
	mov	[rax+N_NAME],rcx
	mov	ecx,[rbx+A_VLEN]
	mov	[rax+N_NLEN],ecx
	mov	ecx,[rbx+A_LINE]
	mov	[rax+N_LINE],ecx
	mov	[rax+N_PARENT],r12
	lea	rcx,[rbx+A_SIZE]
	mov	[rax+N_ARGS],rcx
	mov	ecx,[r12+N_ARGC]
	sub	ecx,r14d
	dec	ecx
	mov	[rax+N_ARGC],ecx
	mov	[r12+N_ARGC],r14d
	mov	[r12+N_CHILD],rax
	mov	dword [r12+N_BLOCK],1
.done:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; Unknown in this context. rdi = node, esi = context.
report_unknown:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	mov	r13d,esi
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	edx,[r12+N_LINE]
	call	cfg_error
	; exists elsewhere?
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	edx,-1
	call	dir_lookup
	test	rax,rax
	jnz	.misplaced
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	lea	rdx,[future_names]
	call	list_index
	test	rax,rax
	jns	.future
	out_lit 'unknown directive '
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	call	cfg_diag_end
	; HTTPS is a layer, not a listener
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	cstring str_https, 'https',0
	lea	rdx,[str_https]
	call	mem_eq_cstr
	test	eax,eax
	jz	@f
	call	cfg_note
	out_lit 'help: HTTPS is `http` with a TLS layer: `http :443 { tls { cert auto } ... }`'
	call	cfg_note_end
	jmp	.out
@@:
	; suggest among the directives of this context
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	call	suggest_begin
	lea	rbx,[dir_table]
.offer:
	lea	rax,[dir_table_end]
	cmp	rbx,rax
	jae	.offered
	mov	ecx,r13d
	mov	eax,1
	shl	eax,cl
	test	[rbx+D_CTX],eax
	jz	@f
	lea	rdx,[rbx+D_NAME]
	call	suggest_offer
@@:
	add	rbx,D_SIZE
	jmp	.offer
.offered:
	call	suggest_note
	jmp	.out
.misplaced:
	mov	rbx,rax
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	out_lit ' is not allowed in '
	mov	ecx,r13d
	dec	ecx
	lea	rdx,[ctx_names]
	call	list_item
	call	out_str
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: '
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	out_lit ' belongs in '
	bsf	ecx,[rbx+D_CTX]
	dec	ecx
	lea	rdx,[ctx_names]
	call	list_item
	call	out_str
	call	cfg_note_end
	jmp	.out
.future:
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	out_lit ' is not supported by this version of okena yet'
	call	cfg_diag_end
.out:
	call	cfg_error_limit
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = arg. rdi/esi = what a caret should point at for its value.
arg_value_span:
	mov	rax,[rdi+A_VAL]
	cmp	rax,[g_cfg_src]
	jb	.raw
	cmp	rax,[g_cfg_end]
	ja	.raw
	mov	esi,[rdi+A_VLEN]
	mov	rdi,rax
	test	esi,esi
	jnz	@f
	mov	esi,1
@@:
	ret
.raw:
	mov	esi,[rdi+A_RAWLEN]
	mov	rdi,[rdi+A_RAW]
	ret

; Positional arguments and options. rdi = node, rsi = entry.
check_args:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12,rdi
	mov	r13,rsi
	cmp	qword [r13+D_TYPE1],T_TARGET
	jne	.generic
	mov	rdi,r12
	call	check_target
	jmp	.out
.generic:
	xor	r14d,r14d			; index
	xor	r15d,r15d			; positional count
.next:
	cmp	r14d,[r12+N_ARGC]
	jae	.count
	imul	rbx,r14,A_SIZE
	add	rbx,[r12+N_ARGS]
	cmp	dword [rbx+A_KIND],ARG_KV
	je	.option
	; positional
	movzx	eax,word [r13+D_MAXP]
	cmp	r15d,eax
	jae	.extra
	mov	rsi,[r13+D_TYPE1]
	test	r15d,r15d
	jz	@f
	mov	rsi,[r13+D_TYPEN]
@@:
	mov	rdi,rbx
	call	check_value
	inc	r15d
	jmp	.advance
.extra:
	inc	r15d
	mov	rdi,[rbx+A_RAW]
	mov	esi,[rbx+A_RAWLEN]
	mov	edx,[rbx+A_LINE]
	call	cfg_error
	out_lit 'unexpected argument for '
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	call	cfg_diag_end
	call	usage_note
	call	cfg_error_limit
	jmp	.advance
.option:
	mov	rdi,rbx
	mov	rsi,r12
	mov	rdx,[r13+D_KEYS]
	call	check_option
.advance:
	inc	r14d
	jmp	.next
.count:
	movzx	eax,word [r13+D_MINP]
	cmp	r15d,eax
	jae	.out
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	edx,[r12+N_LINE]
	call	cfg_error
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	out_lit ' needs '
	movzx	eax,word [r13+D_MINP]
	cmp	eax,1
	jne	@f
	out_lit 'a value'
	jmp	.counted
@@:
	call	out_u64
	out_lit ' values'
.counted:
	call	cfg_diag_end
	mov	rbx,r13
	call	usage_note
	call	cfg_error_limit
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; "= help: expected ..." for the type of the entry in r13 (first arg).
usage_note:
	mov	rdi,[r13+D_TYPE1]
	jmp	type_help

; rdi = arg (ARG_KV), rsi = node, rdx = options table.
check_option:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	rbx,rdi
	mov	r12,rsi
	mov	r13,rdx
	mov	rax,[r12+N_DEF]
	test	dword [rax+D_FLAGS],F_FREE_KEYS
	jnz	.out
	test	r13,r13
	jz	.none
	mov	rdi,[rbx+A_KEY]
	mov	esi,[rbx+A_KLEN]
	mov	rdx,r13
	call	key_lookup
	test	rax,rax
	jz	.unknown
	mov	r14,rax
	; the same key twice?
	mov	rdi,r12
	mov	rsi,rbx
	call	option_repeated
	cmp	qword [r14+K_TYPE],T_FUTURE
	je	.future
	mov	rdi,rbx
	mov	rsi,[r14+K_TYPE]
	call	check_value
	jmp	.out
.future:
	mov	rdi,[rbx+A_KEY]
	mov	esi,[rbx+A_KLEN]
	mov	edx,[rbx+A_LINE]
	call	cfg_error
	out_lit 'option '
	mov	rsi,[rbx+A_KEY]
	mov	edx,[rbx+A_KLEN]
	call	cfg_quote
	out_lit ' is not supported by this version of okena yet'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out
.none:
	mov	rdi,[rbx+A_RAW]
	mov	esi,[rbx+A_RAWLEN]
	mov	edx,[rbx+A_LINE]
	call	cfg_error
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	out_lit ' takes no options'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out
.unknown:
	mov	rdi,[rbx+A_KEY]
	mov	esi,[rbx+A_KLEN]
	mov	edx,[rbx+A_LINE]
	call	cfg_error
	out_lit 'unknown option '
	mov	rsi,[rbx+A_KEY]
	mov	edx,[rbx+A_KLEN]
	call	cfg_quote
	out_lit ' for '
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	call	cfg_diag_end
	mov	rdi,[rbx+A_KEY]
	mov	esi,[rbx+A_KLEN]
	call	suggest_begin
	mov	r14,r13
.offer:
	cmp	byte [r14+K_NAME],0
	je	.offered
	lea	rdx,[r14+K_NAME]
	call	suggest_offer
	add	r14,K_SIZE
	jmp	.offer
.offered:
	cmp	qword [g_sug_ptr],0
	jne	.suggest
	call	cfg_note
	out_lit 'help: the options are'
	mov	r14,r13
@@:
	cmp	byte [r14+K_NAME],0
	je	@f
	out_lit ' '
	lea	rsi,[r14+K_NAME]
	call	out_cstr
	add	r14,K_SIZE
	jmp	@b
@@:
	call	cfg_note_end
	jmp	.limit
.suggest:
	call	suggest_note
.limit:
	call	cfg_error_limit
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = node, rsi = an ARG_KV of it. Reports when an earlier argument or a
; block entry has the same key.
option_repeated:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	mov	r13,rsi
	mov	rbx,[r12+N_ARGS]
.next:
	cmp	rbx,r13
	jae	.done
	cmp	dword [rbx+A_KIND],ARG_KV
	jne	.skip
	mov	eax,[rbx+A_KLEN]
	cmp	eax,[r13+A_KLEN]
	jne	.skip
	mov	rdi,[rbx+A_KEY]
	mov	rsi,[r13+A_KEY]
	mov	edx,eax
	call	mem_eq
	test	eax,eax
	jnz	.dup
.skip:
	add	rbx,A_SIZE
	jmp	.next
.dup:
	mov	rdi,[r13+A_KEY]
	mov	esi,[r13+A_KLEN]
	mov	edx,[r13+A_LINE]
	call	cfg_error
	out_lit 'option '
	mov	rsi,[r13+A_KEY]
	mov	edx,[r13+A_KLEN]
	call	cfg_quote
	out_lit ' is given twice'
	call	cfg_diag_end
	call	cfg_error_limit
.done:
	pop	r13
	pop	r12
	pop	rbx
	ret

; Block form of options: each nested directive is "key value".
; rdi = node.
check_keys_block:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r12,rdi
	mov	rax,[r12+N_DEF]
	mov	r13,[rax+D_KEYS]
	mov	rbx,[r12+N_CHILD]
.next:
	test	rbx,rbx
	jz	.done
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	rdx,r13
	call	key_lookup
	test	rax,rax
	jz	.unknown
	mov	r14,rax
	cmp	dword [rbx+N_BLOCK],0
	jne	.shape
	cmp	dword [rbx+N_ARGC],1
	jne	.shape
	mov	rdi,[rbx+N_ARGS]
	cmp	dword [rdi+A_KIND],ARG_KV
	je	.shape
	; also given on the directive's own line?
	mov	rdi,r12
	mov	rsi,rbx
	call	keys_block_repeated
	cmp	qword [r14+K_TYPE],T_FUTURE
	je	.future
	mov	rdi,[rbx+N_ARGS]
	mov	rsi,[r14+K_TYPE]
	call	check_value
	jmp	.advance
.future:
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	call	cfg_error
	out_lit 'option '
	mov	rsi,[rbx+N_NAME]
	mov	edx,[rbx+N_NLEN]
	call	cfg_quote
	out_lit ' is not supported by this version of okena yet'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.advance
.shape:
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	call	cfg_error
	out_lit 'expected one value for '
	mov	rsi,[rbx+N_NAME]
	mov	edx,[rbx+N_NLEN]
	call	cfg_quote
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.advance
.unknown:
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	call	cfg_error
	out_lit 'unknown option '
	mov	rsi,[rbx+N_NAME]
	mov	edx,[rbx+N_NLEN]
	call	cfg_quote
	out_lit ' for '
	mov	rsi,[r12+N_NAME]
	mov	edx,[r12+N_NLEN]
	call	cfg_quote
	call	cfg_diag_end
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	call	suggest_begin
	mov	r14,r13
@@:
	cmp	byte [r14+K_NAME],0
	je	@f
	lea	rdx,[r14+K_NAME]
	call	suggest_offer
	add	r14,K_SIZE
	jmp	@b
@@:
	call	suggest_note
	call	cfg_error_limit
.advance:
	mov	rbx,[rbx+N_NEXT]
	jmp	.next
.done:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = node with a keys block, rsi = block entry. Reports when the same
; key is on the directive's line or earlier in the block.
keys_block_repeated:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	mov	r13,rsi
	; on the line
	mov	rbx,[r12+N_ARGS]
	mov	ecx,[r12+N_ARGC]
	imul	ecx,ecx,A_SIZE
	add	rcx,rbx
	push	rcx
.args:
	cmp	rbx,[rsp]
	jae	.args_done
	cmp	dword [rbx+A_KIND],ARG_KV
	jne	.arg_skip
	mov	eax,[rbx+A_KLEN]
	cmp	eax,[r13+N_NLEN]
	jne	.arg_skip
	mov	rdi,[rbx+A_KEY]
	mov	rsi,[r13+N_NAME]
	mov	edx,eax
	call	mem_eq
	test	eax,eax
	jnz	.dup_pop
.arg_skip:
	add	rbx,A_SIZE
	jmp	.args
.args_done:
	pop	rcx
	; earlier in the block
	mov	rbx,[r12+N_CHILD]
.block:
	cmp	rbx,r13
	je	.done
	mov	eax,[rbx+N_NLEN]
	cmp	eax,[r13+N_NLEN]
	jne	.block_skip
	mov	rdi,[rbx+N_NAME]
	mov	rsi,[r13+N_NAME]
	mov	edx,eax
	call	mem_eq
	test	eax,eax
	jnz	.dup
.block_skip:
	mov	rbx,[rbx+N_NEXT]
	jmp	.block
.dup_pop:
	pop	rcx
.dup:
	mov	rdi,[r13+N_NAME]
	mov	esi,[r13+N_NLEN]
	mov	edx,[r13+N_LINE]
	call	cfg_error
	out_lit 'option '
	mov	rsi,[r13+N_NAME]
	mov	edx,[r13+N_NLEN]
	call	cfg_quote
	out_lit ' is given twice'
	call	cfg_diag_end
	call	cfg_error_limit
.done:
	pop	r13
	pop	r12
	pop	rbx
	ret

; `to pool NAME` or `to ADDR...`. rdi = node.
cstring str_pool_word, 'pool',0

check_target:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	mov	rbx,[r12+N_ARGS]
	cmp	dword [r12+N_ARGC],0
	je	.missing
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	lea	rdx,[str_pool_word]
	call	mem_eq_cstr
	test	eax,eax
	jz	.addresses
	cmp	dword [rbx+A_KIND],ARG_WORD
	jne	.addresses
	cmp	dword [r12+N_ARGC],2
	jne	.pool_shape
	add	rbx,A_SIZE
	mov	rdi,rbx
	mov	esi,T_NAME
	call	check_value
	jmp	.out
.pool_shape:
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	edx,[r12+N_LINE]
	call	cfg_error
	out_lit '`to pool` takes exactly one pool name'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out
.addresses:
	xor	r13d,r13d
.addr:
	cmp	r13d,[r12+N_ARGC]
	jae	.out
	imul	rdi,r13,A_SIZE
	add	rdi,[r12+N_ARGS]
	cmp	dword [rdi+A_KIND],ARG_KV
	je	.option
	mov	esi,T_BACKEND
	call	check_value
	inc	r13d
	jmp	.addr
.option:
	push	rdi
	mov	rsi,[rdi+A_KEY]
	mov	edx,[rdi+A_KLEN]
	mov	rdi,rsi
	mov	esi,edx
	mov	rdx,[rsp]
	mov	edx,[rdx+A_LINE]
	call	cfg_error
	out_lit '`to` takes addresses or `pool NAME`, not options'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: for weights and health checks, declare a `pool` and use `to pool NAME`'
	call	cfg_note_end
	call	cfg_error_limit
	pop	rdi
	inc	r13d
	jmp	.addr
.missing:
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	edx,[r12+N_LINE]
	call	cfg_error
	out_lit '`to` needs a destination'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: `to 10.0.0.11:5432 10.0.0.12:5432` or `to pool NAME`'
	call	cfg_note_end
	call	cfg_error_limit
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

; ---------------------------------------------------------------- values

; rdi = arg, rsi = type. Reports and returns CF when invalid.
check_value:
	push	rbx
	push	r12
	mov	rbx,rdi
	mov	r12,rsi
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	cmp	r12,4096
	jae	.enum
	cmp	r12,T_ANY
	je	.ok
	cmp	r12,T_NAME
	je	.name
	cmp	r12,T_UINT
	je	.uint
	cmp	r12,T_COUNT
	je	.count
	cmp	r12,T_WEIGHT
	je	.weight
	cmp	r12,T_DURATION
	je	.duration
	cmp	r12,T_SIZE
	je	.size
	cmp	r12,T_RATE
	je	.rate
	cmp	r12,T_PERCENT
	je	.percent
	cmp	r12,T_LISTEN
	je	.listen
	cmp	r12,T_BACKEND
	je	.backend
	cmp	r12,T_WORKERS
	je	.workers
	cmp	r12,T_ROUTE
	je	.route
	cmp	r12,T_HOSTNAME
	je	.hostname
	cmp	r12,T_LOGDEST
	je	.logdest
	cmp	r12,T_CIDR
	je	.cidr
	cmp	r12,T_STATUSES
	je	.statuses
	cmp	r12,T_DURAUTO
	je	.durauto
	cmp	r12,T_COUNTAUTO
	je	.countauto
	jmp	.ok
.countauto:
	lea	rdx,[e_auto]
	call	mem_eq_cstr
	test	eax,eax
	jnz	.ok
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	jmp	.count
.durauto:
	lea	rdx,[e_auto]
	call	mem_eq_cstr
	test	eax,eax
	jnz	.ok
	cmp	esi,9				; (busy_poll saturated)
	jne	@f
	lea	rdx,[e_saturated]
	call	mem_eq_cstr
	test	eax,eax
	jnz	.ok
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
@@:
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	jmp	.duration
.statuses:
	call	parse_statuses
	jc	.bad
	jmp	.ok
.cidr:
	; a provider's name, or file:PATH (read when compiled)
	push	rdi
	push	rsi
	call	ranges_named
	pop	rsi
	pop	rdi
	jnc	.ok
	cmp	esi,6
	jb	@f
	cmp	dword [rdi],'file'
	jne	@f
	cmp	byte [rdi+4],':'
	je	.ok
@@:
	sub	rsp,TR_SIZE
	mov	rdx,rsp
	call	parse_cidr
	lea	rsp,[rsp+TR_SIZE]		; (keeps CF)
	jc	.bad
	jmp	.ok
.logdest:
	lea	rdx,[e_logdest]
	call	list_index
	test	rax,rax
	jns	.ok
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	cmp	esi,ALOG_PATH - 1
	jae	.bad
	cmp	byte [rdi],'/'
	je	.ok
	; syslog://, syslog+tcp://, syslog+tls://, otlp://, otlp+https://
	sub	rsp,64
	mov	rsi,rdi
	mov	ecx,[rbx+A_VLEN]
	mov	rdi,rsp
	call	alog_url
	lea	rsp,[rsp+64]			; (keeps CF)
	jc	.bad
	jmp	.ok
.hostname:
	; "*.example.com" or a name; matched without case
	cmp	esi,2
	jb	@f
	cmp	word [rdi],'*.'
	jne	@f
	add	rdi,2
	sub	esi,2
@@:
	call	check_hostname
	jc	.bad
	jmp	.ok
.route:
	call	check_route_arg
	jc	.bad
	jmp	.ok
.name:
	call	check_name
	jc	.bad
	jmp	.ok
.uint:
	call	parse_decimal
	jc	.bad
	cmp	rax,0x7FFFFFFF
	ja	.bad
	jmp	.ok
.count:
	call	parse_decimal
	jc	.bad
	test	rax,rax
	jz	.bad
	cmp	rax,100000000
	ja	.bad
	jmp	.ok
.weight:
	call	parse_decimal
	jc	.bad
	test	rax,rax
	jz	.bad
	cmp	rax,1000
	ja	.bad
	jmp	.ok
.duration:
	call	parse_duration
	jc	.bad
	jmp	.ok
.size:
	call	parse_size
	jc	.bad
	jmp	.ok
.rate:
	call	parse_rate
	jc	.bad
	jmp	.ok
.percent:
	call	parse_percent
	jc	.bad
	jmp	.ok
.listen:
	lea	rdx,[g_chk_addr]
	xor	ecx,ecx
	call	parse_address
	jc	.bad_addr
	jmp	.ok
.backend:
	lea	rdx,[g_chk_addr]
	mov	ecx,1
	call	parse_address
	jc	.bad_addr
	jmp	.ok
.workers:
	lea	rdx,[e_auto]
	call	mem_eq_cstr
	test	eax,eax
	jnz	.ok
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	call	parse_decimal
	jc	.bad
	test	rax,rax
	jz	.bad
	cmp	rax,MAX_WORKERS
	ja	.bad
	jmp	.ok
.enum:
	mov	rdx,r12
	call	list_index
	test	rax,rax
	js	.bad_enum
.ok:
	clc
	jmp	.out
.bad_addr:
	push	rax
	call	value_error_head
	out_lit 'invalid address '
	call	value_quote
	pop	rax
	cmp	eax,ADDR_ERR_PORT
	jne	@f
	out_lit ': the port must be from 1 to 65535'
@@:
	cmp	eax,ADDR_ERR_IP
	jne	@f
	out_lit ': not a valid IP address'
@@:
	cmp	eax,ADDR_ERR_NAME
	jne	@f
	out_lit ': not a valid host name'
@@:
	cmp	eax,ADDR_ERR_ANY
	jne	@f
	out_lit ': a backend needs a host'
@@:
	cmp	eax,ADDR_ERR_PATH
	jne	@f
	out_lit ': a unix socket path must be absolute and at most 107 bytes'
@@:
	call	cfg_diag_end
	mov	rdi,r12
	call	type_help
	jmp	.fail
.bad_enum:
	call	value_error_head
	call	value_quote
	out_lit ' is not one of:'
	mov	rdx,r12
	call	out_list
	call	cfg_diag_end
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	call	suggest_begin
	mov	rdx,r12
	call	suggest_offer_list
	call	suggest_note
	jmp	.fail
.bad:
	call	value_error_head
	out_lit 'invalid value '
	call	value_quote
	call	cfg_diag_end
	mov	rdi,r12
	call	type_help
.fail:
	call	cfg_error_limit
	stc
.out:
	pop	r12
	pop	rbx
	ret

cstring e_auto, 'auto',0
cstring e_saturated, 'saturated',0

; rdi/esi = route argument. CF when it is neither a path nor a method.
; Paths: "/" then target characters, at most one "*", only as the last
; segment ("/api/*") or alone after "/" ("/*"). Methods: tchar capitals.
check_route_arg:
	test	esi,esi
	jz	.bad
	cmp	byte [rdi],'~'			; a regular expression (regex.inc: at compile)
	jne	@f
	cmp	esi,2
	jb	.bad
	jmp	.ok
@@:
	cmp	byte [rdi],'/'
	jne	.method
	xor	ecx,ecx
.path:
	cmp	ecx,esi
	jae	.ok
	movzx	eax,byte [rdi+rcx]
	cmp	al,'*'
	je	.star
	cmp	al,'?'
	je	.bad				; queries are not part of a route
	cmp	byte [http_target_ok+rax],0
	je	.bad
	inc	ecx
	jmp	.path
.star:
	lea	eax,[rcx+1]
	cmp	eax,esi
	jne	.bad				; "*" only at the end
	cmp	byte [rdi+rcx-1],'/'
	jne	.bad				; and only as a whole segment
	jmp	.ok
.method:
	xor	ecx,ecx
.mchar:
	movzx	eax,byte [rdi+rcx]
	cmp	al,'A'
	jb	.bad
	cmp	al,'Z'
	ja	.bad
	inc	ecx
	cmp	ecx,esi
	jb	.mchar
.ok:
	clc
	ret
.bad:
	stc
	ret

; rdx = NUL-separated list. Prints " a b c".
out_list:
	push	rbx
	mov	rbx,rdx
.next:
	cmp	byte [rbx],0
	je	.done
	out_lit ' '
	mov	rsi,rbx
	call	out_cstr
@@:
	inc	rbx
	cmp	byte [rbx-1],0
	jne	@b
	jmp	.next
.done:
	pop	rbx
	ret

; Diagnostic at the value of the argument in rbx (inside check_value).
value_error_head:
	mov	rdi,rbx
	call	arg_value_span
	mov	edx,[rbx+A_LINE]
	jmp	cfg_error

value_quote:
	mov	rsi,[rbx+A_VAL]
	mov	edx,[rbx+A_VLEN]
	jmp	cfg_quote

; rdi = type. Prints "= help: expected ..." for it.
type_help:
	cmp	rdi,4096
	jae	.none
	cmp	rdi,T_ANY
	jbe	.none
	push	rbx
	mov	rbx,rdi
	call	cfg_note
	out_lit 'help: expected '
	cmp	rbx,T_NAME
	jne	@f
	out_lit 'a name: lowercase letters, digits, `-` and `_`, starting with a letter or digit'
	jmp	.end
@@:
	cmp	rbx,T_UINT
	jne	@f
	out_lit 'a whole number'
	jmp	.end
@@:
	cmp	rbx,T_COUNT
	jne	@f
	out_lit 'a whole number from 1 to 100000000'
	jmp	.end
@@:
	cmp	rbx,T_WEIGHT
	jne	@f
	out_lit 'a weight from 1 to 1000'
	jmp	.end
@@:
	cmp	rbx,T_DURATION
	jne	@f
	out_lit 'a duration with its unit: 250ms, 30s, 5m, 1h (units: us ms s m h d)'
	jmp	.end
@@:
	cmp	rbx,T_SIZE
	jne	@f
	out_lit 'a size with its unit: 512B, 16KiB, 4MiB, 1GiB'
	jmp	.end
@@:
	cmp	rbx,T_RATE
	jne	@f
	out_lit 'a rate: 100/s, 5000/m, 10000/h'
	jmp	.end
@@:
	cmp	rbx,T_PERCENT
	jne	@f
	out_lit 'a percentage: 20%, 0.5%'
	jmp	.end
@@:
	cmp	rbx,T_LISTEN
	jne	@f
	out_lit 'a listen address: :443, 10.0.0.1:80, [::1]:8080'
	jmp	.end
@@:
	cmp	rbx,T_BACKEND
	jne	@f
	out_lit 'an address: 10.0.0.11:5432, [2001:db8::1]:443, db.internal:5432, unix:/run/app.sock'
	jmp	.end
@@:
	cmp	rbx,T_WORKERS
	jne	@f
	out_lit '`auto` or a number of workers from 1 to 1024'
	jmp	.end
@@:
	cmp	rbx,T_COUNTAUTO
	jne	@f
	out_lit '`auto` (what the workers can hold) or a whole number from 1 to 100000000'
	jmp	.end
@@:
	cmp	rbx,T_DURAUTO
	jne	@f
	out_lit '`auto`, `saturated` or a duration: 50us, 200us (0us: never)'
	jmp	.end
@@:
	cmp	rbx,T_ROUTE
	jne	@f
	out_lit 'a path (/health, /api/*, /*) or a method in capitals (GET, POST)'
	jmp	.end
@@:
	cmp	rbx,T_HOSTNAME
	jne	@f
	out_lit 'a host name (api.example.com) or *.example.com'
	jmp	.end
@@:
	cmp	rbx,T_STATUSES
	jne	@f
	out_lit 'an HTTP status or a range of them: 200, 200..299'
	jmp	.end
@@:
	cmp	rbx,T_CIDR
	jne	@f
	out_lit 'an IP address or a range: 10.0.0.0/8, 192.168.1.10, 2001:db8::/32'
	jmp	.end
@@:
	cmp	rbx,T_LOGDEST
	jne	@f
	out_lit '`stdout`, `stderr`, `off`, an absolute file path (/var/log/okena/access.log), or syslog://HOST[:PORT] (also syslog+tcp://, syslog+tls://), otlp://HOST[:PORT][/PATH] (also otlp+https://)'
	jmp	.end
@@:
.end:
	call	cfg_note_end
	pop	rbx
.none:
	ret

; rdi = listener node, esi = 0 send, 1 accept: rax = its `proxy_protocol`
; line of that kind, or 0. Keeps rbx, r12-r15.
pp_directive:
	push	rbx
	push	r12
	mov	r12d,esi
	mov	rbx,[rdi+N_CHILD]
.kid:
	test	rbx,rbx
	jz	.none
	lea	rax,[dir_table + D_SIZE*DIR_PROXY_PROTOCOL]
	cmp	[rbx+N_DEF],rax
	jne	.next
	cmp	dword [rbx+N_ARGC],0
	je	.next
	mov	rax,[rbx+N_ARGS]
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	lea	rdx,[e_pp_mode]
	call	list_index
	cmp	eax,r12d
	je	.found
.next:
	mov	rbx,[rbx+N_NEXT]
	jmp	.kid
.found:
	mov	rax,rbx
	pop	r12
	pop	rbx
	ret
.none:
	xor	eax,eax
	pop	r12
	pop	rbx
	ret

; rdi = a pool's `host` line: a host name or address, with a port or not
; (api.example.com, api.example.com:8443, [2001:db8::1]:80), 255 bytes at most.
check_pool_host:
	mov	rax,[rdi+N_ARGS]
	mov	rsi,[rax+A_VAL]
	mov	ecx,[rax+A_VLEN]
	test	ecx,ecx
	jz	.bad
	cmp	ecx,255
	ja	.bad
.char:
	movzx	edx,byte [rsi]
	inc	rsi
	mov	r8d,edx
	or	r8d,0x20
	sub	r8d,'a'
	cmp	r8d,25
	jbe	.ok
	lea	r8d,[rdx-'0']
	cmp	r8d,9
	jbe	.ok
	cmp	dl,'.'
	je	.ok
	cmp	dl,'-'
	je	.ok
	cmp	dl,'_'
	je	.ok
	cmp	dl,':'
	je	.ok
	cmp	dl,'['
	je	.ok
	cmp	dl,']'
	jne	.bad
.ok:
	dec	ecx
	jnz	.char
	ret
.bad:
	push	rax
	mov	rdi,rax
	call	arg_value_span
	pop	rax
	mov	edx,[rax+A_LINE]
	call	cfg_error
	out_lit 'host is the Host the pool''s backends get: a name or an address, with a port or not (api.example.com, api.example.com:8443)'
	call	cfg_diag_end
	ret

; rdi = tcp or http listener: its `proxy_protocol` lines. `send v1|v2` (tcp
; only: an http listener's backends get X-Forwarded-For) and `accept
; [FROM...]`, each at most once.
check_proxy_protocol:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r12,rdi
	xor	r13d,r13d			; kinds seen: 1 send, 2 accept
	mov	rbx,[r12+N_CHILD]
.kid:
	test	rbx,rbx
	jz	.out
	lea	rax,[dir_table + D_SIZE*DIR_PROXY_PROTOCOL]
	cmp	[rbx+N_DEF],rax
	jne	.next
	mov	rax,[rbx+N_ARGS]
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	lea	rdx,[e_pp_mode]
	call	list_index
	cmp	eax,1
	je	.accept
	test	eax,eax
	jnz	.next				; (reported as a bad value already)
	test	r13d,1
	jnz	.twice
	or	r13d,1
	lea	rax,[dir_table + D_SIZE*DIR_HTTP]
	cmp	[r12+N_DEF],rax
	je	.send_http
	cmp	dword [rbx+N_ARGC],2
	jne	.send_args
	mov	rdi,[rbx+N_ARGS]
	add	rdi,A_SIZE
	lea	rsi,[e_pp_version]
	call	check_value
	jmp	.next
.accept:
	test	r13d,2
	jnz	.twice
	or	r13d,2
	mov	r14d,1
.from:
	cmp	r14d,[rbx+N_ARGC]
	jae	.next
	imul	rdi,r14,A_SIZE
	add	rdi,[rbx+N_ARGS]
	mov	esi,T_CIDR
	call	check_value
	inc	r14d
	jmp	.from
.send_http:
	call	.where
	out_lit 'proxy_protocol send is for tcp listeners: an http listener tells its backends who the client is in X-Forwarded-For'
	call	cfg_diag_end
	jmp	.next
.send_args:
	call	.where
	out_lit 'proxy_protocol send takes a version: `proxy_protocol send v1` or `proxy_protocol send v2`'
	call	cfg_diag_end
	jmp	.next
.twice:
	call	.where
	out_lit 'a second proxy_protocol line of this kind: one `send` and one `accept` at most'
	call	cfg_diag_end
.next:
	mov	rbx,[rbx+N_NEXT]
	jmp	.kid
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret
.where:
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	jmp	cfg_error

; rdi = a tcp or udp listener: `limits { body_size }` is for http's requests
check_no_body_size:
	mov	ecx,DIR_LIMITS
	call	find_child
	test	rax,rax
	jz	.none
	mov	rdi,rax
	mov	ecx,DIR_BODY_SIZE
	call	find_child
	test	rax,rax
	jz	.none
	mov	rdi,[rax+N_NAME]
	mov	esi,[rax+N_NLEN]
	mov	edx,[rax+N_LINE]
	call	cfg_error
	out_lit 'body_size limits HTTP request bodies: for http listeners only'
	call	cfg_diag_end
.none:
	ret

; ------------------------------------------------------------- semantics

; Rules across directives. Runs only on a tree without structural errors.
check_semantics:
	push	rbx
	push	r12
	push	r13
	call	ni_reset
	mov	dword [g_ni_kids],1		; (every N_DEF is set now)
	call	pool_index_build
	mov	rax,[g_cfg_root]
	mov	rbx,[rax+N_CHILD]
.next:
	test	rbx,rbx
	jz	.unused
	mov	rax,[rbx+N_DEF]
	lea	rcx,[dir_table + D_SIZE*DIR_TCP]
	cmp	rax,rcx
	je	.listener
	lea	rcx,[dir_table + D_SIZE*DIR_UDP]
	cmp	rax,rcx
	je	.udp
	lea	rcx,[dir_table + D_SIZE*DIR_POOL]
	cmp	rax,rcx
	je	.pool
	lea	rcx,[dir_table + D_SIZE*DIR_HTTP]
	cmp	rax,rcx
	je	.http
	lea	rcx,[dir_table + D_SIZE*DIR_ADDON]
	cmp	rax,rcx
	jne	.advance
	mov	rdi,rbx
	call	check_addon
	jmp	.advance
.http:
	inc	dword [g_chk_listeners]
	mov	rdi,rbx
	call	check_http
	mov	rdi,rbx
	call	check_proxy_protocol
	mov	rdi,rbx
	call	check_tls
	jmp	.advance
.udp:
	inc	dword [g_chk_listeners]
	mov	rdi,rbx
	call	check_listener
	mov	rdi,rbx
	call	check_tcp_timeouts
	mov	rdi,rbx
	call	check_no_body_size
	mov	rdi,rbx
	mov	ecx,DIR_LIMITS
	call	find_child
	test	rax,rax
	jz	.advance
	mov	rdi,rax
	mov	ecx,DIR_PER_SOURCE
	call	find_child
	test	rax,rax
	jz	.advance
	mov	rdi,[rax+N_NAME]
	mov	esi,[rax+N_NLEN]
	mov	edx,[rax+N_LINE]
	call	cfg_error
	out_lit 'a udp listener has flows, not connections, and no per_source yet'
	call	cfg_diag_end
	jmp	.advance
.listener:
	inc	dword [g_chk_listeners]
	mov	rdi,rbx
	call	check_listener
	mov	rdi,rbx
	call	check_proxy_protocol
	mov	rdi,rbx
	call	check_tcp_timeouts
	mov	rdi,rbx
	call	check_tls
	mov	rdi,rbx
	call	check_no_body_size
	jmp	.advance
.pool:
	inc	dword [g_chk_pools]
	mov	rdi,rbx
	call	check_pool
.advance:
	mov	rbx,[rbx+N_NEXT]
	jmp	.next
.unused:
	call	check_addon_refs
	call	check_unused_pools
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = listener: a tls block names both its certificate and its key
; (the files themselves are read when the configuration is compiled).
check_tls:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	[g_chk_tls_listener],rdi
	; `http3 on` is QUIC: always encrypted, it needs a tls block that decrypts
	mov	r12,rdi
	mov	ecx,DIR_HTTP3
	call	find_child
	test	rax,rax
	jz	.h3_ok
	mov	r13,rax
	mov	rax,[r13+N_ARGS]
	mov	rax,[rax+A_VAL]
	cmp	byte [rax+1],'f'		; `off`: no QUIC
	je	.h3_ok
	mov	rdi,r12
	mov	ecx,DIR_TLS
	call	find_child
	test	rax,rax
	jz	.h3_err
	cmp	dword [rax+N_ARGC],0
	je	.h3_ok
.h3_err:
	mov	rdi,[r13+N_NAME]
	mov	esi,[r13+N_NLEN]
	mov	edx,[r13+N_LINE]
	call	cfg_error
	out_lit 'http3 is QUIC, always encrypted: it needs a tls block with a certificate here'
	call	cfg_diag_end
	call	cfg_error_limit
.h3_ok:
	mov	rdi,r12
	call	check_client_ca
	mov	rdi,r12
	mov	ecx,DIR_TLS
	call	find_child
	test	rax,rax
	jz	.done
	mov	rbx,rax
	cmp	dword [rbx+N_ARGC],0
	jne	.passthrough
	mov	rdi,rbx				; sni and default belong to passthrough
	mov	ecx,DIR_SNI
	call	find_child
	test	rax,rax
	jnz	.pt_only
	mov	rdi,rbx
	mov	ecx,DIR_DEFAULT
	call	find_child
	test	rax,rax
	jnz	.pt_only
	mov	rdi,rbx				; a tcp listener's TLS is the kernel's
	mov	ecx,DIR_KTLS
	call	find_child
	test	rax,rax
	jz	.ktls_ok
	mov	rcx,[g_chk_tls_listener]
	lea	rdx,[dir_table + D_SIZE*DIR_TCP]
	cmp	[rcx+N_DEF],rdx
	jne	.ktls_ok
	mov	rdx,[rax+N_ARGS]
	mov	rdx,[rdx+A_VAL]
	cmp	byte [rdx+1],'f'		; `off`
	jne	.ktls_ok
	mov	rdi,[rax+N_NAME]
	mov	esi,[rax+N_NLEN]
	mov	edx,[rax+N_LINE]
	call	cfg_error
	out_lit 'a tcp listener',39,'s TLS runs on kTLS: its bytes go through the kernel, not through okena'
	call	cfg_diag_end
	call	cfg_error_limit
.ktls_ok:
	mov	rdi,rbx
	mov	ecx,DIR_KEY
	call	find_child
	mov	r15,rax				; the block's key line, or 0
	; the certs: how many, how many without key=, the first of those
	xor	r12d,r12d
	xor	r13d,r13d
	xor	r14d,r14d
	lea	rdx,[dir_table + D_SIZE*DIR_CERT]
	mov	rax,[rbx+N_CHILD]
.cert:
	test	rax,rax
	jz	.counted
	cmp	[rax+N_DEF],rdx
	jne	.next
	inc	r12d
	cmp	dword [rax+N_ARGC],1
	ja	.next				; key=FILE on the line
	inc	r13d
	test	r14,r14
	jnz	.next
	mov	r14,rax
.next:
	mov	rax,[rax+N_NEXT]
	jmp	.cert
.counted:
	test	r12d,r12d
	jnz	@f
	mov	rdi,rbx				; acme NAME...: certificates from the CA
	mov	ecx,DIR_TLSACME
	call	find_child
	test	rax,rax
	jnz	.done
	mov	rdi,rbx				; on_demand: from the CA, as they are asked for
	mov	ecx,DIR_ODEMAND
	call	find_child
	test	rax,rax
	jnz	.done
	mov	rdi,rbx				; local NAME...: the local CA's
	mov	ecx,DIR_TLSLOCAL
	call	find_child
	test	rax,rax
	jnz	.done
	mov	rdi,rbx				; auto: the host blocks' names, from the CA
	mov	ecx,DIR_TLSAUTO
	call	find_child
	test	rax,rax
	jnz	.done
	jmp	.missing
@@:
	test	r13d,r13d
	jz	.all_keyed
	cmp	r12d,1
	ja	.unkeyed
	test	r15,r15
	jz	.missing
	jmp	.done
.all_keyed:
	test	r15,r15
	jz	.done
	mov	rdi,[r15+N_NAME]
	mov	esi,[r15+N_NLEN]
	mov	edx,[r15+N_LINE]
	call	cfg_error
	out_lit 'every cert here names its key (key=): this key line belongs to none'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.done
.unkeyed:
	mov	rdi,[r14+N_NAME]
	mov	esi,[r14+N_NLEN]
	mov	edx,[r14+N_LINE]
	call	cfg_error
	out_lit 'with several certificates, each names its key'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: `cert /etc/okena/example.pem key=/etc/okena/example.key`'
	call	cfg_note_end
	call	cfg_error_limit
	jmp	.done
.ktls_pt_err:
	; ktls in a passthrough block: there are no keys to place
	mov	rdi,[rax+N_NAME]
	mov	esi,[rax+N_NLEN]
	mov	edx,[rax+N_LINE]
	call	cfg_error
	out_lit '`ktls` is for a tls block that decrypts; passthrough never holds the keys'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.done
.passthrough:
	mov	rdi,rbx
	mov	ecx,DIR_KTLS
	call	find_child
	test	rax,rax
	jnz	.ktls_pt_err
	mov	rdi,[g_chk_tls_listener]
	mov	rsi,rbx
	call	check_passthrough
	jmp	.done
.pt_only:
	mov	rdi,[rax+N_NAME]
	mov	esi,[rax+N_NLEN]
	mov	edx,[rax+N_LINE]
	call	cfg_error
	out_lit 'routing on SNI is for `tls passthrough`; this tls block decrypts'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.done
.missing:
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	call	cfg_error
	out_lit 'a tls block needs its certificate and its key'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: `tls { cert /etc/okena/fullchain.pem; key /etc/okena/key.pem }`'
	call	cfg_note_end
	call	cfg_error_limit
.done:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = tcp listener: `header` and `response` are http timeouts.
check_tcp_timeouts:
	push	rbx
	push	r12
	mov	r12,rdi
	mov	ecx,DIR_TIMEOUT
	call	find_child
	test	rax,rax
	jz	.done
	mov	rbx,[rax+N_CHILD]
.next:
	test	rbx,rbx
	jz	.done
	lea	rax,[dir_table + D_SIZE*DIR_HEADER]
	cmp	[rbx+N_DEF],rax
	jne	@f
	lea	rax,[dir_table + D_SIZE*DIR_TCP]
	cmp	[r12+N_DEF],rax
	je	.advance			; tcp: its TLS handshake, its PROXY header
	jmp	.http_only
@@:
	lea	rax,[dir_table + D_SIZE*DIR_BODY_IDLE]
	cmp	[rbx+N_DEF],rax
	je	.http_only
	lea	rax,[dir_table + D_SIZE*DIR_RESPONSE]
	cmp	[rbx+N_DEF],rax
	jne	.advance
.http_only:
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	call	cfg_error
	out_lit 'a tcp listener has no requests to time: this is an `http` timeout'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: a tcp connection has `idle`, and `header` for its TLS handshake or PROXY header; `body_idle` and `response` time HTTP exchanges'
	call	cfg_note_end
	call	cfg_error_limit
.advance:
	mov	rbx,[rbx+N_NEXT]
	jmp	.next
.done:
	pop	r12
	pop	rbx
	ret

; rdi = node. rax = the first child with entry index ecx, or 0.
find_child:
	imul	ecx,ecx,D_SIZE
	lea	rdx,[dir_table+rcx]
	jmp	kids_first

; rdi = tcp listener node.
check_listener:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r12,rdi
	mov	ecx,DIR_TO
	call	find_child
	test	rax,rax
	jnz	@f
	mov	rdi,r12
	call	listener_passthrough
	test	rax,rax
	jnz	.addresses			; its sni lines name the pools
	mov	rdi,r12				; `transparent`: each connection's own
	mov	ecx,DIR_TRANSPARENT
	call	find_child
	test	rax,rax
	jnz	.addresses
	jmp	.no_target
@@:
	mov	rbx,rax
	mov	r13,[rbx+N_ARGS]
	mov	rdi,[r13+A_VAL]
	mov	esi,[r13+A_VLEN]
	lea	rdx,[str_pool_word]
	call	mem_eq_cstr
	test	eax,eax
	jz	.inline_pool
	add	r13,A_SIZE
	mov	rdi,[r13+A_VAL]
	mov	esi,[r13+A_VLEN]
	call	pool_find
	test	rax,rax
	jz	.no_pool
	; a pool's `tls` is spoken by http and tcp listeners (a tcp session
	; runs the client handshake, then relays over kTLS): from a udp
	; listener the datagrams would reach its servers in the clear
	lea	rcx,[dir_table + D_SIZE*DIR_UDP]
	cmp	[r12+N_DEF],rcx
	jne	.addresses
	mov	rdi,rax
	mov	ecx,DIR_UPTLS
	call	find_child
	test	rax,rax
	jz	.addresses
	mov	rdi,r13
	call	arg_value_span
	mov	edx,[r13+A_LINE]
	call	cfg_error
	out_lit 'pool '
	mov	rsi,[r13+A_VAL]
	mov	edx,[r13+A_VLEN]
	call	cfg_quote
	out_lit ' has `tls`, which a udp listener does not speak (DTLS is not here): its datagrams would go unencrypted'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.addresses
.no_pool:
	mov	rdi,r13
	call	arg_value_span
	mov	edx,[r13+A_LINE]
	call	cfg_error
	out_lit 'there is no pool named '
	mov	rsi,[r13+A_VAL]
	mov	edx,[r13+A_VLEN]
	call	cfg_quote
	call	cfg_diag_end
	mov	rdi,[r13+A_VAL]
	mov	esi,[r13+A_VLEN]
	call	suggest_begin
	call	suggest_pools
	call	suggest_note
	call	cfg_error_limit
	jmp	.addresses
.inline_pool:
	inc	dword [g_chk_pools]
	mov	eax,[rbx+N_ARGC]
	add	[g_chk_servers],eax
	mov	rdi,rbx
	call	check_duplicate_servers_args
	jmp	.addresses
.no_target:
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	edx,[r12+N_LINE]
	call	cfg_error
	lea	rax,[dir_table + D_SIZE*DIR_ROUTE]
	cmp	[r12+N_DEF],rax
	jne	@f
	out_lit 'this route does not send traffic anywhere'
	jmp	.said
@@:
	out_lit 'this listener does not send traffic anywhere'
.said:
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: add `to ADDRESS...` or `to pool NAME` to its block'
	call	cfg_note_end
	call	cfg_error_limit
.addresses:
	lea	rax,[dir_table + D_SIZE*DIR_ROUTE]
	cmp	[r12+N_DEF],rax
	je	@f				; a route: its listener checks addresses
	mov	rdi,r12
	call	check_listen_addresses
@@:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = node: CF when it is a listener (tcp or http).
is_listener:
	mov	rax,[rdi+N_DEF]
	lea	rcx,[dir_table + D_SIZE*DIR_TCP]
	cmp	rax,rcx
	je	.yes
	lea	rcx,[dir_table + D_SIZE*DIR_UDP]
	cmp	rax,rcx
	je	.yes
	lea	rcx,[dir_table + D_SIZE*DIR_HTTP]
	cmp	rax,rcx
	je	.yes
	clc
	ret
.yes:
	stc
	ret

; rdi = http listener: routes, each sending somewhere, none twice in the
; same set (the listener's own, or a host block's); hosts named once.
check_http:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r12,rdi
	xor	r13d,r13d			; routes
	mov	rdi,r12
	call	check_route_set
	add	r13d,eax
	mov	rdi,r12
	call	check_mtls_routes
	mov	rbx,[r12+N_CHILD]
.host:
	test	rbx,rbx
	jz	.hosts_done
	lea	rax,[dir_table + D_SIZE*DIR_HOST]
	cmp	[rbx+N_DEF],rax
	jne	.next_host
	mov	rdi,rbx
	call	check_route_set
	add	r13d,eax
	test	eax,eax
	jnz	@f
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	call	cfg_error
	out_lit 'this host has no `route`'
	call	cfg_diag_end
	call	cfg_error_limit
@@:
	mov	rdi,r12
	mov	rsi,rbx
	call	check_host_unique
.next_host:
	mov	rbx,[rbx+N_NEXT]
	jmp	.host
.hosts_done:
	test	r13d,r13d
	jnz	.addresses
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	edx,[r12+N_LINE]
	call	cfg_error
	out_lit 'this listener has no `route`'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: `route /* { to 127.0.0.1:3000 }` sends everything to one backend'
	call	cfg_note_end
	call	cfg_error_limit
.addresses:
	mov	rdi,r12
	call	check_listen_addresses
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = a route or a host block: its `body_size`, a size or off.
check_body_size:
	mov	ecx,DIR_RBODY
	call	find_child
	test	rax,rax
	jz	.out
	mov	rdi,[rax+N_ARGS]
	cmp	dword [rdi+A_VLEN],3
	jne	.size
	mov	rax,[rdi+A_VAL]
	cmp	word [rax],'of'
	jne	.size
	cmp	byte [rax+2],'f'
	je	.out
.size:
	mov	esi,T_SIZE
	jmp	check_value
.out:
	ret

; rdi = listener or host block: check the routes directly in it.
; eax = how many.
check_route_set:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	call	check_body_size			; (a host block's)
	xor	r13d,r13d
	mov	rbx,[r12+N_CHILD]
.route:
	test	rbx,rbx
	jz	.done
	lea	rax,[dir_table + D_SIZE*DIR_ROUTE]
	cmp	[rbx+N_DEF],rax
	jne	.next
	inc	r13d
	mov	rdi,rbx
	mov	ecx,DIR_RESPOND
	call	find_child
	test	rax,rax
	jz	@f
	mov	rdi,rbx				; respond: it answers, nothing else to say
	mov	ecx,DIR_TO
	call	find_child
	test	rax,rax
	jz	.actions
	mov	rdi,[rax+N_NAME]
	mov	esi,[rax+N_NLEN]
	mov	edx,[rax+N_LINE]
	call	cfg_error
	out_lit 'a route either forwards (`to`) or answers (`respond`), not both'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.actions
@@:
	mov	rdi,rbx
	mov	ecx,DIR_REDIRECT
	call	find_child
	test	rax,rax
	jz	.forwards
	push	rax
	mov	rdi,rbx
	mov	ecx,DIR_TO
	call	find_child
	pop	rdi
	test	rax,rax
	jz	.redirects
	push	rdi
	mov	rdi,[rax+N_NAME]
	mov	esi,[rax+N_NLEN]
	mov	edx,[rax+N_LINE]
	call	cfg_error
	out_lit 'a route either forwards (`to`) or redirects, not both'
	call	cfg_diag_end
	call	cfg_error_limit
	pop	rdi
.redirects:
	call	check_redirect_target
	jmp	.actions
.forwards:
	mov	rdi,rbx				; `files` is where it goes, as `to` is
	mov	ecx,DIR_FILES
	call	find_child
	test	rax,rax
	jnz	.actions
	mov	rdi,rbx				; and `handler` (a module's answer)
	mov	ecx,DIR_HANDLER
	call	find_child
	test	rax,rax
	jnz	.actions
	mov	rdi,rbx				; and `tunnel` (CONNECT) with no `to`
	mov	ecx,DIR_TUNNEL
	call	find_child
	test	rax,rax
	jz	@f
	mov	rdi,rbx
	mov	ecx,DIR_TO
	call	find_child
	test	rax,rax
	jz	.actions
@@:
	mov	rdi,rbx
	mov	ecx,DIR_SPLIT
	call	find_child
	test	rax,rax
	jz	.its_to
	push	rax
	mov	rdi,rbx
	mov	ecx,DIR_TO
	call	find_child
	pop	rdi
	test	rax,rax
	jz	.actions
	mov	rdi,[rax+N_NAME]
	mov	esi,[rax+N_NLEN]
	mov	edx,[rax+N_LINE]
	call	cfg_error
	out_lit 'a route has `to` or `split`, not both'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.actions
.its_to:
	mov	rdi,rbx
	call	check_listener			; its `to`
.actions:
	mov	rdi,rbx
	mov	ecx,DIR_REWRITE
	call	find_child
	test	rax,rax
	jz	@f
	mov	rdi,rax
	call	check_rewrite
@@:
	mov	rdi,rbx
	call	check_header_ops
	mov	rdi,rbx
	call	check_body_size
	mov	rdi,r12
	mov	rsi,rbx
	call	check_route_unique
	mov	rdi,rbx
	call	check_route_has_path
.next:
	mov	rbx,[rbx+N_NEXT]
	jmp	.route
.done:
	mov	eax,r13d
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = http listener, rsi = a host block of it: none of its names is
; also named by an earlier host block (names compared without case).
check_host_unique:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12,rdi
	mov	r13,rsi
	xor	r14d,r14d			; argument of this block
.mine:
	cmp	r14d,[r13+N_ARGC]
	jae	.done
	imul	r15,r14,A_SIZE
	add	r15,[r13+N_ARGS]
	cmp	dword [g_ni_full],0
	jne	.walk
	mov	rsi,[r15+A_VAL]
	mov	edx,[r15+A_VLEN]
	mov	edi,NI_HOST
	mov	rcx,r12
	call	ni_find
	test	rax,rax
	jz	.mine_next
	mov	rbx,[rax+NI_VAL]
	jmp	.dup
.walk:
	mov	rbx,[r12+N_CHILD]
.other:
	cmp	rbx,r13
	je	.mine_next			; only earlier blocks
	lea	rax,[dir_table + D_SIZE*DIR_HOST]
	cmp	[rbx+N_DEF],rax
	jne	.other_next
	mov	rcx,[rbx+N_ARGS]
	mov	edx,[rbx+N_ARGC]
.theirs:
	test	edx,edx
	jz	.other_next
	mov	eax,[rcx+A_VLEN]
	cmp	eax,[r15+A_VLEN]
	jne	.theirs_next
	push	rcx
	push	rdx
	mov	rdi,[rcx+A_VAL]
	mov	rsi,[r15+A_VAL]
	mov	edx,eax
	call	mem_eq_nocase
	pop	rdx
	pop	rcx
	test	eax,eax
	jnz	.dup
.theirs_next:
	add	rcx,A_SIZE
	dec	edx
	jmp	.theirs
.other_next:
	mov	rbx,[rbx+N_NEXT]
	jmp	.other
.dup:
	mov	rdi,r15
	call	arg_value_span
	mov	edx,[r15+A_LINE]
	call	cfg_error
	out_lit 'host '
	mov	rsi,[r15+A_VAL]
	mov	edx,[r15+A_VLEN]
	call	cfg_quote
	out_lit ' already has a block'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'note: on line '
	mov	eax,[rbx+N_LINE]
	call	out_u64
	call	cfg_note_end
	call	cfg_error_limit
.mine_next:
	inc	r14d
	jmp	.mine
.done:
	; its names, for the blocks after it
	xor	r14d,r14d
.add:
	cmp	r14d,[r13+N_ARGC]
	jae	.added
	imul	rax,r14,A_SIZE
	add	rax,[r13+N_ARGS]
	mov	rsi,[rax+A_VAL]
	mov	edx,[rax+A_VLEN]
	mov	edi,NI_HOST
	mov	rcx,r12
	mov	r8,r13
	call	ni_add
	inc	r14d
	jmp	.add
.added:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; Methods as bits (0 = any method).
RM_GET		:= 1
RM_HEAD		:= 2
RM_POST		:= 4
RM_PUT		:= 8
RM_DELETE	:= 16
RM_PATCH	:= 32
RM_OPTIONS	:= 64
RM_OTHER	:= 128

enumdef e_logdest, 'stdout', 'stderr', 'off'
enumdef method_names, 'GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'

; rdi/esi = method name. eax = its bit (method_names, compared whole: twice
; a request). Keeps all but rax, rdx.
method_bit:
	cmp	esi,3
	je	.l3
	cmp	esi,4
	je	.l4
	cmp	esi,6
	je	.l6
	cmp	esi,7
	je	.l7
	cmp	esi,5
	jne	.other
	cmp	dword [rdi],'PATC'
	jne	.other
	cmp	byte [rdi+4],'H'
	jne	.other
	mov	eax,RM_PATCH
	ret
.l3:
	movzx	eax,word [rdi]
	movzx	edx,byte [rdi+2]
	shl	edx,16
	or	eax,edx
	cmp	eax,'GET'
	je	.get
	cmp	eax,'PUT'
	jne	.other
	mov	eax,RM_PUT
	ret
.get:
	mov	eax,RM_GET
	ret
.l4:
	mov	eax,[rdi]
	cmp	eax,'HEAD'
	je	.head
	cmp	eax,'POST'
	jne	.other
	mov	eax,RM_POST
	ret
.head:
	mov	eax,RM_HEAD
	ret
.l6:
	cmp	dword [rdi],'DELE'
	jne	.other
	cmp	word [rdi+4],'TE'
	jne	.other
	mov	eax,RM_DELETE
	ret
.l7:
	cmp	dword [rdi],'OPTI'
	jne	.other
	cmp	dword [rdi+3],'IONS'
	jne	.other
	mov	eax,RM_OPTIONS
	ret
.other:
	mov	eax,RM_OTHER
	ret
assert RM_GET = 1 & RM_HEAD = 2 & RM_POST = 4 & RM_PUT = 8 & RM_DELETE = 16 & RM_PATCH = 32 & RM_OPTIONS = 64

; rdi = route node. eax = the methods it names, 0 when none (any).
route_methods:
	push	rbx
	push	r12
	push	r13
	mov	rbx,[rdi+N_ARGS]
	mov	r12d,[rdi+N_ARGC]
	xor	r13d,r13d
.next:
	test	r12d,r12d
	jz	.done
	mov	rdi,[rbx+A_VAL]
	cmp	byte [rdi],'/'
	je	.skip
	cmp	byte [rdi],'~'			; (a regular expression: a path too)
	je	.skip
	mov	esi,[rbx+A_VLEN]
	call	method_bit
	or	r13d,eax
.skip:
	add	rbx,A_SIZE
	dec	r12d
	jmp	.next
.done:
	mov	eax,r13d
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = route: at least one path among its arguments.
check_route_has_path:
	mov	rcx,[rdi+N_ARGS]
	mov	edx,[rdi+N_ARGC]
.next:
	test	edx,edx
	jz	.none
	mov	rax,[rcx+A_VAL]
	cmp	byte [rax],'/'
	je	.ok
	cmp	byte [rax],'~'			; (a regular expression)
	je	.ok
	add	rcx,A_SIZE
	dec	edx
	jmp	.next
.none:
	push	rdi
	mov	rsi,[rdi+N_NAME]
	mov	edx,[rdi+N_NLEN]
	mov	ecx,[rdi+N_LINE]
	mov	rdi,rsi
	mov	esi,edx
	mov	edx,ecx
	call	cfg_error
	out_lit 'a route needs a path: /, /api/*, /*'
	call	cfg_diag_end
	call	cfg_error_limit
	pop	rdi
.ok:
	ret

; rdi = http listener, rsi = a route of it: no earlier route of the
; listener has one of its paths with an overlapping method set.
check_route_unique:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12,rdi
	mov	r13,rsi
	mov	rdi,r13
	call	route_methods
	mov	r15d,eax			; this route's methods (0 = all)
	cmp	dword [g_ni_full],0
	jne	.walk
	; each of its paths: the earlier routes of the set with that path
	xor	r14d,r14d
.ix_mine:
	cmp	r14d,[r13+N_ARGC]
	jae	.ix_add
	imul	rsi,r14,A_SIZE
	add	rsi,[r13+N_ARGS]
	mov	rax,[rsi+A_VAL]
	cmp	byte [rax],'/'
	jne	.ix_mine_next
	push	rsi
	mov	edx,[rsi+A_VLEN]
	mov	rsi,[rsi+A_VAL]
	mov	edi,NI_ROUTE
	mov	rcx,r12
	call	ni_find
.ix_other:
	test	rax,rax
	jz	.ix_none
	mov	rbx,[rax+NI_VAL]
	push	rax
	mov	rdi,rbx
	call	route_methods
	mov	ecx,eax
	pop	rax
	; overlap: either is "all", or they share a method
	test	ecx,ecx
	jz	.ix_dup
	test	r15d,r15d
	jz	.ix_dup
	test	ecx,r15d
	jnz	.ix_dup
	call	ni_next
	jmp	.ix_other
.ix_dup:
	pop	rsi
	jmp	.dup
.ix_none:
	pop	rsi
.ix_mine_next:
	inc	r14d
	jmp	.ix_mine
.ix_add:
	xor	r14d,r14d
.ix_add_one:
	cmp	r14d,[r13+N_ARGC]
	jae	.done
	imul	rsi,r14,A_SIZE
	add	rsi,[r13+N_ARGS]
	mov	rax,[rsi+A_VAL]
	cmp	byte [rax],'/'
	jne	@f
	mov	edx,[rsi+A_VLEN]
	mov	rsi,rax
	mov	edi,NI_ROUTE
	mov	rcx,r12
	mov	r8,r13
	call	ni_add
@@:
	inc	r14d
	jmp	.ix_add_one
.walk:
	mov	rbx,[r12+N_CHILD]
.other:
	cmp	rbx,r13
	je	.done
	lea	rax,[dir_table + D_SIZE*DIR_ROUTE]
	cmp	[rbx+N_DEF],rax
	jne	.next
	mov	rdi,rbx
	call	route_methods
	; overlap: either is "all", or they share a method
	test	eax,eax
	jz	.paths
	test	r15d,r15d
	jz	.paths
	test	eax,r15d
	jz	.next
.paths:
	; a path of this route among the other's paths?
	xor	r14d,r14d
.mine:
	cmp	r14d,[r13+N_ARGC]
	jae	.next
	imul	rsi,r14,A_SIZE
	add	rsi,[r13+N_ARGS]
	mov	rax,[rsi+A_VAL]
	cmp	byte [rax],'/'
	jne	.mine_next
	mov	rcx,[rbx+N_ARGS]
	mov	edx,[rbx+N_ARGC]
.theirs:
	test	edx,edx
	jz	.mine_next
	push	rcx
	push	rdx
	push	rsi
	mov	rdi,rcx
	call	same_arg_value
	pop	rsi
	pop	rdx
	pop	rcx
	jc	.dup
	add	rcx,A_SIZE
	dec	edx
	jmp	.theirs
.mine_next:
	inc	r14d
	jmp	.mine
.dup:
	mov	r14,rsi
	mov	rdi,rsi
	call	arg_value_span
	mov	edx,[r14+A_LINE]
	call	cfg_error
	out_lit 'route '
	mov	rsi,[r14+A_VAL]
	mov	edx,[r14+A_VLEN]
	call	cfg_quote
	out_lit ' is already defined for these methods'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'note: on line '
	mov	eax,[rbx+N_LINE]
	call	out_u64
	call	cfg_note_end
	call	cfg_error_limit
	jmp	.done
.next:
	mov	rbx,[rbx+N_NEXT]
	jmp	.other
.done:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; Each listen address must be unique across all listeners, and ":port"
; conflicts with any address on the same port. rdi = listener node.
check_listen_addresses:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12,rdi
	xor	r13d,r13d			; arg index
.next:
	cmp	r13d,[r12+N_ARGC]
	jae	.done
	imul	rbx,r13,A_SIZE
	add	rbx,[r12+N_ARGS]
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	lea	rdx,[g_chk_addr]
	xor	ecx,ecx
	call	parse_address
	; compare with every listen address before this one
	mov	rax,[g_cfg_root]
	mov	r14,[rax+N_CHILD]
.other:
	test	r14,r14
	jz	.advance
	push	rdi
	mov	rdi,r14
	call	is_listener
	pop	rdi
	jnc	.other_next
	; tcp and udp have ports of their own, but http3 is udp
	lea	rax,[dir_table + D_SIZE*DIR_UDP]
	cmp	[r12+N_DEF],rax
	sete	cl
	cmp	[r14+N_DEF],rax
	sete	dl
	cmp	cl,dl
	je	.same_protocol
	push	rdi
	mov	rdi,r12
	test	cl,cl
	cmovnz	rdi,r14
	mov	ecx,DIR_HTTP3
	call	find_child
	pop	rdi
	test	rax,rax
	jz	.other_next
.same_protocol:
	xor	r15d,r15d
.other_arg:
	cmp	r14,r12
	jne	@f
	cmp	r15d,r13d
	jae	.advance			; reached ourselves
@@:
	cmp	r15d,[r14+N_ARGC]
	jae	.other_next
	imul	rdi,r15,A_SIZE
	add	rdi,[r14+N_ARGS]
	push	rdi
	mov	esi,[rdi+A_VLEN]
	mov	rdi,[rdi+A_VAL]
	lea	rdx,[g_chk_addr2]
	xor	ecx,ecx
	call	parse_address
	pop	rdi
	call	listen_conflict
	jc	.conflict
	inc	r15d
	jmp	.other_arg
.other_next:
	mov	r14,[r14+N_NEXT]
	jmp	.other
.conflict:
	push	rdi
	mov	rdi,rbx
	call	arg_value_span
	mov	edx,[rbx+A_LINE]
	call	cfg_error
	out_lit 'address '
	mov	rsi,[rbx+A_VAL]
	mov	edx,[rbx+A_VLEN]
	call	cfg_quote
	out_lit ' is already used'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'note: by '
	mov	rdi,[rsp]
	mov	rsi,[rdi+A_VAL]
	mov	edx,[rdi+A_VLEN]
	call	cfg_quote
	out_lit ' on line '
	pop	rdi
	mov	eax,[rdi+A_LINE]
	call	out_u64
	call	cfg_note_end
	call	cfg_error_limit
.advance:
	inc	r13d
	jmp	.next
.done:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; g_chk_addr vs g_chk_addr2. CF when they would bind the same socket.
listen_conflict:
	mov	eax,[g_chk_addr+AD_PORT]
	cmp	eax,[g_chk_addr2+AD_PORT]
	jne	.no
	mov	eax,[g_chk_addr+AD_KIND]
	mov	ecx,[g_chk_addr2+AD_KIND]
	cmp	eax,ADDR_ANY
	je	.yes
	cmp	ecx,ADDR_ANY
	je	.yes
	cmp	eax,ecx
	jne	.no
	mov	rax,[g_chk_addr+AD_IP]
	cmp	rax,[g_chk_addr2+AD_IP]
	jne	.no
	mov	rax,[g_chk_addr+AD_IP+8]
	cmp	rax,[g_chk_addr2+AD_IP+8]
	jne	.no
.yes:
	stc
	ret
.no:
	clc
	ret

; rdi/esi = pool name. rax = pool node or 0.
pool_find:
	cmp	dword [g_ni_pools],0
	je	.walk
	mov	edx,esi
	mov	rsi,rdi
	mov	edi,NI_POOL
	xor	ecx,ecx
	call	ni_find
	test	rax,rax
	jz	@f
	mov	rax,[rax+NI_VAL]
@@:
	ret
.walk:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	mov	r13d,esi
	mov	rax,[g_cfg_root]
	mov	rbx,[rax+N_CHILD]
.next:
	test	rbx,rbx
	jz	.none
	lea	rax,[dir_table + D_SIZE*DIR_POOL]
	cmp	[rbx+N_DEF],rax
	jne	.skip
	mov	rax,[rbx+N_ARGS]
	cmp	[rax+A_VLEN],r13d
	jne	.skip
	mov	rdi,[rax+A_VAL]
	mov	rsi,r12
	mov	edx,r13d
	call	mem_eq
	test	eax,eax
	jnz	.found
.skip:
	mov	rbx,[rbx+N_NEXT]
	jmp	.next
.found:
	mov	rax,rbx
	jmp	.out
.none:
	xor	eax,eax
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

; Every pool of the tree into the index by its name (the first of a name
; is the one found, as the walk finds it).
pool_index_build:
	push	rbx
	mov	rax,[g_cfg_root]
	mov	rbx,[rax+N_CHILD]
.next:
	test	rbx,rbx
	jz	.done
	lea	rax,[dir_table + D_SIZE*DIR_POOL]
	cmp	[rbx+N_DEF],rax
	jne	.skip
	mov	rax,[rbx+N_ARGS]
	mov	rsi,[rax+A_VAL]
	mov	edx,[rax+A_VLEN]
	mov	edi,NI_POOL
	xor	ecx,ecx
	call	ni_find
	test	rax,rax
	jnz	.skip
	mov	rax,[rbx+N_ARGS]
	mov	rsi,[rax+A_VAL]
	mov	edx,[rax+A_VLEN]
	mov	edi,NI_POOL
	xor	ecx,ecx
	mov	r8,rbx
	call	ni_add
.skip:
	mov	rbx,[rbx+N_NEXT]
	jmp	.next
.done:
	xor	eax,eax
	cmp	[g_ni_full],eax
	sete	al
	mov	[g_ni_pools],eax
	pop	rbx
	ret

; Offer every pool name to the suggester.
suggest_pools:
	push	rbx
	sub	rsp,72
	mov	rax,[g_cfg_root]
	mov	rbx,[rax+N_CHILD]
.next:
	test	rbx,rbx
	jz	.done
	lea	rax,[dir_table + D_SIZE*DIR_POOL]
	cmp	[rbx+N_DEF],rax
	jne	.skip
	; copy the name to a NUL-terminated buffer
	mov	rax,[rbx+N_ARGS]
	mov	ecx,[rax+A_VLEN]
	cmp	ecx,64
	ja	.skip
	mov	rsi,[rax+A_VAL]
	mov	rdi,rsp
	rep	movsb
	mov	byte [rdi],0
	mov	rdx,rsp
	call	suggest_offer
	; suggest_offer keeps the pointer: point into the source instead
	cmp	[g_sug_ptr],rsp
	jne	.skip
	mov	rax,[rbx+N_ARGS]
	mov	rax,[rax+A_VAL]
	mov	[g_sug_ptr],rax
.skip:
	mov	rbx,[rbx+N_NEXT]
	jmp	.next
.done:
	add	rsp,72
	pop	rbx
	ret

; rdi = pool node: a unique name, at least one server, no server twice.
; r12 = a pool: its `masque POOL` names a pool that speaks HTTP/3 (the relay
; its datagrams go through), which counts as used. Keeps r12-r15.
check_pool_masque:
	push	rbx
	mov	rdi,r12
	mov	ecx,DIR_MASQUE
	call	find_child
	test	rax,rax
	jz	.out
	mov	rbx,[rax+N_ARGS]		; the relay's name
	mov	rsi,[rbx+A_VAL]
	mov	edx,[rbx+A_VLEN]
	call	pool_note
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	call	pool_find
	test	rax,rax
	jz	.no_pool
	mov	rdi,rax
	mov	ecx,DIR_PROTOCOL
	call	find_child
	test	rax,rax
	jz	.not_h3
	mov	rax,[rax+N_ARGS]
	cmp	dword [rax+A_VLEN],2
	jne	.not_h3
	mov	rax,[rax+A_VAL]
	cmp	word [rax],'h3'
	je	.out
.not_h3:
	mov	rdi,rbx
	call	arg_value_span
	mov	edx,[rbx+A_LINE]
	call	cfg_error
	out_lit '`masque` goes through pool '
	mov	rsi,[rbx+A_VAL]
	mov	edx,[rbx+A_VLEN]
	call	cfg_quote
	out_lit ', which needs `protocol h3` (CONNECT-UDP is an HTTP/3 request)'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out
.no_pool:
	mov	rdi,rbx
	call	arg_value_span
	mov	edx,[rbx+A_LINE]
	call	cfg_error
	out_lit 'there is no pool named '
	mov	rsi,[rbx+A_VAL]
	mov	edx,[rbx+A_VLEN]
	call	cfg_quote
	call	cfg_diag_end
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	call	suggest_begin
	call	suggest_pools
	call	suggest_note
	call	cfg_error_limit
.out:
	pop	rbx
	ret

check_pool:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	; name defined earlier?
	mov	rax,[r12+N_ARGS]
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	call	pool_find
	cmp	rax,r12
	je	.unique
	mov	rbx,rax
	mov	rax,[r12+N_ARGS]
	mov	rdi,rax
	call	arg_value_span
	mov	rax,[r12+N_ARGS]
	mov	edx,[rax+A_LINE]
	call	cfg_error
	out_lit 'pool '
	mov	rax,[r12+N_ARGS]
	mov	rsi,[rax+A_VAL]
	mov	edx,[rax+A_VLEN]
	call	cfg_quote
	out_lit ' is defined twice'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'note: first defined on line '
	mov	eax,[rbx+N_LINE]
	call	out_u64
	call	cfg_note_end
	call	cfg_error_limit
.unique:
	call	check_pool_masque
	xor	r13d,r13d			; servers
	mov	rbx,[r12+N_CHILD]
.server:
	test	rbx,rbx
	jz	.counted
	lea	rax,[dir_table + D_SIZE*DIR_DISCOVER]
	cmp	[rbx+N_DEF],rax
	jne	@f
	inc	r13d				; (its servers come from elsewhere)
@@:
	lea	rax,[dir_table + D_SIZE*DIR_SERVER]
	cmp	[rbx+N_DEF],rax
	jne	@f
	inc	r13d
	mov	rdi,r12
	mov	rsi,rbx
	call	check_duplicate_server
@@:
	lea	rax,[dir_table + D_SIZE*DIR_PHOST]
	cmp	[rbx+N_DEF],rax
	jne	@f
	mov	rdi,rbx
	call	check_pool_host
@@:
	mov	rbx,[rbx+N_NEXT]
	jmp	.server
.counted:
	mov	rdi,r12
	mov	ecx,DIR_HEALTH
	call	find_child
	test	rax,rax
	jz	@f
	mov	rdi,rax
	call	check_health
@@:
	mov	rdi,r12
	mov	ecx,DIR_UPTLS
	call	find_child
	test	rax,rax
	jz	@f
	mov	rdi,rax
	call	check_uptls
@@:
	add	[g_chk_servers],r13d
	test	r13d,r13d
	jnz	.out
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	edx,[r12+N_LINE]
	call	cfg_error
	out_lit 'this pool has no `server` (nor `discover`)'
	call	cfg_diag_end
	call	cfg_error_limit
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = a pool's `tls` node: upstream TLS needs `trust <file>`, and that
; file must hold a certificate okena can take an anchor key from.
check_uptls:
	push	rbx
	push	r12
	mov	rbx,rdi
	lea	rsi,[str_key_trust]
	call	node_option
	test	rax,rax
	jz	.notrust
	mov	r12d,[g_plan_upa]		; (loaded to be checked, then let go)
	mov	ecx,[rax+A_VLEN]
	mov	rsi,[rax+A_VAL]
	cmp	ecx,6
	jne	.file
	cmp	dword [rsi],'syst'
	jne	.file
	cmp	word [rsi+4],'em'
	jne	.file
	push	qword [g_upa_sys]		; (both dwords)
	call	upa_system
	pop	qword [g_upa_sys]
	mov	[g_plan_upa],r12d
	jc	.nosystem
	jmp	.out
.file:
	cmp	ecx,4095
	ja	.cannot
	lea	rdi,[g_trust_path]
	push	rcx
	rep	movsb
	pop	rcx
	mov	byte [g_trust_path+rcx],0
	lea	rdi,[g_trust_path]
	call	upa_file
	mov	[g_plan_upa],r12d
	jc	.cannot
.out:
	pop	r12
	pop	rbx
	ret
.notrust:
	mov	rdi,rbx				; none needed with verify off
	cstring .k_verify, 'verify',0
	lea	rsi,[.k_verify]
	call	node_option
	test	rax,rax
	jz	@f
	mov	rax,[rax+A_VAL]
	cmp	word [rax],'of'
	je	.out
@@:
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	call	cfg_error
	out_lit 'upstream `tls` needs `trust FILE` (its CA certificates, a bundle is fine) or `trust system`'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: `verify off` skips the check (the backend is not authenticated: a private network only)'
	call	cfg_note_end
	call	cfg_error_limit
	jmp	.out
.nosystem:
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	call	cfg_error
	out_lit 'trust system: no CA bundle found ($SSL_CERT_FILE, /etc/ssl/certs/ca-certificates.crt, /etc/pki/tls/certs/ca-bundle.crt, /etc/ssl/ca-bundle.pem)'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out
.cannot:
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	call	cfg_error
	out_lit 'cannot load the `trust` file: PEM certificates, each one valid (at most 1024 anchors over all pools)'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out

; r12 = health node: send= for tcp and udp only, match= not for grpc and at
; most 255 bytes.
check_health_sm:
	push	rbx
	mov	rax,[r12+N_ARGS]
	mov	rax,[rax+A_VAL]
	movzx	ebx,byte [rax]			; t, h, g, u
	mov	rdi,r12
	cstring .k_send, 'send',0
	lea	rsi,[.k_send]
	call	node_option
	test	rax,rax
	jz	.match
	cmp	bl,'h'
	je	.send_bad
	cmp	bl,'g'
	jne	.match
.send_bad:
	mov	rdi,rax
	call	arg_value_span
	mov	edx,[r12+N_LINE]
	call	cfg_error
	out_lit 'send= is for tcp and udp checks: an http check sends its request'
	call	cfg_diag_end
	call	cfg_error_limit
.match:
	mov	rdi,r12
	cstring .k_match, 'match',0
	lea	rsi,[.k_match]
	call	node_option
	test	rax,rax
	jz	.out
	cmp	bl,'g'
	je	.match_grpc
	cmp	dword [rax+A_VLEN],255
	ja	.match_long
	cmp	dword [rax+A_VLEN],0
	jne	.out
.match_long:
	mov	rdi,rax
	call	arg_value_span
	mov	edx,[r12+N_LINE]
	call	cfg_error
	out_lit 'match= is 1 to 255 bytes: what the answer must hold'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out
.match_grpc:
	mov	rdi,rax
	call	arg_value_span
	mov	edx,[r12+N_LINE]
	call	cfg_error
	out_lit 'a gRPC check passes when the service is SERVING: match= is for tcp, udp and http checks'
	call	cfg_diag_end
	call	cfg_error_limit
.out:
	pop	rbx
	ret

; rdi = health node. `health tcp` takes nothing more; `health http`
; takes a path, after GET or HEAD if a method is given.
check_health:
	push	rbx
	push	r12
	mov	r12,rdi
	call	check_health_sm			; send=, match=
	mov	rdi,r12
	mov	rbx,[r12+N_ARGS]
	call	positional_count
	mov	ecx,eax
	mov	rdi,[rbx+A_VAL]
	cmp	byte [rdi],'u'			; udp: as tcp, nothing positional
	je	@f
	cmp	byte [rdi],'t'			; tcp
	jne	.http
@@:
	cmp	ecx,1
	je	.out
	lea	rdi,[rbx+A_SIZE]
	call	arg_value_span
	mov	edx,[rbx+A_SIZE+A_LINE]
	call	cfg_error
	out_lit 'a tcp check only connects: it has no method or path'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: `health http /healthz` checks an HTTP answer'
	call	cfg_note_end
	call	cfg_error_limit
	jmp	.out
.http:
	cmp	byte [rdi],'g'			; grpc [SERVICE]
	je	.grpc
	cmp	ecx,1
	je	.no_path
	cmp	ecx,3
	jne	.path
	; a method first: GET or HEAD
	lea	rax,[rbx+A_SIZE]
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	lea	rdx,[e_health_methods]
	call	list_index
	test	eax,eax
	jns	.path
	lea	rdi,[rbx+A_SIZE]
	call	arg_value_span
	mov	edx,[rbx+A_SIZE+A_LINE]
	call	cfg_error
	out_lit 'a health check asks with GET or HEAD'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out
.path:
	mov	rdi,r12
	call	positional_count
	lea	ecx,[rax-1]
	imul	rax,rcx,A_SIZE
	lea	rax,[rbx+rax]
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	cmp	byte [rdi],'/'
	jne	.bad_path
	cmp	esi,1024
	ja	.bad_path
	xor	ecx,ecx
@@:
	cmp	ecx,esi
	jae	.out
	movzx	edx,byte [rdi+rcx]
	cmp	byte [http_target_ok+rdx],0
	je	.bad_path
	inc	ecx
	jmp	@b
.bad_path:
	mov	rdi,rax
	push	rax
	call	arg_value_span
	pop	rax
	mov	edx,[rax+A_LINE]
	call	cfg_error
	out_lit 'a health check path is a request target: /healthz, /status?full=1 (at most 1024 bytes)'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out
.grpc:
	cmp	ecx,3
	je	.grpc_extra
	push	rcx
	mov	rdi,r12
	lea	rsi,[str_key_expect]
	call	node_option
	pop	rcx
	test	rax,rax
	jnz	.grpc_expect
	cmp	ecx,2
	jne	.out
	lea	rax,[rbx+A_SIZE]		; the service: a gRPC name, no spaces
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	cmp	esi,120
	ja	.bad_service
	xor	ecx,ecx
@@:
	cmp	ecx,esi
	jae	.out
	movzx	edx,byte [rdi+rcx]
	cmp	edx,'!'
	jb	.bad_service
	cmp	edx,'~'
	ja	.bad_service
	inc	ecx
	jmp	@b
.bad_service:
	lea	rdi,[rbx+A_SIZE]
	call	arg_value_span
	mov	edx,[rbx+A_SIZE+A_LINE]
	call	cfg_error
	out_lit 'a gRPC service name: package.Service, printable, at most 120 bytes'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out
.grpc_extra:
	lea	rdi,[rbx+2*A_SIZE]
	call	arg_value_span
	mov	edx,[rbx+2*A_SIZE+A_LINE]
	call	cfg_error
	out_lit 'a gRPC check takes one service name, or none (the server as a whole)'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out
.grpc_expect:
	mov	rdi,rax
	call	arg_value_span
	mov	edx,[r12+N_LINE]
	call	cfg_error
	out_lit 'a gRPC check passes when the service is SERVING: expect= is for http checks'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.out
.no_path:
	mov	rdi,[r12+N_NAME]
	mov	esi,[r12+N_NLEN]
	mov	edx,[r12+N_LINE]
	call	cfg_error
	out_lit 'an http check needs a path'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: `health http /healthz every=2s expect=200..299`'
	call	cfg_note_end
	call	cfg_error_limit
.out:
	pop	r12
	pop	rbx
	ret

enumdef e_health_methods, 'GET', 'HEAD'

; rdi = rewrite node: `rewrite path FROM/{*} -> TO`, FROM a path ending
; with {*}, TO a path with at most one {*}.
check_rewrite:
	push	rbx
	mov	rbx,[rdi+N_ARGS]
	mov	rax,[rbx+2*A_SIZE+A_VAL]
	cmp	dword [rbx+2*A_SIZE+A_VLEN],2
	jne	.bad
	cmp	word [rax],'->'
	jne	.bad
	; FROM
	mov	rdi,[rbx+A_SIZE+A_VAL]
	mov	esi,[rbx+A_SIZE+A_VLEN]
	cmp	byte [rdi],'~'			; a regular expression: $1-$9 in TO
	je	.to_check
	cmp	esi,4
	jb	.bad
	cmp	byte [rdi],'/'
	jne	.bad
	cmp	byte [rdi+rsi-3],'{'
	jne	.bad
	cmp	word [rdi+rsi-2],'*}'
	jne	.bad
	sub	esi,3
	call	.printable_no_star
	jc	.bad
.to_check:
	; TO
	mov	rdi,[rbx+3*A_SIZE+A_VAL]
	mov	esi,[rbx+3*A_SIZE+A_VLEN]
	cmp	byte [rdi],'/'
	jne	.bad
	cmp	esi,1024
	ja	.bad
	xor	ecx,ecx
	xor	edx,edx
.to:
	cmp	ecx,esi
	jae	.done
	movzx	eax,byte [rdi+rcx]
	cmp	al,0x21
	jb	.bad
	cmp	al,0x7E
	ja	.bad
	cmp	al,'?'
	je	.bad				; the query is the request's
	cmp	al,'{'
	jne	.to_next
	lea	eax,[rcx+3]
	cmp	eax,esi
	ja	.to_next
	cmp	word [rdi+rcx+1],'*}'
	jne	.to_next
	inc	edx
	cmp	edx,1
	ja	.bad
.to_next:
	inc	ecx
	jmp	.to
.bad:
	mov	rdi,rbx
	call	arg_value_span
	mov	edx,[rbx+A_LINE]
	call	cfg_error
	out_lit 'a rewrite is `rewrite path /from/{*} -> /to/{*}` (paths, the source ending with {*}), or `rewrite path ~REGEX -> /to/$1`'
	call	cfg_diag_end
	call	cfg_error_limit
.done:
	pop	rbx
	ret
; rdi/esi: printable, no '{' or '?'. CF otherwise.
.printable_no_star:
	xor	ecx,ecx
@@:
	cmp	ecx,esi
	jae	@f
	movzx	eax,byte [rdi+rcx]
	cmp	al,0x21
	jb	.np
	cmp	al,0x7E
	ja	.np
	cmp	al,'{'
	je	.np
	cmp	al,'?'
	je	.np
	inc	ecx
	jmp	@b
@@:
	clc
	ret
.np:
	stc
	ret

; rdi = redirect node: its target is a path or an http(s) URL, printable,
; with at most one {*}.
check_redirect_target:
	push	rbx
	mov	rbx,[rdi+N_ARGS]
	add	rbx,A_SIZE			; the target
	mov	rdi,[rbx+A_VAL]
	mov	esi,[rbx+A_VLEN]
	cmp	esi,1024
	ja	.bad
	cmp	byte [rdi],'/'
	je	.chars
	cmp	esi,8
	jb	.bad
	mov	rax,'https://'
	cmp	[rdi],rax
	je	.chars
	mov	eax,[rdi]
	cmp	eax,'http'
	jne	.bad
	cmp	word [rdi+4],':/'
	jne	.bad
	cmp	byte [rdi+6],'/'
	jne	.bad
.chars:
	xor	ecx,ecx
	xor	edx,edx				; {*} seen
.char:
	cmp	ecx,esi
	jae	.done
	movzx	eax,byte [rdi+rcx]
	cmp	al,0x21
	jb	.bad
	cmp	al,0x7E
	ja	.bad
	cmp	al,'{'
	jne	.next
	lea	eax,[rcx+3]
	cmp	eax,esi
	ja	.next
	cmp	word [rdi+rcx+1],'*}'
	jne	.next
	inc	edx
	cmp	edx,1
	ja	.bad
.next:
	inc	ecx
	jmp	.char
.bad:
	mov	rdi,rbx
	call	arg_value_span
	mov	edx,[rbx+A_LINE]
	call	cfg_error
	out_lit 'a redirect goes to a path or an http(s) URL, printable, with {*} at most once'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: `redirect 301 /new/{*}` or `redirect 308 https://example.com{*}`'
	call	cfg_note_end
	call	cfg_error_limit
.done:
	pop	rbx
	ret

; rdi = a `response rewrite` line: location auto, location FROM -> TO,
; cookie_domain FROM -> TO, cookie_path FROM -> TO. FROM and TO up to 1 KiB,
; no CR, LF or NUL.
check_resp_rewrite:
	push	rbx
	push	r12
	mov	rbx,rdi
	mov	r12,[rbx+N_ARGS]
	cmp	dword [rbx+N_ARGC],2
	jb	.bad
	mov	rdi,[r12+A_SIZE+A_VAL]
	mov	esi,[r12+A_SIZE+A_VLEN]
	cstring .w_loc, 'location',0
	lea	rdx,[.w_loc]
	call	mem_eq_cstr
	test	eax,eax
	jnz	.location
	mov	rdi,[r12+A_SIZE+A_VAL]
	mov	esi,[r12+A_SIZE+A_VLEN]
	cstring .w_cd, 'cookie_domain',0
	lea	rdx,[.w_cd]
	call	mem_eq_cstr
	test	eax,eax
	jnz	.from_to
	mov	rdi,[r12+A_SIZE+A_VAL]
	mov	esi,[r12+A_SIZE+A_VLEN]
	cstring .w_cp, 'cookie_path',0
	lea	rdx,[.w_cp]
	call	mem_eq_cstr
	test	eax,eax
	jnz	.from_to
	jmp	.bad
.location:
	cmp	dword [rbx+N_ARGC],3
	jne	.from_to
	mov	rdi,[r12+2*A_SIZE+A_VAL]
	mov	esi,[r12+2*A_SIZE+A_VLEN]
	cstring .w_auto, 'auto',0
	lea	rdx,[.w_auto]
	call	mem_eq_cstr
	test	eax,eax
	jz	.bad
	jmp	.out
.from_to:
	cmp	dword [rbx+N_ARGC],5
	jne	.bad
	cmp	dword [r12+3*A_SIZE+A_VLEN],2
	jne	.bad
	mov	rax,[r12+3*A_SIZE+A_VAL]
	cmp	word [rax],'->'
	jne	.bad
	lea	rdi,[r12+2*A_SIZE]
	call	.clean
	jc	.bad
	lea	rdi,[r12+4*A_SIZE]
	call	.clean
	jc	.bad
.out:
	pop	r12
	pop	rbx
	ret
.bad:
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	call	cfg_error
	out_lit 'response rewrite takes `location auto`, or `location`, `cookie_domain` or `cookie_path` with FROM -> TO (each up to 1 KiB)'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: `response rewrite location http://10.0.0.5:8080/ -> /`, `response rewrite cookie_domain internal.test -> example.com`'
	call	cfg_note_end
	call	cfg_error_limit
	jmp	.out
; rdi = an argument: CF when it is empty, past 1 KiB, or holds CR, LF, NUL
.clean:
	mov	ecx,[rdi+A_VLEN]
	test	ecx,ecx
	jz	.unclean
	cmp	ecx,1024
	ja	.unclean
	mov	rsi,[rdi+A_VAL]
@@:
	mov	al,[rsi]
	cmp	al,13
	je	.unclean
	cmp	al,10
	je	.unclean
	test	al,al
	jz	.unclean
	inc	rsi
	dec	ecx
	jnz	@b
	clc
	ret
.unclean:
	stc
	ret

; rdi = route: its `header` and `response header` lines. set/add take a
; name and a value, drop a name (or a prefix: x-internal-*). Names are
; lower-case tokens and never one okena owns (framing, hop-by-hop,
; forwarding); values carry no CR, LF or NUL.
check_header_ops:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r12,rdi
	mov	rbx,[r12+N_CHILD]
.node:
	test	rbx,rbx
	jz	.done
	xor	r13d,r13d			; first argument of the operation
	lea	rax,[dir_table + D_SIZE*DIR_RHEADER]
	cmp	[rbx+N_DEF],rax
	je	.op
	lea	rax,[dir_table + D_SIZE*DIR_RRESPONSE]
	cmp	[rbx+N_DEF],rax
	jne	.next
	mov	rax,[rbx+N_ARGS]		; `response rewrite ...`: its own shape
	mov	rax,[rax+A_VAL]
	cmp	byte [rax],'r'
	jne	@f
	mov	rdi,rbx
	call	check_resp_rewrite
	jmp	.next
@@:
	inc	r13d				; after "header"
	mov	rax,[rbx+N_ARGS]
	mov	rdi,[rax+A_SIZE+A_VAL]		; the operation must be there
	cmp	dword [rbx+N_ARGC],3
	jb	.shape
.op:
	imul	r14,r13,A_SIZE
	add	r14,[rbx+N_ARGS]		; operation
	mov	rdi,[r14+A_VAL]
	mov	esi,[r14+A_VLEN]
	lea	rdx,[e_header_ops]
	call	list_index
	test	eax,eax
	js	.bad_op
	mov	ecx,[rbx+N_ARGC]
	sub	ecx,r13d			; operation, name, [value]
	cmp	eax,2
	je	.drop
	cmp	ecx,3
	jne	.shape
	; the value
	mov	rdi,[r14+2*A_SIZE+A_VAL]
	mov	esi,[r14+2*A_SIZE+A_VLEN]
	cmp	esi,1024
	ja	.bad_value
	mov	edx,r13d			; (0 a request's, 1 a response's)
	call	hvar_check
	jc	.bad_var
	xor	ecx,ecx
@@:
	cmp	ecx,esi
	jae	.name
	mov	al,[rdi+rcx]
	cmp	al,13
	je	.bad_value
	cmp	al,10
	je	.bad_value
	test	al,al
	jz	.bad_value
	inc	ecx
	jmp	@b
.drop:
	cmp	ecx,2
	jne	.shape
.name:
	mov	rdi,[r14+A_SIZE+A_VAL]
	mov	esi,[r14+A_SIZE+A_VLEN]
	xor	ecx,ecx
.nchar:
	cmp	ecx,esi
	jae	.owned
	movzx	eax,byte [rdi+rcx]
	cmp	al,'*'
	jne	@f
	lea	edx,[rcx+1]
	cmp	edx,esi
	jne	.bad_name			; only a trailing *
	mov	rax,[r14+A_VAL]
	cmp	byte [rax],'d'
	jne	.bad_name			; and only for drop
	inc	ecx
	jmp	.nchar
@@:
	cmp	al,'A'
	jb	@f
	cmp	al,'Z'
	jbe	.bad_name			; lower case
@@:
	cmp	byte [http_tchar+rax],0
	je	.bad_name
	inc	ecx
	jmp	.nchar
.owned:
	test	esi,esi
	jz	.bad_name
	lea	rdx,[e_owned_headers]
	call	list_index
	test	eax,eax
	jns	.owned_name
	jmp	.next
.shape:
	mov	rdi,[rbx+N_NAME]
	mov	esi,[rbx+N_NLEN]
	mov	edx,[rbx+N_LINE]
	call	cfg_error
	out_lit 'set and add take a name and a value, drop a name'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: `header set x-env prod`, `header drop x-internal-*`, `response header set cache-control no-store`'
	call	cfg_note_end
	call	cfg_error_limit
	jmp	.next
.bad_op:
	mov	rdi,r14
	call	arg_value_span
	mov	edx,[r14+A_LINE]
	call	cfg_error
	out_lit 'a header operation is set, add or drop'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.next
.bad_name:
	lea	rdi,[r14+A_SIZE]
	call	arg_value_span
	mov	edx,[r14+A_SIZE+A_LINE]
	call	cfg_error
	out_lit 'a header name is a lower-case token (x-env); drop may end it with *'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.next
.owned_name:
	lea	rdi,[r14+A_SIZE]
	call	arg_value_span
	mov	edx,[r14+A_SIZE+A_LINE]
	call	cfg_error
	out_lit 'okena writes this header itself (framing, connection or forwarding): it cannot be changed here'
	call	cfg_diag_end
	cmp	dword [r14+A_SIZE+A_VLEN],4
	jne	@f
	mov	rax,[r14+A_SIZE+A_VAL]
	mov	eax,[rax]
	or	eax,0x20202020
	cmp	eax,'host'
	jne	@f
	call	cfg_note
	out_lit 'help: the Host a backend gets is its pool''s: `pool api { host api.example.com; server ... }`'
	call	cfg_note_end
@@:
	call	cfg_error_limit
	jmp	.next
.bad_var:
	lea	rdi,[r14+2*A_SIZE]
	call	arg_value_span
	mov	edx,[r14+2*A_SIZE+A_LINE]
	call	cfg_error
	cmp	dword [g_hv_why],2
	je	.resp_var
	out_lit 'unknown variable: a header value can use ${client.ip} ${client.country} ${client.asn} ${request.id} ${time.us} ${time.s} ${tls.ja4} ${tls.sni} ${scheme} ${method} ${host} ${target} ${path} ${query} ${query.NAME} ${header.NAME} ${cookie.NAME} ${auth.user}, and a PROXY header',27h,'s ${proxy.authority} ${proxy.unique_id} ${proxy.alpn} ${proxy.ssl_version} ${proxy.aws_vpce} ${proxy.azure_linkid} ${proxy.gcp_psc}'
	call	cfg_diag_end
	call	cfg_error_limit
	jmp	.next
.resp_var:
	out_lit 'a response header cannot read the request',27h,'s fields or cookies (${header.NAME}, ${cookie.NAME}): they are gone by then'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'help: copy it into the request instead, or use ${host}, ${path}, ${query.NAME}, ${auth.user}, which a response can read'
	call	cfg_note_end
	call	cfg_error_limit
	jmp	.next
.bad_value:
	lea	rdi,[r14+2*A_SIZE]
	call	arg_value_span
	mov	edx,[r14+2*A_SIZE+A_LINE]
	call	cfg_error
	out_lit 'a header value is at most 1024 bytes, without CR, LF or NUL'
	call	cfg_diag_end
	call	cfg_error_limit
.next:
	mov	rbx,[rbx+N_NEXT]
	jmp	.node
.done:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

enumdef e_owned_headers, 'host', 'content-length', 'transfer-encoding', 'connection', 'keep-alive', \
	'upgrade', 'te', 'trailer', 'proxy-connection', 'expect', 'x-forwarded-for', \
	'x-forwarded-proto', 'x-forwarded-host', 'forwarded', 'x-request-id'

; rdi = node. eax = its arguments that are not key=value (they come first).
positional_count:
	mov	rdx,[rdi+N_ARGS]
	mov	ecx,[rdi+N_ARGC]
	xor	eax,eax
@@:
	cmp	eax,ecx
	jae	@f
	cmp	dword [rdx+A_KIND],ARG_KV
	je	@f
	inc	eax
	add	rdx,A_SIZE
	jmp	@b
@@:
	ret

; rdi/esi = "200" or "200..299". eax = low, edx = high (100 .. 599, low
; <= high). CF on error.
parse_statuses:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	mov	r13d,esi
	xor	ebx,ebx
@@:
	cmp	ebx,r13d
	jae	@f
	cmp	byte [r12+rbx],'.'
	je	@f
	inc	ebx
	jmp	@b
@@:
	mov	rdi,r12
	mov	esi,ebx
	call	parse_decimal
	jc	.bad
	cmp	rax,100
	jb	.bad
	cmp	rax,599
	ja	.bad
	mov	r8d,eax
	mov	edx,eax
	cmp	ebx,r13d
	je	.ok
	lea	eax,[rbx+2]
	cmp	eax,r13d
	jae	.bad
	cmp	byte [r12+rbx+1],'.'
	jne	.bad
	lea	rdi,[r12+rbx+2]
	mov	esi,r13d
	sub	esi,ebx
	sub	esi,2
	push	r8
	call	parse_decimal
	pop	r8
	jc	.bad
	cmp	rax,599
	ja	.bad
	cmp	eax,r8d
	jb	.bad
	mov	edx,eax
.ok:
	mov	eax,r8d
	clc
	jmp	.out
.bad:
	stc
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = pool, rsi = server node. Reports when an earlier server has the
; same address text.
check_duplicate_server:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	mov	r13,rsi
	mov	rbx,[r12+N_CHILD]
.next:
	cmp	rbx,r13
	je	.done
	lea	rax,[dir_table + D_SIZE*DIR_SERVER]
	cmp	[rbx+N_DEF],rax
	jne	.skip
	mov	rdi,[rbx+N_ARGS]
	mov	rsi,[r13+N_ARGS]
	call	same_arg_value
	jc	.dup
.skip:
	mov	rbx,[rbx+N_NEXT]
	jmp	.next
.dup:
	mov	rdi,[r13+N_ARGS]
	call	arg_value_span
	mov	rax,[r13+N_ARGS]
	mov	edx,[rax+A_LINE]
	call	cfg_error
	out_lit 'server '
	mov	rax,[r13+N_ARGS]
	mov	rsi,[rax+A_VAL]
	mov	edx,[rax+A_VLEN]
	call	cfg_quote
	out_lit ' is listed twice in this pool'
	call	cfg_diag_end
	call	cfg_note
	out_lit 'note: first listed on line '
	mov	eax,[rbx+N_LINE]
	call	out_u64
	call	cfg_note_end
	call	cfg_error_limit
.done:
	pop	r13
	pop	r12
	pop	rbx
	ret

; `to a b a`: rdi = `to` node.
check_duplicate_servers_args:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	mov	r13d,1
.outer:
	cmp	r13d,[r12+N_ARGC]
	jae	.done
	xor	ebx,ebx
.inner:
	cmp	ebx,r13d
	jae	.advance
	imul	rdi,rbx,A_SIZE
	add	rdi,[r12+N_ARGS]
	imul	rsi,r13,A_SIZE
	add	rsi,[r12+N_ARGS]
	call	same_arg_value
	jc	.dup
	inc	ebx
	jmp	.inner
.dup:
	imul	rdi,r13,A_SIZE
	add	rdi,[r12+N_ARGS]
	push	rdi
	call	arg_value_span
	mov	rax,[rsp]
	mov	edx,[rax+A_LINE]
	call	cfg_error
	out_lit 'address '
	mov	rax,[rsp]
	mov	rsi,[rax+A_VAL]
	mov	edx,[rax+A_VLEN]
	call	cfg_quote
	out_lit ' is listed twice'
	call	cfg_diag_end
	call	cfg_error_limit
	pop	rdi
.advance:
	inc	r13d
	jmp	.outer
.done:
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi, rsi = args. CF when their values are the same text.
same_arg_value:
	mov	eax,[rdi+A_VLEN]
	cmp	eax,[rsi+A_VLEN]
	jne	.no
	mov	rdi,[rdi+A_VAL]
	mov	rsi,[rsi+A_VAL]
	mov	edx,eax
	call	mem_eq
	test	eax,eax
	jz	.no
	stc
	ret
.no:
	clc
	ret

; pool_used's comparison: rdi = an argument naming a pool, r12 = the pool's
; name argument (CF when the same), or 0: the name is noted, CF clear.
pool_ref:
	test	r12,r12
	jz	@f
	mov	rsi,r12
	jmp	same_arg_value
@@:
	mov	rsi,[rdi+A_VAL]
	mov	edx,[rdi+A_VLEN]
	; rsi/edx = a pool's name: into NI_USED once. Keeps r8-r11.
pool_note:
	push	r8
	push	r9
	push	r10
	push	r11
	push	rsi
	push	rdx
	mov	edi,NI_USED
	xor	ecx,ecx
	call	ni_find
	pop	rdx
	pop	rsi
	test	rax,rax
	jnz	@f
	mov	edi,NI_USED
	xor	ecx,ecx
	xor	r8d,r8d
	call	ni_add
@@:
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	clc
	ret

; Warn about pools no listener uses.
check_unused_pools:
	push	rbx
	push	r12
	; one walk notes every pool named (NI_USED); then each pool is looked up
	xor	edi,edi
	cmp	[g_ni_full],edi
	jne	@f
	call	pool_used
@@:
	mov	rax,[g_cfg_root]
	mov	rbx,[rax+N_CHILD]
.next:
	test	rbx,rbx
	jz	.done
	lea	rax,[dir_table + D_SIZE*DIR_POOL]
	cmp	[rbx+N_DEF],rax
	jne	.skip
	cmp	dword [g_ni_full],0
	jne	.walk
	mov	rax,[rbx+N_ARGS]
	mov	rsi,[rax+A_VAL]
	mov	edx,[rax+A_VLEN]
	mov	edi,NI_USED
	xor	ecx,ecx
	call	ni_find
	test	rax,rax
	jnz	.skip
	cmp	dword [g_ni_full],0
	je	.unused
.walk:
	mov	rdi,rbx
	call	pool_used
	jc	.skip
.unused:
	mov	r12,[rbx+N_ARGS]
	mov	rdi,r12
	call	arg_value_span
	mov	edx,[r12+A_LINE]
	call	cfg_warning
	out_lit 'pool '
	mov	rsi,[r12+A_VAL]
	mov	edx,[r12+A_VLEN]
	call	cfg_quote
	out_lit ' is not used by any listener'
	call	cfg_diag_end
.skip:
	mov	rbx,[rbx+N_NEXT]
	jmp	.next
.done:
	pop	r12
	pop	rbx
	ret

; rdi = pool node. CF when some `to pool NAME` names it. With rdi = 0, each
; pool named anywhere is noted in the index (NI_USED), and CF is clear.
pool_used:
	push	rbx
	push	r12
	push	r13
	xor	r12d,r12d
	test	rdi,rdi
	jz	@f
	mov	r12,[rdi+N_ARGS]
@@:
	mov	rax,[g_cfg_root]
	mov	rbx,[rax+N_CHILD]
.next:
	test	rbx,rbx
	jz	.no
	lea	rax,[dir_table + D_SIZE*DIR_HTTP]
	cmp	[rbx+N_DEF],rax
	je	.http
	lea	rax,[dir_table + D_SIZE*DIR_UDP]
	cmp	[rbx+N_DEF],rax
	je	.l4
	lea	rax,[dir_table + D_SIZE*DIR_TCP]
	cmp	[rbx+N_DEF],rax
	jne	.skip
.l4:
	mov	rdi,rbx
	call	.uses
	jc	.yes
	mov	rdi,rbx
	call	.uses_pt
	jc	.yes
	jmp	.skip
.http:
	mov	r13,[rbx+N_CHILD]
.route:
	test	r13,r13
	jz	.skip
	lea	rax,[dir_table + D_SIZE*DIR_HOST]
	cmp	[r13+N_DEF],rax
	je	.host
	mov	rdi,r13
	push	r13
	call	.uses
	pop	r13
	jc	.yes
.route_next:
	mov	r13,[r13+N_NEXT]
	jmp	.route
.host:
	; the routes of a host block
	push	r13
	mov	r13,[r13+N_CHILD]
.host_route:
	test	r13,r13
	jz	.host_done
	mov	rdi,r13
	push	r13
	call	.uses
	pop	r13
	jc	.host_yes
	mov	r13,[r13+N_NEXT]
	jmp	.host_route
.host_yes:
	pop	r13
	jmp	.yes
.host_done:
	pop	r13
	jmp	.route_next
; rdi = tcp listener: CF when its tls passthrough sends to this pool (r12)
.uses_pt:
	call	listener_passthrough
	test	rax,rax
	jz	.not
	mov	r13,[rax+N_CHILD]
.pt_line:
	test	r13,r13
	jz	.not
	cmp	dword [r13+N_ARGC],3
	jb	.pt_next			; default reject
	mov	ecx,[r13+N_ARGC]		; ... to pool POOL: the last
	dec	ecx
	imul	rcx,rcx,A_SIZE
	mov	rdi,[r13+N_ARGS]
	add	rdi,rcx
	push	r13
	call	pool_ref
	pop	r13
	jc	.pt_yes
.pt_next:
	mov	r13,[r13+N_NEXT]
	jmp	.pt_line
.pt_yes:
	stc
	ret
; rdi = node with a `to`: CF when it is `to pool` + this pool (r12)
.uses:
	push	rbx
	mov	rbx,rdi
	call	.uses_one
	jc	.uses_out
	mov	rbx,[rbx+N_CHILD]
.uses_block:
	test	rbx,rbx
	jz	.uses_none
	lea	rax,[dir_table + D_SIZE*DIR_MATCH]
	cmp	[rbx+N_DEF],rax
	jne	.uses_next
	mov	rdi,rbx
	call	.uses_one
	jc	.uses_out
.uses_next:
	mov	rbx,[rbx+N_NEXT]
	jmp	.uses_block
.uses_none:
	clc
.uses_out:
	pop	rbx
	ret
.uses_one:
	push	rdi
	call	.uses_to
	pop	rdi
	jc	.used
	push	rdi
	mov	ecx,DIR_MIRROR			; `mirror pool NAME`
	call	find_child
	pop	rdi
	test	rax,rax
	jz	.uses_auth
	mov	rcx,[rax+N_ARGS]
	cmp	dword [rax+N_ARGC],2
	jb	.uses_auth
	push	rdi
	lea	rdi,[rcx+A_SIZE]
	call	pool_ref
	pop	rdi
	jc	.used
.uses_auth:
	push	rdi
	mov	ecx,DIR_SPLIT			; `split NAME=N% ...`: its keys
	call	find_child
	pop	rdi
	test	rax,rax
	jz	.uses_auth2
	mov	ecx,[rax+N_ARGC]
	mov	r8,[rax+N_ARGS]
.split_arg:
	test	ecx,ecx
	jz	.uses_auth2
	cmp	dword [r8+A_KIND],ARG_KV
	jne	.split_next
	mov	edx,[r8+A_KLEN]
	test	r12,r12
	jnz	@f
	push	rdi
	push	rcx
	mov	rsi,[r8+A_KEY]
	call	pool_note
	pop	rcx
	pop	rdi
	jmp	.split_next
@@:
	cmp	edx,[r12+A_VLEN]
	jne	.split_next
	push	rdi
	push	rcx
	mov	rsi,[r8+A_KEY]
	mov	rdi,[r12+A_VAL]
	mov	ecx,edx
	repe	cmpsb
	pop	rcx
	pop	rdi
	jne	.split_next
	stc
	ret
.split_next:
	add	r8,A_SIZE
	dec	ecx
	jmp	.split_arg
.uses_auth2:
	mov	ecx,DIR_AUTH			; `auth forward pool=NAME`
	call	find_child
	test	rax,rax
	jz	.not
	mov	rdi,rax
	lea	rsi,[str_key_pool]
	call	node_option
	test	rax,rax
	jz	.not
	mov	rdi,rax
	jmp	pool_ref
.used:
	ret
.uses_to:
	mov	ecx,DIR_TO
	call	find_child
	test	rax,rax
	jz	.not
	cmp	dword [rax+N_ARGC],2
	jne	.not
	mov	r13,[rax+N_ARGS]
	mov	rdi,[r13+A_VAL]
	mov	esi,[r13+A_VLEN]
	lea	rdx,[str_pool_word]
	call	mem_eq_cstr
	test	eax,eax
	jz	.not
	lea	rdi,[r13+A_SIZE]
	jmp	pool_ref
.not:
	clc
	ret
.skip:
	mov	rbx,[rbx+N_NEXT]
	jmp	.next
.yes:
	stc
	jmp	.out
.no:
	clc
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

bss
	g_chk_tls_listener	dq ?
end bss

; rdi = listener node: rax = its `tls passthrough` block, or 0.
listener_passthrough:
	mov	ecx,DIR_TLS
	call	find_child
	test	rax,rax
	jz	.no
	cmp	dword [rax+N_ARGC],0
	jne	.yes
.no:
	xor	eax,eax
.yes:
	ret

cstring str_to_word, 'to',0
cstring str_reject_word, 'reject',0

; rdi = listener node, rsi = its `tls passthrough` block.
check_passthrough:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12,rdi
	mov	rbx,rsi
	lea	rax,[dir_table + D_SIZE*DIR_TCP]
	cmp	[r12+N_DEF],rax
	je	@f
	lea	rax,[dir_table + D_SIZE*DIR_UDP]
	cmp	[r12+N_DEF],rax
	je	@f
	mov	rdi,rbx
	lea	rsi,[str_pt_http]
	call	.at_node
	jmp	.done
@@:
	mov	rdi,r12				; the pools come from sni: no `to`
	mov	ecx,DIR_TO
	call	find_child
	test	rax,rax
	jz	@f
	mov	rdi,rax
	lea	rsi,[str_pt_to]
	call	.at_node
@@:
	mov	rdi,rbx
	mov	ecx,DIR_CERT
	call	find_child
	test	rax,rax
	jnz	.has_cert
	mov	rdi,rbx
	mov	ecx,DIR_KEY
	call	find_child
	test	rax,rax
	jz	.lines
.has_cert:
	mov	rdi,rax
	lea	rsi,[str_pt_cert]
	call	.at_node
.lines:
	xor	r15d,r15d			; sni lines
	mov	r13,[rbx+N_CHILD]
.line:
	test	r13,r13
	jz	.lines_done
	lea	rax,[dir_table + D_SIZE*DIR_SNI]
	cmp	[r13+N_DEF],rax
	jne	.default_line
	inc	r15d
	mov	ecx,[r13+N_ARGC]		; NAME... to pool POOL
	sub	ecx,3
	imul	rcx,rcx,A_SIZE
	add	rcx,[r13+N_ARGS]
	mov	r14,rcx
	call	.to_pool
	jmp	.next_line
.default_line:
	lea	rax,[dir_table + D_SIZE*DIR_DEFAULT]
	cmp	[r13+N_DEF],rax
	jne	.next_line
	mov	r14,[r13+N_ARGS]
	cmp	dword [r13+N_ARGC],1
	jne	.default_to
	mov	rdi,[r14+A_VAL]
	mov	esi,[r14+A_VLEN]
	lea	rdx,[str_reject_word]
	call	mem_eq_cstr
	test	eax,eax
	jnz	.next_line
	mov	rdi,r13
	lea	rsi,[str_pt_default]
	call	.at_node
	jmp	.next_line
.default_to:
	cmp	dword [r13+N_ARGC],3
	jne	.bad_default
	call	.to_pool
	inc	r15d				; (a default to a pool is enough on its own)
	jmp	.next_line
.bad_default:
	mov	rdi,r13
	lea	rsi,[str_pt_default]
	call	.at_node
.next_line:
	mov	r13,[r13+N_NEXT]
	jmp	.line
.lines_done:
	test	r15d,r15d
	jnz	.done
	mov	rdi,rbx
	lea	rsi,[str_pt_none]
	call	.at_node
.done:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; r13 = the line, r14 = its "to": "to pool POOL", the pool defined.
.to_pool:
	mov	rdi,[r14+A_VAL]
	mov	esi,[r14+A_VLEN]
	lea	rdx,[str_to_word]
	call	mem_eq_cstr
	test	eax,eax
	jz	.form
	mov	rdi,[r14+A_SIZE+A_VAL]
	mov	esi,[r14+A_SIZE+A_VLEN]
	lea	rdx,[str_pool_word]
	call	mem_eq_cstr
	test	eax,eax
	jz	.form
	mov	rdi,[r14+2*A_SIZE+A_VAL]
	mov	esi,[r14+2*A_SIZE+A_VLEN]
	call	pool_find
	test	rax,rax
	jnz	.pool_ok
	lea	rdi,[r14+2*A_SIZE]
	call	arg_value_span
	mov	edx,[r14+2*A_SIZE+A_LINE]
	call	cfg_error
	out_lit 'there is no pool named '
	mov	rsi,[r14+2*A_SIZE+A_VAL]
	mov	edx,[r14+2*A_SIZE+A_VLEN]
	call	cfg_quote
	call	cfg_diag_end
	call	cfg_error_limit
.pool_ok:
	ret
.form:
	mov	rdi,r13
	lea	rsi,[str_pt_form]
; rdi = node, rsi = message (C string): an error there.
.at_node:
	push	rsi
	mov	rax,rdi
	mov	rdi,[rax+N_NAME]
	mov	esi,[rax+N_NLEN]
	mov	edx,[rax+N_LINE]
	call	cfg_error
	pop	rsi
	call	out_cstr
	call	cfg_diag_end
	call	cfg_error_limit
	ret

cstring str_pt_http, 'tls passthrough routes TCP connections: it belongs in a tcp listener',0
cstring str_pt_to, 'a tls passthrough listener sends each connection where its sni lines say: no `to` here',0
cstring str_pt_cert, 'tls passthrough does not decrypt: no certificate or key here',0
cstring str_pt_form, 'write it as: sni NAME... to pool POOL',0
cstring str_pt_default, 'write it as: default reject, or default to pool POOL',0
cstring str_pt_none, 'tls passthrough needs an `sni NAME... to pool POOL` line, or a `default to pool POOL`',0

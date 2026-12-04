; `map NAME ${SOURCE} [file=PATH] [default=VALUE] [KEY=VALUE ...]`: a table
; from one value of a request to another, read as ${map.NAME} in header values
; and redirects and as `match map.NAME=VALUE` (nginx's map and geo, HAProxy's
; map files):
;
;   map tenant ${host} file=/etc/okena/tenants.map default=public
;   map office ${client.ip} 10.0.0.0/8=hq 192.168.10.0/24=lab default=remote
;   map backend ${cookie.beta} on=beta default=stable
;
; A file holds `KEY VALUE` lines (# begins a comment; `default VALUE` too).
; KEY is a value exactly (one lookup, however many: a table built at load),
; `*.example.com` and `prefix*` (the first that fits, in their order), or a
; CIDR when SOURCE is an address (the longest that holds). Keys and values
; from the request are compared without case. What fits none is the default
; (empty when there is none). SOURCE is any ${...} but another map.

MQ_NLEN		:= 0				; d
MQ_NAME		:= 8				; q
MQ_SRC		:= 16				; d: its HV_*
MQ_SNLEN	:= 20				; d: its NAME after a prefix (header., cookie.)
MQ_SNAME	:= 24				; q
MQ_DLEN		:= 32				; d: the default
MQ_DEF		:= 40				; q
MQ_SLOT0	:= 48				; d: its first slot in g_map_slots
MQ_MASK		:= 52				; d: its slots - 1, -1 none
MQ_WFIRST	:= 56				; d: wildcards: first in g_mpe
MQ_WN		:= 60				; d
MQ_CFIRST	:= 64				; d: CIDRs: first in g_mpc
MQ_CN		:= 68				; d
MQ_SIZE		:= 72
MAX_MAPS	:= 256

MW_KEY		:= 0				; q
MW_KLEN		:= 8				; d
MW_VLEN		:= 12				; d
MW_VAL		:= 16				; q
MW_KIND		:= 24				; d: 0 exact, 1 *.suffix (and the name itself), 2 prefix*
MW_SIZE		:= 32
MAX_MPE		:= 1 shl 16			; the entries of every map
MAX_MSLOTS	:= 1 shl 17
MC_TRS		:= TR_SIZE			; a CIDR entry: its range, then its value
MWC_VLEN	:= TR_SIZE
MWC_VAL		:= TR_SIZE + 8
MWC_SIZE	:= TR_SIZE + 16
MAX_MPC		:= 8192
MAP_TMP		:= 256

bss
	align 8
	g_plan_maps	dd ?
	g_plan_mpe	dd ?			; entries in use
	g_plan_mslots	dd ?
	g_plan_mpc	dd ?
	g_map_tmp	rb MAP_TMP
	g_map_tr	rb TR_SIZE
	align 8
	g_maps:		rb MQ_SIZE * MAX_MAPS
	g_mpe:		rb MW_SIZE * MAX_MPE
	g_mpc:		rb MWC_SIZE * MAX_MPC
	g_map_slots	rd MAX_MSLOTS		; an exact key's entry + 1, 0 empty
end bss

; ------------------------------------------------------------ the plan

; r8/r9d = a map's name: CF when no `map` of the configuration has it. Keeps
; all but flags. (The checker asks before any map is compiled: the nodes.)
map_name_known:
	push	rax
	push	rcx
	push	rsi
	push	rdi
	mov	rax,[g_cfg_root]
	mov	rax,[rax+N_CHILD]
.node:
	test	rax,rax
	jz	.no
	lea	rcx,[dir_table + D_SIZE*DIR_MAP]
	cmp	[rax+N_DEF],rcx
	jne	.next
	mov	rcx,[rax+N_ARGS]
	cmp	[rcx+A_VLEN],r9d
	jne	.next
	push	rax
	mov	rsi,[rcx+A_VAL]
	mov	rdi,r8
	mov	ecx,r9d
	repe	cmpsb
	pop	rax
	je	.yes
.next:
	mov	rax,[rax+N_NEXT]
	jmp	.node
.yes:
	clc
	jmp	.out
.no:
	stc
.out:
	pop	rdi
	pop	rsi
	pop	rcx
	pop	rax
	ret

; rbx = a `map` node: its table
compile_map:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	eax,[g_plan_maps]
	cmp	eax,MAX_MAPS
	jae	plan_bad_map
	inc	dword [g_plan_maps]
	imul	r12,rax,MQ_SIZE
	lea	r12,[g_maps+r12]
	mov	rdi,r12
	mov	ecx,MQ_SIZE
	xor	eax,eax
	rep	stosb
	mov	dword [r12+MQ_MASK],-1
	cmp	dword [rbx+N_ARGC],2
	jb	plan_bad_map
	mov	r13,[rbx+N_ARGS]
	mov	rax,[r13+A_VAL]			; its name
	mov	[r12+MQ_NAME],rax
	mov	eax,[r13+A_VLEN]
	test	eax,eax
	jz	plan_bad_map
	mov	[r12+MQ_NLEN],eax
	; its source: ${...}, not a map
	cmp	dword [r13+A_SIZE+A_KIND],ARG_KV
	je	plan_bad_map
	mov	rsi,[r13+A_SIZE+A_VAL]
	mov	ecx,[r13+A_SIZE+A_VLEN]
	cmp	ecx,4
	jb	plan_bad_map
	cmp	word [rsi],'${'
	jne	plan_bad_map
	cmp	byte [rsi+rcx-1],'}'
	jne	plan_bad_map
	add	rsi,2
	sub	ecx,2
	call	hvar_parse
	jc	plan_bad_map
	inc	edx
	add	edx,2
	cmp	edx,[r13+A_SIZE+A_VLEN]
	jne	plan_bad_map			; (the whole of it one variable)
	cmp	eax,HV_MAP
	je	plan_bad_map
	mov	[r12+MQ_SRC],eax
	mov	[r12+MQ_SNAME],r8
	mov	[r12+MQ_SNLEN],r9d
	call	hvar_need
	; the entries: the file's, then KEY=VALUE, default=
	mov	eax,[g_plan_mpe]
	mov	r14d,eax			; this map's first entry
	mov	eax,[g_plan_mpc]
	mov	[r12+MQ_CFIRST],eax
	mov	rdi,rbx
	cstring str_key_mapfile, 'file',0
	lea	rsi,[str_key_mapfile]
	call	node_option
	test	rax,rax
	jz	.inline
	call	dx_file
	jc	plan_bad_map_file
	call	map_file_lines
.inline:
	mov	ecx,2
.arg:
	cmp	ecx,[rbx+N_ARGC]
	jae	.args_done
	imul	rax,rcx,A_SIZE
	add	rax,[rbx+N_ARGS]
	inc	ecx
	push	rcx
	cmp	dword [rax+A_KIND],ARG_KV
	jne	.split
	mov	rsi,[rax+A_KEY]
	mov	ecx,[rax+A_KLEN]
	mov	rdx,[rax+A_VAL]
	mov	r8d,[rax+A_VLEN]
	jmp	.pair
.split:						; (a key the lexer takes for no name:
	mov	rsi,[rax+A_VAL]			; 10.0.0.0/8=lab, *.bot=bot)
	mov	r8d,[rax+A_VLEN]
	xor	ecx,ecx
@@:
	cmp	ecx,r8d
	jae	plan_bad_map
	cmp	byte [rsi+rcx],'='
	je	@f
	inc	ecx
	jmp	@b
@@:
	lea	rdx,[rsi+rcx+1]
	sub	r8d,ecx
	dec	r8d
.pair:
	cmp	ecx,4
	jne	.not_file
	cmp	dword [rsi],'file'
	je	.next_arg
.not_file:
	call	map_add
.next_arg:
	pop	rcx
	jmp	.arg
.args_done:
	; the exact keys into a table twice their number (a power of two)
	mov	eax,[g_plan_mpe]
	sub	eax,r14d
	mov	r15d,eax			; this map's entries (the wildcards' too)
	test	eax,eax
	jz	.wild
	lea	ecx,[rax*2]
	mov	edx,4
@@:
	cmp	edx,ecx
	jae	@f
	shl	edx,1
	jmp	@b
@@:
	mov	eax,[g_plan_mslots]
	lea	ecx,[rax+rdx]
	cmp	ecx,MAX_MSLOTS
	ja	plan_bad_map
	mov	[g_plan_mslots],ecx
	mov	[r12+MQ_SLOT0],eax
	dec	edx
	mov	[r12+MQ_MASK],edx
	xor	ecx,ecx
.place:
	cmp	ecx,r15d
	jae	.wild
	lea	eax,[r14+rcx]
	imul	r8,rax,MW_SIZE
	lea	r8,[g_mpe+r8]
	cmp	dword [r8+MW_KIND],0
	jne	.next_place
	push	rcx
	mov	rsi,[r8+MW_KEY]
	mov	ecx,[r8+MW_KLEN]
	call	map_hash
	pop	rcx
.probe:
	and	eax,[r12+MQ_MASK]
	mov	edx,[r12+MQ_SLOT0]
	add	edx,eax
	cmp	dword [g_map_slots+rdx*4],0
	je	.free
	inc	eax
	jmp	.probe
.free:
	lea	eax,[r14+rcx+1]
	mov	[g_map_slots+rdx*4],eax
.next_place:
	inc	ecx
	jmp	.place
.wild:
	mov	[r12+MQ_WFIRST],r14d		; (scanned in order: exact ones skipped)
	mov	[r12+MQ_WN],r15d
	mov	eax,[g_plan_mpc]
	sub	eax,[r12+MQ_CFIRST]
	mov	[r12+MQ_CN],eax
	cmp	dword [g_map_anyw],0
	jne	@f
	mov	dword [r12+MQ_WN],0		; (no wildcard among them: not scanned)
@@:
	mov	dword [g_map_anyw],0
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

bss
	g_map_anyw	dd ?
end bss

; rax = a file's text, rdx its length: its `KEY VALUE` lines added (r12 = the map)
map_file_lines:
	push	r13
	push	r14
	mov	rsi,rax
	lea	r13,[rax+rdx]
.line:
	cmp	rsi,r13
	jae	.out
	; past blanks
	cmp	byte [rsi],' '
	je	.blank
	cmp	byte [rsi],9
	je	.blank
	cmp	byte [rsi],13
	je	.blank
	cmp	byte [rsi],10
	jne	@f
.blank:
	inc	rsi
	jmp	.line
@@:
	cmp	byte [rsi],'#'
	je	.skip_line
	mov	r14,rsi				; the key: to a blank
@@:
	cmp	rsi,r13
	jae	plan_bad_map_file
	movzx	eax,byte [rsi]
	cmp	al,' '
	je	@f
	cmp	al,9
	je	@f
	cmp	al,10
	je	plan_bad_map_file
	inc	rsi
	jmp	@b
@@:
	mov	rcx,rsi
	sub	rcx,r14
@@:
	cmp	rsi,r13				; then blanks
	jae	plan_bad_map_file
	cmp	byte [rsi],' '
	je	.b2
	cmp	byte [rsi],9
	jne	@f
.b2:
	inc	rsi
	jmp	@b
@@:
	mov	rdx,rsi				; the value: to the line's end, less blanks
@@:
	cmp	rsi,r13
	jae	@f
	cmp	byte [rsi],10
	je	@f
	inc	rsi
	jmp	@b
@@:
	mov	r8,rsi
.trim:
	cmp	r8,rdx
	jbe	plan_bad_map_file
	movzx	eax,byte [r8-1]
	cmp	al,' '
	je	.t
	cmp	al,9
	je	.t
	cmp	al,13
	jne	@f
.t:
	dec	r8
	jmp	.trim
@@:
	sub	r8,rdx
	push	rsi
	mov	rsi,r14
	call	map_add
	pop	rsi
	jmp	.line
.skip_line:
	cmp	rsi,r13
	jae	.out
	cmp	byte [rsi],10
	je	.line
	inc	rsi
	jmp	.skip_line
.out:
	pop	r14
	pop	r13
	ret

; rsi/ecx = a key, rdx/r8d = its value, r12 = the map: an entry (`default`:
; the default; a CIDR when the source is an address). Keeps rbx, r12-r15.
map_add:
	cmp	ecx,7
	jne	.not_default
	cmp	dword [rsi],'defa'
	jne	.not_default
	cmp	word [rsi+4],'ul'
	jne	.not_default
	cmp	byte [rsi+6],'t'
	jne	.not_default
	mov	[r12+MQ_DEF],rdx
	mov	[r12+MQ_DLEN],r8d
	ret
.not_default:
	test	ecx,ecx
	jz	plan_bad_map
	cmp	dword [r12+MQ_SRC],HV_CLIENT_IP
	jne	.entry
	; a CIDR
	mov	eax,[g_plan_mpc]
	cmp	eax,MAX_MPC
	jae	plan_bad_map
	inc	dword [g_plan_mpc]
	imul	r9,rax,MWC_SIZE
	lea	r9,[g_mpc+r9]
	mov	[r9+MWC_VAL],rdx
	mov	[r9+MWC_VLEN],r8d
	mov	rdi,rsi
	mov	esi,ecx
	mov	rdx,r9
	call	parse_cidr
	jc	plan_bad_map
	ret
.entry:
	mov	eax,[g_plan_mpe]
	cmp	eax,MAX_MPE
	jae	plan_bad_map
	inc	dword [g_plan_mpe]
	imul	r9,rax,MW_SIZE
	lea	r9,[g_mpe+r9]
	mov	[r9+MW_VAL],rdx
	mov	[r9+MW_VLEN],r8d
	mov	dword [r9+MW_KIND],0
	cmp	ecx,2
	jb	.exact
	cmp	word [rsi],'*.'
	jne	@f
	mov	dword [r9+MW_KIND],1
	add	rsi,2				; (the suffix, without "*.")
	sub	ecx,2
	mov	dword [g_map_anyw],1
	jmp	.exact
@@:
	cmp	byte [rsi+rcx-1],'*'
	jne	.exact
	mov	dword [r9+MW_KIND],2
	dec	ecx
	mov	dword [g_map_anyw],1
.exact:
	mov	[r9+MW_KEY],rsi
	mov	[r9+MW_KLEN],ecx
	ret

plan_bad_map:
	call	log_begin
	out_lit 'map NAME ${SOURCE} [file=PATH] [default=VALUE] [KEY=VALUE...]: a name, one variable but a map, KEY exact, *.suffix, prefix* or a CIDR (for ${client.ip}); 256 maps, 64K entries, 8K ranges'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process
plan_bad_map_file:
	call	log_begin
	out_lit 'map file=: a file that can be read, of KEY VALUE lines (# begins a comment)'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

; rsi/ecx = text: eax = its hash, case aside (FNV-1a). Keeps all but rax.
map_hash:
	push	rcx
	push	rdx
	push	rsi
	mov	eax,0x811C9DC5
.b:
	test	ecx,ecx
	jz	.out
	movzx	edx,byte [rsi]
	cmp	dl,'A'
	jb	@f
	cmp	dl,'Z'
	ja	@f
	or	dl,0x20
@@:
	xor	eax,edx
	imul	eax,eax,0x01000193
	inc	rsi
	dec	ecx
	jmp	.b
.out:
	pop	rsi
	pop	rdx
	pop	rcx
	ret

; ------------------------------------------------------------ requests

; r8/r9d = a map's name: rax = it, 0 none. Keeps all but rax.
map_find:
	push	rcx
	push	rsi
	push	rdi
	xor	ecx,ecx
.m:
	cmp	ecx,[g_plan_maps]
	jae	.none
	imul	rax,rcx,MQ_SIZE
	lea	rax,[g_maps+rax]
	inc	ecx
	cmp	[rax+MQ_NLEN],r9d
	jne	.m
	push	rcx
	mov	rsi,[rax+MQ_NAME]
	mov	rdi,r8
	mov	ecx,r9d
	repe	cmpsb
	pop	rcx
	jne	.m
	jmp	.out
.none:
	xor	eax,eax
.out:
	pop	rdi
	pop	rsi
	pop	rcx
	ret

; hv_value's ${map.NAME}: r8/r9d = NAME, r12d = the side, ebx, r15: rsi/ecx =
; its value. Keeps rbx, rdi, r12, r13, r15.
map_value:
	call	map_find
	test	rax,rax
	jz	.none
	push	rdi
	push	r14
	mov	r14,rax				; the map
	mov	eax,[r14+MQ_SRC]
	mov	r8,[r14+MQ_SNAME]
	mov	r9d,[r14+MQ_SNLEN]
	call	hv_value			; its source's value
	cmp	ecx,MAP_TMP
	ja	.default			; (longer than any key worth keeping)
	lea	rdi,[g_map_tmp]
	push	rcx
	rep	movsb
	pop	rcx
	lea	rsi,[g_map_tmp]
	; a CIDR map: the longest range that holds
	cmp	dword [r14+MQ_CN],0
	je	.exact
	push	rsi
	push	rcx
	mov	rdi,rsi
	mov	esi,ecx
	lea	rdx,[g_map_tr]
	call	parse_cidr
	pop	rcx
	pop	rsi
	jc	.default
	call	map_cidr
	jnc	.found_v
	jmp	.default
.exact:
	cmp	dword [r14+MQ_MASK],-1
	je	.default
	call	map_hash
.probe:
	and	eax,[r14+MQ_MASK]
	mov	edx,[r14+MQ_SLOT0]
	add	edx,eax
	mov	edx,[g_map_slots+rdx*4]
	test	edx,edx
	jz	.wildcards
	dec	edx
	imul	r8,rdx,MW_SIZE
	lea	r8,[g_mpe+r8]
	cmp	[r8+MW_KLEN],ecx
	jne	.next
	push	rsi
	push	rcx
	mov	rdi,[r8+MW_KEY]
	call	map_eq
	pop	rcx
	pop	rsi
	je	.found
.next:
	inc	eax
	jmp	.probe
.wildcards:
	mov	edx,[r14+MQ_WN]
	test	edx,edx
	jz	.default
	mov	eax,[r14+MQ_WFIRST]
	imul	r8,rax,MW_SIZE
	lea	r8,[g_mpe+r8]
.w:
	mov	eax,[r8+MW_KIND]
	test	eax,eax
	jz	.w_next
	mov	r9d,[r8+MW_KLEN]
	cmp	eax,2
	je	.prefix
	; *.suffix: the name itself, or ending in "." and it
	cmp	ecx,r9d
	je	.w_cmp0
	jb	.w_next
	push	rsi
	push	rcx
	sub	ecx,r9d
	cmp	byte [rsi+rcx-1],'.'
	jne	.w_no
	add	rsi,rcx
	mov	ecx,r9d
	mov	rdi,[r8+MW_KEY]
	call	map_eq
	pop	rcx
	pop	rsi
	je	.found
	jmp	.w_next
.w_no:
	pop	rcx
	pop	rsi
	jmp	.w_next
.w_cmp0:
	push	rsi
	push	rcx
	mov	rdi,[r8+MW_KEY]
	call	map_eq
	pop	rcx
	pop	rsi
	je	.found
	jmp	.w_next
.prefix:
	cmp	ecx,r9d
	jb	.w_next
	push	rsi
	push	rcx
	mov	ecx,r9d
	mov	rdi,[r8+MW_KEY]
	call	map_eq
	pop	rcx
	pop	rsi
	je	.found
.w_next:
	add	r8,MW_SIZE
	dec	edx
	jnz	.w
.default:
	mov	rsi,[r14+MQ_DEF]
	mov	ecx,[r14+MQ_DLEN]
	jmp	.out
.found:
	mov	rsi,[r8+MW_VAL]
	mov	ecx,[r8+MW_VLEN]
	jmp	.out
.found_v:
	mov	rsi,[r8+MWC_VAL]
	mov	ecx,[r8+MWC_VLEN]
.out:
	pop	r14
	pop	rdi
	ret
.none:
	xor	ecx,ecx
	ret

; rsi = text, rdi = a key, ecx = their length: ZF when the same, case aside.
; Keeps all but flags.
map_eq:
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
.b:
	test	ecx,ecx
	jz	.same
	movzx	eax,byte [rsi]
	movzx	edx,byte [rdi]
	cmp	al,'A'
	jb	@f
	cmp	al,'Z'
	ja	@f
	or	al,0x20
@@:
	cmp	dl,'A'
	jb	@f
	cmp	dl,'Z'
	ja	@f
	or	dl,0x20
@@:
	cmp	eax,edx
	jne	.out
	inc	rsi
	inc	rdi
	dec	ecx
	jmp	.b
.same:
	xor	eax,eax				; (ZF)
.out:
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
	ret

; r14 = a CIDR map, g_map_tr = the address: r8 = the longest range of it that
; holds, CF none
map_cidr:
	push	rbx
	push	rcx
	push	rdx
	push	rsi
	xor	r8d,r8d
	mov	ebx,-1				; the best prefix so far
	mov	ecx,[r14+MQ_CN]
	mov	eax,[r14+MQ_CFIRST]
	imul	r9,rax,MWC_SIZE
	lea	r9,[g_mpc+r9]
.r:
	test	ecx,ecx
	jz	.done
	mov	eax,dword [g_map_tr+TR_KIND]
	cmp	[r9+TR_KIND],eax
	jne	.next
	mov	eax,[r9+TR_BITS]
	cmp	eax,ebx
	jle	.next
	; the address within it?
	push	rcx
	mov	ecx,eax
	xor	edx,edx
.byte:
	cmp	ecx,8
	jb	.bits
	mov	al,[g_map_tr+TR_IP+rdx]
	cmp	al,[r9+TR_IP+rdx]
	jne	.out_of
	inc	edx
	sub	ecx,8
	jmp	.byte
.bits:
	test	ecx,ecx
	jz	.within
	movzx	eax,byte [g_map_tr+TR_IP+rdx]
	xor	al,[r9+TR_IP+rdx]
	neg	ecx
	add	ecx,8
	shr	eax,cl
	test	eax,eax
	jnz	.out_of
.within:
	pop	rcx
	mov	ebx,[r9+TR_BITS]
	mov	r8,r9
	jmp	.next
.out_of:
	pop	rcx
.next:
	add	r9,MWC_SIZE
	dec	ecx
	jmp	.r
.done:
	test	r8,r8
	jnz	@f
	stc
	jmp	.out
@@:
	clc
.out:
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rbx
	ret

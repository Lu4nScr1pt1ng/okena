; Bans: `ban N in WINDOW for TIME [on=STATUSES] [key=K] [status=403|429]
; [except=CIDR,...]` on a route, a host block or an http listener (a route
; takes its host's, then its listener's, when it has none). A client whose
; requests there got N answers of those statuses within WINDOW is refused
; there for TIME, before anything else is asked (auth, a backend): what
; fail2ban does with a log, and HAProxy with a stick table's counters, against
; password guessing and scanners.
;
;   ban 5 in 1m for 15m on=401,403                  logins
;   ban 30 in 10s for 1h on=404 key=client.ip       a scanner's 404s
;
; on= takes statuses and classes (401,403,4xx); 401 and 403 when not said.
; key= is client.ip (the default, after trusted_proxies), header:NAME,
; cookie:NAME, query:NAME or tls.ja4. A ban answers 403 (or status=) with
; Retry-After, is counted in okena_http_refused_total{reason="banned"}, said
; in the log, and its refusals count for nothing. `okena bans` lists them,
; `okena unban ADDRESS|all` lifts them.
;
; A table every worker and process shares (64K keys, 64 bytes each, memory
; used as keys come, kept across reloads): a key's window start, its count,
; and until when it is banned. A request reads one cache line of it; its
; answer, when its status is one the rule counts, adds one: the window and
; its count are one word, moved on with lock cmpxchg, so that two workers
; that see a window end at once do not undo each other's counts.
; A key whose neighbourhood is full pushes out the oldest that is not banned;
; when all are banned the new one goes uncounted.

BR_LM		:= 0				; LM_* fields limit_key reads (LM_ID, LM_KIND, LM_NAME, LM_NLEN)
BR_N		:= 56				; d: answers that ban
BR_STATUS	:= 60				; d: what a banned client gets
BR_WIN		:= 64				; q: µs
BR_FOR		:= 72				; q: µs
BR_LINE		:= 80				; d: its line in the file
BR_EXN		:= 84				; d: except= ranges
BR_ON		:= 88				; statuses 100..611, a bit each (64 bytes)
BR_EX		:= 152				; except= ranges (TR_*)
BAN_EX_MAX	:= 8
BR_SIZE		:= BR_EX + BAN_EX_MAX * TR_SIZE
assert LM_SIZE <= BR_N
MAX_BANS	:= 256
BAN_ID0		:= 0x7FFF0000			; (a rule's LM_ID: never a limit's)

BE_KEY		:= 0				; q: 0 free
BE_WC		:= 8				; q: its window's start (ms, CLOCK_MONOTONIC) << 24 | its count
BE_UNTIL	:= 16				; q: banned until, µs; 0 not
BE_RULE		:= 28				; d: its rule + 1
BE_TLEN		:= 32				; d
BE_TEXT		:= 36				; who (the address), for `okena bans`
BE_TEXT_MAX	:= 64 - BE_TEXT
BAN_KEYS	:= 1 shl 16
BAN_PROBE	:= 4

BS_KEY		:= 0				; q: this request's key
BS_RULE		:= 8				; d: its rule + 1, 0 nothing to count
BS_GEN		:= 12				; d: the session's generation then
BS_SHIFT	:= 4

bss
	align 8
	g_ban_tbl	dq ?			; shared
end bss
hot
	align 8
	g_ban_ss	dq ?			; the sessions' requests (a worker's)
end hot
bss
	g_plan_bans	dd ?
	g_ban_nodes	rq MAX_BANS		; (compiling: the node of each rule)
	align 8
	g_bans:		rb BR_SIZE * MAX_BANS
	g_ban_txt	rb 64
end bss

; ------------------------------------------------------------ the plan

; r12 = a route's node, r13 = the action: its `ban`, or its host's, or its
; listener's
compile_ban:
	push	rbx
	push	r14
	mov	rbx,r12
.level:
	test	rbx,rbx
	jz	.none
	mov	rdi,rbx
	mov	ecx,DIR_BAN
	call	find_child
	test	rax,rax
	jnz	.found
	mov	rbx,[rbx+N_PARENT]
	jmp	.level
.found:
	mov	r14,rax
	xor	ecx,ecx				; that node's rule already?
.seen:
	cmp	ecx,[g_plan_bans]
	jae	.new
	cmp	[g_ban_nodes+rcx*8],r14
	je	.have
	inc	ecx
	jmp	.seen
.new:
	cmp	ecx,MAX_BANS
	jae	plan_bad_ban
	mov	[g_ban_nodes+rcx*8],r14
	inc	dword [g_plan_bans]
	push	rcx
	mov	rdi,r14
	call	ban_rule
	pop	rcx
.have:
	inc	ecx
	mov	[r13+RA_BAN],ecx
.none:
	pop	r14
	pop	rbx
	ret

; rdi = a `ban` node, ecx = its rule
ban_rule:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	rbx,rdi
	imul	r12,rcx,BR_SIZE
	lea	r12,[g_bans+r12]
	mov	rdi,r12
	push	rcx
	mov	ecx,BR_SIZE
	xor	eax,eax
	rep	stosb
	pop	rcx
	lea	eax,[rcx+BAN_ID0]
	mov	[r12+LM_ID],eax
	mov	dword [r12+LM_KIND],LK_IP
	mov	dword [r12+BR_STATUS],403
	mov	eax,[rbx+N_LINE]
	mov	[r12+BR_LINE],eax
	; N in WINDOW for TIME
	cmp	dword [rbx+N_ARGC],5
	jb	plan_bad_ban
	mov	r13,[rbx+N_ARGS]
	mov	rdi,[r13+A_VAL]
	mov	esi,[r13+A_VLEN]
	call	parse_decimal
	jc	plan_bad_ban
	test	rax,rax
	jz	plan_bad_ban
	cmp	rax,1000000
	ja	plan_bad_ban
	mov	[r12+BR_N],eax
	mov	rdi,[r13+A_SIZE+A_VAL]
	cmp	dword [r13+A_SIZE+A_VLEN],2
	jne	plan_bad_ban
	cmp	word [rdi],'in'
	jne	plan_bad_ban
	mov	rdi,[r13+2*A_SIZE+A_VAL]
	mov	esi,[r13+2*A_SIZE+A_VLEN]
	call	parse_duration
	jc	plan_bad_ban
	test	rax,rax
	jz	plan_bad_ban
	mov	[r12+BR_WIN],rax
	mov	rdi,[r13+3*A_SIZE+A_VAL]
	cmp	dword [r13+3*A_SIZE+A_VLEN],3
	jne	plan_bad_ban
	cmp	word [rdi],'fo'
	jne	plan_bad_ban
	cmp	byte [rdi+2],'r'
	jne	plan_bad_ban
	mov	rdi,[r13+4*A_SIZE+A_VAL]
	mov	esi,[r13+4*A_SIZE+A_VLEN]
	call	parse_duration
	jc	plan_bad_ban
	test	rax,rax
	jz	plan_bad_ban
	mov	[r12+BR_FOR],rax
	; on=
	mov	rdi,rbx
	cstring str_key_banon, 'on',0
	lea	rsi,[str_key_banon]
	call	node_option
	test	rax,rax
	jnz	.on
	mov	eax,401 - 100			; (401 and 403)
	bts	[r12+BR_ON],eax
	mov	eax,403 - 100
	bts	[r12+BR_ON],eax
	jmp	.key
.on:
	mov	r13,[rax+A_VAL]
	mov	r14d,[rax+A_VLEN]
.status:
	test	r14d,r14d
	jz	.key
	xor	ecx,ecx				; this item: up to a comma
@@:
	cmp	ecx,r14d
	jae	@f
	cmp	byte [r13+rcx],','
	je	@f
	inc	ecx
	jmp	@b
@@:
	cmp	ecx,3
	jne	plan_bad_ban
	movzx	eax,byte [r13]
	sub	eax,'1'
	cmp	eax,4
	ja	plan_bad_ban
	cmp	word [r13+1],'xx'
	je	.class
	mov	rdi,r13
	mov	esi,3
	call	parse_decimal
	jc	plan_bad_ban
	sub	eax,100
	bts	[r12+BR_ON],eax
	jmp	.next_status
.class:
	imul	eax,eax,100
	mov	edx,100
@@:
	bts	[r12+BR_ON],eax
	inc	eax
	dec	edx
	jnz	@b
.next_status:
	add	r13,3
	sub	r14d,3
	jz	.key
	inc	r13				; (its comma)
	dec	r14d
	jz	plan_bad_ban
	jmp	.status
.key:
	mov	rdi,rbx
	cstring str_key_bankey, 'key',0
	lea	rsi,[str_key_bankey]
	call	node_option
	test	rax,rax
	jz	.statusq
	mov	r13,[rax+A_VAL]
	mov	r14d,[rax+A_VLEN]
	cmp	r14d,9
	jne	@f
	cmp	dword [r13],'clie'
	jne	@f
	cmp	dword [r13+4],'nt.i'
	jne	@f
	cmp	byte [r13+8],'p'
	je	.statusq
@@:
	cmp	r14d,7
	jne	@f
	cmp	dword [r13],'tls.'
	jne	@f
	cmp	word [r13+4],'ja'
	jne	@f
	cmp	byte [r13+6],'4'
	jne	@f
	mov	dword [r12+LM_KIND],LK_JA4
	mov	dword [g_plan_ja4],1
	jmp	.statusq
@@:
	xor	edx,edx				; PREFIX:NAME
.colon:
	cmp	edx,r14d
	jae	plan_bad_ban
	cmp	byte [r13+rdx],':'
	je	.prefix
	inc	edx
	jmp	.colon
.prefix:
	lea	rax,[r13+rdx+1]
	mov	[r12+LM_NAME],rax
	mov	eax,r14d
	sub	eax,edx
	dec	eax
	jz	plan_bad_ban
	mov	[r12+LM_NLEN],eax
	mov	ecx,LK_HEADER
	cmp	edx,6
	jne	.query
	cmp	dword [r13],'head'
	jne	.cookie
	cmp	word [r13+4],'er'
	je	.kind
.cookie:
	mov	ecx,LK_COOKIE
	cmp	dword [r13],'cook'
	jne	plan_bad_ban
	cmp	word [r13+4],'ie'
	je	.kind
	jmp	plan_bad_ban
.query:
	mov	ecx,LK_QUERY
	cmp	edx,5
	jne	plan_bad_ban
	cmp	dword [r13],'quer'
	jne	plan_bad_ban
	cmp	byte [r13+4],'y'
	jne	plan_bad_ban
.kind:
	mov	[r12+LM_KIND],ecx
.statusq:
	mov	rdi,rbx
	cstring str_key_banst, 'status',0
	lea	rsi,[str_key_banst]
	call	node_option
	test	rax,rax
	jz	.except
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	call	parse_decimal
	jc	plan_bad_ban
	cmp	eax,400
	jb	plan_bad_ban
	cmp	eax,599
	ja	plan_bad_ban
	mov	[r12+BR_STATUS],eax
.except:
	mov	rdi,rbx
	cstring str_key_banex, 'except',0
	lea	rsi,[str_key_banex]
	call	node_option
	test	rax,rax
	jz	.done
	mov	r13,[rax+A_VAL]
	mov	r14d,[rax+A_VLEN]
.range:
	test	r14d,r14d
	jz	.done
	xor	ecx,ecx
@@:
	cmp	ecx,r14d
	jae	@f
	cmp	byte [r13+rcx],','
	je	@f
	inc	ecx
	jmp	@b
@@:
	mov	eax,[r12+BR_EXN]
	cmp	eax,BAN_EX_MAX
	jae	plan_bad_ban
	inc	dword [r12+BR_EXN]
	imul	eax,eax,TR_SIZE
	lea	rdx,[r12+BR_EX+rax]
	push	rcx
	mov	rdi,r13
	mov	esi,ecx
	call	parse_cidr
	pop	rcx
	jc	plan_bad_ban
	add	r13,rcx
	sub	r14d,ecx
	jz	.done
	inc	r13
	dec	r14d
	jz	plan_bad_ban
	jmp	.range
.done:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

plan_bad_ban:
	call	log_begin
	out_lit 'ban N in WINDOW for TIME [on=401,403,4xx] [key=client.ip|header:NAME|cookie:NAME|query:NAME|tls.ja4] [status=403] [except=CIDR,...] (256 rules at most, 8 ranges a rule)'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

; ------------------------------------------------------------ the tables

; supervisor, once: the shared table (address space until keys come)
ban_global_init:
	xor	edi,edi
	mov	esi,BAN_KEYS * 64
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_SHARED or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	ja	.out
	mov	[g_ban_tbl],rax
.out:
	ret

; worker start: the sessions' records, when the plan bans. eax = 0
ban_worker_init:
	xor	eax,eax
	cmp	dword [g_plan_bans],0
	je	.out
	cmp	qword [g_ban_tbl],0
	je	.out
	xor	edi,edi
	mov	esi,[g_sessions]
	shl	rsi,BS_SHIFT
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	ja	.none
	mov	[g_ban_ss],rax
.none:
	xor	eax,eax
.out:
	ret

; rax = a key: r8 = its entry, CF none. Keeps all but r8, r9, r10, r11, flags.
ban_find:
	push	rcx
	mov	r8,rax
	shr	r8,20
	and	r8d,(BAN_KEYS - 1) and not (BAN_PROBE - 1)
	shl	r8,6
	add	r8,[g_ban_tbl]
	mov	ecx,BAN_PROBE
.look:
	cmp	[r8+BE_KEY],rax
	je	.found
	add	r8,64
	dec	ecx
	jnz	.look
	pop	rcx
	stc
	ret
.found:
	pop	rcx
	clc
	ret

; rax = a key, r11 = now (µs): r8 = its entry, made when it had none (one
; free, or the oldest not banned pushed out). CF: no room. Keeps all but r8,
; r9, r10, flags.
ban_entry:
	call	ban_find
	jnc	.out
	push	rcx
	push	rdx
	push	rax
	mov	r8,rax
	shr	r8,20
	and	r8d,(BAN_KEYS - 1) and not (BAN_PROBE - 1)
	shl	r8,6
	add	r8,[g_ban_tbl]
	mov	ecx,BAN_PROBE
	xor	r9d,r9d				; a free one
	xor	r10d,r10d			; the oldest not banned
	mov	rdx,-1
.look:
	cmp	qword [r8+BE_KEY],0
	jne	.taken
	test	r9,r9
	cmovz	r9,r8
	jmp	.next
.taken:
	cmp	[r8+BE_UNTIL],r11
	ja	.next
	cmp	[r8+BE_WC],rdx
	jae	.next
	mov	rdx,[r8+BE_WC]
	mov	r10,r8
.next:
	add	r8,64
	dec	ecx
	jnz	.look
	mov	rdx,[rsp]			; the key
	test	r9,r9
	jz	.evict
	xor	eax,eax
	lock cmpxchg [r9+BE_KEY],rdx
	mov	r8,r9
	je	.new
	cmp	rax,rdx				; (another worker, this very key)
	je	.got
	jmp	.full
.evict:
	test	r10,r10
	jz	.full
	mov	rax,[r10+BE_KEY]
	lock cmpxchg [r10+BE_KEY],rdx
	mov	r8,r10
	jne	.full
.new:
	mov	qword [r8+BE_WC],0
	mov	qword [r8+BE_UNTIL],0
.got:
	pop	rax
	pop	rdx
	pop	rcx
	clc
.out:
	ret
.full:
	pop	rax
	pop	rdx
	pop	rcx
	stc
	ret

; ------------------------------------------------------------ requests

; http_route, a route whose action (rdx = its offset in g_acts) bans: its key
; kept for its answer, and CF when it is banned now (the refusal: ban_refuse).
; ebx, r15, g_hm. Keeps rax, rbx, rcx, rdx, r12-r15.
ban_check:
	mov	r8d,[g_acts+rdx+RA_BAN]
	test	r8d,r8d
	jz	.out
	cmp	qword [g_ban_ss],0
	je	.out
	push	rax
	push	rcx
	push	rdx
	push	r12
	lea	r12d,[r8-1]
	imul	r12,r12,BR_SIZE
	lea	r12,[g_bans+r12]
	; except= ranges: neither counted nor refused
	cmp	dword [r12+BR_EXN],0
	je	.keyed
	call	http_client_resolve
	mov	ecx,[r12+BR_EXN]
	lea	r9,[r12+BR_EX]
.range:
	mov	eax,[r15+H_CKIND]
	cmp	[r9+TR_KIND],eax
	jne	.not_it
	push	rcx
	lea	rsi,[r15+H_CLIENT]
	mov	ecx,[r9+TR_BITS]
	xor	edx,edx
.byte:
	cmp	ecx,8
	jb	.bits
	mov	al,[rsi+rdx]
	cmp	al,[r9+TR_IP+rdx]
	jne	.differs
	inc	edx
	sub	ecx,8
	jmp	.byte
.bits:
	test	ecx,ecx
	jz	.within
	movzx	eax,byte [rsi+rdx]
	xor	al,[r9+TR_IP+rdx]
	neg	ecx
	add	ecx,8
	shr	eax,cl
	test	eax,eax
	jz	.within
.differs:
	pop	rcx
.not_it:
	add	r9,TR_SIZE
	dec	ecx
	jnz	.range
.keyed:
	push	rdi
	push	rsi
	call	limit_key			; (r12: the rule, as a limit)
	pop	rsi
	pop	rdi
	mov	r9d,ebx
	shl	r9,BS_SHIFT
	add	r9,[g_ban_ss]
	mov	[r9+BS_KEY],rax
	mov	ecx,[r12+LM_ID]
	sub	ecx,BAN_ID0 - 1
	mov	[r9+BS_RULE],ecx
	push	rax
	sess_ptr
	mov	ecx,[rax+S_GEN]
	mov	[r9+BS_GEN],ecx
	pop	rax
	push	rax
	push	rsi
	push	rdi
	push	r9
	call	qs_clock			; (g_qnow: now, µs)
	pop	r9
	pop	rdi
	pop	rsi
	pop	rax
	call	ban_find
	jc	.free
	mov	rcx,[r8+BE_UNTIL]
	sub	rcx,[g_qnow]
	jbe	.free
	; banned: refused, and that counts for nothing
	mov	dword [r9+BS_RULE],0
	add	rcx,999999
	mov	rax,rcx
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	mov	[g_lim_retry],rax
	mov	eax,[r12+BR_STATUS]
	mov	[g_lim_status],eax
	pop	r12
	pop	rdx
	pop	rcx
	pop	rax
	stc
	ret
.within:
	pop	rcx
	mov	r9d,ebx				; (not counted)
	shl	r9,BS_SHIFT
	add	r9,[g_ban_ss]
	mov	dword [r9+BS_RULE],0
.free:
	pop	r12
	pop	rdx
	pop	rcx
	pop	rax
.out:
	clc
	ret

; ban_check said banned: its answer (as a rate limit's, its own reason)
ban_refuse:
	refused REF_BAN
	call	rlh_clear			; (no RateLimit-* of another request)
	jmp	limit_refuse.counted

; http_count, edi = an answer's status, ebx = session: when its request's
; rule counts that status, one more for its key, and the ban when there are
; enough. Keeps all but rcx, rdx.
ban_note:
	cmp	qword [g_ban_ss],0
	je	.out
	push	rax
	push	r8
	push	r9
	push	r10
	push	r11
	push	r12
	mov	r9d,ebx
	shl	r9,BS_SHIFT
	add	r9,[g_ban_ss]
	mov	r12d,[r9+BS_RULE]
	test	r12d,r12d
	jz	.done
	mov	dword [r9+BS_RULE],0		; (one count an exchange)
	sess_ptr
	mov	eax,[rax+S_GEN]
	cmp	eax,[r9+BS_GEN]
	jne	.done
	dec	r12d
	cmp	r12d,[g_plan_bans]
	jae	.done
	imul	r12,r12,BR_SIZE
	lea	r12,[g_bans+r12]
	lea	eax,[rdi-100]
	cmp	eax,511
	ja	.done
	bt	[r12+BR_ON],eax
	jnc	.done
	push	rsi
	push	rdi
	push	r9
	call	qs_clock			; (g_qnow: now, µs)
	pop	r9
	pop	rdi
	pop	rsi
	mov	rax,[r9+BS_KEY]
	mov	r11,[g_qnow]
	call	ban_entry
	jc	.done
	cmp	[r8+BE_UNTIL],r11
	ja	.done				; (banned already)
	push	rcx
	push	rdx
	mov	rax,r11				; now, ms
	xor	edx,edx
	mov	ecx,1000
	div	rcx
	mov	r9,rax
	mov	rax,[r12+BR_WIN]
	xor	edx,edx
	div	rcx
	mov	r10,rax				; the window, ms
	mov	rax,[r8+BE_WC]
.cas:
	mov	rcx,rax
	shr	rcx,24				; its start
	mov	rdx,r9
	sub	rdx,rcx
	cmp	rdx,r10
	ja	.anew
	lea	rdx,[rax+1]			; one more in it
	jmp	.swap
.anew:
	mov	rdx,r9				; a new window, one in it
	shl	rdx,24
	inc	rdx
.swap:
	lock cmpxchg [r8+BE_WC],rdx
	jne	.cas
	mov	eax,edx
	and	eax,0xFFFFFF
	pop	rdx
	pop	rcx
	cmp	eax,[r12+BR_N]
	jb	.done
	mov	rax,r11
	add	rax,[r12+BR_FOR]
	mov	[r8+BE_UNTIL],rax
	mov	qword [r8+BE_WC],0
	mov	eax,[r12+LM_ID]
	sub	eax,BAN_ID0 - 1
	mov	[r8+BE_RULE],eax
	push	rbx
	push	rsi
	push	rdi
	push	r13
	push	r14
	push	r15
	call	ban_text
	call	ban_log
	pop	r15
	pop	r14
	pop	r13
	pop	rdi
	pop	rsi
	pop	rbx
.done:
	pop	r12
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rax
.out:
	ret

; r8 = an entry just banned, r12 = its rule, ebx: who, in BE_TEXT (the
; address for key=client.ip, else the key's own text when it fits)
ban_text:
	push	rbx
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r15
	h_rec
	lea	rdi,[g_ban_txt]
	cmp	dword [r12+LM_KIND],LK_IP
	jne	.hash
	lea	rsi,[r15+H_CLIENT]		; (as the request had it: the head is gone)
	mov	edx,[r15+H_CKIND]
	call	fmt_ip
	jmp	.put
.hash:
	mov	rax,[r8+BE_KEY]
	mov	ecx,16
.hex:
	rol	rax,4
	mov	edx,eax
	and	edx,15
	mov	dl,[cci_hexl+rdx]
	mov	[rdi],dl
	inc	rdi
	dec	ecx
	jnz	.hex
.put:
	lea	rsi,[g_ban_txt]
	mov	rcx,rdi
	sub	rcx,rsi
	cmp	ecx,BE_TEXT_MAX
	jbe	@f
	mov	ecx,BE_TEXT_MAX
@@:
	mov	[r8+BE_TLEN],ecx
	lea	rdi,[r8+BE_TEXT]
	rep	movsb
	pop	r15
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rbx
	ret

; r8 = an entry just banned, r12 = its rule: said in the log
ban_log:
	push	rbx
	push	rdi
	push	rsi
	call	log_begin
	out_lit 'banned '
	lea	rsi,[r8+BE_TEXT]
	mov	edx,[r8+BE_TLEN]
	call	out_str
	out_lit ' for '
	mov	rax,[r12+BR_FOR]
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	call	out_u64
	out_lit ' s (the ban on line '
	mov	eax,[r12+BR_LINE]
	call	out_u64
	out_lit ')'
	call	log_end
	pop	rsi
	pop	rdi
	pop	rbx
	ret

; ------------------------------------------------------------ the admin socket

; rdi = output: `ok`, then a line a ban in force: who, seconds left, its line
api_bans:
	push	rbx
	push	r12
	push	r13
	memit 'ok',10
	mov	r12,[g_ban_tbl]
	test	r12,r12
	jz	.done
	push	rdi
	call	ban_now_us
	pop	rdi
	mov	r13,rax
	xor	ebx,ebx
.entry:
	cmp	ebx,BAN_KEYS
	jae	.done
	cmp	qword [r12+BE_KEY],0
	je	.next
	mov	rax,[r12+BE_UNTIL]
	sub	rax,r13
	jbe	.next
	push	rax
	lea	rsi,[r12+BE_TEXT]
	mov	ecx,[r12+BE_TLEN]
	cmp	ecx,BE_TEXT_MAX
	jbe	@f
	mov	ecx,BE_TEXT_MAX
@@:
	rep	movsb
	mov	byte [rdi],' '
	inc	rdi
	pop	rax
	add	rax,999999
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	call	fmt_u64
	memit 's line '
	mov	eax,[r12+BE_RULE]
	dec	eax
	cmp	eax,[g_plan_bans]
	jae	@f
	imul	eax,eax,BR_SIZE
	mov	eax,[g_bans+rax+BR_LINE]
@@:
	call	fmt_u64
	mov	byte [rdi],10
	inc	rdi
	mov	rax,[g_admin_buf]		; (room: the answer's buffer)
	add	rax,ADMIN_BUF - 256
	cmp	rdi,rax
	jae	.done
.next:
	add	r12,64
	inc	ebx
	jmp	.entry
.done:
	pop	r13
	pop	r12
	pop	rbx
	ret

; r13 = the rest of an `unban` line, rdi = output: the bans of that address
; (or of all, `all`) lifted, and how many
api_unban:
	push	rbx
	push	r12
	push	r14
	push	r15
	push	rdi
	call	api_word
	mov	r14,rsi				; the word
	mov	r15d,ecx
	pop	rdi
	test	r15d,r15d
	jz	.usage
	xor	r12d,r12d			; lifted
	mov	rbx,[g_ban_tbl]
	test	rbx,rbx
	jz	.said
	push	rdi
	call	ban_now_us
	pop	rdi
	mov	rdx,rax
	xor	ecx,ecx
.entry:
	cmp	ecx,BAN_KEYS
	jae	.said
	cmp	qword [rbx+BE_KEY],0
	je	.next
	cmp	[rbx+BE_UNTIL],rdx
	jbe	.next
	cmp	r15d,3
	jne	.named
	cmp	word [r14],'al'
	jne	.named
	cmp	byte [r14+2],'l'
	je	.lift
.named:
	cmp	r15d,[rbx+BE_TLEN]
	jne	.next
	push	rcx
	push	rdi
	mov	rsi,r14
	lea	rdi,[rbx+BE_TEXT]
	mov	ecx,r15d
	repe	cmpsb
	pop	rdi
	pop	rcx
	jne	.next
.lift:
	mov	qword [rbx+BE_UNTIL],0
	mov	qword [rbx+BE_WC],0
	inc	r12d
.next:
	add	rbx,64
	inc	ecx
	jmp	.entry
.said:
	memit 'ok',10
	mov	eax,r12d
	call	fmt_u64
	memit ' lifted',10
	jmp	.out
.usage:
	memit 'err: unban ADDRESS, or unban all',10
.out:
	pop	r15
	pop	r14
	pop	r12
	pop	rbx
	ret

; rax = now, µs (CLOCK_MONOTONIC), for a process that has no g_qnow. Keeps
; all but rax, rcx, rdx, rsi, rdi, r11.
ban_now_us:
	sub	rsp,24
	mov	edi,CLOCK_MONOTONIC
	mov	rsi,rsp
	mov	eax,SYS_clock_gettime
	syscall
	mov	rax,[rsp+8]			; ns
	xor	edx,edx
	mov	ecx,1000
	div	rcx
	imul	rcx,[rsp],1000000
	add	rax,rcx
	add	rsp,24
	ret

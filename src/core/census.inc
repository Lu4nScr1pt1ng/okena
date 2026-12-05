; Pool census: how much of each of a worker's pools is in use, for tests that
; look for leaks (a scenario over, every pool back where it was) and for
; broken free lists (a block freed twice makes a list longer than its pool).
;
; Off unless OKENA_DEBUG_POOLS is set in okena's environment: then each
; worker counts at its tick (walking its free lists: a few hundred µs with
; 100k sessions, once a second) into its stats page, and /metrics shows the
; sums as okena_debug_pool_in_use{pool=...}. Nothing of it runs otherwise.

CS_SESS		:= 0		; sessions (h2/h3 streams and QUIC connections are too)
CS_US		:= 1		; io_uring: upstream slots (epoll keeps descriptors)
CS_UIDLE	:= 2		; of them, idle connections kept in a pool (not a leak)
CS_BUF		:= 3		; receive buffers held
CS_BUFL		:= 4		; large ones
CS_LEND		:= 5		; epoll: buffers lent to HTTP/1 clients
CS_BULK		:= 6		; splice pipes
CS_ZC		:= 7		; zero-copy pipes
CS_TXA		:= 8		; io_uring: user-space TLS send slots
CS_Z		:= 9		; compression contexts
CS_FCS		:= 10		; FastCGI body spools
CS_RQB		:= 11		; request buffering spools
CS_BB		:= 12		; addon body buffers
CS_UDP		:= 13		; UDP flows (idle ones wait for their timeout)
CS_MQC		:= 14		; MASQUE client flows
CS_BROKEN	:= 15		; free lists found longer than their pool: a double free
CENSUS_N	:= 16

bss
	g_census	dd ?		; 1: count at each tick
	g_bkp_made	dd ?		; splice pipes made (bulk.inc)
end bss

cstring env_census, 'OKENA_DEBUG_POOLS='

; Worker start: is the census asked for?
census_init:
	lea	rdi,[env_census]
	mov	esi,env_census.len
	call	getenv
	test	rax,rax
	jz	@f
	mov	dword [g_census],1
@@:
	ret

; r8 = the page's census, r10d = blocks the pool ever made, r9d = found free:
; store made - free at slot n (signed).
macro census_put n
	mov	eax,r10d
	sub	eax,r9d
	movsxd	rax,eax
	mov	[r8+n*8],rax
end macro

; Walk a free list. head: its variable; plus1: links hold index + 1 (0 ends
; them), else NIL ends them; size: a block's bytes; base: a variable that
; holds the blocks' address (ptr = 1) or their label (ptr = 0); next: the
; link's offset. r10d = the pool's blocks (none: no walk; it stops past them,
; and counts a broken list). r9d = blocks found.
macro census_walk head, plus1, size, base, ptr, next
	local walk, done, broken
	xor	r9d,r9d
	test	r10d,r10d
	jz	done				; (a pool never made: its head means nothing)
	mov	eax,[head]
walk:
	if plus1
		test	eax,eax
		jz	done
		dec	eax
	else
		cmp	eax,NIL
		je	done
	end if
	inc	r9d
	cmp	r9d,r10d
	ja	broken
	imul	rax,rax,size
	if ptr
		add	rax,[base]
	else
		lea	rcx,[base]
		add	rax,rcx
	end if
	mov	eax,[rax+next]
	jmp	walk
broken:
	inc	qword [r8+CS_BROKEN*8]
done:
end macro

; rdx = this worker's stats page. Keeps rdx and every register but rax, rcx.
pool_census:
	push	r8
	push	r9
	push	r10
	push	r11
	lea	r8,[rdx+STP_POOLS]
	mov	qword [r8+CS_BROKEN*8],0

	mov	r10d,[g_sess_hwm]
	census_walk g_sess_free, 0, 1 shl S_SHIFT, g_sess_base, 1, S_NEXT
	census_put CS_SESS

	mov	r10d,[g_us_hwm]
	mov	r9d,[g_us_top]
	census_put CS_US

	xor	eax,eax
	xor	ecx,ecx
@@:
	cmp	ecx,[g_plan_servers]
	jae	@f
	add	eax,[g_pool_n+rcx*4]
	inc	ecx
	jmp	@b
@@:
	mov	[r8+CS_UIDLE*8],rax

	cmp	dword [g_engine],ENGINE_EPOLL
	je	.epoll
	mov	r10d,[g_pbg+PG_GIVEN]
	mov	r9d,[g_pbg+PG_RN]
	add	r9d,[g_pbg+PG_SN]
	census_put CS_BUF
	mov	r10d,[g_pbgl+PG_GIVEN]
	mov	r9d,[g_pbgl+PG_RN]
	add	r9d,[g_pbgl+PG_SN]
	census_put CS_BUFL
	jmp	.bufs_done
.epoll:
	mov	r10d,[g_buf_hwm]
	mov	r9d,[g_buf_top]
	census_put CS_BUF
	mov	r10d,[g_bufl_hwm]
	mov	r9d,[g_bufl_top]
	census_put CS_BUFL
.bufs_done:

	mov	r10d,[g_lend_hw]
	mov	r9d,[g_lend_top]
	census_put CS_LEND

	mov	r10d,[g_bkp_made]
	mov	r9d,[g_bkp_nfree]
	census_put CS_BULK

	mov	r10d,[g_zc_n]
	census_walk g_zc_free, 0, ZP_SIZE, g_zc_pipes, 0, ZP_NEXT
	census_put CS_ZC

	xor	r10d,r10d
	xor	r9d,r9d
	mov	rax,[g_txa_base]
	test	rax,rax
	jz	@f
	cmp	rax,-1
	je	@f
	mov	r10d,TXA_N
	mov	r9d,[g_txa_nfree]
@@:
	census_put CS_TXA

	mov	r10d,[g_z_hw]
	census_walk g_z_free, 0, Z_SIZE, g_z_base, 1, Z_NEXT
	census_put CS_Z

	xor	r10d,r10d
	xor	r9d,r9d
	cmp	qword [g_fcs_base],0
	je	@f
	mov	r10d,FCS_N
	mov	r9d,[g_fcs_top]
@@:
	census_put CS_FCS

	xor	r10d,r10d
	xor	r9d,r9d
	cmp	qword [g_rqb_base],0
	je	@f
	mov	r10d,RQB_N
	mov	r9d,[g_rqb_top]
@@:
	census_put CS_RQB

	mov	r10d,[g_bb_n]
	mov	r9d,[g_bb_top]
	census_put CS_BB

	mov	r10d,[g_ud_bump]
	census_walk g_ud_free, 1, FL_SIZE, g_ud_tab, 1, FL_NEXT
	census_put CS_UDP

	mov	r10d,[g_mqc_bump]
	census_walk g_mqc_free, 1, MQC_SIZE, g_mqc_base, 1, MQ_NEXT
	census_put CS_MQC

	pop	r11
	pop	r10
	pop	r9
	pop	r8
	ret

rodata
	align 8
	census_names	dq cs_n0, cs_n1, cs_n2, cs_n3, cs_n4, cs_n5, cs_n6, cs_n7
			dq cs_n8, cs_n9, cs_n10, cs_n11, cs_n12, cs_n13, cs_n14, cs_n15
	cs_n0	db 'sessions',0
	cs_n1	db 'upstream_slots',0
	cs_n2	db 'upstream_idle',0
	cs_n3	db 'buffers',0
	cs_n4	db 'buffers_large',0
	cs_n5	db 'buffers_lent',0
	cs_n6	db 'bulk_pipes',0
	cs_n7	db 'zc_pipes',0
	cs_n8	db 'tls_tx',0
	cs_n9	db 'compress',0
	cs_n10	db 'fcgi_spools',0
	cs_n11	db 'rq_spools',0
	cs_n12	db 'addon_bodies',0
	cs_n13	db 'udp_flows',0
	cs_n14	db 'masque_flows',0
	cs_n15	db 'broken_free_lists',0
end rodata

; admin: the census, when asked for. rdi = output.
metrics_census:
	push	rdi
	lea	rdi,[env_census]
	mov	esi,env_census.len
	call	getenv
	pop	rdi
	test	rax,rax
	jz	.out
	push	rbx
	memit '# HELP okena_debug_pool_in_use Blocks of each pool in use, summed over the workers (OKENA_DEBUG_POOLS).',10
	memit '# TYPE okena_debug_pool_in_use gauge',10
	xor	ebx,ebx
.next:
	cmp	ebx,CENSUS_N
	jae	.done
	memit 'okena_debug_pool_in_use{pool="'
	mov	rsi,[census_names+rbx*8]
	call	fmt_cstr
	memit '"} '
	lea	rcx,[STP_POOLS+rbx*8]
	call	stats_sum_q
	test	rax,rax
	jns	@f
	mov	byte [rdi],'-'
	inc	rdi
	neg	rax
@@:
	call	fmt_u64
	memit 10
	inc	ebx
	jmp	.next
.done:
	pop	rbx
.out:
	ret

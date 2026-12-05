; `cache 30s stale-while-revalidate=5m vary=accept-encoding max=1MiB shared=on` on a
; route: answers kept in memory, in each worker (`okena { cache_memory 64MiB }`, for
; each). Nothing is shared, so nothing is locked and a worker that dies takes only
; its own copy along; the price is that each worker fills on its own.
;
; Memory is blocks of CB_SIZE from a free list, an object a chain of them, so a
; response of unknown length costs what it turns out to be, and nothing fragments.
; When there are none left the object used longest ago goes, unless someone is
; reading it: a session pins what it serves.
;
; A hit is a backend that is not there. The head kept goes into UP and through
; http_resp_head like any answer, and the body comes through h_recv on the upstream
; side (SF_CACHED), so CORS, `response` rules, HTTP/2 and HTTP/3 need nothing else.
;
; A miss for something already being fetched waits, looking every CW_POLL µs, up to
; CW_MAX times: a popular object that expires costs the backend one request. The
; first one holds an entry in CE_FILL, and what it relays goes in as it passes.
; An answer that turns out not to be kept leaves a CE_PASS for CP_SECS, so that
; requests do not line up for what will never be cached.
;
; Stale within `stale-while-revalidate`: served at once, and a session with no
; client (SF_CREF) fetches it again. Past that it is a miss.
;
; What is not kept, whatever the route says: anything but GET; status other than
; 200, 301, 308, 404, 410, unless the answer says for how long itself (max-age,
; s-maxage, Expires: RFC 9111 3), and never 1xx, 204, 206, 304; Cache-Control no-store, private, no-cache; Set-Cookie;
; Vary: * or more than 4 fields not in vary= (a Vary on fields vary= does not name keeps
; one variant: the request's values of them must match, else it is a miss whose answer
; takes its place); a body whose end cannot be told from a cut
; connection (no length, not chunked); bigger than max=. Unless shared=on, nor is a
; request with Cookie or Authorization, or that proved who it is, served or kept: an
; answer for one person must not reach another. s-maxage and max-age say for how
; long, over what the route says; must-revalidate and proxy-revalidate leave no
; stale window.

SF_CACHED	:= 4194304			; S_FLAGS: its answer comes from the cache
SF_CFILL	:= 8388608			; what it relays goes into an entry
SF_CREF		:= 16777216			; a copy that fetches a stale entry again
SF_SIE		:= 1 shl 30			; a stale copy is kept for it (HB_CW), for an error

FD_CACHE	:= 0x20000000			; FD_SESS: it waits for an entry being filled

CB_SIZE		:= 4096
CB_SHIFT	:= 12
CW_POLL		:= 1000				; µs
CW_MAX		:= 5000
CP_SECS		:= 1
CA_VMAX		:= 4
CACHE_MEM_DEF	:= 64 shl 20

CE_FREE		:= 0
CE_FILL		:= 1
CE_READY	:= 2
CE_PASS		:= 3

CE_KEY		:= 0				; 32
CE_STATE	:= 32				; d
CE_PIN		:= 36				; d: sessions reading it
CE_NEXT		:= 40				; d: in its bucket
CE_LPREV	:= 44				; d: used longest ago, or sooner
CE_LNEXT	:= 48				; d
CE_DEAD		:= 52				; d: out of the index: freed with its last pin
CE_HEAD		:= 56				; d: the head's blocks: first
CE_HTAIL	:= 60				; d: last
CE_HLEN		:= 64				; d
CE_BODY		:= 68				; d: the body's
CE_BTAIL	:= 72				; d
CE_BLEN		:= 76				; d
CE_FRESH	:= 80				; q: µs it is good until
CE_STALE	:= 88				; q: and may be served until
CE_BORN		:= 96				; q: µs
CE_WANT		:= 104				; q: the length said, -1 not said
CE_MAX		:= 112				; d: what the route allows
CE_TTL		:= 116				; d: seconds
CE_SWR		:= 120				; d
CE_SIE		:= 124				; d: stale-if-error, seconds past fresh
CE_META		:= 128				; d: its purge facts (purge.inc): first block
CE_MTAIL	:= 132				; d
CE_MLEN		:= 136				; d
CE_AGE0		:= 140				; d: its age when it came (RFC 9111 4.2.3), seconds
CE_RB		:= 144				; q: µs (wall clock) its fetch began
CE_VDIG		:= 152				; q: Vary on fields vary= does not name: the
						; request's values of them, hashed (0: no such Vary)
CE_SIZE		:= 160

; `cache` of a route (plan)
CA_TTL		:= 0				; d: seconds
CA_SWR		:= 4				; d
CA_MAX		:= 8				; d: bytes
CA_SHARED	:= 12				; d
CA_VN		:= 16				; d
CA_V		:= 24				; (name q, length q) * CA_VMAX
CA_NOHOST	:= CA_V + 16 * CA_VMAX		; d: host=off: not in the key
CA_QMODE	:= CA_NOHOST + 4		; d: query= all (0), none (1), these (2)
CA_QN		:= CA_NOHOST + 8		; d
CA_SIE		:= CA_NOHOST + 12		; d: stale-if-error=, seconds
CA_Q		:= CA_NOHOST + 16		; (name q, length q) * CA_QMAX
CA_QMAX		:= 8
CA_SLICE	:= CA_Q + 16 * CA_QMAX		; d: slice=, bytes (slice.inc), 0 none
CA_KN		:= CA_SLICE + 4			; d: key= entries (cachecond.inc)
CA_BN		:= CA_SLICE + 8			; d: bypass=
CA_NN		:= CA_SLICE + 12		; d: no_store=
CA_K		:= CA_SLICE + 16		; CC_* * CC_MAX each
CA_B		:= CA_K + 16 * 4
CA_NS		:= CA_B + 16 * 4
CA_SIZE		:= CA_NS + 16 * 4

; HB_CST: what the cache made of a request that went to the backend (Cache-Status)
CST_MISS	:= 1
CST_BYPASS	:= 2				; for one person (Cookie, Authorization), a range
CST_METHOD	:= 3
CST_STORED	:= 4				; (cache_finish, for the access log: alf.inc)
CST_HIT		:= 5
HB_CST		:= HB_CPOSB			; (a hit's field: a request that goes on has none)

; HB_CW, once a request goes on to the backend: a stale copy kept for it, should the
; backend fail (stale-if-error). Times it waited are far below these.
CW_SIEM		:= 0x40000000			; + an entry of memory, pinned
CW_SIED		:= 0x20000000			; one on disk (looked up again then)
CW_REV		:= 0x10000000			; the memory one is revalidated: the request
						; carries its validators, a 304 freshens it
CW_SIEOK	:= 0x08000000			; and it is within stale-if-error too
CW_IDX		:= CW_SIEOK - 1			; the entry
MAX_CACHES	:= 16384

bss
	g_c_byp		dd ?			; this request: bypass= (cachecond.inc)
	align 8
	g_caches:	rb CA_SIZE * MAX_CACHES
	g_plan_caches	dd ?
	g_plan_cmem	dq ?			; bytes, each worker
	g_cb_base	dq ?			; the blocks
	g_cb_nexts	dq ?			; dword each: the next in its chain
	g_ce_base	dq ?			; entries
	g_ch		dq ?			; buckets
	g_ch_mask	dd ?
	g_cb_free	dd ?
	g_ce_free	dd ?
	g_ce_old	dd ?			; used longest ago
	g_ce_new	dd ?
	g_cf_r		dd ?			; ce_find: ready, filling, pass
	g_cf_f		dd ?
	g_cf_p		dd ?
	g_ck_sha:	rb SHA256_CTX_SIZE
	g_ck:		rb 32
	g_c_pool	dd ?			; the route's pool, for a refetch
	g_c_sie		dd ?			; cache_check: an entry kept for an error, NIL none
	g_c_sied	dd ?			; or one on disk
	g_c_fwd		dd ?			; the failed status a stale copy answers for, 0 none
	g_c_rk		dd ?			; a Range a hit answers: 0 none (all of it), 1 a-b,
	align 8					; 2 a-, 3 -n
	g_c_ra		dq ?
	g_c_rb		dq ?
	g_c_skip	dq ?			; range_fix: the body from here
	g_c_take	dq ?			; this much
	g_rng_tmp:	rb H_UP_CAP
end bss

; a worker, at its start
cache_init:
	cmp	dword [g_plan_caches],0
	je	.none
	push	rbx
	push	r12
	push	r13
	mov	rax,[g_plan_cmem]
	test	rax,rax
	jnz	@f
	mov	eax,CACHE_MEM_DEF
@@:
	shr	rax,CB_SHIFT
	mov	r12,rax				; blocks
	mov	r13,rax
	shr	r13,1				; entries
	cmp	r13,64
	jae	@f
	mov	r13d,64
@@:
	bsr	rcx,r13
	inc	ecx
	mov	eax,1
	shl	rax,cl				; buckets
	lea	ecx,[rax-1]
	mov	[g_ch_mask],ecx
	; [blocks][nexts][entries][buckets]
	mov	rbx,rax
	mov	rsi,r12
	shl	rsi,CB_SHIFT
	lea	rax,[r12*4+4095]
	and	rax,not 4095
	add	rsi,rax
	mov	rax,r13
	imul	rax,rax,CE_SIZE
	add	rsi,rax
	lea	rsi,[rsi+rbx*4]
	xor	edi,edi
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	test	rax,rax
	js	.out
	mov	[g_cb_base],rax
	mov	rcx,r12
	shl	rcx,CB_SHIFT
	add	rax,rcx
	mov	[g_cb_nexts],rax
	lea	rcx,[r12*4+4095]
	and	rcx,not 4095
	add	rax,rcx
	mov	[g_ce_base],rax
	mov	rcx,r13
	imul	rcx,rcx,CE_SIZE
	add	rax,rcx
	mov	[g_ch],rax
	; free lists; buckets all empty
	mov	rdi,rax
	mov	rcx,rbx
	mov	eax,NIL
	rep	stosd
	mov	rdi,[g_cb_nexts]
	mov	eax,1
	mov	rcx,r12
@@:
	stosd
	inc	eax
	dec	rcx
	jnz	@b
	mov	dword [rdi-4],NIL
	mov	dword [g_cb_free],0
	mov	rdi,[g_ce_base]
	mov	eax,1
	mov	rcx,r13
@@:
	mov	[rdi+CE_NEXT],eax
	add	rdi,CE_SIZE
	inc	eax
	dec	rcx
	jnz	@b
	mov	dword [rdi-CE_SIZE+CE_NEXT],NIL
	mov	dword [g_ce_free],0
	mov	dword [g_ce_old],NIL
	mov	dword [g_ce_new],NIL
	call	cd_init				; and on disk, if it is to be
	call	slice_init
.out:
	pop	r13
	pop	r12
	pop	rbx
.none:
	ret

; eax = entry: rax = it. Keeps everything else.
macro ce_ptr
	imul	rax,rax,CE_SIZE
	add	rax,[g_ce_base]
end macro

; edi = entry: into the list, as the one used last
ce_lru_add:
	mov	eax,edi
	ce_ptr
	mov	ecx,[g_ce_new]
	mov	[rax+CE_LPREV],ecx
	mov	dword [rax+CE_LNEXT],NIL
	mov	[g_ce_new],edi
	cmp	ecx,NIL
	jne	@f
	mov	[g_ce_old],edi
	ret
@@:
	mov	eax,ecx
	ce_ptr
	mov	[rax+CE_LNEXT],edi
	ret

; edi = entry: out of the list
ce_lru_del:
	mov	eax,edi
	ce_ptr
	mov	ecx,[rax+CE_LPREV]
	mov	edx,[rax+CE_LNEXT]
	cmp	ecx,NIL
	jne	@f
	mov	[g_ce_old],edx
	jmp	.next
@@:
	mov	eax,ecx
	ce_ptr
	mov	[rax+CE_LNEXT],edx
.next:
	cmp	edx,NIL
	jne	@f
	mov	[g_ce_new],ecx
	ret
@@:
	mov	eax,edx
	ce_ptr
	mov	[rax+CE_LPREV],ecx
	ret

; rsi = a key: its bucket's place
macro ch_slot
	mov	eax,[rsi]
	and	eax,[g_ch_mask]
	mov	rdx,[g_ch]
	lea	rdx,[rdx+rax*4]
end macro

; edi = entry: into the index, under its key
ce_link:
	mov	eax,edi
	ce_ptr
	mov	r8,rax
	mov	rsi,r8				; (CE_KEY = 0)
	ch_slot
	mov	eax,[rdx]
	mov	[r8+CE_NEXT],eax
	mov	[rdx],edi
	ret

; edi = entry: out of the index
ce_unlink:
	mov	eax,edi
	ce_ptr
	mov	r8,rax
	mov	rsi,r8
	ch_slot
.walk:
	mov	eax,[rdx]
	cmp	eax,NIL
	je	.out
	cmp	eax,edi
	je	.found
	ce_ptr
	lea	rdx,[rax+CE_NEXT]
	jmp	.walk
.found:
	mov	eax,[r8+CE_NEXT]
	mov	[rdx],eax
.out:
	ret

; edi = chain's first block: all of it free
cb_free_chain:
	mov	eax,edi
.next:
	cmp	eax,NIL
	je	.out
	mov	rdx,[g_cb_nexts]
	mov	ecx,[rdx+rax*4]
	mov	r8d,[g_cb_free]
	mov	[rdx+rax*4],r8d
	mov	[g_cb_free],eax
	mov	eax,ecx
	jmp	.next
.out:
	ret

; edi = entry, out of the index and the list: gone
ce_free:
	push	rbx
	mov	ebx,edi
	mov	eax,edi
	ce_ptr
	push	rax
	mov	edi,[rax+CE_HEAD]
	call	cb_free_chain
	mov	rax,[rsp]
	mov	edi,[rax+CE_BODY]
	call	cb_free_chain
	mov	rax,[rsp]
	mov	edi,[rax+CE_META]
	call	cb_free_chain
	pop	rax
	mov	dword [rax+CE_STATE],CE_FREE
	mov	ecx,[g_ce_free]
	mov	[rax+CE_NEXT],ecx
	mov	[g_ce_free],ebx
	pop	rbx
	ret

; edi = entry in the index and the list: out, and gone when nobody reads it
ce_kill:
	push	rbx
	mov	ebx,edi
	call	ce_unlink
	mov	edi,ebx
	call	ce_lru_del
	mov	eax,ebx
	ce_ptr
	cmp	dword [rax+CE_PIN],0
	je	@f
	mov	dword [rax+CE_DEAD],1
	pop	rbx
	ret
@@:
	mov	edi,ebx
	call	ce_free
	pop	rbx
	ret

; room: the entry used longest ago that nobody reads goes. CF: all are being read.
ce_evict:
	mov	eax,[g_ce_old]
.next:
	cmp	eax,NIL
	je	.none
	mov	ecx,eax
	ce_ptr
	cmp	dword [rax+CE_PIN],0
	je	.found
	mov	eax,[rax+CE_LNEXT]
	jmp	.next
.found:
	mov	edi,ecx
	call	ce_kill
	clc
	ret
.none:
	stc
	ret

; eax = a block. CF: no room.
cb_alloc:
.again:
	mov	eax,[g_cb_free]
	cmp	eax,NIL
	je	.evict
	mov	rdx,[g_cb_nexts]
	mov	ecx,[rdx+rax*4]
	mov	[g_cb_free],ecx
	mov	dword [rdx+rax*4],NIL
	clc
	ret
.evict:
	call	ce_evict
	jnc	.again
	ret

; eax = an entry, CE_FILL's fields cleared, CF: no room.
ce_alloc:
.again:
	mov	eax,[g_ce_free]
	cmp	eax,NIL
	je	.evict
	mov	r8d,eax
	ce_ptr
	mov	ecx,[rax+CE_NEXT]
	mov	[g_ce_free],ecx
	mov	rdi,rax
	xor	eax,eax
	mov	ecx,CE_SIZE
	rep	stosb
	sub	rdi,CE_SIZE
	mov	eax,NIL
	mov	[rdi+CE_HEAD],eax
	mov	[rdi+CE_HTAIL],eax
	mov	[rdi+CE_BODY],eax
	mov	[rdi+CE_BTAIL],eax
	mov	[rdi+CE_META],eax
	mov	[rdi+CE_MTAIL],eax
	mov	eax,r8d
	clc
	ret
.evict:
	call	ce_evict
	jnc	.again
	ret

; r9 = the entry's (first, last, length) field, rsi = bytes, ecx = how many: added.
; CF: no room.
cw_put:
	push	rbx
	push	r12
	mov	rbx,rsi
	mov	r12d,ecx
.more:
	test	r12d,r12d
	jz	.done
	mov	eax,[r9+8]
	and	eax,CB_SIZE - 1			; what the last block has
	jnz	.room
	push	r9
	call	cb_alloc
	pop	r9
	jc	.out
	cmp	dword [r9],NIL
	jne	@f
	mov	[r9],eax
	jmp	.linked
@@:
	mov	ecx,[r9+4]
	mov	rdx,[g_cb_nexts]
	mov	[rdx+rcx*4],eax
.linked:
	mov	[r9+4],eax
	xor	eax,eax
.room:
	mov	ecx,CB_SIZE
	sub	ecx,eax
	cmp	ecx,r12d
	cmova	ecx,r12d
	mov	edx,[r9+4]
	shl	rdx,CB_SHIFT
	add	rdx,[g_cb_base]
	lea	rdi,[rdx+rax]
	mov	rsi,rbx
	add	[r9+8],ecx
	add	rbx,rcx
	sub	r12d,ecx
	rep	movsb
	jmp	.more
.done:
	clc
.out:
	pop	r12
	pop	rbx
	ret

; g_ck = a key: g_cf_r, g_cf_f, g_cf_p, its entries, NIL for none
ce_find:
	mov	eax,NIL
	mov	[g_cf_r],eax
	mov	[g_cf_f],eax
	mov	[g_cf_p],eax
	lea	rsi,[g_ck]
	ch_slot
	mov	r8d,[rdx]
.walk:
	cmp	r8d,NIL
	je	.out
	mov	eax,r8d
	ce_ptr
	mov	r9,rax
	lea	rsi,[g_ck]
	mov	rdi,r9
	mov	ecx,4
	repe	cmpsq
	jne	.next
	mov	eax,[r9+CE_STATE]
	cmp	eax,CE_READY
	jne	@f
	mov	[g_cf_r],r8d
	jmp	.next
@@:
	cmp	eax,CE_FILL
	jne	@f
	mov	[g_cf_f],r8d
	jmp	.next
@@:
	mov	[g_cf_p],r8d
.next:
	mov	r8d,[r9+CE_NEXT]
	jmp	.walk
.out:
	ret

; r12 = the route's `cache`: g_ck for this request, in g_hm: its host (unless
; host=off), its target (with all of its query, none of it, or the parameters query=
; names, in that order), and the fields vary= names, Accept-Encoding as the set of
; br, zstd and gzip it takes. Keeps rbx, r12-r15.
ck_make:
	call	vt_build
	push	rbx
	push	r13
	push	r14
	push	r15
	lea	rdi,[g_ck_sha]
	call	sha256_init
	cmp	dword [r12+CA_NOHOST],0
	jne	@f
	lea	rdi,[.host]
	mov	esi,4
	call	limit_find
	mov	edx,ecx
	call	.field
@@:
	mov	rsi,[g_hm+HM_TARGET]
	mov	edx,[g_hm+HM_TLEN]
	cmp	dword [r12+CA_QMODE],0
	jne	.split
	push	rsi
	push	rdx
	sg_route_signed				; a signed route: not its signature
	pop	rdx
	pop	rsi
	jc	.unsigned
	call	.field				; (all of it)
	jmp	.varied
.unsigned:
	; the path, then each parameter but expires, prefix, ip and sig
	xor	ecx,ecx
@@:
	cmp	ecx,edx
	jae	@f
	cmp	byte [rsi+rcx],'?'
	je	@f
	inc	ecx
	jmp	@b
@@:
	lea	r14,[rsi+rdx]			; the end
	lea	r15,[rsi+rcx]			; the query
	mov	edx,ecx
	push	r15
	call	.field
	pop	r15
.u_pair:
	cmp	r15,r14
	jae	.varied
	inc	r15				; past ? or &
	mov	rsi,r15
@@:
	cmp	r15,r14
	jae	@f
	cmp	byte [r15],'&'
	je	@f
	inc	r15
	jmp	@b
@@:
	mov	rdx,r15
	sub	rdx,rsi				; the pair
	mov	rdi,rsi				; its name's length
	xor	ecx,ecx
@@:
	cmp	ecx,edx
	jae	@f
	cmp	byte [rdi+rcx],'='
	je	@f
	inc	ecx
	jmp	@b
@@:
	push	rsi
	push	rdx
	call	sg_is_param
	pop	rdx
	pop	rsi
	je	.u_pair
	push	r15
	call	.field
	pop	r15
	jmp	.u_pair
.split:
	; the path, up to `?`
	xor	ecx,ecx
@@:
	cmp	ecx,edx
	jae	@f
	cmp	byte [rsi+rcx],'?'
	je	@f
	inc	ecx
	jmp	@b
@@:
	lea	r14,[rsi+rcx]			; the query, from `?`
	mov	r15d,edx
	sub	r15d,ecx
	mov	edx,ecx
	call	.field
	cmp	dword [r12+CA_QMODE],1
	je	.varied
	; the parameters named, each its value or absent
	mov	ebx,[r12+CA_QN]
	lea	r13,[r12+CA_Q]
.param:
	test	ebx,ebx
	jz	.varied
	dec	ebx
	call	.param_value
	call	.field
	add	r13,16
	jmp	.param
.varied:
	mov	ebx,[r12+CA_VN]
	lea	r13,[r12+CA_V]
.vary:
	test	ebx,ebx
	jz	.done
	dec	ebx
	mov	rdi,[r13]
	mov	esi,[r13+8]
	add	r13,16
	push	rdi
	push	rsi
	call	limit_find
	pop	rax
	pop	rdi
	cmp	eax,15
	jne	.raw
	push	rsi
	push	rcx
	lea	rsi,[.ae]
	mov	edx,15
	call	mem_eq_nocase
	mov	r8d,eax
	pop	rcx
	pop	rsi
	test	r8d,r8d
	jz	.raw
	call	ae_set				; the codings it takes, not how it says so
	mov	byte [g_ck+31],al
	lea	rsi,[g_ck+31]
	mov	edx,1
	call	.field
	jmp	.vary
.raw:
	mov	edx,ecx
	call	.field
	jmp	.vary
.done:
	mov	ebx,[r12+CA_KN]			; key=: those values too (cachecond.inc)
	lea	r13,[r12+CA_K]
.keyed:
	test	ebx,ebx
	jz	.keys_done
	dec	ebx
	push	r9
	mov	r9,r13
	call	cc_value
	pop	r9
	mov	edx,ecx
	call	.field
	add	r13,CQ_SIZE
	jmp	.keyed
.keys_done:
	lea	rdi,[g_ck_sha]
	lea	rsi,[g_ck]
	call	sha256_final
	pop	r15
	pop	r14
	pop	r13
	pop	rbx
	ret
; r13 = a parameter's name, r14/r15d = the query from `?`: rsi/edx = its value, the
; first one, edx = -1 when it is not there (not the same as empty)
.param_value:
	mov	rsi,r14
	lea	r8,[r14+r15]
	inc	rsi				; (past `?` or `&`)
.pair:
	cmp	rsi,r8
	jae	.absent
	mov	rdi,rsi				; a name, up to = or &
@@:
	cmp	rsi,r8
	jae	@f
	cmp	byte [rsi],'='
	je	@f
	cmp	byte [rsi],'&'
	je	@f
	inc	rsi
	jmp	@b
@@:
	mov	rcx,rsi
	sub	rcx,rdi
	cmp	rcx,[r13+8]
	jne	.skip_pair
	push	rsi
	push	r8
	mov	rsi,[r13]
	mov	edx,ecx
	push	rdi
	mov	ecx,edx
	repe	cmpsb
	pop	rdi
	pop	r8
	pop	rsi
	jne	.skip_pair
	; its value
	xor	edx,edx
	cmp	rsi,r8
	jae	.value
	cmp	byte [rsi],'='
	jne	.value
	inc	rsi
	mov	rdi,rsi
@@:
	cmp	rdi,r8
	jae	@f
	cmp	byte [rdi],'&'
	je	@f
	inc	rdi
	jmp	@b
@@:
	mov	rdx,rdi
	sub	rdx,rsi
.value:
	ret
.skip_pair:
	cmp	rsi,r8
	jae	.absent
	cmp	byte [rsi],'&'
	je	@f
	inc	rsi
	jmp	.skip_pair
@@:
	inc	rsi
	jmp	.pair
.absent:
	mov	edx,-1
	ret
.ae	db 'accept-encoding'
; a field and its length: two fields must not pass for two others
.field:
	push	rsi
	push	rdx
	mov	[g_ck],edx
	lea	rsi,[g_ck]
	mov	edx,4
	lea	rdi,[g_ck_sha]
	call	sha256_update
	pop	rdx
	pop	rsi
	cmp	edx,-1
	je	.absent_field			; (absent: its mark alone)
	lea	rdi,[g_ck_sha]
	jmp	sha256_update
.absent_field:
	ret
.host	db 'host'

; ZF when the request has no such field. Keeps r12-r15.
macro has_field name
	local n, e
	jmp	e
	n db name
	e:
	lea	rdi,[n]
	mov	esi,e - n
	call	limit_find
	test	ecx,ecx
end macro

; r15 = record, g_hm = the request, H_ACT its action. eax = 1 it is taken care of:
; served, or waiting; 0 it goes on to the backend, with SF_CFILL if it is to fill.
; Keeps rbx, r12-r15.
cache_check:
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.pass0
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_CACHE]
	test	eax,eax
	jnz	.routed
.pass0:
	xor	eax,eax
	ret
.routed:
	push	r12
	push	r13
	dec	eax
	imul	r12,rax,CA_SIZE
	lea	r12,[g_caches+r12]
	mov	rax,[r15+H_BUF]
	mov	dword [rax+HB_CST],CST_MISS
	mov	dword [rax+HB_CW],0
	mov	dword [g_c_sie],NIL
	mov	dword [g_c_sied],0
	mov	dword [g_c_rev],0
	cmp	dword [rax+HB_CPASS],0
	je	@f
	mov	dword [rax+HB_CPASS],0
	jmp	.origin
@@:
	test	dword [r15+H_FLAGS],HX_NOBODY
	jz	.o_method
	test	dword [r15+H_FLAGS],HX_UPGRADE
	jnz	.o_bypass
	; GET, or HEAD, which reads what GET kept and fills nothing
	xor	r13d,r13d			; 1: it may read, not fill
	test	dword [r15+H_FLAGS],HX_HEAD
	jz	@f
	inc	r13d
	jmp	.method
@@:
	cmp	dword [g_hm+HM_MLEN],3
	jne	.origin
	mov	rax,[g_hm+HM_METHOD]
	mov	eax,[rax]
	and	eax,0xFFFFFF
	cmp	eax,'GET'
	jne	.o_method
.method:
	; a method override: a backend that honours it answers another method
	; than this GET, which must not be kept for the next GET
	irp f, 'x-http-method-override', 'x-method-override', 'x-http-method'
		has_field f
		jnz	.o_bypass
	end irp
	lea	r9,[r12+CA_NS]			; no_store=: not looked for, not kept
	mov	edx,[r12+CA_NN]
	call	cc_any
	jc	.o_bypass
	mov	dword [g_c_byp],0		; bypass=: not looked for, kept
	lea	r9,[r12+CA_B]
	mov	edx,[r12+CA_BN]
	call	cc_any
	jnc	@f
	mov	dword [g_c_byp],1
@@:
	; a Range: a hit answers it (206); a miss goes on as it is, and fills nothing
	mov	dword [g_c_rk],0
	has_field 'range'
	jz	@f
	mov	r13d,1
	call	range_parse
	has_field 'if-range'
	jz	@f
	mov	dword [g_c_rk],0		; (all of it: a server may always say more)
@@:
	cmp	dword [r12+CA_SHARED],0
	jne	.conditional
	has_field 'authorization'
	jnz	.o_bypass
	has_field 'cookie'
	jnz	.o_bypass
	; (the route, not HB_AUTHL: that holds, on a route with no auth, what the last
	; request on this session's buffers left; and a yes may come with no name)
	mov	eax,[r15+H_ACT]
	dec	eax
	imul	rax,rax,RA_SIZE
	cmp	dword [g_acts+rax+RA_AUTH],0
	jne	.o_bypass
.conditional:
	; a conditional request reads what is kept, but its answer may be a 304: its
	; validators kept for when the hit is served (cond_fix; maybe after a wait)
	mov	rax,[r15+H_BUF]
	mov	dword [rax+HB_INML],0
	mov	dword [rax+HB_IMSL],0
	has_field 'if-none-match'
	jz	@f
	mov	r13d,1
	cmp	ecx,HB_INM_MAX
	ja	@f				; (a longer list: a 200, as before)
	mov	rax,[r15+H_BUF]
	mov	[rax+HB_INML],ecx
	lea	rdi,[rax+HB_INM]
	rep	movsb
@@:
	has_field 'if-modified-since'
	jz	@f
	mov	r13d,1
	cmp	ecx,32
	ja	@f
	mov	rax,[r15+H_BUF]
	mov	[rax+HB_IMSL],ecx
	lea	rdi,[rax+HB_IMS]
	rep	movsb
@@:
	call	ck_make
	cmp	dword [r12+CA_SLICE],0		; a sliced route: its first slice is looked for
	je	@f
	call	slice_prepare
	jc	@f
	xor	r13d,r13d			; (and fetched, whatever the request)
@@:
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_CK]
	lea	rsi,[g_ck]
	mov	ecx,32
	rep	movsb
	mov	rax,[r15+H_BUF]
	mov	dword [rax+HB_CW],0
	call	qs_clock
	call	ce_find
	cmp	dword [g_c_byp],0		; bypass=: what is kept is not read; the
	je	@f				; answer takes its place
	mov	dword [g_cf_r],NIL
	jmp	.no_disk
@@:
	mov	eax,[g_cf_r]
	cmp	eax,NIL
	je	.no_entry
	call	pm_purged			; a purge since it was fetched?
	jnc	@f
	mov	dword [g_cf_r],NIL
	jmp	.no_entry
@@:
	; fetched for other values of the fields its Vary names: a miss (what the
	; backend says takes its place); not from disk, which keeps no variants
	mov	eax,[g_cf_r]
	ce_ptr
	cmp	qword [rax+CE_VDIG],0
	je	@f
	mov	eax,[g_cf_r]
	mov	rdx,r12
	call	ce_vary_match
	jz	@f
	mov	dword [g_cf_r],NIL
	jmp	.no_disk
@@:
	mov	eax,[g_cf_r]
	ce_ptr
	mov	rcx,[g_qnow]
	cmp	rcx,[rax+CE_FRESH]
	jb	.serve
	cmp	rcx,[rax+CE_STALE]
	jae	.too_old
	; stale, and allowed: a fresh one on disk is better; else this one now, and
	; someone goes for a new one
	call	cd_lookup
	cmp	eax,1
	je	.disk
	test	eax,eax
	jz	@f
	mov	edi,[g_cd_sidx]
	call	cd_unpin
@@:
	call	cache_refresh
	jmp	.serve
.too_old:
	; past stale-while-revalidate, but within stale-if-error: kept, to answer
	; should the backend fail
	mov	eax,[g_cf_r]
	ce_ptr
	mov	ecx,[rax+CE_SIE]
	imul	rcx,rcx,1000000
	add	rcx,[rax+CE_FRESH]
	cmp	[g_qnow],rcx
	jae	@f
	mov	dword [g_c_rev],CW_SIEOK
@@:
	; with a validator (ETag, Last-Modified), and a plain GET that nobody
	; else is fetching: kept too, the request made conditional, and a 304
	; freshens it (RFC 9111 4.3)
	test	r13d,r13d
	jnz	.no_rev
	cmp	dword [g_cf_f],NIL
	jne	.no_rev
	mov	eax,[g_cf_r]
	ce_ptr
	call	ce_validators
	jz	.no_rev
	or	dword [g_c_rev],CW_REV
	jmp	.kept_old
.no_rev:
	cmp	dword [g_c_rev],0
	je	.kill_old
.kept_old:
	mov	eax,[g_cf_r]
	mov	[g_c_sie],eax
	mov	dword [g_cf_r],NIL
	jmp	.no_entry
.kill_old:
	mov	edi,[g_cf_r]
	call	ce_kill
	mov	dword [g_cf_r],NIL
.no_entry:
	; not in this worker's memory: on disk, filled by any of them?
	call	cd_lookup
	test	eax,eax
	jz	.no_disk
	cmp	eax,3
	jne	@f
	mov	edi,[g_cd_sidx]			; (only for an error: looked up again then)
	call	cd_unpin
	mov	dword [g_c_sied],1
	jmp	.no_disk
@@:
	cmp	eax,2
	jne	.disk
	call	cache_refresh
.disk:
	call	cd_serve
	jmp	.taken
.no_disk:
	cmp	dword [g_cf_f],NIL
	jne	.wait
	mov	eax,[g_cf_p]
	cmp	eax,NIL
	je	.miss
	ce_ptr
	mov	rcx,[g_qnow]
	cmp	rcx,[rax+CE_FRESH]
	jb	.origin
	mov	edi,[g_cf_p]
	call	ce_kill
.miss:
	test	r13d,r13d
	jnz	.origin
	sess_ptr
	test	dword [rax+S_FLAGS],SF_SLICE
	jz	@f
	sl_ctx					; a slice: a copy fetches it, this waits
	mov	eax,[rax+SC_K]
	call	slice_fetch
	jnc	.wait
	jmp	.origin
@@:
	call	cache_begin
	jmp	.origin
.wait:
	test	r13d,r13d
	jnz	.origin
	cmp	dword [g_fd_n],FD_MAX
	jae	.origin
	call	cache_hold
	jmp	.taken
.serve:
	mov	edi,[g_cf_r]
	call	cache_serve
.taken:
	mov	eax,1
	jmp	.out
.o_method:
	call	.invalidate
	mov	rax,[r15+H_BUF]
	mov	dword [rax+HB_CST],CST_METHOD
	jmp	.origin
.o_bypass:
	mov	rax,[r15+H_BUF]
	mov	dword [rax+HB_CST],CST_BYPASS
.origin:
	sess_ptr			; (to the backend as it came: not sliced)
	and	dword [rax+S_FLAGS],not SF_SLICE
	; a stale copy to fall back on?
	mov	rdx,[r15+H_BUF]
	mov	ecx,[g_c_sie]
	cmp	ecx,NIL
	je	@f
	mov	eax,ecx
	ce_ptr
	inc	dword [rax+CE_PIN]
	or	ecx,CW_SIEM
	or	ecx,[g_c_rev]
	mov	[rdx+HB_CW],ecx
	jmp	.o_kept
@@:
	cmp	dword [g_c_sied],0
	je	.o_done
	mov	dword [rdx+HB_CW],CW_SIED
.o_kept:
	sess_ptr
	or	dword [rax+S_FLAGS],SF_SIE
.o_done:
	xor	eax,eax
.out:
	pop	r13
	pop	r12
	ret

; an unsafe method (not GET, HEAD, OPTIONS or TRACE) on this URL: what is kept
; of it goes (RFC 9111 4.4), as `okena purge url` takes it, from every worker
; and the disk (at the request: an answer that fails only costs a refetch)
cache_check.invalidate:
	mov	rsi,[g_hm+HM_METHOD]
	mov	eax,[g_hm+HM_MLEN]
	cmp	eax,7
	jne	@f
	cmp	dword [rsi],'OPTI'
	jne	.inv
	cmp	dword [rsi+3],'IONS'
	je	.inv_out
	jmp	.inv
@@:
	cmp	eax,5
	jne	.inv
	cmp	dword [rsi],'TRAC'
	jne	.inv
	cmp	byte [rsi+4],'E'
	je	.inv_out
.inv:
	lea	rdi,[.inv_host]
	mov	esi,4
	call	limit_find			; rsi/ecx = its Host
	mov	edx,ecx
	mov	edi,PK_URL
	mov	rcx,[g_hm+HM_TARGET]
	mov	r8d,[g_hm+HM_TLEN]
	call	pr_add
.inv_out:
	ret
.inv_host	db 'host'


; rsi/ecx = an Accept-Encoding value: al = the codings it takes, of br (1), zstd (2)
; and gzip (4); `*` all of them; one with q=0 none. Keeps r12-r15, rbx.
ae_set:
	xor	r9d,r9d
	lea	r8,[rsi+rcx]
.item:
	cmp	rsi,r8
	jae	.done
	movzx	eax,byte [rsi]
	cmp	al,' '
	je	.sp
	cmp	al,9
	je	.sp
	cmp	al,','
	jne	.token
.sp:
	inc	rsi
	jmp	.item
.token:
	mov	rdi,rsi				; up to ; , or a space
@@:
	cmp	rsi,r8
	jae	@f
	mov	al,[rsi]
	cmp	al,';'
	je	@f
	cmp	al,','
	je	@f
	cmp	al,' '
	je	@f
	inc	rsi
	jmp	@b
@@:
	mov	rcx,rsi
	sub	rcx,rdi
	xor	r10d,r10d			; its bit
	cmp	ecx,1
	jne	@f
	cmp	byte [rdi],'*'
	jne	.params
	mov	r10d,7
	jmp	.params
@@:
	cmp	ecx,2
	jne	@f
	mov	ax,[rdi]
	or	ax,0x2020
	cmp	ax,'br'
	jne	.params
	mov	r10d,1
	jmp	.params
@@:
	cmp	ecx,4
	jne	.params
	mov	eax,[rdi]
	or	eax,0x20202020
	cmp	eax,'zstd'
	jne	@f
	mov	r10d,2
	jmp	.params
@@:
	cmp	eax,'gzip'
	jne	.params
	mov	r10d,4
.params:
	; up to the next item; q=0 (0, 0.0, 0.00, 0.000) takes it away
	xor	r11d,r11d			; q=0 seen
.p:
	cmp	rsi,r8
	jae	.end
	mov	al,[rsi]
	cmp	al,','
	je	.end
	cmp	al,'q'
	je	.q
	cmp	al,'Q'
	jne	.pn
.q:
	lea	rdx,[rsi+1]
	cmp	rdx,r8
	jae	.pn
	cmp	byte [rdx],'='
	jne	.pn
	inc	rdx
	cmp	rdx,r8
	jae	.pn
	cmp	byte [rdx],'0'
	jne	.pn
	inc	rdx
	mov	r11d,1
@@:
	cmp	rdx,r8
	jae	.pn
	mov	al,[rdx]
	cmp	al,'.'
	je	.qd
	cmp	al,'0'
	je	.qd
	cmp	al,'1'
	jb	.pn
	cmp	al,'9'
	ja	.pn
	xor	r11d,r11d			; (0.5: it is taken)
	jmp	.pn
.qd:
	inc	rdx
	jmp	@b
.pn:
	inc	rsi
	jmp	.p
.end:
	test	r11d,r11d
	jnz	.item
	or	r9d,r10d
	jmp	.item
.done:
	mov	eax,r9d
	ret

; rsi/ecx = a Range value: g_c_rk, g_c_ra, g_c_rb. One range of bytes, a-b, a- or
; -n; anything else (several, another unit, garbage) leaves g_c_rk 0: the whole
; answer, which a server may always give. Keeps rbx, r12-r15.
range_parse:
	mov	dword [g_c_rk],0
	lea	r8,[rsi+rcx]
	cmp	ecx,7
	jb	.out
	cmp	dword [rsi],'byte'
	jne	.out
	cmp	word [rsi+4],'s='
	jne	.out
	add	rsi,6
	call	.num
	jc	.suffix
	mov	[g_c_ra],rax
	cmp	rsi,r8
	jae	.out
	cmp	byte [rsi],'-'
	jne	.out
	inc	rsi
	cmp	rsi,r8
	je	.open
	call	.num
	jc	.out
	cmp	rsi,r8
	jne	.out				; (a comma: several)
	cmp	rax,[g_c_ra]
	jb	.out
	mov	[g_c_rb],rax
	mov	dword [g_c_rk],1
	ret
.open:
	mov	dword [g_c_rk],2
	ret
.suffix:
	cmp	rsi,r8
	jae	.out
	cmp	byte [rsi],'-'
	jne	.out
	inc	rsi
	call	.num
	jc	.out
	cmp	rsi,r8
	jne	.out
	mov	[g_c_rb],rax
	mov	dword [g_c_rk],3
.out:
	ret
; digits at rsi (to r8): rax. CF: none, or too many
.num:
	xor	eax,eax
	xor	ecx,ecx
@@:
	cmp	rsi,r8
	jae	@f
	movzx	edx,byte [rsi]
	sub	edx,'0'
	cmp	edx,9
	ja	@f
	cmp	ecx,18
	jae	.nan
	imul	rax,rax,10
	add	rax,rdx
	inc	ecx
	inc	rsi
	jmp	@b
@@:
	test	ecx,ecx
	jz	.nan
	clc
	ret
.nan:
	stc
	ret

; rdi = past a hit's head in HB_UP (r15), eax = its body's length: with a Range to
; answer (g_c_rk), and a 200 kept, the head made a 206 (or a 416) in place: its
; status line, and its last line, the Content-Length the cache wrote, become
; Content-Range and the range's length. g_c_skip, g_c_take: what of the body goes.
; Keeps rbx, r12-r15.
range_fix:
	mov	r9d,eax				; the whole of it
	mov	qword [g_c_skip],0
	mov	[g_c_take],r9
	mov	ecx,[g_c_rk]
	mov	dword [g_c_rk],0
	test	ecx,ecx
	jz	.out
	mov	r10,[r15+H_BUF]
	add	r10,HB_UP			; the head's start
	cmp	dword [r10],'HTTP'
	jne	.out
	cmp	dword [r10+8],' 200'
	jne	.out				; (only what is whole)
	; where it is asked from, and to
	mov	rax,[g_c_ra]
	mov	rdx,[g_c_rb]
	cmp	ecx,1
	je	.ab
	cmp	ecx,2
	je	.from
	; -n: the last n
	test	rdx,rdx
	jz	.none
	mov	rax,r9
	sub	rax,rdx
	jae	@f
	xor	eax,eax
@@:
	lea	rdx,[r9-1]
	jmp	.got
.from:
	lea	rdx,[r9-1]
	jmp	.check
.ab:
	lea	rcx,[r9-1]
	cmp	rdx,rcx
	jbe	.check
	mov	rdx,rcx
.check:
	cmp	rax,r9
	jae	.none
.got:
	mov	[g_c_skip],rax
	mov	rcx,rdx
	sub	rcx,rax
	inc	rcx
	mov	[g_c_take],rcx
	push	rax
	push	rdx
	call	.split				; r11 = the fields', rcx = their length
	jc	.keep2
	push	rdi
	lea	rdi,[.s206]
	call	.status
	pop	rax				; (the old end: nothing of it is needed)
	memit_x 'Content-Range: bytes '
	mov	rax,[rsp+8]
	call	fmt_u64
	mov	byte [rdi],'-'
	inc	rdi
	mov	rax,[rsp]
	call	fmt_u64
	mov	byte [rdi],'/'
	inc	rdi
	mov	eax,r9d
	call	fmt_u64
	memit_x 13,10,'Content-Length: '
	mov	rax,[g_c_take]
	call	fmt_u64
	memit_x 13,10
	add	rsp,16
	ret
.keep2:
	add	rsp,16
	mov	qword [g_c_skip],0
	mov	[g_c_take],r9
	ret
.none:
	; nothing of it there: 416, and no body
	call	.split
	jc	.out
	push	rdi
	lea	rdi,[.s416]
	call	.status
	pop	rax
	memit_x 'Content-Range: bytes */'
	mov	eax,r9d
	call	fmt_u64
	memit_x 13,10,'Content-Length: 0',13,10
	mov	qword [g_c_skip],0
	mov	qword [g_c_take],0
.out:
	ret
; the fields between the status line and the Content-Length line, into g_rng_tmp:
; r11 = there, rcx = their length. CF: not as the cache writes a head.
.split:
	mov	rsi,r10
@@:
	cmp	rsi,rdi
	jae	.bad
	cmp	byte [rsi],10
	je	@f
	inc	rsi
	jmp	@b
@@:
	inc	rsi				; the fields begin
	lea	rdx,[rdi-3]			; the last line: after the line feed before it
@@:
	cmp	rdx,rsi
	jb	.bad
	cmp	byte [rdx],10
	je	@f
	dec	rdx
	jmp	@b
@@:
	inc	rdx
	cmp	dword [rdx],'Cont'
	jne	.bad
	cmp	dword [rdx+8],'Leng'
	jne	.bad
	mov	rcx,rdx
	sub	rcx,rsi
	lea	r11,[g_rng_tmp]
	push	rdi
	push	rcx
	mov	rdi,r11
	rep	movsb
	pop	rcx
	pop	rdi
	clc
	ret
.bad:
	stc
	ret
; rdi = a status line (NUL-ended): it, then the fields, at the head's start; rdi
; past them
.status:
	mov	rsi,rdi
	mov	rdi,r10
@@:
	lodsb
	test	al,al
	jz	@f
	stosb
	jmp	@b
@@:
	mov	rsi,r11
	rep	movsb
	ret
.s206	db 'HTTP/1.1 206 Partial Content',13,10,0
.s416	db 'HTTP/1.1 416 Range Not Satisfiable',13,10,0

; rdi = past a hit's head in HB_UP (r15), after range_fix: a request whose
; validators match what is kept gets a 304 in place of the 200 (RFC 9110 13.1):
; If-None-Match by weak comparison, `*` too; else If-Modified-Since the very
; Last-Modified kept (as nginx's `if_modified_since exact`). The head keeps its
; fields but the Content-Length the cache wrote; nothing of the body goes.
; Keeps rbx, r12-r15.
bss
	g_cond_end	dq ?			; cond_fix: the head's end (rdi, given back)
end bss
cond_fix:
	mov	[g_cond_end],rdi
	mov	r10,[r15+H_BUF]
	mov	eax,[r10+HB_INML]
	or	eax,[r10+HB_IMSL]
	jz	.out
	add	r10,HB_UP
	cmp	dword [r10],'HTTP'
	jne	.out
	cmp	dword [r10+8],' 200'
	jne	.out				; (a 206 made of it stays one)
	mov	r8,[r15+H_BUF]
	cmp	dword [r8+HB_INML],0
	je	.since
	lea	rsi,[.n_etag]
	mov	edx,4
	call	.field
	test	ecx,ecx
	jz	.out
	call	.weak				; rsi/ecx: the tag kept, W/ off
	mov	r9,rsi
	mov	r11d,ecx
	mov	r8,[r15+H_BUF]
	lea	rsi,[r8+HB_INM]
	mov	ecx,[r8+HB_INML]
.tag:
	test	ecx,ecx
	jz	.out
	mov	al,[rsi]
	cmp	al,' '
	je	.skip1
	cmp	al,9
	je	.skip1
	cmp	al,','
	je	.skip1
	cmp	al,'*'
	je	.match
	call	.weak
	cmp	byte [rsi],'"'			; this tag: to its closing quote
	jne	.out
	mov	edx,1
@@:
	cmp	edx,ecx
	jae	.out
	cmp	byte [rsi+rdx],'"'
	je	@f
	inc	edx
	jmp	@b
@@:
	inc	edx				; its length, quotes in
	cmp	edx,r11d
	jne	.next_tag
	push	rsi
	push	rcx
	mov	rdi,r9
	mov	ecx,edx
	repe	cmpsb
	pop	rcx
	pop	rsi
	mov	rdi,[g_cond_end]
	je	.match
.next_tag:
	add	rsi,rdx
	sub	ecx,edx
	jmp	.tag
.skip1:
	inc	rsi
	dec	ecx
	jmp	.tag
.since:
	lea	rsi,[.n_lm]
	mov	edx,13
	call	.field
	mov	r8,[r15+H_BUF]
	cmp	ecx,[r8+HB_IMSL]
	jne	.out
	lea	rdi,[r8+HB_IMS]
	repe	cmpsb
	jne	.out
.match:
	mov	rdi,[g_cond_end]
	call	range_fix.split			; the fields but the Content-Length
	jc	.out
	lea	rdi,[.s304]
	call	range_fix.status		; (rdi: past the 304's fields)
	mov	qword [g_c_skip],0
	mov	qword [g_c_take],0
	ret
.out:
	mov	rdi,[g_cond_end]
	ret
; rsi = a lower-case name, edx = its length: its value in the head [r10, rdi):
; rsi/ecx, ecx 0 when it is not there
.field:
	push	rbx
	push	r12
	mov	r11,r10
.line:
	cmp	r11,rdi
	jae	.none
	cmp	byte [r11],10			; to the next line's start
	je	.at
	inc	r11
	jmp	.line
.at:
	inc	r11
	lea	rax,[r11+rdx]
	cmp	rax,rdi
	jae	.none
	cmp	byte [rax],':'
	jne	.line
	xor	ecx,ecx
@@:
	movzx	eax,byte [r11+rcx]
	or	al,0x20
	cmp	al,[rsi+rcx]
	jne	.line
	inc	ecx
	cmp	ecx,edx
	jb	@b
	lea	rsi,[r11+rdx+1]
@@:
	cmp	byte [rsi],' '
	jne	@f
	inc	rsi
	jmp	@b
@@:
	mov	rax,rsi
@@:
	cmp	rax,rdi
	jae	.none
	cmp	byte [rax],13
	je	@f
	inc	rax
	jmp	@b
@@:
	mov	rcx,rax
	sub	rcx,rsi
	pop	r12
	pop	rbx
	ret
.none:
	xor	ecx,ecx
	pop	r12
	pop	rbx
	ret
; rsi/ecx: past a W/ (a weak tag compares as its strong one)
.weak:
	cmp	ecx,2
	jb	@f
	cmp	word [rsi],'W/'
	jne	@f
	add	rsi,2
	sub	ecx,2
@@:
	ret
.n_etag	db 'etag'
.n_lm	db 'last-modified'
.s304	db 'HTTP/1.1 304 Not Modified',13,10,0

; rdi = a hit's head, past Age's value: its Cache-Status up to `ttl=`: a hit, or a
; stale copy answering for a backend that failed (g_c_fwd, then cleared). Keeps r12-r15.
cache_status_head:
	cmp	dword [g_c_fwd],0
	jne	.stale
	memit_x 13,10,'Cache-Status: okena; hit; ttl='
	ret
.stale:
	memit_x 13,10,'Cache-Status: okena; fwd=stale; fwd-status='
	mov	eax,[g_c_fwd]
	mov	dword [g_c_fwd],0
	call	fmt_u64
	memit_x '; ttl='
	ret

; eax = a status from the backend, or okena's own error for it (ebx, r15): CF unless
; a stale copy answers instead (stale-if-error: 500, 502, 503, 504). From disk, it is
; looked up again (and pinned) here. Keeps rbx, r12-r15.
cache_sie_ok:
	cmp	eax,304
	je	.reval
	cmp	eax,500
	je	@f
	cmp	eax,502
	jb	.no
	cmp	eax,504
	ja	.no
@@:
	push	rax
	sess_ptr
	test	dword [rax+S_FLAGS],SF_SIE
	pop	rax
	jz	.no
	mov	rcx,[r15+H_BUF]
	mov	ecx,[rcx+HB_CW]
	test	ecx,CW_SIEM
	jz	.disk
	test	ecx,CW_REV			; (kept to be revalidated: past its
	jz	.yes				; stale-if-error, not for an error)
	test	ecx,CW_SIEOK
	jnz	.yes
	jmp	.no
.disk:
	test	ecx,CW_SIED
	jz	.no
	push	rax
	lea	rdi,[g_ck]
	mov	rsi,[r15+H_BUF]
	add	rsi,HB_CK
	mov	ecx,32
	rep	movsb
	call	cd_lookup
	mov	ecx,eax
	pop	rax
	test	ecx,ecx
	jz	.no
.yes:
	mov	[g_c_fwd],eax
	clc
	ret
.no:
	stc
	ret
.reval:
	; a 304 for the copy it revalidated: that, freshened, is the answer
	push	rax
	sess_ptr
	test	dword [rax+S_FLAGS],SF_SIE
	pop	rax
	jz	.no
	mov	rcx,[r15+H_BUF]
	mov	ecx,[rcx+HB_CW]
	test	ecx,CW_REV
	jz	.no
	test	ecx,CW_SIEM
	jz	.no
	and	ecx,CW_IDX
	mov	edi,ecx
	call	cache_reval_update
	jc	.no
	mov	dword [g_c_fwd],0
	clc
	ret

; after cache_sie_ok said yes (ebx, r15): the backend let go of, the stale copy as the
; answer, with what the backend said in its Cache-Status
cache_sie_serve:
	mov	dword [g_c_rk],0		; (all of it)
	call	h_upclose
	h_rec
	sess_ptr
	and	dword [rax+S_FLAGS],not SF_SIE
	test	dword [rax+S_FLAGS],SF_CFILL
	jz	@f
	; what it was filling: nobody will finish it
	and	dword [rax+S_FLAGS],not SF_CFILL
	mov	rax,[r15+H_BUF]
	push	rbx
	mov	ebx,[rax+HB_CE]
	mov	edi,ebx
	call	ce_unlink
	mov	edi,ebx
	call	ce_free
	pop	rbx
@@:
	mov	rax,[r15+H_BUF]
	mov	ecx,[rax+HB_CW]
	mov	dword [rax+HB_CW],0
	test	ecx,CW_SIED
	jnz	cd_serve
	and	ecx,CW_IDX
	push	rcx
	mov	eax,ecx
	ce_ptr
	dec	dword [rax+CE_PIN]		; (cache_serve takes it again)
	call	qs_clock
	pop	rdi
	jmp	cache_serve

; ebx, r15: a stale copy kept for an error goes (the exchange is over, or the
; session). Keeps rbx, r12-r15.
cache_sie_drop:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_SIE
	jz	.none
	and	dword [rax+S_FLAGS],not SF_SIE
	mov	rax,[r15+H_BUF]
	mov	edi,[rax+HB_CW]
	mov	dword [rax+HB_CW],0
	test	edi,CW_SIEM
	jz	.none
	and	edi,CW_IDX
	mov	eax,edi
	ce_ptr
	dec	dword [rax+CE_PIN]
	jnz	.none
	cmp	dword [rax+CE_DEAD],0
	je	.none
	jmp	ce_free
.none:
	ret

; rdi = where a response head is being written, r15 = its record: Cache-Status
; (RFC 9211) for an answer of a route with `cache` that went to the backend: forwarded
; on a miss (`stored` when it is kept), past the cache for one person, a range, or a
; method it does not keep. A hit carries its own. Keeps rbx, r8-r15.
cache_status_emit:
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.none
	dec	eax
	imul	rax,rax,RA_SIZE
	cmp	dword [g_acts+rax+RA_CACHE],0
	je	.none
	mov	rax,r15
	sub	rax,[g_http_base]
	shr	rax,H_SHIFT
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	edx,[rax+S_FLAGS]
	test	edx,SF_CACHED or SF_FILE or SF_CREF or SF_MIR
	jnz	.none
	mov	rax,[r15+H_BUF]
	mov	ecx,[rax+HB_CST]
	push	rdx
	push	rcx
	memit_x 'Cache-Status: okena; fwd='
	pop	rcx
	pop	rdx
	cmp	ecx,CST_BYPASS
	jne	@f
	memit_x 'bypass'
	jmp	.eol
@@:
	cmp	ecx,CST_METHOD
	jne	@f
	memit_x 'method'
	jmp	.eol
@@:
	push	rdx
	memit_x 'miss'
	pop	rdx
	test	edx,SF_CFILL
	jz	.eol
	memit_x '; stored'
	mov	rax,[r15+H_BUF]			; (and the access log says so: alf.inc)
	mov	dword [rax+HB_CST],CST_STORED
.eol:
	memit_x 13,10
.none:
	ret

; rax = an entry: its head, in one piece, in g_rv_buf (to g_rv_end). ZF clear
; when it has a validator a request can carry: ETag or Last-Modified (of 256
; bytes at most). Keeps rbx, r12-r15.
ce_validators:
	lea	rdi,[g_rv_buf]
	mov	ecx,[rax+CE_HLEN]
	cmp	ecx,H_UP_CAP
	ja	.none
	mov	eax,[rax+CE_HEAD]
.head:
	test	ecx,ecx
	jz	.copied
	mov	r8d,ecx
	cmp	r8d,CB_SIZE
	jbe	@f
	mov	r8d,CB_SIZE
@@:
	mov	rsi,rax
	shl	rsi,CB_SHIFT
	add	rsi,[g_cb_base]
	sub	ecx,r8d
	xchg	ecx,r8d
	rep	movsb
	mov	ecx,r8d
	mov	rdx,[g_cb_nexts]
	mov	eax,[rdx+rax*4]
	jmp	.head
.copied:
	mov	[g_rv_end],rdi
	lea	r10,[g_rv_buf]
	lea	rsi,[cond_fix.n_etag]
	mov	edx,4
	call	cond_fix.field
	test	ecx,ecx
	jz	@f
	cmp	ecx,256
	jbe	.yes
@@:
	mov	rdi,[g_rv_end]
	lea	r10,[g_rv_buf]
	lea	rsi,[cond_fix.n_lm]
	mov	edx,13
	call	cond_fix.field
	test	ecx,ecx
	jz	.none
	cmp	ecx,256
	ja	.none
.yes:
	or	eax,1				; (ZF clear)
	ret
.none:
	xor	eax,eax				; ZF
	ret

; http_write_request_head (rdi = output, r15 = record): a request that revalidates
; a kept copy (CW_REV) carries its validators, If-None-Match and If-Modified-Since
; (RFC 9111 4.3.1). Keeps rbx, r8-r15.
cache_reval_emit:
	mov	rax,r15				; (its session: ebx counts fields here)
	sub	rax,[g_http_base]
	shr	rax,H_SHIFT
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	test	dword [rax+S_FLAGS],SF_SIE
	jz	.none
	mov	rax,[r15+H_BUF]
	mov	ecx,[rax+HB_CW]
	test	ecx,CW_REV
	jz	.none
	test	ecx,CW_SIEM
	jz	.none
	push	r8
	push	r9
	push	r10
	push	r11
	push	rdi
	and	ecx,CW_IDX
	mov	eax,ecx
	ce_ptr
	call	ce_validators
	jz	.out
	mov	rdi,[g_rv_end]
	lea	r10,[g_rv_buf]
	lea	rsi,[cond_fix.n_etag]
	mov	edx,4
	call	cond_fix.field
	test	ecx,ecx
	jz	@f
	cmp	ecx,256
	ja	@f
	push	rsi
	push	rcx
	mov	rdi,[rsp+16]
	memit_x 'If-None-Match: '
	pop	rcx
	pop	rsi
	rep	movsb
	memit_x 13,10
	mov	[rsp],rdi
@@:
	mov	rdi,[g_rv_end]
	lea	r10,[g_rv_buf]
	lea	rsi,[cond_fix.n_lm]
	mov	edx,13
	call	cond_fix.field
	test	ecx,ecx
	jz	.out
	cmp	ecx,256
	ja	.out
	push	rsi
	push	rcx
	mov	rdi,[rsp+16]
	memit_x 'If-Modified-Since: '
	pop	rcx
	pop	rsi
	rep	movsb
	memit_x 13,10
	mov	[rsp],rdi
.out:
	pop	rdi
	pop	r11
	pop	r10
	pop	r9
	pop	r8
.none:
	ret

; edi = the entry a request revalidated, g_hm = the backend's 304 (ebx, r15): the
; head kept takes the 304's fields, in place of its own of the same names (but
; Content-Length, RFC 9111 3.2), and it is fresh again from now (4.3.4). CF: it
; will not do any more (gone, or the 304 says it is not to be kept), and is
; dropped. Keeps rbx, r12-r15.
cache_reval_update:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r13d,edi
	mov	eax,edi
	ce_ptr
	mov	r12,rax
	cmp	dword [r12+CE_DEAD],0		; (replaced since)
	jne	.fail
	cmp	dword [r12+CE_STATE],CE_READY
	jne	.fail
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.fail
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_CACHE]
	test	eax,eax
	jz	.fail
	dec	eax
	imul	r14,rax,CA_SIZE
	lea	r14,[g_caches+r14]
	mov	rax,r12
	call	ce_validators			; (the head, in g_rv_buf)
	jz	.fail
	; its status: "HTTP/1.1 NNN"
	lea	rsi,[g_rv_buf+9]
	xor	eax,eax
	mov	ecx,3
.digit:
	movzx	edx,byte [rsi]
	sub	edx,'0'
	cmp	edx,9
	ja	.fail
	imul	eax,eax,10
	add	eax,edx
	inc	rsi
	dec	ecx
	jnz	.digit
	mov	[g_hm+HM_STATUS],eax
	; its fields, those the 304 does not have after the 304's own
	mov	ebx,[g_hm+HM_NHDR]		; (the 304's)
	lea	rsi,[g_rv_buf]
	mov	r11,[g_rv_end]
.eol0:
	cmp	rsi,r11
	jae	.merged
	cmp	byte [rsi],10
	lea	rsi,[rsi+1]
	jne	.eol0
.line:
	cmp	rsi,r11
	jae	.merged
	mov	rdi,rsi				; its name, to the colon
@@:
	cmp	rsi,r11
	jae	.merged
	cmp	byte [rsi],':'
	je	@f
	inc	rsi
	jmp	@b
@@:
	mov	r8,rsi
	sub	r8,rdi				; the name's length
	inc	rsi
@@:
	cmp	rsi,r11
	jae	.merged
	cmp	byte [rsi],' '
	jne	@f
	inc	rsi
	jmp	@b
@@:
	mov	r9,rsi				; its value, to the CR
@@:
	cmp	rsi,r11
	jae	.merged
	cmp	byte [rsi],13
	je	@f
	inc	rsi
	jmp	@b
@@:
	mov	r10,rsi
	sub	r10,r9				; the value's length
	add	rsi,2				; (CR LF)
	; Content-Length and Date go (the cache writes the first; the second is
	; the 304's, or none: made now)
	push	r8
	push	rsi
	push	rdi
	mov	esi,r8d
	lea	rdx,[.skip]
	call	name_in
	pop	rdi
	pop	rsi
	pop	r8				; (mem_eq_nocase takes r8)
	jnz	.line
	; one the 304 has: the 304's
	xor	ecx,ecx
.in304:
	cmp	ecx,ebx
	jae	.add
	imul	rax,rcx,HF_SIZE
	inc	ecx
	cmp	[g_hm+HM_HDRS+rax+HF_NLEN],r8d
	jne	.in304
	push	r8
	push	rcx
	push	rsi
	push	rdi
	mov	rsi,[g_hm+HM_HDRS+rax+HF_NAME]
	mov	edx,r8d
	call	mem_eq_nocase
	pop	rdi
	pop	rsi
	pop	rcx
	pop	r8
	test	eax,eax
	jnz	.line
	jmp	.in304
.add:
	mov	eax,[g_hm+HM_NHDR]
	cmp	eax,HM_MAX_HEADERS
	jae	.fail
	inc	dword [g_hm+HM_NHDR]
	imul	rax,rax,HF_SIZE
	lea	rax,[g_hm+HM_HDRS+rax]
	mov	[rax+HF_NAME],rdi
	mov	[rax+HF_NLEN],r8d
	mov	[rax+HF_VALUE],r9
	mov	[rax+HF_VLEN],r10d
	mov	dword [rax+HF_FLAGS],0
	mov	byte [rax+HF_ID],HID_NONE
	jmp	.line
.merged:
	; the head anew, read as the route reads an answer
	mov	edi,[r12+CE_HEAD]
	call	cb_free_chain
	mov	eax,NIL
	mov	[r12+CE_HEAD],eax
	mov	[r12+CE_HTAIL],eax
	mov	dword [r12+CE_HLEN],0
	mov	eax,[r14+CA_TTL]
	mov	[r12+CE_TTL],eax
	mov	eax,[r14+CA_SWR]
	mov	[r12+CE_SWR],eax
	mov	eax,[r14+CA_SIE]
	mov	[r12+CE_SIE],eax
	mov	dword [g_c_notags],1
	mov	dword [g_c_needx],0
	mov	qword [r12+CE_VDIG],0		; (its Vary read again)
	call	cache_fields
	mov	dword [g_c_notags],0
	jc	.kill
	cmp	dword [r12+CE_TTL],0
	je	.kill
	sub	rsp,48
	mov	rdi,rsp
	memit_x 'Content-Length: '
	mov	eax,[r12+CE_BLEN]
	call	fmt_u64
	memit_x 13,10
	mov	rcx,rdi
	sub	rcx,rsp
	mov	rsi,rsp
	lea	r9,[r12+CE_HEAD]
	call	cw_put
	lea	rsp,[rsp+48]
	jc	.kill
	call	qs_clock
	mov	rax,[g_qnow]
	mov	ecx,[r12+CE_AGE0]
	imul	rcx,rcx,1000000
	sub	rax,rcx
	mov	[r12+CE_BORN],rax
	mov	ecx,[r12+CE_TTL]
	imul	rcx,rcx,1000000
	add	rax,rcx
	mov	[r12+CE_FRESH],rax
	mov	ecx,[r12+CE_SWR]
	imul	rcx,rcx,1000000
	add	rax,rcx
	mov	[r12+CE_STALE],rax
	clc
	jmp	.out
.kill:
	mov	edi,r13d
	call	ce_kill
.fail:
	stc
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret
.skip	db 14,'content-length',4,'date',0

; ebx = session, r15 = record: looks again, in a moment
cache_hold:
	mov	rax,[r15+H_BUF]
	inc	dword [rax+HB_CW]
	mov	eax,CW_POLL
	call	fault_hold
	or	dword [g_fd+rcx+FD_SESS],FD_CACHE
	ret

; time to look again: ebx = session, r15 = record
cache_poll:
	cmp	dword [r15+H_STATE],HS_FAULT
	jne	.none
	lea	rdi,[g_ck]
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_CK]
	mov	ecx,32
	rep	movsb
	call	qs_clock
	call	ce_find
	mov	eax,[g_cf_r]
	cmp	eax,NIL
	je	.no_entry
	call	pm_purged
	jc	.no_entry
	mov	eax,[g_cf_r]
	ce_ptr
	mov	rcx,[g_qnow]
	cmp	rcx,[rax+CE_STALE]
	jae	.no_entry
	cmp	qword [rax+CE_VDIG],0		; what it waited for is another variant:
	je	.serve				; on to the backend
	mov	eax,[r15+H_ACT]
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_CACHE]
	dec	eax
	imul	rdx,rax,CA_SIZE
	lea	rdx,[g_caches+rdx]
	mov	eax,[g_cf_r]
	call	ce_vary_match
	jnz	.late
.serve:
	mov	edi,[g_cf_r]
	jmp	cache_serve
.no_entry:
	cmp	dword [g_cf_f],NIL
	je	.again				; (who filled gave up: this one tries)
	mov	rax,[r15+H_BUF]
	cmp	dword [rax+HB_CW],CW_MAX
	jae	.late
	cmp	dword [g_fd_n],FD_MAX
	jae	.late
	jmp	cache_hold
.late:
	mov	rax,[r15+H_BUF]
	mov	dword [rax+HB_CPASS],1
.again:
	cmp	dword [g_cf_p],NIL
	je	@f
	mov	rax,[r15+H_BUF]
	mov	dword [rax+HB_CPASS],1
@@:
	mov	eax,[r15+H_INOFF]
	jmp	http_request
.none:
	ret

; g_ck = the key, r12 = the route's `cache`, r15 = record, ebx = session: an entry to
; fill. No entry to be had: no matter, it just is not kept.
cache_begin:
	call	ce_alloc
	jc	.out
	mov	r8d,eax
	ce_ptr
	mov	dword [rax+CE_STATE],CE_FILL
	mov	rdi,rax
	lea	rsi,[g_ck]
	mov	ecx,32
	rep	movsb
	sub	rdi,32
	mov	eax,[r12+CA_MAX]
	mov	[rdi+CE_MAX],eax
	mov	eax,[r12+CA_TTL]
	mov	[rdi+CE_TTL],eax
	mov	eax,[r12+CA_SWR]
	mov	[rdi+CE_SWR],eax
	mov	eax,[r12+CA_SIE]
	mov	[rdi+CE_SIE],eax
	; what a purge would name it by, and when its fetch began
	push	r8
	call	pr_clock
	mov	eax,[rsp]
	ce_ptr
	mov	rcx,[g_pr_now]
	mov	[rax+CE_RB],rcx
	lea	r9,[rax+CE_META]
	call	pm_request
	jnc	@f
	pop	rdi				; (no room for them: not kept)
	call	ce_free
	jmp	.out
@@:
	mov	r8,[rsp]
	mov	edi,r8d
	call	ce_link
	pop	r8
	mov	rax,[r15+H_BUF]
	mov	[rax+HB_CE],r8d
	sess_ptr
	or	dword [rax+S_FLAGS],SF_CFILL
.out:
	ret

; a stale entry was just found, r12 = the route's `cache`: a copy fetches it again,
; unless one is at it or was refused a moment ago
cache_refresh:
	cmp	dword [g_cf_f],NIL
	jne	.none
	cmp	dword [g_cf_p],NIL
	jne	.pass
.go:
	cmp	dword [g_mir_n],MIR_MAX
	jae	.none
	mov	eax,[g_fd_n]
	cmp	eax,FD_MAX
	jae	.none
	mov	edi,[g_c_pool]			; (no backend is chosen yet: the route's pool)
	cmp	edi,[g_plan_pools]
	jae	.none				; (`split`: none of its own)
	mov	esi,SF_CREF
	xor	edx,edx
	mov	r9d,[r15+H_INOFF]
	mov	r10d,r9d
	call	mirror_new
.none:
	ret
.pass:
	mov	eax,[g_cf_p]
	ce_ptr
	mov	rcx,[g_qnow]
	cmp	rcx,[rax+CE_FRESH]
	jb	.none
	mov	edi,[g_cf_p]
	call	ce_kill
	mov	dword [g_cf_p],NIL
	jmp	.go

; a copy that fetches again, its head parsed: ebx, r15, g_hm: it fills. Keeps r13.
cache_refetch:
	push	r12
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.out
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_CACHE]
	test	eax,eax
	jz	.out
	dec	eax
	imul	r12,rax,CA_SIZE
	lea	r12,[g_caches+r12]
	call	ck_make
	call	slice_copy_key			; (a slice's copy: the slice's key)
	call	ce_find
	cmp	dword [g_cf_f],NIL
	jne	.out
	call	cache_begin
.out:
	pop	r12
	ret

; edi = a ready entry: this request is answered from it. r15, ebx. g_ck, g_qnow.
cache_serve:
	push	r12
	push	r13
	mov	r12d,edi
	mov	eax,edi
	ce_ptr
	mov	r13,rax
	inc	dword [r13+CE_PIN]
	cmp	dword [r13+CE_DEAD],0
	jne	@f				; (one kept for an error, replaced since: in no list)
	mov	edi,r12d
	call	ce_lru_del
	mov	edi,r12d
	call	ce_lru_add
@@:
	mov	rax,[r15+H_BUF]
	mov	dword [rax+HB_CW],0
	mov	[rax+HB_CE],r12d
	mov	qword [rax+HB_HT0],0
	sess_ptr
	or	dword [rax+S_FLAGS],SF_CACHED
	mov	dword [rax+S_SERVER],NIL
	mov	qword [r15+H_UPT0],0
	; the head, and how old it is
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_UP]
	mov	eax,[r13+CE_HEAD]
	mov	ecx,[r13+CE_HLEN]
.head:
	test	ecx,ecx
	jz	.head_done
	mov	r8d,ecx
	cmp	r8d,CB_SIZE
	jbe	@f
	mov	r8d,CB_SIZE
@@:
	mov	rdx,rax
	shl	rdx,CB_SHIFT
	add	rdx,[g_cb_base]
	mov	rsi,rdx
	sub	ecx,r8d
	xchg	ecx,r8d
	rep	movsb
	mov	ecx,r8d
	mov	rdx,[g_cb_nexts]
	mov	eax,[rdx+rax*4]
	jmp	.head
.head_done:
	mov	eax,[r13+CE_BLEN]
	call	range_fix
	call	cond_fix
	mov	eax,[r13+CE_BLEN]
	call	slice_fix
	memit_x 'Age: '
	mov	rax,[g_qnow]
	sub	rax,[r13+CE_BORN]
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	call	fmt_u64
	call	cache_status_head
	mov	rax,[r13+CE_FRESH]
	sub	rax,[g_qnow]
	jns	@f
	mov	byte [rdi],'-'			; (stale, by any amount: never ttl=0)
	inc	rdi
	neg	rax
	add	rax,999999
@@:
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	call	fmt_u64
	memit_x 13,10,13,10
	mov	rax,[r15+H_BUF]
	lea	rax,[rax+HB_UP]
	sub	rdi,rax
	mov	[r15+H_UPLEN],edi
	mov	dword [r15+H_UPOFF],0
	mov	rax,[r15+H_BUF]
	mov	ecx,[r13+CE_BODY]
	mov	rdx,[g_c_skip]			; (a range: its first block, and where in it)
@@:
	cmp	rdx,CB_SIZE
	jb	@f
	sub	rdx,CB_SIZE
	mov	r8,[g_cb_nexts]
	mov	ecx,[r8+rcx*4]
	jmp	@b
@@:
	mov	[rax+HB_CPOSB],ecx
	mov	[rax+HB_CPOS],edx
	mov	rcx,[g_c_take]
	mov	[rax+HB_CLEFT],ecx
	; a body that fits after the head goes into UP with it, as a backend's
	; that came in one read: one send for both, no turn of its own
	; (hits of 100 bytes through two cores: 163k -> 276k a second)
	test	r12d,CD_MARK
	jnz	.whole_done			; (from disk: as it comes)
	sess_ptr
	test	dword [rax+S_FLAGS],SF_SLICE
	jnz	.whole_done
	mov	rax,[r15+H_BUF]
	mov	ecx,[rax+HB_CLEFT]
	test	ecx,ecx
	jz	.whole_done
	mov	edx,H_UP_CAP
	sub	edx,[r15+H_UPLEN]
	cmp	ecx,edx
	ja	.whole_done
	mov	rdi,rax
	mov	edx,[r15+H_UPLEN]
	lea	rdi,[rdi+HB_UP+rdx]
	add	[r15+H_UPLEN],ecx
	mov	r8d,ecx				; to copy
	mov	dword [rax+HB_CLEFT],0
	mov	r9d,[rax+HB_CPOSB]
	mov	r10d,[rax+HB_CPOS]
.whole:
	mov	ecx,CB_SIZE
	sub	ecx,r10d
	cmp	ecx,r8d
	cmova	ecx,r8d
	sub	r8d,ecx
	mov	rsi,r9
	shl	rsi,CB_SHIFT
	add	rsi,[g_cb_base]
	add	rsi,r10
	rep	movsb
	test	r8d,r8d
	jz	.whole_done
	mov	rdx,[g_cb_nexts]
	mov	r9d,[rdx+r9*4]
	xor	r10d,r10d
	jmp	.whole
.whole_done:
	mov	dword [r15+H_STATE],HS_RESP_HEAD
	mov	edi,ebx
	mov	esi,PH_RESPONSE
	call	ph_arm
	pop	r13
	pop	r12
	jmp	http_resp_head

; h_recv on the upstream side of a hit: ebx = session, rdi = buffer, esi = room
cache_recv:
	h_rec
	mov	r8,[r15+H_BUF]
	sess_ptr
	test	dword [rax+S_FLAGS],SF_SLICE
	jz	@f
	call	slice_ahead			; (the next slice asked for now)
	cmp	dword [r8+HB_CLEFT],0
	je	slice_next			; this one spent
@@:
	mov	eax,[r8+HB_CE]
	cmp	eax,NIL
	je	@f
	test	eax,CD_MARK
	jnz	cd_recv				; from disk
@@:
	mov	ecx,[r8+HB_CLEFT]
	cmp	ecx,esi
	cmova	ecx,esi
	mov	r9d,ecx				; how much
	mov	r10d,ecx
	sub	[r8+HB_CLEFT],ecx
.more:
	test	r10d,r10d
	jz	.done
	mov	eax,[r8+HB_CPOSB]
	mov	edx,[r8+HB_CPOS]
	mov	ecx,CB_SIZE
	sub	ecx,edx
	cmp	ecx,r10d
	cmova	ecx,r10d
	sub	r10d,ecx
	mov	rsi,rax
	shl	rsi,CB_SHIFT
	add	rsi,[g_cb_base]
	add	rsi,rdx
	add	edx,ecx
	rep	movsb
	cmp	edx,CB_SIZE
	jne	@f
	mov	rcx,[g_cb_nexts]
	mov	eax,[rcx+rax*4]
	mov	[r8+HB_CPOSB],eax
	xor	edx,edx
@@:
	mov	[r8+HB_CPOS],edx
	jmp	.more
.done:
	mov	eax,r9d
	mov	edx,1
	mov	ecx,SIDE_UP
	jmp	hep_queue

; g_hm = an answer's head: ebx, r15: a session that fills looks at it. Keeps all
; but rax, rcx, rdx, rsi, rdi, r8-r11.
cache_head:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_CFILL
	jz	.none
	push	r12
	push	r13
	push	r14
	mov	rax,[r15+H_BUF]
	mov	eax,[rax+HB_CE]
	mov	r14d,eax
	ce_ptr
	mov	r12,rax
	mov	rax,[r15+H_BUF]			; a slice's copy: its own answers
	cmp	dword [rax+HB_SPLIT],0
	je	.whole
	sess_ptr
	test	dword [rax+S_FLAGS],SF_CREF
	jz	.whole
	call	slice_answer_ok
	jc	.no
	jmp	.status
.whole:
	mov	dword [g_c_needx],0
	mov	eax,[g_hm+HM_STATUS]
	cmp	eax,200
	je	.status
	cmp	eax,301
	je	.status
	cmp	eax,308
	je	.status
	cmp	eax,404
	je	.status
	cmp	eax,410
	je	.status
	; any other final status, with a lifetime of its own (cache_fields), but a
	; range, a 304, and a 204 (no Content-Length may go with it)
	cmp	eax,200
	jb	.no
	cmp	eax,599
	ja	.no
	cmp	eax,204
	je	.no
	cmp	eax,206
	je	.no
	cmp	eax,304
	je	.no
	mov	dword [g_c_needx],1
.status:
	mov	eax,[r15+H_RBODY]
	cmp	eax,BK_CHUNKED
	je	.chunked
	cmp	eax,BK_LENGTH
	jne	.no
	mov	rax,[r15+H_RREMAIN]
	mov	[r12+CE_WANT],rax
	mov	ecx,[r12+CE_MAX]
	cmp	rax,rcx
	ja	.no
	mov	rcx,[g_plan_cmem]		; more than the worker's memory: it would be
	test	rcx,rcx				; dropped half way (and the disk is filled
	jnz	@f				; from it)
	mov	ecx,CACHE_MEM_DEF
@@:
	cmp	rax,rcx
	jae	.no
	jmp	.fields
.chunked:
	mov	qword [r12+CE_WANT],-1
.fields:
	call	cache_fields
	jc	.no
	cmp	dword [r12+CE_TTL],0
	je	.no
	jmp	.out
.no:
	call	cache_no
.out:
	pop	r14
	pop	r13
	pop	r12
.none:
	ret

; ebx, r15: what it was filling will not do: nobody waits for it for a while
cache_no:
	push	r12
	sess_ptr
	and	dword [rax+S_FLAGS],not SF_CFILL
	mov	rax,[r15+H_BUF]
	mov	r12d,[rax+HB_CE]
	mov	eax,r12d
	ce_ptr
	push	rax
	mov	edi,[rax+CE_HEAD]
	call	cb_free_chain
	mov	rax,[rsp]
	mov	edi,[rax+CE_BODY]
	call	cb_free_chain
	mov	rax,[rsp]
	mov	edi,[rax+CE_META]
	call	cb_free_chain
	call	qs_clock
	pop	rax
	mov	ecx,NIL
	mov	[rax+CE_HEAD],ecx
	mov	[rax+CE_BODY],ecx
	mov	[rax+CE_META],ecx
	mov	dword [rax+CE_STATE],CE_PASS
	mov	rcx,[g_qnow]
	add	rcx,CP_SECS * 1000000
	mov	[rax+CE_FRESH],rcx
	mov	edi,r12d
	call	ce_lru_add
	pop	r12
	ret

; r12 = the entry, g_hm = the head: the head kept, Cache-Control read. CF: not kept.
cache_fields:
	push	rbx
	push	r13
	push	r14
	mov	dword [g_c_ccage],0		; (max-age or s-maxage said: Expires does not count)
	mov	qword [g_c_expp],0
	mov	qword [g_c_agev],-1
	mov	qword [g_c_datep],0
	mov	r14d,[r12+CE_SWR]
	; CDN-Cache-Control (RFC 9213): a cache like this one takes its directives
	; in place of Cache-Control's (which goes on downstream, unread here)
	mov	dword [g_c_cdn],0
	xor	ebx,ebx
.cdn_look:
	cmp	ebx,[g_hm+HM_NHDR]
	jae	.cdn_done
	imul	r13,rbx,HF_SIZE
	lea	r13,[g_hm+HM_HDRS+r13]
	inc	ebx
	cmp	dword [r13+HF_NLEN],17
	jne	.cdn_look
	mov	rdi,[r13+HF_NAME]
	lea	rsi,[.n_cdn]
	mov	edx,17
	call	.same
	jz	.cdn_look
	call	cdn_valid			; not a Structured Field dictionary, or a
	jc	.cdn_look			; number that is not one: as if not there
	mov	dword [g_c_cdn],1
	call	cache_control
	jc	.no
	jmp	.cdn_look
.cdn_done:
	; the status line
	sub	rsp,48
	mov	rdi,rsp
	memit_x 'HTTP/1.1 '
	mov	eax,[g_hm+HM_STATUS]
	call	fmt_u64
	memit_x ' OK',13,10
	mov	rcx,rdi
	sub	rcx,rsp
	mov	rsi,rsp
	lea	r9,[r12+CE_HEAD]
	; (first, last, length: CE_HEAD, CE_HTAIL, CE_HLEN)
	call	cw_put
	lea	rsp,[rsp+48]
	jc	.no
	xor	ebx,ebx
.field:
	cmp	ebx,[g_hm+HM_NHDR]
	jae	.done
	imul	r13,rbx,HF_SIZE
	lea	r13,[g_hm+HM_HDRS+r13]
	inc	ebx
	test	dword [r13+HF_FLAGS],HFF_HOP	; a hop's (named in Connection too):
	jnz	.field				; never kept (RFC 9111 3.1)
	cmp	dword [r13+HF_NLEN],3		; Age: its value counts (RFC 9111 4.2.3)
	jne	.not_agef
	mov	rdi,[r13+HF_NAME]
	lea	rsi,[.n_age]
	mov	edx,3
	call	.same
	jz	.not_agef
	cmp	qword [g_c_agev],0		; the first Age, its first value: what
	jge	.field				; counts (RFC 9111 5.1); not a number, none
	mov	rsi,[r13+HF_VALUE]
	mov	ecx,[r13+HF_VLEN]
	call	.decimal
	jc	.field
	mov	[g_c_agev],rax
	jmp	.field
.not_agef:
	cmp	dword [r13+HF_NLEN],4		; Date: kept, and when the answer was made
	jne	.not_date
	mov	rdi,[r13+HF_NAME]
	lea	rsi,[.n_date]
	mov	edx,4
	call	.same
	jz	.not_date
	mov	rax,[r13+HF_VALUE]
	mov	[g_c_datep],rax
	mov	eax,[r13+HF_VLEN]
	mov	[g_c_datel],eax
	jmp	.keep
.not_date:
	mov	rdi,[r13+HF_NAME]
	mov	ecx,[r13+HF_NLEN]
	cmp	ecx,10
	jne	@f
	lea	rsi,[.n_setc]
	mov	edx,ecx
	call	.same
	jnz	.no
@@:
	mov	ecx,[r13+HF_NLEN]
	cmp	ecx,13
	jne	@f
	mov	rdi,[r13+HF_NAME]
	lea	rsi,[.n_cc]
	mov	edx,ecx
	call	.same
	jz	@f
	cmp	dword [g_c_cdn],0		; (CDN-Cache-Control's said instead)
	jne	.keep
	call	cache_control
	jc	.no
	jmp	.keep
@@:
	cmp	dword [r13+HF_NLEN],7
	jne	@f
	mov	rdi,[r13+HF_NAME]
	lea	rsi,[.n_exp]
	mov	edx,7
	call	.same
	jz	@f
	mov	rax,[r13+HF_VALUE]		; (looked at once the fields are read)
	mov	[g_c_expp],rax
	mov	eax,[r13+HF_VLEN]
	mov	[g_c_expl],eax
	jmp	.keep
@@:
	cmp	dword [r13+HF_NLEN],4
	jne	.not_vary
	mov	rdi,[r13+HF_NAME]
	lea	rsi,[.n_vary]
	mov	edx,4
	call	.same
	jz	.not_age
	call	cache_vary
	jc	.no
	jmp	.keep
.not_age:
.not_vary:
	; what a hit says for itself, or says again
	mov	rdi,[r13+HF_NAME]
	mov	esi,[r13+HF_NLEN]
	lea	rdx,[.dropped]
	call	name_in
	jnz	.field
.keep:
	mov	rsi,[r13+HF_NAME]
	mov	ecx,[r13+HF_NLEN]
	lea	r9,[r12+CE_HEAD]
	call	cw_put
	jc	.no
	lea	rsi,[.sep]
	mov	ecx,2
	lea	r9,[r12+CE_HEAD]
	call	cw_put
	jc	.no
	mov	rsi,[r13+HF_VALUE]
	mov	ecx,[r13+HF_VLEN]
	lea	r9,[r12+CE_HEAD]
	call	cw_put
	jc	.no
	lea	rsi,[.eol]
	mov	ecx,2
	lea	r9,[r12+CE_HEAD]
	call	cw_put
	jc	.no
	jmp	.field
.done:
	; when it was made: its Date, else now (the wall clock, seconds)
	sub	rsp,16
	mov	edi,CLOCK_REALTIME
	mov	rsi,rsp
	mov	eax,SYS_clock_gettime
	syscall
	mov	rax,[rsp]
	add	rsp,16
	push	rax				; [rsp+8]: now
	push	rax				; [rsp]: its Date
	cmp	qword [g_c_datep],0
	je	@f
	mov	rsi,[g_c_datep]
	mov	ecx,[g_c_datel]
	call	http_date_parse
	jc	@f
	mov	[rsp],rax
@@:
	; its age when it came (RFC 9111 4.2.3): the larger of its Age and how
	; long ago its Date was
	mov	rax,[rsp+8]
	sub	rax,[rsp]
	jns	@f
	xor	eax,eax
@@:
	mov	rcx,[g_c_agev]
	test	rcx,rcx
	js	@f
	cmp	rcx,rax
	cmova	rax,rcx
@@:
	mov	ecx,0x3FFFFFFF
	cmp	rax,rcx
	cmova	rax,rcx
	mov	[r12+CE_AGE0],eax
	; Expires, when no max-age or s-maxage said (RFC 9111 5.3): its lifetime
	; is Expires less its Date (4.2.1); past, or not a date ("0" is one way of
	; saying it), and it is not kept
	cmp	qword [g_c_expp],0
	je	.no_expires
	cmp	dword [g_c_ccage],0
	jne	.no_expires
	mov	rsi,[g_c_expp]
	mov	ecx,[g_c_expl]
	call	http_date_parse
	jc	.no_dates
	sub	rax,[rsp]			; seconds of life
	jle	.no_dates
	mov	ecx,0x7FFFFFFF
	cmp	rax,rcx
	cmova	rax,rcx
	mov	[r12+CE_TTL],eax
.no_expires:
	add	rsp,16
	cmp	dword [g_c_needx],0		; a status kept only with its own lifetime
	je	@f
	cmp	dword [g_c_ccage],0
	jne	@f
	cmp	qword [g_c_expp],0
	je	.no
@@:
	; fresh no longer than its age already: not kept (no stale answer to keep)
	mov	eax,[r12+CE_AGE0]
	cmp	eax,[r12+CE_TTL]
	jae	.no
	jmp	.aged
.no_dates:
	add	rsp,16
	jmp	.no
.aged:
	cmp	dword [g_c_notags],0		; (a 304's freshening: they are kept)
	jne	@f
	call	pm_tags				; its tags, for a purge
	jc	.no
@@:
	mov	[r12+CE_SWR],r14d
	and	dword [r12+CE_SIE],0x7FFFFFFF	; (must-revalidate's lock off)
	cmp	dword [r12+CE_HLEN],H_UP_CAP - 256
	ja	.no
	clc
	jmp	.out
.no:
	stc
.out:
	pop	r14
	pop	r13
	pop	rbx
	ret
; ZF clear when they are the same
.same:
	call	mem_eq_nocase
	test	eax,eax
	ret
; rsi/ecx = a field's value: rax = its first value's digits (up to a comma or
; a blank; more than 2^31 is 2^31), CF when it is none or not all digits
.decimal:
	xor	eax,eax
	xor	r8d,r8d				; digits
.dec_next:
	test	ecx,ecx
	jz	.dec_end
	movzx	edx,byte [rsi]
	cmp	dl,','
	je	.dec_end
	cmp	dl,' '
	je	.dec_end
	cmp	dl,9
	je	.dec_end
	sub	edx,'0'
	cmp	edx,9
	ja	.nan
	inc	r8d
	mov	r9d,1 shl 31
	cmp	rax,r9
	jae	@f				; (saturated)
	imul	rax,rax,10
	add	rax,rdx
@@:
	inc	rsi
	dec	ecx
	jmp	.dec_next
.dec_end:
	test	r8d,r8d
	jz	.nan
	mov	ecx,1 shl 31
	cmp	rax,rcx
	cmova	rax,rcx
	clc
	ret
.nan:
	stc
	ret
.n_cdn	db 'cdn-cache-control'
.n_age	db 'age'
.n_date	db 'date'
.dropped db 3,'age',14,'content-length',17,'transfer-encoding',10,'connection'
	db 10,'keep-alive',12,'cache-status',0
.n_setc	db 'set-cookie'
.n_cc	db 'cache-control'
.n_exp	db 'expires'
.n_vary	db 'vary'
.sep	db ': '
.eol	db 13,10

; rdi = a name, esi = its length, rdx = a list (length, name, ..., 0): ZF clear when
; it is in it, in any case. Keeps r12-r15, rbx.
name_in:
	push	r12
	push	r13
	push	r14
	mov	r12,rdi
	mov	r13d,esi
	mov	r14,rdx
.next:
	movzx	eax,byte [r14]
	test	eax,eax
	jz	.out				; (ZF)
	cmp	eax,r13d
	jne	.other
	mov	rdi,r12
	lea	rsi,[r14+1]
	mov	edx,eax
	call	mem_eq_nocase
	test	eax,eax
	jnz	.out
	movzx	eax,byte [r14]
.other:
	lea	r14,[r14+rax+1]
	jmp	.next
.out:
	pop	r14
	pop	r13
	pop	r12
	ret

; r13 = a CDN-Cache-Control field: CF unless it is a Structured Field dictionary
; (RFC 8941 3.2: key [= bare item], comma between, parameters after ';') whose
; max-age, s-maxage and stale-* values are integers. Keeps rbx, r12-r15.
cdn_valid:
	mov	rsi,[r13+HF_VALUE]
	mov	eax,[r13+HF_VLEN]
	lea	r8,[rsi+rax]
	call	.ows
	cmp	rsi,r8
	jae	.bad				; (empty)
.member:
	; a key: lcalpha or *, then lcalpha, digit, _ - . *
	mov	r9,rsi
	call	.key
	jc	.bad
	mov	r10,rsi				; (its end)
	xor	r11d,r11d			; 1: its value must be an integer
	mov	rcx,r10
	sub	rcx,r9
	cmp	ecx,7
	jne	@f
	cmp	dword [r9],'max-'
	jne	.not_numeric
	cmp	word [r9+4],'ag'
	jne	.not_numeric
	cmp	byte [r9+6],'e'
	jne	.not_numeric
	mov	r11d,1
	jmp	.not_numeric
@@:
	cmp	ecx,8
	jne	@f
	cmp	dword [r9],'s-ma'
	jne	.not_numeric
	cmp	dword [r9+4],'xage'
	jne	.not_numeric
	mov	r11d,1
	jmp	.not_numeric
@@:
	cmp	ecx,6
	jb	.not_numeric
	cmp	dword [r9],'stal'
	jne	.not_numeric
	cmp	word [r9+4],'e-'
	jne	.not_numeric
	mov	r11d,1
.not_numeric:
	cmp	rsi,r8
	jae	.params
	cmp	byte [rsi],'='
	jne	.params
	inc	rsi
	call	.bare				; eax: 1 an integer
	jc	.bad
	test	r11d,r11d
	jz	.params
	test	eax,eax
	jz	.bad				; (max-age="10000": the wrong type)
.params:
	cmp	rsi,r8				; ;key[=bare item] ...
	jae	.end
	cmp	byte [rsi],';'
	jne	.next
	inc	rsi
	call	.ows_sp
	call	.key
	jc	.bad
	cmp	rsi,r8
	jae	.end
	cmp	byte [rsi],'='
	jne	.params
	inc	rsi
	call	.bare
	jc	.bad
	jmp	.params
.next:
	call	.ows
	cmp	rsi,r8
	jae	.end
	cmp	byte [rsi],','
	jne	.bad
	inc	rsi
	call	.ows
	cmp	rsi,r8
	jae	.bad				; (a trailing comma)
	jmp	.member
.end:
	clc
	ret
.bad:
	stc
	ret
.ows:
	cmp	rsi,r8
	jae	@f
	cmp	byte [rsi],' '
	je	.ows_one
	cmp	byte [rsi],9
	jne	@f
.ows_one:
	inc	rsi
	jmp	.ows
@@:
	ret
.ows_sp:
	cmp	rsi,r8
	jae	@f
	cmp	byte [rsi],' '
	jne	@f
	inc	rsi
	jmp	.ows_sp
@@:
	ret
; a key at rsi: past it, CF when none
.key:
	cmp	rsi,r8
	jae	.key_bad
	mov	al,[rsi]
	cmp	al,'*'
	je	.key_more
	sub	al,'a'
	cmp	al,25
	ja	.key_bad
.key_more:
	inc	rsi
	cmp	rsi,r8
	jae	.key_ok
	mov	al,[rsi]
	cmp	al,'*'
	je	.key_more
	cmp	al,'_'
	je	.key_more
	cmp	al,'-'
	je	.key_more
	cmp	al,'.'
	je	.key_more
	mov	ah,al
	sub	ah,'0'
	cmp	ah,9
	jbe	.key_more
	sub	al,'a'
	cmp	al,25
	jbe	.key_more
.key_ok:
	clc
	ret
.key_bad:
	stc
	ret
; a bare item at rsi: past it; eax = 1 for an integer; CF when not one
.bare:
	cmp	rsi,r8
	jae	.key_bad
	mov	al,[rsi]
	cmp	al,'"'
	je	.string
	cmp	al,'?'
	je	.boolean
	cmp	al,'-'
	je	.number
	mov	ah,al
	sub	ah,'0'
	cmp	ah,9
	jbe	.number
	cmp	al,'*'				; a token: ALPHA or *, then tchar : /
	je	.token
	or	al,0x20
	sub	al,'a'
	cmp	al,25
	ja	.key_bad
.token:
	inc	rsi
	cmp	rsi,r8
	jae	.not_int
	movzx	eax,byte [rsi]
	cmp	al,':'
	je	.token
	cmp	al,'/'
	je	.token
	lea	rcx,[http_tchar]
	cmp	byte [rcx+rax],0
	jne	.token
	jmp	.not_int
.string:
	inc	rsi
	cmp	rsi,r8
	jae	.key_bad
	mov	al,[rsi]
	cmp	al,'"'
	je	.string_end
	cmp	al,'\'
	jne	@f
	inc	rsi
	cmp	rsi,r8
	jae	.key_bad
	jmp	.string
@@:
	cmp	al,' '
	jb	.key_bad
	cmp	al,0x7E
	ja	.key_bad
	jmp	.string
.string_end:
	inc	rsi
	jmp	.not_int
.boolean:
	inc	rsi
	cmp	rsi,r8
	jae	.key_bad
	mov	al,[rsi]
	cmp	al,'0'
	je	@f
	cmp	al,'1'
	jne	.key_bad
@@:
	inc	rsi
	jmp	.not_int
.number:
	xor	ecx,ecx				; digits
	xor	edx,edx				; a '.': a decimal
	cmp	byte [rsi],'-'
	jne	.digit
	inc	rsi
.digit:
	cmp	rsi,r8
	jae	.number_end
	mov	al,[rsi]
	cmp	al,'.'
	jne	@f
	test	edx,edx
	jnz	.key_bad
	inc	edx
	inc	rsi
	jmp	.digit
@@:
	sub	al,'0'
	cmp	al,9
	ja	.number_end
	inc	ecx
	inc	rsi
	jmp	.digit
.number_end:
	test	ecx,ecx
	jz	.key_bad
	cmp	ecx,15
	ja	.key_bad
	xor	eax,eax
	test	edx,edx
	jnz	@f
	inc	eax				; an integer
@@:
	clc
	ret
.not_int:
	xor	eax,eax
	clc
	ret

; r13 = a Cache-Control field, r12 = the entry, r14d = the stale window: CF not to
; be kept; CE_TTL, r14d as it says. s-maxage over max-age, wherever they stand.
cache_control:
	push	rbx
	push	r15
	mov	rsi,[r13+HF_VALUE]
	mov	eax,[r13+HF_VLEN]
	lea	r15,[rsi+rax]
	mov	rbx,-1				; s-maxage seen
.token:
	cmp	rsi,r15
	jae	.done
	cmp	byte [rsi],' '
	je	.skip
	cmp	byte [rsi],9
	je	.skip
	cmp	byte [rsi],','
	jne	.word
.skip:
	inc	rsi
	jmp	.token
.word:
	mov	r8,rsi				; the token, up to = or ,
.w:
	cmp	rsi,r15
	jae	.w_end
	mov	al,[rsi]
	cmp	al,','
	je	.w_end
	cmp	al,'='
	je	.w_end
	cmp	al,' '
	je	.w_end
	inc	rsi
	jmp	.w
.w_end:
	mov	rcx,rsi
	sub	rcx,r8
	push	rsi
	push	rcx
	push	r8
	mov	rdi,r8
	mov	esi,ecx
	lea	rdx,[.refused]
	call	name_in
	mov	rax,[rsp]
	mov	rdi,rax
	mov	esi,[rsp+8]
	mov	r9d,0
	setnz	r9b
	lea	rdx,[.strict]
	push	r9
	call	name_in
	pop	r9
	pop	r8
	pop	rcx
	pop	rsi
	jz	@f
	xor	r14d,r14d			; no stale window
	mov	dword [r12+CE_SIE],0x80000000	; (nor for errors, whatever follows)
@@:
	test	r9d,r9d
	jnz	.refuse
	cmp	ecx,7
	jne	.not_max
	push	rsi
	push	rcx
	push	r8
	mov	rdi,r8
	lea	rsi,[.n_max]
	mov	edx,7
	call	mem_eq_nocase
	pop	r8
	pop	rcx
	pop	rsi
	test	eax,eax
	jz	.not_max
	call	.seconds
	jc	.refuse
	mov	dword [g_c_ccage],1
	cmp	rbx,-1
	jne	.value_end			; (s-maxage said)
	mov	[r12+CE_TTL],eax
	jmp	.value_end
.not_max:
	cmp	ecx,14
	jne	.not_sie
	push	rsi
	push	rcx
	push	r8
	mov	rdi,r8
	lea	rsi,[.n_sie]
	mov	edx,14
	call	mem_eq_nocase
	pop	r8
	pop	rcx
	pop	rsi
	test	eax,eax
	jz	.value_end
	call	.seconds
	jc	.value_end			; (not a number: not taken)
	test	dword [r12+CE_SIE],0x80000000
	jnz	.value_end
	mov	[r12+CE_SIE],eax
	jmp	.value_end
.not_sie:
	cmp	ecx,8
	jne	.value_end
	push	rsi
	push	rcx
	push	r8
	mov	rdi,r8
	lea	rsi,[.n_smax]
	mov	edx,8
	call	mem_eq_nocase
	pop	r8
	pop	rcx
	pop	rsi
	test	eax,eax
	jz	.value_end
	call	.seconds
	jc	.refuse
	mov	dword [g_c_ccage],1
	mov	rbx,rax
	mov	[r12+CE_TTL],eax
.value_end:
	; past a value, quoted ones too
.ve:
	cmp	rsi,r15
	jae	.done
	mov	al,[rsi]
	cmp	al,'"'
	jne	@f
.q:
	inc	rsi
	cmp	rsi,r15
	jae	.done
	cmp	byte [rsi],'"'
	jne	.q
	inc	rsi
	jmp	.ve
@@:
	cmp	al,','
	je	.token
	inc	rsi
	jmp	.ve
.done:
	clc
	jmp	.out
.refuse:
	stc
.out:
	pop	r15
	pop	rbx
	ret
; rsi at "=123": rax = it, rsi past it. CF: not a number
.seconds:
	cmp	rsi,r15
	jae	.nan
	cmp	byte [rsi],'='
	jne	.nan
	inc	rsi
	xor	eax,eax
	xor	ecx,ecx
.d:
	cmp	rsi,r15
	jae	.d_end
	movzx	edx,byte [rsi]
	sub	edx,'0'
	cmp	edx,9
	ja	.d_end
	imul	rax,rax,10
	add	rax,rdx
	cmp	rax,1 shl 30
	ja	.nan
	inc	ecx
	inc	rsi
	jmp	.d
.d_end:
	test	ecx,ecx
	jz	.nan
	clc
	ret
.nan:
	stc
	ret
.refused db 8,'no-store',7,'private',8,'no-cache',0
.strict	db 15,'must-revalidate',16,'proxy-revalidate',0
.n_max	db 'max-age'
.n_smax	db 's-maxage'
.n_sie	db 'stale-if-error'

; r13 = a Vary field, r12 = the entry, r15 = record: CF unless all it names are in
; the route's vary=: it would have to be in the key.
cache_vary:
	mov	eax,[r15+H_ACT]
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_CACHE]
	dec	eax
	imul	rax,rax,CA_SIZE
	lea	rax,[g_caches+rax]
	mov	[g_vroute],rax
	mov	rsi,[r13+HF_VALUE]
	mov	ecx,[r13+HF_VLEN]
	call	vary_scan
	jc	.bad
	test	rax,rax
	jz	.ok
	cmp	qword [r12+CE_VDIG],0		; (a second Vary naming others: not kept)
	jne	.bad
	mov	[r12+CE_VDIG],rax
.ok:
	clc
	ret
.bad:
	stc
	ret

; rsi/ecx = a Vary value, g_vroute = the route's `cache`, r15 = the request's
; record (HB_VT): rax = a hash of the request's values of the fields it names
; that vary= does not (those are in the key already), 0 when it names none
; such. CF: `*`, or more than VARY_MAX of them. Keeps rbx, r12-r15.
VARY_MAX	:= 4
vary_scan:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r14,[g_vroute]
	lea	r8,[rsi+rcx]
	mov	r12,0xcbf29ce484222325		; (FNV-1a, over dwords)
	xor	r13d,r13d			; how many so far
.name:
	cmp	rsi,r8
	jae	.yes
	cmp	byte [rsi],' '
	je	.sp
	cmp	byte [rsi],','
	jne	.w
.sp:
	inc	rsi
	jmp	.name
.w:
	mov	r9,rsi
@@:
	cmp	rsi,r8
	jae	@f
	cmp	byte [rsi],','
	je	@f
	cmp	byte [rsi],' '
	je	@f
	inc	rsi
	jmp	@b
@@:
	mov	r10,rsi
	sub	r10,r9
	cmp	r10,1
	jne	@f
	cmp	byte [r9],'*'
	je	.no
@@:
	mov	ebx,[r14+CA_VN]
	lea	rcx,[r14+CA_V]
.listed:
	test	ebx,ebx
	jz	.unlisted
	dec	ebx
	cmp	[rcx+8],r10
	jne	.other
	push	rsi
	push	rcx
	push	r8
	push	r9
	push	r10
	mov	rdi,r9
	mov	rsi,[rcx]
	mov	edx,r10d
	call	mem_eq_nocase
	pop	r10
	pop	r9
	pop	r8
	pop	rcx
	pop	rsi
	test	eax,eax
	jnz	.name
.other:
	add	rcx,16
	jmp	.listed
.unlisted:
	; one vary= does not name: its name, then the request's values of it
	inc	r13d
	cmp	r13d,VARY_MAX
	ja	.no
	push	rsi
	mov	rsi,r9
	mov	ecx,r10d
	call	fnv_lower
	pop	rsi
	mov	edx,eax
	call	.mix
	mov	r11,[r15+H_BUF]
	mov	ecx,[r11+HB_VN]
	lea	r11,[r11+HB_VT]
.value:
	test	ecx,ecx
	jz	.end
	cmp	[r11],edx
	jne	@f
	push	rdx
	mov	edx,[r11+4]
	call	.mix
	pop	rdx
@@:
	add	r11,8
	dec	ecx
	jmp	.value
.end:
	mov	edx,-1
	call	.mix
	jmp	.name
.yes:
	xor	eax,eax
	test	r13d,r13d
	jz	@f
	mov	rax,r12
	or	rax,1				; (never 0)
@@:
	clc
	jmp	.out
.no:
	stc
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret
.mix:						; r12 = (r12 ^ edx) * the FNV prime
	mov	eax,edx
	xor	r12,rax
	mov	rax,0x100000001b3
	imul	r12,rax
	ret

; rsi/ecx = bytes: eax = their FNV-1a hash, ASCII lower-cased. Keeps all but rax.
fnv_lower:
	push	rcx
	push	rdx
	push	rsi
	mov	eax,0x811c9dc5
.next:
	test	ecx,ecx
	jz	.out
	movzx	edx,byte [rsi]
	cmp	edx,'A'
	jb	@f
	cmp	edx,'Z'
	ja	@f
	or	edx,0x20
@@:
	xor	eax,edx
	imul	eax,eax,0x01000193
	inc	rsi
	dec	ecx
	jmp	.next
.out:
	pop	rsi
	pop	rdx
	pop	rcx
	ret

; rsi/ecx = bytes: eax = their FNV-1a hash. Keeps all but rax.
fnv_raw:
	push	rcx
	push	rdx
	push	rsi
	mov	eax,0x811c9dc5
.next:
	test	ecx,ecx
	jz	.out
	movzx	edx,byte [rsi]
	xor	eax,edx
	imul	eax,eax,0x01000193
	inc	rsi
	dec	ecx
	jmp	.next
.out:
	pop	rsi
	pop	rdx
	pop	rcx
	ret

; g_hm = a request, r15 = its record: its fields as hashes in HB_VT (for a Vary
; that names fields vary= does not). Keeps all but rax, rcx, rdx, rsi, rdi.
vt_build:
	mov	rdi,[r15+H_BUF]
	xor	edx,edx
	lea	rcx,[g_hm+HM_HDRS]
.f:
	cmp	edx,[g_hm+HM_NHDR]
	jae	.done
	cmp	edx,VT_MAX
	jae	.done
	push	rcx
	mov	rsi,[rcx+HF_NAME]
	mov	ecx,[rcx+HF_NLEN]
	call	fnv_lower
	mov	[rdi+HB_VT+rdx*8],eax
	mov	rcx,[rsp]
	mov	rsi,[rcx+HF_VALUE]
	mov	ecx,[rcx+HF_VLEN]
	call	fnv_raw
	mov	[rdi+HB_VT+rdx*8+4],eax
	pop	rcx
	add	rcx,HF_SIZE
	inc	edx
	jmp	.f
.done:
	mov	[rdi+HB_VN],edx
	ret

; eax = an entry with a Vary of its own (CE_VDIG), r15 = a request's record
; (HB_VT), rdx = the route's `cache`: ZF when the request's values of the
; fields it names are those it was fetched for. Keeps rbx, r12-r15.
ce_vary_match:
	mov	[g_vroute],rdx
	ce_ptr
	push	qword [rax+CE_VDIG]
	call	ce_validators			; (its head, in g_rv_buf)
	mov	rdi,[g_rv_end]
	lea	r10,[g_rv_buf]
	lea	rsi,[.n_vary]
	mov	edx,4
	call	cond_fix.field
	test	ecx,ecx
	jz	.differ
	call	vary_scan
	jc	.differ
	cmp	rax,[rsp]
	pop	rax
	ret
.differ:
	pop	rax
	or	eax,1				; (ZF clear)
	ret
.n_vary	db 'vary'

; rsi = body bytes passing, ecx = how many, ebx, r15. Keeps all.
cache_tee:
	test	byte [g_ad_rep+rbx],ADREP_LB	; an addon's log_body: a copy (logbody.inc)
	jz	@f
	call	adlb_tee
@@:
	push	rax
	sess_ptr
	mov	eax,[rax+S_FLAGS]
	test	eax,SF_IDEMF
	jz	@f
	call	idem_tee
@@:
	test	eax,SF_CFILL
	pop	rax
	jz	.none
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	mov	rax,[r15+H_BUF]
	mov	eax,[rax+HB_CE]
	ce_ptr
	mov	r8d,[rax+CE_BLEN]
	add	r8d,ecx
	cmp	r8d,[rax+CE_MAX]
	ja	.no
	mov	r10,rax
	lea	r9,[rax+CE_BODY]
	call	cw_put
	jc	.no
	; the whole of what it said? (chunked: at its last chunk, http_resp_pump)
	mov	rax,[r15+H_BUF]
	mov	eax,[rax+HB_CE]
	ce_ptr
	mov	rcx,[rax+CE_WANT]
	mov	edx,[rax+CE_BLEN]
	cmp	rcx,rdx
	jne	.out
	call	cache_commit
	jmp	.out
.no:
	call	cache_no
.out:
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
.none:
	ret

; the exchange is over: ebx, r15. What it read goes back, what it filled is kept.
cache_finish:
	call	cache_sie_drop
	sess_ptr
	and	dword [rax+S_FLAGS],not SF_SLICE
	sess_ptr
	mov	ecx,[rax+S_FLAGS]
	test	ecx,SF_IDEMS
	jz	@f
	and	dword [rax+S_FLAGS],not SF_IDEMS
	and	dword [r15+H_FLAGS],not HX_UPKEEP
@@:
	test	ecx,SF_IDEMF
	jz	@f
	call	idem_commit
	sess_ptr
	mov	ecx,[rax+S_FLAGS]
@@:
	test	ecx,SF_ZIP
	jz	@f
	call	zip_done
	sess_ptr
	mov	ecx,[rax+S_FLAGS]
@@:
	test	ecx,SF_CACHED or SF_CFILL
	jz	@f
	push	rdx				; what it was, for the access log (alf.inc)
	mov	rdx,[r15+H_BUF]
	mov	dword [rdx+HB_CST],CST_HIT
	test	ecx,SF_CACHED
	jnz	.verdict
	mov	dword [rdx+HB_CST],CST_STORED
.verdict:
	pop	rdx
@@:
	test	ecx,SF_CACHED or SF_CFILL or SF_FILE
	jz	.none
	test	ecx,SF_FILE
	jnz	file_done
	test	ecx,SF_CACHED
	jz	cache_commit
	and	dword [rax+S_FLAGS],not SF_CACHED
	and	dword [r15+H_FLAGS],not HX_UPKEEP
	jmp	cache_unpin
.none:
	ret

; all of the body has passed, ebx, r15: what it filled is kept, whatever becomes of
; its client: one that reads the last byte and leaves, ahead of the send's completion,
; must not cost the entry. Keeps rbx, r12-r15.
cache_commit:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_CFILL
	jz	.none
	and	dword [rax+S_FLAGS],not SF_CFILL
	push	r12
	push	r13
	mov	rax,[r15+H_BUF]
	mov	r13d,[rax+HB_CE]
	mov	eax,r13d
	ce_ptr
	mov	r12,rax
	; all of what it said it was
	mov	rax,[r12+CE_WANT]
	cmp	rax,-1
	je	@f
	mov	ecx,[r12+CE_BLEN]
	cmp	rax,rcx
	jne	.drop
@@:
	; its length, for the head
	sub	rsp,48
	mov	rdi,rsp
	memit_x 'Content-Length: '
	mov	eax,[r12+CE_BLEN]
	call	fmt_u64
	memit_x 13,10
	mov	rcx,rdi
	sub	rcx,rsp
	mov	rsi,rsp
	lea	r9,[r12+CE_HEAD]
	call	cw_put
	lea	rsp,[rsp+48]
	jc	.drop
	call	qs_clock
	mov	rax,[g_qnow]
	mov	ecx,[r12+CE_AGE0]		; as old as it came (its Age grows from it)
	imul	rcx,rcx,1000000
	sub	rax,rcx
	mov	[r12+CE_BORN],rax
	mov	ecx,[r12+CE_TTL]
	imul	rcx,rcx,1000000
	add	rax,rcx
	mov	[r12+CE_FRESH],rax
	mov	ecx,[r12+CE_SWR]
	imul	rcx,rcx,1000000
	add	rax,rcx
	mov	[r12+CE_STALE],rax
	; it takes the place of whatever was under this key
	lea	rdi,[g_ck]
	mov	rsi,r12
	mov	ecx,32
	rep	movsb
	call	ce_find
	mov	edi,[g_cf_r]
	cmp	edi,NIL
	je	@f
	call	ce_kill
@@:
	mov	edi,[g_cf_p]
	cmp	edi,NIL
	je	@f
	call	ce_kill
@@:
	mov	dword [r12+CE_STATE],CE_READY
	mov	edi,r13d
	call	ce_lru_add
	cmp	qword [r12+CE_VDIG],0		; (the disk keeps no variants)
	jne	@f
	call	cd_put				; and a copy on disk
@@:
	pop	r13
	pop	r12
.none:
	ret
.drop:
	; (cache_no looks at the flag and the entry only)
	pop	r13
	pop	r12
	jmp	cache_no

; ebx, r15: its pin goes; the last one of an entry already gone frees it
cache_unpin:
	mov	rax,[r15+H_BUF]
	mov	edi,[rax+HB_CE]
	cmp	edi,NIL
	je	.out				; (okena's own head, no entry)
	test	edi,CD_MARK
	jnz	.disk
	mov	eax,edi
	ce_ptr
	dec	dword [rax+CE_PIN]
	jnz	.out
	cmp	dword [rax+CE_DEAD],0
	je	.out
	jmp	ce_free
.out:
	ret
.disk:
	and	edi,CD_MARK - 1
	jmp	cd_unpin

; a session is closing, ebx = it, r12 = it: nothing of the cache stays with it. Keeps
; all.
cache_gone:
	test	dword [r12+S_FLAGS],SF_CACHED or SF_CFILL or SF_FILE or SF_ZIP or SF_IDEMF or SF_SIE
	jz	.none
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	push	r15
	h_rec
	call	cache_sie_drop			; a stale copy it kept for an error
	call	zc_gone				; a pipe it held
	test	dword [r12+S_FLAGS],SF_CACHED or SF_CFILL or SF_FILE or SF_ZIP or SF_IDEMF
	jz	.out
	test	dword [r12+S_FLAGS],SF_IDEMF
	jz	@f
	call	idem_gone
	test	dword [r12+S_FLAGS],SF_CACHED or SF_CFILL or SF_FILE or SF_ZIP
	jz	.out
@@:
	test	dword [r12+S_FLAGS],SF_ZIP
	jz	@f
	call	zip_done
	test	dword [r12+S_FLAGS],SF_CACHED or SF_CFILL or SF_FILE
	jz	.out
@@:
	test	dword [r12+S_FLAGS],SF_FILE
	jz	@f
	call	file_done
	jmp	.out
@@:
	test	dword [r12+S_FLAGS],SF_CACHED
	jz	.filling
	and	dword [r12+S_FLAGS],not SF_CACHED
	call	cache_unpin
	jmp	.out
.filling:
	; nobody will finish it; those who wait try for themselves
	and	dword [r12+S_FLAGS],not SF_CFILL
	mov	rax,[r15+H_BUF]
	mov	eax,[rax+HB_CE]
	push	rbx
	mov	ebx,eax
	mov	edi,eax
	call	ce_unlink
	mov	edi,ebx
	call	ce_free
	pop	rbx
.out:
	pop	r15
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
.none:
	ret

; r12 = the route's action, rbx = its `cache` node
compile_cache:
	push	r13
	push	r14
	mov	eax,[g_plan_caches]
	cmp	eax,MAX_CACHES
	jae	plan_bad_cache
	inc	dword [g_plan_caches]
	mov	[r12+RA_CACHE],eax
	inc	dword [r12+RA_CACHE]
	imul	r13,rax,CA_SIZE
	lea	r13,[g_caches+r13]
	mov	rdi,rbx
	call	node_duration
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	test	eax,eax
	jz	plan_bad_cache
	mov	[r13+CA_TTL],eax
	mov	dword [r13+CA_MAX],1 shl 20
	mov	rdi,rbx
	lea	rsi,[.k_swr]
	call	node_option
	test	rax,rax
	jz	@f
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	call	parse_duration
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	mov	[r13+CA_SWR],eax
@@:
	mov	rdi,rbx
	lea	rsi,[.k_max]
	call	node_option
	test	rax,rax
	jz	@f
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	call	parse_size
	test	rax,rax
	jz	plan_bad_cache
	cmp	rax,1 shl 30
	ja	plan_bad_cache
	mov	[r13+CA_MAX],eax
@@:
	mov	rdi,rbx
	lea	rsi,[.k_shared]
	call	node_option
	test	rax,rax
	jz	@f
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	lea	rdx,[str_word_on]
	call	mem_eq_cstr
	mov	[r13+CA_SHARED],eax
@@:
	mov	rdi,rbx
	lea	rsi,[.k_slice]
	call	node_option
	test	rax,rax
	jz	@f
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	call	parse_size
	cmp	rax,1 shl 16
	jb	plan_bad_cache
	cmp	rax,1 shl 26
	ja	plan_bad_cache
	mov	[r13+CA_SLICE],eax
	mov	dword [g_plan_slices],1
@@:
	mov	rdi,rbx
	lea	rsi,[.k_sie]
	call	node_option
	test	rax,rax
	jz	@f
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	call	parse_duration
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	mov	[r13+CA_SIE],eax
@@:
	mov	rdi,rbx
	lea	rsi,[.k_host]
	call	node_option
	test	rax,rax
	jz	@f
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	lea	rdx,[str_word_off]
	call	mem_eq_cstr
	mov	[r13+CA_NOHOST],eax
@@:
	mov	rdi,rbx
	lea	rsi,[.k_query]
	call	node_option
	test	rax,rax
	jz	.query_done
	mov	r8,[rax+A_VAL]
	mov	ecx,[rax+A_VLEN]
	cmp	ecx,3
	jne	@f
	cmp	word [r8],'al'
	jne	@f
	cmp	byte [r8+2],'l'
	je	.query_done
@@:
	cmp	ecx,4
	jne	@f
	cmp	dword [r8],'none'
	jne	@f
	mov	dword [r13+CA_QMODE],1
	jmp	.query_done
@@:
	mov	dword [r13+CA_QMODE],2
	lea	r9,[r8+rcx]
.qname:
	mov	rcx,r8
@@:
	cmp	rcx,r9
	jae	@f
	cmp	byte [rcx],','
	je	@f
	inc	rcx
	jmp	@b
@@:
	mov	rdx,rcx
	sub	rdx,r8
	jz	plan_bad_cache
	mov	eax,[r13+CA_QN]
	cmp	eax,CA_QMAX
	jae	plan_bad_cache
	inc	dword [r13+CA_QN]
	shl	rax,4
	mov	[r13+CA_Q+rax],r8
	mov	[r13+CA_Q+rax+8],rdx
	lea	r8,[rcx+1]
	cmp	rcx,r9
	jb	.qname
.query_done:
	mov	rdi,rbx
	lea	rsi,[.k_vary]
	call	node_option
	test	rax,rax
	jz	.done
	mov	r8,[rax+A_VAL]
	mov	ecx,[rax+A_VLEN]
	lea	r9,[r8+rcx]
.name:
	mov	rcx,r8
@@:
	cmp	rcx,r9
	jae	@f
	cmp	byte [rcx],','
	je	@f
	inc	rcx
	jmp	@b
@@:
	mov	rdx,rcx
	sub	rdx,r8
	jz	plan_bad_cache
	mov	eax,[r13+CA_VN]
	cmp	eax,CA_VMAX
	jae	plan_bad_cache
	inc	dword [r13+CA_VN]
	shl	rax,4
	mov	[r13+CA_V+rax],r8
	mov	[r13+CA_V+rax+8],rdx
	lea	r8,[rcx+1]
	cmp	rcx,r9
	jb	.name
.done:
	call	cache_cond_compile		; key=, bypass=, no_store= (cachecond.inc)
	pop	r14
	pop	r13
	ret
cstring .k_swr, 'stale-while-revalidate',0
cstring .k_max, 'max',0
cstring .k_shared, 'shared',0
cstring .k_vary, 'vary',0
cstring .k_host, 'host',0
cstring .k_sie, 'stale-if-error',0
cstring .k_slice, 'slice',0
cstring .k_query, 'query',0

plan_bad_cache:
	call	log_begin
	out_lit 'cache needs a time above a second; stale-while-revalidate= a time, max= a size up to 1GiB, vary= up to 4 fields, query= all, none or up to 8 names, host= on or off, slice= 64KiB to 64MiB, and at most 256 routes have one'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

bss
	g_c_ccage	dd ?			; cache_fields: max-age or s-maxage was said
	g_c_notags	dd ?			; cache_fields: purge tags not taken again
	g_vroute	dq ?			; vary_scan: the route's `cache`
	g_c_needx	dd ?			; cache_fields: kept only with max-age, s-maxage, Expires
	g_c_rev		dd ?			; cache_check: CW_REV, CW_SIEOK for the copy kept
	g_rv_end	dq ?			; ce_validators: the head's end in g_rv_buf
	g_rv_buf:	rb H_UP_CAP		; a kept head, in one piece
	g_c_expl	dd ?			; Expires: its length
	g_c_expp	dq ?			; and value, 0 none
	g_c_agev	dq ?			; its Age, -1 none
	g_c_cdn		dd ?			; CDN-Cache-Control said: Cache-Control does not count
	g_c_datep	dq ?			; its Date: where, 0 none
	g_c_datel	dd ?
	g_hd_buf	rb 32			; http_date_parse: an obsolete form, rewritten
end bss

rodata
	hd_months	db 'JanFebMarAprMayJunJulAugSepOctNovDec'
end rodata

; rsi/ecx = an HTTP-date in IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT", RFC 9110
; 5.6.7): rax = seconds since the epoch. CF for anything else (the obsolete forms
; included: a cache may take them as already past). Keeps rbx, r12-r15.
http_date_parse:
	cmp	ecx,29
	je	.imf
	; the obsolete forms recipients take too (RFC 9110 5.6.7), rewritten as
	; IMF-fixdate: asctime "Sun Nov  6 08:49:37 1994", RFC 850 "Sunday,
	; 06-Nov-94 08:49:37 GMT" (two-digit years from 1970)
	lea	rdi,[g_hd_buf]
	mov	dword [rdi],'Xxx,'
	mov	byte [rdi+4],' '
	mov	byte [rdi+7],' '
	mov	byte [rdi+11],' '
	mov	byte [rdi+16],' '
	mov	dword [rdi+25],' GMT'
	cmp	ecx,24
	jne	.rfc850
	cmp	byte [rsi+3],' '
	jne	.bad
	mov	eax,[rsi+4]			; month
	mov	[rdi+8],ax
	shr	eax,16
	mov	[rdi+10],al
	mov	ax,[rsi+8]			; day, space-padded
	cmp	al,' '
	jne	@f
	mov	al,'0'
@@:
	mov	[rdi+5],ax
	mov	rax,[rsi+11]			; HH:MM:SS
	mov	[rdi+17],rax
	mov	eax,[rsi+20]			; year
	mov	[rdi+12],eax
	jmp	.rewritten
.rfc850:
	xor	edx,edx				; its comma: after the weekday's name
@@:
	cmp	edx,10
	jae	.bad
	cmp	byte [rsi+rdx],','
	je	@f
	inc	edx
	jmp	@b
@@:
	lea	eax,[rdx+24]			; ", DD-Mon-YY HH:MM:SS GMT"
	cmp	eax,ecx
	jne	.bad
	lea	rsi,[rsi+rdx+2]
	cmp	byte [rsi+2],'-'
	jne	.bad
	cmp	byte [rsi+6],'-'
	jne	.bad
	mov	ax,[rsi]			; day
	mov	[rdi+5],ax
	mov	eax,[rsi+3]			; month
	mov	[rdi+8],ax
	shr	eax,16
	mov	[rdi+10],al
	mov	ax,[rsi+7]			; year: 19YY from 70, else 20YY
	mov	[rdi+14],ax
	mov	word [rdi+12],'20'
	cmp	al,'7'
	jb	@f
	mov	word [rdi+12],'19'
@@:
	mov	rax,[rsi+10]			; HH:MM:SS
	mov	[rdi+17],rax
	cmp	dword [rsi+18],' GMT'
	jne	.bad
.rewritten:
	mov	rsi,rdi
	mov	ecx,29
.imf:
	cmp	byte [rsi+3],','
	jne	.bad
	cmp	byte [rsi+4],' '		; (its spaces where they go: "18-Aug-2050"
	jne	.bad				; is not one)
	cmp	byte [rsi+7],' '
	jne	.bad
	cmp	byte [rsi+11],' '
	jne	.bad
	cmp	dword [rsi+25],' GMT'
	jne	.bad
	mov	rdi,rsi
	lea	rsi,[rdi+5]
	mov	ecx,2
	call	.num				; day
	jc	.bad
	mov	r8d,eax
	mov	edx,[rdi+8]			; month
	and	edx,0x00FFFFFF
	xor	ecx,ecx
@@:
	mov	eax,dword [hd_months+rcx*3]
	and	eax,0x00FFFFFF
	cmp	eax,edx
	je	@f
	inc	ecx
	cmp	ecx,12
	jb	@b
	jmp	.bad
@@:
	lea	r9d,[rcx+1]			; month 1..12
	lea	rsi,[rdi+12]
	mov	ecx,4
	call	.num				; year
	jc	.bad
	mov	r10d,eax
	lea	rsi,[rdi+17]
	mov	ecx,2
	call	.num
	jc	.bad
	mov	r11d,eax			; hour
	lea	rsi,[rdi+20]
	mov	ecx,2
	call	.num
	jc	.bad
	push	rax				; minute
	lea	rsi,[rdi+23]
	mov	ecx,2
	call	.num
	pop	rdx
	jc	.bad
	cmp	byte [rdi+16],' '
	jne	.bad
	cmp	byte [rdi+19],':'
	jne	.bad
	cmp	byte [rdi+22],':'
	jne	.bad
	; days from the civil date (H. Hinnant's days_from_civil), then seconds
	push	rax
	push	rdx
	mov	eax,r10d			; y, less one if the month is Jan or Feb
	cmp	r9d,2
	ja	@f
	dec	eax
@@:
	mov	ecx,eax				; era = y / 400 (y >= 0 here)
	push	rax
	xor	edx,edx
	mov	esi,400
	div	esi
	mov	r10d,eax			; era
	pop	rax
	imul	ecx,r10d,400
	sub	eax,ecx				; yoe
	mov	ecx,r9d				; doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1
	add	ecx,9
	cmp	r9d,2
	jbe	@f
	sub	ecx,12
@@:
	imul	ecx,ecx,153
	add	ecx,2
	push	rax
	mov	eax,ecx
	xor	edx,edx
	mov	esi,5
	div	esi
	lea	ecx,[rax+r8-1]			; doy
	pop	rax
	imul	edx,eax,365			; doe = yoe * 365 + yoe/4 - yoe/100 + doy
	mov	esi,eax
	shr	esi,2
	add	edx,esi
	push	rdx
	xor	edx,edx
	mov	esi,100
	div	esi
	pop	rdx
	sub	edx,eax
	add	edx,ecx
	imul	rax,r10,146097			; days = era * 146097 + doe - 719468
	add	rax,rdx
	sub	rax,719468
	imul	rax,rax,86400
	imul	rcx,r11,3600
	add	rax,rcx
	pop	rdx				; minute
	imul	rdx,rdx,60
	add	rax,rdx
	pop	rdx				; second
	add	rax,rdx
	clc
	ret
.bad:
	stc
	ret
; rsi = ecx digits: eax. CF when one is not
.num:
	xor	eax,eax
@@:
	movzx	edx,byte [rsi]
	sub	edx,'0'
	cmp	edx,9
	ja	.nan
	imul	eax,eax,10
	add	eax,edx
	inc	rsi
	dec	ecx
	jnz	@b
	clc
	ret
.nan:
	stc
	ret

; The check build (make check-build: build/okena-check, OKENA_CHECK defined).
; The release binary has none of this: every use is under `if defined
; OKENA_CHECK`, and the macros below are empty without it.
;
; What it adds, so that memory mistakes show instead of passing quietly:
;
; * a session's HTTP record (512 bytes) and the pages its own buffers have
;   resident are filled with CHK_POISON when the session is freed (its
;   buffer pointer, H_BUF, kept: lend.inc and hbuf_freed own it; and the
;   ready queue's fields, H_READY to H_RGEN: engine.inc's queue outlives the
;   session by design, an entry checked by its generation when taken). A field
;   read before this session wrote it then reads 0xA5A5..., not the last
;   connection's value, which a test sees: the bug of the stale HB_AUTHL
;   (fac52ef) would have failed every run.
; * a session taken from the free list must be free (ST_FREE): one freed
;   twice, or freed while in use, stops here.
; * a failed check writes "okena check failed: WHAT (pid N)" to stderr and to
;   OKENA_CHECK_LOG (opened when the worker starts, before its sandbox), then
;   the worker dies on ud2.
; * OKENA_CHECK_SANDBOX=FILTER:NR makes the process that installs FILTER
;   (seccomp_for) make system call NR at once: tests/security/sandbox.py
;   checks that each kind of process dies of what its filter refuses. tests/run_all.py --check reads the log, so a
;   worker the supervisor replaced still fails the suite.
; * OKENA_CHECK_POISON=FROM,TO[,FROM,TO...] poisons only those bytes of the
;   HTTP record (up to 16 ranges, 4-aligned; 0,512 by default): halving them
;   finds the field read before it is written, or the two that go together.
;   OKENA_CHECK_HBUF=FROM,TO does the same for the buffers (one range, in
;   bytes of their first HB_LOW).

CHK_POISON	:= 0xA5A5A5A5A5A5A5A5
CHK_RANGES	:= 16		; OKENA_CHECK_POISON's most
assert H_RSIDE = H_READY + 4 & H_RGEN = H_RNEXT + 4	; (kept as two qwords and H_RESULT)

if defined OKENA_CHECK

bss
	g_chk_fd	dd ?		; OKENA_CHECK_LOG, or -1
	g_chk_nr	dd ?		; OKENA_CHECK_POISON: ranges of the HTTP record poisoned
	g_chk_rng	rd 2 * CHK_RANGES	; (from, to) each
	g_chk_hlo	dd ?		; OKENA_CHECK_HBUF: the buffers' bytes poisoned
	g_chk_hhi	dd ?
	g_chk_mc	rb (HB_LOW shr 12)	; mincore's answer for a buffer's first HB_LOW
end bss

cstring env_chk_log, 'OKENA_CHECK_LOG='
cstring env_chk_poison, 'OKENA_CHECK_POISON='
cstring env_chk_hbuf, 'OKENA_CHECK_HBUF='
cstring env_chk_sandbox, 'OKENA_CHECK_SANDBOX='

; rsi = the filter just installed (its name, NUL-terminated): when
; OKENA_CHECK_SANDBOX names it, make the system call it names. Keeps all
; registers when it does not.
chk_sandbox_probe:
	push	rax
	push	rcx
	push	rdx
	push	rdi
	push	rsi
	push	r8
	push	r9
	push	r10
	push	r11
	mov	r11,rsi			; (getenv takes r8, r9)
	lea	rdi,[env_chk_sandbox]
	mov	esi,env_chk_sandbox.len
	call	getenv
	test	rax,rax
	jz	.out
.cmp:
	mov	cl,[r11]
	test	cl,cl
	jz	.end
	cmp	cl,[rax]
	jne	.out
	inc	r11
	inc	rax
	jmp	.cmp
.end:
	cmp	byte [rax],':'
	jne	.out
	lea	rsi,[rax+1]
	call	chk_num
	xor	edi,edi				; (no arguments: what the filter does
	xor	esi,esi				; with the number alone)
	xor	edx,edx
	xor	r10d,r10d
	xor	r8d,r8d
	xor	r9d,r9d
	syscall
.out:
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rsi
	pop	rdi
	pop	rdx
	pop	rcx
	pop	rax
	ret

; rsi = decimal digits: eax = their value, rsi = past them
chk_num:
	xor	eax,eax
.d:
	movzx	ecx,byte [rsi]
	sub	ecx,'0'
	cmp	ecx,9
	ja	.out
	imul	eax,eax,10
	add	eax,ecx
	inc	rsi
	jmp	.d
.out:
	ret
cstring chk_pre, 'okena check failed: '

; worker start, before its sandbox
chk_init:
	mov	dword [g_chk_fd],-1
	mov	dword [g_chk_nr],1
	mov	dword [g_chk_rng],0
	mov	dword [g_chk_rng+4],1 shl H_SHIFT
	lea	rdi,[env_chk_poison]
	mov	esi,env_chk_poison.len
	call	getenv
	test	rax,rax
	jz	.log
	mov	rsi,rax
	xor	edx,edx				; ranges read
.range:
	cmp	edx,CHK_RANGES
	jae	.ranges
	call	chk_num
	and	eax,not 3
	mov	[g_chk_rng+rdx*8],eax
	cmp	byte [rsi],','
	jne	.ranges
	inc	rsi
	call	chk_num
	cmp	eax,1 shl H_SHIFT
	jbe	@f
	mov	eax,1 shl H_SHIFT
@@:
	and	eax,not 3
	mov	[g_chk_rng+rdx*8+4],eax
	inc	edx
	cmp	byte [rsi],','
	jne	.ranges
	inc	rsi
	jmp	.range
.ranges:
	mov	[g_chk_nr],edx
	mov	dword [g_chk_hlo],0
	mov	dword [g_chk_hhi],HB_LOW
	lea	rdi,[env_chk_hbuf]
	mov	esi,env_chk_hbuf.len
	call	getenv
	test	rax,rax
	jz	.log
	mov	rsi,rax
	call	chk_num
	mov	[g_chk_hlo],eax
	cmp	byte [rsi],','
	jne	.log
	inc	rsi
	call	chk_num
	cmp	eax,HB_LOW
	jbe	@f
	mov	eax,HB_LOW
@@:
	mov	[g_chk_hhi],eax
.log:
	lea	rdi,[env_chk_log]
	mov	esi,env_chk_log.len
	call	getenv
	test	rax,rax
	jz	.out
	cmp	byte [rax],0
	je	.out
	mov	rsi,rax
	mov	edi,AT_FDCWD
	mov	edx,O_WRONLY or O_APPEND or O_CREAT or O_CLOEXEC
	mov	r10d,644o
	mov	eax,SYS_openat
	syscall
	test	eax,eax
	js	.out
	mov	[g_chk_fd],eax
.out:
	ret

; rsi = what failed (NUL-terminated). Never returns.
chk_fail:
	sub	rsp,512
	mov	r12,rsi
	mov	rdi,rsp
	lea	rsi,[chk_pre]
	mov	ecx,chk_pre.len
	rep	movsb
	mov	rsi,r12
@@:
	lodsb
	test	al,al
	jz	@f
	stosb
	lea	rax,[rsp+400]
	cmp	rdi,rax
	jb	@b
@@:
	mov	eax,' (pi'
	stosd
	mov	ax,'d '
	stosw
	push	rdi
	mov	eax,SYS_getpid
	syscall
	pop	rdi
	call	fmt_u
	mov	ax,')' or (10 shl 8)
	stosw
	mov	r12,rdi
	sub	r12,rsp				; the line's length
	mov	edi,2
	mov	rsi,rsp
	mov	rdx,r12
	mov	eax,SYS_write
	syscall
	mov	edi,[g_chk_fd]
	test	edi,edi
	js	@f
	mov	rsi,rsp
	mov	rdx,r12
	mov	eax,SYS_write
	syscall
@@:
	ud2

macro chk_fail_if cc, what
	local ok, bad, msg
	j#cc	bad
	jmp	ok
bad:
	cstring msg, what, 0
	lea	rsi,[msg]
	call	chk_fail
ok:
end macro

; ebx = a session being freed (session_maybe_free), r12 = its record:
; poison its HTTP record and what its own buffers have resident. Keeps
; every register.
chk_session_freed:
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	cmp	qword [g_http_base],0
	je	.out
	mov	eax,ebx
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	r8,[rax+H_BUF]			; (kept)
	mov	r9,rax
	push	qword [rax+H_READY]		; (kept: H_READY, H_RSIDE)
	push	qword [rax+H_RESULT]		; (H_RESULT)
	push	qword [rax+H_RNEXT]		; (H_RNEXT, H_RGEN)
	xor	r10d,r10d
.range:
	cmp	r10d,[g_chk_nr]
	jae	.ranges
	mov	edi,[g_chk_rng+r10*8]
	mov	ecx,[g_chk_rng+r10*8+4]
	inc	r10d
	sub	ecx,edi
	jbe	.range
	shr	ecx,2
	add	rdi,r9
	mov	eax,CHK_POISON and 0xFFFFFFFF
	rep	stosd
	jmp	.range
.ranges:
	mov	[r9+H_BUF],r8
	pop	qword [r9+H_RNEXT]
	pop	qword [r9+H_RESULT]
	pop	qword [r9+H_READY]
	; its own slot's resident pages (a lent buffer goes back to its stack: the
	; next to borrow it may find anything there anyway)
	cmp	qword [g_hbuf_base],0
	je	.out
	mov	r9d,ebx
	shl	r9,HB_SHIFT
	add	r9,[g_hbuf_base]
	mov	rdi,r9
	mov	esi,HB_LOW
	lea	rdx,[g_chk_mc]
	mov	eax,SYS_mincore
	syscall
	test	eax,eax
	jnz	.out
	xor	r10d,r10d
.page:
	cmp	r10d,HB_LOW shr 12
	jae	.out
	test	byte [g_chk_mc+r10],1
	jz	.next
	mov	edi,r10d			; the page's bytes within [hlo, hhi)
	shl	edi,12
	lea	ecx,[rdi+4096]
	cmp	edi,[g_chk_hlo]
	jae	@f
	mov	edi,[g_chk_hlo]
@@:
	cmp	ecx,[g_chk_hhi]
	jbe	@f
	mov	ecx,[g_chk_hhi]
@@:
	sub	ecx,edi
	jbe	.next
	add	rdi,r9
	mov	al,CHK_POISON and 0xFF
	rep	stosb
.next:
	inc	r10d
	jmp	.page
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
	ret

; eax = a session just taken from the free list (session_alloc). Keeps all.
chk_session_taken:
	push	rcx
	mov	ecx,eax
	shl	rcx,S_SHIFT
	add	rcx,[g_sess_base]
	cmp	dword [rcx+S_STATE],ST_FREE
	chk_fail_if ne, 'a session on the free list is not free (freed twice, or while in use)'
	pop	rcx
	ret

end if

; In the code: `chk call chk_x` runs only in the check build.
macro chk line&
	if defined OKENA_CHECK
		line
	end if
end macro

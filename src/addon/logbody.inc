; `log_body SIZE` on an addon with the log phase: its log calls carry the
; response's body as it went to the client, decoded (no chunk framing), its
; first SIZE/2 bytes and its last SIZE/2: what an addon needs to read an
; answer's outcome after the fact (an LLM's token usage: at the end of
; OpenAI's answers and streams, at both ends of Anthropic's), with nothing
; held back from the client. A streamed answer goes out as it comes; the
; copy is made beside it, into a record of the session's.
;
; The record: the head's length, where the tail ring is, how many bytes went
; in all, then the head (SIZE/2) and the ring (SIZE/2). Records are address
; space only (one per session, mapped when some addon has log_body), touched
; only for responses of routes with such an addon, and given back after the
; log call. A response of such a route is not relayed by the zero-copy path
; (its bytes must pass here). The log call says `okena-body-head: N` (the
; first N bytes of its body are the response's start) and `okena-body-total`
; (all the response's body bytes); the body is truncated (flag 8) when bytes
; between the two were not kept.

ADLB_HEADL	:= 0				; d
ADLB_TPOS	:= 4				; d: the next write in the ring
ADLB_TOTAL	:= 8				; q
ADLB_DATA	:= 16
ADREP_LB	:= 4				; g_ad_rep: this response's body is kept (worker.inc)
ADLB_MAX	:= 1 shl 20

bss
	align 8
	g_adlb_base	dq ?
	g_adlb_stride	dq ?
	g_adlb_cap	dd ?			; SIZE: head + ring
	g_ad_lbmask	dd ?			; addons with log_body (bit i: g_addons[i])
	g_ad_respmask	dd ?			; addons with a response phase
end bss
AD_RESP_ROOM	:= 4096				; what a response phase's answer may add to the head

; worker start: the records, when an addon has log_body. eax = 0
adlb_worker_init:
	mov	dword [g_ad_lbmask],0
	mov	dword [g_ad_respmask],0
	mov	dword [g_adlb_cap],0
	xor	ecx,ecx
.each:
	cmp	ecx,[g_plan_addons]
	jae	.sized
	imul	rax,rcx,ADE_SIZE
	test	dword [g_addons+rax+ADE_PHASES],ADP_RESP
	jz	@f
	bts	[g_ad_respmask],ecx
@@:
	mov	edx,[g_addons+rax+ADE_LOGB]
	test	edx,edx
	jz	.next
	bts	[g_ad_lbmask],ecx
	cmp	edx,[g_adlb_cap]
	jbe	.next
	mov	[g_adlb_cap],edx
.next:
	inc	ecx
	jmp	.each
.sized:
	cmp	dword [g_ad_lbmask],0
	je	.none
	mov	eax,[g_adlb_cap]
	add	eax,ADLB_DATA + 4095
	and	eax,not 4095
	mov	[g_adlb_stride],rax
	xor	edi,edi
	mov	esi,[g_sessions]
	imul	rsi,rax
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	ja	.none
	mov	[g_adlb_base],rax
.none:
	xor	eax,eax
	ret

; ebx = session: rax = its record. Keeps all but rax.
macro adlb_rec
	mov	eax,ebx
	imul	rax,[g_adlb_stride]
	add	rax,[g_adlb_base]
end macro

; ebx = session, r15 = record, a backend's final head in: its body is kept
; when its route has an addon with log_body. Keeps all.
adlb_start:
	and	byte [g_ad_rep+rbx],not ADREP_LB
	cmp	qword [g_adlb_base],0
	je	.out
	push	rax
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.no
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_ADDONS]
	test	eax,[g_ad_lbmask]
	jz	.no
	or	byte [g_ad_rep+rbx],ADREP_LB
	adlb_rec
	mov	dword [rax+ADLB_HEADL],0
	mov	dword [rax+ADLB_TPOS],0
	mov	qword [rax+ADLB_TOTAL],0
.no:
	pop	rax
.out:
	ret

; rsi = body bytes going to the client, ecx = how many, ebx = session (its
; ADREP_LB set): kept, the start whole, the rest in the ring. Keeps all.
adlb_tee:
	test	ecx,ecx
	jz	.out
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	adlb_rec
	mov	r8,rax				; the record
	add	[r8+ADLB_TOTAL],rcx
	mov	r9d,[g_adlb_cap]
	shr	r9d,1				; H: the head's room
	mov	r10d,[g_adlb_cap]
	sub	r10d,r9d			; T: the ring's
	mov	edx,ecx				; what is left of them
	mov	eax,r9d
	sub	eax,[r8+ADLB_HEADL]
	jz	.ring
	cmp	eax,edx
	jbe	@f
	mov	eax,edx
@@:
	mov	ecx,eax
	mov	edi,[r8+ADLB_HEADL]
	lea	rdi,[r8+ADLB_DATA+rdi]
	add	[r8+ADLB_HEADL],eax
	sub	edx,eax
	rep	movsb
.ring:
	test	edx,edx
	jz	.done
	cmp	edx,r10d			; more than the ring holds: only its last T
	jbe	.wrap
	mov	eax,edx
	sub	eax,r10d
	add	rsi,rax
	add	eax,[r8+ADLB_TPOS]
	push	rdx
	xor	edx,edx
	div	r10d
	mov	[r8+ADLB_TPOS],edx
	pop	rdx
	mov	edx,r10d
.wrap:
	mov	eax,r10d
	sub	eax,[r8+ADLB_TPOS]
	cmp	eax,edx
	jbe	@f
	mov	eax,edx
@@:
	mov	ecx,eax
	mov	edi,[r8+ADLB_TPOS]
	add	edi,r9d
	lea	rdi,[r8+ADLB_DATA+rdi]
	sub	edx,eax
	add	eax,[r8+ADLB_TPOS]
	cmp	eax,r10d
	jb	@f
	xor	eax,eax
@@:
	mov	[r8+ADLB_TPOS],eax
	rep	movsb
	jmp	.ring
.done:
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
.out:
	ret

; ebx = session (ADREP_LB): rax = its record, ecx = the head's length, rdx =
; all the body's bytes, r8d = what a log call carries of them (head and ring),
; r9d = 1 when bytes between are missing. Keeps rbx, r12-r15.
adlb_sizes:
	adlb_rec
	mov	ecx,[rax+ADLB_HEADL]
	mov	rdx,[rax+ADLB_TOTAL]
	mov	r10d,[g_adlb_cap]
	mov	r11d,r10d
	shr	r11d,1
	sub	r10d,r11d			; T
	mov	r8,rdx
	sub	r8,rcx				; the tail's bytes
	xor	r9d,r9d
	cmp	r8,r10
	jbe	@f
	mov	r8,r10
	mov	r9d,1
@@:
	add	r8d,ecx
	ret

; rdi = out, ebx = session (ADREP_LB): the kept body, in its order (head,
; then the ring from its oldest byte). rdi past it. Keeps rbx, r12-r15.
adlb_copy:
	call	adlb_sizes
	mov	r10,rax				; the record
	push	rdx
	lea	rsi,[r10+ADLB_DATA]
	rep	movsb				; the head
	pop	rdx
	mov	eax,[r10+ADLB_HEADL]
	sub	rdx,rax				; the tail's bytes
	jz	.out
	mov	r11d,[g_adlb_cap]
	mov	r9d,r11d
	shr	r9d,1				; H
	sub	r11d,r9d			; T
	lea	r8,[r10+ADLB_DATA+r9]		; the ring
	cmp	rdx,r11
	jb	.straight
	; full: from where the next write goes, round
	mov	eax,[r10+ADLB_TPOS]
	lea	rsi,[r8+rax]
	mov	ecx,r11d
	sub	ecx,eax
	rep	movsb
	mov	rsi,r8
	mov	ecx,[r10+ADLB_TPOS]
	rep	movsb
	jmp	.out
.straight:
	mov	rsi,r8
	mov	ecx,edx
	rep	movsb
.out:
	ret

; ebx = session: its log calls made, the record given back (when it went past
; its first page) and the bit cleared. Keeps all.
adlb_done:
	test	byte [g_ad_rep+rbx],ADREP_LB
	jz	.out
	and	byte [g_ad_rep+rbx],not ADREP_LB
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r11
	adlb_rec
	cmp	qword [rax+ADLB_TOTAL],4096 - ADLB_DATA
	jbe	@f
	mov	rdi,rax
	mov	rsi,[g_adlb_stride]
	mov	edx,MADV_DONTNEED
	mov	eax,SYS_madvise
	syscall
@@:
	pop	r11
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
.out:
	ret

; ebx = session, r15 = record: eax = the room a response head's read leaves
; free, for the fields an addon's response phase may add when its route has
; one (ad_rewrite_resp rebuilds the head in place, before the body bytes that
; came with it: a read that filled the buffer would leave it none). Keeps all
; but rax.
ad_resp_room:
	cmp	dword [g_ad_respmask],0
	je	.none
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.none
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	eax,[g_acts+rax+RA_ADDONS]
	test	eax,[g_ad_respmask]
	jz	.none
	mov	eax,AD_RESP_ROOM
	ret
.none:
	xor	eax,eax
	ret

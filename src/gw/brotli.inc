; `compress br`: Brotli (RFC 7932) as the answer goes out, on compress.inc's context:
; its window, its hash of three bytes, its LZ77 (one candidate a place).
;
; Each piece is a meta-block of its own, with prefix codes made for it (Huffman
; from what the piece holds, at most 15 bits; described in the complex form, runs
; of zeros as code 17, or in the simple form for four symbols or fewer). An empty
; metadata block after it brings the stream to a whole byte, so that what went
; out decodes at once (a stream of events is not held back). A piece its codes
; would make larger goes as an uncompressed meta-block. The window is 64 KiB
; (WBITS 16), the distances at most 32 KiB, as the matcher finds them.
;
; One literal tree, one insert-and-copy tree, one distance tree a meta-block: no
; block switches, no context modeling; NPOSTFIX and NDIRECT 0, every distance
; given (no use of the last ones).

Z_KIND		:= 44				; d: 0 gzip, 1 br, 2 zstd (compress.inc's context)
Z_BRRING	:= 48				; 4 d: the last distances, the last first
assert Z_BRRING + 16 <= Z_HASH
BR_BBITS	:= 11				; the hash: 2048 buckets of 4 places (+ 1 each):
						; 32 KiB, in the first-level cache
BR_MAXLEN	:= 1024				; a copy, at most (as far as it is looked at)
BR_MAXDIST	:= 65000			; WBITS 16: up to 65520 back
BR_WAYS		:= 4				; the hash's candidates looked at
BR_LAZY		:= 16				; a match this long is taken as it is
BR_LAZY_GAIN	:= 3				; else one a byte later that saves this many
						; more bits is taken there
BR_IMPLICIT_BIT	:= 24				; the command's distance word: its symbol implies
BR_IMPLICIT	:= 1 shl BR_IMPLICIT_BIT	; the last distance
BR_HMUL		:= 0x1E35A7BD
BR_LITBITS	:= 6				; what a literal takes, about
BR_CMDBITS	:= 9				; an insert-and-copy symbol and its extras, about
BR_DISTBITS	:= 3				; a given distance: its code past log2
assert (4 shl BR_BBITS) * 4 <= 4 shl Z_HBITS
BR_CMDS		:= H_UP_CAP / 3 + 16		; commands a piece (each copy covers 3 bytes)
assert H_UP_CAP < 65536				; (an insert, a meta-block's MLEN: 16 bits)
assert H_UP_CAP * 10 / 8 + 4096 <= Z_OUTCAP - Z_FRAME - 64

bss
	align 8
	g_br_cmd	rq BR_CMDS		; insert | copy << 16 | distance << 32 | kind << 48
						; (0-3 a last distance's code, 4 given) | implicit << 56
	g_br_ncmd	dd ?
	g_br_ins	dd ?			; the literals since the last copy
	g_br_start	dd ?			; the piece's place in the window
	g_br_mlen	dd ?
	g_br_rw		dq ?			; where the meta-block starts (to go back to)
	g_br_rwb	dq ?
	g_br_rwn	dd ?
	g_z_kind	dd ?			; zip_request to zip_head: which one
	g_br_one	dq ?			; br_oneshot's context
	align 16
	g_br_ring0	rd 4			; the ring as the block found it
	; the histograms, one after the other (cleared together)
	g_br_hl		rd 256
	g_br_hc		rd 704
	g_br_hd		rd 64
	; the codes, as z_put_code wants them: code reversed | bits << 16
	g_br_lit	rd 256
	g_br_cmdc	rd 704
	g_br_dist	rd 64
	g_br_clc	rd 18
	g_br_clh	rd 18			; the code lengths' own histogram
	g_br_len	rb 704			; an alphabet's code lengths
	g_br_cll	rb 32			; the code lengths' code lengths
	g_br_seq	rw 1024			; the lengths, as written: symbol | extra << 8
	g_br_nseq	dd ?
	g_bp_sym	rd 4			; the simple form: its symbols
	g_bh_k		rd 704			; Huffman: counts, sorted, then depths
	g_bh_s		rw 704			; and their symbols
	g_bh_nc		rd 34			; how many codes of each length
	g_bc_next	rd 16
end bss

rodata
	align 4
	br_ins_base	dd 0,1,2,3,4,5,6,8,10,14,18,26,34,50,66,98,130,194,322,578,1090,2114,6210,22594
	br_cp_base	dd 2,3,4,5,6,7,8,9,10,12,14,18,22,30,38,54,70,102,134,198,326,582,1094,2118
	br_ins_ext	db 0,0,0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,7,8,9,10,12,14,24
	br_cp_ext	db 0,0,0,0,0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,7,8,9,10,24
	align 2
	br_cell		dw 128,192,384, 256,320,512, 448,576,640	; insert code / 8, copy code / 8
	br_clorder	db 1,2,3,4,0,5,17,6,16,7,8,9,10,11,12,13,14,15
	br_clval	db 0,7,3,2,1,15			; a code length's code length, as written
	br_clbits	db 2,4,3,2,2,4
	align 2
	br_gaps		dw 301,132,57,23,10,4,1		; (Ciura's)
end rodata

; zip_feed, a br context: r12, rbp as there, r8/r9d = the piece. Ends in zip_feed's
; .frame (its pushes).
br_feed:
	call	br_block
	jmp	zip_feed.frame

; r12 = a br context, rbp = out, r8/r9d = a piece (H_UP_CAP at most): its
; meta-block, out. rbx, r13 and rax-r11 are free.
br_block:
	push	r14
	push	r15
	call	br_block_in
	pop	r15
	pop	r14
	ret
br_block_in:
	test	r9d,r9d
	jz	.empty
	mov	[g_br_mlen],r9d
	mov	eax,[r12+Z_POS]
	call	z_window
	mov	eax,[r12+Z_POS]
	mov	[g_br_start],eax
	cmp	dword [r12+Z_HEAD],0		; a new stream: the last distances as
	jne	@f				; RFC 7932 4 starts them
	mov	dword [r12+Z_BRRING],4
	mov	dword [r12+Z_BRRING+4],11
	mov	dword [r12+Z_BRRING+8],15
	mov	dword [r12+Z_BRRING+12],16
@@:
	movdqu	xmm0,[r12+Z_BRRING]		; (back to them if the block goes as it is)
	movdqu	dqword [g_br_ring0],xmm0
	lea	rdi,[g_br_hl]
	mov	ecx,256 + 704 + 64
	xor	eax,eax
	rep	stosd
	mov	dword [g_br_ncmd],0
	mov	dword [g_br_ins],0
	mov	ebx,[r12+Z_POS]
	mov	r13d,[r12+Z_END]
.next:
	cmp	ebx,r13d
	jae	.lz_done
	mov	edi,ebx
	mov	esi,[r12+Z_ABS]
	inc	esi
	call	br_match			; eax = length, edx = distance, ecx = kind, r9d = score
	test	eax,eax
	jz	.literal
	cmp	eax,BR_LAZY			; a longer one a byte later?
	jae	.take
	lea	edi,[rbx+1]
	cmp	edi,r13d
	jae	.take
	push	rax
	push	rdx
	push	rcx
	push	r9
	mov	esi,[r12+Z_ABS]
	add	esi,2
	call	br_match
	mov	r8d,r9d
	pop	r9
	pop	rcx
	pop	rdx
	pop	rax
	sub	r8d,BR_LAZY_GAIN
	cmp	r8d,r9d
	jg	.literal			; (that one is taken there)
.take:
	; a command: what was inserted, this copy
	mov	r14d,eax			; length
	mov	r15d,ecx			; kind: 0-3 a last distance, 4 given
	mov	esi,[g_br_ncmd]
	shl	eax,16
	or	eax,[g_br_ins]
	mov	dword [g_br_cmd+rsi*8],eax
	mov	eax,ecx
	shl	eax,16
	or	eax,edx
	mov	dword [g_br_cmd+rsi*8+4],eax
	inc	dword [g_br_ncmd]
	push	rsi
	push	rdx
	mov	edx,r14d
	mov	eax,[g_br_ins]
	call	br_cmdsym			; eax = symbol, ecx = insert code, edx = copy code
	pop	r8				; (the distance)
	pop	rsi
	test	r15d,r15d			; the last distance, short insert and copy:
	jnz	.explicit			; a symbol that implies it (no distance)
	cmp	ecx,8
	jae	.explicit
	cmp	edx,16
	jae	.explicit
	call	br_implicit
	inc	dword [g_br_hc+rax*4]
	or	dword [g_br_cmd+rsi*8+4],BR_IMPLICIT
	jmp	.counted
.explicit:
	inc	dword [g_br_hc+rax*4]
	mov	eax,r15d
	cmp	eax,4
	jb	@f
	mov	edx,r8d
	call	br_dcode
@@:
	inc	dword [g_br_hd+rax*4]
	test	r15d,r15d			; every distance but the last one's code goes
	jz	.counted			; in the ring
	mov	eax,[r12+Z_BRRING+8]		; (the oldest falls off)
	mov	[r12+Z_BRRING+12],eax
	mov	rax,[r12+Z_BRRING]
	mov	[r12+Z_BRRING+4],rax
	mov	[r12+Z_BRRING],r8d
.counted:
	mov	dword [g_br_ins],0
	; the places it covers go in the hash: its first two and last two (the
	; ones between rarely start what comes next, and each costs a store)
	xor	r15d,r15d			; the place in it
	call	.put_at
	cmp	r14d,2
	jb	.covered
	mov	r15d,1
	call	.put_at
	cmp	r14d,4
	jb	@f
	lea	r15d,[r14-2]
	call	.put_at
@@:
	cmp	r14d,3
	jb	.covered
	lea	r15d,[r14-1]
	call	.put_at
.covered:
	add	ebx,r14d			; past it, at once
	add	[r12+Z_ABS],r14d
	jmp	.next
; r15d = a place in the copy at ebx: into the hash
.put_at:
	lea	edi,[rbx+r15]
	mov	esi,[r12+Z_ABS]
	lea	esi,[rsi+r15+1]
	jmp	br_put
.literal:
	mov	edi,ebx
	mov	esi,[r12+Z_ABS]
	inc	esi
	call	br_put
	movzx	eax,byte [r12+Z_WIN+rbx]
	inc	dword [g_br_hl+rax*4]
	inc	dword [g_br_ins]
	inc	ebx
	inc	dword [r12+Z_ABS]
	jmp	.next
.lz_done:
	mov	[r12+Z_POS],ebx
	mov	eax,[g_br_ins]
	test	eax,eax
	jz	@f
	mov	esi,[g_br_ncmd]			; the literals at the end: a command whose
	mov	ecx,eax				; copy is never reached (MLEN ends it)
	or	ecx,2 shl 16
	mov	dword [g_br_cmd+rsi*8],ecx
	mov	dword [g_br_cmd+rsi*8+4],0
	inc	dword [g_br_ncmd]
	mov	edx,2				; (as written: the shortest copy)
	call	br_cmdsym
	inc	dword [g_br_hc+rax*4]
@@:
	; the stream's header, once: WBITS 16
	mov	r10,[r12+Z_BITS]
	mov	r11d,[r12+Z_NBITS]
	cmp	dword [r12+Z_HEAD],0
	jne	@f
	mov	dword [r12+Z_HEAD],1
	xor	eax,eax
	mov	ecx,1
	call	z_put
@@:
	mov	[g_br_rw],rbp
	mov	[g_br_rwb],r10
	mov	[g_br_rwn],r11d
	; ISLAST 0, MNIBBLES 4, MLEN - 1, ISUNCOMPRESSED 0
	mov	eax,[g_br_mlen]
	dec	eax
	shl	eax,3
	mov	ecx,20
	call	z_put
	; one block type each, NPOSTFIX 0, NDIRECT 0, its context mode, one tree each
	xor	eax,eax
	mov	ecx,13
	call	z_put
	lea	rsi,[g_br_hl]
	mov	ecx,256
	mov	edx,8
	lea	rdi,[g_br_lit]
	call	br_prefix
	lea	rsi,[g_br_hc]
	mov	ecx,704
	mov	edx,10
	lea	rdi,[g_br_cmdc]
	call	br_prefix
	lea	rsi,[g_br_hd]
	mov	ecx,64
	mov	edx,6
	lea	rdi,[g_br_dist]
	call	br_prefix
	; the commands
	mov	ebx,[g_br_start]		; the place of the next literal
	xor	r13d,r13d
.cmd:
	cmp	r13d,[g_br_ncmd]
	jae	.cmds_done
	mov	r8,[g_br_cmd+r13*8]
	inc	r13d
	movzx	eax,r8w				; the insert
	mov	edx,r8d
	shr	edx,16				; the copy
	call	br_cmdsym			; eax = symbol, ecx = insert code, edx = copy code
	bt	r8,32 + BR_IMPLICIT_BIT
	jnc	@f
	push	rcx
	push	rdx
	call	br_implicit
	pop	rdx
	pop	rcx
@@:
	push	rdx
	push	rcx
	mov	eax,[g_br_cmdc+rax*4]
	call	z_put_code
	pop	rcx
	movzx	r9d,r8w
	movzx	eax,byte [br_ins_ext+rcx]
	test	eax,eax
	jz	@f
	mov	edx,r9d
	sub	edx,[br_ins_base+rcx*4]
	mov	ecx,eax
	mov	eax,edx
	call	z_put
@@:
	pop	rdx
	movzx	eax,byte [br_cp_ext+rdx]
	test	eax,eax
	jz	@f
	mov	ecx,r8d
	shr	ecx,16
	sub	ecx,[br_cp_base+rdx*4]
	xchg	eax,ecx
	call	z_put
@@:
	; the literals
	test	r9d,r9d
	jz	.distance
	movzx	eax,byte [r12+Z_WIN+rbx]
	mov	eax,[g_br_lit+rax*4]
	call	z_put_code
	inc	ebx
	dec	r9d
	jmp	@b
.distance:
	mov	rdx,r8
	shr	rdx,32
	jz	.cmd				; (the literals at the end)
	mov	eax,r8d
	shr	eax,16
	add	ebx,eax
	bt	r8,32 + BR_IMPLICIT_BIT
	jc	.cmd				; (the symbol said it: the last distance)
	mov	rax,r8
	shr	rax,48
	and	eax,7				; a last distance's code: no extra bits
	cmp	eax,4
	jae	.given
	mov	eax,[g_br_dist+rax*4]
	call	z_put_code
	jmp	.cmd
.given:
	and	edx,0xFFFF
	call	br_dcode			; eax = its code, ecx = bits, edx = extra
	push	rcx
	push	rdx
	mov	eax,[g_br_dist+rax*4]
	call	z_put_code
	pop	rax
	pop	rcx
	test	ecx,ecx
	jz	.cmd
	call	z_put
	jmp	.cmd
.cmds_done:
	; an empty metadata block: ISLAST 0, MNIBBLES 0 (11), reserved 0, MSKIPBYTES 0;
	; then to a whole byte
	mov	eax,6
	mov	ecx,6
	call	z_put
	call	br_align
	; larger than the bytes themselves: those, uncompressed
	mov	rax,rbp
	sub	rax,[g_br_rw]
	mov	ecx,[g_br_mlen]
	add	ecx,8
	cmp	rax,rcx
	jbe	.done
	mov	rbp,[g_br_rw]
	mov	r10,[g_br_rwb]
	mov	r11d,[g_br_rwn]
	movdqu	xmm0,dqword [g_br_ring0]		; (an uncompressed block moves no distance)
	movdqu	[r12+Z_BRRING],xmm0
	mov	eax,[g_br_mlen]			; ISLAST 0, MNIBBLES 4, MLEN - 1, ISUNCOMPRESSED 1
	dec	eax
	shl	eax,3
	or	eax,1 shl 19
	mov	ecx,20
	call	z_put
	call	br_align
	mov	eax,[g_br_start]
	lea	rsi,[r12+Z_WIN+rax]
	mov	rdi,rbp
	mov	ecx,[g_br_mlen]
	add	rbp,rcx
	rep	movsb
.done:
	mov	[r12+Z_BITS],r10
	mov	[r12+Z_NBITS],r11d
.empty:
	ret

; r12 = the one-shot context (a worker's, made the first time). CF when there is
; none to be had. Keeps all but r12, rax and flags.
br_one_context:
	mov	r12,[g_br_one]
	test	r12,r12
	jnz	.have
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	xor	edi,edi
	mov	esi,Z_SIZE
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	cmp	rax,-4096
	ja	.none
	mov	r12,rax
	mov	[g_br_one],rax
.have:
	clc
	ret
.none:
	stc
	ret

; rsi/ecx = bytes (H_UP_CAP at most), rdi = out: a whole Brotli stream of them,
; eax = its length. Its own context (a worker's, made the first time). CF when
; there is none to be had.
br_oneshot:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	mov	rbp,rdi
	mov	r8,rsi
	mov	r9d,ecx
	call	br_one_context
	jc	.none
	; a stream of its own (the hash's old places are checked against the bytes)
	xor	eax,eax
	mov	[r12+Z_POS],eax
	mov	[r12+Z_END],eax
	mov	[r12+Z_ABS],eax
	mov	[r12+Z_HEAD],eax
	mov	[r12+Z_NBITS],eax
	mov	qword [r12+Z_BITS],0
	mov	dword [r12+Z_KIND],1
	push	rbp
	call	br_block
	call	br_finish
	pop	rax
	sub	rbp,rax
	mov	eax,ebp
	clc
	jmp	.out
.none:
	stc
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

; zip_finish, a br context: r12, rbp: the last meta-block (ISLAST, ISLASTEMPTY), the
; header before it if nothing went yet
br_finish:
	mov	r10,[r12+Z_BITS]
	mov	r11d,[r12+Z_NBITS]
	cmp	dword [r12+Z_HEAD],0
	jne	@f
	mov	dword [r12+Z_HEAD],1
	xor	eax,eax
	mov	ecx,1
	call	z_put
@@:
	mov	eax,3
	mov	ecx,2
	call	z_put
	call	br_align
	ret

; r10/r11d/rbp: zeros to a whole byte, then the bytes out
br_align:
	mov	ecx,r11d
	neg	ecx
	and	ecx,7
	jz	.bytes
	xor	eax,eax
	call	z_put
.bytes:
	test	r11d,r11d
	jz	.out
	mov	[rbp],r10b
	inc	rbp
	shr	r10,8
	sub	r11d,8
	jmp	.bytes
.out:
	ret

; ecx = an insert code (0-7), edx = a copy code (0-15): eax = the insert-and-copy
; symbol that implies the last distance (RFC 7932 5: cells 0-127). Keeps all but rax.
br_implicit:
	mov	eax,edx
	and	eax,8
	shl	eax,3				; 0 or 64
	push	rcx
	and	ecx,7
	lea	eax,[rax+rcx*8]
	pop	rcx
	push	rdx
	and	edx,7
	add	eax,edx
	pop	rdx
	ret

; edi = a place in the window, esi = its absolute place + 1, r12 = the context,
; r13d = the window's end: the best copy there, from the last distances (cheap
; to say) and the hash's four candidates. eax = its length (0: none worth it),
; edx = its distance, ecx = 0-3 a last distance's code or 4, r9d = the bits it
; saves (an estimate). Changes nothing. Keeps rbx, r12-r15.
br_match:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r15d,r13d
	sub	r15d,edi			; room
	cmp	r15d,BR_MAXLEN
	jbe	@f
	mov	r15d,BR_MAXLEN
@@:
	xor	eax,eax				; the best: length, distance, kind, score
	xor	edx,edx
	mov	ecx,4
	xor	r9d,r9d
	cmp	r15d,2
	jb	.out
	lea	r13,[r12+Z_WIN+rdi]		; here
	mov	ebp,esi				; absolute + 1
	mov	r14d,edi			; how far back a copy may start
	movzx	edi,word [r13]			; the first two bytes, to look for
	; the last distances
	xor	ebx,ebx
.ring:
	mov	r8d,[r12+Z_BRRING+rbx*4]
	test	r8d,r8d
	jz	.ring_next
	cmp	r8d,r14d
	ja	.ring_next
	mov	rsi,r13
	sub	rsi,r8
	movzx	r10d,word [rsi]
	cmp	r10d,edi
	jne	.ring_next
	call	.length				; r10d = the length
	imul	r11d,r10d,BR_LITBITS
	sub	r11d,BR_CMDBITS
	test	ebx,ebx
	jz	@f
	sub	r11d,4				; (codes 1-3: a distance symbol to say)
@@:
	cmp	r11d,r9d
	jle	.ring_next
	mov	r9d,r11d
	mov	eax,r10d
	mov	edx,r8d
	mov	ecx,ebx
.ring_next:
	inc	ebx
	cmp	ebx,4
	jb	.ring
	; the hash's candidates (four bytes to hash, four alike to be one)
	cmp	r15d,4
	jb	.out
	mov	r12d,[r13]			; (r12 is back from the stack at the end)
	mov	edi,r12d
	imul	edi,edi,BR_HMUL
	shr	edi,32 - BR_BBITS
	shl	edi,4
	add	rdi,[rsp+24]			; the context (pushed r12)
	add	rdi,Z_HASH			; the bucket
	xor	ebx,ebx
.cand:
	mov	r8d,ebp
	sub	r8d,[rdi+rbx*4]			; how far back (none: past the window)
	jbe	.cand_next			; (a later place: not ours)
	cmp	r8d,r14d
	ja	.cand_next
	cmp	r8d,BR_MAXDIST
	ja	.cand_next
	cmp	r8d,edx
	je	.cand_next			; (the best already: as a last distance, cheaper)
	mov	rsi,r13
	sub	rsi,r8
	cmp	r12d,[rsi]
	jne	.cand_next
	call	.length
	bsr	r11d,r8d
	add	r11d,BR_DISTBITS		; a distance code and its extra bits
	imul	esi,r10d,BR_LITBITS
	sub	esi,BR_CMDBITS
	sub	esi,r11d
	cmp	esi,r9d
	jle	.cand_next
	mov	r9d,esi
	mov	eax,r10d
	mov	edx,r8d
	mov	ecx,4
.cand_next:
	inc	ebx
	cmp	ebx,BR_WAYS
	jb	.cand
.out:
	test	r9d,r9d				; worth nothing: none
	jg	@f
	xor	eax,eax
	xor	r9d,r9d
@@:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret
; r13 = here, rsi = there, r15d = room: r10d = how many bytes are alike.
; Keeps all but r10, r11.
.length:
	xor	r10d,r10d
.q:
	lea	r11d,[r10+8]
	cmp	r11d,r15d
	ja	.b
	mov	r11,[rsi+r10]
	xor	r11,[r13+r10]
	jnz	.diff
	add	r10d,8
	jmp	.q
.diff:
	tzcnt	r11,r11
	shr	r11d,3
	add	r10d,r11d
	ret
.b:
	cmp	r10d,r15d
	jae	.lend
	mov	r11b,[rsi+r10]
	cmp	r11b,[r13+r10]
	jne	.lend
	inc	r10d
	jmp	.b
.lend:
	ret

; edi = a place in the window, esi = its absolute place + 1: into the hash
; (four bytes there), the bucket's oldest out. Keeps all but rax, rdi.
br_put:
	push	rdx
	mov	eax,r13d
	sub	eax,edi
	cmp	eax,4
	jb	.out
	mov	eax,[r12+Z_WIN+rdi]
	imul	eax,eax,BR_HMUL
	shr	eax,32 - BR_BBITS
	shl	eax,4
	lea	rdi,[r12+Z_HASH+rax]
	mov	rax,[rdi]			; places 0, 1 -> 1, 2; 2 -> 3
	mov	edx,[rdi+8]
	mov	[rdi+12],edx
	mov	[rdi+4],rax
	mov	[rdi],esi
.out:
	pop	rdx
	ret

; eax = insert, edx = copy: eax = the insert-and-copy symbol, ecx = the insert's
; code, edx = the copy's. Keeps r8-r11.
br_cmdsym:
	; the insert's code (RFC 7932 5; as the reference encoder computes it)
	cmp	eax,6
	jae	@f
	mov	ecx,eax
	jmp	.copy
@@:
	cmp	eax,130
	jae	@f
	lea	esi,[rax-2]
	bsr	ecx,esi
	dec	ecx				; nbits
	shr	esi,cl
	lea	ecx,[rcx*2+rsi+2]
	jmp	.copy
@@:
	cmp	eax,2114
	jae	@f
	lea	esi,[rax-66]
	bsr	ecx,esi
	add	ecx,10
	jmp	.copy
@@:
	mov	ecx,21
	cmp	eax,6210
	jb	.copy
	inc	ecx
	cmp	eax,22594
	jb	.copy
	inc	ecx
.copy:
	cmp	edx,10
	jae	@f
	lea	esi,[rdx-2]
	jmp	.sym
@@:
	cmp	edx,134
	jae	@f
	push	rcx
	lea	eax,[rdx-6]
	bsr	ecx,eax
	dec	ecx
	shr	eax,cl
	lea	esi,[rcx*2+rax+4]
	pop	rcx
	jmp	.sym
@@:
	cmp	edx,2118
	jae	@f
	lea	eax,[rdx-70]
	bsr	esi,eax
	add	esi,12
	jmp	.sym
@@:
	mov	esi,23
.sym:
	mov	edx,esi
	mov	eax,ecx
	shr	eax,3
	imul	eax,eax,3
	shr	esi,3
	add	eax,esi
	movzx	eax,word [br_cell+rax*2]
	mov	esi,ecx
	and	esi,7
	lea	eax,[rax+rsi*8]
	mov	esi,edx
	and	esi,7
	add	eax,esi
	ret

; edx = a distance (1 or more): eax = its code (16 + ...), ecx = its extra bits,
; edx = them. Keeps r8-r11.
br_dcode:
	lea	eax,[rdx+3]
	bsr	ecx,eax
	dec	ecx				; n: (2 + b) << n <= d + 3 < (4 << n)
	mov	esi,eax
	shr	esi,cl
	and	esi,1				; b
	lea	edi,[rsi+2]
	shl	edi,cl
	mov	edx,eax
	sub	edx,edi
	lea	eax,[rcx*2+14]
	add	eax,esi
	ret

; rsi = a histogram, ecx = its alphabet's size, edx = the bits a symbol takes in the
; simple form, rdi = its code table: the prefix code, written (r10, r11d, rbp), and
; its table. Keeps rbx, rbp, r10-r13, r15.
br_prefix:
	push	rbx
	push	r12
	push	r13
	mov	r12,rsi
	mov	r13d,ecx
	mov	rbx,rdi
	push	rdx
	lea	rdi,[g_br_len]
	mov	ecx,704
	xor	eax,eax
	rep	stosb
	pop	rdx
	; the symbols used: four at most, the simple form
	xor	r8d,r8d				; how many
	xor	ecx,ecx
.count:
	cmp	ecx,r13d
	jae	.counted
	cmp	dword [r12+rcx*4],0
	je	@f
	cmp	r8d,4
	jae	.complex
	mov	[g_bp_sym+r8*4],ecx
	inc	r8d
@@:
	inc	ecx
	jmp	.count
.counted:
	test	r8d,r8d
	jnz	@f
	mov	dword [g_bp_sym],0		; none: one, never used
	inc	r8d
@@:
	cmp	r8d,3
	jne	.simple
	; three: the most frequent first (one bit), the others two
	mov	eax,[g_bp_sym]
	mov	ecx,[g_bp_sym+4]
	mov	esi,[g_bp_sym+8]
	mov	edi,[r12+rax*4]
	cmp	edi,[r12+rcx*4]
	jae	@f
	xchg	eax,ecx
	mov	edi,[r12+rax*4]
@@:
	cmp	edi,[r12+rsi*4]
	jae	@f
	xchg	eax,esi
@@:
	mov	[g_bp_sym],eax
	mov	[g_bp_sym+4],ecx
	mov	[g_bp_sym+8],esi
.simple:
	push	rdx
	lea	eax,[r8-1]			; HSKIP 1, NSYM - 1
	shl	eax,2
	or	eax,1
	mov	ecx,4
	call	z_put
	pop	rdx
	xor	r9d,r9d
@@:
	mov	eax,[g_bp_sym+r9*4]
	mov	ecx,edx
	push	rdx
	call	z_put
	pop	rdx
	inc	r9d
	cmp	r9d,r8d
	jb	@b
	; their lengths
	mov	eax,[g_bp_sym]
	mov	ecx,[g_bp_sym+4]
	mov	esi,[g_bp_sym+8]
	mov	edi,[g_bp_sym+12]
	cmp	r8d,2
	jb	.lengths			; one: no bits at all
	ja	@f
	mov	byte [g_br_len+rax],1
	mov	byte [g_br_len+rcx],1
	jmp	.lengths
@@:
	cmp	r8d,3
	ja	@f
	mov	byte [g_br_len+rax],1
	mov	byte [g_br_len+rcx],2
	mov	byte [g_br_len+rsi],2
	jmp	.lengths
@@:
	mov	byte [g_br_len+rax],2
	mov	byte [g_br_len+rcx],2
	mov	byte [g_br_len+rsi],2
	mov	byte [g_br_len+rdi],2
	push	rax
	xor	eax,eax				; (tree-select 0: 2, 2, 2, 2)
	mov	ecx,1
	call	z_put
	pop	rax
.lengths:
	lea	rsi,[g_br_len]
	mov	ecx,r13d
	mov	rdi,rbx
	call	br_canon
	pop	r13
	pop	r12
	pop	rbx
	ret
.complex:
	mov	rsi,r12
	mov	ecx,r13d
	mov	edx,15
	lea	rdi,[g_br_len]
	call	br_huff
	; the lengths as written: runs of zeros as 17s; their histogram
	lea	rdi,[g_br_clh]
	mov	ecx,18
	xor	eax,eax
	rep	stosd
	mov	dword [g_br_nseq],0
	mov	ecx,r13d			; the last one used
@@:
	dec	ecx
	cmp	byte [g_br_len+rcx],0
	je	@b
	lea	r9d,[rcx+1]			; the end
	xor	ecx,ecx
.seq:
	cmp	ecx,r9d
	jae	.seq_done
	movzx	eax,byte [g_br_len+rcx]
	test	eax,eax
	jz	.zeros
	xor	edx,edx
	call	.emit
	inc	ecx
	jmp	.seq
.zeros:
	mov	esi,ecx				; how many
@@:
	inc	esi
	cmp	byte [g_br_len+rsi],0
	je	@b
	mov	edx,esi
	sub	edx,ecx
	mov	ecx,esi
	cmp	edx,11
	jne	@f
	xor	eax,eax
	push	rdx
	xor	edx,edx
	call	.emit
	pop	rdx
	dec	edx
@@:
	cmp	edx,3
	jae	.reps
.single:
	test	edx,edx
	jz	.seq
	xor	eax,eax
	push	rdx
	xor	edx,edx
	call	.emit
	pop	rdx
	dec	edx
	jmp	.single
.reps:
	sub	edx,3
	mov	r8d,[g_br_nseq]			; (written backwards, then turned)
@@:
	mov	eax,17
	push	rdx
	and	edx,7
	call	.emit
	pop	rdx
	shr	edx,3
	jz	@f
	dec	edx
	jmp	@b
@@:
	mov	esi,[g_br_nseq]
	dec	esi
.turn:
	cmp	r8d,esi
	jae	.seq
	mov	ax,[g_br_seq+r8*2]
	mov	dx,[g_br_seq+rsi*2]
	mov	[g_br_seq+r8*2],dx
	mov	[g_br_seq+rsi*2],ax
	inc	r8d
	dec	esi
	jmp	.turn
.seq_done:
	; the code lengths' code: five bits at most
	lea	rsi,[g_br_clh]
	mov	ecx,18
	mov	edx,5
	lea	rdi,[g_br_cll]
	call	br_huff
	push	rax
	lea	rsi,[g_br_cll]
	mov	ecx,18
	lea	rdi,[g_br_clc]
	call	br_canon
	pop	rax
	cmp	eax,1
	jne	@f
	xor	ecx,ecx				; only one: it takes no bits
.one:
	cmp	byte [g_br_cll+rcx],0
	jne	.the_one
	inc	ecx
	jmp	.one
.the_one:
	mov	dword [g_br_clc+rcx*4],0
@@:
	xor	eax,eax				; HSKIP 0
	mov	ecx,2
	call	z_put
	mov	r9d,32				; the room left
	xor	r8d,r8d
.cl:
	cmp	r8d,18
	jae	.cl_done
	movzx	eax,byte [br_clorder+r8]
	movzx	edx,byte [g_br_cll+rax]
	movzx	eax,byte [br_clval+rdx]
	movzx	ecx,byte [br_clbits+rdx]
	call	z_put
	inc	r8d
	test	edx,edx
	jz	.cl
	mov	eax,32
	mov	ecx,edx
	shr	eax,cl
	sub	r9d,eax
	jg	.cl
.cl_done:
	xor	r8d,r8d
.put:
	cmp	r8d,[g_br_nseq]
	jae	.lengths
	movzx	edx,word [g_br_seq+r8*2]
	movzx	eax,dl
	mov	eax,[g_br_clc+rax*4]
	call	z_put_code
	cmp	dl,17
	jne	@f
	movzx	eax,dh
	mov	ecx,3
	call	z_put
@@:
	inc	r8d
	jmp	.put
; eax = a code length symbol, edx = its extra: into the sequence, counted
.emit:
	inc	dword [g_br_clh+rax*4]
	shl	edx,8
	or	eax,edx
	mov	edx,[g_br_nseq]
	mov	[g_br_seq+rdx*2],ax
	inc	dword [g_br_nseq]
	ret

; rsi = counts, ecx = how many symbols, edx = the longest a code may be, rdi = their
; lengths (bytes): Huffman, limited (one symbol: length 1). eax = symbols used.
; Keeps rbx, rbp, r10-r15.
br_huff:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r15
	mov	r12,rsi
	mov	r13d,ecx
	mov	ebp,edx
	mov	r15,rdi
	xor	eax,eax
	push	rcx
	rep	stosb
	pop	rcx
	; the used ones, sorted by count (then symbol): count << 10 | symbol keys
	; (a count is a piece's at most: 2^22 leaves room), Shell's sort with
	; Ciura's gaps, then the two apart
	xor	r9d,r9d				; m
	xor	ecx,ecx
.collect:
	cmp	ecx,r13d
	jae	.collected
	mov	eax,[r12+rcx*4]
	test	eax,eax
	jz	.c_next
	shl	eax,10
	or	eax,ecx
	mov	[g_bh_k+r9*4],eax
	inc	r9d
.c_next:
	inc	ecx
	jmp	.collect
.collected:
	xor	r8d,r8d				; the gap's index
.gap:
	movzx	ebx,word [br_gaps+r8*2]
	inc	r8d
	cmp	ebx,r9d
	jae	.gap_next			; (wider than the list)
	mov	ecx,ebx				; i
.gi:
	cmp	ecx,r9d
	jae	.gap_next
	mov	eax,[g_bh_k+rcx*4]
	mov	edx,ecx				; j
@@:
	cmp	edx,ebx
	jb	@f
	mov	esi,edx
	sub	esi,ebx
	mov	edi,[g_bh_k+rsi*4]
	cmp	edi,eax
	jbe	@f
	mov	[g_bh_k+rdx*4],edi
	mov	edx,esi
	jmp	@b
@@:
	mov	[g_bh_k+rdx*4],eax
	inc	ecx
	jmp	.gi
.gap_next:
	cmp	ebx,1
	jne	.gap
	xor	ecx,ecx
@@:
	cmp	ecx,r9d
	jae	.sorted
	mov	eax,[g_bh_k+rcx*4]
	mov	edx,eax
	and	edx,1023
	mov	[g_bh_s+rcx*2],dx
	shr	eax,10
	mov	[g_bh_k+rcx*4],eax
	inc	ecx
	jmp	@b
.sorted:
	mov	eax,r9d
	cmp	r9d,1
	ja	.mk
	jb	.out
	movzx	ecx,word [g_bh_s]
	mov	byte [r15+rcx],1
	jmp	.out
.mk:
	; Moffat and Katajainen, in place: the depths
	lea	r8,[g_bh_k]
	mov	eax,[r8+4]
	add	[r8],eax
	xor	esi,esi				; root
	mov	edi,2				; leaf
	mov	edx,1				; next
.mk1:
	lea	eax,[r9-1]
	cmp	edx,eax
	jae	.mk1_done
	cmp	edi,r9d
	jae	.r1
	mov	eax,[r8+rsi*4]
	cmp	eax,[r8+rdi*4]
	jb	.r1
	mov	eax,[r8+rdi*4]
	mov	[r8+rdx*4],eax
	inc	edi
	jmp	.s2
.r1:
	mov	eax,[r8+rsi*4]
	mov	[r8+rdx*4],eax
	mov	[r8+rsi*4],edx
	inc	esi
.s2:
	cmp	edi,r9d
	jae	.r2
	cmp	esi,edx
	jae	.l2
	mov	eax,[r8+rsi*4]
	cmp	eax,[r8+rdi*4]
	jb	.r2
.l2:
	mov	eax,[r8+rdi*4]
	add	[r8+rdx*4],eax
	inc	edi
	jmp	.n1
.r2:
	mov	eax,[r8+rsi*4]
	add	[r8+rdx*4],eax
	mov	[r8+rsi*4],edx
	inc	esi
.n1:
	inc	edx
	jmp	.mk1
.mk1_done:
	lea	eax,[r9-2]
	mov	dword [r8+rax*4],0
	lea	edx,[r9-3]
.mk2:
	test	edx,edx
	js	.mk2_done
	mov	eax,[r8+rdx*4]
	mov	eax,[r8+rax*4]
	inc	eax
	mov	[r8+rdx*4],eax
	dec	edx
	jmp	.mk2
.mk2_done:
	mov	esi,1				; available
	xor	edi,edi				; used
	xor	ecx,ecx				; depth
	lea	ebx,[r9-2]			; root
	lea	edx,[r9-1]			; next
.mk3:
	test	esi,esi
	jz	.mk3_done
.mk3a:
	test	ebx,ebx
	js	.mk3b
	cmp	[r8+rbx*4],ecx
	jne	.mk3b
	inc	edi
	dec	ebx
	jmp	.mk3a
.mk3b:
	cmp	esi,edi
	jbe	.mk3c
	mov	[r8+rdx*4],ecx
	dec	edx
	dec	esi
	jmp	.mk3b
.mk3c:
	lea	esi,[rdi*2]
	inc	ecx
	xor	edi,edi
	jmp	.mk3
.mk3_done:
	; how many of each length, then none longer than allowed
	lea	rdi,[g_bh_nc]
	mov	ecx,34
	xor	eax,eax
	rep	stosd
	xor	ecx,ecx
@@:
	mov	eax,[r8+rcx*4]
	cmp	eax,32
	jbe	.len_ok
	mov	eax,32
.len_ok:
	inc	dword [g_bh_nc+rax*4]
	inc	ecx
	cmp	ecx,r9d
	jb	@b
	lea	ecx,[rbp+1]
@@:
	cmp	ecx,32
	ja	@f
	mov	eax,[g_bh_nc+rcx*4]
	add	[g_bh_nc+rbp*4],eax
	inc	ecx
	jmp	@b
@@:
	xor	edx,edx				; the total, in 2^-max units
	mov	ecx,1
@@:
	mov	eax,[g_bh_nc+rcx*4]
	push	rcx
	neg	ecx
	add	ecx,ebp
	shl	eax,cl
	pop	rcx
	add	edx,eax
	inc	ecx
	cmp	ecx,ebp
	jbe	@b
	mov	eax,1
	mov	ecx,ebp
	shl	eax,cl				; what it must be
.fix:
	cmp	edx,eax
	je	.fixed
	dec	dword [g_bh_nc+rbp*4]
	lea	ecx,[rbp-1]
@@:
	test	ecx,ecx
	jz	@f
	cmp	dword [g_bh_nc+rcx*4],0
	jne	.longer
	dec	ecx
	jmp	@b
.longer:
	dec	dword [g_bh_nc+rcx*4]
	add	dword [g_bh_nc+rcx*4+4],2
@@:
	dec	edx
	jmp	.fix
.fixed:
	; the most frequent the shortest
	mov	edx,r9d
	mov	ecx,1
.assign:
	cmp	ecx,ebp
	ja	.assigned
	mov	esi,[g_bh_nc+rcx*4]
@@:
	test	esi,esi
	jz	@f
	dec	edx
	movzx	eax,word [g_bh_s+rdx*2]
	mov	[r15+rax],cl
	dec	esi
	jmp	@b
@@:
	inc	ecx
	jmp	.assign
.assigned:
	mov	eax,r9d
.out:
	pop	r15
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

; rsi = code lengths (bytes), ecx = how many, rdi = the table: canonical codes,
; reversed, | length << 16 (0: none, or no bits). Keeps rbx, rbp, r8-r15.
br_canon:
	push	rbx
	push	r12
	push	r13
	mov	r12,rsi
	mov	r13d,ecx
	mov	rbx,rdi
	lea	rdi,[g_bh_nc]
	mov	ecx,16
	xor	eax,eax
	rep	stosd
	xor	ecx,ecx
@@:
	movzx	eax,byte [r12+rcx]
	inc	dword [g_bh_nc+rax*4]
	inc	ecx
	cmp	ecx,r13d
	jb	@b
	mov	dword [g_bh_nc],0
	xor	eax,eax				; the code
	mov	ecx,1
@@:
	add	eax,[g_bh_nc+rcx*4-4]
	add	eax,eax
	mov	[g_bc_next+rcx*4],eax
	inc	ecx
	cmp	ecx,16
	jb	@b
	xor	ecx,ecx
.sym:
	cmp	ecx,r13d
	jae	.out
	movzx	esi,byte [r12+rcx]
	xor	eax,eax
	test	esi,esi
	jz	.put
	mov	edi,[g_bc_next+rsi*4]
	inc	dword [g_bc_next+rsi*4]
	push	rcx
	push	rsi
	call	z_rev
	pop	rsi
	pop	rcx
	shl	esi,16
	or	eax,esi
.put:
	mov	[rbx+rcx*4],eax
	inc	ecx
	jmp	.sym
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

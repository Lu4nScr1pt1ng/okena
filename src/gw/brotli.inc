; `compress br`: Brotli (RFC 7932) as the answer goes out, on compress.inc's context:
; its window, a hash of five bytes with one place each, its LZ77: at each place the
; last distance and the hash's candidate, a short copy giving way to a better one a
; byte later.
;
; Each piece is a meta-block of its own, with prefix codes made for it (Huffman
; from what the piece holds, at most 15 bits; described in the complex form, runs
; of zeros as code 17, or in the simple form for four symbols or fewer). An empty
; metadata block after it brings the stream to a whole byte, so that what went
; out decodes at once (a stream of events is not held back). A piece its codes
; would make larger goes as an uncompressed meta-block. The window is 64 KiB
; (WBITS 16), the distances at most 32 KiB, as the matcher finds them.
;
; The literals are coded by what came before them (context mode UTF8): the class
; of the byte before a literal (a digit, a letter, an opening bracket or a
; separator, anything else) picks one of up to BR_NGRP literal trees, through a
; context map sent with the meta-block. A class with too few literals goes with
; the others' tree, and a short piece has one tree only. One insert-and-copy tree
; and one distance tree a meta-block: no block switches; NPOSTFIX and NDIRECT 0; a
; distance that is one of the last four is said by its code, the last one, with a
; short insert and copy, by the command's symbol alone.

Z_KIND		:= 44				; d: 0 gzip, 1 br, 2 zstd (compress.inc's context)
Z_BRRING	:= 48				; 4 d: the last distances, the last first
assert Z_BRRING + 16 <= Z_HASH
BR_MAXLEN	:= 1024				; a copy, at most (as far as it is looked at)
BR_MAXDIST	:= 65000			; WBITS 16: up to 65520 back
BR_HBITS	:= 13				; the hash: 8192 places
assert 4 shl BR_HBITS <= 4 shl Z_HBITS		; (a place each: 32 KiB)
BR_HMIN		:= 5				; the bytes hashed (a place needs this many left)
BR_LAZY		:= 16				; a match this long is taken as it is
BR_LAZY_GAIN	:= 3				; else one a byte later that saves this many
						; more bits is taken there
BR_IMPLICIT_BIT	:= 24				; the command's distance word: its symbol implies
BR_IMPLICIT	:= 1 shl BR_IMPLICIT_BIT	; the last distance
BR_LITBITS	:= 6				; what a literal takes, about
BR_CMDBITS	:= 9				; an insert-and-copy symbol and its extras, about
BR_DISTBITS	:= 3				; a given distance: its code past log2
BR_CMDS		:= H_UP_CAP / 3 + 16		; commands a piece (each copy covers 3 bytes)
BR_NGRP		:= 4				; literal trees a meta-block, at most
BR_CTXMIN	:= 256				; a piece with fewer literals: one literal tree
BR_GRPMIN	:= 24				; a class with fewer goes with group 0's tree
BR_DISTMAX	:= 128				; a piece of more symbols than these: one tree
assert H_UP_CAP < 65536				; (an insert, a meta-block's MLEN: 16 bits)
assert H_UP_CAP * 10 / 8 + 4096 <= Z_OUTCAP - Z_FRAME - 64

bss
	align 8
	align 64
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
	g_br_skip1	dd ?			; the place after a copy's first is in the hash
	g_br_ntree	dd ?			; literal trees this meta-block
	align 16
	g_br_ring0	rd 4			; the ring as the block found it
	g_br_gn		rd 8			; literals after each group's classes
	g_br_gd		rd 8			; and the symbols among them
	g_br_gofs	rd 8			; each group's tree, as an offset in g_br_lit
	g_br_gtree	rb 8			; each group's tree (its index)
	g_br_cm		rb 64			; the context map: a tree a context
	g_br_mtf	rb 8
	g_br_cmh	rd 24			; the context map's symbols: their histogram
	g_br_cmc	rd 24			; and codes
	g_br_cms	rw 72			; as written: symbol | extra << 8
	g_br_ncms	dd ?
	g_br_rlemax	dd ?
	; the histograms, one after the other (cleared together)
	align 64
	g_br_hl		rd 256 * BR_NGRP	; (zstd.inc counts its literals in the first 256)
	g_br_hc		rd 704
	g_br_hd		rd 64
	; the codes, as z_put_code wants them: code reversed | bits << 16
	align 64
	g_br_lit	rd 256 * BR_NGRP
	g_br_cmdc	rd 704
	g_br_dist	rd 64
	g_br_clc	rd 18
	g_br_clh	rd 18			; the code lengths' own histogram
	g_br_len	rb 704			; an alphabet's code lengths
	g_br_cll	rb 32			; the code lengths' code lengths
	g_br_seq	rw 1024			; the lengths, as written: symbol | extra << 8
	g_br_nseq	dd ?
	g_bp_sym	rd 4			; the simple form: its symbols
	align 64
	g_bh_k		rd 704			; Huffman: counts, sorted, then depths
	g_bh_s		rw 704			; and their symbols
	g_bh_t		rd 704			; (the radix sort's other side)
	g_bh_h		rd 256			; (and its digits)
	g_bh_nc		rd 34			; how many codes of each length
	g_bc_next	rd 16
	align 64
	g_br_csym	rd BR_CMDS		; each command's symbol | insert code << 10 | copy code << 16
end bss

rodata
	align 8
	br_hmul		dq 0x1FE35A7BD3579BD3	; the hash's multiplier (of the five bytes << 24)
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
	; the literal groups: each of context mode UTF8's sixteen classes of the byte
	; before (RFC 7932 7.1, its table for that byte, over four), and each byte's
	; group (a byte from 128 up is class 0 there): 0 the others, 1 a digit, 2 a
	; letter, 3 an opening bracket or a separator (, : ;)
	; the insert codes of 0-129 and the copy codes of 2-133 (as br_cmdsym's)
	br_icode:
	repeat 130, i:0
		if i < 6
			db i
		else
			db ((bsr (i - 2) - 1) shl 1) + ((i - 2) shr (bsr (i - 2) - 1)) + 2
		end if
	end repeat
	br_ccode:
	repeat 134, i:0
		if i < 2
			db 0
		else if i < 10
			db i - 2
		else
			db ((bsr (i - 6) - 1) shl 1) + ((i - 6) shr (bsr (i - 6) - 1)) + 4
		end if
	end repeat
	br_cgrp		db 0,0,0,0,0,0,3,0,3,0,0,1,2,2,2,2
	br_lgrp		db 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
			db 0,0,0,0,0,0,0,0,3,0,0,0,3,0,0,0,1,1,1,1,1,1,1,1,1,1,3,3,3,0,0,0
			db 0,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,3,0,0,0,0
			db 0,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,3,0,0,0,0
			db 128 dup 0
end rodata


; The LZ77's pieces, in br_block_in's registers (rbx the place, r12, r13d the end,
; r15d the absolute place + 1, ebp the last distance).

; the literal at rbx counted, in its group's histogram (the group of the byte
; before it: a guard of zeros before the window). rax, rcx go.
macro br_literal
	movzx	eax,byte [r12+Z_WIN+rbx]
	movzx	ecx,byte [r12+Z_WIN+rbx-1]
	movzx	ecx,byte [br_lgrp+rcx]
	shl	ecx,8
	add	eax,ecx
	inc	dword [g_br_hl+rax*4]
end macro

; esi = a command, eax = its symbol, ecx = its insert code, edx = its copy code:
; kept for the writing (g_br_csym). rdi goes.
macro br_keep_sym
	mov	edi,ecx
	shl	edi,10
	or	edi,eax
	push	rdx
	shl	edx,16
	or	edi,edx
	pop	rdx
	mov	[g_br_csym+rsi*4],edi
end macro

; the place rbx + off into the hash (when five bytes are there). rcx, rdx, rdi go.
macro br_put_at off
	local	skip
	lea	edi,[rbx+off]
	mov	ecx,r13d
	sub	ecx,edi
	cmp	ecx,BR_HMIN
	jb	skip
	mov	rcx,[r12+Z_WIN+rdi]
	shl	rcx,64 - 8 * BR_HMIN
	imul	rcx,[br_hmul]
	shr	rcx,64 - BR_HBITS
	lea	edx,[r15+off]
	mov	[r12+Z_HASH+rcx*4],edx
skip:
end macro

; how many bytes are alike: r11 = here, rdi = there, r10d = room, len (eax or
; r8d) = how many are known alike. rcx goes.
macro br_len len, len64
	local	q, diff, b, e
q:
	lea	ecx,[len+8]
	cmp	ecx,r10d
	ja	b
	mov	rcx,[rdi+len64]
	xor	rcx,[r11+len64]
	jnz	diff
	add	len,8
	jmp	q
diff:
	tzcnt	rcx,rcx
	shr	ecx,3
	add	len,ecx
	jmp	e
b:
	cmp	len,r10d
	jae	e
	mov	cl,[rdi+len64]
	cmp	cl,[r11+len64]
	jne	e
	inc	len
	jmp	b
e:
end macro

; The best copy at the place rbx + k (k 0 or 1): the last distance (two bytes alike
; are a copy), then the place the hash held for the next five bytes (four alike,
; and longer than the last distance's); a distance that is one of the last four
; costs its code. That place goes in the hash. eax = length (0: none), edx =
; distance, r9d = score. rcx, rsi, rdi, r8, r10, r11 go.
macro br_find k
	local	nohash, ring, noring, cand, c0, c4, cmp_, done
	mov	r10d,r13d			; room
	sub	r10d,ebx
if k
	dec	r10d
end if
	mov	ecx,BR_MAXLEN
	cmp	r10d,ecx
	cmova	r10d,ecx
	lea	r11,[r12+Z_WIN+rbx+k]		; here
	lea	r8d,[rbx+k]			; how far back a copy may start: the
	mov	ecx,BR_MAXDIST			; window's start, WBITS'
	cmp	r8d,ecx
	cmova	r8d,ecx
	cmp	r10d,BR_HMIN
	jb	nohash
	mov	rsi,[r11]
	shl	rsi,64 - 8 * BR_HMIN
	imul	rsi,[br_hmul]
	shr	rsi,64 - BR_HBITS
	mov	edi,[r12+Z_HASH+rsi*4]
	lea	edx,[r15+k]
	mov	[r12+Z_HASH+rsi*4],edx
	sub	edx,edi
	mov	esi,edx				; (how far back the hash's is)
	jmp	ring
nohash:
	xor	esi,esi
ring:
	cmp	r10d,2
	jb	noring
	cmp	ebp,r8d
	ja	noring
	mov	rdi,r11
	sub	rdi,rbp
	movzx	edx,word [r11]
	cmp	dx,[rdi]
	jne	noring
	mov	eax,2
	br_len	eax, rax
	imul	r9d,eax,BR_LITBITS
	sub	r9d,BR_CMDBITS
	jle	noring
	mov	edx,ebp
	jmp	cand
noring:
	xor	eax,eax
	xor	edx,edx
	xor	r9d,r9d
cand:
	; the hash's (none: 0, or past the window, or stale: further than any)
	lea	edi,[rsi-1]
	cmp	edi,r8d
	jae	done
	cmp	esi,edx
	je	done				; (the last distance's)
	cmp	eax,r10d
	jae	done				; (as long as it can be)
	mov	rdi,r11
	sub	rdi,rsi
	movzx	r8d,byte [r11+rax]		; longer: its byte there alike
	cmp	r8b,[rdi+rax]
	jne	done
	mov	r8d,[r11]
	cmp	r8d,[rdi]
	jne	done
	mov	r8d,4
	br_len	r8d, r8
	imul	ecx,r8d,BR_LITBITS
	sub	ecx,BR_CMDBITS
	cmp	esi,ebp
	je	c0
	cmp	esi,[r12+Z_BRRING+4]
	je	c4
	cmp	esi,[r12+Z_BRRING+8]
	je	c4
	cmp	esi,[r12+Z_BRRING+12]
	je	c4
	bsr	edi,esi				; a distance given: its code, past log2
	add	edi,BR_DISTBITS
	sub	ecx,edi
	jmp	cmp_
c0:
	sub	ecx,2
	jmp	cmp_
c4:
	sub	ecx,4
cmp_:
	cmp	ecx,r9d
	jle	done
	mov	r9d,ecx
	mov	eax,r8d
	mov	edx,esi
done:
end macro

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
	mov	ecx,256 * BR_NGRP + 704 + 64
	xor	eax,eax
	rep	stosd
	pxor	xmm0,xmm0
	movdqu	dqword [g_br_gn],xmm0
	movdqu	dqword [g_br_gn+16],xmm0
	mov	dword [g_br_ncmd],0
	mov	dword [g_br_skip1],0
	; the LZ77, in registers: rbx the place, r15d its absolute place + 1, r14d
	; the literals since the last copy, ebp the last distance (the ring's first)
	push	rbp
	mov	ebx,[r12+Z_POS]
	mov	r13d,[r12+Z_END]
	mov	r15d,[r12+Z_ABS]
	inc	r15d
	xor	r14d,r14d
	mov	ebp,[r12+Z_BRRING]
.next:
	cmp	ebx,r13d
	jae	.lz_end
	br_find 0
	test	eax,eax
	jz	.literal
	cmp	eax,BR_LAZY			; a longer one a byte later?
	jae	.take
	lea	ecx,[rbx+1]
	cmp	ecx,r13d
	jae	.take
	movd	xmm1,eax
	movd	xmm2,edx
	movd	xmm3,r9d
	br_find 1
	movd	ecx,xmm3
	add	ecx,BR_LAZY_GAIN
	cmp	r9d,ecx
	jg	.later
	movd	eax,xmm1
	movd	edx,xmm2
	mov	dword [g_br_skip1],1		; (the next place went in the hash)
	jmp	.take
.later:
	; the later one: this byte a literal, that copy taken at the next place
	; (which went in the hash)
	movd	xmm1,eax
	br_literal
	movd	eax,xmm1
	inc	ebx
	inc	r15d
	inc	r14d
.take:
	; a command: what was inserted (r14d), this copy (eax), its distance (edx);
	; the distance's kind: one of the last four (its code), or given
	mov	r10d,eax
	mov	r11d,edx
	mov	r9d,4
	cmp	edx,ebp
	je	.kind0
	cmp	edx,[r12+Z_BRRING+4]
	je	.kind1
	cmp	edx,[r12+Z_BRRING+8]
	je	.kind2
	cmp	edx,[r12+Z_BRRING+12]
	jne	.kinded
	mov	r9d,3
	jmp	.kinded
.kind2:
	mov	r9d,2
	jmp	.kinded
.kind1:
	mov	r9d,1
	jmp	.kinded
.kind0:
	xor	r9d,r9d
.kinded:
	mov	esi,[g_br_ncmd]
	mov	eax,r10d
	shl	eax,16
	or	eax,r14d
	mov	dword [g_br_cmd+rsi*8],eax
	mov	eax,r9d
	shl	eax,16
	or	eax,r11d
	mov	dword [g_br_cmd+rsi*8+4],eax
	inc	dword [g_br_ncmd]
	; its symbol: the insert and copy codes (short ones from the tables)
	cmp	r14d,130
	jae	.sym_slow
	cmp	r10d,134
	jae	.sym_slow
	movzx	ecx,byte [br_icode+r14]
	movzx	edx,byte [br_ccode+r10]
	test	r9d,r9d				; the last distance, short insert and copy:
	jnz	.cell				; a symbol that implies it (no distance)
	cmp	ecx,8
	jae	.cell
	cmp	edx,16
	jae	.cell
	mov	eax,edx				; (br_implicit)
	and	eax,8
	shl	eax,3
	lea	eax,[rax+rcx*8]
	mov	edi,edx
	and	edi,7
	add	eax,edi
	br_keep_sym
	inc	dword [g_br_hc+rax*4]
	or	dword [g_br_cmd+rsi*8+4],BR_IMPLICIT
	jmp	.counted
.sym_slow:
	mov	eax,r14d
	mov	edx,r10d
	push	rsi
	call	br_cmdsym			; eax = symbol, ecx = insert code, edx = copy code
	pop	rsi
	test	r9d,r9d
	jnz	.explicit
	cmp	ecx,8
	jae	.explicit
	cmp	edx,16
	jae	.explicit
	call	br_implicit
	call	.keep_sym
	inc	dword [g_br_hc+rax*4]
	or	dword [g_br_cmd+rsi*8+4],BR_IMPLICIT
	jmp	.counted
.cell:
	mov	eax,ecx				; (br_cmdsym's .sym)
	shr	eax,3
	imul	eax,eax,3
	mov	edi,edx
	shr	edi,3
	add	eax,edi
	movzx	eax,word [br_cell+rax*2]
	mov	edi,ecx
	and	edi,7
	lea	eax,[rax+rdi*8]
	mov	edi,edx
	and	edi,7
	add	eax,edi
.explicit:
	br_keep_sym
	inc	dword [g_br_hc+rax*4]
	mov	eax,r9d
	cmp	eax,4
	jb	@f
	lea	edx,[r11+3]			; a given distance's code (br_dcode)
	bsr	ecx,edx
	dec	ecx
	shr	edx,cl
	and	edx,1
	lea	eax,[rcx*2+rdx+14]
@@:
	inc	dword [g_br_hd+rax*4]
	test	r9d,r9d				; every distance but the last one's code goes
	jz	.counted			; in the ring
	mov	eax,[r12+Z_BRRING+8]		; (the oldest falls off)
	mov	[r12+Z_BRRING+12],eax
	mov	rax,[r12+Z_BRRING]
	mov	[r12+Z_BRRING+4],rax
	mov	[r12+Z_BRRING],r11d
	mov	ebp,r11d
.counted:
	xor	r14d,r14d
	; the places it covers go in the hash: its second and its last (its first is
	; there; the ones between rarely start what comes next, and each costs a store)
	cmp	r10d,2
	jb	.covered
	cmp	dword [g_br_skip1],0
	jne	@f
	br_put_at 1
@@:
	cmp	r10d,3
	jb	.covered
	br_put_at r10-1
.covered:
	mov	dword [g_br_skip1],0
	add	ebx,r10d			; past it, at once
	add	r15d,r10d
	jmp	.next
; esi = a command, eax = its symbol, ecx = its insert code, edx = its copy
; code: kept for the writing (g_br_csym). Keeps all.
.keep_sym:
	push	rax
	shl	ecx,10
	or	eax,ecx
	shr	ecx,10
	push	rdx
	shl	edx,16
	or	eax,edx
	pop	rdx
	mov	[g_br_csym+rsi*4],eax
	pop	rax
	ret
.literal:
	br_literal				; (br_find put its place in the hash)
	inc	ebx
	inc	r15d
	inc	r14d
	jmp	.next
.lz_end:
	pop	rbp
	dec	r15d
	mov	[r12+Z_ABS],r15d
	mov	[g_br_ins],r14d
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
	push	rsi
	call	br_cmdsym
	pop	rsi
	call	.keep_sym
	inc	dword [g_br_hc+rax*4]
@@:
	call	br_groups			; the literal trees: which group has one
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
	; one block type each, NPOSTFIX 0, NDIRECT 0, the literals' context mode
	; UTF8, NTREESL (and the context map), NTREESD 1
	mov	eax,2 shl 9
	mov	ecx,11
	call	z_put
	call	br_cmap
	xor	eax,eax
	mov	ecx,1
	call	z_put
	; the literal trees, then the commands' and the distances'
	xor	r13d,r13d			; the group
.trees:
	cmp	r13d,BR_NGRP
	jae	.trees_done
	cmp	dword [g_br_gn+r13*4],0
	je	.tree_next
	mov	esi,r13d
	shl	esi,10
	lea	rsi,[g_br_hl+rsi]
	movzx	edi,byte [g_br_gtree+r13]
	shl	edi,10
	lea	rdi,[g_br_lit+rdi]
	mov	ecx,256
	mov	edx,8
	call	br_prefix
.tree_next:
	inc	r13d
	jmp	.trees
.trees_done:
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
	mov	r15d,[g_br_ncmd]
.cmd:
	cmp	r13d,r15d
	jae	.cmds_done
	mov	r8,[g_br_cmd+r13*8]
	mov	edx,[g_br_csym+r13*4]		; its symbol, insert and copy codes (.keep_sym)
	inc	r13d
	; its symbol's code, the insert's extra bits and the copy's after it
	mov	eax,edx
	and	eax,1023
	mov	eax,[g_br_cmdc+rax*4]
	movzx	esi,ax				; the bits so far
	shr	eax,16				; how many
	mov	ecx,edx
	shr	ecx,10
	and	ecx,31				; the insert's code
	movzx	r9d,r8w				; (the insert)
	movzx	edi,byte [br_ins_ext+rcx]
	mov	r14d,r9d
	sub	r14d,[br_ins_base+rcx*4]
	shlx	r14,r14,rax
	or	rsi,r14
	add	eax,edi
	shr	edx,16				; the copy's code
	movzx	edi,byte [br_cp_ext+rdx]
	mov	r14d,r8d
	shr	r14d,16
	sub	r14d,[br_cp_base+rdx*4]
	shlx	r14,r14,rax
	or	rsi,r14
	add	eax,edi				; (39 bits at most: in two puts past 32)
	cmp	eax,32
	jbe	@f
	mov	r14d,esi
	mov	ecx,r11d
	shl	r14,cl
	or	r10,r14
	mov	[rbp],r10d			; (pending + 32: one whole word out)
	add	rbp,4
	shr	r10,32
	shr	rsi,32
	sub	eax,32
@@:
	mov	ecx,r11d
	shl	rsi,cl
	or	r10,rsi
	add	r11d,eax
	cmp	r11d,32
	jb	.lits
	mov	[rbp],r10d
	add	rbp,4
	shr	r10,32
	sub	r11d,32
.lits:
	; the literals, each in its group's tree
	test	r9d,r9d
	jz	.distance
	movzx	eax,byte [r12+Z_WIN+rbx]
	movzx	ecx,byte [r12+Z_WIN+rbx-1]
	movzx	ecx,byte [br_lgrp+rcx]
	mov	ecx,[g_br_gofs+rcx*4]
	mov	eax,[g_br_lit+rcx+rax*4]
	mov	ecx,r11d
	movzx	r14d,ax
	shr	eax,16
	shl	r14,cl
	or	r10,r14
	add	r11d,eax
	cmp	r11d,32
	jb	@f
	mov	[rbp],r10d
	add	rbp,4
	shr	r10,32
	sub	r11d,32
@@:
	inc	ebx
	dec	r9d
	jmp	.lits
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
	movzx	r14d,ax
	shr	eax,16
	jmp	.dput
.given:
	; its code and extra bits (br_dcode): n with (2 + b) << n <= d + 3 < 4 << n
	and	edx,0xFFFF
	add	edx,3
	bsr	ecx,edx
	dec	ecx				; n
	mov	esi,edx
	shr	esi,cl
	and	esi,1				; b
	lea	eax,[rcx*2+14]
	add	eax,esi				; the code
	lea	edi,[rsi+2]
	shl	edi,cl
	sub	edx,edi				; the extra
	mov	eax,[g_br_dist+rax*4]
	movzx	r14d,ax
	shr	eax,16
	shlx	rdx,rdx,rax
	or	r14,rdx
	add	eax,ecx
.dput:
	mov	ecx,r11d
	shl	r14,cl
	or	r10,r14
	add	r11d,eax
	cmp	r11d,32
	jb	.cmd
	mov	[rbp],r10d
	add	rbp,4
	shr	r10,32
	sub	r11d,32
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

; After the LZ77: which groups get a literal tree. A short piece has one (every
; group's literals counted as group 0's); else a group with few literals goes
; with group 0. g_br_gtree, g_br_gofs, g_br_ntree and the context map (g_br_cm)
; follow. rax-rdx, rsi, rdi, r8, r9 go.
br_groups:
	; the literals of each group
	xor	r8d,r8d
.gsum:
	mov	esi,r8d
	shl	esi,10
	vpxor	xmm0,xmm0,xmm0
	xor	ecx,ecx
@@:
	vpaddd	ymm0,ymm0,yword [g_br_hl+rsi+rcx*4]
	add	ecx,8
	cmp	ecx,256
	jb	@b
	vextracti128 xmm1,ymm0,1
	vpaddd	xmm0,xmm0,xmm1
	vpshufd	xmm1,xmm0,0x4E
	vpaddd	xmm0,xmm0,xmm1
	vpshufd	xmm1,xmm0,0xB1
	vpaddd	xmm0,xmm0,xmm1
	vmovd	[g_br_gn+r8*4],xmm0
	inc	r8d
	cmp	r8d,BR_NGRP
	jb	.gsum
	; the symbols each group uses, and all of them together (eight counts a step:
	; their bits not 0, or'd across the groups)
	vpxor	xmm7,xmm7,xmm7
	xor	ecx,ecx
	xor	r9d,r9d				; together
	mov	qword [g_br_gd],0
	mov	qword [g_br_gd+8],0
	mov	qword [g_br_gd+16],0
.distinct:
	xor	edx,edx				; this step's, together
	xor	r8d,r8d				; the group
@@:
	mov	esi,r8d
	shl	esi,10
	vpcmpeqd ymm0,ymm7,yword [g_br_hl+rsi+rcx*4]
	vmovmskps eax,ymm0
	xor	eax,0xFF
	or	edx,eax
	popcnt	eax,eax
	add	[g_br_gd+r8*4],eax
	inc	r8d
	cmp	r8d,BR_NGRP
	jb	@b
	popcnt	edx,edx
	add	r9d,edx
	add	ecx,8
	cmp	ecx,256
	jb	.distinct
	vzeroupper
	; one tree when the piece is short or its bytes are of all kinds (binary: the
	; classes say nothing there, and each tree costs its description)
	mov	eax,[g_br_gn]
	add	eax,[g_br_gn+4]
	add	eax,[g_br_gn+8]
	add	eax,[g_br_gn+12]
	add	eax,[g_br_gn+16]
	xor	r10d,r10d			; all go: no
	cmp	eax,BR_CTXMIN
	jb	.all
	cmp	r9d,BR_DISTMAX
	jbe	@f
.all:
	mov	r10d,1
@@:
	mov	r8d,1				; the group
.merge:
	cmp	r8d,BR_NGRP
	jae	.merged
	mov	eax,[g_br_gn+r8*4]
	test	eax,eax
	jz	.m_next
	test	r10d,r10d
	jnz	.go
	cmp	eax,BR_GRPMIN			; few literals, or few for its symbols: its
	jb	.go				; tree would cost more than it saves
	mov	edx,[g_br_gd+r8*4]
	lea	edx,[rdx*2+rdx]
	cmp	eax,edx
	jae	.m_next
.go:
	add	[g_br_gn],eax			; its counts into group 0's
	mov	dword [g_br_gn+r8*4],0
	mov	esi,r8d
	shl	esi,10
	xor	ecx,ecx
@@:
	vmovdqu	ymm0,yword [g_br_hl+rsi+rcx*4]
	vpaddd	ymm0,ymm0,yword [g_br_hl+rcx*4]
	vmovdqu	yword [g_br_hl+rcx*4],ymm0
	add	ecx,8
	cmp	ecx,256
	jb	@b
	vzeroupper
.m_next:
	inc	r8d
	jmp	.merge
.merged:
	; the trees, in group order (a meta-block has one even with no literal at
	; all: group 0's, of a symbol never used)
	mov	eax,[g_br_gn]
	or	eax,[g_br_gn+4]
	or	eax,[g_br_gn+8]
	or	eax,[g_br_gn+12]
	or	eax,[g_br_gn+16]
	jnz	@f
	mov	dword [g_br_gn],1
	inc	dword [g_br_hl]
@@:
	xor	ecx,ecx				; trees so far
	xor	r8d,r8d
.tree:
	xor	eax,eax
	cmp	dword [g_br_gn+r8*4],0
	je	@f
	mov	eax,ecx
	inc	ecx
@@:
	mov	[g_br_gtree+r8],al
	shl	eax,10
	mov	[g_br_gofs+r8*4],eax
	inc	r8d
	cmp	r8d,BR_NGRP
	jb	.tree
	mov	[g_br_ntree],ecx
	; the context map: each class's group's tree, four contexts each (the
	; class of the byte before, by the one before it); a class whose group has
	; no literals takes the tree before it (a run, cheaper to say)
	xor	ecx,ecx				; the class
	xor	edx,edx				; the tree before
.class:
	movzx	eax,byte [br_cgrp+rcx]
	cmp	dword [g_br_gn+rax*4],0
	je	@f
	movzx	edx,byte [g_br_gtree+rax]
@@:
	imul	eax,edx,0x01010101
	mov	dword [g_br_cm+rcx*4],eax
	inc	ecx
	cmp	ecx,16
	jb	.class
	ret

; r10, r11d, rbp: NTREESL (g_br_ntree) as RFC 7932 9.2's variable-length number,
; and with two trees or more the literal context map (7.3): move-to-front, runs of
; zeros, its own prefix code. rax-rdx, rsi, rdi, r8, r9, r13, r14 go.
br_cmap:
	mov	eax,[g_br_ntree]
	dec	eax
	jnz	@f
	xor	eax,eax				; one tree
	mov	ecx,1
	jmp	z_put
@@:
	mov	r8d,eax				; NTREESL - 1: 1, 3 bits of its log2, the rest
	bsr	r9d,eax
	mov	eax,r9d
	shl	eax,1
	or	eax,1
	mov	ecx,4
	call	z_put
	test	r9d,r9d
	jz	@f
	mov	eax,r8d
	btr	eax,r9d
	mov	ecx,r9d
	call	z_put
@@:
	; move-to-front, in place
	mov	qword [g_br_mtf],0
	mov	dword [g_br_mtf],0x03020100
	mov	byte [g_br_mtf+4],4
	xor	ecx,ecx
.mtf:
	movzx	eax,byte [g_br_cm+rcx]
	xor	edx,edx
@@:
	cmp	[g_br_mtf+rdx],al
	je	@f
	inc	edx
	jmp	@b
@@:
	mov	[g_br_cm+rcx],dl		; its place in the list
	test	edx,edx
	jz	.mtf_next
@@:
	mov	sil,[g_br_mtf+rdx-1]		; to the front
	mov	[g_br_mtf+rdx],sil
	dec	edx
	jnz	@b
	mov	[g_br_mtf],al
.mtf_next:
	inc	ecx
	cmp	ecx,64
	jb	.mtf
	; the longest run of zeros: RLEMAX
	xor	ecx,ecx
	xor	edx,edx				; this run
	xor	r8d,r8d				; the longest
.run:
	cmp	byte [g_br_cm+rcx],0
	jne	@f
	inc	edx
	cmp	edx,r8d
	jbe	.run_next
	mov	r8d,edx
	jmp	.run_next
@@:
	xor	edx,edx
.run_next:
	inc	ecx
	cmp	ecx,64
	jb	.run
	xor	r14d,r14d			; RLEMAX
	cmp	r8d,2
	jb	@f
	bsr	r14d,r8d
@@:
	; the symbols: a run of zeros as RLEMAX codes (code k: 2^k .. 2^(k+1)-1 of
	; them, k extra bits), a single zero as 0, a tree n as n + RLEMAX
	lea	rdi,[g_br_cmh]
	mov	ecx,24
	xor	eax,eax
	rep	stosd
	mov	dword [g_br_ncms],0
	xor	ecx,ecx
.sym:
	cmp	ecx,64
	jae	.syms
	movzx	eax,byte [g_br_cm+rcx]
	test	eax,eax
	jz	.zeros
	add	eax,r14d
	xor	edx,edx
	call	.emit
	inc	ecx
	jmp	.sym
.zeros:
	mov	r9d,ecx				; how many
@@:
	inc	r9d
	cmp	r9d,64
	jae	@f
	cmp	byte [g_br_cm+r9],0
	je	@b
@@:
	sub	r9d,ecx
	add	ecx,r9d
.zrun:
	test	r9d,r9d
	jz	.sym
	cmp	r9d,2
	jb	.zone
	test	r14d,r14d
	jz	.zone
	bsr	eax,r9d
	cmp	eax,r14d
	jbe	@f
	mov	eax,r14d
@@:
	mov	edx,2				; the most code k says: 2^(k+1) - 1
	push	rcx
	mov	ecx,eax
	shl	edx,cl
	pop	rcx
	dec	edx
	cmp	r9d,edx
	jbe	@f
	sub	r9d,edx				; (a longer run: code k, all of it, and again)
	mov	edx,1
	push	rcx
	mov	ecx,eax
	shl	edx,cl
	pop	rcx
	dec	edx
	call	.emit
	jmp	.zrun
@@:
	mov	edx,1
	push	rcx
	mov	ecx,eax
	shl	edx,cl
	pop	rcx
	neg	edx
	add	edx,r9d				; the extra: the run past 2^k
	xor	r9d,r9d
	call	.emit
	jmp	.zrun
.zone:
	xor	eax,eax
	xor	edx,edx
	call	.emit
	dec	r9d
	jmp	.zrun
.syms:
	mov	[g_br_rlemax],r14d		; (z_put takes r14)
	; RLEMAX: 0, or 1 and 4 bits of RLEMAX - 1
	xor	eax,eax
	mov	ecx,1
	test	r14d,r14d
	jz	@f
	lea	eax,[r14*2-1]
	mov	ecx,5
@@:
	call	z_put
	; its prefix code, over NTREESL + RLEMAX symbols
	mov	ecx,[g_br_ntree]
	add	ecx,[g_br_rlemax]
	lea	eax,[rcx-1]
	bsr	edx,eax
	inc	edx				; the bits a symbol takes in the simple form
	lea	rsi,[g_br_cmh]
	lea	rdi,[g_br_cmc]
	call	br_prefix
	xor	r13d,r13d
.put:
	cmp	r13d,[g_br_ncms]
	jae	.put_done
	movzx	edx,word [g_br_cms+r13*2]
	movzx	r8d,dl
	mov	eax,[g_br_cmc+r8*4]
	call	z_put_code
	test	r8d,r8d
	jz	.put_next
	cmp	r8d,[g_br_rlemax]
	ja	.put_next
	movzx	eax,dh				; a run's extra bits
	mov	ecx,r8d
	call	z_put
.put_next:
	inc	r13d
	jmp	.put
.put_done:
	mov	eax,1				; IMTF: the map is moved to front
	mov	ecx,1
	jmp	z_put
; eax = a symbol, edx = its extra: into the sequence, counted. Keeps all but rdx.
.emit:
	inc	dword [g_br_cmh+rax*4]
	shl	edx,8
	or	edx,eax
	push	rax
	mov	eax,[g_br_ncms]
	mov	[g_br_cms+rax*2],dx
	inc	dword [g_br_ncms]
	pop	rax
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

; eax = insert, edx = copy: eax = the insert-and-copy symbol, ecx = the insert's
; code, edx = the copy's. Keeps r8-r11.
br_cmdsym:
	; the insert's code (RFC 7932 5; as the reference encoder computes it): a
	; short one from the table
	cmp	eax,130
	jae	@f
	movzx	ecx,byte [br_icode+rax]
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
	cmp	edx,134
	jae	@f
	movzx	esi,byte [br_ccode+rdx]
	jmp	.sym
@@:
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
	push	rdx
	lea	rdi,[g_br_len]			; (the alphabet's: br_canon reads those)
	mov	ecx,r13d
	xor	eax,eax
	rep	stosb
	pop	rdx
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
	; the lengths as written: runs of zeros as 17s (into g_br_seq: symbol | extra
	; << 8, r8d of them); their histogram
	vpxor	xmm0,xmm0,xmm0
	vmovdqu	yword [g_br_clh],ymm0
	vmovdqu	yword [g_br_clh+32],ymm0
	mov	qword [g_br_clh+64],0
	mov	ecx,r13d			; the last one used: 32 lengths a step back
.last:
	lea	esi,[rcx-32]
	test	esi,esi
	jns	@f
	xor	esi,esi
@@:
	vpcmpeqb ymm1,ymm0,yword [g_br_len+rsi]
	vpmovmskb eax,ymm1
	not	eax
	mov	edx,ecx
	sub	edx,esi
	bzhi	eax,eax,edx
	test	eax,eax
	jnz	@f
	mov	ecx,esi
	jmp	.last
@@:
	lzcnt	eax,eax
	neg	eax
	lea	r9d,[rsi+rax+32]		; the end: past it
	xor	ecx,ecx
	xor	r8d,r8d
.seq:
	cmp	ecx,r9d
	jae	.seq_done
	movzx	eax,byte [g_br_len+rcx]
	test	eax,eax
	jz	.zeros
	inc	dword [g_br_clh+rax*4]
	mov	[g_br_seq+r8*2],ax
	inc	r8d
	inc	ecx
	jmp	.seq
.zeros:
	mov	esi,ecx				; how many: to the next not 0, 32 a step
@@:
	vpcmpeqb ymm1,ymm0,yword [g_br_len+rsi]
	vpmovmskb eax,ymm1
	not	eax
	test	eax,eax
	jnz	@f
	add	esi,32
	jmp	@b
@@:
	tzcnt	eax,eax
	add	esi,eax
	mov	edx,esi
	sub	edx,ecx				; the run
	mov	ecx,esi
	cmp	edx,11				; (eleven: a 0, then ten)
	jne	@f
	inc	dword [g_br_clh]
	mov	word [g_br_seq+r8*2],0
	inc	r8d
	dec	edx
@@:
	cmp	edx,3
	jae	.reps
	test	edx,edx				; one or two: 0s
	jz	.seq
	add	[g_br_clh],edx
	mov	word [g_br_seq+r8*2],0
	mov	word [g_br_seq+r8*2+2],0
	add	r8d,edx
	jmp	.seq
.reps:
	; 17s: the run - 3 in base 8 (RFC 7932 3.5: each next 17 multiplies), the
	; digits written from the last, then turned
	sub	edx,3
	mov	esi,r8d
@@:
	mov	eax,edx
	and	eax,7
	shl	eax,8
	or	eax,17
	mov	[g_br_seq+r8*2],ax
	inc	r8d
	inc	dword [g_br_clh+17*4]
	shr	edx,3
	jz	@f
	dec	edx
	jmp	@b
@@:
	lea	edi,[r8-1]
.turn:
	cmp	esi,edi
	jae	.seq
	mov	ax,[g_br_seq+rsi*2]
	mov	dx,[g_br_seq+rdi*2]
	mov	[g_br_seq+rsi*2],dx
	mov	[g_br_seq+rdi*2],ax
	inc	esi
	dec	edi
	jmp	.turn
.seq_done:
	vzeroupper
	mov	[g_br_nseq],r8d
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
	; HSKIP 0, then the code lengths' lengths in their order (as br_clval
	; and br_clbits say each), till the code is whole: gathered in rdx, r9d bits
	xor	edx,edx
	mov	r9d,2
	mov	edi,32				; the room left
	xor	r8d,r8d
.cl:
	cmp	r8d,18
	jae	.cl_done
	movzx	eax,byte [br_clorder+r8]
	movzx	esi,byte [g_br_cll+rax]
	movzx	eax,byte [br_clval+rsi]
	movzx	ecx,byte [br_clbits+rsi]
	shlx	rax,rax,r9
	or	rdx,rax
	add	r9d,ecx
	cmp	r9d,32				; (a whole word: out, the rest kept)
	jb	@f
	push	rax
	mov	ecx,r11d
	mov	r14d,edx
	shl	r14,cl
	or	r10,r14
	mov	[rbp],r10d
	add	rbp,4
	shr	r10,32
	shr	rdx,32
	sub	r9d,32
	pop	rax
@@:
	inc	r8d
	test	esi,esi
	jz	.cl
	mov	eax,32
	mov	ecx,esi
	shr	eax,cl
	sub	edi,eax
	jg	.cl
.cl_done:
	mov	r14,rdx
	mov	eax,r9d
@@:
	mov	ecx,r11d
	shl	r14,cl
	or	r10,r14
	add	r11d,eax
	cmp	r11d,32
	jb	@f
	mov	[rbp],r10d
	add	rbp,4
	shr	r10,32
	sub	r11d,32
@@:
	xor	r8d,r8d
.put:
	cmp	r8d,[g_br_nseq]
	jae	.lengths
	movzx	edx,word [g_br_seq+r8*2]
	movzx	eax,dl
	mov	eax,[g_br_clc+rax*4]		; its code | bits << 16, and a 17's three
	movzx	r14d,ax				; extra bits after it: one put
	shr	eax,16
	cmp	dl,17
	jne	@f
	movzx	esi,dh
	shlx	esi,esi,eax
	or	r14d,esi
	add	eax,3
@@:
	mov	ecx,r11d
	shl	r14,cl
	or	r10,r14
	add	r11d,eax
	cmp	r11d,32
	jb	@f
	mov	[rbp],r10d
	add	rbp,4
	shr	r10,32
	sub	r11d,32
@@:
	inc	r8d
	jmp	.put

; rsi = counts, ecx = how many symbols, edx = the longest a code may be, rdi = their
; lengths (bytes): Huffman, limited (one symbol: length 1). eax = symbols used.
; Keeps rbx, rbp, r10-r15.
br_huff:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12,rsi
	mov	r13d,ecx
	mov	ebp,edx
	mov	r15,rdi
	; their lengths: none yet
	vpxor	xmm7,xmm7,xmm7
	xor	eax,eax
@@:
	cmp	ecx,32
	jb	@f
	vmovdqu	yword [rdi],ymm7
	add	rdi,32
	sub	ecx,32
	jmp	@b
@@:
	cmp	ecx,8
	jb	@f
	mov	[rdi],rax
	add	rdi,8
	sub	ecx,8
	jmp	@b
@@:
	test	ecx,ecx
	jz	@f
	mov	[rdi],al
	inc	rdi
	dec	ecx
	jmp	@b
@@:
	; the used ones, in the symbols' order: count << 10 | symbol (a count is a
	; piece's at most: 2^22 leaves room), eight counts looked at a step
	xor	r9d,r9d				; m
	xor	r8d,r8d				; the step's first symbol
	xor	ebx,ebx				; every count or'd: how wide they are
.collect:
	cmp	r8d,r13d
	jae	.collected
	vpcmpeqd ymm0,ymm7,yword [r12+r8*4]
	vmovmskps eax,ymm0
	not	eax
	movzx	eax,al
	mov	ecx,r13d
	sub	ecx,r8d
	cmp	ecx,8
	jae	.bits
	mov	edx,1				; (past the last symbol: not counts)
	shl	edx,cl
	dec	edx
	and	eax,edx
.bits:
	test	eax,eax
	jz	.c_next
	tzcnt	ecx,eax
	blsr	eax,eax
	add	ecx,r8d
	mov	edx,[r12+rcx*4]
	or	ebx,edx
	shl	edx,10
	or	edx,ecx
	mov	[g_bh_k+r9*4],edx
	inc	r9d
	jmp	.bits
.c_next:
	add	r8d,8
	jmp	.collect
.collected:
	vzeroupper
	; sorted by count, then symbol (they came in its order: a stable sort by
	; count): first by the count's highest bit (32 buckets, in place through
	; g_bh_t), which leaves only what a bucket holds out of order, then by
	; insertion
	cmp	r9d,8
	jbe	.ins0
	vpxor	xmm0,xmm0,xmm0
	vmovdqu	yword [g_bh_h],ymm0
	vmovdqu	yword [g_bh_h+32],ymm0
	vmovdqu	yword [g_bh_h+64],ymm0
	vmovdqu	yword [g_bh_h+96],ymm0
	vzeroupper
	xor	ecx,ecx
@@:
	mov	eax,[g_bh_k+rcx*4]
	shr	eax,10
	bsr	eax,eax
	inc	dword [g_bh_h+rax*4]
	inc	ecx
	cmp	ecx,r9d
	jb	@b
	xor	ecx,ecx				; each bucket's first place
	xor	edx,edx
@@:
	mov	eax,[g_bh_h+rcx*4]
	mov	[g_bh_h+rcx*4],edx
	add	edx,eax
	inc	ecx
	cmp	ecx,32
	jb	@b
	xor	ecx,ecx
@@:
	mov	esi,[g_bh_k+rcx*4]
	mov	eax,esi
	shr	eax,10
	bsr	eax,eax
	mov	edx,[g_bh_h+rax*4]
	inc	dword [g_bh_h+rax*4]
	mov	[g_bh_t+rdx*4],esi
	inc	ecx
	cmp	ecx,r9d
	jb	@b
	lea	rsi,[g_bh_t]
	lea	rdi,[g_bh_k]
	mov	ecx,r9d
	rep	movsd
.ins0:
	mov	ecx,1
.ins:
	cmp	ecx,r9d
	jae	.apart
	mov	eax,[g_bh_k+rcx*4]
	mov	edx,ecx
@@:
	test	edx,edx
	jz	@f
	mov	esi,[g_bh_k+rdx*4-4]
	cmp	esi,eax
	jbe	@f
	mov	[g_bh_k+rdx*4],esi
	dec	edx
	jmp	@b
@@:
	mov	[g_bh_k+rdx*4],eax
	inc	ecx
	jmp	.ins
.apart:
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
	; the leaves at each depth, counted as phase 3 finds them (none longer than
	; 32 here: deeper ones counted at 32)
	vpxor	xmm0,xmm0,xmm0
	vmovdqu	yword [g_bh_nc],ymm0
	vmovdqu	yword [g_bh_nc+32],ymm0
	vmovdqu	yword [g_bh_nc+64],ymm0
	vmovdqu	yword [g_bh_nc+96],ymm0
	vzeroupper
	mov	qword [g_bh_nc+128],0
	mov	esi,1				; available
	xor	edi,edi				; used
	xor	ecx,ecx				; depth
	lea	ebx,[r9-2]			; root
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
	mov	eax,esi				; the leaves here: what is available, past
	sub	eax,edi				; what the nodes use
	jbe	.mk3c
	mov	edx,ecx
	cmp	edx,32
	jbe	@f
	mov	edx,32
@@:
	add	[g_bh_nc+rdx*4],eax
.mk3c:
	lea	esi,[rdi*2]
	inc	ecx
	xor	edi,edi
	jmp	.mk3
.mk3_done:
	; none longer than allowed (the deepest is ecx - 1): the longer ones at the
	; longest, then the total back to a whole by lengthening shorter ones
	dec	ecx
	cmp	ecx,ebp
	jbe	.fixed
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
	lea	esi,[rbp-1]			; (max - length)
@@:
	mov	eax,[g_bh_nc+rcx*4]
	shlx	eax,eax,esi
	add	edx,eax
	dec	esi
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
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

; rsi = code lengths (bytes), ecx = how many, rdi = the table: canonical codes,
; reversed, | length << 16 (0: none, or no bits). Thirty-two lengths looked at a
; step, only the ones not 0 taken. Keeps rbx, rbp, r8-r15.
br_canon:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r12,rsi
	mov	r13d,ecx
	mov	rbx,rdi
	; the table: 0 each (eight a store, then one by one)
	vpxor	xmm0,xmm0,xmm0
	mov	rdi,rbx
	mov	ecx,r13d
@@:
	cmp	ecx,8
	jb	@f
	vmovdqu	yword [rdi],ymm0
	add	rdi,32
	sub	ecx,8
	jmp	@b
@@:
	test	ecx,ecx
	jz	@f
	mov	dword [rdi],0
	add	rdi,4
	dec	ecx
	jmp	@b
@@:
	vmovdqu	yword [g_bh_nc],ymm0		; how many of each length
	vmovdqu	yword [g_bh_nc+32],ymm0
	; counted
	xor	r14d,r14d
.count:
	cmp	r14d,r13d
	jae	.counted
	vpcmpeqb ymm1,ymm0,yword [r12+r14]
	vpmovmskb eax,ymm1
	not	eax
	call	.tail
@@:
	test	eax,eax
	jz	@f
	tzcnt	ecx,eax
	blsr	eax,eax
	add	ecx,r14d
	movzx	ecx,byte [r12+rcx]
	inc	dword [g_bh_nc+rcx*4]
	jmp	@b
@@:
	add	r14d,32
	jmp	.count
.counted:
	mov	dword [g_bh_nc],0
	xor	eax,eax				; the first code of each length
	mov	ecx,1
@@:
	add	eax,[g_bh_nc+rcx*4-4]
	add	eax,eax
	mov	[g_bc_next+rcx*4],eax
	inc	ecx
	cmp	ecx,16
	jb	@b
	; each, in the symbols' order: its code, reversed (z_rev8 a byte)
	xor	r14d,r14d
.sym:
	cmp	r14d,r13d
	jae	.out
	vpxor	xmm0,xmm0,xmm0
	vpcmpeqb ymm1,ymm0,yword [r12+r14]
	vpmovmskb eax,ymm1
	not	eax
	call	.tail
.one:
	test	eax,eax
	jz	.next
	tzcnt	ecx,eax
	blsr	eax,eax
	add	ecx,r14d			; the symbol
	movzx	esi,byte [r12+rcx]		; its length
	mov	edi,[g_bc_next+rsi*4]
	inc	dword [g_bc_next+rsi*4]
	movzx	edx,dil
	movzx	edx,byte [z_rev8+rdx]
	shl	edx,8
	shr	edi,8
	movzx	edi,byte [z_rev8+rdi]
	or	edx,edi
	push	rcx
	mov	ecx,16
	sub	ecx,esi
	shr	edx,cl
	pop	rcx
	shl	esi,16
	or	edx,esi
	mov	[rbx+rcx*4],edx
	jmp	.one
.next:
	add	r14d,32
	jmp	.sym
.out:
	vzeroupper
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret
; eax = a step's mask: only the symbols before the last (r13d). ecx goes.
.tail:
	mov	ecx,r13d
	sub	ecx,r14d
	cmp	ecx,32
	jae	@f
	bzhi	eax,eax,ecx
@@:
	ret

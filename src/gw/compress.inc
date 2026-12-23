; `compress gzip min=1KiB` on a listener or a route (`compress off` undoes it there):
; gzip as the answer goes out, in pieces, its length unknown until it ends; a
; whole body here at once (a module's answer, a short one from a backend) goes
; compressed with its Content-Length instead (proxy.inc .zip_whole).
;
; DEFLATE (RFC 1951), a block a piece: LZ77 over a 32 KiB window, a single
; candidate for each place from a hash of three bytes (it costs little), each block
; in Huffman codes made for it or in the fixed ones, whichever is shorter: about
; what gzip -1 gets. What it reads goes through the window, so a match reaches back
; across pieces. The CRC-32 by carry-less products, 64 bytes a step.
;
; Only 200s of text the client said it takes; not what is encoded already, nor
; `Cache-Control: no-transform`, nor a HEAD, nor HTTP/1.0, which has no chunks. With
; no context free the answer simply goes as it is. The cache keeps what the backend
; sent: each client gets what it takes.
;
; A context is big, so there are Z_N per worker, reserved only when used. An answer
; holds one from its head to its end.
;
; With memo=on, a whole body (a module's answer, a short one from a backend) is
; compressed once: ZM_N slots per worker keep the body and what went out for it,
; chunk lines and all, and the same bytes in the same encoding get them again,
; compared byte for byte first (a hash only picks the two slots it may be in).

SF_ZIP		:= 67108864			; S_FLAGS: it goes out compressed

Z_N		:= 64
Z_WINCAP	:= 1 shl 17
Z_HBITS		:= 14
Z_INSERT_MAX	:= 4				; zip_block: a match this long or less puts its places in the hash
Z_LAZY		:= 32				; a match shorter looks a byte later for a longer one
Z_NEXT		:= 0				; d: free list
Z_POS		:= 4				; d: in the window: what comes next
Z_END		:= 8				; d: what is there
Z_ABS		:= 12				; d: Z_POS counted from the start of it all
Z_NBITS		:= 16				; d
Z_CRC		:= 20				; d
Z_ISIZE		:= 24				; d
Z_DONE		:= 28				; d
Z_BITS		:= 32				; q
Z_HEAD		:= 40				; d: its gzip header went out
Z_HASH		:= 64				; d each: the place + 1
Z_WIN		:= Z_HASH + (4 shl Z_HBITS) + 32	; (32 bytes between: zeros, the byte before the
						; first a literal's context reads)
Z_OUT		:= Z_WIN + Z_WINCAP
Z_OUTCAP	:= 32768
Z_SIZE		:= Z_OUT + Z_OUTCAP
assert (H_UP_CAP * 9 / 8) + 256 <= Z_OUTCAP
assert 32768 + H_UP_CAP < Z_WINCAP
Z_FRAME		:= 16				; the room before OUT's bytes for a chunk's line

ZM_N		:= 64				; memo slots, after the contexts (two ways)
ZM_SIZE		:= 32768
ZM_KIND		:= 0				; d: the encoding + 1, 0 empty
ZM_BLEN		:= 4				; d: the body's length
ZM_OLEN		:= 8				; d: what went out's
ZM_BODY		:= 16
ZM_BODYCAP	:= 24576
ZM_OUT		:= ZM_BODY + ZM_BODYCAP
ZM_OUTCAP	:= ZM_SIZE - ZM_OUT
ZM_MIN		:= 64				; shorter bodies are not kept
ZENC_MEMO	:= 1 shl 31			; RA_ZENC: memo=on

bss
	align 8
	g_z_base	dq ?
	g_z_free	dd ?
	g_z_hw		dd ?		; contexts ever taken: [0, hw) (the rest untouched)
	g_zh		dd ?			; the head being written is of such an answer
	g_plan_zip	dd ?
	g_zm_kind	dd ?			; zmemo_find to zmemo_put: the encoding + 1
	g_z_tables	dd ?
	g_z_lit		rd 288			; code | bits << 16, as the writer wants them
	g_z_dist	rb 32
	g_z_lcode	rw 259			; a length's symbol, its extra bits in the top byte
	g_z_crc		rd 256 * 8		; CRC-32 by slicing-by-8: T0 (bytewise) .. T7
	g_z_lput	rd 259			; a length's code and extra bits: bits | count << 16
	g_z_dsym	rb 512			; a distance's symbol: [d - 1], past 256 [256 + (d - 1) >> 7]
end bss

rodata
	z_lbase		dw 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258
	z_lext		db 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
	z_dbase		dw 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
	z_dext		db 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
	z_head		db 0x1F,0x8B,8,0,0,0,0,0,0,0xFF
end rodata

; edi = a code, esi = how many bits (1 to 16): eax = it reversed (each byte
; through z_rev8, then the two swapped and shifted down). Keeps all but rax.
z_rev:
	push	rcx
	push	rdx
	mov	eax,edi
	movzx	edx,al
	movzx	edx,byte [z_rev8+rdx]
	shl	edx,8
	movzx	eax,ah
	movzx	eax,byte [z_rev8+rax]
	or	eax,edx
	mov	ecx,16
	sub	ecx,esi
	shr	eax,cl
	pop	rdx
	pop	rcx
	ret

rodata
	z_rev8:
	repeat 256, i:0
		db ((i and 1) shl 7) or ((i and 2) shl 5) or ((i and 4) shl 3) or ((i and 8) shl 1) \
		   or ((i and 16) shr 1) or ((i and 32) shr 3) or ((i and 64) shr 5) or ((i and 128) shr 7)
	end repeat
end rodata

; a worker, at its start
zip_init:
	cmp	dword [g_plan_zip],0
	je	.none
	push	rbx
	push	r12
	xor	edi,edi
	mov	esi,Z_N * Z_SIZE + ZM_N * ZM_SIZE
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	test	rax,rax
	js	.out
	mov	[g_z_base],rax
	mov	rdi,rax				; (64 contexts of 224 KiB touched a byte
	mov	esi,Z_N * Z_SIZE + ZM_N * ZM_SIZE	; each at the start took 2 MiB pages:
	mov	edx,MADV_NOHUGEPAGE		; 14 MiB a worker that never compressed)
	mov	eax,SYS_madvise
	syscall
	mov	dword [g_z_free],NIL		; none given back yet; fresh ones from
	mov	dword [g_z_hw],0		; g_z_hw, touched only when taken
	call	zip_tables
	call	zs_tables
.out:
	pop	r12
	pop	rbx
.none:
	ret

; the fixed codes and the CRC's table, once (compress, and TLS's certificates)
zip_tables:
	cmp	dword [g_z_tables],0
	jne	.done
	mov	dword [g_z_tables],1
	push	rbx
	push	r12
	; the literal and length codes
	xor	ebx,ebx
.lit:
	cmp	ebx,288
	jae	.dist
	cmp	ebx,144
	jae	@f
	lea	edi,[rbx+0x30]
	mov	esi,8
	jmp	.code
@@:
	cmp	ebx,256
	jae	@f
	lea	edi,[rbx+0x190-144]
	mov	esi,9
	jmp	.code
@@:
	cmp	ebx,280
	jae	@f
	lea	edi,[rbx-256]
	mov	esi,7
	jmp	.code
@@:
	lea	edi,[rbx+0xC0-280]
	mov	esi,8
.code:
	mov	r12d,esi
	call	z_rev
	shl	r12d,16
	or	eax,r12d
	mov	[g_z_lit+rbx*4],eax
	inc	ebx
	jmp	.lit
.dist:
	xor	ebx,ebx
@@:
	mov	edi,ebx
	mov	esi,5
	call	z_rev
	mov	[g_z_dist+rbx],al
	cmp	ebx,30
	jae	.dnext
	or	eax,5 shl 16			; (as z_put_code wants it)
	mov	[g_zf_dist+rbx*4],eax
.dnext:
	inc	ebx
	cmp	ebx,32
	jb	@b
	; a length's symbol
	xor	ebx,ebx				; which symbol
	mov	ecx,3
.len:
	cmp	ecx,258
	ja	.crc
.sym:
	lea	eax,[rbx+1]
	cmp	eax,29
	jae	.this
	movzx	eax,word [z_lbase+rax*2]
	cmp	ecx,eax
	jb	.this
	inc	ebx
	jmp	.sym
.this:
	cmp	ecx,258
	jne	@f
	mov	ebx,28
@@:
	movzx	eax,byte [z_lext+rbx]
	shl	eax,8
	or	eax,ebx
	mov	[g_z_lcode+rcx*2],ax
	inc	ecx
	jmp	.len
.crc:
	xor	ecx,ecx
.c:
	mov	eax,ecx
	mov	edx,8
@@:
	shr	eax,1
	jnc	.even
	xor	eax,0xEDB88320
.even:
	dec	edx
	jnz	@b
	mov	[g_z_crc+rcx*4],eax
	inc	ecx
	cmp	ecx,256
	jb	.c
	; slicing-by-8: T(k)[i] = T(k-1)[i] >> 8 ^ T0[T(k-1)[i] & 255]
	mov	ecx,256
.c8:
	mov	eax,[g_z_crc+rcx*4-256*4]
	movzx	edx,al
	shr	eax,8
	xor	eax,[g_z_crc+rdx*4]
	mov	[g_z_crc+rcx*4],eax
	inc	ecx
	cmp	ecx,256 * 8
	jb	.c8
	; a length's code with its extra bits, put at once
	mov	ecx,3
.lp:
	movzx	eax,word [g_z_lcode+rcx*2]
	movzx	ebx,al				; symbol
	mov	r12d,eax
	shr	r12d,8				; extra bits
	mov	edx,[g_z_lit+257*4+rbx*4]
	mov	r8d,edx
	shr	r8d,16				; the code's bits
	and	edx,0xFFFF
	movzx	eax,word [z_lbase+rbx*2]
	mov	r9d,ecx
	sub	r9d,eax				; the extra value
	push	rcx
	mov	ecx,r8d
	shl	r9d,cl
	pop	rcx
	or	edx,r9d
	add	r8d,r12d
	shl	r8d,16
	or	edx,r8d
	mov	[g_z_lput+rcx*4],edx
	inc	ecx
	cmp	ecx,258
	jbe	.lp
	; a distance's symbol (as zlib's _dist_code)
	xor	ecx,ecx
.ds:
	lea	edx,[rcx+1]			; d: i + 1, then past 256 (i - 256) * 128 + 1
	cmp	ecx,256
	jb	@f
	lea	edx,[rcx-256]
	shl	edx,7
	inc	edx
@@:
	xor	ebx,ebx
.dscan:
	cmp	ebx,29
	jae	.dput
	movzx	eax,word [z_dbase+rbx*2+2]
	cmp	edx,eax
	jb	.dput
	inc	ebx
	jmp	.dscan
.dput:
	mov	[g_z_dsym+rcx],bl
	inc	ecx
	cmp	ecx,512
	jb	.ds
	pop	r12
	pop	rbx
.done:
	ret

; g_hm = the request, r15: whether this answer may be compressed, for when its head
; comes. rax, rcx, rdx, rsi, rdi, r8-r11 are free. Keeps rbx, r12-r15.
zip_request:
	cmp	dword [g_zip_any],0
	je	.none				; (HB_ZOK never set)
	mov	rax,[r15+H_BUF]
	mov	dword [rax+HB_ZOK],0
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.none
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	edx,[g_acts+rax+RA_ZMIN]
	test	edx,edx
	jz	.none
	test	dword [r15+H_FLAGS],HX_HTTP10 or HX_HEAD or HX_UPGRADE
	jnz	.none
	mov	r8d,[g_acts+rax+RA_ZENC]
	; the first the client takes, in the order written (its kind: HB_ZOK's top 2 bits)
.next:
	mov	r9d,r8d
	and	r9d,15
	jz	.none
	shr	r8d,4
	call	.takes
	jz	.next
	xor	eax,eax				; FE_GZ: 0 gzip
	cmp	r9d,FE_GZ
	je	@f
	mov	eax,r9d				; FE_BR 1 br, FE_ZST 2 zstd
@@:
	shl	eax,30
	or	edx,eax
	mov	rax,[r15+H_BUF]
	mov	[rax+HB_ZOK],edx
.none:
	ret
; r9d = FE_GZ, FE_BR or FE_ZST: NZ when the client takes it
.takes:
	push	rdx
	push	r8
	push	r9
	lea	rdi,[fs_precompressed.ae]
	mov	esi,15
	call	limit_find
	pop	r9
	pop	r8
	pop	rdx
	test	ecx,ecx
	jz	.no
	push	rdx
	push	r8
	mov	eax,r9d
	call	fs_accepts			; (keeps r9)
	pop	r8
	pop	rdx
	test	eax,eax
	ret
.no:
	xor	eax,eax
	ret

; g_hm = an answer's head, ebx, r15: g_zh, and a context, if it is to be compressed
zip_head:
	mov	dword [g_zh],0
	cmp	dword [g_zip_any],0
	je	.none
	mov	rax,[r15+H_BUF]
	mov	edx,[rax+HB_ZOK]
	test	edx,edx
	jz	.none
	mov	dword [rax+HB_ZOK],0
	mov	ecx,edx				; gzip, br or zstd
	shr	ecx,30
	mov	[g_z_kind],ecx
	and	edx,0x3FFFFFFF
	test	dword [r15+H_FLAGS],HX_MIRROR
	jnz	.none
	cmp	dword [g_hm+HM_STATUS],200
	jne	.none
	cmp	dword [g_z_free],NIL
	jne	@f
	cmp	dword [g_z_hw],Z_N
	jae	.none
@@:
	mov	eax,[r15+H_RBODY]
	cmp	eax,BK_NONE
	je	.none
	cmp	eax,BK_LENGTH
	jne	@f
	cmp	[r15+H_RREMAIN],rdx
	jb	.none
@@:
	; a type worth it
	lea	rdi,[.ct]
	mov	esi,12
	call	limit_find
	test	ecx,ecx
	jz	.none
	lea	r8,[.types]
.type:
	movzx	eax,byte [r8]
	test	eax,eax
	jz	.none
	cmp	ecx,eax
	jb	.other
	push	rsi
	push	rcx
	push	r8
	mov	rdi,rsi
	lea	rsi,[r8+1]
	mov	edx,eax
	call	mem_eq_nocase
	pop	r8
	pop	rcx
	pop	rsi
	test	eax,eax
	jnz	.typed
	movzx	eax,byte [r8]
.other:
	lea	r8,[r8+rax+1]
	jmp	.type
.typed:
	lea	rdi,[.ce]
	mov	esi,16
	call	limit_find
	test	ecx,ecx
	jnz	.none
	; every Cache-Control there is
	xor	r8d,r8d
.cc:
	cmp	r8d,[g_hm+HM_NHDR]
	jae	.yes
	imul	rdi,r8,HF_SIZE
	lea	rdi,[g_hm+HM_HDRS+rdi]
	inc	r8d
	push	r8
	push	rdi
	lea	rsi,[.n_cc]
	call	hf_is
	pop	rdi
	pop	r8
	jnz	.cc
	mov	rsi,[rdi+HF_VALUE]
	mov	ecx,[rdi+HF_VLEN]
.scan:
	cmp	ecx,12
	jb	.cc
	push	rsi
	push	rcx
	push	r8
	mov	rdi,rsi
	lea	rsi,[.nt]
	mov	edx,12
	call	mem_eq_nocase
	pop	r8
	pop	rcx
	pop	rsi
	test	eax,eax
	jnz	.none
	inc	rsi
	dec	ecx
	jmp	.scan
.yes:
	; a context
	mov	eax,[g_z_free]
	cmp	eax,NIL
	jne	.given
	mov	eax,[g_z_hw]			; a fresh one
	inc	dword [g_z_hw]
	mov	ecx,eax
	imul	rax,rax,Z_SIZE
	add	rax,[g_z_base]
	jmp	.taken
.given:
	mov	ecx,eax
	imul	rax,rax,Z_SIZE
	add	rax,[g_z_base]
	mov	edx,[rax+Z_NEXT]
	mov	[g_z_free],edx
.taken:
	mov	rdx,[r15+H_BUF]
	mov	[rdx+HB_ZC],ecx
	; (its hash has entries of who had it: they are checked against the bytes, and
	; only places in this window are looked at: Z_ABS starts past them)
	mov	dword [rax+Z_POS],0
	mov	dword [rax+Z_END],0
	mov	dword [rax+Z_NBITS],0		; (each piece a block of its own)
	mov	qword [rax+Z_BITS],0
	mov	dword [rax+Z_CRC],-1
	mov	dword [rax+Z_ISIZE],0
	mov	dword [rax+Z_DONE],0
	mov	dword [rax+Z_HEAD],0
	mov	ecx,[g_z_kind]
	mov	[rax+Z_KIND],ecx
	test	ecx,ecx
	jz	@f
	mov	dword [rax+Z_NBITS],0		; (br: nothing waits)
	mov	qword [rax+Z_BITS],0
@@:
	; the hash is not cleared (64 KiB an answer): Z_ABS goes on from the last
	; answer, so what that one left is farther back than this window starts
	; and is passed over; and a match is the window's own bytes compared,
	; so even a stale place cannot make a wrong one
	sess_ptr
	or	dword [rax+S_FLAGS],SF_ZIP
	mov	eax,[g_z_kind]
	inc	eax
	mov	[g_zh],eax			; 1 gzip, 2 br, 3 zstd
	call	h_chunkout
.none:
	ret
.ct	db 'content-type'
.ce	db 'content-encoding'
cstring .n_cc, 'cache-control',0
.nt	db 'no-transform'
.types	db 5,'text/'
	db 16,'application/json'
	db 22,'application/javascript'
	db 15,'application/xml'
	db 22,'application/xhtml+xml'
	db 13,'image/svg+xml'
	db 25,'application/manifest+json'
	db 19,'application/ld+json'
	db 0

; r8 = bytes, r9d = how many: rdi = what goes out, esi = how much, 0 nothing yet.
; ebx, r15. Keeps rbx, r12-r15.
zip_feed:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	mov	rax,[r15+H_BUF]
	mov	eax,[rax+HB_ZC]
	imul	rax,rax,Z_SIZE
	add	rax,[g_z_base]
	mov	r12,rax				; the context
	lea	rbp,[r12+Z_OUT+Z_FRAME]		; the cursor out
	cmp	dword [r12+Z_KIND],1
	je	br_feed				; (brotli.inc)
	cmp	dword [r12+Z_KIND],2
	je	zs_feed				; (zstd.inc)
	call	zip_gz_head
	test	r9d,r9d
	jz	.frame
	; crc, size
	add	[r12+Z_ISIZE],r9d
	mov	eax,[r12+Z_CRC]
	mov	rsi,r8
	mov	ecx,r9d
	call	z_crc32
	mov	[r12+Z_CRC],eax
	call	z_window
	call	zip_block
.frame:
	call	zip_frame
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

; eax = a CRC-32 so far (inverted), rsi/ecx = bytes: eax = it over them too. Eight
; bytes a step (slicing-by-8), the rest one at a time. rax-rdx, rsi, rdi go.
z_crc32:
	cmp	ecx,64
	jae	z_crc32_fold
.table:
	cmp	ecx,8
	jb	.tail
	push	rbx
.eight:
	xor	eax,[rsi]
	mov	ebx,[rsi+4]
	movzx	edx,al
	mov	edi,[g_z_crc+7*1024+rdx*4]
	movzx	edx,ah
	xor	edi,[g_z_crc+6*1024+rdx*4]
	shr	eax,16
	movzx	edx,al
	xor	edi,[g_z_crc+5*1024+rdx*4]
	movzx	edx,ah
	xor	edi,[g_z_crc+4*1024+rdx*4]
	movzx	edx,bl
	xor	edi,[g_z_crc+3*1024+rdx*4]
	movzx	edx,bh
	xor	edi,[g_z_crc+2*1024+rdx*4]
	shr	ebx,16
	movzx	edx,bl
	xor	edi,[g_z_crc+1*1024+rdx*4]
	movzx	edx,bh
	xor	edi,[g_z_crc+rdx*4]
	mov	eax,edi
	add	rsi,8
	sub	ecx,8
	cmp	ecx,8
	jae	.eight
	pop	rbx
.tail:
	test	ecx,ecx
	jz	.out
.one:
	movzx	edx,byte [rsi]
	xor	dl,al
	shr	eax,8
	xor	eax,[g_z_crc+rdx*4]
	inc	rsi
	dec	ecx
	jnz	.one
.out:
	ret

; r12 = context, r8/r9d = a piece: into the window, sliding it when it would not
; fit (Z_POS, Z_END follow). Keeps r8-r15.
z_window:
	mov	eax,[r12+Z_END]
	lea	ecx,[rax+r9]
	cmp	ecx,Z_WINCAP
	jbe	.fits
	lea	rsi,[r12+Z_WIN]
	mov	ecx,eax
	sub	ecx,32768
	lea	rsi,[rsi+rcx]
	lea	rdi,[r12+Z_WIN]
	mov	eax,32768
	sub	[r12+Z_POS],ecx
	mov	ecx,eax
	rep	movsb
	mov	dword [r12+Z_END],32768
	mov	eax,32768
.fits:
	lea	rdi,[r12+Z_WIN+rax]
	mov	rsi,r8
	mov	ecx,r9d
	rep	movsb
	add	[r12+Z_END],r9d
	ret

; rsi/ecx = bytes (H_UP_CAP at most), rdi = out: a zlib stream of them (RFC 1950:
; 78 01, DEFLATE in fixed codes, Adler-32), eax = its length. brotli.inc's
; one-shot context. CF when there is none.
zlib_oneshot:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	push	rsi
	push	rcx
	push	rdi
	call	zip_tables			; (it takes rdi)
	pop	rdi
	mov	rbp,rdi
	mov	r15,rdi				; (where it starts: zip_block keeps r15)
	mov	word [rbp],0x0178		; CMF, FLG (no dictionary, fastest)
	add	rbp,2
	call	br_one_context			; r12
	jc	.none
	mov	r9d,[rsp]
	mov	r8,[rsp+8]
	xor	eax,eax
	mov	[r12+Z_POS],eax
	mov	[r12+Z_END],eax
	mov	[r12+Z_ABS],eax
	mov	dword [r12+Z_NBITS],0
	mov	qword [r12+Z_BITS],0
	call	z_window
	call	zip_block
	call	zip_close
	; Adler-32, big-endian
	pop	rcx
	pop	rsi
	mov	r8d,1				; a
	xor	r9d,r9d				; b
	mov	r10d,65521
.adler:
	test	ecx,ecx
	jz	.adlered
	movzx	eax,byte [rsi]
	add	eax,r8d
	xor	edx,edx
	div	r10d
	mov	r8d,edx
	mov	eax,r9d
	add	eax,r8d
	xor	edx,edx
	div	r10d
	mov	r9d,edx
	inc	rsi
	dec	ecx
	jmp	.adler
.adlered:
	shl	r9d,16
	or	r9d,r8d
	bswap	r9d
	mov	[rbp],r9d
	add	rbp,4
	mov	rax,rbp
	sub	rax,r15
	jmp	.out
.none:
	add	rsp,16
	stc
	jmp	.ret
.out:
	clc
.ret:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

; r12 = context, rbp = out: an empty last block (the others are closed), to a whole byte,
; out
zip_close:
	mov	r10,[r12+Z_BITS]
	mov	r11d,[r12+Z_NBITS]
	mov	eax,3				; the last block, empty (fixed codes)
	mov	ecx,3
	call	z_put
	mov	eax,[g_z_lit+256*4]
	call	z_put_code
	; to a whole byte
	mov	ecx,r11d
	neg	ecx
	and	ecx,7
	xor	eax,eax
	test	ecx,ecx
	jz	@f
	call	z_put
@@:
	; (what is left is whole bytes)
.byte:
	test	r11d,r11d
	jz	.closed
	mov	[rbp],r10b
	inc	rbp
	shr	r10,8
	sub	r11d,8
	jmp	.byte
.closed:
	ret

; z_crc32 for 64 bytes and more: the whole 16-byte blocks folded four at a time
; with carry-less products, then to one, then Barrett's reduction to 32 bits (as
; Linux's crc32-pclmul, the bit-reflected polynomial); the rest by the table.
; Same registers, and xmm0-xmm8 go.
z_crc32_fold:
	mov	edx,ecx
	and	edx,15				; (the rest, for the table)
	and	ecx,not 15
	vmovd	xmm0,eax
	vmovdqu	xmm1,[rsi]
	vmovdqu	xmm2,[rsi+16]
	vmovdqu	xmm3,[rsi+32]
	vmovdqu	xmm4,[rsi+48]
	vpxor	xmm1,xmm1,xmm0
	add	rsi,64
	sub	ecx,64
	vmovdqu	xmm0,xword [zc_k1k2]
.four:
	cmp	ecx,64
	jb	.one
	vpclmulqdq xmm5,xmm1,xmm0,0x11
	vpclmulqdq xmm6,xmm2,xmm0,0x11
	vpclmulqdq xmm7,xmm3,xmm0,0x11
	vpclmulqdq xmm8,xmm4,xmm0,0x11
	vpclmulqdq xmm1,xmm1,xmm0,0x00
	vpclmulqdq xmm2,xmm2,xmm0,0x00
	vpclmulqdq xmm3,xmm3,xmm0,0x00
	vpclmulqdq xmm4,xmm4,xmm0,0x00
	vpxor	xmm1,xmm1,xmm5
	vpxor	xmm2,xmm2,xmm6
	vpxor	xmm3,xmm3,xmm7
	vpxor	xmm4,xmm4,xmm8
	vpxor	xmm1,xmm1,[rsi]
	vpxor	xmm2,xmm2,[rsi+16]
	vpxor	xmm3,xmm3,[rsi+32]
	vpxor	xmm4,xmm4,[rsi+48]
	add	rsi,64
	sub	ecx,64
	jmp	.four
.one:
	vmovdqu	xmm0,xword [zc_k3k4]
	vpclmulqdq xmm5,xmm1,xmm0,0x11
	vpclmulqdq xmm1,xmm1,xmm0,0x00
	vpxor	xmm1,xmm1,xmm5
	vpxor	xmm1,xmm1,xmm2
	vpclmulqdq xmm5,xmm1,xmm0,0x11
	vpclmulqdq xmm1,xmm1,xmm0,0x00
	vpxor	xmm1,xmm1,xmm5
	vpxor	xmm1,xmm1,xmm3
	vpclmulqdq xmm5,xmm1,xmm0,0x11
	vpclmulqdq xmm1,xmm1,xmm0,0x00
	vpxor	xmm1,xmm1,xmm5
	vpxor	xmm1,xmm1,xmm4
.sixteen:
	cmp	ecx,16
	jb	.to64
	vpclmulqdq xmm5,xmm1,xmm0,0x11
	vpclmulqdq xmm1,xmm1,xmm0,0x00
	vpxor	xmm1,xmm1,xmm5
	vpxor	xmm1,xmm1,[rsi]
	add	rsi,16
	sub	ecx,16
	jmp	.sixteen
.to64:
	vpclmulqdq xmm0,xmm0,xmm1,0x01		; k4 * the low half
	vpsrldq	xmm1,xmm1,8
	vpxor	xmm1,xmm1,xmm0
	vpsrldq	xmm2,xmm1,4			; to 32: k5 * the low 32 bits
	vmovdqu	xmm3,xword [zc_mask32]
	vpand	xmm1,xmm1,xmm3
	vmovdqu	xmm0,xword [zc_k5]
	vpclmulqdq xmm1,xmm1,xmm0,0x00
	vpxor	xmm1,xmm1,xmm2
	vmovdqu	xmm0,xword [zc_poly]		; Barrett: mu, then P
	vmovdqa	xmm2,xmm1
	vpand	xmm1,xmm1,xmm3
	vpclmulqdq xmm1,xmm1,xmm0,0x10
	vpand	xmm1,xmm1,xmm3
	vpclmulqdq xmm1,xmm1,xmm0,0x00
	vpxor	xmm1,xmm1,xmm2
	vpextrd	eax,xmm1,1
	mov	ecx,edx				; the rest
	jmp	z_crc32.table

rodata
	align 16
	zc_k1k2		dq 0x154442BD4, 0x1C6E41596
	zc_k3k4		dq 0x1751997D0, 0x0CCAA009E
	zc_k5		dq 0x163CD6124, 0
	zc_mask32	dq 0xFFFFFFFF, 0
	zc_poly		dq 0x1DB710641, 0x1F7011641
end rodata

; r12 = context, rbp = out, the window filled: Z_POS to Z_END as a block of its
; own, not the last. LZ77 first (a candidate a place, from a hash of three bytes),
; its copies kept as brotli.inc's commands (g_br_cmd: insert | copy << 16 |
; distance << 32; the literals stay in the window) and its symbols counted; then
; the block in whichever codes make it shorter, its own (dynamic Huffman, RFC
; 1951 3.2.7) or the fixed ones (zd_block). Z_BITS, Z_NBITS kept. rax-r11, r13,
; r14 and rbx are free.
zip_block:
	mov	ebx,[r12+Z_POS]
	mov	r13d,[r12+Z_END]
	cmp	ebx,r13d
	jae	.none
	mov	[g_zd_start],ebx
	lea	rdi,[g_zd_lf]			; (and g_zd_df, after it)
	mov	ecx,286 + 30
	xor	eax,eax
	rep	stosd
	xor	r10d,r10d			; the literals since the last copy
	xor	r11d,r11d			; the commands
.next:
	mov	eax,r13d
	sub	eax,ebx
	jbe	.fed
	cmp	eax,3
	jb	.literal
	; the hash of three bytes
	mov	eax,[r12+Z_WIN+rbx]
	and	eax,0xFFFFFF
	imul	eax,eax,0x9E3779B1
	shr	eax,32 - Z_HBITS
	mov	ecx,[r12+Z_HASH+rax*4]		; the place + 1 it was seen at
	mov	edx,[r12+Z_ABS]
	lea	edx,[rdx+1]
	mov	[r12+Z_HASH+rax*4],edx
	test	ecx,ecx
	jz	.literal
	sub	edx,ecx				; how far back
	jz	.literal
	cmp	edx,32768
	ja	.literal
	cmp	edx,ebx
	ja	.literal			; (not in the window)
	call	.measure
	cmp	ecx,3
	jb	.literal
	; lazily: a short one gives way to a longer one a byte later (that byte
	; a literal), as zlib's middle levels
	cmp	ecx,Z_LAZY
	jae	.take
	mov	eax,r13d
	sub	eax,ebx
	cmp	eax,4
	jb	.take
	push	rcx
	push	rdx
	mov	eax,[r12+Z_WIN+rbx+1]		; the next place's candidate (and it
	and	eax,0xFFFFFF			; goes in the hash, as it would)
	imul	eax,eax,0x9E3779B1
	shr	eax,32 - Z_HBITS
	mov	ecx,[r12+Z_HASH+rax*4]
	mov	edx,[r12+Z_ABS]
	add	edx,2
	mov	[r12+Z_HASH+rax*4],edx
	test	ecx,ecx
	jz	.keep
	sub	edx,ecx
	jz	.keep
	cmp	edx,32768
	ja	.keep
	lea	eax,[rbx+1]
	cmp	edx,eax
	ja	.keep
	inc	ebx
	call	.measure
	dec	ebx
	cmp	ecx,[rsp+8]
	jbe	.keep
	add	rsp,16				; the later one: this byte a literal
	movzx	eax,byte [r12+Z_WIN+rbx]
	inc	dword [g_zd_lf+rax*4]
	inc	r10d
	inc	ebx
	inc	dword [r12+Z_ABS]
	jmp	.take
.keep:
	pop	rdx
	pop	rcx
.take:
	mov	r9d,ecx				; the length, for after
	mov	eax,ecx				; the command
	shl	eax,16
	or	eax,r10d
	mov	dword [g_br_cmd+r11*8],eax
	mov	dword [g_br_cmd+r11*8+4],edx
	inc	r11d
	xor	r10d,r10d
	movzx	eax,byte [g_z_lcode+rcx*2]	; its symbols counted
	inc	dword [g_zd_lf+(257*4)+rax*4]
	lea	ecx,[rdx-1]
	cmp	ecx,256
	jb	@f
	shr	ecx,7
	add	ecx,256
@@:
	movzx	ecx,byte [g_z_dsym+rcx]
	inc	dword [g_zd_df+rcx*4]
	; the places it covers go in the hash, while there are three bytes, for
	; a short match only (as zlib's fastest levels: a long one's places are
	; most of the work and rarely what a later match needs)
	mov	ecx,r9d
	add	[r12+Z_ABS],ecx
	cmp	r9d,Z_INSERT_MAX
	jbe	@f
	add	ebx,r9d
	jmp	.next
@@:
	inc	ebx
	dec	r9d
	mov	edx,[r12+Z_ABS]
	sub	edx,r9d				; (the second place + 1)
.cover:
	test	r9d,r9d
	jz	.next
	mov	eax,r13d
	sub	eax,ebx
	cmp	eax,3
	jb	.skip
	mov	eax,[r12+Z_WIN+rbx]
	and	eax,0xFFFFFF
	imul	eax,eax,0x9E3779B1
	shr	eax,32 - Z_HBITS
	lea	ecx,[rdx+1]
	mov	[r12+Z_HASH+rax*4],ecx
.skip:
	inc	ebx
	inc	edx
	dec	r9d
	jmp	.cover
; ebx = the place, edx = how far back: ecx = how long they agree (258 at most,
; to the end). Eight bytes at a time, the first that differs found by bsf. rax,
; rsi, r8, r9, r14 go.
.measure:
	mov	eax,r13d
	sub	eax,ebx
	cmp	eax,258
	jbe	@f
	mov	eax,258
@@:
	mov	esi,ebx
	sub	esi,edx
	lea	r8,[r12+Z_WIN+rsi]
	lea	r9,[r12+Z_WIN+rbx]
	xor	ecx,ecx
.eight:
	lea	r14d,[rcx+8]
	cmp	r14d,eax
	ja	.ones
	mov	r14,[r8+rcx]
	xor	r14,[r9+rcx]
	jnz	.differ
	add	ecx,8
	jmp	.eight
.differ:
	bsf	r14,r14
	shr	r14d,3
	add	ecx,r14d
	ret
.ones:
	cmp	ecx,eax
	jae	.measured
	mov	r14b,[r8+rcx]
	cmp	r14b,[r9+rcx]
	jne	.measured
	inc	ecx
	jmp	.ones
.measured:
	ret
.literal:
	movzx	eax,byte [r12+Z_WIN+rbx]
	inc	dword [g_zd_lf+rax*4]
	inc	r10d
	inc	ebx
	inc	dword [r12+Z_ABS]
	jmp	.next
.fed:
	mov	[r12+Z_POS],ebx
	test	r10d,r10d			; the literals after the last copy
	jz	@f
	mov	dword [g_br_cmd+r11*8],r10d		; (copy 0)
	mov	dword [g_br_cmd+r11*8+4],0
	inc	r11d
@@:
	mov	[g_zd_ncmd],r11d
	mov	dword [g_zd_lf+256*4],1		; the end of the block
	jmp	zd_block
.none:
	ret

; zip_block's block: g_br_cmd (g_zd_ncmd of them) over the bytes from g_zd_start,
; g_zd_lf and g_zd_df their symbols' counts. r12 = context, rbp = out. Keeps r12,
; r15, rbp past what it wrote.
zd_block:
	; at least two distance codes (as zlib: a decoder may want a bit sent)
	xor	ecx,ecx
	xor	edx,edx
@@:
	cmp	dword [g_zd_df+rcx*4],0
	je	.dz
	inc	edx
.dz:
	inc	ecx
	cmp	ecx,30
	jb	@b
	cmp	edx,2
	jae	.codes
	cmp	dword [g_zd_df],0
	jne	@f
	mov	dword [g_zd_df],1
@@:
	cmp	dword [g_zd_df+4],0
	jne	.codes
	mov	dword [g_zd_df+4],1
.codes:
	lea	rsi,[g_zd_lf]
	mov	ecx,286
	mov	edx,15
	lea	rdi,[g_zd_ll]
	call	br_huff
	lea	rsi,[g_zd_df]
	mov	ecx,30
	mov	edx,15
	lea	rdi,[g_zd_dl]
	call	br_huff
	; how many of each are written: the last used
	mov	ecx,286
@@:
	cmp	byte [g_zd_ll+rcx-1],0
	jne	@f
	dec	ecx
	jmp	@b				; (the end of the block is used: 257 at least)
@@:
	mov	[g_zd_nlit],ecx
	mov	ecx,30
@@:
	cmp	ecx,1
	je	@f
	cmp	byte [g_zd_dl+rcx-1],0
	jne	@f
	dec	ecx
	jmp	@b
@@:
	mov	[g_zd_ndist],ecx
	; the lengths, one sequence, in runs: 16 repeats the last 3-6 times, 17
	; and 18 are 3-10 and 11-138 zeros
	lea	rdi,[g_zd_all]
	lea	rsi,[g_zd_ll]
	mov	ecx,[g_zd_nlit]
	rep	movsb
	lea	rsi,[g_zd_dl]
	mov	ecx,[g_zd_ndist]
	rep	movsb
	lea	rdi,[g_zd_cf]
	mov	ecx,19
	xor	eax,eax
	rep	stosd
	mov	dword [g_zd_nseq],0
	mov	r13d,[g_zd_nlit]
	add	r13d,[g_zd_ndist]		; how many
	xor	ecx,ecx
.run:
	cmp	ecx,r13d
	jae	.ran
	movzx	eax,byte [g_zd_all+rcx]
	mov	edx,ecx
@@:
	inc	edx
	cmp	edx,r13d
	jae	@f
	cmp	[g_zd_all+rdx],al
	je	@b
@@:
	sub	edx,ecx				; its run
	add	ecx,edx
	test	eax,eax
	jnz	.value
.zeros:
	cmp	edx,11
	jb	.zeros_short
	mov	r8d,edx
	cmp	r8d,138
	jbe	@f
	mov	r8d,138
@@:
	sub	edx,r8d
	sub	r8d,11
	mov	r9d,18
	call	.emit
	jmp	.zeros
.zeros_short:
	cmp	edx,3
	jb	.zeros_one
	lea	r8d,[rdx-3]
	mov	r9d,17
	call	.emit
	jmp	.run
.zeros_one:
	test	edx,edx
	jz	.run
	xor	r8d,r8d
	xor	r9d,r9d
	call	.emit
	dec	edx
	jmp	.zeros_one
.value:
	xor	r8d,r8d
	mov	r9d,eax
	call	.emit
	dec	edx
.again:
	cmp	edx,3
	jb	.value_one
	mov	r8d,edx
	cmp	r8d,6
	jbe	@f
	mov	r8d,6
@@:
	sub	edx,r8d
	sub	r8d,3
	mov	r9d,16
	call	.emit
	jmp	.again
.value_one:
	test	edx,edx
	jz	.run
	xor	r8d,r8d
	mov	r9d,eax
	call	.emit
	dec	edx
	jmp	.value_one
; r9d = a code length's symbol, r8d = its extra value. Keeps all but r8.
.emit:
	push	rax
	mov	eax,[g_zd_nseq]
	shl	r8d,8
	or	r8d,r9d
	mov	[g_zd_seq+rax*2],r8w
	inc	dword [g_zd_nseq]
	inc	dword [g_zd_cf+r9*4]
	pop	rax
	ret
.ran:
	lea	rsi,[g_zd_cf]
	mov	ecx,19
	mov	edx,7
	lea	rdi,[g_zd_cl]
	call	br_huff
	mov	ecx,19				; HCLEN: the last used, in their order
@@:
	cmp	ecx,4
	je	@f
	movzx	eax,byte [z_clorder+rcx-1]
	cmp	byte [g_zd_cl+rax],0
	jne	@f
	dec	ecx
	jmp	@b
@@:
	mov	[g_zd_ncl],ecx
	; what each way costs, in bits (the extra bits of copies are the same)
	lea	r13d,[rcx*2+rcx+17]		; dynamic: the header, its code lengths
	mov	ecx,[g_zd_nseq]
	xor	edx,edx
.c_seq:
	test	ecx,ecx
	jz	.c_sym
	movzx	eax,word [g_zd_seq+rdx*2]
	movzx	esi,al
	movzx	edi,byte [g_zd_cl+rsi]
	add	r13d,edi
	movzx	edi,byte [z_clxbits+rsi]
	add	r13d,edi
	inc	edx
	dec	ecx
	jmp	.c_seq
.c_sym:
	mov	r14d,3				; fixed: the header
	xor	ecx,ecx
.c_lit:
	mov	eax,[g_zd_lf+rcx*4]
	test	eax,eax
	jz	.c_lnext
	movzx	edx,byte [g_zd_ll+rcx]
	imul	edx,eax
	add	r13d,edx
	mov	edx,8				; fixed: 0-143 8 bits, 144-255 9, 256-279 7, 280-287 8
	cmp	ecx,144
	jb	@f
	mov	edx,9
	cmp	ecx,256
	jb	@f
	mov	edx,7
	cmp	ecx,280
	jb	@f
	mov	edx,8
@@:
	imul	edx,eax
	add	r14d,edx
.c_lnext:
	inc	ecx
	cmp	ecx,286
	jb	.c_lit
	xor	ecx,ecx
.c_dist:
	mov	eax,[g_zd_df+rcx*4]
	movzx	edx,byte [g_zd_dl+rcx]
	imul	edx,eax
	add	r13d,edx
	lea	edx,[rax*4+rax]
	add	r14d,edx
	inc	ecx
	cmp	ecx,30
	jb	.c_dist
	mov	r10,[r12+Z_BITS]
	mov	r11d,[r12+Z_NBITS]
	cmp	r13d,r14d
	jb	.dynamic
	mov	eax,2				; not the last; fixed codes
	mov	ecx,3
	call	z_put
	lea	rsi,[g_z_lit]
	lea	rdi,[g_zf_dist]
	jmp	.symbols
.dynamic:
	mov	eax,4				; not the last; its own codes
	mov	ecx,3
	call	z_put
	mov	eax,[g_zd_nlit]
	sub	eax,257
	mov	ecx,5
	call	z_put
	mov	eax,[g_zd_ndist]
	dec	eax
	mov	ecx,5
	call	z_put
	mov	eax,[g_zd_ncl]
	sub	eax,4
	mov	ecx,4
	call	z_put
	xor	ebx,ebx
@@:
	movzx	eax,byte [z_clorder+rbx]
	movzx	eax,byte [g_zd_cl+rax]
	mov	ecx,3
	call	z_put
	inc	ebx
	cmp	ebx,[g_zd_ncl]
	jb	@b
	lea	rsi,[g_zd_cl]
	mov	ecx,19
	lea	rdi,[g_zd_clc]
	call	br_canon
	xor	ebx,ebx
.w_seq:
	cmp	ebx,[g_zd_nseq]
	jae	.w_seqd
	movzx	edx,word [g_zd_seq+rbx*2]
	movzx	r8d,dl				; the symbol
	mov	eax,[g_zd_clc+r8*4]
	call	z_put_code
	movzx	ecx,byte [z_clxbits+r8]
	test	ecx,ecx
	jz	@f
	movzx	eax,dh				; its extra value
	call	z_put
@@:
	inc	ebx
	jmp	.w_seq
.w_seqd:
	lea	rsi,[g_zd_ll]
	mov	ecx,286
	lea	rdi,[g_zd_lit]
	call	br_canon
	lea	rsi,[g_zd_dl]
	mov	ecx,30
	lea	rdi,[g_zd_dist]
	call	br_canon
	lea	rsi,[g_zd_lit]
	lea	rdi,[g_zd_dist]
.symbols:
	; rsi = the literal and length codes, rdi = the distance codes. A length's
	; code and extra bits as one value (g_zd_lval, g_zd_lcnt bits), for this block
	mov	ecx,3
.lv:
	movzx	edx,word [g_z_lcode+rcx*2]	; symbol | extra bits << 8
	movzx	eax,dl
	movzx	r8d,word [z_lbase+rax*2]
	mov	eax,[rsi+(257*4)+rax*4]		; its code | length << 16
	mov	r9d,eax
	shr	r9d,16
	movzx	eax,ax
	mov	r13d,ecx
	sub	r13d,r8d			; the extra value
	push	rcx
	mov	ecx,r9d
	shl	r13d,cl
	pop	rcx
	or	eax,r13d
	mov	[g_zd_lval+rcx*4],eax
	movzx	edx,dh
	add	edx,r9d
	mov	[g_zd_lcnt+rcx],dl
	inc	ecx
	cmp	ecx,258
	jbe	.lv
	; the commands
	mov	ebx,[g_zd_start]
	xor	r8d,r8d
.cmd:
	cmp	r8d,[g_zd_ncmd]
	jae	.end
	mov	r13,[g_br_cmd+r8*8]
	inc	r8d
	movzx	edx,r13w			; its literals
.lit:
	test	edx,edx
	jz	.copy
	movzx	eax,byte [r12+Z_WIN+rbx]
	mov	eax,[rsi+rax*4]			; (z_put_code, inline)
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
	dec	edx
	jmp	.lit
.copy:
	mov	r9,r13
	shr	r9d,16				; its length
	jz	.cmd
	add	ebx,r9d
	mov	eax,[g_zd_lval+r9*4]		; its code and extra bits, at once
	mov	ecx,r11d
	shl	rax,cl
	or	r10,rax
	movzx	eax,byte [g_zd_lcnt+r9]
	add	r11d,eax
	cmp	r11d,32
	jb	@f
	mov	[rbp],r10d
	add	rbp,4
	shr	r10,32
	sub	r11d,32
@@:
	shr	r13,32				; its distance
	lea	ecx,[r13-1]
	cmp	ecx,256
	jb	@f
	shr	ecx,7
	add	ecx,256
@@:
	movzx	edx,byte [g_z_dsym+rcx]
	mov	eax,[rdi+rdx*4]			; code | length << 16
	movzx	r9d,word [z_dbase+rdx*2]
	sub	r13d,r9d			; the extra value
	mov	r9d,eax
	shr	r9d,16
	movzx	eax,ax
	mov	ecx,r9d
	shl	r13d,cl
	or	eax,r13d			; code, then extra bits
	movzx	edx,byte [z_dext+rdx]
	add	r9d,edx				; (28 bits at most)
	mov	ecx,r11d
	shl	rax,cl
	or	r10,rax
	add	r11d,r9d
	cmp	r11d,32
	jb	.cmd
	mov	[rbp],r10d
	add	rbp,4
	shr	r10,32
	sub	r11d,32
	jmp	.cmd
.end:
	mov	eax,[rsi+256*4]			; the end of the block
	call	z_put_code
	mov	[r12+Z_BITS],r10
	mov	[r12+Z_NBITS],r11d
	ret

rodata
	z_clorder	db 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
	z_clxbits	db 16 dup 0, 2,3,7
end rodata

bss
	align 4
	g_zd_lf		rd 286			; zip_block: the literal and length symbols' counts
	g_zd_df		rd 30			; (right after: cleared together) the distances'
	g_zd_cf		rd 19			; the code lengths' symbols' counts
	g_zd_lit	rd 286			; the codes, as z_put_code wants them
	g_zd_dist	rd 30
	g_zd_clc	rd 19
	g_zf_dist	rd 30			; the fixed distance codes, so
	g_zd_lval	rd 259			; a length's code and extra bits, this block's
	g_zd_lcnt	rb 260			; (how many bits)
	g_zd_seq	rw 320			; the code lengths as written: symbol | extra << 8
	g_zd_ll		rb 288			; code lengths
	g_zd_dl		rb 32
	g_zd_cl		rb 20
	g_zd_all	rb 320			; (the two, one after the other)
	g_zd_start	dd ?
	g_zd_ncmd	dd ?
	g_zd_nlit	dd ?
	g_zd_ndist	dd ?
	g_zd_ncl	dd ?
	g_zd_nseq	dd ?
end bss
assert BR_CMDS >= H_UP_CAP / 3 + 1

; eax = code | bits << 16: out. Keeps rcx-rdx, rsi, r8, r9.
z_put_code:
	push	rcx
	mov	ecx,eax
	shr	ecx,16
	and	eax,0xFFFF
	call	z_put
	pop	rcx
	ret

; eax = bits, ecx = how many (under 32): r10, r11d = what waits, rbp = out
z_put:
	mov	r14d,eax			; (zero upper half)
	mov	eax,ecx
	mov	ecx,r11d
	shl	r14,cl
	or	r10,r14
	add	r11d,eax
.flush:
	cmp	r11d,32
	jb	.out
	mov	[rbp],r10d
	add	rbp,4
	shr	r10,32
	sub	r11d,32
.out:
	ret

; rbp = what comes after what was written, from Z_OUT + Z_FRAME: rdi, esi to send
zip_frame:
	lea	rdi,[r12+Z_OUT+Z_FRAME]
	mov	rsi,rbp
	sub	rsi,rdi
	test	esi,esi
	jz	.out
	test	dword [r15+H_FLAGS],HX_CHUNKOUT
	jz	.out
	; its size, in hex, right before; CRLF after
	mov	word [rbp],0x0A0D
	add	rbp,2
	mov	eax,esi
	mov	word [rdi-2],0x0A0D
	sub	rdi,3
.hex:
	mov	ecx,eax
	and	ecx,15
	movzx	ecx,byte [fs_validators.digits+rcx]
	mov	[rdi],cl
	dec	rdi
	shr	eax,4
	jnz	.hex
	inc	rdi
	mov	rsi,rbp
	sub	rsi,rdi
.out:
	ret

; r12 = context, rbp = out: the gzip header, if it has not gone
zip_gz_head:
	cmp	dword [r12+Z_HEAD],0
	jne	.out
	mov	dword [r12+Z_HEAD],1
	mov	rax,qword [z_head]
	mov	[rbp],rax
	mov	ax,word [z_head+8]
	mov	[rbp+8],ax
	add	rbp,10
.out:
	ret

; ebx, r15: the end of the body: rdi, esi = what goes out, the last of it. Keeps
; rbx, r12-r15.
zip_finish:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	mov	rax,[r15+H_BUF]
	mov	eax,[rax+HB_ZC]
	imul	rax,rax,Z_SIZE
	add	rax,[g_z_base]
	mov	r12,rax
	mov	dword [r12+Z_DONE],1
	lea	rbp,[r12+Z_OUT+Z_FRAME]
	cmp	dword [r12+Z_KIND],0
	je	@f
	cmp	dword [r12+Z_KIND],2
	je	.zstd
	call	br_finish			; (brotli.inc: no trailer of its own)
	jmp	.framed
.zstd:
	call	zs_finish			; (zstd.inc: its last block)
	jmp	.framed
@@:
	call	zip_gz_head
	call	zip_close
.bytes:
	mov	eax,[r12+Z_CRC]
	not	eax
	mov	[rbp],eax
	mov	eax,[r12+Z_ISIZE]
	mov	[rbp+4],eax
	add	rbp,8
.framed:
	call	zip_frame
	test	dword [r15+H_FLAGS],HX_CHUNKOUT
	jz	.out
	lea	rax,[rdi+rsi]
	mov	dword [rax],0x0D0A0D30		; 0 CR LF CR
	mov	byte [rax+4],10			; LF
	add	esi,5
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

; rsi/ecx = a whole body about to be compressed, r15: rax = the memo slot that
; holds what went out for it (CF clear), or the one to keep it in (CF; 0 when it
; is not to be kept). Keeps rsi, rcx, rbx, r12-r15.
zmemo_find:
	mov	eax,[r15+H_ACT]			; the route's memo=on
	test	eax,eax
	jz	.none
	dec	eax
	imul	rax,rax,RA_SIZE
	test	dword [g_acts+rax+RA_ZENC],ZENC_MEMO
	jz	.none
	cmp	ecx,ZM_MIN
	jb	.none
	cmp	ecx,ZM_BODYCAP
	ja	.none
	mov	rax,[r15+H_BUF]
	mov	eax,[rax+HB_ZC]
	imul	rax,rax,Z_SIZE
	add	rax,[g_z_base]
	mov	edx,[rax+Z_KIND]
	inc	edx
	mov	[g_zm_kind],edx
	; the pair: the length, the encoding, 8 bytes from the middle and the last 8
	mov	eax,ecx
	shr	eax,1
	mov	r8,[rsi+rax]
	xor	r8,[rsi+rcx-8]
	mov	eax,ecx
	shl	eax,2
	or	eax,edx
	xor	r8,rax
	mov	rax,0x9E3779B97F4A7C15
	imul	r8,rax
	shr	r8,64-6
	and	r8d,not 1
	assert ZM_N = 64 & ZM_SIZE = 32768
	shl	r8,15
	add	r8,[g_z_base]
	add	r8,Z_N * Z_SIZE
	call	.way
	je	.hit
	add	r8,ZM_SIZE
	call	.way
	je	.hit
	; not there: an empty way, else the first
	cmp	dword [r8+ZM_KIND],0
	je	@f
	sub	r8,ZM_SIZE
@@:
	mov	rax,r8
	stc
	ret
.hit:
	mov	rax,r8
	clc
	ret
.none:
	xor	eax,eax
	stc
	ret
; r8 = a slot, edx = the encoding + 1, rsi/ecx = the body: ZF when it holds it
.way:
	cmp	[r8+ZM_KIND],edx
	jne	.out
	cmp	[r8+ZM_BLEN],ecx
	jne	.out
	; 32 bytes at a time, the last 32 overlapping (ecx >= ZM_MIN)
	xor	eax,eax
	lea	r9d,[rcx-32]
.cmp:
	vmovdqu	ymm14,[rsi+rax]
	vpcmpeqb ymm14,ymm14,[r8+ZM_BODY+rax]
	vpmovmskb r10d,ymm14
	cmp	r10d,-1
	jne	.out
	add	eax,32
	cmp	eax,r9d
	jb	.cmp
	vmovdqu	ymm14,[rsi+r9]
	vpcmpeqb ymm14,ymm14,[r8+ZM_BODY+r9]
	vpmovmskb r10d,ymm14
	cmp	r10d,-1
.out:
	ret

; rax = zmemo_find's slot (0: none), rsi/ecx = the body, rdi/edx = what went out
; for it: kept there. Keeps rbx, r12-r15.
zmemo_put:
	test	rax,rax
	jz	.out
	cmp	edx,ZM_OUTCAP
	ja	.out
	mov	r8,rax
	mov	dword [r8+ZM_KIND],0
	mov	[r8+ZM_BLEN],ecx
	mov	[r8+ZM_OLEN],edx
	push	rdi
	push	rdx
	lea	rdi,[r8+ZM_BODY]
	rep	movsb
	pop	rcx
	pop	rsi
	lea	rdi,[r8+ZM_OUT]
	rep	movsb
	mov	eax,[g_zm_kind]
	mov	[r8+ZM_KIND],eax
.out:
	ret

; the context goes back: ebx, r15
zip_done:
	push	rax
	sess_ptr
	and	dword [rax+S_FLAGS],not SF_ZIP
	pop	rax
	mov	rax,[r15+H_BUF]
	mov	ecx,[rax+HB_ZC]
	imul	rax,rcx,Z_SIZE
	add	rax,[g_z_base]
	mov	edx,[g_z_free]
	mov	[rax+Z_NEXT],edx
	mov	[g_z_free],ecx
	ret

; rbx = a route's node, r12 = it, r13 = the action: `compress`, its own or the
; listener's. Keeps rbx, r12, r13.
compile_compress:
	push	r14
	mov	r14,r12
.up:
	test	r14,r14
	jz	.out
	mov	rdi,r14
	mov	ecx,DIR_COMPRESS
	call	find_child
	test	rax,rax
	jnz	.found
	mov	r14,[r14+N_PARENT]
	jmp	.up
.found:
	mov	r14,rax
	mov	rax,[r14+N_ARGS]
	mov	rcx,[rax+A_VAL]
	cmp	dword [rax+A_VLEN],3
	jne	.gzip
	cmp	word [rcx],'of'
	je	.out
.gzip:
	; zstd, br, gzip: one or more, the order is the one preferred
	xor	edx,edx				; the list
	xor	r9d,r9d				; its shift
	xor	r10d,r10d			; those seen (1 shl FE_*)
	mov	r8d,[r14+N_ARGC]
	mov	rax,[r14+N_ARGS]
.word:
	cmp	dword [rax+A_KIND],ARG_KV
	je	.word_next			; (min=)
	mov	rcx,[rax+A_VAL]
	mov	r11d,FE_GZ
	cmp	dword [rax+A_VLEN],4
	jne	@f
	cmp	dword [rcx],'gzip'
	je	.coding
	mov	r11d,FE_ZST
	cmp	dword [rcx],'zstd'
	je	.coding
	jmp	plan_bad_compress
@@:
	cmp	dword [rax+A_VLEN],2
	jne	plan_bad_compress
	cmp	word [rcx],'br'
	jne	plan_bad_compress
	mov	r11d,FE_BR
.coding:
	bts	r10d,r11d
	jc	plan_bad_compress		; (twice)
	mov	ecx,r9d
	shl	r11d,cl
	or	edx,r11d
	add	r9d,4
.word_next:
	add	rax,A_SIZE
	dec	r8d
	jnz	.word
	test	edx,edx
	jz	plan_bad_compress
	push	rdx
	mov	rdi,r14
	lea	rsi,[.k_memo]
	call	node_option
	pop	rdx
	test	rax,rax
	jz	.memo_set
	mov	rcx,[rax+A_VAL]
	cmp	dword [rax+A_VLEN],2
	jne	@f
	cmp	word [rcx],'on'
	jne	plan_bad_compress
	or	edx,ZENC_MEMO
	jmp	.memo_set
@@:
	cmp	dword [rax+A_VLEN],3
	jne	plan_bad_compress
	cmp	word [rcx],'of'
	jne	plan_bad_compress
	cmp	byte [rcx+2],'f'
	jne	plan_bad_compress
.memo_set:
	mov	[r13+RA_ZENC],edx
.size:
	mov	dword [r13+RA_ZMIN],256
	mov	rdi,r14
	lea	rsi,[.k_min]
	call	node_option
	test	rax,rax
	jz	.on
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	call	parse_size
	test	rax,rax
	jnz	@f
	mov	eax,1				; (0: all of them)
@@:
	mov	ecx,0x3FFFFFFF			; (HB_ZOK keeps 30 bits)
	cmp	rax,rcx
	cmova	rax,rcx
	mov	[r13+RA_ZMIN],eax
.on:
	inc	dword [g_plan_zip]
.out:
	pop	r14
	ret
cstring .k_min, 'min',0
cstring .k_memo, 'memo',0

plan_bad_compress:
	call	log_begin
	out_lit 'compress takes zstd, br, gzip or several (the first the client takes, in that order), or off, and min=SIZE, memo=on|off'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

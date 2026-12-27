; AES-128-GCM and AES-256-GCM (NIST SP 800-38D), for TLS_AES_128_GCM_SHA256
; and TLS_AES_256_GCM_SHA384 (and their TLS 1.2 kin): AES-NI for
; the cipher, PCLMULQDQ for GHASH (the carry-less multiply and reduction
; of Intel's "Carry-Less Multiplication and Its Usage for Computing the
; GCM Mode" white paper). No table lookups, no secret-dependent branches.
;
; Eight blocks at a time where there are eight: counter mode runs eight
; AES pipelines side by side, and GHASH multiplies eight blocks by H^8..H^1
; (powers made by gcm_init) and reduces once (aggregated reduction). The
; rest one block at a time. Serves the handshake and the user-space
; records (established connections are meant for kTLS).
;
;   gcm_init(rdi ctx, rsi key[16]), gcm_init256(rdi ctx, rsi key[32]): the
;            rest is the same for both (rounds as the key says)
;   gcm_seal(rdi ctx, rsi iv[12], rdx aad, ecx aad length, r8 buffer,
;            r9 length): encrypts the buffer in place, the 16-byte tag
;            right after it
;   gcm_open(same): eax = 1 and the buffer decrypted when the tag after
;            it is right; eax = 0 and the buffer untouched otherwise

GCM_RK		:= 0				; 11 round keys
GCM_H		:= 176				; H = E(K, 0), byte-reflected
GCM_HP		:= GCM_H			; H^1..H^8, 16 bytes each
GCM_K256	:= GCM_HP + 8 * 16		; d: 1 for AES-256
GCM_SIZE	:= GCM_K256 + 16		; what AES-128 needs
GCM_RK11	:= GCM_SIZE			; AES-256: round keys 11 to 14
GCM256_SIZE	:= GCM_RK11 + 4 * 16		; what a context that may hold AES-256 needs

bss
	align 16
	g_gcm_ctr	rb 16		; gcm_ctr_stitch: the next counter block, byte-reversed
	g_gcm_hk	rq 8		; and H^1..H^8's halves XORed (Karatsuba)
end bss

rodata
	align 16
	gcm_bswap	db 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
	gcm_poly	dq 1, 0xC200000000000000	; (the high half: x^128's reflected rest)
	align 16
	gcm_inc:
	repeat 9, i:0
		dd i, 0, 0, 0
	end repeat
end rodata

; xmm1 = the key so far, xmm2 = aeskeygenassist of it: the next round key
; in xmm1. Clobbers xmm3.
macro aes128_next
	pshufd	xmm2,xmm2,0xFF
	movdqa	xmm3,xmm1
	pslldq	xmm3,4
	pxor	xmm1,xmm3
	pslldq	xmm3,4
	pxor	xmm1,xmm3
	pslldq	xmm3,4
	pxor	xmm1,xmm3
	pxor	xmm1,xmm2
end macro

gcm_init:
	mov	dword [rdi+GCM_K256],0
	movdqu	xmm1,[rsi]
	movdqu	[rdi+GCM_RK],xmm1
	irp rcon, 0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36
		aeskeygenassist	xmm2,xmm1,rcon
		aes128_next
		movdqu	[rdi+GCM_RK+%*16],xmm1
	end irp
	jmp	gcm_init_h

; xmm4 = a word of the key so far (the half to change), xmm2 = aeskeygenassist
; of the other half, shuffled: the next round key in xmm4. Clobbers xmm3.
macro aes256_next
	movdqa	xmm3,xmm4
	pslldq	xmm3,4
	pxor	xmm4,xmm3
	pslldq	xmm3,4
	pxor	xmm4,xmm3
	pslldq	xmm3,4
	pxor	xmm4,xmm3
	pxor	xmm4,xmm2
end macro

; rdi = ctx, rsi = key[32] (FIPS 197's key expansion for Nk = 8)
gcm_init256:
	mov	dword [rdi+GCM_K256],1
	movdqu	xmm1,[rsi]			; the even round keys
	movdqu	xmm5,[rsi+16]			; the odd ones
	movdqu	[rdi+GCM_RK],xmm1
	movdqu	[rdi+GCM_RK+16],xmm5
	irp rcon, 0x01,0x02,0x04,0x08,0x10,0x20,0x40
		aeskeygenassist	xmm2,xmm5,rcon	; RotWord(SubWord(w)) xor rcon
		pshufd	xmm2,xmm2,0xFF
		movdqa	xmm4,xmm1
		aes256_next
		movdqa	xmm1,xmm4
		if 2*% <= 10
			movdqu	[rdi+GCM_RK+(2*%)*16],xmm1
		else
			movdqu	[rdi+GCM_RK11+(2*%-11)*16],xmm1
		end if
		if % < 7
			aeskeygenassist	xmm2,xmm1,0	; SubWord(w) alone
			pshufd	xmm2,xmm2,0xAA
			movdqa	xmm4,xmm5
			aes256_next
			movdqa	xmm5,xmm4
			if 2*%+1 <= 10
				movdqu	[rdi+GCM_RK+(2*%+1)*16],xmm5
			else
				movdqu	[rdi+GCM_RK11+(2*%+1-11)*16],xmm5
			end if
		end if
	end irp
	pxor	xmm4,xmm4
	pxor	xmm5,xmm5
gcm_init_h:
	; H = E(K, 0^128), kept byte-reflected for GHASH
	pxor	xmm0,xmm0
	call	gcm_encrypt_block
	pshufb	xmm0,xword [gcm_bswap]
	movdqu	[rdi+GCM_H],xmm0
	; H^2..H^8 for the eight-block GHASH
	repeat 7, k:1
		movdqu	xmm0,[rdi+GCM_HP+(k-1)*16]
		movdqu	xmm1,[rdi+GCM_H]
		call	gcm_gfmul
		movdqu	[rdi+GCM_HP+k*16],xmm0
	end repeat
	ret

; rdi = ctx, xmm0 = block: E(K, block) in xmm0. Clobbers xmm1.
gcm_encrypt_block:
	movdqu	xmm1,[rdi+GCM_RK]
	pxor	xmm0,xmm1
	repeat 9, r:1
		movdqu	xmm1,[rdi+GCM_RK+r*16]
		aesenc	xmm0,xmm1
	end repeat
	cmp	dword [rdi+GCM_K256],0
	jne	.k256
	movdqu	xmm1,[rdi+GCM_RK+160]
	aesenclast xmm0,xmm1
	ret
.k256:
	movdqu	xmm1,[rdi+GCM_RK+160]
	aesenc	xmm0,xmm1
	repeat 3, r:0
		movdqu	xmm1,[rdi+GCM_RK11+r*16]
		aesenc	xmm0,xmm1
	end repeat
	movdqu	xmm1,[rdi+GCM_RK11+48]
	aesenclast xmm0,xmm1
	ret

; xmm0 = X, xmm1 = H (both byte-reflected): X * H in GF(2^128), in xmm0.
; Clobbers xmm2-xmm9.
gcm_gfmul:
	movdqa	xmm3,xmm0
	pclmulqdq xmm3,xmm1,0x00
	movdqa	xmm4,xmm0
	pclmulqdq xmm4,xmm1,0x10
	movdqa	xmm5,xmm0
	pclmulqdq xmm5,xmm1,0x01
	movdqa	xmm6,xmm0
	pclmulqdq xmm6,xmm1,0x11
	pxor	xmm4,xmm5
	movdqa	xmm5,xmm4
	psrldq	xmm4,8
	pslldq	xmm5,8
	pxor	xmm3,xmm5
	pxor	xmm6,xmm4			; xmm6:xmm3 = X * H, bit-reflected
; xmm6:xmm3 = a product (or a sum of them), unreduced: reduced into xmm0.
; Clobbers xmm2-xmm9.
gcm_reduce:
	; one bit left (the reflection's off-by-one)
	movdqa	xmm7,xmm3
	movdqa	xmm8,xmm6
	pslld	xmm3,1
	pslld	xmm6,1
	psrld	xmm7,31
	psrld	xmm8,31
	movdqa	xmm9,xmm7
	pslldq	xmm8,4
	pslldq	xmm7,4
	psrldq	xmm9,12
	por	xmm3,xmm7
	por	xmm6,xmm8
	por	xmm6,xmm9
	; reduction modulo x^128 + x^7 + x^2 + x + 1, in two folds of the low
	; half by the polynomial's reflected constant (0xC2 << 56), each a
	; carry-less product: what the shifts and XORs of the white paper do
	movdqu	xmm8,xword [gcm_poly]
	movdqa	xmm7,xmm3
	pclmulqdq xmm7,xmm8,0x10
	pshufd	xmm3,xmm3,0x4E
	pxor	xmm3,xmm7
	movdqa	xmm7,xmm3
	pclmulqdq xmm7,xmm8,0x10
	pshufd	xmm3,xmm3,0x4E
	pxor	xmm3,xmm7
	pxor	xmm6,xmm3
	movdqa	xmm0,xmm6
	ret

; rdi = ctx, rsi = data, rdx = length, xmm10 = X (byte-reflected): X after
; GHASH over the data, zero-padded to a block. Clobbers xmm0-xmm9,
; xmm12-xmm14, rax, rcx, rsi, rdx.
gcm_ghash:
	sub	rsp,16
.eight:
	cmp	rdx,128
	jb	.block
	cmp	byte [g_cpu_vaes],0
	jne	.eight_wide
	; X' = (X + C1) H^8 + C2 H^7 + ... + C8 H: products summed unreduced
	; (xmm12 low, xmm13 high, xmm14 middle), one reduction
	pxor	xmm12,xmm12
	pxor	xmm13,xmm13
	pxor	xmm14,xmm14
	repeat 8, i:0
		movdqu	xmm0,[rsi+i*16]
		pshufb	xmm0,xword [gcm_bswap]
		if i = 0
			pxor	xmm0,xmm10
		end if
		movdqu	xmm1,[rdi+GCM_HP+(7-i)*16]
		movdqa	xmm2,xmm0
		pclmulqdq xmm2,xmm1,0x00
		pxor	xmm12,xmm2
		movdqa	xmm2,xmm0
		pclmulqdq xmm2,xmm1,0x11
		pxor	xmm13,xmm2
		movdqa	xmm2,xmm0
		pclmulqdq xmm2,xmm1,0x10
		pxor	xmm14,xmm2
		pclmulqdq xmm0,xmm1,0x01
		pxor	xmm14,xmm0
	end repeat
	movdqa	xmm3,xmm14
	pslldq	xmm3,8
	pxor	xmm3,xmm12
	movdqa	xmm6,xmm14
	psrldq	xmm6,8
	pxor	xmm6,xmm13
	call	gcm_reduce
	movdqa	xmm10,xmm0
	add	rsi,128
	sub	rdx,128
	jmp	.eight
.eight_wide:
	; the same with VPCLMULQDQ on ymm: blocks 2j and 2j + 1 side by side,
	; times H^(8-2j) and H^(7-2j), the two lanes folded at the end
	vbroadcasti128 ymm9,xword [gcm_bswap]
	vpxor	ymm12,ymm12,ymm12
	vpxor	ymm13,ymm13,ymm13
	vpxor	ymm14,ymm14,ymm14
	repeat 4, j:0
		vmovdqu	ymm0,[rsi+j*32]
		vpshufb	ymm0,ymm0,ymm9
		if j = 0
			vmovdqa	xmm8,xmm10		; X, the upper lane zero
			vpxor	ymm0,ymm0,ymm8
		end if
		vmovdqu	xmm1,[rdi+GCM_HP+(7-2*j)*16]
		vinserti128 ymm1,ymm1,xword [rdi+GCM_HP+(6-2*j)*16],1
		vpclmulqdq ymm2,ymm0,ymm1,0x00
		vpxor	ymm12,ymm12,ymm2
		vpclmulqdq ymm2,ymm0,ymm1,0x11
		vpxor	ymm13,ymm13,ymm2
		vpclmulqdq ymm2,ymm0,ymm1,0x10
		vpxor	ymm14,ymm14,ymm2
		vpclmulqdq ymm2,ymm0,ymm1,0x01
		vpxor	ymm14,ymm14,ymm2
	end repeat
	vextracti128 xmm2,ymm12,1
	vpxor	xmm12,xmm12,xmm2
	vextracti128 xmm2,ymm13,1
	vpxor	xmm13,xmm13,xmm2
	vextracti128 xmm2,ymm14,1
	vpxor	xmm14,xmm14,xmm2
	vzeroupper
	movdqa	xmm3,xmm14
	pslldq	xmm3,8
	pxor	xmm3,xmm12
	movdqa	xmm6,xmm14
	psrldq	xmm6,8
	pxor	xmm6,xmm13
	call	gcm_reduce
	movdqa	xmm10,xmm0
	add	rsi,128
	sub	rdx,128
	cmp	rdx,128
	jae	.eight_wide
.block:
	test	rdx,rdx
	jz	.done
	cmp	rdx,16
	jae	.whole
	; the last, partial block: zero-padded copy
	pxor	xmm0,xmm0
	movdqu	[rsp],xmm0
	mov	rcx,rdx
	push	rdi
	lea	rdi,[rsp+8]
	call	copy_rep
	pop	rdi
	movdqu	xmm0,[rsp]
	xor	edx,edx
	jmp	.mix
.whole:
	movdqu	xmm0,[rsi]
	add	rsi,16
	sub	rdx,16
.mix:
	pshufb	xmm0,xword [gcm_bswap]
	pxor	xmm0,xmm10
	movdqu	xmm1,[rdi+GCM_H]
	call	gcm_gfmul
	movdqa	xmm10,xmm0
	jmp	.block
.done:
	add	rsp,16
	ret

; rdi = ctx, r8 = buffer, r9 = length, r10d = first counter (big-endian
; counter value), xmm11 = the IV in the first 12 bytes: the buffer XORed
; with E(K, IV | counter++), the input read g_gcm_sd bytes from where it is
; written (0: in place) from g_gcm_from up to g_gcm_lim (both a multiple of
; 128 bytes from the start), in place before and after. Clobbers xmm0-xmm9, rax, rcx, r8, r9.
gcm_ctr:
	push	r11
	sub	rsp,16
	mov	r11,[g_gcm_sd]
	cmp	byte [g_cpu_vaes],0
	jne	.eight_wide
.eight:
	cmp	r9,128
	jb	.block
	xor	r11d,r11d			; in place before g_gcm_from and from
	cmp	r8,[g_gcm_lim]			; g_gcm_lim on; read g_gcm_sd away
	jae	@f				; between them
	cmp	r8,[g_gcm_from]
	jb	@f
	mov	r11,[g_gcm_sd]
@@:
	repeat 8, i:0
		movdqa	xmm#i,xmm11
		lea	eax,[r10+i]
		bswap	eax
		pinsrd	xmm#i,eax,3
	end repeat
	add	r10d,8
	movdqu	xmm8,[rdi+GCM_RK]
	repeat 8, i:0
		pxor	xmm#i,xmm8
	end repeat
	repeat 9, r:1
		movdqu	xmm8,[rdi+GCM_RK+r*16]
		repeat 8, i:0
			aesenc	xmm#i,xmm8
		end repeat
	end repeat
	mov	eax,GCM_RK+160
	cmp	dword [rdi+GCM_K256],0
	je	@f
	movdqu	xmm8,[rdi+GCM_RK+160]
	repeat 8, i:0
		aesenc	xmm#i,xmm8
	end repeat
	repeat 3, r:0
		movdqu	xmm8,[rdi+GCM_RK11+r*16]
		repeat 8, i:0
			aesenc	xmm#i,xmm8
		end repeat
	end repeat
	mov	eax,GCM_RK11+48
@@:
	movdqu	xmm8,[rdi+rax]
	repeat 8, i:0
		aesenclast xmm#i,xmm8
		movdqu	xmm9,[r8+r11+i*16]
		pxor	xmm9,xmm#i
		movdqu	[r8+i*16],xmm9
	end repeat
	add	r8,128
	sub	r9,128
	jmp	.eight
.eight_wide:
	; VAES: the eight blocks as four pairs, one ymm each
	cmp	r9,128
	jb	.wide_done
	xor	r11d,r11d			; in place before g_gcm_from and from
	cmp	r8,[g_gcm_lim]			; g_gcm_lim on; read g_gcm_sd away
	jae	@f				; between them
	cmp	r8,[g_gcm_from]
	jb	@f
	mov	r11,[g_gcm_sd]
@@:
	repeat 4, j:2
		lea	eax,[r10+2*(j-2)]
		bswap	eax
		vpinsrd	xmm0,xmm11,eax,3
		lea	eax,[r10+2*(j-2)+1]
		bswap	eax
		vpinsrd	xmm1,xmm11,eax,3
		vinserti128 ymm#j,ymm0,xmm1,1
	end repeat
	add	r10d,8
	vbroadcasti128 ymm8,xword [rdi+GCM_RK]
	repeat 4, j:2
		vpxor	ymm#j,ymm#j,ymm8
	end repeat
	repeat 9, r:1
		vbroadcasti128 ymm8,xword [rdi+GCM_RK+r*16]
		repeat 4, j:2
			vaesenc	ymm#j,ymm#j,ymm8
		end repeat
	end repeat
	mov	eax,GCM_RK+160
	cmp	dword [rdi+GCM_K256],0
	je	@f
	vbroadcasti128 ymm8,xword [rdi+GCM_RK+160]
	repeat 4, j:2
		vaesenc	ymm#j,ymm#j,ymm8
	end repeat
	repeat 3, r:0
		vbroadcasti128 ymm8,xword [rdi+GCM_RK11+r*16]
		repeat 4, j:2
			vaesenc	ymm#j,ymm#j,ymm8
		end repeat
	end repeat
	mov	eax,GCM_RK11+48
@@:
	vbroadcasti128 ymm8,xword [rdi+rax]
	repeat 4, j:2
		vaesenclast ymm#j,ymm#j,ymm8
		vpxor	ymm#j,ymm#j,[r8+r11+(j-2)*32]
		vmovdqu	[r8+(j-2)*32],ymm#j
	end repeat
	add	r8,128
	sub	r9,128
	jmp	.eight_wide
.wide_done:
	vpxor	ymm2,ymm2,ymm2			; no keystream left behind
	vpxor	ymm3,ymm3,ymm3
	vpxor	ymm4,ymm4,ymm4
	vpxor	ymm5,ymm5,ymm5
	vzeroupper
.block:
	xor	r11d,r11d			; (the tail is in place)
	test	r9,r9
	jz	.done
	movdqa	xmm0,xmm11
	mov	eax,r10d
	bswap	eax
	pinsrd	xmm0,eax,3
	inc	r10d
	call	gcm_encrypt_block		; keystream
	cmp	r9,16
	jb	.partial
	movdqu	xmm2,[r8+r11]
	pxor	xmm2,xmm0
	movdqu	[r8],xmm2
	add	r8,16
	sub	r9,16
	jmp	.block
.partial:
	movdqu	[rsp],xmm0
	xor	ecx,ecx
@@:
	lea	rax,[r8+r11]
	mov	al,[rax+rcx]
	xor	al,[rsp+rcx]
	mov	[r8+rcx],al
	inc	ecx
	cmp	rcx,r9
	jb	@b
.done:
	pxor	xmm0,xmm0
	movdqu	[rsp],xmm0			; no keystream left behind
	repeat 8, i:1
		pxor	xmm#i,xmm#i
	end repeat
	add	rsp,16
	pop	r11
	ret

; Common to seal and open: rdi ctx, rsi iv, rdx aad, ecx aad length,
; r8 buffer, r9 length. Sets xmm11 = IV | 0, keeps the args on the stack.
GS_AAD		:= 0
GS_ALEN		:= 8
GS_BUF		:= 16
GS_LEN		:= 24
GS_TAG		:= 32				; the computed tag
GS_CTX		:= 48
GS_SIZE		:= 64

; rsp-relative GS_* filled; xmm10 = GHASH over AAD and the ciphertext at
; GS_BUF: the tag in xmm0 (E(K, J0) XOR GHASH). Clobbers xmm0-xmm10.
macro gcm_tag_of_ciphertext
	pxor	xmm10,xmm10
	mov	rsi,[rsp+GS_AAD]
	mov	rdx,[rsp+GS_ALEN]
	call	gcm_ghash
	mov	rsi,[rsp+GS_BUF]
	mov	rdx,[rsp+GS_LEN]
	call	gcm_ghash
	gcm_tag_lengths
end macro

; X over the AAD and the ciphertext in xmm10: the tag in xmm0
macro gcm_tag_lengths
	; lengths in bits, big endian: len(A) | len(C)
	mov	rax,[rsp+GS_ALEN]
	shl	rax,3
	movq	xmm0,rax
	mov	rax,[rsp+GS_LEN]
	shl	rax,3
	movq	xmm1,rax
	punpcklqdq xmm1,xmm0			; low: len(C), high: len(A) (reflected order)
	pxor	xmm1,xmm10
	movdqa	xmm0,xmm1
	movdqu	xmm1,[rdi+GCM_H]
	call	gcm_gfmul
	pshufb	xmm0,xword [gcm_bswap]
	movdqa	xmm10,xmm0
	; E(K, J0), J0 = IV | 1
	movdqa	xmm0,xmm11
	mov	eax,0x01000000
	pinsrd	xmm0,eax,3
	call	gcm_encrypt_block
	pxor	xmm0,xmm10
end macro

;-------------------------------------------------------------- stitched
; gcm_seal without VAES, two blocks of 128 bytes or more: one pass, not
; two. Each 128 bytes' AES rounds run with GHASH of the 128 before them (a
; block of it after each round, the products summed unreduced and reduced
; once): the AES units and the carry-less multiplier work side by side
; instead of the whole message twice. The usual AES-NI and PCLMULQDQ (the
; AVX encoding for three operands): any x86-64-v3 CPU.
;
; rdi = ctx, r8 = buffer, r9 = length (>= 256), r10d = first counter,
; xmm11 = IV, xmm10 = X (the AAD's GHASH): r9 rounded down to 128 bytes
; encrypted (the input g_gcm_sd from where it goes up to g_gcm_lim, as
; gcm_ctr), all of them but the last 128 into X. r8 after them, r9 what is
; left, rsi = the last 128's start. Clobbers xmm0-xmm9, xmm12-xmm15, rax,
; rcx.
gcm_ctr_stitch:
	push	r11
	mov	r11,[g_gcm_sd]
	; the counter block byte-reversed: its counter a little-endian dword at the
	; bottom, so eight counters are eight additions (mod 2^32, as GCM's inc32)
	vmovdqa	xmm0,xmm11
	mov	eax,r10d
	bswap	eax
	vpinsrd	xmm0,xmm0,eax,3
	vpshufb	xmm0,xmm0,xword [gcm_bswap]
	vmovdqu	xword [g_gcm_ctr],xmm0
	; each power of H's two halves XORed, for the middle product of
	; Karatsuba's three (once a call: kept here, not in the context)
	repeat 8, k:0
		vmovdqu	xmm0,[rdi+GCM_HP+k*16]
		vpshufd	xmm1,xmm0,0x4E
		vpxor	xmm0,xmm0,xmm1
		vmovq	qword [g_gcm_hk+k*8],xmm0
	end repeat
	xor	ecx,ecx				; 0: the first 128, nothing to hash yet
.chunk:
	xor	r11d,r11d			; in place before g_gcm_from and from
	cmp	r8,[g_gcm_lim]			; g_gcm_lim on; read g_gcm_sd away
	jae	@f				; between them
	cmp	r8,[g_gcm_from]
	jb	@f
	mov	r11,[g_gcm_sd]
@@:
	vmovdqu	xmm8,xword [g_gcm_ctr]
	repeat 8, i:0
		vpaddd	xmm#i,xmm8,xword [gcm_inc+i*16]
		vpshufb	xmm#i,xmm#i,xword [gcm_bswap]
	end repeat
	vpaddd	xmm8,xmm8,xword [gcm_inc+8*16]
	vmovdqu	xword [g_gcm_ctr],xmm8
	add	r10d,8
	movdqu	xmm8,[rdi+GCM_RK]
	repeat 8, i:0
		pxor	xmm#i,xmm8
	end repeat
	test	ecx,ecx
	jz	.first
	vpxor	xmm12,xmm12,xmm12
	vpxor	xmm13,xmm13,xmm13
	vpxor	xmm14,xmm14,xmm14
	repeat 9, r:1
		movdqu	xmm8,[rdi+GCM_RK+r*16]
		repeat 8, i:0
			aesenc	xmm#i,xmm8
		end repeat
		if r <= 8
			; the 128 before: its block r-1 times H^(9-r)
			vmovdqu	xmm9,[r8-128+(r-1)*16]
			vpshufb	xmm9,xmm9,xword [gcm_bswap]
			if r = 1
				vpxor	xmm9,xmm9,xmm10
			end if
			; Karatsuba: low, high, and (lo ^ hi) x (H's lo ^ hi)
			vpclmulqdq xmm15,xmm9,xword [rdi+GCM_HP+(8-r)*16],0x00
			vpxor	xmm12,xmm12,xmm15
			vpclmulqdq xmm15,xmm9,xword [rdi+GCM_HP+(8-r)*16],0x11
			vpxor	xmm13,xmm13,xmm15
			vpshufd	xmm15,xmm9,0x4E
			vpxor	xmm9,xmm9,xmm15
			vmovq	xmm15,qword [g_gcm_hk+(8-r)*8]
			vpclmulqdq xmm15,xmm9,xmm15,0x00
			vpxor	xmm14,xmm14,xmm15
		end if
	end repeat
	vpxor	xmm14,xmm14,xmm12		; (the middle less the low and the high)
	vpxor	xmm14,xmm14,xmm13
	jmp	.last_rounds
.first:
	repeat 9, r:1
		movdqu	xmm8,[rdi+GCM_RK+r*16]
		repeat 8, i:0
			aesenc	xmm#i,xmm8
		end repeat
	end repeat
.last_rounds:
	mov	eax,GCM_RK+160
	cmp	dword [rdi+GCM_K256],0
	je	@f
	movdqu	xmm8,[rdi+GCM_RK+160]
	repeat 8, i:0
		aesenc	xmm#i,xmm8
	end repeat
	repeat 3, r:0
		movdqu	xmm8,[rdi+GCM_RK11+r*16]
		repeat 8, i:0
			aesenc	xmm#i,xmm8
		end repeat
	end repeat
	mov	eax,GCM_RK11+48
@@:
	movdqu	xmm8,[rdi+rax]
	repeat 8, i:0
		aesenclast xmm#i,xmm8
		movdqu	xmm9,[r8+r11+i*16]
		pxor	xmm9,xmm#i
		movdqu	[r8+i*16],xmm9
	end repeat
	test	ecx,ecx				; the 128 before, folded into X
	jz	@f
	vpslldq	xmm3,xmm14,8
	vpxor	xmm3,xmm3,xmm12
	vpsrldq	xmm6,xmm14,8
	vpxor	xmm6,xmm6,xmm13
	call	gcm_reduce
	movdqa	xmm10,xmm0
@@:
	mov	ecx,1
	add	r8,128
	sub	r9,128
	cmp	r9,128
	jae	.chunk
	lea	rsi,[r8-128]
	vpxor	xmm15,xmm15,xmm15		; (no keystream or data left behind)
	pop	r11
	ret

gcm_seal:
	sub	rsp,GS_SIZE
	mov	[rsp+GS_AAD],rdx
	mov	ecx,ecx
	mov	[rsp+GS_ALEN],rcx
	mov	[rsp+GS_BUF],r8
	mov	[rsp+GS_LEN],r9
	movq	xmm11,[rsi]
	pinsrd	xmm11,[rsi+8],2
	mov	r10d,2				; data counters start at J0 + 1
	cmp	byte [g_cpu_vaes],0
	jne	.two_pass
	cmp	r9,256
	jb	.two_pass
	; the AAD first, then the message encrypted and hashed in one pass, then
	; what is left (its last 128 and a tail) as before
	pxor	xmm10,xmm10
	mov	rsi,[rsp+GS_AAD]
	mov	rdx,[rsp+GS_ALEN]
	call	gcm_ghash
	mov	r8,[rsp+GS_BUF]
	mov	r9,[rsp+GS_LEN]
	call	gcm_ctr_stitch
	push	rsi
	push	rsi
	call	gcm_ctr				; the tail (under 128 bytes)
	pop	rsi
	pop	rsi
	mov	rdx,[rsp+GS_BUF]
	add	rdx,[rsp+GS_LEN]
	sub	rdx,rsi
	call	gcm_ghash
	gcm_tag_lengths
	jmp	.tagged
.two_pass:
	call	gcm_ctr
	gcm_tag_of_ciphertext
.tagged:
	mov	rax,[rsp+GS_BUF]
	add	rax,[rsp+GS_LEN]
	movdqu	[rax],xmm0			; the tag after the ciphertext
	add	rsp,GS_SIZE
	ret

gcm_open:
	sub	rsp,GS_SIZE
	mov	[rsp+GS_CTX],rdi
	mov	[rsp+GS_AAD],rdx
	mov	ecx,ecx
	mov	[rsp+GS_ALEN],rcx
	mov	[rsp+GS_BUF],r8
	mov	[rsp+GS_LEN],r9
	movq	xmm11,[rsi]
	pinsrd	xmm11,[rsi+8],2
	gcm_tag_of_ciphertext
	movdqu	[rsp+GS_TAG],xmm0
	mov	rsi,[rsp+GS_BUF]
	add	rsi,[rsp+GS_LEN]
	lea	rdi,[rsp+GS_TAG]
	mov	edx,16
	call	ct_equal			; constant time
	pxor	xmm0,xmm0
	movdqu	[rsp+GS_TAG],xmm0
	test	eax,eax
	jz	.out				; wrong tag: nothing decrypted
	mov	rdi,[rsp+GS_CTX]
	mov	r8,[rsp+GS_BUF]
	mov	r9,[rsp+GS_LEN]
	mov	r10d,2
	call	gcm_ctr
	mov	eax,1
.out:
	add	rsp,GS_SIZE
	ret

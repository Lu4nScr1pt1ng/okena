; Chunked transfer coding (RFC 9112 7.1), decoded incrementally.
;
; The decoder sees the body as it arrives, in pieces of any size, and
; hands out the data it carries; the proxy writes its own chunk framing,
; so sizes and extensions never reach the next hop as they came. Trailer
; lines are copied, when CK_TBUF names a buffer (CK_TRAIL_MAX bytes,
; "name: value\r\n" each), for the proxy to pass on (gRPC's status is
; one). Strict: hex sizes of at most 15 digits, CRLF only, bounded
; extensions and trailers.

CK_STATE	:= 0		; d
CK_EXTRA	:= 4		; d: bytes of extensions or trailers so far
CK_REMAIN	:= 8		; q: data bytes left in the current chunk
CK_DIGITS	:= 16		; d
CK_TLEN		:= 20		; d: trailer bytes copied to CK_TBUF; before the
				; trailers, the chunks of under CK_TINY bytes so far
CK_TBUF		:= 24		; q: where trailer lines go, 0 = dropped
CK_SIZE		:= 32

CKS_SIZE	:= 0		; the first hex digit of a size
CKS_SIZE_MORE	:= 1		; more digits, ';' or CR
CKS_EXT		:= 2		; an extension, up to CR
CKS_SIZE_LF	:= 3
CKS_DATA	:= 4
CKS_DATA_CR	:= 5
CKS_DATA_LF	:= 6
CKS_TRAIL	:= 7		; start of a trailer line (or the final CRLF)
CKS_TRAIL_LINE	:= 8
CKS_TRAIL_LF	:= 9
CKS_END_LF	:= 10
CKS_DONE	:= 11

CK_EXT_MAX	:= 4096
; A body of thousands of chunks of a byte or two is no upload: framing that
; costs more than what it frames, read at the network's speed, holds the
; kernel's queues of every such connection (tiny-chunk floods). Past
; CK_TINY_MAX chunks under CK_TINY bytes in one body, it is an error.
CK_TINY		:= 16
CK_TINY_MAX	:= 1024		; (seen within a connection's first 16 KiB)

; where an extension stands (CK_DIGITS, while CKS_EXT)
CKX_NAME1	:= 0		; after ';': a name's first character
CKX_NAME	:= 1
CKX_VAL1	:= 2		; after '='
CKX_TOKEN	:= 3
CKX_QUOTED	:= 4
CKX_ESC		:= 5		; after a backslash in quotes
CKX_AFTERQ	:= 6		; after the closing quote
CK_TRAIL_MAX	:= 8192

CK_MORE		:= 0		; everything consumed, more bytes needed
CK_DATAOUT	:= 1		; a data span is ready
CK_END		:= 2		; the body is complete
CK_ERROR	:= -1

bss
end bss
hot
	align 1
	g_ck_req	db ?		; chunk_step_req: the body is a client's request's
end hot
bss
end bss
hot
	align 1
	g_ck_tiny	db ?		; and CK_TINY_MAX was past: http_error resets it
end hot
bss
end bss

; chunk_step for a request's body: CK_TINY_MAX applies. Same registers.
chunk_step_req:
	mov	byte [g_ck_tiny],0
	mov	byte [g_ck_req],1
	call	chunk_step
	mov	byte [g_ck_req],0
	ret

; rdi = decoder (zeroed to start), rsi = bytes, edx = how many.
; eax = CK_*, ecx = bytes consumed, r8 = data span, r9d = its length
; (CK_DATAOUT). Call again with the rest after each span.
chunk_step:
	xor	ecx,ecx
.next:
	cmp	dword [rdi+CK_STATE],CKS_DONE
	je	.end
	cmp	ecx,edx
	jae	.more
	mov	eax,[rdi+CK_STATE]
	cmp	eax,CKS_DATA
	je	.data
	test	eax,eax				; (CKS_SIZE)
	jz	.fast_size
	cmp	eax,CKS_DATA_CR
	je	.fast_crlf
.slow:
	movzx	r10d,byte [rsi+rcx]
	inc	ecx
	cmp	eax,CKS_SIZE
	je	.size
	cmp	eax,CKS_SIZE_MORE
	je	.size_more
	cmp	eax,CKS_EXT
	je	.ext
	cmp	eax,CKS_SIZE_LF
	je	.size_lf
	cmp	eax,CKS_DATA_CR
	je	.data_cr
	cmp	eax,CKS_DATA_LF
	je	.data_lf
	cmp	eax,CKS_TRAIL
	je	.trail
	cmp	eax,CKS_TRAIL_LINE
	je	.trail_line
	cmp	eax,CKS_TRAIL_LF
	je	.trail_lf
	cmp	eax,CKS_END_LF
	je	.end_lf
	jmp	.error
.size:
	call	.hex
	jc	.error
	mov	qword [rdi+CK_REMAIN],0
	mov	dword [rdi+CK_DIGITS],0
	mov	dword [rdi+CK_STATE],CKS_SIZE_MORE
	jmp	.add_digit
.size_more:
	cmp	r10d,13
	je	.size_cr
	cmp	r10d,';'
	je	.ext_start
	call	.hex
	jc	.error
.add_digit:
	cmp	dword [rdi+CK_DIGITS],15
	jae	.error
	inc	dword [rdi+CK_DIGITS]
	mov	rax,[rdi+CK_REMAIN]
	shl	rax,4
	or	rax,r10
	mov	[rdi+CK_REMAIN],rax
	jmp	.next
.ext_start:
	mov	dword [rdi+CK_EXTRA],0
	mov	dword [rdi+CK_DIGITS],CKX_NAME1	; (the size is read: its digits' count
	mov	dword [rdi+CK_STATE],CKS_EXT	; is where the extension stands)
	jmp	.next
	; chunk-ext = *( ";" name [ "=" ( token / quoted-string ) ] ): tokens,
	; no blanks, no controls (a size with spaces after it, a bare ';', a NUL
	; are refused, as a smuggler's ambiguity)
.ext:
	inc	dword [rdi+CK_EXTRA]
	cmp	dword [rdi+CK_EXTRA],CK_EXT_MAX
	ja	.error
	mov	eax,[rdi+CK_DIGITS]
	cmp	eax,CKX_QUOTED
	je	.ext_quoted
	cmp	eax,CKX_ESC
	je	.ext_esc
	cmp	eax,CKX_NAME1
	je	.ext_tok1
	cmp	eax,CKX_VAL1
	je	.ext_val1
	; CKX_NAME, CKX_TOKEN, CKX_AFTERQ: what may end one
	cmp	r10d,13
	je	.size_cr
	cmp	r10d,';'
	je	.ext_next
	cmp	eax,CKX_AFTERQ
	je	.error
	cmp	eax,CKX_NAME
	jne	.ext_tok
	cmp	r10d,'='
	jne	.ext_tok
	mov	dword [rdi+CK_DIGITS],CKX_VAL1
	jmp	.next
.ext_next:
	mov	dword [rdi+CK_DIGITS],CKX_NAME1
	jmp	.next
.ext_tok1:					; a name's first character
	lea	rax,[http_tchar]
	cmp	byte [rax+r10],0
	je	.error
	mov	dword [rdi+CK_DIGITS],CKX_NAME
	jmp	.next
.ext_tok:
	lea	rax,[http_tchar]
	cmp	byte [rax+r10],0
	je	.error
	jmp	.next
.ext_val1:
	cmp	r10d,'"'
	je	@f
	lea	rax,[http_tchar]
	cmp	byte [rax+r10],0
	je	.error
	mov	dword [rdi+CK_DIGITS],CKX_TOKEN
	jmp	.next
@@:
	mov	dword [rdi+CK_DIGITS],CKX_QUOTED
	jmp	.next
.ext_quoted:
	cmp	r10d,'"'
	je	@f
	cmp	r10d,'\'
	je	.ext_bs
	cmp	r10d,9
	je	.next
	cmp	r10d,' '
	jb	.error
	cmp	r10d,0x7F
	je	.error
	jmp	.next
@@:
	mov	dword [rdi+CK_DIGITS],CKX_AFTERQ
	jmp	.next
.ext_bs:
	mov	dword [rdi+CK_DIGITS],CKX_ESC
	jmp	.next
.ext_esc:
	cmp	r10d,9
	je	@f
	cmp	r10d,' '
	jb	.error
	cmp	r10d,0x7F
	je	.error
@@:
	mov	dword [rdi+CK_DIGITS],CKX_QUOTED
	jmp	.next
.size_cr:
	mov	dword [rdi+CK_STATE],CKS_SIZE_LF
	jmp	.next
.size_lf:
	cmp	r10d,10
	jne	.error
	cmp	qword [rdi+CK_REMAIN],0
	je	.last
	cmp	byte [g_ck_req],0		; (a request's body only: a backend's
	je	@f				; stream of small events is no attack)
	cmp	qword [rdi+CK_REMAIN],CK_TINY
	jae	@f
	inc	dword [rdi+CK_TLEN]
	cmp	dword [rdi+CK_TLEN],CK_TINY_MAX
	jbe	@f
	mov	byte [g_ck_tiny],1		; (its connection reset, http_error)
	jmp	.error
@@:
	mov	dword [rdi+CK_STATE],CKS_DATA
	jmp	.next
.last:
	mov	dword [rdi+CK_TLEN],0		; (the trailers' from here)
	mov	dword [rdi+CK_EXTRA],0
	mov	dword [rdi+CK_STATE],CKS_TRAIL
	jmp	.next
.data:
	; hand out as much of the chunk as there is
	mov	r9d,edx
	sub	r9d,ecx
	mov	rax,[rdi+CK_REMAIN]
	cmp	rax,r9
	jae	@f
	mov	r9d,eax
@@:
	lea	r8,[rsi+rcx]
	add	ecx,r9d
	sub	[rdi+CK_REMAIN],r9
	jnz	@f
	mov	dword [rdi+CK_STATE],CKS_DATA_CR
@@:
	mov	eax,CK_DATAOUT
	ret
	; The usual shapes read whole: a size line "HEX CRLF" (up to 15 digits,
	; no extension), the CRLF after a chunk's data, the last chunk with no
	; trailer ("0 CRLF CRLF"). Anything else (or a line not all here yet)
	; goes byte by byte from where it stands, the state untouched.
.fast_crlf:
	lea	eax,[rcx+1]
	cmp	eax,edx
	jae	.fast_no
	cmp	word [rsi+rcx],0x0A0D
	jne	.fast_no
	add	ecx,2
	mov	dword [rdi+CK_STATE],CKS_SIZE
	jmp	.next
.fast_no:
	mov	eax,[rdi+CK_STATE]
	jmp	.slow
.fast_size:
	push	r8
	push	r9
	mov	r8d,ecx				; the digits
	xor	r11d,r11d			; the size
.fs_digit:
	cmp	r8d,edx
	jae	.fs_slow
	movzx	r10d,byte [rsi+r8]
	lea	r9d,[r10-'0']
	cmp	r9d,9
	jbe	@f
	or	r10d,0x20
	lea	r9d,[r10-'a'+10]
	cmp	r10d,'a'
	jb	.fs_end
	cmp	r10d,'f'
	ja	.fs_end
@@:
	shl	r11,4
	or	r11,r9
	inc	r8d
	mov	r9d,r8d
	sub	r9d,ecx
	cmp	r9d,15
	jbe	.fs_digit
	jmp	.fs_slow			; (past 15 digits: refused there)
.fs_end:
	cmp	r8d,ecx
	je	.fs_slow			; (no digit)
	lea	r9d,[r8+1]
	cmp	r9d,edx
	jae	.fs_slow
	cmp	word [rsi+r8],0x0A0D
	jne	.fs_slow			; (an extension, a bad byte: there)
	test	r11,r11
	jz	.fs_last
	cmp	byte [g_ck_req],0		; (as .size_lf: a request's tiny chunks
	je	@f				; counted)
	cmp	r11,CK_TINY
	jae	@f
	cmp	dword [rdi+CK_TLEN],CK_TINY_MAX
	jae	.fs_slow			; (the one past it: refused there)
	inc	dword [rdi+CK_TLEN]
@@:
	mov	[rdi+CK_REMAIN],r11
	mov	r9d,r8d
	sub	r9d,ecx
	mov	[rdi+CK_DIGITS],r9d
	mov	dword [rdi+CK_STATE],CKS_DATA
	lea	ecx,[r8+2]
	pop	r9
	pop	r8
	jmp	.next
.fs_last:
	lea	r9d,[r8+3]			; "0 CRLF" and the final CRLF at once
	cmp	r9d,edx
	jae	.fs_slow
	cmp	word [rsi+r8+2],0x0A0D
	jne	.fs_slow			; (trailers: there)
	mov	qword [rdi+CK_REMAIN],0
	mov	dword [rdi+CK_TLEN],0
	mov	dword [rdi+CK_EXTRA],0
	mov	dword [rdi+CK_STATE],CKS_DONE
	lea	ecx,[r8+4]
	pop	r9
	pop	r8
	jmp	.end
.fs_slow:
	pop	r9
	pop	r8
	xor	eax,eax				; (CKS_SIZE)
	jmp	.slow
.data_cr:
	cmp	r10d,13
	jne	.error
	mov	dword [rdi+CK_STATE],CKS_DATA_LF
	jmp	.next
.data_lf:
	cmp	r10d,10
	jne	.error
	mov	dword [rdi+CK_STATE],CKS_SIZE
	jmp	.next
.trail:
	cmp	r10d,13
	je	.final_cr
	mov	dword [rdi+CK_STATE],CKS_TRAIL_LINE
	jmp	.trail_byte
.trail_line:
	cmp	r10d,13
	je	.trail_cr
.trail_byte:
	cmp	r10d,9
	je	@f
	cmp	r10d,' '
	jb	.error
	cmp	r10d,0x7F
	je	.error
@@:
	inc	dword [rdi+CK_EXTRA]
	cmp	dword [rdi+CK_EXTRA],CK_TRAIL_MAX
	ja	.error
	mov	rax,[rdi+CK_TBUF]
	test	rax,rax
	jz	.next
	mov	r11d,[rdi+CK_TLEN]
	mov	[rax+r11],r10b
	inc	dword [rdi+CK_TLEN]
	jmp	.next
.trail_cr:
	mov	dword [rdi+CK_STATE],CKS_TRAIL_LF
	jmp	.next
.trail_lf:
	cmp	r10d,10
	jne	.error
	mov	dword [rdi+CK_STATE],CKS_TRAIL
	add	dword [rdi+CK_EXTRA],2		; the copy's CRLF counts too
	cmp	dword [rdi+CK_EXTRA],CK_TRAIL_MAX
	ja	.error
	mov	rax,[rdi+CK_TBUF]
	test	rax,rax
	jz	.next
	mov	r11d,[rdi+CK_TLEN]
	mov	word [rax+r11],0x0A0D
	add	dword [rdi+CK_TLEN],2
	jmp	.next
.final_cr:
	mov	dword [rdi+CK_STATE],CKS_END_LF
	jmp	.next
.end_lf:
	cmp	r10d,10
	jne	.error
	mov	dword [rdi+CK_STATE],CKS_DONE
.end:
	mov	eax,CK_END
	ret
.more:
	mov	eax,CK_MORE
	ret
.error:
	mov	eax,CK_ERROR
	ret
; r10d = byte: its hex value, CF when not a hex digit
.hex:
	mov	eax,r10d
	sub	eax,'0'
	cmp	eax,9
	jbe	.hex_ok
	mov	eax,r10d
	or	eax,0x20
	sub	eax,'a'
	cmp	eax,5
	ja	.hex_bad
	add	eax,10
.hex_ok:
	mov	r10d,eax
	clc
	ret
.hex_bad:
	stc
	ret

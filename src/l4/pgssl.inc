; `tls { ... starttls postgres }` on a tcp listener: PostgreSQL's own way to
; begin TLS. Its client sends an SSLRequest (8 bytes: length 8, code
; 80877103) and waits for one byte: 'S', then the TLS handshake on the same
; connection; okena ends TLS as for any tcp listener and the backend gets the
; plaintext protocol (the StartupMessage that follows) as if no TLS had been.
; A GSSENCRequest gets 'N' (none here), and the client asks for TLS next. A
; client that sends a ClientHello at once (PostgreSQL 17's sslnegotiation=
; direct) is taken as such. Anything else (a StartupMessage in the clear, a
; CancelRequest of an old libpq that sends those in the clear) is closed:
; this listener speaks TLS only.

HS_PG_REQ	:= 66				; H_STATE: its first 8 bytes coming
HS_PG_ANS	:= 67				; its answer ('S' or 'N') going out
LSF_PGSSL	:= 1048576			; tcp: `starttls postgres`
PG_SSLREQ	:= 0x2F16D204			; 00 00 00 08 | 04 D2 16 2F: as read, little-endian
PG_GSSREQ	:= 0x3016D204			; 80877104

; tcp_tls_start, a listener with `starttls postgres`: its request read first
pg_start:
	mov	dword [r15+H_STATE],HS_PG_REQ
pg_read:
	mov	esi,8
	sub	esi,[r15+H_INLEN]
	mov	edi,[r15+H_INLEN]
	add	rdi,[r15+H_BUF]
	mov	ecx,SIDE_CLIENT
	jmp	h_recv

; http_recv_done, HS_PG_REQ: rax bytes more
pg_in:
	test	rax,rax
	jle	.close
	add	[r15+H_INLEN],eax
	mov	rsi,[r15+H_BUF]
	cmp	byte [rsi+HB_IN],0x16		; a ClientHello at once: TLS as it is
	je	.direct
	cmp	dword [r15+H_INLEN],8
	jb	pg_read
	cmp	dword [rsi+HB_IN],0x08000000	; length 8, big-endian
	jne	.close
	mov	eax,[rsi+HB_IN+4]
	mov	byte [rsi+HB_OUT],'S'
	cmp	eax,PG_SSLREQ
	je	.answer
	mov	byte [rsi+HB_OUT],'N'
	cmp	eax,PG_GSSREQ
	jne	.close
.answer:
	mov	dword [r15+H_INLEN],0
	mov	dword [r15+H_STATE],HS_PG_ANS
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_OUT
	mov	esi,1
	mov	ecx,SIDE_CLIENT
	jmp	h_send
.direct:
	jmp	http_tls_start			; (its bytes stay in IN: the hello's first)
.close:
	mov	edi,ebx
	jmp	session_close

; http_send_done, HS_PG_ANS: 'S' went: the handshake; 'N': the next request
pg_sent:
	mov	rsi,[r15+H_BUF]
	cmp	byte [rsi+HB_OUT],'S'
	jne	pg_start
	jmp	http_tls_start

plan_bad_starttls:
	call	log_begin
	out_lit 'starttls postgres is for a tcp listener that ends TLS'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

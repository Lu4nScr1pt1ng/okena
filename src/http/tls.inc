; HTTPS: the TLS 1.3 handshake of an http listener with tls { }, before
; its first request, then the connection handed to the kernel's TLS
; (kTLS): from there on the kernel seals and opens the records and the
; exchange state machine (proxy.inc) reads and writes plaintext as on any
; connection, on both engines.
;
;   HS_TLS_HELLO   reading the ClientHello into IN
;   HS_TLS_FLIGHT  writing the server's flight (from OUT)
;   HS_TLS_FIN     peeking at what the client sent after it
;   HS_TLS_TAKE    taking it, up to the end of its Finished and no further:
;                  what follows (often the first request, sent with the
;                  Finished) stays in the socket for the kernel to open
;   HS_TLS_KTLS    the keys going to the kernel (io_uring)
;   HS_TLS_RETRY   writing a HelloRetryRequest, then a second ClientHello
;   HS_TLS_ALERT   writing an alert, then closing
;
; Without kTLS (no tls module on the host, or the kernel refused the keys)
; the records are sealed and opened here instead: h_recv and h_send on the
; client side go through utls_recv / utls_send, which hand plaintext to
; the exchange the way the socket would (results queued, delivered by the
; main loop), so proxy.inc does not know the difference.
;
; The handshake's state (TS_*) and the keys for the kernel live at the end
; of the session's buffers, unused before the first request; they are
; wiped once the kernel has the keys. The header timeout (PH_HEAD), armed
; when the connection arrives, bounds the handshake too.

HS_TLS_HELLO	:= 15
HS_TLS_FLIGHT	:= 16
HS_TLS_FIN	:= 17
HS_TLS_TAKE	:= 18
HS_TLS_KTLS	:= 19
HS_TLS_RETRY	:= 20
HS_TLS_ALERT	:= 21
TLS_FIN_SPILL	:= TLS_RECORD_MAX + 256 + 5 - H_IN_CAP	; a record past IN, at most
HS_PT_HELLO	:= 22				; tls passthrough: reading the ClientHello
HS_TLS_LAST	:= 22				; the last of them (phase expiry)
HS_TLS_NST	:= 34				; client_ca: its ticket going out, the handshake done

HB_TLS		:= 1 shl 16			; the TLS area, after the HTTP buffers
HB_TS		:= HB_TLS			; the handshake, then the record keys
HB_KTLS		:= HB_TS + TS_SIZE		; the kernel's crypto_info: TX, then RX
KTLS_INFO	:= 40				; tls12_crypto_info_aes_gcm_128
KTLS_INFO_CP	:= 56				; tls12_crypto_info_chacha20_poly1305
KTLS_SLOT	:= KTLS_INFO_CP			; TX and RX slots of a TLS 1.3 connection
HB_RXC		:= HB_TLS + 2048		; user-space records: ciphertext in
assert HB_KTLS + 2 * KTLS_SLOT <= HB_RXC
UTLS_RX_CAP	:= TLS_RECORD_MAX + 256 + 5 + 251	; one whole record (17 KiB)
HB_TXC		:= HB_RXC + UTLS_RX_CAP	; and out, two records at a time
UTLS_TX_RECS	:= 2
UTLS_TX_CAP	:= UTLS_TX_RECS * (TLS_RECORD_MAX + 29)	; (a 1.2 AES-GCM record: 5 + 8 + 16 more)
H_TLS_ROOM	:= HB_TLS - HB_OUT		; the flight is built in OUT and after it
assert HB_KTLS + 2 * KTLS_SLOT <= HB_RXC
assert HB_TXC + UTLS_TX_CAP <= HB_LOW
assert HB_TXC + UTLS_TX_CAP <= 1 shl 17		; (HTTP/2's area, HB_H2, follows)
assert H_TLS_ROOM >= 2 * (TLS_CHAIN_MAX + 192) + 512

SOL_TLS		:= 282
TLS_TX		:= 1
TLS_RX		:= 2
TCP_ULP		:= 31
ENOTCONN	:= 107

bss
	align 4
	g_no_ktls	dd ?			; this worker saw the kernel refuse kTLS
	g_no_ktls_cp	dd ?			; ... refuse ChaCha20-Poly1305 keys only
	align 64
	g_utx_scr	rb UTLS_TX_CAP + 64	; utls_tx_step on epoll: records sealed here
	align 8
	g_txa_base	dq ?			; io_uring: the send arena (txa_take), -1 none
	g_utx_start	dq ?			; utls_tx_step: where its records start
	g_txa_nfree	dd ?
	g_txa_free	rd TXA_N		; free slots, the last freed on top
	g_txa_used	rb TXA_N
	align 8
	g_shc_cert	dq ?			; http_sni_host_check: the last certificate and
	g_shc_len	dd ?			; Host (portless) found to go together: the next
	g_shc_host	rb 64			; request on it is not looked up again
end bss

rodata
	ktls_ulp	db 'tls',0
end rodata
cstring env_okena_ktls, 'OKENA_KTLS='

; ebx = session: rax = its listener's credentials (a TL entry), or 0 when
; the listener has no tls. Keeps everything but rax and rcx.
http_tls_cred:
	sess_ptr
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	mov	eax,[g_listeners+rax+LS_TLS]
	test	eax,eax
	jz	.none
	dec	eax
	imul	rax,rax,TL_SIZE
	lea	rax,[g_tls+rax]
.none:
	ret

; ebx = session: rax = nonzero when its tcp listener has tls (termination
; or passthrough). Keeps everything but rax and rcx.
tcp_tls_wanted:
	sess_ptr
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	mov	ecx,[g_listeners+rax+LS_PT]
	mov	eax,[g_listeners+rax+LS_TLS]
	or	eax,ecx
	ret

; ebx = session: a new connection on a tcp listener with tls. The
; handshake runs on the http machinery (this file), then the session goes
; on as an L4 one over kTLS. The header timeout bounds the handshake.
tcp_tls_start:
	sess_ptr
	mov	dword [rax+S_STATE],ST_OPEN	; no upstream yet
	or	dword [rax+S_FLAGS],SF_TLS_HS
	h_rec
	mov	eax,ebx
	shl	rax,HB_SHIFT
	add	rax,[g_hbuf_base]
	mov	[r15+H_BUF],rax
	call	h_conn_reset			; (as http_start: H_PIPEN and the rest)
	mov	edi,ebx
	mov	esi,PH_HEAD
	call	ph_arm
	sess_ptr
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	h_rec
	test	dword [g_listeners+rax+LS_FLAGS],LSF_PGSSL
	jnz	pg_start			; `starttls postgres` (l4/pgssl.inc)
	cmp	dword [g_listeners+rax+LS_PT],0
	je	http_tls_start
	mov	dword [r15+H_STATE],HS_PT_HELLO	; passthrough: just its ClientHello
	jmp	http_tls_read

; ebx = session, r15 = its record, a new connection on a tls listener.
http_tls_start:
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_TS
	mov	ecx,TS_SIZE
	xor	eax,eax
	rep	stosb
	sess_ptr
	test	dword [rax+S_FLAGS],SF_TLS_HS
	jnz	@f				; tcp: no application protocol to name
	sess_ptr			; `http2 on`, `alpn`: what ALPN may name
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	mov	eax,[g_listeners+rax+LS_FLAGS]
	xor	ecx,ecx
	test	eax,LSF_NOH1
	jnz	@f
	or	ecx,TF_ALPN_H1
@@:
	test	eax,LSF_H2
	jz	@f
	or	ecx,TF_ALPN_H2
@@:
	test	eax,LSF_H1FIRST
	jz	@f
	or	ecx,TF_H1FIRST
@@:
	mov	rdx,[r15+H_BUF]
	mov	[rdx+HB_TS+TS_FLAGS],ecx
@@:
	sess_ptr			; `versions 1.2`: 1.3 not taken
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	test	dword [g_listeners+rax+LS_FLAGS],LSF_PGSSL
	jz	@f
	mov	rcx,[r15+H_BUF]			; (`starttls postgres`: ALPN postgresql)
	or	dword [rcx+HB_TS+TS_FLAGS],TF_ALPN_PG
@@:
	test	dword [g_listeners+rax+LS_FLAGS],LSF_NO13
	jz	@f
	mov	rax,[r15+H_BUF]
	or	dword [rax+HB_TS+TS_FLAGS],TF_NO13
@@:
	sess_ptr			; `client_ca`
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	mov	ecx,[g_listeners+rax+LS_CCA]
	mov	eax,[g_listeners+rax+LS_FLAGS]
	test	eax,LSF_CCA
	jz	@f
	mov	r8,[r15+H_BUF]
	or	dword [r8+HB_TS+TS_FLAGS],TF_CCA
	mov	[r8+HB_TS+TS_TKCCA],ecx		; (tickets: these CAs, first | count << 16)
	mov	edx,ecx				; (the first anchor | how many << 16)
	shr	edx,16
	mov	[r8+HB_TS+TS_ANCHORN],edx
	movzx	ecx,cx
	imul	rcx,rcx,PK_SIZE
	lea	rcx,[g_cca+rcx]
	mov	[r8+HB_TS+TS_ANCHOR],rcx
	test	eax,LSF_CCA_REQ
	jz	@f
	or	dword [r8+HB_TS+TS_FLAGS],TF_CCA_REQ
@@:
	mov	dword [r15+H_STATE],HS_TLS_HELLO
; read more of the ClientHello
http_tls_read:
	mov	esi,H_IN_CAP
	sub	esi,[r15+H_INLEN]
	jz	http_tls_close
	mov	edi,[r15+H_INLEN]
	add	rdi,[r15+H_BUF]			; HB_IN is at 0
	mov	ecx,SIDE_CLIENT
	jmp	h_recv

http_tls_close:
	; in the middle of a handshake: it failed, or the client left
	h_rec
	mov	eax,[r15+H_STATE]
	cmp	eax,HS_TLS_HELLO
	jb	.close
	cmp	eax,HS_TLS_ALERT
	jbe	.failed
	cmp	eax,HS_TLS12_FLIGHT
	jb	.close
	cmp	eax,HS_TLS12_FIN2
	ja	.close
.failed:
	mov	dword [r15+H_STATE],0		; (once)
	mov	eax,3
	call	tls_count
.close:
	mov	edi,ebx
	jmp	session_close

; ebx = session, eax = 0 TLS 1.2 done, 1 TLS 1.3 done (and resumed, when its
; ticket was), 3 failed: counted for its listener. Keeps all but rax, rcx.
tls_count:
	push	rdx
	mov	edx,eax
	cmp	edx,1
	ja	@f
	call	alx_tls				; (access log: its version)
	call	cci_done			; (${tls.*}: ccinfo.inc)
@@:
	sess_ptr
	mov	ecx,[rax+S_LST]
	lea	ecx,[rcx*4]
	add	ecx,edx
	inc	qword [g_st_l_tls+rcx*8]
	cmp	edx,1				; done (1.2 or 1.3), and resumed?
	ja	@f
	mov	rax,[r15+H_BUF]
	test	dword [rax+HB_TS+TS_FLAGS],TF_RESUMED
	jz	@f
	sub	ecx,edx
	inc	qword [g_st_l_tls+rcx*8+16]
@@:
	pop	rdx
	ret

; ebx = session, rax = bytes read (http_recv_done in HS_TLS_HELLO).
http_tls_hello_in:
	test	rax,rax
	jle	http_tls_close
	add	[r15+H_INLEN],eax
	mov	edi,ebx
	call	idle_touch
	h_rec
	call	http_tls_edskip			; (0-RTT records before a second hello)
	jc	http_tls_close
	cmp	dword [r15+H_INLEN],0
	je	http_tls_read
	jmp	http_tls_hello_budget		; now, or queued (hsbudget.inc)

; ebx = session, r15 = its record: the handshake on what IN holds
http_tls_hello_go:
	call	http_tls_cred
	mov	rsi,rax
	mov	rdi,[r15+H_BUF]
	mov	rdx,rdi
	lea	r8,[rdi+HB_OUT]
	add	rdi,HB_TS
	mov	ecx,[r15+H_INLEN]
	mov	r9d,H_TLS_ROOM
	call	tls_hello
	call	ja4_take			; (its fingerprint, when computed)
	call	cci_take			; (a resumption's certificate: ccinfo.inc)
	cmp	eax,TH_MORE
	je	http_tls_read
	cmp	eax,TH_WAIT
	je	od_park				; an on-demand certificate is coming
	cmp	eax,TH_TLS12
	jne	@f
	sess_ptr			; `versions 1.3`: a 1.2 client refused
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	test	dword [g_listeners+rax+LS_FLAGS],LSF_NO12
	jz	http_tls12_hello
	mov	rdi,[r15+H_BUF]
	mov	dword [rdi+HB_OUT],0x00030315	; alert, TLS 1.2, length 2:
	mov	word [rdi+HB_OUT+4],0x0202	; fatal
	mov	byte [rdi+HB_OUT+6],70		; protocol_version
	mov	edx,7
	mov	eax,TH_FAIL
@@:
	mov	ecx,HS_TLS_FLIGHT
	cmp	eax,TH_SEND
	je	@f
	mov	ecx,HS_TLS_RETRY
	cmp	eax,TH_RETRY
	je	@f
	mov	ecx,HS_TLS_ALERT
@@:
	mov	[r15+H_STATE],ecx
	test	edx,edx
	jz	http_tls_close			; refused, and nothing to say
	mov	esi,edx
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_OUT
	mov	ecx,SIDE_CLIENT
	jmp	h_send

; a HelloRetryRequest is out (http_send_done in HS_TLS_RETRY): the client's
; second ClientHello
http_tls_retry_sent:
	mov	dword [r15+H_STATE],HS_TLS_HELLO
	call	http_tls_tail			; (a CCS, 0-RTT records)
	call	http_tls_edskip
	jc	http_tls_close
	cmp	dword [r15+H_INLEN],0
	je	http_tls_read
	jmp	http_tls_hello_budget

; r15 = the record: the 0-RTT records a client sent with its first hello, before
; the retry (TF_HRRED), dropped from the front of IN as they come, whole or not
; (one may be larger than IN), ED_SKIP_MAX in all. CF past that.
http_tls_edskip:
	mov	r8,[r15+H_BUF]
	test	dword [r8+HB_TS+TS_FLAGS],TF_HRRED
	jz	.ok
.again:
	mov	eax,[r8+HB_TS+TS_EDREM]		; what is still to come of one begun
	test	eax,eax
	jnz	.drop
	cmp	dword [r15+H_INLEN],5
	jb	.ok
	cmp	byte [r8+HB_IN],23
	jne	.ok
	movzx	eax,word [r8+HB_IN+3]
	rol	ax,8
	add	eax,5
	mov	ecx,[r8+HB_TS+TS_EDTOT]
	add	ecx,eax
	cmp	ecx,ED_SKIP_MAX
	ja	.fail
	mov	[r8+HB_TS+TS_EDTOT],ecx
.drop:
	mov	ecx,[r15+H_INLEN]
	cmp	eax,ecx
	cmovb	ecx,eax				; what IN has of it
	sub	eax,ecx
	mov	[r8+HB_TS+TS_EDREM],eax
	mov	edx,[r15+H_INLEN]
	sub	edx,ecx
	mov	[r15+H_INLEN],edx
	lea	rdi,[r8+HB_IN]
	lea	rsi,[rdi+rcx]
	mov	ecx,edx
	rep	movsb
	test	eax,eax
	jz	.again
.ok:
	clc
	ret
.fail:
	stc
	ret

; r15 = the record: what the client sent after its ClientHello in the same
; read (a CCS, the 0-RTT data that is skipped), the start of its next
; flight, moved to the front of IN and kept. ZF when there is none.
http_tls_tail:
	mov	rax,[r15+H_BUF]
	mov	ecx,[rax+HB_TS+TS_CHTAIL]
	mov	dword [rax+HB_TS+TS_CHTAIL],0
	mov	edx,[r15+H_INLEN]
	cmp	ecx,edx
	jbe	@f
	xor	ecx,ecx
@@:
	mov	[r15+H_INLEN],ecx
	test	ecx,ecx
	jz	.out
	lea	rdi,[rax+HB_IN]
	lea	rsi,[rdi+rdx]
	sub	rsi,rcx
	rep	movsb
	cmp	dword [r15+H_INLEN],0		; (ZF clear)
.out:
	ret

; the flight is out (http_send_done in HS_TLS_FLIGHT): the client's turn
http_tls_flight_sent:
	call	http_tls_tail
; peek at what the client sent after what IN holds
http_tls_peek:
	mov	dword [r15+H_STATE],HS_TLS_FIN
http_tls_peek_on:
	mov	esi,H_IN_CAP + TLS_FIN_SPILL	; (a Finished padded to the most a record
	sub	esi,[r15+H_INLEN]		; holds: OUT's first bytes, unused here)
	jz	http_tls_close
	mov	edi,[r15+H_INLEN]
	add	rdi,[r15+H_BUF]
	mov	ecx,SIDE_CLIENT
	jmp	h_recv_peek

; rax = bytes peeked after IN's H_INLEN (http_recv_done in HS_TLS_FIN):
; take them up to the end of the first record that is not a
; ChangeCipherSpec (the Finished), or all of them while that record's end
; is not known yet.
http_tls_fin_peeked:
	test	rax,rax
	jle	http_tls_close
	mov	edi,ebx
	push	rax
	call	idle_touch
	pop	rax
	h_rec
	mov	rsi,[r15+H_BUF]
	mov	edx,[r15+H_INLEN]
	add	edx,eax				; edx = the end of what is there
	xor	ecx,ecx				; ecx = a record's start
.record:
	mov	eax,edx
	sub	eax,ecx
	cmp	eax,5
	jb	.all
	movzx	eax,word [rsi+rcx+3]
	rol	ax,8
	cmp	eax,TLS_RECORD_MAX + 256	; past what a record may hold: record_overflow
	ja	.overflow			; (RFC 8446 5.2)
	lea	eax,[rcx+rax+5]			; its end
	cmp	eax,H_IN_CAP + TLS_FIN_SPILL
	ja	http_tls_close
	cmp	eax,[r15+H_INLEN]		; (a client certificate takes several: taken already)
	jbe	.past
	cmp	byte [rsi+rcx],20
	jne	.finished
.past:
	mov	ecx,eax
	cmp	ecx,edx
	jb	.record
.all:
	mov	eax,edx
	jmp	.take
.overflow:
	mov	edx,22
	jmp	http_tls_alert
.finished:
	cmp	eax,edx
	jbe	.take
	mov	eax,edx
.take:
	mov	esi,eax
	sub	esi,[r15+H_INLEN]
	mov	eax,HS_TLS_TAKE
	cmp	dword [r15+H_STATE],HS_TLS12_RFIN
	jne	@f
	mov	eax,HS_TLS12_RTAKE		; (a resumed TLS 1.2 client's, the same way)
@@:
	mov	[r15+H_STATE],eax
	mov	edi,[r15+H_INLEN]
	add	rdi,[r15+H_BUF]
	mov	ecx,SIDE_CLIENT
	jmp	h_recv

; rax = bytes taken (http_recv_done in HS_TLS_TAKE)
http_tls_fin_in:
	test	rax,rax
	jle	http_tls_close
	add	[r15+H_INLEN],eax
	mov	rdi,[r15+H_BUF]
	mov	rsi,rdi
	add	rdi,HB_TS
	mov	ecx,[r15+H_INLEN]
	call	tls_finished
	cmp	eax,TH_MORE
	je	http_tls_peek
	cmp	eax,TH_DONE
	jne	.refused			; forged, or an alert
	cmp	edx,[r15+H_INLEN]
	mov	edx,10				; (more after the Finished: unexpected_message)
	jne	.refused
	mov	eax,1				; TLS 1.3, done
	call	tls_count
	mov	rax,[r15+H_BUF]
	mov	rax,[rax+HB_TS+TS_CERT]		; what SNI chose: Host is checked against it
	mov	[r15+H_SNICERT],rax
	mov	r8,[r15+H_BUF]
	test	dword [r8+HB_TS+TS_FLAGS],TF_NST
	jz	http_tls_fin_keys
	; client_ca's ticket (clientauth.inc): the first record under the server's
	; application key, sealed here before the keys go anywhere (to the kernel,
	; from the next sequence on)
	and	dword [r8+HB_TS+TS_FLAGS],not TF_NST
	lea	rdi,[r8+HB_OUT+5]
	mov	dword [rdi],NST_HDR
	mov	eax,[g_tk_life]
	bswap	eax
	mov	[rdi+4],eax
	mov	eax,[r8+HB_TS+TS_TKAGE]
	mov	[rdi+8],eax
	mov	byte [rdi+12],0
	mov	word [rdi+13],NST_TKLEN
	lea	rsi,[r8+HB_TS+TS_TKT]
	add	rdi,15
	mov	ecx,TK_SIZE
	rep	movsb
	mov	word [rdi],0
	lea	rdi,[r8+HB_TS]
	call	tls_records
	mov	r8,[r15+H_BUF]
	lea	rdi,[r8+HB_TS]
	lea	rsi,[r8+HB_OUT]
	mov	edx,NST_MSG
	mov	ecx,22
	call	tls_seal
	h_rec
	mov	dword [r15+H_STATE],HS_TLS_NST
	mov	esi,eax
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_OUT
	mov	ecx,SIDE_CLIENT
	jmp	h_send_raw
.refused:
	; edx = the alert it says (0: none, the client's own came): sealed under the
	; server's application key, which the client reads with once it sent its
	; Finished (RFC 8446 4.4.4, 6.2); then closed
	test	edx,edx
	jz	http_tls_close
	jmp	http_tls_alert

; ebx, r15: a fatal alert edx (RFC 8446 6.2) under the server's application
; key, at the next sequence, then the connection closes (HS_TLS_ALERT).
http_tls_alert:
	push	rdx
	mov	r8,[r15+H_BUF]
	lea	rdi,[r8+HB_TS]
	call	tls_records			; (the keys expanded, if they were not)
	pop	rdx
	mov	r8,[r15+H_BUF]
	lea	rsi,[r8+HB_TXC]
	mov	byte [rsi+5],2			; fatal, its description
	mov	[rsi+6],dl
	lea	rdi,[r8+HB_TS]
	mov	edx,2
	mov	ecx,21
	call	tls_seal
	h_rec
	mov	dword [r15+H_STATE],HS_TLS_ALERT
	mov	esi,eax
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_TXC
	mov	ecx,SIDE_CLIENT
	jmp	h_send_raw

; (the ticket out) the keys: to the kernel, or kept here
http_tls_fin_keys:

	; The keys for the kernel: struct tls12_crypto_info_aes_gcm_128
	; { version, cipher, iv[8] (the IV's last 8), key[16], salt[4] (its
	; first 4), rec_seq[8] }, or tls12_crypto_info_chacha20_poly1305
	; { version, cipher, iv[12], key[32], rec_seq[8] }.
	mov	r8,[r15+H_BUF]
	lea	rsi,[r8+HB_TS+TS_TX_KEY]
	lea	rdi,[r8+HB_KTLS]
	mov	rdx,[r8+HB_TS+TS_TX_SEQ]	; 1 after a ticket
	call	.info
	lea	rsi,[r8+HB_TS+TS_RX_KEY]
	lea	rdi,[r8+HB_KTLS+KTLS_SLOT]
	mov	rdx,[r8+HB_TS+TS_RX_SEQ]
	call	.info
	cmp	dword [g_no_ktls],0
	jne	http_utls_start
	; http listeners keep the records here unless `ktls on`: for request
	; and response traffic the kernel's records cost more (docs/BENCHMARK.md);
	; a tcp listener's bytes go through the kernel and need its TLS
	sess_ptr
	test	dword [rax+S_FLAGS],SF_TLS_HS
	jnz	.kernel
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	lea	rcx,[g_listeners]
	test	dword [rcx+rax+LS_FLAGS],LSF_KTLS
	jz	http_utls_start
.kernel:
	mov	r8,[r15+H_BUF]
	cmp	dword [r8+HB_TS+TS_SUITE],TS13_AES128
	je	@f
	cmp	dword [r8+HB_TS+TS_SUITE],TS13_AES256
	je	.k256
	cmp	dword [g_no_ktls_cp],0		; the kernel has no ChaCha20-Poly1305
	jne	http_utls_start
	jmp	@f
.k256:
	cmp	dword [g_no_ktls_256],0		; nor AES-256-GCM
	jne	http_utls_start
@@:
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.epoll

	; io_uring: three socket commands, linked: the ULP, TX, then RX,
	; whose completion goes on
	mov	dword [r15+H_STATE],HS_TLS_KTLS
	mov	dword [r15+H_ULPERR],0
	mov	edi,OP_H_ULP
	mov	r9d,IPPROTO_TCP
	mov	r10d,TCP_ULP
	lea	r11,[ktls_ulp]
	mov	r8d,4
	call	.sqe
	mov	r11,[r15+H_BUF]
	add	r11,HB_KTLS
	mov	edi,OP_S_OPT
	mov	r9d,SOL_TLS
	mov	r10d,TLS_TX
	call	.len
	call	.sqe
	mov	r11,[r15+H_BUF]
	add	r11,HB_KTLS + KTLS_SLOT
	mov	edi,OP_H_KTLS
	mov	r9d,SOL_TLS
	mov	r10d,TLS_RX
	call	.len
	call	.sqe
	and	byte [rax+SQE_FLAGS],not IOSQE_IO_LINK	; the chain ends here
	ret

; r8d = the length of this connection's crypto_info. Keeps the rest.
.len:
	mov	r8,[r15+H_BUF]
	cmp	dword [r8+HB_TS+TS_SUITE],0
	mov	r8d,KTLS_INFO
	je	@f
	mov	r8d,KTLS_INFO_CP
@@:
	ret

; edi = op, r9d = level, r10d = option, r11 = value, r8d = its length:
; one setsockopt on the client, linked to the next. rax = the SQE.
.sqe:
	push	r8
	push	r9
	push	r10
	push	r11
	mov	esi,ebx
	call	sess_sqe			; rax = SQE, rdx = session
	xor	ecx,ecx
	push	rax
	call	h_sqe_fd
	pop	rax
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	or	byte [rax+SQE_FLAGS],IOSQE_IO_LINK
	mov	byte [rax+SQE_OPCODE],IORING_OP_URING_CMD
	mov	dword [rax+SQE_CMD_OP],SOCKET_URING_OP_SETSOCKOPT
	mov	[rax+SQE_LEVEL],r9d
	mov	[rax+SQE_OPTNAME],r10d
	mov	[rax+SQE_OPTLEN],r8d
	mov	[rax+SQE_OPTVAL],r11
	ret

; rsi = key (16 or 32), IV (12) at +TS_IVOFF; rdx = the next record's
; sequence number; rdi = the crypto info to fill; r8 = the session's
; buffers (the suite). Keeps r8.
.info:
	bswap	rdx				; rec_seq, big endian
	cmp	dword [r8+HB_TS+TS_SUITE],TS13_AES256
	je	.info_256
	cmp	dword [r8+HB_TS+TS_SUITE],TS13_AES128
	jne	.info_cp
	mov	dword [rdi],0x00330304		; TLS 1.3, TLS_CIPHER_AES_GCM_128
	mov	rax,[rsi+TS_IVOFF+4]
	mov	[rdi+4],rax
	movdqu	xmm0,[rsi]
	movdqu	[rdi+12],xmm0
	mov	eax,[rsi+TS_IVOFF]
	mov	[rdi+28],eax
	mov	[rdi+32],rdx
	ret
.info_256:
	mov	dword [rdi],0x00340304		; TLS 1.3, TLS_CIPHER_AES_GCM_256
	mov	rax,[rsi+TS_IVOFF+4]		; iv[8]
	mov	[rdi+4],rax
	movdqu	xmm0,[rsi]			; key[32]
	movdqu	[rdi+12],xmm0
	movdqu	xmm0,[rsi+16]
	movdqu	[rdi+28],xmm0
	mov	eax,[rsi+TS_IVOFF]		; salt[4]
	mov	[rdi+44],eax
	mov	[rdi+48],rdx
	ret
.info_cp:
	mov	dword [rdi],0x00360304		; TLS 1.3, TLS_CIPHER_CHACHA20_POLY1305
	mov	rax,[rsi+TS_IVOFF]		; iv[12]
	mov	[rdi+4],rax
	mov	eax,[rsi+TS_IVOFF+8]
	mov	[rdi+12],eax
	movdqu	xmm0,[rsi]			; key[32]
	movdqu	[rdi+16],xmm0
	movdqu	xmm0,[rsi+16]
	movdqu	[rdi+32],xmm0
	mov	[rdi+48],rdx
	ret

.epoll:
	sess_ptr
	mov	edi,[rax+S_CLIENT]
	push	rdi
	mov	esi,IPPROTO_TCP
	mov	edx,TCP_ULP
	lea	r10,[ktls_ulp]
	mov	r8d,4
	mov	eax,SYS_setsockopt
	syscall
	pop	rdi
	cmp	eax,-ENOENT
	je	.refused			; no tls module: records here from now on
	test	eax,eax
	jnz	http_tls_close			; this connection is gone (ENOTCONN...)
	push	rdi
	mov	esi,SOL_TLS
	mov	edx,TLS_TX
	mov	r10,[r15+H_BUF]
	add	r10,HB_KTLS
	call	.len
	mov	eax,SYS_setsockopt
	syscall
	pop	rdi
	test	eax,eax
	jnz	.tx_refused			; no TX: the socket is still plain TCP
	mov	esi,SOL_TLS
	mov	edx,TLS_RX
	mov	r10,[r15+H_BUF]
	add	r10,HB_KTLS + KTLS_SLOT
	call	.len
	mov	eax,SYS_setsockopt
	syscall
	test	eax,eax
	jnz	http_tls_close			; TX is the kernel's already: no way back
	jmp	http_tls_established
.refused:
	mov	dword [g_no_ktls],1
	jmp	http_utls_start
; the kernel took the ULP but not the keys: no kTLS for this suite, then
.tx_refused:
	mov	rax,[r15+H_BUF]
	jmp	ktls_suite_refused

; completion of the RX key (io_uring): ebx = session, r12d = generation,
; r14 = res (-ECANCELED when an earlier link failed)
on_h_ktls:
	call	sess_complete
	jc	.out
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	h_rec
	test	r14,r14
	jns	http_tls_established
	cmp	r14,-ECANCELED
	jne	http_tls_close			; RX alone failed: TX is the kernel's
	mov	eax,[r15+H_ULPERR]
	cmp	eax,-ENOENT
	je	.no_module
	test	eax,eax
	jnz	http_tls_close			; the ULP failed for this connection only
	mov	rax,[r15+H_BUF]			; (ENOTCONN: the client left); else TX
	jmp	ktls_suite_refused		; refused: for every suite, or for one
.no_module:
	mov	dword [g_no_ktls],1
	jmp	http_utls_start
.closing:
	mov	edi,ebx
	jmp	session_maybe_free
.out:
	ret

; completion of the TLS ULP (io_uring): its result, for on_h_ktls (the
; chain's last completion) to tell a kernel without kTLS (ENOENT) from a
; connection already gone (ENOTCONN).
on_h_ulp:
	call	sess_complete
	jc	.out
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	h_rec
	mov	[r15+H_ULPERR],r14d
	ret
.closing:
	mov	edi,ebx
	jmp	session_maybe_free
.out:
	ret

; ebx = session: the kernel has the keys; requests from here on.
http_tls_established:
	h_rec
	mov	rdi,[r15+H_BUF]
	push	qword [rdi+HB_TS+TS_FLAGS]	; (h2 or not, before the wipe)
	add	rdi,HB_TS			; the kernel has the keys: none kept here
	mov	ecx,TS_PEERL			; (who the client is stays: routes ask)
	call	secure_zero
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_KTLS]
	mov	ecx,2 * KTLS_SLOT
	call	secure_zero
	pop	rcx
	sess_ptr
	test	dword [rax+S_FLAGS],SF_TLS_HS
	jnz	.tcp
	h_rec
	mov	rax,[r15+H_BUF]			; (its close: a close_notify, by the kernel)
	mov	dword [rax+HB_TS+TS_FLAGS],TF_KTLS
	xor	eax,eax
	mov	[r15+H_INLEN],eax
	mov	[r15+H_INOFF],eax
	test	ecx,TF_GOT_H2
	jz	http_next_request
	xor	edi,edi				; ALPN chose h2: the preface comes whole
	jmp	h2_start
.tcp:
	; a tcp listener: now the upstream, bytes both ways in plaintext
	call	pxt_add				; (its PROXY v2 header: the TLS's TLVs, pptls.inc)
	sess_ptr
	and	dword [rax+S_FLAGS],not SF_TLS_HS
	mov	dword [r15+H_STATE],0
	mov	edi,ebx
	call	ph_disarm
	sess_ptr
	mov	dword [rax+S_STATE],ST_CONNECTING	; as accept leaves it: the connect's
	mov	edi,ebx					; completion is told apart by it
	cmp	dword [g_engine],ENGINE_EPOLL
	je	ep_connect
	jmp	session_connect

; Before serving: without the kernel's TLS (the module, "tls") an http
; listener seals its records itself, as it does by default (said once
; when one asked for `ktls on`); a tcp listener that terminates TLS cannot
; (exits with EXIT_CONFIG and why: its bytes move without okena seeing
; them); passthrough never needs it; TLS to backends needs it (said once:
; those backends answer 502).
tls_serve_check:
	push	rbx
	push	r12
	xor	ecx,ecx
	xor	edx,edx				; edx = listeners with tls
	xor	ebx,ebx				; ebx = tcp ones that terminate it
	xor	r12d,r12d			; r12d = http ones with `ktls on`
.listener:
	cmp	ecx,[g_plan_listeners]
	jae	.pools
	imul	rax,rcx,LS_SIZE
	inc	ecx
	cmp	dword [g_listeners+rax+LS_PT],0
	jne	.listener			; passthrough: no keys, no records
	cmp	dword [g_listeners+rax+LS_TLS],0
	je	.listener
	inc	edx
	cmp	dword [g_listeners+rax+LS_KIND],LK_HTTP
	je	.http
	inc	ebx
	jmp	.listener
.http:
	test	dword [g_listeners+rax+LS_FLAGS],LSF_KTLS
	jz	.listener
	inc	r12d
	jmp	.listener
.pools:
	xor	ecx,ecx				; pools with tls { } (upstream kTLS)
.pool:
	cmp	ecx,[g_plan_pools]
	jae	.scanned
	imul	rax,rcx,PL_SIZE
	inc	ecx
	lea	r8,[g_pools]
	cmp	dword [r8+rax+PL_TLS],0
	je	.pool
	or	r12d,1 shl 30
	jmp	.pool
.scanned:
	test	edx,edx
	jnz	@f
	test	r12d,r12d
	jz	.ok
	jmp	.probe_env			; only pools: no ticket keys to make
@@:
	push	rdx
	call	tls_tickets_init		; before the workers fork: one key for all
	pop	rdx
.probe_env:
	; OKENA_KTLS=off: records in user space even with the module (tests,
	; comparisons)
	lea	rdi,[env_okena_ktls]
	mov	esi,env_okena_ktls.len
	call	getenv
	test	rax,rax
	jz	.probe
	cmp	dword [rax],'off'
	je	.no_ktls
.probe:
	; TCP_ULP "tls" on a socket not connected: ENOTCONN when the kernel
	; has it, ENOENT when the module is not loaded
	mov	edi,AF_INET
	mov	esi,SOCK_STREAM
	xor	edx,edx
	mov	eax,SYS_socket
	syscall
	test	eax,eax
	js	.ok				; no socket here: the workers will say
	push	rax
	mov	edi,eax
	mov	esi,IPPROTO_TCP
	mov	edx,TCP_ULP
	lea	r10,[ktls_ulp]
	mov	r8d,4
	mov	eax,SYS_setsockopt
	syscall
	pop	rdi
	push	rax
	mov	eax,SYS_close
	syscall
	pop	rax
	cmp	eax,-ENOENT
	je	.no_ktls
.ok:
	pop	r12
	pop	rbx
	ret
.no_ktls:
	mov	dword [g_no_ktls],1		; the workers forked from here know
	test	ebx,ebx
	jnz	.tcp
	test	r12d,1 shl 30
	jz	@f
	call	log_begin
	out_lit 'no kernel TLS (modprobe tls): pools with tls { } cannot reach their backends (502)'
	call	log_end
@@:
	test	r12d,(1 shl 30) - 1
	jz	.ok
	call	log_begin
	out_lit 'no kernel TLS (modprobe tls): `ktls on` listeners seal their records in user space'
	call	log_end
	jmp	.ok
.tcp:
	call	log_begin
	out_lit 'tls { } on a tcp listener needs kernel TLS, and its module is not loaded: modprobe tls (on the host, for a container)'
.refuse:
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

; ------------------------------------------------- user-space records

; ebx = session, r15 = record, the handshake done: records here from now on.
http_utls_start:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_TLS_HS
	jnz	http_tls_close			; tcp: kTLS or nothing (refused at the start)
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_KTLS			; the keys meant for the kernel
	mov	ecx,2 * KTLS_SLOT
	call	secure_zero
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_TS
	call	tls_records
	h_rec
	xor	eax,eax
	mov	[r15+H_RXC],eax
	mov	[r15+H_PTLEN],eax
	mov	[r15+H_TXLEN],eax
	mov	[r15+H_INLEN],eax
	mov	[r15+H_INOFF],eax
	mov	dword [r15+H_UTLS],1
	mov	rax,[r15+H_BUF]
	test	dword [rax+HB_TS+TS_FLAGS],TF_GOT_H2
	jz	http_next_request
	xor	edi,edi				; ALPN chose h2
	jmp	h2_start

; ebx = session, rax = result: delivered to http_recv_plain (edx = 3) or
; http_send_plain (edx = 4) by the main loop.
macro utls_deliver kind
	mov	edx,kind
	xor	ecx,ecx
	jmp	hep_queue
end macro

; h_recv on the client of a user-space TLS session: rdi = buffer, esi =
; room. Plaintext goes there; the result comes like a socket's.
utls_recv:
	h_rec
	cmp	qword [r15+H_BUF],0		; between requests it held none (epoll:
	jne	@f				; lent buffers, proxy.inc): one now
	push	rcx
	call	lend_acquire
	add	rdi,rax				; (IN's offset, from a base of 0)
	pop	rcx
@@:
	mov	[r15+H_UDST],rdi
	mov	[r15+H_UROOM],esi
; hand over plaintext, open a record, or read ciphertext
utls_rx_step:
	h_rec
	mov	ecx,[r15+H_PTLEN]
	test	ecx,ecx
	jnz	.hand_over
	mov	rdi,[r15+H_BUF]
	lea	rsi,[rdi+HB_RXC]
	add	rdi,HB_TS
	mov	edx,[r15+H_RXC]
	call	tls_open
	h_rec
	cmp	eax,TH_MORE
	je	.read
	cmp	eax,TH_FAIL
	je	http_tls_alert			; (edx: the alert it calls for)
	cmp	r8d,23				; application_data
	jne	.control
	mov	rax,[r15+H_BUF]
	lea	rax,[rax+HB_RXC]
	sub	rsi,rax
	mov	[r15+H_PTOFF],esi
	mov	[r15+H_PTLEN],ecx
	mov	[r15+H_PTEND],edx
	test	ecx,ecx
	jz	.drop				; an empty record
.hand_over:
	cmp	ecx,[r15+H_UROOM]
	jbe	@f
	mov	ecx,[r15+H_UROOM]
@@:
	mov	rdi,[r15+H_UDST]
	mov	rsi,[r15+H_BUF]
	mov	eax,[r15+H_PTOFF]
	lea	rsi,[rsi+HB_RXC+rax]
	add	[r15+H_PTOFF],ecx
	sub	[r15+H_PTLEN],ecx
	mov	eax,ecx
	call	copy_rep
	push	rax
	cmp	dword [r15+H_PTLEN],0
	jne	@f
	call	.drop_record
@@:
	pop	rax
	utls_deliver 3
.drop:
	call	.drop_record
	jmp	utls_rx_step
.read:
	mov	esi,UTLS_RX_CAP
	sub	esi,[r15+H_RXC]
	jz	.fail
	mov	edi,[r15+H_RXC]
	add	rdi,[r15+H_BUF]
	add	rdi,HB_RXC
	xor	ecx,ecx
	jmp	h_recv_raw
.control:
	cmp	r8d,21				; an alert: close_notify, or worse
	je	.alert_in
	cmp	r8d,22				; a handshake message after the handshake
	jne	.unexpected			; (a CCS, an unknown type: no)
	mov	[r15+H_PTEND],edx		; (the record, gone once read)
	mov	dword [r15+H_PTLEN],0
	call	utls_post_handshake		; a KeyUpdate: taken (edx: an alert, 0 none)
	h_rec
	test	edx,edx
	jnz	http_tls_alert
	call	.drop_record
	jmp	utls_rx_step
.unexpected:
	mov	edx,10				; unexpected_message
	jmp	http_tls_alert
.alert_in:
	cmp	ecx,2				; (an alert is two bytes: anything else is
	jne	.unexpected			; not one)
	xor	eax,eax				; the end of the stream
	utls_deliver 3
.fail:
	mov	rax,-1
	utls_deliver 3
; the record whose plaintext is handed over leaves the buffer
.drop_record:
	mov	edx,[r15+H_PTEND]
	mov	ecx,[r15+H_RXC]
	sub	ecx,edx
	mov	[r15+H_RXC],ecx
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_RXC
	lea	rsi,[rdi+rdx]
	rep	movsb
	mov	dword [r15+H_PTLEN],0
	ret

; ciphertext arrived (http_recv_done on the client side): rax = bytes
utls_rx_done:
	test	rax,rax
	jle	.end
	add	[r15+H_RXC],eax
	mov	edi,ebx
	call	idle_touch
	jmp	utls_rx_step
.end:
	utls_deliver 3				; the end of the stream, or an error

; ebx, r15, rsi/ecx = a handshake record's plaintext after the handshake: a
; KeyUpdate (RFC 8446 4.6.3) is taken: the client's next keys, and ours after
; the next data when it asks (TF_KUSEND). edx = the alert anything else calls
; for, 0 none. A KeyUpdate ends its record (5.1); fragmented ones are refused.
utls_post_handshake:
	cmp	ecx,4
	jb	.decode
	cmp	byte [rsi],24			; KeyUpdate
	jne	.unexpected
	cmp	dword [rsi],0x01000018		; its length: 1
	jne	.decode
	cmp	ecx,5
	jb	.decode
	ja	.unexpected			; (more after it in the record)
	movzx	eax,byte [rsi+4]
	cmp	eax,1
	ja	.illegal
	push	rax
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_TS
	call	ku_rx
	pop	rax
	h_rec
	test	eax,eax
	jz	.ok
	mov	rax,[r15+H_BUF]			; update_requested: ours before the next data
	or	dword [rax+HB_TS+TS_FLAGS],TF_KUSEND
.ok:
	xor	edx,edx
	ret
.decode:
	mov	edx,50				; decode_error
	ret
.unexpected:
	mov	edx,10				; unexpected_message
	ret
.illegal:
	mov	edx,47				; illegal_parameter
	ret

; io_uring's send arena: on epoll a connection's records are sealed in the
; worker's scratch and written at once; io_uring's send reads them later, so
; they were sealed in the connection's own area (HB_TXC), a cold place to
; write each record in and for the kernel to read it from (static-h2 on
; io_uring 0.64x epoll, static-tls 0.89x). Slots of the arena take them
; instead, the last freed one first (the one still in the cache). A slot is
; held from the seal until its send is done: whatever points into it names
; it (a send of up to UTLS_TX_CAP bytes never reaches the slot's end). No
; slot free: the connection's own area, as before. Cleartext HTTP/2 on
; io_uring takes them too (h2_send): OUT copied into one is free at once
; for the streams, as epoll's write leaves it; a slot a connection, so as
; many as a worker's busy connections.
TXA_N		:= 1024
TXA_SHIFT	:= 18			; 256 KiB a slot: up to TXA_RECS records
TXA_RECS	:= ((1 shl TXA_SHIFT) - 64) / (TLS_RECORD_MAX + 29)
assert UTLS_TX_CAP + 64 <= 1 shl TXA_SHIFT

; Worker start (before seccomp): the arena's address space (pages come with
; use), its slots all free. No room: g_txa_base -1, no arena.
txa_init:
	xor	edi,edi
	mov	esi,TXA_N shl TXA_SHIFT
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	jb	@f
	mov	rax,-1
@@:
	mov	[g_txa_base],rax
	xor	ecx,ecx
@@:
	mov	edx,TXA_N - 1
	sub	edx,ecx
	mov	[g_txa_free+rcx*4],edx		; slot 0 on top
	mov	byte [g_txa_used+rcx],0
	inc	ecx
	cmp	ecx,TXA_N
	jb	@b
	mov	dword [g_txa_nfree],TXA_N
	ret

; rax = a slot (UTLS_TX_CAP bytes), CF when none. Keeps all but rax.
txa_take:
	mov	rax,[g_txa_base]
	test	rax,rax
	jle	.none				; (0: not started; -1: none)
	push	rcx
	mov	ecx,[g_txa_nfree]
	test	ecx,ecx
	jz	.empty
	dec	ecx
	mov	[g_txa_nfree],ecx
	mov	ecx,[g_txa_free+rcx*4]
	mov	byte [g_txa_used+rcx],1
	shl	rcx,TXA_SHIFT
	add	rax,rcx
	pop	rcx
	clc
	ret
.empty:
	pop	rcx
.none:
	stc
	ret

; rdi = a pointer: its slot freed, when it is one held (anything else: no
; effect). Keeps everything.
txa_release:
	push	rax
	push	rcx
	mov	rcx,[g_txa_base]
	test	rcx,rcx
	jle	.out				; (none yet, or none at all)
	mov	rax,rdi
	sub	rax,rcx
	jb	.out
	cmp	rax,TXA_N shl TXA_SHIFT
	jae	.out
	shr	rax,TXA_SHIFT
	cmp	byte [g_txa_used+rax],0
	je	.out
	mov	byte [g_txa_used+rax],0
	mov	ecx,[g_txa_nfree]
	mov	[g_txa_free+rcx*4],eax
	inc	ecx
	mov	[g_txa_nfree],ecx
.out:
	pop	rcx
	pop	rax
	ret

; h_send on the client of a user-space TLS session: rdi = bytes, esi =
; length. Sealed into records, two at a time, and sent.
utls_send:
	h_rec
	mov	[r15+H_TXP],rdi
	mov	[r15+H_TXLEN],esi
utls_tx_step:
	h_rec
	cmp	dword [r15+H_TXLEN],0
	je	.all_sent
	push	r12
	push	r13
	mov	r12,[r15+H_BUF]
	add	r12,HB_TXC			; r12 = the next record
	cmp	dword [g_engine],ENGINE_EPOLL	; epoll: in the worker's scratch, written at
	je	.scr				; once (the connection's own is a cold place
	push	rax				; to write each record in and read it from);
	sess_ptr				; io_uring too with a normal descriptor
	test	dword [rax+S_FLAGS],SF_RAW
	pop	rax
	jz	.arena
.scr:
	lea	r12,[g_utx_scr]
	jmp	@f
.arena:
	call	txa_take			; io_uring: a slot of the send arena
	jc	@f
	mov	r12,rax
@@:
	mov	[g_utx_start],r12
	mov	r13d,UTLS_TX_RECS
	cmp	r12,[g_txa_base]		; an arena slot holds more of them a send
	jb	@f				; (the connection's own area two): fewer
	mov	rax,[g_txa_base]		; turns, each its data cold again
	add	rax,TXA_N shl TXA_SHIFT
	cmp	r12,rax
	jae	@f
	mov	r13d,TXA_RECS
@@:
	mov	rax,[r15+H_BUF]			; a KeyUpdate the client asked for: ours
	test	dword [rax+HB_TS+TS_FLAGS],TF_KUSEND	; first, under the keys it knows,
	jz	.record				; then the next ones (one data record
	and	dword [rax+HB_TS+TS_FLAGS],not TF_KUSEND	; this time: the room)
	mov	dword [r12+5],0x01000018	; KeyUpdate, update_not_requested
	mov	byte [r12+9],0
	lea	rdi,[rax+HB_TS]
	mov	rsi,r12
	mov	edx,5
	mov	ecx,22
	call	tls_seal
	add	r12,rax
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_TS
	call	ku_tx
	h_rec
	mov	r13d,1
.record:
	mov	ecx,[r15+H_TXLEN]
	cmp	ecx,TLS_RECORD_MAX
	jbe	@f
	mov	ecx,TLS_RECORD_MAX
@@:
	sub	[r15+H_TXLEN],ecx
	mov	edx,ecx
	mov	r8,[r15+H_TXP]			; (sealed from where it is)
	add	[r15+H_TXP],rcx
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_TS
	mov	rsi,r12
	mov	ecx,23
	call	tls_seal_from
	h_rec
	add	r12,rax
	cmp	dword [r15+H_TXLEN],0
	je	.send
	dec	r13d
	jnz	.record
.send:
	lea	rdi,[g_utx_scr]
	cmp	r12,rdi
	jb	.own
	cmp	r12,g_utx_scr + UTLS_TX_CAP + 64
	ja	.own
	; from the scratch: written now; all of it, the send is done; else what
	; is left goes to the connection's own place and waits there
	mov	rsi,r12
	sub	rsi,rdi
	pop	r13
	pop	r12
	push	rsi				; the records' length
	xor	ecx,ecx
	call	hep_fd
	mov	edi,eax
	lea	rsi,[g_utx_scr]
	mov	edx,[rsp]
	push	r8
	push	r9
	push	r10
	mov	r10d,MSG_NOSIGNAL or MSG_DONTWAIT	; send, not write (past the files' layer)
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_sendto
	syscall
	pop	r10
	pop	r9
	pop	r8
	pop	rdx
	test	rax,rax
	jns	@f
	xor	eax,eax				; (an error: the normal path finds it)
@@:
	cmp	rax,rdx
	jb	.rest
	xor	eax,eax				; all out: as hep_try_send says it
	mov	edx,2
	xor	ecx,ecx
	jmp	hep_queue
.rest:
	h_rec
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_TXC
	lea	rsi,[g_utx_scr+rax]
	mov	ecx,edx
	sub	ecx,eax
	push	rdi
	push	rcx
	rep	movsb
	pop	rsi
	pop	rdi
	xor	ecx,ecx
	jmp	h_send_raw
.own:
	mov	rdi,[g_utx_start]		; (HB_TXC, or an arena slot)
	mov	rsi,r12
	sub	rsi,rdi
	pop	r13
	pop	r12
	xor	ecx,ecx
	jmp	h_send_raw
.all_sent:
	xor	eax,eax
	utls_deliver 4

; records went out (http_send_done on the client side): rax = 0 or < 0.
; Their arena slot, if they had one, is free now.
utls_tx_done:
	mov	rdi,[r15+H_SPTR]
	call	txa_release
	mov	qword [r15+H_SPTR],0		; (nothing left that names it)
	test	rax,rax
	jns	utls_tx_step
	utls_deliver 4

; ebx = session: closed, after a close_notify alert to a TLS client (RFC 8446
; 6.1, RFC 5246 7.2.1), so that it can tell the end from a cut (a response the
; close delimits; a TLS 1.2 client keeping its session for a resumption). Only
; where nothing of ours is on its way to the client: an answer done, an idle
; connection. Sealed here and sent raw (records here), or handed to the kernel
; as an alert record (kTLS); then HS_TLS_ALERT closes it.
http_close_notify:
	sess_ptr
	mov	ecx,[rax+S_FLAGS]
	test	ecx,SF_H2S or SF_H3S or SF_MIR or SF_H2C or SF_TLS_HS or SF_TUNNEL
	jnz	.plain
	mov	ecx,[rax+S_LST]			; a TLS listener's (its TS is this connection's)
	imul	rcx,rcx,LS_SIZE
	cmp	dword [g_listeners+rcx+LS_TLS],0
	je	.plain
	h_rec
	mov	rax,[r15+H_BUF]
	test	rax,rax
	jnz	@f
	call	lend_acquire			; (between requests: its keys back first)
@@:
	test	dword [rax+HB_TS+TS_FLAGS],TF_KTLS
	jnz	.ktls
	cmp	dword [r15+H_UTLS],0
	je	.plain
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_TXC]
	mov	word [rsi+5],0x0001		; warning (1), close_notify (0)
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_TS
	mov	edx,2
	mov	ecx,21
	call	tls_seal
	h_rec
	mov	dword [r15+H_STATE],HS_TLS_ALERT
	mov	esi,eax
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_TXC
	mov	ecx,SIDE_CLIENT
	jmp	h_send_raw
.ktls:
	; the kernel seals it: sendmsg with a record type of 21 (TLS_SET_RECORD_TYPE),
	; its msghdr, iovec, cmsg and the two bytes where the keys were (HB_KTLS)
	and	dword [rax+HB_TS+TS_FLAGS],not TF_KTLS
	mov	r8,[r15+H_BUF]
	add	r8,HB_KTLS
	mov	rdi,r8
	mov	ecx,112 / 8
	xor	eax,eax
	rep	stosq
	lea	rax,[r8+64]			; msg_iov: one, the alert
	mov	[r8+16],rax
	mov	qword [r8+24],1
	lea	rax,[r8+80]			; msg_control: one cmsg
	mov	[r8+32],rax
	mov	qword [r8+40],24		; CMSG_SPACE(1)
	lea	rax,[r8+104]
	mov	[r8+64],rax			; iov_base
	mov	qword [r8+72],2			; iov_len
	mov	qword [r8+80],17		; cmsg_len: CMSG_LEN(1)
	mov	dword [r8+88],SOL_TLS		; cmsg_level
	mov	dword [r8+92],1			; TLS_SET_RECORD_TYPE
	mov	byte [r8+96],21			; alert
	mov	word [r8+104],0x0001		; warning, close_notify
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.ktls_epoll
	mov	[r15+H_SPTR],rax		; (h_send_more's, were it cut short)
	mov	dword [r15+H_SLEN],2
	mov	dword [r15+H_SSIDE],SIDE_CLIENT
	mov	dword [r15+H_STATE],HS_TLS_ALERT
	push	r8
	mov	edi,OP_H_SEND_C
	mov	esi,ebx
	call	sess_sqe
	pop	r8
	mov	byte [rax+SQE_OPCODE],IORING_OP_SENDMSG
	mov	[rax+SQE_ADDR],r8
	mov	dword [rax+SQE_LEN],1
	mov	dword [rax+SQE_OP_FLAGS],MSG_NOSIGNAL
	xor	ecx,ecx
	jmp	h_sqe_fd
.ktls_epoll:
	; epoll: at once, not waiting (sendmmsg: one message, its msghdr as is)
	sess_ptr
	mov	edi,[rax+S_CLIENT]
	mov	rsi,r8
	mov	edx,1
	mov	r10d,MSG_DONTWAIT or MSG_NOSIGNAL
	mov	eax,SYS_sendmmsg
	syscall
	mov	edi,ebx
	jmp	session_close
.plain:
	test	byte [g_sbig+rbx],SX_RST_C	; (to be reset: nothing more read)
	jnz	@f
	sess_ptr			; an error on HTTP/1.1 in the clear: lingers
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S or SF_MIR or SF_H2C or SF_TLS_HS or SF_TUNNEL
	jnz	@f
	mov	ecx,[rax+S_LST]
	imul	rcx,rcx,LS_SIZE
	cmp	dword [g_listeners+rcx+LS_TLS],0
	jne	@f
	h_rec
	cmp	dword [r15+H_BODY],BK_LENGTH	; a body not read whole (an answer from a
	jne	.chunked			; kept one: an idempotent replay, the cache)
	cmp	qword [r15+H_REMAIN],0
	jne	http_linger
.chunked:
	cmp	dword [r15+H_BODY],BK_CHUNKED
	je	http_linger
	cmp	dword [r15+H_STATE],HS_ERROR_SEND
	je	http_linger
	cmp	dword [r15+H_STATE],HS_SELF_SEND	; okena's own answer (`respond`, a
	je	http_linger			; redirect) to a request whose body it did not read
@@:
	mov	edi,ebx
	jmp	session_close

; ebx = session, r15 = record, g_hm = a request: CF when the client sent
; SNI and the certificate it got does not name the request's Host
; (domain fronting, or a connection reused for another host): 421.
; Keeps rbx and r12-r15.
http_sni_host_check:
	mov	rax,[r15+H_SNICERT]
	test	rax,rax
	jz	.ok
	lea	rcx,[g_tls]			; (one not of the plan: on demand, TLS-ALPN-01's)
	cmp	rax,rcx
	jb	.ok
	add	rcx,TL_SIZE * MAX_TLS
	cmp	rax,rcx
	jae	.ok
	lea	rcx,[g_hm]
	mov	edx,[rcx+HM_HOST]
	cmp	edx,-1
	je	.ok
	imul	rdx,rdx,HF_SIZE
	lea	rdx,[rcx+HM_HDRS+rdx]
	mov	rsi,[rdx+HF_VALUE]
	mov	edx,[rdx+HF_VLEN]
	mov	ecx,edx				; without the port
@@:
	test	ecx,ecx
	jz	.portless
	dec	ecx
	cmp	byte [rsi+rcx],']'
	je	.portless
	cmp	byte [rsi+rcx],':'
	jne	@b
	mov	edx,ecx
.portless:
	test	edx,edx
	jz	.ok
	cmp	byte [rsi+rdx-1],'.'
	jne	@f
	dec	edx
@@:
	cmp	rax,[g_shc_cert]		; as the last one that went together?
	jne	.look
	cmp	edx,[g_shc_len]
	jne	.look
	push	rax
	push	rsi
	push	rdx
	lea	rdi,[g_shc_host]
	call	mem_eq
	mov	ecx,eax
	pop	rdx
	pop	rsi
	pop	rax
	test	ecx,ecx
	jnz	.ok
.look:
	push	rax
	push	rsi
	push	rdx
	mov	rdi,rax
	call	tls_cert_named			; rax = the name's entry, rdx = its sibling
	mov	r8,rdx
	pop	rdx
	pop	rsi
	pop	rcx
	cmp	rax,rcx
	je	.keep
	test	rax,rax
	jz	@f
	cmp	r8,rcx				; dual certificates: the client got the sibling
	je	.keep
@@:
	stc
	ret
.keep:
	cmp	edx,64				; (remembered, when it fits)
	ja	.ok
	mov	[g_shc_cert],rcx
	mov	[g_shc_len],edx
	lea	rdi,[g_shc_host]
	mov	ecx,edx
	rep	movsb
.ok:
	clc
	ret

; ebx = session, rax = bytes read (http_recv_done in HS_PT_HELLO): once the
; ClientHello is whole, the pool its server_name names, a connection
; there, and what was read goes first (SF_PREFIX).
http_pt_in:
	test	rax,rax
	jle	http_tls_close
	add	[r15+H_INLEN],eax
	mov	edi,ebx
	call	idle_touch
	h_rec
	mov	rdi,[r15+H_BUF]
	mov	esi,[r15+H_INLEN]
	lea	rdx,[rdi+HB_OUT]
	call	tls_sni_peek
	h_rec
	cmp	eax,TH_MORE
	je	http_tls_read
	cmp	eax,TH_DONE
	jne	http_tls_close			; not TLS
	push	rsi
	push	rcx
	sess_ptr
	mov	edx,[rax+S_LST]
	imul	rdx,rdx,LS_SIZE
	mov	edi,[g_listeners+rdx+LS_PT]
	pop	rcx
	pop	rsi
	call	tls_passthrough_pool
	cmp	eax,-1
	je	http_tls_close			; no line for that name: default reject
	mov	r8d,eax
	sess_ptr
	mov	[rax+S_POOL],r8d
	and	dword [rax+S_FLAGS],not SF_TLS_HS
	or	dword [rax+S_FLAGS],SF_PREFIX
	h_rec
	mov	dword [r15+H_STATE],0
	mov	dword [r15+H_INOFF],0
	mov	edi,ebx
	call	ph_disarm
	sess_ptr
	mov	dword [rax+S_STATE],ST_CONNECTING	; as accept leaves it: the connect's
	mov	edi,ebx					; completion is told apart by it
	cmp	dword [g_engine],ENGINE_EPOLL
	je	ep_connect
	jmp	session_connect

; rax = the session's buffers: the kernel took the ULP but not this suite's keys:
; AES-128-GCM refused is no kTLS at all; ChaCha20-Poly1305 or AES-256-GCM, that
; one alone. The records here from now on.
bss
	g_no_ktls_256	dd ?			; the kernel has no AES-256-GCM for TLS
end bss
ktls_suite_refused:
	mov	ecx,[rax+HB_TS+TS_SUITE]
	cmp	ecx,TS13_AES128
	jne	@f
	mov	dword [g_no_ktls],1
	jmp	http_utls_start
@@:
	cmp	ecx,TS13_AES256
	jne	@f
	mov	dword [g_no_ktls_256],1
	jmp	http_utls_start
@@:
	mov	dword [g_no_ktls_cp],1
	jmp	http_utls_start

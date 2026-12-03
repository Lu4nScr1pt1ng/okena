; HTTP/3 to backends (`protocol h3`): okena a QUIC client of its servers.
;
; A client connection is a QUIC connection of server.inc (SF_QC) with
; QF_CLIENT: the same packet protection, loss recovery, congestion control,
; flow control and streams, the roles turned where they differ:
;
;   it is made here (qcc_new), not by a datagram: our connection ID (in the
;       worker's hash, which finds the server's answers), a first
;       Destination Connection ID of 8 random bytes (the Initial keys come
;       from it; the server's own ID replaces it with its first packet), the
;       server as its peer, a socket of the worker's own (qcc_sockets: one
;       a family, unbound, its port the kernel's, read with the listeners'
;       and answering nobody unknown);
;   its TLS is src/tls/client.inc's in QUIC mode (ALPN h3, our transport
;       parameters): the ClientHello in Initial CRYPTO frames, padded to
;       1200 bytes; the ServerHello (Initial) gives the handshake keys; the
;       server's flight (Handshake) is verified as the TLS upstreams' are
;       (tls_peer_ok: the pool's anchors, the validity window, the SNI); our
;       Finished goes back, the 1-RTT keys are in (QF_CAPP), the server's
;       HANDSHAKE_DONE confirms it (QF_DONE);
;   its peer's transport parameters (from EncryptedExtensions) are read as a
;       client reads them: what limits our sends on the streams we open is
;       the server's initial_max_stream_data_bidi_remote, and how many we
;       may open its initial_max_streams_bidi.
;
; A client's crypto areas reuse the server's flight room (QC_TLSOUT): its
; own flight is a ClientHello and a Finished, the server's flight it reads
; is the larger one (its certificates).

QF_CLIENT	:= 1 shl 12			; QC_FLAGS: we are the client of this connection
QF_CAPP		:= 1 shl 13			; a client's 1-RTT keys are in (the server Finished verified)
QF_HSIN		:= 1 shl 14			; a client's: the server's flight was taken
QF_DCIDSET	:= 1 shl 15			; a client's: the server's own ID replaced our first

QC_MAXS_PEER	:= 1192				; q: a client's: bidi streams the server allows
QC_NEXTBIDI	:= 1200				; q: a client's next request stream (0, 4, 8...)
QC_NEXTUNI	:= 1208				; q: and unidirectional one (2, 6, 10...)
assert QC_NEXTUNI + 8 <= QC_FIELDS_END
assert QC_SCRED + 8 <= QC_MAXS_PEER

QCC_OUT		:= QC_TLSOUT			; our crypto: ClientHello | Finished (qc_build's layout)
QCC_OUTCAP	:= 4096
QCC_TC		:= QC_TLSOUT + 4096		; the TLS client's state
QCC_RXHS	:= QC_TLSOUT + 16384		; the server's Handshake CRYPTO bytes
QCC_RXHSCAP	:= 32768
QCC_RXBM	:= QCC_RXHS + QCC_RXHSCAP	; which of them came, a bit each
QCC_SCR		:= QCC_RXBM + QCC_RXHSCAP / 8	; scratch: a record for tlsc, its output
QCC_SCRCAP	:= QC_STREAMS - QCC_SCR
assert QCC_TC + TC_FULL <= QCC_RXHS
assert QCC_SCRCAP >= 8192

bss
	g_qs_cli	rd QS_MAX		; a socket slot of our own (a client's), not a listener's
	g_qcc_slot	rd 2			; the worker's: IPv4's, IPv6's (+ 1, 0 none)
	align 8
	g_qd_scid	dq ?			; qs_datagram: the long header's Source Connection ID
	g_qd_scidl	dd ?			; (its length)
end bss

; our transport parameters (the initial_source_connection_id follows, 8
; bytes): max_idle_timeout 30 s, initial_max_data 16 MiB, a stream we open
; 32 KiB (its window opens as the response is read: h3u.inc), the server's unidirectional ones (control, QPACK) 64 KiB each,
; three of those
rodata
qcc_tp	db 0x01, 4, 0x80, 0x00, 0x75, 0x30
	db 0x04, 4, 0x81, 0x00, 0x00, 0x00
	db 0x05, 4, 0x80, 0x00, 0x80, 0x00			; (U3_WIN: what a request's queue takes)
	db 0x07, 4, 0x80, 0x01, 0x00, 0x00
	db 0x09, 1, 3
	db 0x0F, 8
qcc_tp_len = $ - qcc_tp
end rodata
assert qcc_tp_len + 8 <= 64

; the worker's start (qs_worker_init, before seccomp): its client sockets,
; when a pool speaks HTTP/3
qcc_sockets:
	cmp	dword [g_plan_h3u],0
	je	.out
	mov	edi,AF_INET
	call	.one
	mov	[g_qcc_slot],eax
	mov	edi,AF_INET6
	call	.one
	mov	[g_qcc_slot+4],eax
.out:
	ret
; edi = family: eax = its slot + 1, 0 none
.one:
	mov	esi,SOCK_DGRAM or SOCK_NONBLOCK or SOCK_CLOEXEC
	xor	edx,edx
	mov	eax,SYS_socket
	syscall
	test	eax,eax
	js	.none
	mov	ecx,[g_qs_n]
	cmp	ecx,QS_MAX
	jae	.close
	mov	[g_qs_fd+rcx*4],eax
	mov	dword [g_qs_lst+rcx*4],0	; (never asked: a client slot's datagrams
	mov	dword [g_qs_cli+rcx*4],1	; go to the connections they name, or nowhere)
	inc	dword [g_qs_n]
	push	rcx
	mov	edi,ecx
	call	qs_watch
	pop	rax
	inc	eax
	ret
.close:
	mov	edi,eax
	mov	eax,SYS_close
	syscall
.none:
	xor	eax,eax
	ret

; edi = the session asking, esi = a server (g_servers index): a new client
; connection to it, its ClientHello on its way. eax = its session, NIL when
; none could be made (no slot, no socket of the family, a handshake that
; could not start).
qcc_new:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	push	rbp
	mov	r12d,edi			; the asking session
	imul	r13,rsi,SV_SIZE
	lea	rax,[g_servers]
	add	r13,rax				; the server
	xor	eax,eax				; its family's socket
	cmp	dword [r13+SV_FAMILY],AF_INET6
	jne	@f
	mov	eax,1
@@:
	mov	ebp,[g_qcc_slot+rax*4]
	test	ebp,ebp
	jz	.none
	dec	ebp
	call	session_alloc
	cmp	eax,NIL
	je	.none
	mov	ebx,eax
	mov	eax,r12d			; counted on its listener, its pool's
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	r14,rax				; (the asking session)
	mov	ecx,[r14+S_LST]
	inc	dword [g_ls_active+rcx*4]
	inc	dword [g_active]
	sess_ptr
	mov	dword [rax+S_STATE],ST_OPEN
	mov	dword [rax+S_INFL],0
	mov	dword [rax+S_FLAGS],SF_QC
	mov	dword [rax+S_CLIENT],-1
	mov	ecx,[r14+S_LST]
	mov	[rax+S_LST],ecx
	mov	dword [rax+S_TRIES],0
	mov	dword [rax+S_SERVER],NIL
	mov	dword [rax+S_CU_BID],NIL
	mov	dword [rax+S_UC_BID],NIL
	mov	dword [rax+S_PH_KIND],0
	mov	ecx,[g_tick]
	mov	[rax+S_LAST],ecx
	mov	ecx,[r14+S_POOL]
	mov	[rax+S_POOL],ecx
	mov	r12d,ecx			; (its pool: qc_regs takes r14)
	mov	ecx,[rax+S_GEN]
	push	rcx
	mov	edi,ebx
	call	idle_append
	qc_regs
	mov	rdi,r15				; the fields, the spaces, the logs: zero
	mov	ecx,QC_TS / 8
	xor	eax,eax
	rep	stosq
	call	qsp_of				; the sent packets' records
	mov	rdi,rax
	mov	ecx,3 * SP_N * SP_SIZE / 8
	xor	eax,eax
	rep	stosq
	lea	rdi,[r15+QC_CRBM]		; which crypto bytes came: Initial
	mov	ecx,CH_MAX / 8 / 8
	rep	stosq
	lea	rdi,[r15+QCC_RXBM]		; and Handshake
	mov	ecx,QCC_RXHSCAP / 8 / 8
	rep	stosq
	pop	rcx
	mov	[r15+QC_GEN],ecx
	mov	dword [r15+QC_LW_SESS],NIL
	mov	eax,ebx				; its record names its buffers
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	[rax+H_BUF],r15
	mov	[r15+QC_SOCK],ebp
	mov	dword [r15+QC_VER],QUIC_V1
	mov	dword [r15+QC_STATE],QCS_HS
	mov	dword [r15+QC_FLAGS],QF_CLIENT or QF_VALID	; (no amplification limit on us)
	lea	rdi,[r15+QC_PEER]		; the server
	mov	rsi,r13
	mov	ecx,28
	rep	movsb
	mov	eax,[r13+SV_SALEN]
	mov	[r15+QC_PEERLEN],eax
	call	peer_ptr			; its side record: the server's address
	mov	rdi,rax
	mov	rsi,r13
	mov	ecx,28
	rep	movsb
	mov	dword [rax+P_SLOT],-1
	xor	eax,eax
	mov	[r15+QC_SPLOW],rax
	mov	[r15+QC_SPLOW+8],rax
	mov	[r15+QC_SPLOW+16],rax
	mov	rax,-1
	mov	[r15+QC_PS+0*PS_SIZE+PS_LARGEST],rax
	mov	[r15+QC_PS+1*PS_SIZE+PS_LARGEST],rax
	mov	[r15+QC_PS+2*PS_SIZE+PS_LARGEST],rax
	mov	dword [r15+QC_MTU],QUIC_MTU_MIN
	mov	qword [r15+QC_CWND],QUIC_CWND0
	mov	rax,1 shl 62
	mov	[r15+QC_SSTH],rax
	mov	qword [r15+QC_SRTT],333000	; RFC 9002: the initial RTT
	mov	qword [r15+QC_RTTVAR],166500
	mov	qword [r15+QC_NEXTBIDI],0
	mov	qword [r15+QC_NEXTUNI],2
	cmp	dword [g_plan_qcc],0
	je	@f
	or	dword [r15+QC_FLAGS],QF_BBR
@@:
	; connection IDs: ours (named by it in the worker's hash), and a first
	; one for the server, random (the Initial keys come from it)
	lea	rdi,[r15+QC_SCID]
	mov	esi,8
	xor	edx,edx
	mov	eax,SYS_getrandom
	syscall
	lea	rdi,[r15+QC_SCID]
	call	qc_cid_brand
	lea	rdi,[r15+QC_DCID]
	mov	esi,8
	xor	edx,edx
	mov	eax,SYS_getrandom
	syscall
	mov	dword [r15+QC_DCIDLEN],8
	mov	rax,[r15+QC_DCID]
	mov	[r15+QC_ODCID],rax
	mov	dword [r15+QC_ODCIDLEN],8
	; Initial keys: ours (tx) the client's, the server's ours to read
	qc_key	QL_INIT, 1
	mov	rdi,rax
	qc_key	QL_INIT, 0
	mov	rsi,rax
	lea	rdx,[r15+QC_ODCID]
	mov	ecx,8
	mov	r8d,QUIC_V1
	call	quic_initial
	; the ClientHello: QUIC mode (ALPN h3, our transport parameters), the
	; pool's SNI when it has one
	lea	rdi,[g_tlsc_qtp]
	lea	rsi,[qcc_tp]
	mov	ecx,qcc_tp_len
	rep	movsb
	mov	rax,[r15+QC_SCID]
	mov	[rdi],rax
	mov	dword [g_tlsc_qtplen],qcc_tp_len + 8
	mov	dword [g_tlsc_quic],1
	mov	eax,r12d
	imul	rax,rax,PL_SIZE
	lea	rcx,[g_pools]
	add	rcx,rax
	lea	rdi,[r15+QCC_TC]
	lea	rsi,[r15+QCC_SCR]
	mov	rdx,[rcx+PL_TLS_SNI]
	mov	ecx,[rcx+PL_TLS_SNILEN]
	call	tlsc_client_hello
	mov	dword [g_tlsc_quic],0
	sub	eax,5				; (the record's header: CRYPTO carries the message)
	jbe	.failed
	cmp	eax,QCC_OUTCAP - 64
	ja	.failed
	mov	[r15+QC_CS_LEN+0],eax
	mov	ecx,eax
	lea	rsi,[r15+QCC_SCR+5]
	lea	rdi,[r15+QCC_OUT]
	rep	movsb
	; named by our ID, listed, on its way
	lea	rdi,[r15+QC_SCID]
	mov	esi,8
	call	qh_add
	mov	eax,[g_qc_head]
	mov	[r15+QC_LINK],eax
	mov	dword [r15+QC_PLINK],0
	test	eax,eax
	jz	@f
	dec	eax
	shl	rax,HB_SHIFT
	add	rax,[g_hbuf_base]
	lea	ecx,[rbx+1]
	mov	[rax+QC_PLINK],ecx
@@:
	lea	eax,[rbx+1]
	mov	[g_qc_head],eax
	inc	dword [g_qc_count]
	or	dword [r15+QC_FLAGS],QF_LINKED
	call	qc_dirty
	mov	eax,ebx
	jmp	.out
.failed:
	mov	edi,ebx				; (the session goes: nothing of it is out)
	call	session_close
.none:
	mov	eax,NIL
.out:
	pop	rbp
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; qc_crypto_in for a client connection (it jumps here): r15 = connection,
; edi = level, rsi = the bytes, rcx = their offset, rdx = their length. CF:
; the connection fails (QC_ERR says why). Keeps rbx, r12-r15.
qcc_crypto_in:
	push	rbx
	push	r12
	push	r13
	push	r14
	sub	rsp,8
	mov	r12d,edi
	cmp	r12d,QL_APP			; (a NewSessionTicket: not kept)
	je	.ok
	lea	r13,[r15+QC_CRX]
	lea	r14,[r15+QC_CRBM]
	mov	eax,CH_MAX
	cmp	r12d,QL_HS
	jne	@f
	lea	r13,[r15+QCC_RXHS]
	lea	r14,[r15+QCC_RXBM]
	mov	eax,QCC_RXHSCAP
@@:
	lea	r8,[rcx+rdx]
	cmp	r8,rax
	ja	.exceeded
	lea	rdi,[r13+rcx]			; the bytes, and their marks
	push	rcx
	mov	rcx,rdx
	rep	movsb
	pop	rcx
	mov	r9,rcx
.mark:
	cmp	r9,r8
	jae	.advance
	mov	rax,r9
	shr	rax,3
	mov	r10d,r9d
	and	r10d,7
	bts	dword [r14+rax],r10d
	inc	r9
	jmp	.mark
.advance:
	mov	r9d,[r15+QC_CR_END+r12*4]
	mov	r10d,r9d
.adv:
	mov	eax,r9d
	shr	eax,3
	mov	ecx,r9d
	and	ecx,7
	movzx	eax,byte [r14+rax]
	bt	eax,ecx
	jnc	@f
	inc	r9d
	jmp	.adv
@@:
	mov	[r15+QC_CR_END+r12*4],r9d
	cmp	r9d,r10d
	je	.ok				; nothing new in order
	cmp	r12d,QL_HS
	je	.flight
	; Initial: the ServerHello, whole?
	test	dword [r15+QC_FLAGS],QF_HELLO
	jnz	.ok
	cmp	r9d,4
	jb	.ok
	mov	eax,[r13]
	bswap	eax
	mov	ecx,eax
	shr	ecx,24
	cmp	ecx,2				; ServerHello
	jne	.tls_failed
	and	eax,0xFFFFFF
	add	eax,4
	cmp	eax,r9d
	ja	.ok
	cmp	eax,QCC_SCRCAP / 2 - 5
	ja	.tls_failed
	; as a record for tlsc (it reads records): the handshake keys from it
	lea	rdi,[r15+QCC_SCR]
	mov	dword [rdi],0x00030316
	mov	edx,eax
	xchg	al,ah
	mov	[rdi+3],ax
	add	rdi,5
	mov	rsi,r13
	mov	ecx,edx
	rep	movsb
	mov	dword [g_tlsc_quic],1
	lea	rdi,[r15+QCC_TC]
	lea	rsi,[r15+QCC_SCR]
	add	edx,5
	lea	rcx,[r15+QCC_SCR+QCC_SCRCAP/2]
	call	tlsc_server_flight
	mov	dword [g_tlsc_quic],0
	test	eax,eax
	jz	.tls_failed
	qc_key	QL_HS, 0			; the server's (ours to read)
	mov	rdi,rax
	lea	rsi,[r15+QCC_TC+TC_SHT]
	mov	edx,[r15+QC_VER]
	xor	ecx,ecx
	call	quic_keys
	qc_key	QL_HS, 1			; ours
	mov	rdi,rax
	lea	rsi,[r15+QCC_TC+TC_CHT]
	mov	edx,[r15+QC_VER]
	xor	ecx,ecx
	call	quic_keys
	or	dword [r15+QC_FLAGS],QF_HELLO
	jmp	.ok
.flight:
	; Handshake: the server's flight whole (it ends on its Finished)?
	test	dword [r15+QC_FLAGS],QF_HSIN
	jnz	.ok
	test	dword [r15+QC_FLAGS],QF_HELLO
	jz	.ok				; (before the ServerHello: cannot be)
	mov	rsi,r13
	mov	edx,r9d
	call	tlsc_flight_complete
	test	eax,eax
	jz	.ok
	or	dword [r15+QC_FLAGS],QF_HSIN
	call	qcc_peer_tp			; its transport parameters (EncryptedExtensions)
	jc	.tp_error
	mov	dword [g_tlsc_quic],1
	lea	rdi,[r15+QCC_TC]		; CertificateVerify, Finished
	mov	rsi,r13
	mov	edx,[r15+QC_CR_END+4]
	call	tlsc_verify
	test	eax,eax
	jz	.bad_cert
	call	qcc_pool			; rcx = the pool: its anchors, times, SNI
	lea	rdi,[r15+QCC_TC]
	lea	rsi,[r15+QCC_SCR]
	call	tls_peer_ok
	test	eax,eax
	jz	.bad_cert
	lea	rdi,[r15+QCC_TC]		; our Finished; the 1-RTT secrets
	lea	rsi,[r15+QCC_SCR]
	call	tlsc_finish
	mov	dword [g_tlsc_quic],0
	test	eax,eax
	jz	.bad_cert
	mov	eax,[r15+QC_CS_LEN+0]		; the Finished, after the ClientHello,
	lea	rdi,[r15+QCC_OUT+rax]		; for Handshake CRYPTO frames: its
	mov	dword [rdi],0x20000014		; header (TC_FIN holds the HMAC alone)
	add	rdi,4
	lea	rsi,[r15+QCC_TC+TC_FIN]
	mov	ecx,32
	rep	movsb
	mov	dword [r15+QC_CS_LEN+4],36
	qc_key	QL_APP, 0
	mov	rdi,rax
	lea	rsi,[r15+QCC_TC+TC_QSAP]
	mov	edx,[r15+QC_VER]
	xor	ecx,ecx
	call	quic_keys
	qc_key	QL_APP, 1
	mov	rdi,rax
	lea	rsi,[r15+QCC_TC+TC_QCAP]
	mov	edx,[r15+QC_VER]
	xor	ecx,ecx
	call	quic_keys
	or	dword [r15+QC_FLAGS],QF_CAPP
	call	qc_established			; streams, flow control (the server's parameters)
	call	h3u_ready			; the requests waiting for it go
	jmp	.ok
.bad_cert:
	mov	dword [g_tlsc_quic],0
	mov	qword [r15+QC_ERR],0x12A	; CRYPTO_ERROR: bad_certificate (42)
	jmp	.fail
.tls_failed:
	mov	dword [g_tlsc_quic],0
	mov	qword [r15+QC_ERR],0x128	; CRYPTO_ERROR: handshake_failure (40)
	jmp	.fail
.tp_error:
	mov	qword [r15+QC_ERR],8		; TRANSPORT_PARAMETER_ERROR
	jmp	.fail
.exceeded:
	mov	qword [r15+QC_ERR],0x0D		; CRYPTO_BUFFER_EXCEEDED
.fail:
	stc
	jmp	.out
.ok:
	clc
.out:
	lea	rsp,[rsp+8]
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; r15 = a client connection: rcx = its pool. Keeps all but rax, rcx.
qcc_pool:
	mov	eax,ebx
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	eax,[rax+S_POOL]
	imul	rax,rax,PL_SIZE
	lea	rcx,[g_pools]
	add	rcx,rax
	ret

; r15 = a client connection, the server's flight in QCC_RXHS: its transport
; parameters (EncryptedExtensions' quic_transport_parameters) to QT_TPC, for
; qc_established, checked as a client checks a server's: once each, the
; integers in range, its initial_source_connection_id the one it gave us
; and its original_destination_connection_id our first DCID. CF: missing
; or wrong. Keeps rbx, r12-r15.
qcc_peer_tp:
	push	rbx
	push	r12
	lea	rsi,[r15+QCC_RXHS]		; the first message: EncryptedExtensions
	cmp	byte [rsi],8
	jne	.bad
	mov	eax,[rsi]
	bswap	eax
	and	eax,0xFFFFFF
	lea	rdx,[rsi+4+rax]			; its end
	add	rsi,4
	movzx	eax,word [rsi]			; the extensions' length
	xchg	al,ah
	add	rsi,2
	lea	rax,[rsi+rax]
	cmp	rax,rdx
	ja	.bad
	mov	rdx,rax
.ext:
	lea	rax,[rsi+4]
	cmp	rax,rdx
	ja	.bad				; (none: a QUIC server must send them)
	movzx	eax,word [rsi]
	xchg	al,ah
	movzx	ecx,word [rsi+2]
	xchg	cl,ch
	add	rsi,4
	lea	r8,[rsi+rcx]
	cmp	r8,rdx
	ja	.bad
	cmp	eax,57				; quic_transport_parameters
	je	.found
	mov	rsi,r8
	jmp	.ext
.found:
	cmp	ecx,QT_TPC_MAX
	ja	.bad
	mov	[r15+QC_QT+QT_TPCLEN],ecx
	lea	rdi,[r15+QC_QT+QT_TPC]
	push	rsi
	push	rcx
	rep	movsb
	pop	rcx
	pop	rsi
	; checked: each once; the IDs the server must give (RFC 9000 7.3)
	lea	rdx,[rsi+rcx]
	xor	ebx,ebx				; ids below 64 seen
	xor	r12d,r12d			; bit 0: initial_source_connection_id good,
.param:						; bit 1: original_destination_connection_id good
	cmp	rsi,rdx
	jae	.end
	call	qv_read
	jc	.bad
	mov	r8,rax
	call	qv_read
	jc	.bad
	mov	r9,rax
	lea	r10,[rsi+rax]
	cmp	r10,rdx
	ja	.bad
	cmp	r8,64
	jae	.next
	bts	rbx,r8
	jc	.bad
	cmp	r8,0x00				; original_destination_connection_id: our first
	jne	@f
	cmp	r9,8
	jne	.bad
	mov	rax,[rsi]
	cmp	rax,[r15+QC_ODCID]
	jne	.bad
	or	r12d,2
	jmp	.next
@@:
	cmp	r8,0x0F				; initial_source_connection_id: the one its
	jne	@f				; packets carry (QC_DCID by now)
	cmp	r9d,[r15+QC_DCIDLEN]
	jne	.bad
	push	rsi
	push	rdx
	lea	rdi,[r15+QC_DCID]
	mov	edx,r9d
	call	mem_eq
	pop	rdx
	pop	rsi
	test	eax,eax
	jz	.bad
	or	r12d,1
	jmp	.next
@@:
	cmp	r8,0x08				; initial_max_streams_bidi: how many
	jne	.next				; requests at once
	push	rdx
	mov	rdx,r10
	call	qv_read
	pop	rdx
	jc	.bad
	mov	rcx,1 shl 60
	cmp	rax,rcx
	ja	.bad
	mov	[r15+QC_MAXS_PEER],rax
.next:
	mov	rsi,r10
	jmp	.param
.end:
	cmp	r12d,3
	jne	.bad
	clc
	jmp	.out
.bad:
	stc
.out:
	pop	r12
	pop	rbx
	ret

; qc_packet, a client's Initial opened: the server's Source Connection ID
; (g_qd_scid) is the Destination Connection ID of our packets from now on,
; taken once (RFC 9000 7.2). Keeps all but rax, rcx, rsi, rdi.
qcc_take_dcid:
	test	dword [r15+QC_FLAGS],QF_DCIDSET
	jnz	.out
	mov	ecx,[g_qd_scidl]
	cmp	ecx,20
	ja	.out
	or	dword [r15+QC_FLAGS],QF_DCIDSET
	mov	[r15+QC_DCIDLEN],ecx
	mov	rsi,[g_qd_scid]
	lea	rdi,[r15+QC_DCID]
	rep	movsb
.out:
	ret

; a client's HANDSHAKE_DONE came (qc_app_frame): the handshake is confirmed
; (RFC 9001 4.1.2), its data needs no more sending nor acknowledging. r15 =
; connection. Keeps all but rax.
qcc_confirmed:
	test	dword [r15+QC_FLAGS],QF_DONE
	jnz	.out
	test	dword [r15+QC_FLAGS],QF_CAPP
	jz	.out				; (before our Finished: cannot be, ignored)
	or	dword [r15+QC_FLAGS],QF_DONE
	mov	dword [r15+QC_STATE],QCS_EST
	mov	eax,[r15+QC_CS_LEN+0]
	mov	[r15+QC_CS_SENT+0],eax
	mov	eax,[r15+QC_CS_LEN+4]
	mov	[r15+QC_CS_SENT+4],eax
	mov	dword [r15+QC_ACKED_ALL+0],1
	mov	dword [r15+QC_ACKED_ALL+4],1
.out:
	ret

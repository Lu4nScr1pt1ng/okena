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
QF_C0		:= 1 shl 16			; a client's 0-RTT: its keys at QC_K0, the streams
						; set up from the server's remembered parameters
QF_C0OK		:= 1 shl 17			; and the server took it (early_data in its EE)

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
; after a Retry (qcc_retry), at the end of the room before QCC_RXHS
QCC_RTRY	:= QCC_RXHS - 1024		; d: 1 once one was taken (only one is)
QCC_RSCIDLEN	:= QCC_RTRY + 4			; d: its Source Connection ID (retry_source_
QCC_RSCID	:= QCC_RTRY + 8			; 20: connection_id must say it)
QCC_TOKLEN	:= QCC_RTRY + 28		; d: its token, our Initials carry it
QCC_TOK		:= QCC_RTRY + 32
QCC_TOKCAP	:= 512
QCC_PIDLE	:= QCC_TOK + QCC_TOKCAP		; d: the server's max_idle_timeout, s (0 none)
QCC_LASTRX	:= QCC_PIDLE + 4		; d: g_tick of its last packet (h3u_idle)
QCC_NSTOFF	:= QCC_PIDLE + 8		; d: 1-RTT CRYPTO read so far (tickets)
QCC_SRV		:= QCC_PIDLE + 12		; d: the server (its tickets: g_qtk)
QCC_ETRY	:= QCC_PIDLE + 16		; q: the ticket offered with early_data (its
						; entry: the remembered parameters), 0 none
QCC_V2		:= QCC_PIDLE + 24		; d: v2 offered (version_information): the
						; server may move us to it (qcc_compat)
; the server's preferred_address (RFC 9000 9.6), and our move there
QCC_PA4		:= QCC_PIDLE + 32		; 6: IPv4 address, port (0: none)
QCC_PA6		:= QCC_PIDLE + 40		; 18: IPv6 address, port
QCC_PACIDL	:= QCC_PIDLE + 60		; d: its connection ID, 0 none given
QCC_PACID	:= QCC_PIDLE + 64		; 20
QCC_MIG		:= QCC_PIDLE + 84		; d: 0 not yet, 1 validating, 2 moved, 3 given up
QCC_MIGAT	:= QCC_PIDLE + 88		; q: µs validating gives up
QCC_OPEER	:= QCC_PIDLE + 96		; 28: the address before, its length
QCC_OPEERL	:= QCC_PIDLE + 124		; d
QCC_ODCIDL	:= QCC_PIDLE + 128		; d: and the connection ID before
QCC_ODCIDX	:= QCC_PIDLE + 132		; 20
QCC_NPEER	:= QCC_PIDLE + 152		; 28: the preferred address (the new path's),
QCC_NPEERL	:= QCC_PIDLE + 180		; d: its length,
QCC_NSOCK	:= QCC_PIDLE + 184		; d: our socket for it
QCC_PROBEAT	:= QCC_PIDLE + 192		; q: µs our challenge goes there (0: went)
QCC_OSOCK	:= QCC_PIDLE + 200		; d: the socket before
QCC_FEND	:= QCC_PIDLE + 204
; after the handshake, the scratch holds the 1-RTT CRYPTO stream (tickets)
QCC_NSTB	:= QCC_SCR
QCC_NSTCAP	:= 4096
QCC_NSTBM	:= QCC_SCR + QCC_NSTCAP
assert QCC_NSTBM + QCC_NSTCAP / 8 <= QCC_SCR + QCC_SCRCAP

; Tickets (RFC 8446 4.6.1), a server's latest in each worker: offered once
; (a ClientHello with pre_shared_key), the next connection resumes without
; a certificate (its PSK vouches for the server, checked when it was got).
; With them the server's transport parameters (0-RTT's limits).
QTK_N		:= 256				; (by server index, modulo)
QTK_SRV		:= 0				; d: server + 1, 0 free
QTK_LIFE	:= 4				; d: seconds
QTK_AGEADD	:= 8				; d
QTK_MAXED	:= 12				; d: max_early_data_size
QTK_AT		:= 16				; q: ms (g_qnow / 1000) it came
QTK_PSK		:= 24				; 32
QTK_TLEN	:= 56				; d
QTK_TPLEN	:= 60				; d
QTK_TKT		:= 64
QTK_TCAP	:= 512
QTK_TP		:= QTK_TKT + QTK_TCAP
QTK_SIZE	:= 2048
assert QTK_TP + QT_TPC_MAX <= QTK_SIZE
bss
	align 8
	g_qtk		rb QTK_N * QTK_SIZE
end bss
assert QCC_FEND <= QCC_RXHS
assert QCC_TC + TC_FULL <= QCC_RXHS
assert QCC_SCRCAP >= 8192

bss
	g_qs_cli	rd QS_MAX		; a socket slot of our own (a client's), not a listener's
	g_qcc_slot	rd 2
	g_qcc_mslot	rd 2			; (slot + 1) a second socket each family: a
						; move to a preferred address goes from
						; another port (an active migration)			; the worker's: IPv4's, IPv6's (+ 1, 0 none)
	align 8
	g_qd_scid	dq ?			; qs_datagram: the long header's Source Connection ID
	g_qd_scidl	dd ?			; (its length)
end bss

; our transport parameters (the initial_source_connection_id follows, 8
; bytes): max_idle_timeout 30 s, initial_max_data 16 MiB, a stream we open
; 64 KiB (its window opens as the response is read: h3u.inc), the server's unidirectional ones (control, QPACK) 64 KiB each,
; three of those
rodata
qcc_tp	db 0x01, 4, 0x80, 0x00, 0x75, 0x30
	db 0x04, 4, 0x81, 0x00, 0x00, 0x00
	db 0x05, 4, 0x80, 0x01, 0x00, 0x00			; (U3_WIN: what a request's queue takes)
	db 0x03, 2, 0x45, 0xC0				; max_udp_payload_size 1472 (QC_RA's slots)
	db 0x07, 4, 0x80, 0x01, 0x00, 0x00
	db 0x09, 1, 3
	db 0x0F, 8
qcc_tp_len = $ - qcc_tp
qcc_vinfo	db 0x11, 12, 0x00, 0x00, 0x00, 0x01, 0x6B, 0x33, 0x43, 0xCF, 0x00, 0x00, 0x00, 0x01
qcc_vinfo_len = $ - qcc_vinfo
end rodata
assert qcc_tp_len + 8 + qcc_vinfo_len <= 64

; the worker's start (qs_worker_init, before seccomp): its client sockets,
; when a pool speaks HTTP/3
qcc_sockets:
	cmp	dword [g_plan_h3u],0
	je	.out
	mov	edi,AF_INET			; (each family's second: the moves to a
	call	.one				; preferred address, from another port)
	mov	[g_qcc_mslot],eax
	mov	edi,AF_INET6
	call	.one
	mov	[g_qcc_mslot+4],eax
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
	push	rax				; as the listeners' sockets: the ECN marks
	irp opt, <IPPROTO_IP,IP_RECVTOS,one_int>, <IPPROTO_IPV6,IPV6_RECVTCLASS,one_int>, \
		 <SOL_UDP,UDP_GRO,one_int>, <IPPROTO_IP,IP_MTU_DISCOVER,pmtu_probe_int>, \
		 <IPPROTO_IPV6,IPV6_MTU_DISCOVER,pmtu_probe_int>
		match lvl=,nm=,val, opt
			mov	rdi,[rsp]		; (of what comes reported, GRO, never
			mov	esi,lvl			; fragmented; one family's options fail
			mov	edx,nm			; on the other's socket: no matter)
			lea	r10,[val]
			mov	r8d,4
			mov	eax,SYS_setsockopt
			syscall
		end match
	end irp
	pop	rax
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

; edi = the listener it is counted on, esi = a server (g_servers index), edx
; = its pool: a new client connection to it, its ClientHello on its way. eax = its session, NIL when
; none could be made (no slot, no socket of the family, a handshake that
; could not start).
qcc_new:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	push	rbp
	mov	r12d,edx			; its pool
	mov	r14d,edi			; and listener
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
	mov	ecx,r14d			; counted on its listener
	inc	dword [g_ls_active+rcx*4]
	inc	dword [g_active]
	sess_ptr
	mov	dword [rax+S_STATE],ST_OPEN
	mov	dword [rax+S_INFL],0
	mov	dword [rax+S_FLAGS],SF_QC
	mov	dword [rax+S_CLIENT],-1
	mov	[rax+S_LST],r14d
	mov	dword [rax+S_TRIES],0
	mov	dword [rax+S_SERVER],NIL
	mov	dword [rax+S_CU_BID],NIL
	mov	dword [rax+S_UC_BID],NIL
	mov	dword [rax+S_PH_KIND],0
	mov	ecx,[g_tick]
	mov	[rax+S_LAST],ecx
	mov	[rax+S_POOL],r12d		; (its pool: qc_regs takes r14)
	mov	ecx,[rax+S_GEN]
	push	rcx
	mov	edi,ebx
	call	idle_append
	qc_regs
	mov	rdi,r15				; the fields, the spaces, the logs: zero
	mov	ecx,QC_TS / 8
	xor	eax,eax
	rep	stosq
	call	qc_ku_reset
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
	lea	rdi,[r15+QCC_RTRY]		; no Retry yet
	mov	ecx,(QCC_TOK - QCC_RTRY) / 4
	rep	stosd
	lea	rdi,[r15+QCC_PIDLE]
	mov	ecx,(QCC_FEND - QCC_PIDLE) / 4
	rep	stosd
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
	mov	rax,r13				; the server's index: a ticket of its?
	lea	rcx,[g_servers]
	sub	rax,rcx
	xor	edx,edx
	mov	ecx,SV_SIZE
	div	rcx
	mov	[r15+QCC_SRV],eax
	call	qcc_ticket_offer
	; the ClientHello: QUIC mode (ALPN h3, our transport parameters), the
	; pool's SNI when it has one
	lea	rdi,[g_tlsc_qtp]
	lea	rsi,[qcc_tp]
	mov	ecx,qcc_tp_len
	rep	movsb
	mov	rax,[r15+QC_SCID]
	mov	[rdi],rax
	mov	dword [g_tlsc_qtplen],qcc_tp_len + 8
	mov	eax,r12d			; version=v2: version_information, v1
	imul	rax,rax,PL_SIZE			; chosen, v2 and v1 available (RFC 9368)
	cmp	dword [g_pools+rax+PL_QV2],0
	je	@f
	add	rdi,8
	lea	rsi,[qcc_vinfo]
	mov	ecx,qcc_vinfo_len
	rep	movsb
	add	dword [g_tlsc_qtplen],qcc_vinfo_len
	mov	dword [r15+QCC_V2],1
@@:
	cmp	dword [g_plan_mqc],0		; MASQUE flows: DATAGRAM frames taken
	je	@f				; (max_datagram_frame_size 65535)
	mov	eax,[g_tlsc_qtplen]
	mov	dword [g_tlsc_qtp+rax],0x00800420
	mov	word [g_tlsc_qtp+rax+4],0xFFFF
	add	dword [g_tlsc_qtplen],6
@@:
	mov	dword [g_tlsc_quic],1
	mov	eax,r12d
	imul	rax,rax,PL_SIZE
	lea	rcx,[g_pools]
	add	rcx,rax
	mov	eax,[rcx+PL_HQ]			; hq-interop: HTTP/0.9, no control streams
	mov	[g_tlsc_hq],eax
	mov	[r15+QC_QT+QT_HQ],eax
	mov	eax,[rcx+PL_KUPKTS]		; key_update=: packets a phase
	test	eax,eax
	jz	@f
	mov	[r15+QC_KULIM],eax
@@:
	mov	eax,[rcx+PL_TLS_CHACHA]		; ChaCha20 alone: QUIC's AEAD 1 too
	mov	[g_tlsc_chacha],eax
	mov	[r15+QC_QT+QT_AEAD],eax
	lea	rdi,[r15+QCC_TC]
	lea	rsi,[r15+QCC_SCR]
	mov	rdx,[rcx+PL_TLS_SNI]
	mov	ecx,[rcx+PL_TLS_SNILEN]
	call	tlsc_client_hello
	mov	dword [g_tlsc_quic],0
	mov	dword [g_tlsc_hq],0
	mov	dword [g_tlsc_chacha],0
	mov	dword [g_tlsc_tktlen],0
	mov	dword [g_tlsc_early],0
	push	rax
	cmp	qword [r15+QCC_ETRY],0
	je	@f
	call	qcc_early_setup			; 0-RTT: keys, the remembered parameters
@@:
	pop	rax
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
	lea	r13,[r15+QC_CRX]
	lea	r14,[r15+QC_CRBM]
	mov	eax,CH_MAX
	cmp	r12d,QL_HS
	jne	@f
	lea	r13,[r15+QCC_RXHS]
	lea	r14,[r15+QCC_RXBM]
	mov	eax,QCC_RXHSCAP
@@:
	cmp	r12d,QL_APP			; 1-RTT: tickets
	jne	@f
	test	dword [r15+QC_FLAGS],QF_CAPP
	jz	.ok
	lea	r13,[r15+QCC_NSTB]
	lea	r14,[r15+QCC_NSTBM]
	mov	eax,QCC_NSTCAP
	lea	r8,[rcx+rdx]
	cmp	r8,rax
	ja	.ok				; (more than tickets: not kept, not an error)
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
	cmp	r12d,QL_APP
	je	.tickets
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
	mov	ecx,[r15+QC_QT+QT_AEAD]		; (the suite: AES-128-GCM, or ChaCha20)
	call	quic_keys
	qc_key	QL_HS, 1			; ours
	mov	rdi,rax
	lea	rsi,[r15+QCC_TC+TC_CHT]
	mov	edx,[r15+QC_VER]
	mov	ecx,[r15+QC_QT+QT_AEAD]
	call	quic_keys
	or	dword [r15+QC_FLAGS],QF_HELLO
	lea	rdi,[kl_che]
	lea	rsi,[r15+QCC_TC+TC_CHT]
	call	qcc_keylog
	lea	rdi,[kl_she]
	lea	rsi,[r15+QCC_TC+TC_SHT]
	call	qcc_keylog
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
	cmp	dword [r15+QCC_TC+TC_RESUMED],0	; resumed: no certificate (checked
	jne	.peer_ok			; when its ticket came)
	mov	eax,[r15+QCC_SRV]		; (with no sni, its address is verified)
	mov	[g_tpo_server],eax
	call	qcc_pool			; rcx = the pool: its anchors, times, SNI
	lea	rdi,[r15+QCC_TC]
	lea	rsi,[r15+QCC_SCR]
	call	tls_peer_ok
	test	eax,eax
	jz	.bad_cert
.peer_ok:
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
	mov	ecx,[r15+QC_QT+QT_AEAD]
	call	quic_keys
	qc_key	QL_APP, 1
	mov	rdi,rax
	lea	rsi,[r15+QCC_TC+TC_QCAP]
	mov	edx,[r15+QC_VER]
	mov	ecx,[r15+QC_QT+QT_AEAD]
	call	quic_keys
	lea	rsi,[r15+QCC_TC+TC_QSAP]	; for key updates (qc_ku_*: the peer's
	lea	rdi,[r15+QC_QT+QT_CAP]		; secret at QT_CAP, ours at QT_SAP, as a
	mov	ecx,32				; server keeps them)
	rep	movsb
	lea	rsi,[r15+QCC_TC+TC_QCAP]
	lea	rdi,[r15+QC_QT+QT_SAP]
	mov	ecx,32
	rep	movsb
	lea	rdi,[kl_c0]
	lea	rsi,[r15+QCC_TC+TC_QCAP]
	call	qcc_keylog
	lea	rdi,[kl_s0]
	lea	rsi,[r15+QCC_TC+TC_QSAP]
	call	qcc_keylog
	lea	rdi,[r15+QCC_NSTBM]		; (the scratch now: 1-RTT CRYPTO, tickets)
	xor	eax,eax
	mov	ecx,QCC_NSTCAP / 8 / 8
	rep	stosq
	mov	dword [r15+QCC_NSTOFF],0
	test	dword [r15+QC_FLAGS],QF_C0
	jnz	.after_early
	or	dword [r15+QC_FLAGS],QF_CAPP
	call	qc_established			; streams, flow control (the server's parameters)
	jmp	.ready
.after_early:
	; set up at 0-RTT: taken, its streams go on under the new parameters;
	; refused, all that went in 0-RTT goes again in 1-RTT (RFC 9001 4.6.2)
	test	dword [r15+QC_FLAGS],QF_C0OK
	jnz	@f
	call	qcc_early_refused
@@:
	or	dword [r15+QC_FLAGS],QF_CAPP
	call	qcc_tps_apply
.ready:
	call	mqc_uc_ready			; MASQUE flows waiting for it: their streams
	call	h3u_ready			; the requests waiting for it go
	jmp	.ok
.tickets:
	; 1-RTT CRYPTO in order: whole messages, the tickets kept
	mov	eax,[r15+QCC_NSTOFF]
	mov	ecx,[r15+QC_CR_END+8]
	sub	ecx,eax
	cmp	ecx,4
	jb	.ok
	mov	edx,[r13+rax]
	bswap	edx
	mov	r8d,edx
	shr	r8d,24				; its type
	and	edx,0xFFFFFF
	lea	r9d,[rdx+4]
	cmp	r9d,ecx
	ja	.ok				; (not whole yet)
	add	[r15+QCC_NSTOFF],r9d
	cmp	r8d,4				; NewSessionTicket
	jne	.tickets
	lea	rsi,[r13+rax+4]
	mov	ecx,edx
	call	qcc_ticket_store
	jmp	.tickets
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
	push	rsi				; early_data (42): our 0-RTT taken
.ed:
	lea	rax,[rsi+4]
	cmp	rax,rdx
	ja	.ed_done
	movzx	eax,word [rsi]
	xchg	al,ah
	movzx	ecx,word [rsi+2]
	xchg	cl,ch
	add	rsi,4
	add	rsi,rcx
	cmp	eax,42
	jne	.ed
	test	dword [r15+QC_FLAGS],QF_C0
	jz	.ed_bad				; (none sent)
	or	dword [r15+QC_FLAGS],QF_C0OK
	jmp	.ed
.ed_bad:
	pop	rsi
	jmp	.bad
.ed_done:
	pop	rsi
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
	cmp	r8,0x10				; retry_source_connection_id: the Retry's
	jne	@f				; (only after one)
	cmp	dword [r15+QCC_RTRY],0
	je	.bad
	cmp	r9d,[r15+QCC_RSCIDLEN]
	jne	.bad
	push	rsi
	push	rdx
	lea	rdi,[r15+QCC_RSCID]
	mov	edx,r9d
	call	mem_eq
	pop	rdx
	pop	rsi
	test	eax,eax
	jz	.bad
	or	r12d,4
	jmp	.next
@@:
	cmp	r8,0x0D				; preferred_address: v4 (4+2), v6 (16+2),
	jne	@f				; its connection ID, a reset token
	cmp	r9,4 + 2 + 16 + 2 + 1 + 16
	jb	.bad
	mov	eax,[rsi]
	mov	[r15+QCC_PA4],eax
	mov	ax,[rsi+4]
	mov	[r15+QCC_PA4+4],ax
	mov	rax,[rsi+6]
	mov	[r15+QCC_PA6],rax
	mov	rax,[rsi+14]
	mov	[r15+QCC_PA6+8],rax
	mov	ax,[rsi+22]
	mov	[r15+QCC_PA6+16],ax
	movzx	ecx,byte [rsi+24]
	cmp	ecx,20
	ja	.bad
	lea	eax,[ecx+4+2+16+2+1+16]
	cmp	r9,rax
	jne	.bad
	mov	[r15+QCC_PACIDL],ecx
	push	rsi
	lea	rsi,[rsi+25]
	lea	rdi,[r15+QCC_PACID]
	rep	movsb
	pop	rsi
	jmp	.next
@@:
	cmp	r8,0x01				; max_idle_timeout (ms): ours closes
	jne	@f				; before it (h3u_idle)
	push	rdx
	mov	rdx,r10
	call	qv_read
	pop	rdx
	jc	.bad
	push	rdx
	xor	edx,edx
	mov	ecx,1000
	div	rcx
	pop	rdx
	cmp	rax,3600
	jbe	.pidle
	mov	eax,3600
.pidle:
	mov	[r15+QCC_PIDLE],eax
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
	mov	eax,3				; (after a Retry, its ID too: RFC 9000 7.3)
	cmp	dword [r15+QCC_RTRY],0
	je	@f
	mov	eax,7
@@:
	cmp	r12d,eax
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

; r15 = a client connection, QCC_SRV its server: its ticket, if one is
; there and in time, offered (g_tlsc_tkt...: tlsc_client_hello) and used up
qcc_ticket_offer:
	mov	dword [g_tlsc_tktlen],0
	mov	dword [g_tlsc_early],0
	mov	eax,[r15+QCC_SRV]
	mov	ecx,eax
	and	ecx,QTK_N - 1
	imul	rcx,rcx,QTK_SIZE
	lea	r8,[g_qtk+rcx]
	inc	eax
	cmp	[r8+QTK_SRV],eax
	jne	.out
	mov	dword [r8+QTK_SRV],0		; (once)
	cmp	dword [r8+QTK_TLEN],0
	je	.out
	push	r8
	call	qs_clock
	pop	r8
	xor	edx,edx
	mov	ecx,1000
	div	rcx
	sub	rax,[r8+QTK_AT]			; its age, ms
	jb	.out
	mov	rcx,rax
	xor	edx,edx
	push	rax
	mov	eax,ecx
	mov	ecx,1000
	div	ecx
	mov	ecx,eax
	pop	rax
	cmp	ecx,[r8+QTK_LIFE]
	jae	.out				; (past its lifetime)
	add	eax,[r8+QTK_AGEADD]
	mov	[g_tlsc_tktage],eax
	lea	rax,[r8+QTK_TKT]
	mov	[g_tlsc_tkt],rax
	lea	rax,[r8+QTK_PSK]
	mov	[g_tlsc_tktpsk],rax
	mov	eax,[r8+QTK_TLEN]
	mov	[g_tlsc_tktlen],eax
	cmp	dword [r8+QTK_MAXED],0		; 0-RTT too, when the server allows it
	je	.out				; and its parameters were kept
	cmp	dword [r8+QTK_TPLEN],0
	je	.out
	mov	dword [g_tlsc_early],1
	mov	[r15+QCC_ETRY],r8
.out:
	ret

; r15 = a client connection, rsi/ecx = a NewSessionTicket's body: kept for
; its server (its PSK from our resumption_master_secret and its nonce), with
; the server's transport parameters
qcc_ticket_store:
	cmp	dword [r15+QCC_TC+TC_RMSOK],0
	je	.out
	push	rbx
	push	r12
	push	r13
	lea	r12,[rsi+rcx]			; its end
	cmp	ecx,4 + 4 + 1 + 2 + 2
	jb	.done
	mov	eax,[rsi]			; ticket_lifetime
	bswap	eax
	test	eax,eax
	jz	.done				; (not to be used)
	cmp	eax,604800
	jbe	@f
	mov	eax,604800
@@:
	mov	r13d,eax
	movzx	ecx,byte [rsi+8]		; the nonce
	lea	r10,[rsi+9]
	mov	r11d,ecx
	lea	rbx,[r10+rcx]
	lea	rax,[rbx+2]
	cmp	rax,r12
	ja	.done
	movzx	ecx,word [rbx]			; the ticket
	xchg	cl,ch
	test	ecx,ecx
	jz	.done
	cmp	ecx,QTK_TCAP
	ja	.done
	lea	rax,[rbx+2+rcx+2]
	cmp	rax,r12
	ja	.done
	mov	eax,[r15+QCC_SRV]		; its entry
	mov	edx,eax
	and	edx,QTK_N - 1
	imul	rdx,rdx,QTK_SIZE
	lea	r9,[g_qtk+rdx]
	inc	eax
	mov	[r9+QTK_SRV],eax
	push	rsi
	push	rcx
	push	r9
	tls_label [r9+QTK_PSK], 32, [r15+QCC_TC+TC_RMS], lbl_resumption, [r10], r11d
	pop	r9
	pop	rcx
	pop	rsi
	mov	[r9+QTK_LIFE],r13d
	mov	eax,[rsi+4]
	bswap	eax
	mov	[r9+QTK_AGEADD],eax
	mov	[r9+QTK_TLEN],ecx
	push	rsi
	lea	rsi,[rbx+2]
	lea	rdi,[r9+QTK_TKT]
	rep	movsb
	mov	rbx,rsi				; its extensions
	pop	rsi
	mov	dword [r9+QTK_MAXED],0
	movzx	ecx,word [rbx]
	xchg	cl,ch
	add	rbx,2
	lea	rax,[rbx+rcx]
	cmp	rax,r12
	ja	.ext_done
	mov	r12,rax
.ext:
	lea	rax,[rbx+4]
	cmp	rax,r12
	ja	.ext_done
	movzx	eax,word [rbx]
	xchg	al,ah
	movzx	ecx,word [rbx+2]
	xchg	cl,ch
	add	rbx,4
	cmp	eax,42				; early_data: max_early_data_size
	jne	.ext_next
	cmp	ecx,4
	jne	.ext_next
	mov	eax,[rbx]
	bswap	eax
	mov	[r9+QTK_MAXED],eax
.ext_next:
	add	rbx,rcx
	jmp	.ext
.ext_done:
	push	r9
	call	qs_clock
	pop	r9
	xor	edx,edx
	mov	ecx,1000
	div	rcx
	mov	[r9+QTK_AT],rax
	mov	ecx,[r15+QC_QT+QT_TPCLEN]	; the server's parameters (0-RTT)
	cmp	ecx,QT_TPC_MAX
	jbe	@f
	xor	ecx,ecx
@@:
	mov	[r9+QTK_TPLEN],ecx
	lea	rsi,[r15+QC_QT+QT_TPC]
	lea	rdi,[r9+QTK_TP]
	rep	movsb
.done:
	pop	r13
	pop	r12
	pop	rbx
.out:
	ret

; qcc_new, the ClientHello offered early_data (QCC_ETRY: its ticket's
; entry, TC_CET derived): the 0-RTT keys, the server's remembered
; parameters as if they had come, the streams set up on them (safe
; requests may go before the handshake ends: h3u.inc)
qcc_early_setup:
	push	r12
	mov	r12,[r15+QCC_ETRY]
	cmp	dword [r15+QCC_TC+TC_PSKON],0
	je	.out
	lea	rdi,[r15+QC_K0]
	lea	rsi,[r15+QCC_TC+TC_CET]
	mov	edx,[r15+QC_VER]
	mov	ecx,[r15+QC_QT+QT_AEAD]
	call	quic_keys
	lea	rdi,[kl_cet]
	lea	rsi,[r15+QCC_TC+TC_CET]
	call	qcc_keylog
	mov	ecx,[r12+QTK_TPLEN]
	mov	[r15+QC_QT+QT_TPCLEN],ecx
	lea	rsi,[r12+QTK_TP]
	lea	rdi,[r15+QC_QT+QT_TPC]
	rep	movsb
	call	qc_established			; (its streams from these)
	call	qcc_tp_maxs
	or	dword [r15+QC_FLAGS],QF_C0
.out:
	pop	r12
	ret

; QC_QT+QT_TPC: initial_max_streams_bidi into QC_MAXS_PEER
qcc_tp_maxs:
	lea	rsi,[r15+QC_QT+QT_TPC]
	mov	edx,[r15+QC_QT+QT_TPCLEN]
	add	rdx,rsi
.param:
	cmp	rsi,rdx
	jae	.out
	call	qv_read
	jc	.out
	mov	r8,rax
	call	qv_read
	jc	.out
	lea	r9,[rsi+rax]
	cmp	r9,rdx
	ja	.out
	cmp	r8,8
	jne	.next
	push	rdx
	mov	rdx,r9
	call	qv_read
	pop	rdx
	jc	.out
	mov	rcx,1 shl 60
	cmp	rax,rcx
	ja	.out
	mov	[r15+QC_MAXS_PEER],rax
.next:
	mov	rsi,r9
	jmp	.param
.out:
	ret

; the handshake done after 0-RTT: the server's parameters as they came
; now (QT_TPC, qcc_peer_tp), applied without setting the streams up again:
; the connection's window, our streams' (each ring's limit), the rest
qcc_tps_apply:
	push	r12
	mov	qword [r15+QC_ACIDL],2		; (the default when it says nothing)
	lea	rsi,[r15+QC_QT+QT_TPC]
	mov	edx,[r15+QC_QT+QT_TPCLEN]
	add	rdx,rsi
.param:
	cmp	rsi,rdx
	jae	.done
	call	qv_read
	jc	.done
	mov	r12,rax
	call	qv_read
	jc	.done
	lea	r9,[rsi+rax]
	cmp	r9,rdx
	ja	.done
	push	rdx
	mov	rdx,r9
	call	qv_read
	pop	rdx
	jc	.done
	cmp	r12,4
	jne	@f
	mov	[r15+QC_MAXD_PEER],rax		; initial_max_data
	jmp	.next
@@:
	cmp	r12,6				; initial_max_stream_data_bidi_remote:
	jne	@f				; our streams
	mov	[r15+QC_PSD_BIDI],rax
	lea	r8,[r15+QC_QST]
	mov	ecx,QST_N
.stream:
	cmp	dword [r8+QST_KIND],QSK_UREQ
	jne	.stream_next
	push	rax
	push	rcx
	push	rax
	call	qth_of
	pop	rcx
	mov	[rax+TX_MAXSD],rcx		; (it was the remembered one)
	pop	rcx
	pop	rax
.stream_next:
	add	r8,QST_SIZE
	dec	ecx
	jnz	.stream
	jmp	.next
@@:
	cmp	r12,3
	jne	@f
	mov	[r15+QC_PMAX],rax
	jmp	.next
@@:
	cmp	r12,0x20			; max_datagram_frame_size (RFC 9221)
	jne	@f
	mov	[r15+QC_DGMAX],rax
	jmp	.next
@@:
	cmp	r12,0x0E
	jne	.next
	mov	[r15+QC_ACIDL],rax
.next:
	mov	rsi,r9
	jmp	.param
.done:
	pop	r12
	mov	dword [r15+QC_PACID],0		; spare IDs of ours: a server moves to
	mov	dword [r15+QC_NCIDS],0		; a new path of ours with one (9.5)
	call	qc_cids_issue
	call	qsend_all
	jmp	qc_dirty

; the server refused our 0-RTT: every packet of it lost (what it carried
; goes again in 1-RTT, from the start: the connection's and each stream's
; counts back to nothing sent), our control and QPACK streams again too
qcc_early_refused:
	push	rbx
	push	r12
	xor	ebx,ebx
.slot:
	mov	eax,QL_APP * SP_N * SP_SIZE
	qsp_lea	r8,rax
	mov	eax,ebx
	shl	eax,6
	add	r8,rax
	mov	eax,[r8+SP_FL]
	test	eax,SPF_SENT
	jz	.slot_next
	and	dword [r8+SP_FL],not SPF_SENT
	test	eax,SPF_ACKEL
	jz	.slot_next
	test	eax,SPF_ACKED
	jnz	.slot_next
	mov	eax,[r8+SP_BYTES]
	sub	[r15+QC_INFL],rax
	jns	@f
	mov	qword [r15+QC_INFL],0
@@:
	mov	rdi,r8
	call	qc_app_lost
.slot_next:
	inc	ebx
	cmp	ebx,SP_N
	jb	.slot
	mov	qword [r15+QC_DSENT],0
	lea	r12,[r15+QC_QST]
	mov	ebx,QST_N
.stream:
	cmp	dword [r12+QST_KIND],QSK_UREQ
	jne	.stream_next
	mov	r8,r12
	call	qth_of
	mov	rcx,[rax+TX_BASE]
	mov	[rax+TX_SENT],rcx
	mov	qword [rax+TX_HIGH],0
	mov	dword [rax+TX_FINSENT],0
	mov	dword [rax+TX_NACK],0
.stream_next:
	add	r12,QST_SIZE
	dec	ebx
	jnz	.stream
	mov	dword [r15+QC_CTL_SENT],0
	mov	dword [r15+QC_CTL_HIGH],0
	mov	qword [r15+QC_QD_SENT],0
	call	qe_ptr
	mov	qword [rax+QE_SENT],0
	mov	qword [rax+QE_HIGH],0
	pop	r12
	pop	rbx
	ret

; keylog FILE (okena { }): our client connections' TLS secrets, NSS key log
; lines (what Wireshark reads), so their packets can be read. Opened by the
; supervisor before the workers start; each line one write (O_APPEND).
bss
	g_keylog_fd1	dd ?			; its fd + 1, 0 none
end bss

; supervisor, before the workers: the file, if one is named
keylog_open:
	cmp	byte [g_plan_keylog],0
	je	.out
	cmp	dword [g_keylog_fd1],0
	jne	.out				; (once: a reload keeps it)
	mov	edi,AT_FDCWD
	lea	rsi,[g_plan_keylog]
	mov	edx,O_WRONLY or O_APPEND or O_CREAT
	mov	r10d,0600o
	mov	eax,SYS_openat
	syscall
	test	eax,eax
	js	.failed
	inc	eax
	mov	[g_keylog_fd1],eax
.out:
	ret
.failed:
	call	log_begin
	out_lit 'keylog: cannot open the file; no secrets are written'
	call	log_end
	ret

; r15 = a client connection, rdi = a label (C string), rsi = its secret
; (32 bytes): a line "LABEL <client random> <secret>", in hex
qcc_keylog:
	cmp	dword [g_keylog_fd1],0
	je	.out
	push	rbx
	push	r12
	sub	rsp,232
	mov	r12,rsi
	mov	rbx,rsp
	mov	rsi,rdi
@@:
	lodsb
	test	al,al
	jz	@f
	mov	[rbx],al
	inc	rbx
	jmp	@b
@@:
	mov	byte [rbx],' '
	inc	rbx
	lea	rsi,[r15+QCC_TC+TC_RANDOM]
	call	.hex
	mov	byte [rbx],' '
	inc	rbx
	mov	rsi,r12
	call	.hex
	mov	byte [rbx],10
	inc	rbx
	mov	edi,[g_keylog_fd1]
	dec	edi
	mov	rsi,rsp
	mov	rdx,rbx
	sub	rdx,rsp
	mov	eax,SYS_write
	syscall
	add	rsp,232
	pop	r12
	pop	rbx
.out:
	ret
; rsi = 32 bytes: 64 hex digits at rbx
.hex:
	mov	ecx,32
@@:
	movzx	eax,byte [rsi]
	inc	rsi
	mov	edx,eax
	shr	eax,4
	and	edx,15
	movzx	eax,byte [.digits+rax]
	movzx	edx,byte [.digits+rdx]
	mov	[rbx],al
	mov	[rbx+1],dl
	add	rbx,2
	dec	ecx
	jnz	@b
	ret
.digits	db '0123456789abcdef'
kl_che	db 'CLIENT_HANDSHAKE_TRAFFIC_SECRET',0
kl_she	db 'SERVER_HANDSHAKE_TRAFFIC_SECRET',0
kl_c0	db 'CLIENT_TRAFFIC_SECRET_0',0
kl_s0	db 'SERVER_TRAFFIC_SECRET_0',0
kl_cet	db 'CLIENT_EARLY_TRAFFIC_SECRET',0

; qc_packet, a client connection's long-header packet (rdx): v2 when we
; offered it and are still at v1 is the server's compatible choice (RFC
; 9368): our Initial keys from our first ID again, v2's, and v2 from now on
; (its labels, its packet types). Keeps all but rax, rcx, rdi, rsi, r8.
qcc_compat:
	cmp	dword [r15+QCC_V2],0
	je	.out
	cmp	dword [r15+QC_VER],QUIC_V1
	jne	.out
	test	byte [rdx],0x80
	jz	.out
	mov	eax,[rdx+1]
	bswap	eax
	cmp	eax,QUIC_V2
	jne	.out
	mov	dword [r15+QCC_V2],0
	mov	dword [r15+QC_VER],QUIC_V2
	push	rdx
	push	r9
	push	r10
	push	r11
	qc_key	QL_INIT, 1
	mov	rdi,rax
	qc_key	QL_INIT, 0
	mov	rsi,rax
	lea	rdx,[r15+QC_ODCID]
	mov	ecx,[r15+QC_ODCIDLEN]
	mov	r8d,QUIC_V2
	call	quic_initial
	pop	r11
	pop	r10
	pop	r9
	pop	rdx
.out:
	ret

; A Version Negotiation to one of our connections (RFC 9000 6.2): rsi =
; the packet, rdx = the datagram's end. Before the server answered, and
; with our version not in its list (else it is ignored: forged or late),
; the connection goes: its requests fail now, not at the connect timeout.
qcc_vn:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12,rsi
	mov	r13,rdx
	lea	rsi,[r12+5]
	movzx	ecx,byte [rsi]			; its Destination: ours
	cmp	ecx,20
	ja	.out
	lea	rax,[rsi+1+rcx]
	cmp	rax,r13
	jae	.out
	movzx	edx,byte [rax]			; its Source
	lea	r14,[rax+1+rdx]			; the versions
	cmp	r14,r13
	ja	.out
	lea	rdi,[rsi+1]
	mov	esi,ecx
	call	qh_find
	cmp	eax,NIL
	je	.out
	mov	ebx,eax
	push	r14
	qc_regs
	pop	r14
	test	dword [r15+QC_FLAGS],QF_CLIENT
	jz	.out
	test	dword [r15+QC_FLAGS],QF_HELLO or QF_DCIDSET
	jnz	.out
	mov	rax,r13
	sub	rax,r14
	test	eax,3
	jnz	.out				; (not a list of versions)
	test	rax,rax
	jz	.out
.version:
	cmp	r14,r13
	jae	.none
	mov	eax,[r14]
	bswap	eax
	cmp	eax,[r15+QC_VER]
	je	.out				; ours is there: not a real one
	add	r14,4
	jmp	.version
.none:
	call	qc_free				; nothing in common: it goes
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; A Retry to one of our connections (RFC 9000 17.2.5, 8.1.2): rsi = the
; packet, rdx = the datagram's end (a Retry is all of it), r8/r9d its
; Destination Connection ID (ours), r10/r11d its Source (the server's new
; one), ecx = its version. Taken once, before any Initial of the server's,
; when its integrity tag is good: the new ID is the one our packets carry,
; the Initial keys come from it, the ClientHello goes again with the token.
qcc_retry:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	sub	rsp,64
	mov	r12,rsi
	mov	r13,rdx
	mov	[rsp+16],r10
	mov	[rsp+24],r11d
	mov	[rsp+28],ecx
	mov	rdi,r8
	mov	esi,r9d
	call	qh_find
	cmp	eax,NIL
	je	.out
	mov	ebx,eax
	qc_regs
	test	dword [r15+QC_FLAGS],QF_CLIENT
	jz	.out
	test	dword [r15+QC_FLAGS],QF_HELLO or QF_DCIDSET
	jnz	.out				; (the server answered already)
	cmp	dword [r15+QCC_RTRY],0
	jne	.out				; (a second one: ignored)
	mov	eax,[rsp+28]
	cmp	eax,[r15+QC_VER]
	jne	.out
	mov	r10,[rsp+16]
	mov	r11d,[rsp+24]
	test	r11d,r11d
	jz	.out
	cmp	r11d,[r15+QC_DCIDLEN]		; the same ID we sent to: not one
	jne	@f
	lea	rsi,[r15+QC_DCID]
	mov	rdi,r10
	mov	edx,r11d
	call	mem_eq
	test	eax,eax
	jnz	.out
@@:
	mov	r10,[rsp+16]
	mov	r11d,[rsp+24]
	lea	rbp,[r10+r11]			; its token: to the tag
	mov	rax,r13
	sub	rax,16
	sub	rax,rbp
	jle	.out				; (none: not a Retry to take)
	cmp	rax,QCC_TOKCAP
	ja	.out
	mov	[rsp+32],eax
	lea	rdi,[rsp]			; the tag: over our first DCID and it
	lea	rsi,[r15+QC_ODCID]
	mov	edx,[r15+QC_ODCIDLEN]
	mov	rcx,r12
	mov	r8,r13
	sub	r8,r12
	sub	r8d,16
	mov	r9d,[r15+QC_VER]
	call	quic_retry_tag
	mov	rax,[rsp]
	xor	rax,[r13-16]
	mov	rcx,[rsp+8]
	xor	rcx,[r13-8]
	or	rax,rcx
	jnz	.out
	; taken
	mov	dword [r15+QCC_RTRY],1
	mov	ecx,[rsp+32]
	mov	[r15+QCC_TOKLEN],ecx
	lea	rdi,[r15+QCC_TOK]
	mov	rsi,rbp
	rep	movsb
	mov	r10,[rsp+16]
	mov	ecx,[rsp+24]
	mov	[r15+QCC_RSCIDLEN],ecx
	mov	[r15+QC_DCIDLEN],ecx
	lea	rdi,[r15+QCC_RSCID]
	mov	rsi,r10
	rep	movsb
	mov	ecx,[rsp+24]
	lea	rdi,[r15+QC_DCID]
	mov	rsi,r10
	rep	movsb
	qc_key	QL_INIT, 1			; Initial keys from it
	mov	rdi,rax
	qc_key	QL_INIT, 0
	mov	rsi,rax
	lea	rdx,[r15+QC_DCID]
	mov	ecx,[r15+QC_DCIDLEN]
	mov	r8d,[r15+QC_VER]
	call	quic_initial
	mov	dword [r15+QC_CS_SENT+0],0	; the ClientHello again, all of it
	call	qc_dirty
.out:
	add	rsp,64
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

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
	call	qcc_migrate			; (to its preferred address, if it gave one)
.out:
	ret

; the handshake confirmed, the server gave a preferred address of our
; family (RFC 9000 9.6.1): our packets go there under its connection ID, the
; first with a PATH_CHALLENGE; its answer settles it (qcc_mig_tick), no
; answer in time takes us back. Keeps all but rax.
qcc_migrate:
	cmp	dword [r15+QCC_MIG],0
	jne	.out
	cmp	dword [r15+QCC_PACIDL],0
	je	.out
	push	rcx
	push	rsi
	push	rdi
	push	rdx
	xor	ecx,ecx				; our other socket of the family
	cmp	word [r15+QC_PEER],AF_INET6
	je	.v6
	cmp	dword [r15+QCC_PA4],0		; IPv4: its address there, or none
	je	.none
	cmp	word [r15+QCC_PA4+4],0
	je	.none
	mov	word [r15+QCC_NPEER],AF_INET
	mov	ax,[r15+QCC_PA4+4]
	mov	[r15+QCC_NPEER+2],ax
	mov	eax,[r15+QCC_PA4]
	mov	[r15+QCC_NPEER+4],eax
	mov	dword [r15+QCC_NPEERL],16
	jmp	.sock
.v6:
	inc	ecx
	mov	rax,[r15+QCC_PA6]		; IPv6: its address there, or none
	or	rax,[r15+QCC_PA6+8]
	jz	.none
	cmp	word [r15+QCC_PA6+16],0
	je	.none
	mov	word [r15+QCC_NPEER],AF_INET6
	mov	ax,[r15+QCC_PA6+16]
	mov	[r15+QCC_NPEER+2],ax
	mov	dword [r15+QCC_NPEER+4],0
	mov	rax,[r15+QCC_PA6]
	mov	[r15+QCC_NPEER+8],rax
	mov	rax,[r15+QCC_PA6+8]
	mov	[r15+QCC_NPEER+16],rax
	mov	dword [r15+QCC_NPEER+24],0
	mov	dword [r15+QCC_NPEERL],28
.sock:
	mov	eax,[g_qcc_mslot+rcx*4]		; (none: the same socket, still a move)
	dec	eax
	jns	@f
	mov	eax,[r15+QC_SOCK]
@@:
	mov	[r15+QCC_NSOCK],eax
	rdtsc					; the challenge, answered on that path
	shl	rdx,32
	or	rax,rdx
	mov	rdx,0x9E3779B97F4A7C15
	imul	rax,rdx
	xor	rax,[r15+QC_SCID]
	mov	[r15+QC_PCHALO],rax
	; moved now: the address before kept, a challenge of ours a round trip
	; after (the server's first packet there is its own challenge: our
	; first ones are not probing, RFC 9000 9.6.1, 9.3)
	lea	rsi,[r15+QC_PEER]
	lea	rdi,[r15+QCC_OPEER]
	mov	ecx,28
	rep	movsb
	mov	eax,[r15+QC_PEERLEN]
	mov	[r15+QCC_OPEERL],eax
	mov	ecx,[r15+QC_DCIDLEN]
	mov	[r15+QCC_ODCIDL],ecx
	lea	rsi,[r15+QC_DCID]
	lea	rdi,[r15+QCC_ODCIDX]
	rep	movsb
	mov	eax,[r15+QC_SOCK]
	mov	[r15+QCC_OSOCK],eax
	lea	rsi,[r15+QCC_NPEER]
	lea	rdi,[r15+QC_PEER]
	mov	ecx,28
	rep	movsb
	mov	eax,[r15+QCC_NPEERL]
	mov	[r15+QC_PEERLEN],eax
	mov	eax,[r15+QCC_NSOCK]
	mov	[r15+QC_SOCK],eax
	mov	ecx,[r15+QCC_PACIDL]
	mov	[r15+QC_DCIDLEN],ecx
	lea	rsi,[r15+QCC_PACID]
	lea	rdi,[r15+QC_DCID]
	rep	movsb
	mov	dword [r15+QCC_MIG],1
	mov	rax,[r15+QC_SRTT]
	add	rax,[g_qnow]
	mov	[r15+QCC_PROBEAT],rax
	call	qc_pto_period
	lea	rax,[rax*2+rax]
	cmp	rax,1000000
	jae	@f
	mov	eax,1000000			; (a second at least)
@@:
	add	rax,[g_qnow]
	mov	[r15+QCC_MIGAT],rax
	call	qc_dirty
	jmp	.done
.none:
	mov	dword [r15+QCC_MIG],3		; (none of our family: we stay)
.done:
	pop	rdx
	pop	rdi
	pop	rsi
	pop	rcx
.out:
	ret

bss
	g_qb_probe	dd ?			; qc_build: a probing packet only (PATH_CHALLENGE, padding)
end bss

; r15 = a client connection validating its preferred address: a probing
; packet there (RFC 9000 9.1: PATH_CHALLENGE, padded to 1200), from our
; socket for it, under its connection ID; the connection's own path and ID
; stay as they are until it answers. Keeps all but rax.
qcc_probe:
	push	rbx
	push	rcx
	push	rsi
	push	rdi
	push	rdx
	push	r8
	push	r9
	push	r10
	push	r11
	push	r12
	push	r13
	push	r14
	sub	rsp,64				; the path and ID now
	lea	rsi,[r15+QC_PEER]
	mov	rdi,rsp
	mov	ecx,28
	rep	movsb
	lea	rsi,[r15+QC_DCID]
	lea	rdi,[rsp+28]
	mov	ecx,20
	rep	movsb
	mov	eax,[r15+QC_PEERLEN]
	mov	[rsp+48],eax
	mov	eax,[r15+QC_SOCK]
	mov	[rsp+52],eax
	mov	eax,[r15+QC_DCIDLEN]
	mov	[rsp+56],eax
	lea	rsi,[r15+QCC_NPEER]		; the new one's, for one packet
	lea	rdi,[r15+QC_PEER]
	mov	ecx,28
	rep	movsb
	mov	eax,[r15+QCC_NPEERL]
	mov	[r15+QC_PEERLEN],eax
	mov	eax,[r15+QCC_NSOCK]
	mov	[r15+QC_SOCK],eax
	mov	ecx,[r15+QCC_PACIDL]
	mov	[r15+QC_DCIDLEN],ecx
	lea	rsi,[r15+QCC_PACID]
	lea	rdi,[r15+QC_DCID]
	rep	movsb
	mov	dword [g_qb_probe],1
	mov	ecx,QL_APP
	call	qc_build
	mov	dword [g_qb_probe],0
	mov	rsi,rsp				; and back
	lea	rdi,[r15+QC_PEER]
	mov	ecx,28
	rep	movsb
	lea	rsi,[rsp+28]
	lea	rdi,[r15+QC_DCID]
	mov	ecx,20
	rep	movsb
	mov	eax,[rsp+48]
	mov	[r15+QC_PEERLEN],eax
	mov	eax,[rsp+52]
	mov	[r15+QC_SOCK],eax
	mov	eax,[rsp+56]
	mov	[r15+QC_DCIDLEN],eax
	add	rsp,64
	call	qc_pto_period			; again a probe period on, unanswered
	add	rax,[g_qnow]
	mov	[r15+QCC_PROBEAT],rax
	pop	r14
	pop	r13
	pop	r12
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdx
	pop	rdi
	pop	rsi
	pop	rcx
	pop	rbx
	ret

; qs_tick, a client connection moved to its preferred address: our
; challenge goes once its first packets there had a round trip; answered
; (QC_PATHNV cleared), the move stands; not in time, back to the address,
; ID and socket before
qcc_mig_tick:
	cmp	dword [r15+QCC_MIG],1
	jne	.out
	mov	rax,[r15+QCC_PROBEAT]
	test	rax,rax
	jz	.waiting
	cmp	rax,[g_qnow]
	ja	.out
	mov	qword [r15+QCC_PROBEAT],0	; (now: once)
	mov	dword [r15+QC_PATHNV],1
	or	dword [r15+QC_FL2],QF2_PCHAL
	jmp	qc_dirty
.waiting:
	cmp	dword [r15+QC_PATHNV],0
	jne	@f
	mov	dword [r15+QCC_MIG],2		; answered: it stands
	ret
@@:
	mov	rax,[g_qnow]
	cmp	rax,[r15+QCC_MIGAT]
	jb	.out
	lea	rsi,[r15+QCC_OPEER]		; not answered: back
	lea	rdi,[r15+QC_PEER]
	mov	ecx,28
	rep	movsb
	mov	eax,[r15+QCC_OPEERL]
	mov	[r15+QC_PEERLEN],eax
	mov	ecx,[r15+QCC_ODCIDL]
	mov	[r15+QC_DCIDLEN],ecx
	lea	rsi,[r15+QCC_ODCIDX]
	lea	rdi,[r15+QC_DCID]
	rep	movsb
	mov	eax,[r15+QCC_OSOCK]
	mov	[r15+QC_SOCK],eax
	mov	dword [r15+QC_PATHNV],0
	and	dword [r15+QC_FL2],not QF2_PCHAL
	mov	dword [r15+QCC_MIG],3
	jmp	qc_dirty
.out:
	ret

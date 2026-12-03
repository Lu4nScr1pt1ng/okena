; MASQUE, client side: a udp listener's flows through a CONNECT-UDP proxy
; (RFC 9298) over okena's QUIC client.
;
;   pool dns   { server 9.9.9.9:53; masque relay }
;   pool relay { server proxy.example:443; protocol h3; tls { ... } }
;   udp :53    { to pool dns; responses 1 }
;
; A flow of a pool with `masque POOL` takes no socket: it gets a slot here
; and an extended CONNECT (:protocol connect-udp, the path the template
; makes of the server the pool picked) on a connection of the relay pool's
; (h3u.inc's registry: the connections requests use, W3_LOAD counting the
; flows too). Datagrams the client sends before the proxy's 2xx wait in
; the slot (MQ_PN of them, more are dropped, as UDP may); then each goes as
; a QUIC DATAGRAM frame (RFC 9297: the stream's quarter ID, context 0), or,
; too large for a packet (or the queue full), as a DATAGRAM capsule on the
; stream; what comes back, in DATAGRAM frames or capsules, goes to the
; client from the listening socket, counted as a backend's answer
; (responses N). The flow's end resets the stream; a stream that fails, or
; its connection going, leaves the slot failed: the next datagram opens
; another.
;
; The stream is the connection's table entry (QSK_MQC), its session
; MQ_MARK + the slot and its generation the slot's, so the packets that
; carried its HEADERS find its ring (sp_stream_ring), lost ones go again.

QSK_MQC		:= 9				; a stream entry: a MASQUE flow's CONNECT
MQ_MARK		:= 0x40000000			; QST_SESS / SP_SSESS of one: + its slot
MQC_N		:= 256				; slots a worker
MQ_PN		:= 4				; datagrams held before the 2xx
MQ_PCAP		:= 70000			; and their bytes, one after another
MQ_RCAP		:= 65536			; its send ring (the HEADERS, capsules)
MQ_CBCAP	:= 65536 + 16			; a capsule gathered (a datagram's largest)

MQ_STATE	:= 0				; d: MQS_*
MQ_GEN		:= 4				; d
MQ_FLOW		:= 8				; q: its flow (udp.inc)
MQ_FGEN		:= 16				; d: the flow's FL_GEN
MQ_UC		:= 20				; d: its connection's session
MQ_UCG		:= 24				; d: and generation
MQ_SERVER	:= 28				; d: the target (the udp pool's server)
MQ_SID		:= 32				; q: its stream's id
MQ_ENT		:= 40				; q: its entry, 0 none
MQ_POOL		:= 48				; d: the relay pool
MQ_TPOOL	:= 52				; d: the udp pool (its path template)
MQ_NP		:= 56				; d: datagrams held
MQ_HBN		:= 60				; d: a header block's bytes gathered
MQ_FTYPE	:= 64				; q: the frame being read, -1 none
MQ_FLEFT	:= 72				; q: its payload still to come
MQ_FHN		:= 80				; d: its header's bytes gathered (MQ_FH)
MQ_FH		:= 84				; 16
MQ_NEXT		:= 100				; d: among the free (+ 1)
MQ_LST		:= 104				; d: the flow's listener
MQ_PUSED	:= 168				; d: bytes held (MQ_PEND)
MQ_RSERVER	:= 108				; d: the relay's server
MQ_PLEN		:= 112				; MQ_PN d
MQ_CTYPE	:= 128				; q: the capsule being read, -1 none
MQ_CLEFT	:= 136				; q: its payload still to come
MQ_CHN		:= 144				; d: its header's bytes gathered (MQ_CH)
MQ_CBN		:= 148				; d: its payload's, kept (MQ_CB)
MQ_CH		:= 152				; 16
MQ_HB		:= 256				; 512: a header block (ours, then the answer's)
MQ_HBCAP	:= 512
MQ_RING		:= MQ_HB + MQ_HBCAP		; MQ_RCAP
MQ_PEND		:= MQ_RING + MQ_RCAP		; MQ_PCAP
MQ_CB		:= MQ_PEND + MQ_PCAP		; MQ_CBCAP
MQC_SHIFT	:= 18
MQC_SIZE	:= 1 shl MQC_SHIFT		; (pages are only taken as a flow uses them)
assert MQ_CB + MQ_CBCAP <= MQC_SIZE

MQS_FREE	:= 0
MQS_WAIT	:= 1				; its connection is connecting (or has no stream to give)
MQS_REQ		:= 2				; its CONNECT went
MQS_OPEN	:= 3				; the proxy said 2xx
MQS_FAILED	:= 4

bss
	align 8
	g_mqc		rb MQC_N * MQC_SIZE
	g_mqc_free	dd ?			; + 1
	g_mqc_bump	dd ?
end bss

rodata
	align 8
	g_mqc_base	dq g_mqc
	mqc_path_def	db '/.well-known/masque/udp/{target_host}/{target_port}/'
	mqc_path_def.len = $ - mqc_path_def
	; the fixed field lines: :method CONNECT (static 15), :scheme https
	; (static 23), :protocol connect-udp (a literal name); after the pseudo
	; ones (RFC 9114 4.3), capsule-protocol: ?1
	mqc_fields	db 0xCF, 0xD7
			db 0x27, 0x02, ':protocol', 0x0B, 'connect-udp'
	mqc_fields.len = $ - mqc_fields
	mqc_capsule	db 0x27, 0x09, 'capsule-protocol', 0x02, '?1'
	mqc_capsule.len = $ - mqc_capsule
end rodata

; eax = a slot's index: r12 = it. Keeps all but r12.
macro mqc_at idx*
	mov	r12d,idx
	shl	r12,MQC_SHIFT			; * MQC_SIZE
	add	r12,[g_mqc_base]
end macro

; ------------------------------------------------------------ the flow's side

; udp_new, a flow of a pool with `masque POOL`: r15 = the flow, ebp = its
; server, r13 = its listener, r14 = the listener's record. CF when no slot
; is free (the flow is not made). Keeps every register but rax.
mqc_open:
	push	r13
	push	r14
	push	r15
	push	rbp
	push	rbx
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	push	r12
	mov	eax,[g_mqc_free]
	test	eax,eax
	jz	.fresh
	dec	eax
	mqc_at	eax
	mov	ecx,[r12+MQ_NEXT]
	mov	[g_mqc_free],ecx
	jmp	.slot
.fresh:
	mov	eax,[g_mqc_bump]
	cmp	eax,MQC_N
	jae	.none
	inc	dword [g_mqc_bump]
	mqc_at	eax
.slot:
	mov	[r12+MQ_FLOW],r15
	mov	eax,[r15+FL_GEN]
	mov	[r12+MQ_FGEN],eax
	mov	[r12+MQ_SERVER],ebp
	mov	[r12+MQ_LST],r13d
	mov	eax,[r14+LS_POOL]
	mov	[r12+MQ_TPOOL],eax
	imul	rax,rax,PL_SIZE
	mov	eax,[g_pools+rax+PL_MQC]
	dec	eax
	mov	[r12+MQ_POOL],eax
	mov	dword [r12+MQ_STATE],MQS_FAILED	; (mqc_start: from nothing)
	mov	dword [r12+MQ_NP],0
	mov	dword [r12+MQ_PUSED],0
	mov	qword [r12+MQ_ENT],0
	mov	rax,r12				; the flow knows its slot (+ 1)
	sub	rax,[g_mqc_base]
	shr	rax,MQC_SHIFT
	inc	eax
	mov	[r15+FL_MQ],eax
	call	mqc_start
	clc
	jmp	.out
.none:
	stc
.out:
	pop	r12
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rbx
	pop	rbp
	pop	r15
	pop	r14
	pop	r13
	ret

; udp_in: rdi = a flow of ours (FL_MQ), rsi = a datagram from its client,
; edx = its length: to the proxy, or held until the stream is open. Keeps
; every register but rax.
mqc_send:
	push	rbx
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	push	r12
	push	r13
	push	r14
	push	r15
	mov	eax,[rdi+FL_MQ]
	dec	eax
	mqc_at	eax
	mov	eax,[r12+MQ_STATE]
	cmp	eax,MQS_OPEN
	je	.now
	cmp	eax,MQS_FAILED
	jne	.hold
	push	rsi				; failed: another stream
	push	rdx
	call	mqc_start
	pop	rdx
	pop	rsi
	cmp	dword [r12+MQ_STATE],MQS_FAILED
	je	.out
.hold:
	mov	eax,[r12+MQ_NP]
	cmp	eax,MQ_PN
	jae	.retry				; (full: dropped)
	mov	edi,[r12+MQ_PUSED]
	lea	ecx,[rdi+rdx]
	cmp	ecx,MQ_PCAP
	ja	.retry
	mov	[r12+MQ_PUSED],ecx
	mov	[r12+MQ_PLEN+rax*4],edx
	inc	dword [r12+MQ_NP]
	lea	rdi,[r12+MQ_PEND+rdi]
	mov	ecx,edx
	rep	movsb
.retry:
	cmp	dword [r12+MQ_STATE],MQS_WAIT	; a stream it could not get then:
	jne	.out				; again now
	call	mqc_uc
	jc	.out
	cmp	dword [r15+QCC_W+W3_READY],0
	je	.out
	call	mqc_stream_open
	jmp	.out
.now:
	mov	ecx,edx
	call	mqc_dg_queue
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rbx
	ret

; udp_close: rbx = a flow of ours going: its stream reset, its slot free.
; Keeps rbx, rbp, r12-r15.
mqc_close:
	push	r12
	push	r13
	push	r14
	push	r15
	push	rbx
	mov	eax,[rbx+FL_MQ]
	mov	dword [rbx+FL_MQ],0
	dec	eax
	js	.out
	mqc_at	eax
	call	mqc_detach
	mov	dword [r12+MQ_STATE],MQS_FREE
	inc	dword [r12+MQ_GEN]		; (what its packets say of it is old)
	mov	rax,r12
	sub	rax,[g_mqc_base]
	shr	rax,MQC_SHIFT
	inc	eax
	mov	ecx,[g_mqc_free]
	mov	[r12+MQ_NEXT],ecx
	mov	[g_mqc_free],eax
.out:
	pop	rbx
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	ret

; r12 = a slot: off its connection (its stream reset, its entry free, the
; connection's load one less). Clobbers rax, rbx, rcx, rdx, rsi, rdi, r8-r11,
; r14, r15.
mqc_detach:
	mov	eax,[r12+MQ_STATE]
	cmp	eax,MQS_WAIT
	jb	.out
	cmp	eax,MQS_OPEN
	ja	.out
	call	mqc_uc_regs
	jc	.out
	dec	dword [r15+QCC_W+W3_LOAD]
	jns	@f
	mov	dword [r15+QCC_W+W3_LOAD],0
@@:
	mov	r8,[r12+MQ_ENT]
	test	r8,r8
	jz	.out
	mov	qword [r12+MQ_ENT],0
	call	mqc_owns
	jne	.out
	push	r8
	call	qth_of
	mov	rdx,[rax+TX_HIGH]		; its final size: what went of it
	shl	rdx,QRST_FSHIFT
	or	rdx,H3E_NO_ERROR
	mov	rax,[r8+QST_ID]
	call	qc_rst_add
	mov	rdx,H3E_NO_ERROR or QRST_STOP	; and no more of the proxy's
	mov	rax,[r8+QST_ID]
	call	qc_rst_add
	pop	r8
	call	mqc_entry_free
	call	qc_dirty
.out:
	ret

; ------------------------------------------------------------ a stream

; r12 = a slot: a connection of its relay pool's for it, its stream opened
; at once when that is ready (else when it is: mqc_uc_ready). MQS_FAILED
; when none could be had. Clobbers rax, rbx, rcx, rdx, rsi, rdi, r8-r11, r14,
; r15.
mqc_start:
	mov	dword [r12+MQ_NP],0		; (what was held for a failed one: gone)
	mov	qword [r12+MQ_ENT],0
	mov	dword [r12+MQ_STATE],MQS_FAILED
	push	rbp
	mov	edi,[r12+MQ_POOL]
	mov	esi,NIL
	call	server_pick
	cmp	eax,NIL
	je	.out
	mov	ebp,eax
	mov	[r12+MQ_RSERVER],eax
	mov	eax,[r12+MQ_POOL]
	imul	rax,rax,PL_SIZE
	mov	eax,[g_pools+rax+PL_QCONNS]
	mov	[g_h3ulim],eax
	mov	edi,ebp
	xor	esi,esi
	call	h3u_find			; one with room
	cmp	edi,NIL
	jne	.attach
	mov	edi,ebp
	mov	esi,[r12+MQ_LST]
	mov	edx,[r12+MQ_POOL]
	call	h3u_new				; another
	cmp	edi,NIL
	jne	.attach
	mov	edi,ebp
	mov	esi,1
	call	h3u_find			; the least loaded
	cmp	edi,NIL
	je	.out
.attach:
	mov	ebx,edi
	mov	[r12+MQ_UC],edi
	sess_ptr
	mov	ecx,[rax+S_GEN]
	mov	[r12+MQ_UCG],ecx
	qc_regs
	inc	dword [r15+QCC_W+W3_LOAD]
	mov	dword [r12+MQ_STATE],MQS_WAIT
	cmp	dword [r15+QCC_W+W3_READY],0
	je	.out
	call	mqc_stream_open
.out:
	pop	rbp
	ret

; r12 = a slot: ebx, r15 = its connection; CF when it is gone. Keeps all but
; rax, rbx, r14, r15, flags.
mqc_uc:
mqc_uc_regs:
	mov	ebx,[r12+MQ_UC]
	sess_ptr
	mov	r14d,[r12+MQ_UCG]
	cmp	[rax+S_GEN],r14d
	jne	.gone
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.gone
	test	dword [rax+S_FLAGS],SF_QC
	jz	.gone
	qc_regs
	test	dword [r15+QC_FLAGS],QF_CLOSE
	jnz	.gone
	cmp	dword [r15+QC_STATE],QCS_CLOSING
	je	.gone
	clc
	ret
.gone:
	stc
	ret

; r8 = an entry, r12 = a slot: ZF when the entry is that slot's stream
mqc_owns:
	push	rax
	cmp	dword [r8+QST_KIND],QSK_MQC
	jne	@f
	mov	rax,r12
	sub	rax,[g_mqc_base]
	shr	rax,MQC_SHIFT
	add	eax,MQ_MARK
	cmp	[r8+QST_SESS],eax
	jne	@f
	mov	eax,[r12+MQ_GEN]
	cmp	[r8+QST_SGEN],eax
@@:
	pop	rax
	ret

; r8 = a MASQUE stream's entry, r15 = its connection: free
mqc_entry_free:
	mov	dword [r8+QST_KIND],QSK_FREE
	mov	dword [r8+QST_SESS],NIL
	qst_bit	btr, r8, QC_QSTM
	inc	qword [r15+QC_SDONE]
	ret

; r12 = a slot, ebx, r15 = its connection (ready): its stream, the CONNECT
; in its ring. Stays MQS_WAIT when the server allows no stream more now.
; Clobbers rax, rcx, rdx, rsi, rdi, r8-r11, r13.
mqc_stream_open:
	mov	rax,[r15+QC_NEXTBIDI]		; a stream the server allows?
	shr	rax,2
	cmp	rax,[r15+QC_MAXS_PEER]
	jae	.out
	mov	rax,[r15+QC_NEXTBIDI]
	call	qst_new
	test	r8,r8
	jz	.out
	add	qword [r15+QC_NEXTBIDI],4
	mov	dword [r8+QST_KIND],QSK_MQC
	qst_bit	bts, r8, QC_QSTM
	mov	rax,r12
	sub	rax,[g_mqc_base]
	shr	rax,MQC_SHIFT
	add	eax,MQ_MARK
	mov	[r8+QST_SESS],eax
	mov	ecx,[r12+MQ_GEN]
	mov	[r8+QST_SGEN],ecx
	mov	qword [r8+QST_MSD],65536	; (the proxy's capsules: read past)
	mov	qword [r8+QST_FTYPE],-1
	mov	ecx,[g_tick]
	mov	[r8+QST_OPENED],ecx
	mov	[r12+MQ_ENT],r8
	mov	rcx,[r8+QST_ID]
	mov	[r12+MQ_SID],rcx
	mov	qword [r12+MQ_FTYPE],-1
	mov	dword [r12+MQ_FHN],0
	mov	dword [r12+MQ_HBN],0
	mov	qword [r12+MQ_CTYPE],-1
	mov	dword [r12+MQ_CHN],0
	call	qth_of				; its send ring: the header with the
	mov	r13,rax				; connection, the ring in its slot
	mov	rdi,rax
	xor	eax,eax
	repeat TX_ACK / 8, k:0
		mov	[rdi+k*8],rax
	end repeat
	mov	[rdi+TX_XLO],rax
	mov	[rdi+TX_XHI],rax
	mov	dword [rdi+TX_CAPV],MQ_RCAP
	mov	rax,[r15+QC_PSD_BIDI]
	mov	[rdi+TX_MAXSD],rax
	lea	rax,[r12+MQ_RING]
	mov	[rdi+TX_RING],rax
	mov	eax,[r8+QST_SESS]
	mov	[rdi+TX_OWN],eax
	mov	eax,[r8+QST_SGEN]
	mov	[rdi+TX_OWNG],eax
	; HEADERS: the field section after 16 bytes of room for its frame header
	lea	rdi,[r12+MQ_HB+16]
	call	mqc_encode
	jc	.failed
	mov	ecx,edi
	lea	rax,[r12+MQ_HB+16]
	sub	ecx,eax
	lea	rdi,[r12+MQ_HB+16]
	mov	dl,1
	call	h3_fhdr				; rsi = the frame, eax = its header's length
	add	ecx,eax
	call	h3tx_put
	mov	rax,r8				; sendable now
	lea	rcx,[r15+QC_QST]
	sub	rax,rcx
	xor	edx,edx
	mov	ecx,QST_SIZE
	div	rcx
	mov	ecx,eax
	call	qe_ptr
	bts	[rax+QE_QSEND],rcx
	mov	dword [r12+MQ_STATE],MQS_REQ
	call	qc_dirty
.out:
	ret
.failed:
	call	mqc_entry_free
	mov	qword [r12+MQ_ENT],0
	dec	dword [r15+QCC_W+W3_LOAD]
	mov	dword [r12+MQ_STATE],MQS_FAILED
	ret

; rdi = where, r12 = a slot: its CONNECT's field section (QPACK: static
; references and literals, no table); rdi past it. CF when it does not fit.
; Clobbers rax, rcx, rdx, rsi, r9-r11.
mqc_encode:
	lea	r11,[r12+MQ_HB+MQ_HBCAP-8]	; (the limit)
	mov	word [rdi],0			; Required Insert Count 0, Base 0
	add	rdi,2
	lea	rsi,[mqc_fields]
	mov	ecx,mqc_fields.len
	rep	movsb
	; :authority (a literal with the static name 0): the relay pool's `host`,
	; else the name its TLS asks for (sni), else its server's name
	mov	byte [rdi],0x50
	inc	rdi
	mov	eax,[r12+MQ_POOL]
	imul	rax,rax,PL_SIZE
	mov	ecx,[g_pools+rax+PL_HOSTL]
	mov	rsi,[g_pools+rax+PL_HOSTN]
	test	ecx,ecx
	jnz	@f
	mov	ecx,[g_pools+rax+PL_TLS_SNILEN]
	mov	rsi,[g_pools+rax+PL_TLS_SNI]
	test	ecx,ecx
	jnz	@f
	mov	eax,[r12+MQ_RSERVER]
	imul	rax,rax,SV_SIZE
	mov	rsi,[g_servers+rax+SV_TEXT]
	mov	ecx,[g_servers+rax+SV_TLEN]
@@:
	cmp	ecx,200
	ja	.big
	mov	[rdi],cl			; (7-bit prefix, under 127... or two bytes)
	cmp	ecx,127
	jb	.auth_len
	mov	byte [rdi],0x7F
	inc	rdi
	lea	eax,[rcx-127]
	mov	[rdi],al
.auth_len:
	inc	rdi
	rep	movsb
	; :path (a literal with the static name 1): the template made out
	mov	byte [rdi],0x51
	inc	rdi
	push	rdi				; (its length byte, then the text)
	add	rdi,2
	mov	eax,[r12+MQ_TPOOL]
	imul	rax,rax,PL_SIZE
	mov	ecx,[g_pools+rax+PL_MQCPL]
	mov	rsi,[g_pools+rax+PL_MQCP]
	test	ecx,ecx
	jnz	@f
	lea	rsi,[mqc_path_def]
	mov	ecx,mqc_path_def.len
@@:
	lea	r10,[rsi+rcx]
.tpl:
	cmp	rsi,r10
	jae	.tpl_done
	cmp	rdi,r11
	jae	.big_pop
	mov	al,[rsi]
	cmp	al,'{'
	jne	.tpl_byte
	lea	rax,[rsi+13]
	cmp	rax,r10
	ja	.tpl_byte
	mov	rax,'{target_'
	cmp	[rsi],rax
	jne	.tpl_byte
	cmp	dword [rsi+8],'host'
	jne	@f
	cmp	byte [rsi+12],'}'
	jne	@f
	add	rsi,13
	call	.host
	jmp	.tpl
@@:
	cmp	dword [rsi+8],'port'
	jne	.tpl_byte
	cmp	byte [rsi+12],'}'
	jne	.tpl_byte
	add	rsi,13
	call	.port
	jmp	.tpl
.tpl_byte:
	movsb
	jmp	.tpl
.tpl_done:
	pop	rdx				; the length: 2 bytes (127 + a 7-bit
	mov	rax,rdi				; continuation), the text already after
	sub	rax,rdx
	sub	eax,2
	cmp	eax,127
	jae	.two
	mov	[rdx],al			; one byte: the text moves back one
	lea	rsi,[rdx+2]
	lea	rdi,[rdx+1]
	mov	ecx,eax
	rep	movsb
	jmp	.capsule
.two:
	sub	eax,127
	cmp	eax,127
	ja	.big
	mov	byte [rdx],0x7F
	mov	[rdx+1],al
.capsule:
	lea	rax,[rdi+mqc_capsule.len]
	cmp	rax,r11
	ja	.big
	lea	rsi,[mqc_capsule]
	mov	ecx,mqc_capsule.len
	rep	movsb
	clc
	ret
.big_pop:
	pop	rdx
.big:
	stc
	ret
; the target's host (its server's name or address, its brackets off, an
; IPv6 address's colons as %3A) / its port, from SV_TEXT. Keeps rsi, r10, r11.
.host:
	push	rsi
	call	.split				; rsi/ecx = the host, r9/edx = the port
@@:
	test	ecx,ecx
	jz	.host_done
	cmp	rdi,r11
	jae	.host_done
	lodsb
	dec	ecx
	cmp	al,':'
	jne	.host_byte
	mov	byte [rdi],'%'
	mov	word [rdi+1],'3A'
	add	rdi,3
	jmp	@b
.host_byte:
	stosb
	jmp	@b
.host_done:
	pop	rsi
	ret
.port:
	push	rsi
	call	.split
	mov	rsi,r9
	mov	ecx,edx
	rep	movsb
	pop	rsi
	ret
; rsi/ecx = host, r9/edx = port of the target's text. Clobbers rax.
.split:
	mov	eax,[r12+MQ_SERVER]
	imul	rax,rax,SV_SIZE
	mov	rsi,[g_servers+rax+SV_TEXT]
	mov	ecx,[g_servers+rax+SV_TLEN]
	lea	r9,[rsi+rcx]			; the last ':' parts them
@@:
	cmp	r9,rsi
	jbe	.split_none
	dec	r9
	cmp	byte [r9],':'
	jne	@b
	lea	edx,[rsi+rcx]
	mov	eax,r9d
	sub	edx,eax
	dec	edx				; the port's length
	mov	ecx,r9d
	sub	ecx,esi				; the host's
	inc	r9
	cmp	byte [rsi],'['
	jne	@f
	inc	rsi				; [v6]: without them
	sub	ecx,2
@@:
	ret
.split_none:
	lea	r9,[rsi+rcx]
	xor	edx,edx
	ret

; client.inc, a connection just ready (ebx, r15): the flows waiting for it
; get their streams. Keeps rbx, rbp, r12-r15.
mqc_uc_ready:
	cmp	dword [g_plan_mqc],0
	je	.none
	push	r12
	push	r13
	push	rbp
	push	r14
	push	r15
	push	rbx
	xor	ebp,ebp
.slot:
	cmp	ebp,[g_mqc_bump]
	jae	.done
	mqc_at	ebp
	inc	ebp
	cmp	dword [r12+MQ_STATE],MQS_WAIT
	jne	.slot
	mov	eax,[rsp]
	cmp	[r12+MQ_UC],eax
	jne	.slot
	mov	ebx,eax
	sess_ptr
	mov	ecx,[rax+S_GEN]
	cmp	[r12+MQ_UCG],ecx
	jne	.slot
	qc_regs
	call	mqc_stream_open
	call	mqc_flush
	jmp	.slot
.done:
	pop	rbx
	pop	r15
	pop	r14
	pop	rbp
	pop	r13
	pop	r12
.none:
	ret

; h3u_gone, a client connection going (ebx, r15): its flows' streams
; fail (their next datagrams open others). Keeps rbx, rbp, r12-r15.
mqc_uc_gone:
	cmp	dword [g_plan_mqc],0
	je	.none
	push	r12
	push	rbp
	xor	ebp,ebp
.slot:
	cmp	ebp,[g_mqc_bump]
	jae	.done
	mqc_at	ebp
	inc	ebp
	mov	eax,[r12+MQ_STATE]
	cmp	eax,MQS_WAIT
	jb	.slot
	cmp	eax,MQS_OPEN
	ja	.slot
	cmp	[r12+MQ_UC],ebx
	jne	.slot
	mov	r8,[r12+MQ_ENT]
	test	r8,r8
	jz	@f
	call	mqc_owns
	jne	@f
	call	mqc_entry_free
@@:
	mov	qword [r12+MQ_ENT],0
	mov	dword [r12+MQ_STATE],MQS_FAILED
	mov	dword [r12+MQ_NP],0
	mov	dword [r12+MQ_PUSED],0
	jmp	.slot
.done:
	pop	rbp
	pop	r12
.none:
	ret

; r12 = a slot, ebx, r15 = its connection: when its stream is open, the
; datagrams held go. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11, r13.
mqc_flush:
	cmp	dword [r12+MQ_STATE],MQS_OPEN
	jne	.out
	xor	r13d,r13d
	push	rbp
	xor	ebp,ebp				; (where the next one is)
.dg:
	cmp	r13d,[r12+MQ_NP]
	jae	.flushed
	lea	rsi,[r12+MQ_PEND+rbp]
	mov	ecx,[r12+MQ_PLEN+r13*4]
	add	ebp,ecx
	push	r13
	push	rbp
	call	mqc_dg_queue
	pop	rbp
	pop	r13
	inc	r13d
	jmp	.dg
.flushed:
	pop	rbp
	mov	dword [r12+MQ_NP],0
	mov	dword [r12+MQ_PUSED],0
.out:
	ret

; r12 = an open slot, rsi = a datagram, ecx = its length: a DATAGRAM frame
; in its connection's queue (its stream's quarter ID, context 0), or
; dropped (no room, too large for a packet: UDP's way). Clobbers rax, rbx,
; rcx, rdx, rsi, rdi, r8-r11, r14, r15.
mqc_dg_queue:
	push	rcx
	push	rsi
	call	mqc_uc_regs
	pop	rsi
	pop	rcx
	jc	.out
	cmp	dword [r15+QC_H3DGP],0		; the proxy takes HTTP Datagrams
	je	mqc_capsule_out
	mov	r8,[r12+MQ_SID]
	shr	r8,2
	lea	eax,[ecx+1+8]			; its payload at most
	cmp	rax,[r15+QC_DGMAX]
	ja	mqc_capsule_out			; (too large for a frame, a packet, a slot:
	mov	edx,[r15+QC_MTU]		; a capsule on the stream instead)
	sub	edx,64
	cmp	eax,edx
	ja	mqc_capsule_out
	cmp	eax,DGQ_SZ
	ja	mqc_capsule_out
	cmp	dword [r15+QC_DGN],DGQ_N
	jae	mqc_capsule_out
	mov	eax,[r15+QC_DGH]
	add	eax,[r15+QC_DGN]
	and	eax,DGQ_N - 1
	push	rax
	imul	edi,eax,DGQ_SZ
	lea	rdi,[r15+QC_DGQ+rdi]
	mov	rdx,rdi
	mov	rax,r8
	push	rcx
	push	rsi
	call	qv_write
	pop	rsi
	pop	rcx
	mov	byte [rdi],0			; context 0
	inc	rdi
	rep	movsb
	sub	rdi,rdx
	pop	rax
	mov	[r15+QC_DGLEN+rax*4],edi
	inc	dword [r15+QC_DGN]
	call	qc_dirty
.out:
	ret

; mqc_dg_queue's other way: rsi = a datagram, ecx = its length (r12 = an
; open slot, ebx, r15 = its connection): a DATA frame with a DATAGRAM capsule
; (type 0, context 0) on its stream, when its ring has room (else dropped,
; as a full socket would). Clobbers rax, rcx, rdx, rsi, rdi, r8-r11, r13.
mqc_capsule_out:
	mov	r8,[r12+MQ_ENT]
	test	r8,r8
	jz	.out
	call	mqc_owns
	jne	.out
	push	rsi
	push	rcx
	call	qth_of
	mov	r13,rax
	sub	rsp,32				; DATA, its length, the capsule's type,
	mov	rdi,rsp				; its length, the context
	mov	byte [rdi],0			; DATA
	inc	rdi
	mov	eax,[rsp+32]			; the frame's payload: the capsule's type
	lea	edx,[rax+1]			; (1), its length (a varint of the context
	mov	ecx,1				; and the datagram), those
	cmp	edx,63
	jbe	@f
	mov	ecx,2
	cmp	edx,16383
	jbe	@f
	mov	ecx,4
@@:
	lea	eax,[rdx+rcx+1]
	call	qv_write
	mov	byte [rdi],0			; DATAGRAM capsule
	inc	rdi
	mov	eax,[rsp+32]
	inc	eax				; the context, then the datagram
	call	qv_write
	mov	byte [rdi],0
	inc	rdi
	mov	rcx,rdi
	sub	rcx,rsp				; the header's length
	mov	eax,[rsp+32]
	add	eax,ecx				; all of it
	mov	rdx,[r13+TX_END]		; room in the ring?
	sub	rdx,[r13+TX_BASE]
	add	rdx,rax
	cmp	edx,[r13+TX_CAPV]
	ja	.full
	mov	rsi,rsp
	call	h3tx_put
	mov	ecx,[rsp+32]
	mov	rsi,[rsp+40]
	call	h3tx_put
	add	rsp,48
	mov	rax,r8				; sendable now
	lea	rcx,[r15+QC_QST]
	sub	rax,rcx
	xor	edx,edx
	mov	ecx,QST_SIZE
	div	rcx
	mov	ecx,eax
	call	qe_ptr
	bts	[rax+QE_QSEND],rcx
	jmp	qc_dirty
.full:
	add	rsp,48
.out:
	ret

; ------------------------------------------------------------ the proxy's side

; http3.inc, bytes of a MASQUE stream in order: rdi = its entry, rsi = them,
; ecx = how many, edx = 1 with its FIN (ebx, r15 = the connection): the
; proxy's answer (HEADERS: :status), DATA and other frames read past.
; Keeps rbx, rbp, r12-r15.
mqc_stream_bytes:
	push	rbx
	push	r15
	push	r12
	push	r13
	push	r14
	push	rbp
	mov	r8,rdi
	mov	ebp,edx
	mov	eax,[r8+QST_SESS]
	sub	eax,MQ_MARK
	cmp	eax,MQC_N
	jae	.out
	mqc_at	eax
	call	mqc_owns
	jne	.out
	lea	r13,[rsi+rcx]			; (the end)
.byte:
	cmp	rsi,r13
	jae	.ended
	cmp	qword [r12+MQ_FTYPE],-1
	jne	.payload
	; a frame's header: type and length (varints), gathered in MQ_FH
	mov	eax,[r12+MQ_FHN]
	cmp	eax,16
	jae	.fail
	mov	cl,[rsi]
	mov	[r12+MQ_FH+rax],cl
	inc	dword [r12+MQ_FHN]
	inc	rsi
	movzx	ecx,byte [r12+MQ_FH]		; whole yet? (a varint's length: 1 shl
	shr	ecx,6				; its top two bits)
	mov	edx,1
	shl	edx,cl				; the type's bytes
	cmp	[r12+MQ_FHN],edx
	jb	.byte
	je	.byte				; (the length's first byte still to come)
	movzx	ecx,byte [r12+MQ_FH+rdx]
	shr	ecx,6
	mov	eax,1
	shl	eax,cl
	add	eax,edx
	cmp	[r12+MQ_FHN],eax
	jb	.byte
	push	rsi
	lea	rsi,[r12+MQ_FH]
	lea	rdx,[rsi+16]
	call	qv_read				; the type
	mov	[r12+MQ_FTYPE],rax
	call	qv_read				; the length
	mov	[r12+MQ_FLEFT],rax
	pop	rsi
	mov	dword [r12+MQ_FHN],0
	cmp	qword [r12+MQ_FTYPE],1
	jne	.check_end
	mov	dword [r12+MQ_HBN],0
	cmp	rax,MQ_HBCAP
	ja	.fail				; (an answer's head that large: not one we read)
	jmp	.check_end
.payload:
	mov	rcx,r13
	sub	rcx,rsi
	cmp	rcx,[r12+MQ_FLEFT]
	jbe	@f
	mov	rcx,[r12+MQ_FLEFT]
@@:
	sub	[r12+MQ_FLEFT],rcx
	cmp	qword [r12+MQ_FTYPE],0		; DATA, the stream open: capsules
	jne	.not_data
	cmp	dword [r12+MQ_STATE],MQS_OPEN
	jne	.skip
	lea	rax,[rsi+rcx]
	push	rax
	call	mqc_capsules
	pop	rsi
	call	mqc_owns			; (its flow may have ended on it)
	jne	.out
	jmp	.check_end
.not_data:
	cmp	qword [r12+MQ_FTYPE],1
	jne	.skip
	mov	eax,[r12+MQ_HBN]		; HEADERS: gathered
	lea	rdi,[r12+MQ_HB+rax]
	add	[r12+MQ_HBN],ecx
	rep	movsb
	jmp	.check_end
.skip:
	add	rsi,rcx
.check_end:
	cmp	qword [r12+MQ_FLEFT],0
	jne	.byte
	cmp	qword [r12+MQ_FTYPE],1
	mov	qword [r12+MQ_FTYPE],-1
	jne	.byte
	cmp	dword [r12+MQ_STATE],MQS_REQ	; its answer's head (later ones, trailers:
	jne	.byte				; read past)
	push	rsi
	push	r8
	call	mqc_answer
	pop	r8
	pop	rsi
	call	mqc_owns			; (still its stream: a refusal ends it)
	jne	.out
	jmp	.byte
.ended:
	call	mqc_owns
	jne	.out
	call	mqc_credit
	test	ebp,ebp
	jz	.out
.fail:
	call	mqc_stream_failed
.out:
	pop	rbp
	pop	r14
	pop	r13
	pop	r12
	pop	r15
	pop	rbx
	ret

; r12 = an open slot, rsi/ecx = bytes of its DATA frames, in order: the
; capsules in them (RFC 9297: type, length, value, both varints), a DATAGRAM
; one (type 0, context 0) to its flow's client; others read past, as one
; too large to keep. Clobbers rax, rcx, rdx, rsi, rdi, r9-r11.
mqc_capsules:
	push	r13
	push	r8
	lea	r13,[rsi+rcx]
.byte:
	cmp	rsi,r13
	jae	.out
	cmp	qword [r12+MQ_CTYPE],-1
	jne	.payload
	mov	eax,[r12+MQ_CHN]		; its header: type and length, gathered
	cmp	eax,16
	jae	.out
	mov	cl,[rsi]
	mov	[r12+MQ_CH+rax],cl
	inc	dword [r12+MQ_CHN]
	inc	rsi
	movzx	ecx,byte [r12+MQ_CH]
	shr	ecx,6
	mov	edx,1
	shl	edx,cl				; the type's bytes
	cmp	[r12+MQ_CHN],edx
	jbe	.byte
	movzx	ecx,byte [r12+MQ_CH+rdx]
	shr	ecx,6
	mov	eax,1
	shl	eax,cl
	add	eax,edx
	cmp	[r12+MQ_CHN],eax
	jb	.byte
	push	rsi
	push	r13
	lea	rsi,[r12+MQ_CH]
	lea	rdx,[rsi+16]
	call	qv_read
	mov	[r12+MQ_CTYPE],rax
	call	qv_read
	mov	[r12+MQ_CLEFT],rax
	pop	r13
	pop	rsi
	mov	dword [r12+MQ_CHN],0
	mov	dword [r12+MQ_CBN],0
	jmp	.check
.payload:
	mov	rcx,r13
	sub	rcx,rsi
	cmp	rcx,[r12+MQ_CLEFT]
	jbe	@f
	mov	rcx,[r12+MQ_CLEFT]
@@:
	sub	[r12+MQ_CLEFT],rcx
	cmp	qword [r12+MQ_CTYPE],0
	jne	.skip
	mov	eax,[r12+MQ_CBN]
	lea	edx,[rax+rcx]
	cmp	edx,MQ_CBCAP
	ja	.skip_big			; (more than a datagram: read past)
	lea	rdi,[r12+MQ_CB+rax]
	mov	[r12+MQ_CBN],edx
	rep	movsb
	jmp	.check
.skip_big:
	mov	dword [r12+MQ_CBN],MQ_CBCAP + 1
.skip:
	add	rsi,rcx
.check:
	cmp	qword [r12+MQ_CLEFT],0
	jne	.byte
	mov	rax,[r12+MQ_CTYPE]
	mov	qword [r12+MQ_CTYPE],-1
	test	rax,rax
	jnz	.byte
	mov	ecx,[r12+MQ_CBN]		; a DATAGRAM capsule, whole: its context
	cmp	ecx,MQ_CBCAP
	ja	.byte
	push	rsi
	push	r13
	lea	rsi,[r12+MQ_CB]
	lea	rdx,[rsi+rcx]
	call	qv_read
	jc	.none
	test	rax,rax
	jnz	.none				; (context 0 alone)
	mov	rcx,rdx
	sub	rcx,rsi
	call	mqc_deliver
.none:
	pop	r13
	pop	rsi
	call	mqc_owns_slot			; its flow may have ended on it
	jne	.out
	jmp	.byte
.out:
	pop	r8
	pop	r13
	ret

; r12 = a slot: ZF while it is still open (mqc_deliver may have ended it)
mqc_owns_slot:
	cmp	dword [r12+MQ_STATE],MQS_OPEN
	ret

; r8 = a MASQUE stream's entry, r15 = its connection: what was read of it
; given back (MAX_STREAM_DATA when half its window is used)
mqc_credit:
	push	rax
	mov	rax,[r8+QST_RXOFF]
	add	rax,65536
	sub	rax,[r8+QST_MSD]
	cmp	rax,32768
	jb	.out
	add	rax,[r8+QST_MSD]
	mov	[r8+QST_MSD],rax
	mov	dword [r8+QST_MSDPEND],1
	or	dword [r15+QC_FL2],QF2_MSD
	call	qc_dirty
.out:
	pop	rax
	ret

; r12 = a slot whose answer's head is gathered (MQ_HB, MQ_HBN), ebx, r15 =
; its connection: 2xx opens it (the datagrams held go), else it failed.
mqc_answer:
	push	r13
	lea	rsi,[r12+MQ_HB]
	mov	edx,[r12+MQ_HBN]
	call	qpack_decode			; g_h3f: eax fields
	test	eax,eax
	jle	.bad
	lea	r13,[g_h3f]
	cmp	dword [r13+HP_NLEN],7
	jne	.bad
	mov	rsi,[r13+HP_NAME]
	cmp	dword [rsi],':sta'
	jne	.bad
	cmp	dword [r13+HP_VLEN],3
	jne	.bad
	mov	rsi,[r13+HP_VALUE]
	cmp	byte [rsi],'1'			; (1xx: the final one still to come)
	je	.out
	cmp	byte [rsi],'2'
	jne	.bad
	mov	dword [r12+MQ_STATE],MQS_OPEN
	call	mqc_flush
	jmp	.out
.bad:
	call	mqc_stream_failed
.out:
	pop	r13
	ret

; r12 = a slot (or http3.inc: r8 = its entry, reset or stopped by the
; proxy: mqc_peer_gone), ebx, r15 = its connection: its stream gone, the
; slot failed (the next datagram opens another).
mqc_stream_failed:
	mov	r8,[r12+MQ_ENT]
	test	r8,r8
	jz	.slot
	call	mqc_owns
	jne	.slot
	push	r8
	mov	rax,[r8+QST_ID]
	mov	rdx,H3E_REQ_CANCELLED or QRST_STOP
	call	qc_rst_add
	call	qth_of
	mov	rdx,[rax+TX_HIGH]
	shl	rdx,QRST_FSHIFT
	or	rdx,H3E_REQ_CANCELLED
	mov	rax,[r8+QST_ID]
	call	qc_rst_add
	pop	r8
	call	mqc_entry_free
	call	qc_dirty
.slot:
	mov	qword [r12+MQ_ENT],0
	cmp	dword [r12+MQ_STATE],MQS_WAIT
	jb	.out
	cmp	dword [r12+MQ_STATE],MQS_OPEN
	ja	.out
	dec	dword [r15+QCC_W+W3_LOAD]
	jns	@f
	mov	dword [r15+QCC_W+W3_LOAD],0
@@:
	mov	dword [r12+MQ_STATE],MQS_FAILED
	mov	dword [r12+MQ_NP],0
	mov	dword [r12+MQ_PUSED],0
.out:
	ret

; http3.inc: r8 = a MASQUE stream's entry the proxy reset (ebx, r15 = the
; connection). Keeps rbx, rbp, r12-r15. (Its STOP_SENDING says nothing to
; us: the CONNECT sends no body; an answer may follow it, 421 say.)
mqc_peer_gone:
	push	r12
	mov	eax,[r8+QST_SESS]
	sub	eax,MQ_MARK
	cmp	eax,MQC_N
	jae	.out
	mqc_at	eax
	call	mqc_owns
	jne	.out
	call	mqc_stream_failed
.out:
	pop	r12
	ret

; r12 = an open slot, rsi = a datagram from the proxy, ecx = its length: to
; its flow's client, from the listening socket (its source address kept),
; counted as the backend's answer; its last ends the flow (udp_close, the
; slot freed then). Keeps rbx, r12-r15.
mqc_deliver:
	push	rbx
	push	r12
	push	r15
	push	rbp
	push	r13
	push	r14
	mov	rbp,rsi
	mov	ecx,ecx
	mov	r14,[r12+MQ_FLOW]		; its flow, still that one?
	mov	eax,[r12+MQ_FGEN]
	cmp	[r14+FL_GEN],eax
	jne	.out
	; to the client: from its listening socket, its source address kept
	sub	rsp,MM_SIZE + 16
	mov	[rsp+MM_SIZE],rbp
	mov	[rsp+MM_SIZE+8],rcx
	lea	rax,[r14+FL_SA]
	mov	[rsp+MM_NAME],rax
	mov	eax,[r14+FL_SALEN]
	mov	[rsp+MM_NAMELEN],rax
	lea	rax,[rsp+MM_SIZE]
	mov	[rsp+MM_IOV],rax
	mov	qword [rsp+MM_IOVLEN],1
	lea	rax,[r14+FL_CTL]
	mov	[rsp+MM_CTL],rax
	mov	eax,[r14+FL_CTLLEN]
	mov	[rsp+MM_CTLLEN],rax
	mov	qword [rsp+48],0		; (msg_flags, msg_len)
	mov	edi,[r14+FL_LFD]
	mov	rsi,rsp
	mov	edx,1
	mov	r10d,MSG_DONTWAIT
	mov	eax,SYS_sendmmsg
	push	rcx
	syscall
	pop	rcx
	add	rsp,MM_SIZE + 16
	; counted as its backend's answer
	mov	r8d,[r14+FL_LST]
	add	[g_st_l_out+r8*8],rcx
	add	[r14+FL_BOUT],rcx
	inc	qword [g_st_l_dgout+r8*8]
	mov	eax,[g_tick]
	mov	[r14+FL_LAST],eax
	cmp	dword [r14+FL_LEFT],UD_NO_LIMIT
	je	.out
	dec	dword [r14+FL_LEFT]
	jnz	.out
	mov	rdi,r14				; its last: the flow ends
	call	udp_close
.out:
	pop	r14
	pop	r13
	pop	rbp
	pop	r15
	pop	r12
	pop	rbx
	ret

; masque.inc's mq_h3_dgram, on a client connection: rsi..rdx = a DATAGRAM
; frame's payload (ebx, r15 = the connection): to its flow's client.
; Keeps rbx, rbp, r12-r15.
mqc_h3_dgram:
	push	r12
	push	r13
	push	r14
	push	r15
	push	rbx
	push	rbp
	call	qv_read				; the quarter stream ID
	jc	.out
	shl	rax,2				; (a client's bidirectional: ours)
	push	rax
	call	qv_read				; the context
	pop	rcx
	jc	.out
	test	rax,rax
	jnz	.out				; (none but 0 here)
	mov	rbp,rsi
	mov	r13,rdx
	mov	rax,rcx
	call	qst_find
	test	r8,r8
	jz	.out
	cmp	dword [r8+QST_KIND],QSK_MQC
	jne	.out
	mov	eax,[r8+QST_SESS]
	sub	eax,MQ_MARK
	cmp	eax,MQC_N
	jae	.out
	mqc_at	eax
	call	mqc_owns
	jne	.out
	cmp	dword [r12+MQ_STATE],MQS_OPEN
	jne	.out
	mov	rsi,rbp
	mov	rcx,r13
	sub	rcx,rbp
	call	mqc_deliver
.out:
	pop	rbp
	pop	rbx
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	ret

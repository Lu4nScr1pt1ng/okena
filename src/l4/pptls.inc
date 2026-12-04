; A tcp listener that ends TLS and sends a PROXY v2 header tells its backend
; about the TLS too, in the TLVs HAProxy's send-proxy-v2-ssl-cn writes and
; okena's own `proxy_protocol accept` reads (pptlv.inc):
;
;   PP2_TYPE_AUTHORITY (0x02)   the name the client asked for (SNI)
;   PP2_TYPE_SSL (0x20)         client: PP2_CLIENT_SSL (1), CERT_CONN (2) when
;                               it showed a certificate in this handshake,
;                               CERT_SESS (4) in this session (resumed too);
;                               verify: 0 a certificate verified, 1 none;
;     PP2_SUBTYPE_SSL_VERSION (0x21)  TLSv1.3, TLSv1.2
;     PP2_SUBTYPE_SSL_CN (0x22)       the certificate's commonName
;     PP2_SUBTYPE_SSL_CIPHER (0x23)   the suite, as IANA names it
;
; The header is built at accept (pp_build), before TLS; once the handshake
; is done the whole of it, TLVs added, goes in a table of its own (PXT_*,
; mapped only when such a listener is there) and PX_EXT says so.

PXT_SHIFT	:= 9				; 512: the address header (52 at most), SNI (3 + 255), SSL (8 + 3 * 3 + 64 + 7 + 45)
PX_EXT		:= 120				; d (in the PX record): the header is the PXT record's
assert PX_HDR + 108 <= PX_EXT & PX_EXT + 4 <= PX_SIZE

bss
	align 8
	g_pxt_base	dq ?
end bss

; worker start, before the TLS tables (ja4_worker_init): the table, when a
; tcp listener ends TLS and sends PROXY v2; it keeps the names and versions
; that go in it (this worker's plan flags). Keeps rbx, r12-r15.
pxt_worker_init:
	xor	ecx,ecx
.listener:
	cmp	ecx,[g_plan_listeners]
	jae	.out
	imul	rax,rcx,LS_SIZE
	inc	ecx
	cmp	dword [g_listeners+rax+LS_KIND],LK_TCP
	jne	.listener
	cmp	dword [g_listeners+rax+LS_TLS],0
	je	.listener
	cmp	dword [g_listeners+rax+LS_PT],0
	jne	.listener
	test	dword [g_listeners+rax+LS_FLAGS],LSF_PP_V2
	jz	.listener
	mov	dword [g_plan_sni],1
	mov	dword [g_plan_tlsv],1
	xor	edi,edi
	mov	esi,[g_sessions]
	shl	rsi,PXT_SHIFT
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	ja	.out
	mov	[g_pxt_base],rax
.out:
	ret

; ebx = session, rax = its PX record: rsi = its header's first byte not sent
; yet. Keeps all but rsi.
px_bytes:
	mov	esi,[rax+PX_HOFF]
	cmp	dword [rax+PX_EXT],0
	jne	.ext
	lea	rsi,[rax+PX_HDR+rsi]
	ret
.ext:
	push	rax
	mov	eax,ebx
	shl	rax,PXT_SHIFT
	add	rsi,rax
	add	rsi,[g_pxt_base]
	pop	rax
	ret

; ebx = a tcp session whose TLS handshake is done, r15 = its record, ecx =
; its TS_FLAGS then: its PROXY v2 header given the TLS TLVs. Keeps rbx,
; rcx, r12-r15.
pxt_add:
	cmp	qword [g_pxt_base],0
	je	.out
	push	rcx
	push	r12
	push	r13
	push	r14
	mov	r14d,ecx
	sess_ptr
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	test	dword [g_listeners+rax+LS_FLAGS],LSF_PP_V2
	jz	.done
	call	px_ptr
	mov	r12,rax
	mov	ecx,[r12+PX_HLEN]
	cmp	ecx,16
	jb	.done
	mov	r13d,ebx
	shl	r13,PXT_SHIFT
	add	r13,[g_pxt_base]
	lea	rsi,[r12+PX_HDR]
	mov	rdi,r13
	rep	movsb
	; the name it asked for
	call	sni_rec
	test	ecx,ecx
	jz	@f
	mov	byte [rdi],0x02
	mov	[rdi+2],cl
	mov	byte [rdi+1],0
	add	rdi,3
	mov	rsi,rax
	rep	movsb
@@:
	; the TLS: client, verify, then its sub-TLVs
	push	rdi				; (its length: at the end)
	mov	byte [rdi],0x20
	add	rdi,3
	mov	rax,[r15+H_BUF]
	mov	edx,[rax+HB_TS+TS_PEERL]
	mov	al,1				; PP2_CLIENT_SSL
	test	edx,edx
	jz	.client
	or	al,4				; CERT_SESS
	test	r14d,TF_RESUMED
	jnz	.client
	or	al,2				; CERT_CONN
.client:
	mov	[rdi],al
	mov	dword [rdi+1],0x01000000	; verify: 1, none
	test	edx,edx
	jz	@f
	mov	dword [rdi+1],0			; 0, verified
@@:
	add	rdi,5
	mov	eax,CCV_VER
	mov	r8d,0x21
	call	.sub
	mov	rax,[r15+H_BUF]
	mov	ecx,[rax+HB_TS+TS_PEERL]
	test	ecx,ecx
	jz	@f
	cmp	ecx,MTLS_NAME_MAX
	ja	@f
	mov	byte [rdi],0x22
	mov	byte [rdi+1],0
	mov	[rdi+2],cl
	add	rdi,3
	lea	rsi,[rax+HB_TS+TS_PEER]
	rep	movsb
@@:
	mov	eax,CCV_CIPHER
	mov	r8d,0x23
	call	.sub
	pop	rax				; the SSL TLV's length
	mov	rdx,rdi
	sub	rdx,rax
	sub	edx,3
	xchg	dl,dh
	mov	[rax+1],dx
	; the header's length: what follows its first 16 bytes
	mov	rdx,rdi
	sub	rdx,r13
	mov	[r12+PX_HLEN],edx
	sub	edx,16
	xchg	dl,dh
	mov	[r13+14],dx
	mov	dword [r12+PX_EXT],1
.done:
	pop	r14
	pop	r13
	pop	r12
	pop	rcx
.out:
	ret
; eax = CCV_*, r8b = the sub-TLV's type: it, when there is a value
.sub:
	push	rdi
	push	r8
	call	cci_value
	pop	r8
	pop	rdi
	test	ecx,ecx
	jz	.none
	mov	[rdi],r8b
	mov	byte [rdi+1],0
	mov	[rdi+2],cl
	add	rdi,3
	rep	movsb
.none:
	ret

; ---------------------------------------------------------- close_notify
;
; A tcp listener that ends TLS hands its records to the kernel (kTLS), which
; sends no close_notify of its own: when the backend is done, the client got
; a bare FIN, could not tell the end from a cut, and dropped its session (no
; resumption after). A close_notify alert record goes first now, as an http
; listener's close sends one.

rodata
	align 8
	l4cn_msg:				; struct msghdr
	dq 0					; msg_name
	dd 0, 0					; msg_namelen
	dq l4cn_iov, 1				; msg_iov, msg_iovlen
	dq l4cn_cmsg, 24			; msg_control, msg_controllen: CMSG_SPACE(1)
	dd 0, 0					; msg_flags
	l4cn_iov:
	dq l4cn_alert, 2
	l4cn_cmsg:				; CMSG_LEN(1), SOL_TLS, TLS_SET_RECORD_TYPE: an alert
	dq 17
	dd SOL_TLS, 1
	db 21, 0, 0, 0, 0, 0, 0, 0
	l4cn_alert	db 1, 0			; warning, close_notify
end rodata

; ebx = a tcp session whose backend is done sending, edx = 1 when the
; client's SHUT_WR follows at once (io_uring: hard-linked after the alert):
; when its listener ended TLS, the alert to the client. Keeps rbx, r12-r15.
l4_close_notify:
	sess_ptr
	mov	ecx,[rax+S_LST]
	imul	rcx,rcx,LS_SIZE
	cmp	dword [g_listeners+rcx+LS_KIND],LK_TCP
	jne	.out
	cmp	dword [g_listeners+rcx+LS_TLS],0
	je	.out
	cmp	dword [g_listeners+rcx+LS_PT],0
	jne	.out
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.epoll
	push	rdx
	mov	r8,rax
	call	ring_get_sqe
	pop	rdx
	mov	byte [rax+SQE_OPCODE],IORING_OP_SENDMSG
	mov	cl,IOSQE_FIXED_FILE or IOSQE_CQE_SKIP_SUCCESS
	test	dword [r8+S_FLAGS],SF_RAW
	jz	@f
	and	cl,not IOSQE_FIXED_FILE
@@:
	test	edx,edx
	jz	@f
	or	cl,IOSQE_IO_HARDLINK
@@:
	mov	[rax+SQE_FLAGS],cl
	mov	ecx,[r8+S_CLIENT]
	mov	[rax+SQE_FD],ecx
	lea	rcx,[l4cn_msg]
	mov	[rax+SQE_ADDR],rcx
	mov	dword [rax+SQE_LEN],1
	mov	dword [rax+SQE_OP_FLAGS],MSG_NOSIGNAL
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
.out:
	ret
.epoll:						; (sendmmsg: the workers' filter has it;
	mov	edi,[rax+S_CLIENT]		; its msg_len written back, so a copy)
	lea	rsi,[l4cn_msg]
	lea	rdi,[g_l4cn_mm]
	mov	ecx,56
	rep	movsb
	mov	edi,[rax+S_CLIENT]
	lea	rsi,[g_l4cn_mm]
	mov	edx,1
	mov	r10d,MSG_DONTWAIT or MSG_NOSIGNAL
	mov	eax,SYS_sendmmsg
	syscall
	ret

bss
	align 8
	g_l4cn_mm	rb 64			; struct mmsghdr
end bss

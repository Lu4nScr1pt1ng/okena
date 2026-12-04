; Transparent proxying on a `tcp` listener: connections another program sent
; here go on to where their clients meant them to go.
;
;   tcp :15001 { transparent }            iptables/nftables REDIRECT (or DNAT)
;                                         sent them: the destination is the
;                                         socket's SO_ORIGINAL_DST
;   tcp :15001 { transparent tproxy }     TPROXY sent them: the destination is
;                                         the address the socket was accepted
;                                         on (IP_TRANSPARENT on the listener;
;                                         CAP_NET_ADMIN at start)
;
; What a sidecar or a middlebox does: everything that applies to a tcp
; listener (allow/deny, limits, per_source, limit_rate, access logs, TLS
; termination...) applies, and the backend is the connection's own. Its pool
; is a hidden one, "(original)", with one server the balancer never picks:
; the connect is forced to it, and a record the session keeps (a copy of that
; server with the destination in it) is what it connects to. A connection
; that was not sent here (no original destination, or this listener's own)
; is closed: it would loop. okena's own connections must not be sent back
; to it: leave its user out of the rule (-m owner ! --uid-owner okena).

TPX_SV_SIZE	:= SV_SIZE

bss
	align 8
	g_tpx_base	dq ?			; a worker's: a server record per session
	g_plan_tpxpool	dd ?			; the hidden pool + 1, 0 none
	g_tpx_sv	dd ?			; its server, NIL none
end bss

rodata
	tpx_name	db '(original)'
	tpx_txt		db 'original'
end rodata

; r12 = a tcp listener with `transparent`: its pool (the hidden one, made
; the first time) in eax; its flags in g_cmp_flags. Exits with a `to` beside.
tpx_compile:
	push	rbx
	push	r14
	mov	rdi,r12
	mov	ecx,DIR_TO
	call	find_child
	test	rax,rax
	jnz	plan_bad_tpx
	or	dword [g_cmp_hpeer],LSF_TPX
	mov	rdi,r12
	mov	ecx,DIR_TRANSPARENT
	call	find_child
	cmp	dword [rax+N_ARGC],0
	je	@f
	mov	rax,[rax+N_ARGS]
	mov	rax,[rax+A_VAL]
	cmp	byte [rax],'t'			; tproxy
	jne	@f
	or	dword [g_cmp_hpeer],LSF_TPXT
@@:
	mov	eax,[g_plan_tpxpool]
	test	eax,eax
	jnz	.have
	lea	rdi,[tpx_name]
	mov	esi,10
	call	pool_new
	mov	r14,rax
	lea	rcx,[g_pools]
	sub	rax,rcx
	xor	edx,edx
	mov	ecx,PL_SIZE
	div	rcx
	inc	eax
	mov	[g_plan_tpxpool],eax
	mov	ecx,[g_plan_servers]
	too_many	ecx,MAX_SERVERS,str_tm_max_servers
	inc	dword [g_plan_servers]
	inc	dword [r14+PL_COUNT]
	inc	dword [r14+PL_PRIMARY]
	mov	[g_tpx_sv],ecx
	imul	rax,rcx,SV_SIZE
	lea	rax,[g_servers+rax]
	mov	dword [rax+SV_WEIGHT],1
	mov	dword [rax+SV_ACTIVE],0		; (never the balancer's: forced only)
	mov	dword [rax+SV_FAMILY],AF_INET
	lea	rcx,[tpx_txt]
	mov	[rax+SV_TEXT],rcx
	mov	dword [rax+SV_TLEN],8
	mov	eax,[g_plan_tpxpool]
.have:
	dec	eax
	pop	r14
	pop	rbx
	ret

plan_bad_tpx:
	call	log_begin
	out_lit 'transparent sends each connection to its original destination: a listener with it takes no `to`; transparent takes nothing, or tproxy'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

; worker start: the records, when a listener is transparent. eax = 0
tpx_worker_init:
	cmp	dword [g_plan_tpxpool],0
	je	.none
	xor	edi,edi
	mov	esi,[g_sessions]
	imul	rsi,rsi,TPX_SV_SIZE
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	ja	.none
	mov	[g_tpx_base],rax
.none:
	xor	eax,eax
	ret

; ebx = session, r12 = its pointer, its pool the hidden one: eax = the
; hidden server (the connect forced to it), NIL when the connection has no
; destination to go to (not sent here, or sent to this listener itself: a
; loop). Its record holds the destination. Keeps rbx, r12-r15.
tpx_dest:
	mov	eax,NIL
	cmp	dword [r12+S_TRIES],1
	jne	.out				; (one try: there is no other server)
	mov	rdi,[g_tpx_base]
	test	rdi,rdi
	jz	.out
	push	r13
	push	r14
	mov	eax,ebx
	imul	rax,rax,TPX_SV_SIZE
	add	rdi,rax
	mov	r13,rdi				; the record
	mov	eax,[g_tpx_sv]			; the hidden server's, copied
	imul	rax,rax,SV_SIZE
	lea	rsi,[g_servers+rax]
	mov	ecx,SV_SIZE
	rep	movsb
	mov	eax,[r12+S_LST]
	imul	r14,rax,LS_SIZE
	lea	r14,[g_listeners+r14]
	; the destination: SO_ORIGINAL_DST (IPv4, then IPv6), or with TPROXY the
	; address it was accepted on
	mov	dword [r13+SV_SALEN],SV_SALEN	; (room: the sockaddr's)
	test	dword [r14+LS_FLAGS],LSF_TPXT
	jnz	.local
	sub	rsp,16
	mov	edi,[r12+S_CLIENT]
	mov	esi,IPPROTO_IP
	mov	edx,SO_ORIGINAL_DST
	lea	r10,[r13+SV_SA]
	mov	dword [rsp],28
	mov	r8,rsp
	mov	eax,SYS_getsockopt
	syscall
	test	eax,eax
	jns	.got
	mov	edi,[r12+S_CLIENT]
	mov	esi,IPPROTO_IPV6
	mov	edx,SO_ORIGINAL_DST		; (IP6T_SO_ORIGINAL_DST: the same number)
	lea	r10,[r13+SV_SA]
	mov	dword [rsp],28
	mov	r8,rsp
	mov	eax,SYS_getsockopt
	syscall
	test	eax,eax
	js	.none16
.got:
	mov	eax,[rsp]
	add	rsp,16
	jmp	.have
.none16:
	add	rsp,16
	jmp	.none
.local:
	sub	rsp,16
	mov	edi,[r12+S_CLIENT]
	lea	rsi,[r13+SV_SA]
	mov	dword [rsp],28
	mov	rdx,rsp
	mov	eax,SYS_getsockname
	syscall
	test	eax,eax
	js	.none16
	jmp	.got
.have:
	mov	[r13+SV_SALEN],eax
	movzx	eax,word [r13+SV_SA]		; sa_family
	mov	[r13+SV_FAMILY],eax
	cmp	eax,AF_INET6
	jne	@f
	; ::ffff:a.b.c.d (a dual-stack listener's IPv4 client): as AF_INET
	cmp	qword [r13+SV_SA+8],0
	jne	.v6
	cmp	dword [r13+SV_SA+16],0xFFFF0000
	jne	.v6
	mov	eax,[r13+SV_SA+20]
	mov	[r13+SV_SA+4],eax
	mov	word [r13+SV_SA],AF_INET
	mov	dword [r13+SV_FAMILY],AF_INET
	mov	dword [r13+SV_SALEN],16
	jmp	@f
.v6:
	mov	dword [r13+SV_SALEN],28
@@:
	cmp	dword [r13+SV_FAMILY],AF_INET
	je	.v4ok
	cmp	dword [r13+SV_FAMILY],AF_INET6
	jne	.none
.v4ok:
	; this listener's own address and port: not sent here, a loop
	movzx	eax,word [r13+SV_SA+2]		; the port (network order)
	cmp	ax,[r14+LS_SA+2]
	jne	.go
	cmp	dword [r13+SV_FAMILY],AF_INET
	jne	.loop6
	mov	eax,[r13+SV_SA+4]
	cmp	eax,[r14+LS_SA+4]
	je	.none
	test	dword [r14+LS_FLAGS],LSF_WILDCARD
	jz	.go
	jmp	.none				; (every address of the host is this one's)
.loop6:
	test	dword [r14+LS_FLAGS],LSF_WILDCARD
	jnz	.none
	mov	rax,[r13+SV_SA+8]
	cmp	rax,[r14+LS_SA+8]
	jne	.go
	mov	rax,[r13+SV_SA+16]
	cmp	rax,[r14+LS_SA+16]
	je	.none
.go:
	mov	eax,[g_tpx_sv]
	jmp	.done
.none:
	mov	eax,NIL
.done:
	pop	r14
	pop	r13
.out:
	ret

; ebx = session, eax = the hidden server: r13 = the session's record of it,
; what it connects to. Keeps all but r13.
tpx_rec:
	push	rax
	mov	eax,ebx
	imul	r13,rax,TPX_SV_SIZE
	add	r13,[g_tpx_base]
	pop	rax
	ret

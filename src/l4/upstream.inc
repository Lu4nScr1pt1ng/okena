; Upstream connections that outlive their session: slots and pools.
;
; io_uring: upstream sockets live in direct descriptor slots taken from
; upslot_alloc (the table's last two thirds), so a connection can move
; from a session to a pool and to the next session. epoll: they are
; plain descriptors.
;
; Pools (http keep-alive): per worker, per server, a LIFO list of idle
; connections, the most recently used first (warm in the kernel's and
; the backend's caches). At most `connect max=` (POOL_MAX by default) per
; server per worker; the oldest ones are closed after POOL_IDLE seconds,
; below the usual backend keep-alive timeouts so okena closes first, not
; the backend in the middle of a reuse. The list is threaded through the
; handles themselves (next, prev, parked at), so a server costs three words
; whatever its maximum, and a connection the backend closes leaves from the
; middle at once. Links hold handle + 1: 0 is none, as the state starts.

POOL_MAX	:= 512
POOL_IDLE	:= 50
UPSLOT_MAX	:= 2 shl 20

bss
	align 8
	g_upslot	rd 1 shl 20		; session -> its upstream slot
	g_us_stack	rd UPSLOT_MAX		; free slots
	g_us_top	dd ?
	g_us_hwm	dd ?
	g_pool_n	rd MAX_SERVERS		; idle connections per server
	g_sv_gen	rd MAX_SERVERS		; a slot's address changes: what it was made for is old
	g_pool_head	rd MAX_SERVERS		; the newest + 1
	g_pool_tail	rd MAX_SERVERS		; the oldest + 1
	g_hd_next	rd UPSLOT_MAX		; a pooled handle: the next older + 1
	g_hd_prev	rd UPSLOT_MAX		; the next newer + 1
	g_hd_t		rd UPSLOT_MAX		; tick it was parked at
	g_hd_pooled	rb UPSLOT_MAX		; 1 while in a pool
	g_us_wgen	rd UPSLOT_MAX		; io_uring: watch generation per slot
	g_hd_watched	rb UPSLOT_MAX		; io_uring: 1 while a watch is posted
	g_take_peek	db ?			; pool_take: the one taken had none (h_connect peeks)
	g_hd_server	rd UPSLOT_MAX		; pooled handle -> its server
	g_upfd_own	rq UPSLOT_MAX		; epoll: an upstream descriptor's owner (UPFD_*)
end bss
; epoll: an upstream descriptor is registered once (EK_UPFD, its number) and
; whose it is lives here: a session (UPFD_SESS, its generation and number as
; ep_session_data puts them) or a pool (UPFD_POOL). It goes from one to the
; other in memory: the registration's data changing (EPOLL_CTL_MOD) was two
; system calls a request through a pool (a third of HTTP/1.1's rate).
UPFD_SESS	:= 1 shl 62
UPFD_POOL	:= 1 shl 61
UPFD_MASK	:= (1 shl 56) - 1

; An idle connection is watched while it sits in a pool: when the
; backend closes it or sends anything, it leaves the pool at once
; instead of failing the next request that would reuse it.
;   io_uring: a POLL_ADD (POLLIN, POLLRDHUP) that reads nothing; taking
;   the connection cancels it, and a late completion is recognised by
;   the slot's watch generation. Posted by the tick (pool_expire) for the
;   connections parked since the one before, not at each park: under load a
;   connection goes back to work within microseconds, and a watch and its
;   cancel for every request cost 5% of the rate, and after 1000 connections
;   closed at once held a worker inside io_uring_enter for seconds (a
;   reproducible stall; without them, none). One taken before its first tick
;   is looked at instead (h_connect): a peek that does not wait, before the
;   request goes; a FIN or bytes nobody asked for there and it is closed
;   and another taken, so the request (even with a body) never meets it.
;   `connect warm=` ones are watched at once (their connect's outcome comes
;   through it), and so are TLS ones (a kTLS socket may hold a ticket).
;   epoll: the descriptor's owner is the pool (g_upfd_own: UPFD_POOL).

EK_POOL		:= 4

; edi = server, esi = handle: watch it.
pool_watch:
	mov	[g_hd_server+rsi*4],edi
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.epoll
	mov	byte [g_hd_watched+rsi],1
	push	rsi
	call	ring_get_sqe
	pop	rsi
	mov	byte [rax+SQE_OPCODE],IORING_OP_POLL_ADD
	mov	byte [rax+SQE_FLAGS],IOSQE_FIXED_FILE
	mov	[rax+SQE_FD],esi
	mov	dword [rax+SQE_OP_FLAGS],POLLIN_ or POLLRDHUP_
	mov	ecx,[g_us_wgen+rsi*4]
	and	ecx,0xFFFFFF
	shl	rcx,32
	or	rcx,rsi
	mov	rdx,OP_POOL_WATCH shl 56
	or	rcx,rdx
	mov	[rax+SQE_USER_DATA],rcx
	ret
.epoll:
	mov	rax,UPFD_POOL
	mov	[g_upfd_own+rsi*8],rax
	ret

; eax = handle just taken from a pool: stop watching it.
pool_unwatch:
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.done				; the session takes it in g_upfd_own
	push	rax
	mov	ecx,eax
	inc	dword [g_us_wgen+rcx*4]		; a late completion is now stale
	mov	byte [g_take_peek],1
	cmp	byte [g_hd_watched+rcx],0
	je	.unwatched			; (parked since the last tick: none posted)
	mov	byte [g_take_peek],0
	mov	byte [g_hd_watched+rcx],0
	call	ring_get_sqe
	pop	rcx
	push	rcx
	mov	byte [rax+SQE_OPCODE],IORING_OP_ASYNC_CANCEL
	mov	byte [rax+SQE_FLAGS],IOSQE_CQE_SKIP_SUCCESS
	; cancel by user_data: the watch as it was posted
	mov	edx,[g_us_wgen+rcx*4]
	dec	edx
	and	edx,0xFFFFFF
	shl	rdx,32
	or	rdx,rcx
	mov	rcx,OP_POOL_WATCH shl 56
	or	rdx,rcx
	mov	[rax+SQE_ADDR],rdx
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
.unwatched:
	pop	rax
.done:
	ret

; io_uring completion of a watch: ebx = slot, r12d = generation.
on_pool_watch:
	mov	eax,[g_us_wgen+rbx*4]
	and	eax,0xFFFFFF
	cmp	eax,r12d
	jne	.stale				; taken since; the cancel or its use won
	cmp	r14,-ECANCELED
	je	.stale
	mov	byte [g_hd_watched+rbx],0	; (it ended)
	mov	edi,ebx
	jmp	pool_drop_handle
.stale:
	ret

; edi = server, esi = handle: on the list's newest end. Keeps rdi, rsi.
pool_link:
	mov	byte [g_hd_pooled+rsi],1
	mov	eax,[g_pool_head+rdi*4]
	mov	[g_hd_next+rsi*4],eax
	mov	dword [g_hd_prev+rsi*4],0
	lea	ecx,[rsi+1]
	test	eax,eax
	jz	@f
	mov	[g_hd_prev+rax*4-4],ecx
	jmp	.head
@@:
	mov	[g_pool_tail+rdi*4],ecx
.head:
	mov	[g_pool_head+rdi*4],ecx
	inc	dword [g_pool_n+rdi*4]
	ret

; edi = server, esi = handle in its list: out of it. Keeps rdi, rsi.
pool_unlink:
	mov	byte [g_hd_pooled+rsi],0
	mov	eax,[g_hd_prev+rsi*4]		; newer + 1
	mov	ecx,[g_hd_next+rsi*4]		; older + 1
	test	eax,eax
	jz	@f
	mov	[g_hd_next+rax*4-4],ecx
	jmp	.older
@@:
	mov	[g_pool_head+rdi*4],ecx
.older:
	test	ecx,ecx
	jz	@f
	mov	[g_hd_prev+rcx*4-4],eax
	jmp	.done
@@:
	mov	[g_pool_tail+rdi*4],eax
.done:
	dec	dword [g_pool_n+rdi*4]
	ret

; edi = handle that died while pooled: out of its pool, closed.
pool_drop_handle:
	cmp	byte [g_hd_pooled+rdi],0
	je	.absent
	mov	esi,edi
	mov	edi,[g_hd_server+rsi*4]
	call	pool_unlink
	mov	edi,esi
	inc	dword [g_us_wgen+rdi*4]
	jmp	pool_close_handle
.absent:
	ret

; eax = a free upstream slot, or NIL.
UPSLOT_FEW	:= 64			; upstream slots of a configuration with no pool
bss
	align 4
	g_us_cap	dd ?		; upstream slots after the client ones (ring_register_files)
end bss
upslot_alloc:
	mov	eax,[g_us_top]
	test	eax,eax
	jz	.fresh
	dec	eax
	mov	[g_us_top],eax
	mov	eax,[g_us_stack+rax*4]
	ret
.fresh:
	mov	eax,[g_us_hwm]
	cmp	eax,[g_us_cap]
	jae	.none
	inc	dword [g_us_hwm]
	add	eax,[g_sessions]		; after the client slots
	ret
.none:
	mov	eax,NIL
	ret

; edi = slot back to the free stack.
upslot_free:
	mov	eax,[g_us_top]
	mov	[g_us_stack+rax*4],edi
	inc	dword [g_us_top]
	ret

; edi = server, esi = handle (slot or descriptor). CF when the pool is
; full (the caller closes the connection then).
pool_put:
	mov	eax,[g_sv_pool+rdi*4]		; the pool's `connect max=`
	imul	rax,rax,PL_SIZE
	mov	ecx,[g_pools+rax+PL_CMAX]
	cmp	[g_pool_n+rdi*4],ecx
	jae	.full
	mov	eax,[g_tick]
	mov	[g_hd_t+rsi*4],eax
	call	pool_link
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.now				; (epoll: its registration, at once)
	mov	eax,[g_sv_pool+rdi*4]
	imul	rax,rax,PL_SIZE
	cmp	dword [g_pools+rax+PL_TLS],0
	je	@f
.now:
	call	pool_watch
	clc
	ret
@@:
	mov	[g_hd_server+rsi*4],edi		; io_uring: watched from the next tick
	mov	byte [g_hd_watched+rsi],0
	clc
	ret
.full:
	stc
	ret

; edi = server. eax = the most recently parked handle, or NIL.
pool_take:
	mov	esi,[g_pool_head+rdi*4]
	test	esi,esi
	jz	.none
	dec	esi
	call	pool_unlink
	mov	eax,esi
	call	pool_unwatch
	cmp	dword [g_engine],ENGINE_EPOLL
	jne	.ok
	; epoll: make sure it is still idle (nothing to read, no FIN)
	push	rdi
	push	rax
	sub	rsp,8
	mov	edi,eax
	mov	rsi,rsp
	mov	edx,1
	mov	r10d,MSG_PEEK or MSG_DONTWAIT
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_recvfrom
	syscall
	add	rsp,8
	cmp	rax,-EAGAIN
	pop	rax
	pop	rdi
	je	.ok
	; closed or holding stray bytes: drop it, try the next one
	push	rdi
	mov	edi,eax
	call	pool_close_handle
	pop	rdi
	jmp	pool_take
.ok:
	ret
.none:
	mov	eax,NIL
	ret

; edi = handle: close an idle connection nobody owns.
pool_close_handle:
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.epoll
	push	rdi
	call	ring_get_sqe
	pop	rdi
	mov	byte [rax+SQE_OPCODE],IORING_OP_CLOSE
	lea	ecx,[rdi+1]
	mov	[rax+SQE_FILE_INDEX],ecx
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
	jmp	upslot_free
.epoll:
	mov	eax,SYS_close
	syscall
	ret

; Tick: close idle connections parked longer than their pool's `connect idle=`
; (POOL_IDLE; they are at the old end of each list).
; io_uring: then the ones parked since the last tick get their watch (they
; are the newest, at the head).
pool_expire:
	push	rbx
	push	r12
	xor	ebx,ebx
.server:
	cmp	ebx,[g_plan_servers]
	jae	.done
.oldest:
	mov	r12d,[g_pool_tail+rbx*4]
	test	r12d,r12d
	jz	.next
	dec	r12d
	mov	eax,[g_sv_pool+rbx*4]		; the pool's `connect idle=`
	imul	rax,rax,PL_SIZE
	mov	ecx,[g_pools+rax+PL_CIDLE]
	mov	eax,[g_tick]
	sub	eax,[g_hd_t+r12*4]
	cmp	eax,ecx
	jbe	.fresh
	mov	edi,ebx
	mov	esi,r12d
	call	pool_unlink
	cmp	dword [g_engine],ENGINE_EPOLL
	je	@f
	mov	eax,r12d
	call	pool_unwatch
@@:
	mov	edi,r12d
	call	pool_close_handle
	jmp	.oldest
.fresh:
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.next
	mov	r12d,[g_pool_head+rbx*4]
.walk:
	test	r12d,r12d
	jz	.next
	dec	r12d
	mov	eax,[g_hd_t+r12*4]
	inc	eax
	cmp	eax,[g_tick]
	jb	.next				; parked before the last tick: watched then
	cmp	byte [g_hd_watched+r12],0
	jne	@f
	mov	edi,ebx
	mov	esi,r12d
	call	pool_watch
@@:
	mov	r12d,[g_hd_next+r12*4]
	jmp	.walk
.next:
	inc	ebx
	jmp	.server
.done:
	pop	r12
	pop	rbx
	ret

; Tick: `connect warm=N`: each server of such a pool (plain HTTP/1.1, up and
; chosen by the balancer's rules) has N connections open in each worker
; before any request needs one. Opened here and parked at once: one whose
; connect fails is seen by its watch (an error) and leaves the pool, as one
; the backend closed; one taken before its connect is done waits for it.
pool_warm:
	push	rbx
	push	r12
	push	r13
	xor	r12d,r12d			; pool
.pool:
	cmp	r12d,[g_plan_pools]
	jae	.done
	imul	r13,r12,PL_SIZE
	lea	r13,[g_pools+r13]
	cmp	dword [r13+PL_CWARM],0
	je	.next_pool
	mov	eax,[r13+PL_TLS]
	or	eax,[r13+PL_H2]
	or	eax,[r13+PL_FCGI]
	jnz	.next_pool			; (a handshake or a preface first: not here)
	mov	ebx,[r13+PL_FIRST]
.server:
	mov	eax,[r13+PL_FIRST]
	add	eax,[r13+PL_COUNT]
	cmp	ebx,eax
	jae	.next_pool
	mov	edi,ebx
	mov	esi,2
	call	server_eligible			; up, not drained, not ejected
	jnc	.next_server
	imul	rax,rbx,SV_SIZE
	cmp	dword [g_servers+rax+SV_FAMILY],AF_UNIX
	je	@f
	cmp	dword [g_servers+rax+SV_SALEN],0
	je	.next_server			; (a name not resolved yet)
@@:
	mov	eax,[g_pool_n+rbx*4]
	cmp	eax,[r13+PL_CWARM]
	jae	.next_server
	mov	edi,ebx				; warm ones spend `rate=` too
	call	sv_rate_per
	test	eax,eax
	jz	.warm
	call	sv_rate_fill
	cmp	eax,1000
	jb	.next_server
	call	sv_rate_take
.warm:
	call	warm_one
	jnc	@b
.next_server:
	inc	ebx
	jmp	.server
.next_pool:
	inc	r12d
	jmp	.pool
.done:
	pop	r13
	pop	r12
	pop	rbx
	ret

; edi = server: a connection to it, into its pool. CF when none could be made.
warm_one:
	push	rbx
	push	r12
	push	r13
	mov	ebx,edi
	imul	r13,rbx,SV_SIZE
	lea	r13,[g_servers+r13]
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.epoll
	call	upslot_alloc
	cmp	eax,NIL
	je	.fail
	mov	r12d,eax
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_SOCKET
	mov	byte [rax+SQE_FLAGS],IOSQE_IO_LINK
	mov	ecx,[r13+SV_FAMILY]
	mov	[rax+SQE_FD],ecx
	mov	qword [rax+SQE_OFF],SOCK_STREAM
	lea	ecx,[r12+1]
	mov	[rax+SQE_FILE_INDEX],ecx
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
	cmp	dword [r13+SV_FAMILY],AF_UNIX
	je	.u_connect
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_URING_CMD
	mov	byte [rax+SQE_FLAGS],IOSQE_FIXED_FILE or IOSQE_IO_HARDLINK
	mov	[rax+SQE_FD],r12d
	mov	dword [rax+SQE_CMD_OP],SOCKET_URING_OP_SETSOCKOPT
	mov	dword [rax+SQE_LEVEL],IPPROTO_TCP
	mov	dword [rax+SQE_OPTNAME],TCP_NODELAY
	mov	dword [rax+SQE_OPTLEN],4
	lea	rcx,[one_int]
	mov	[rax+SQE_OPTVAL],rcx
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
	cmp	dword [g_uring_bind],0
	je	.u_connect
	mov	edi,[g_sv_pool+rbx*4]
	mov	esi,[r13+SV_FAMILY]
	call	pool_source
	test	rax,rax
	jz	.u_connect
	push	rax
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_URING_CMD
	mov	byte [rax+SQE_FLAGS],IOSQE_FIXED_FILE or IOSQE_IO_HARDLINK
	mov	[rax+SQE_FD],r12d
	mov	dword [rax+SQE_CMD_OP],SOCKET_URING_OP_SETSOCKOPT
	mov	dword [rax+SQE_LEVEL],IPPROTO_IP
	mov	dword [rax+SQE_OPTNAME],IP_BIND_ADDRESS_NO_PORT
	mov	dword [rax+SQE_OPTLEN],4
	lea	rcx,[one_int]
	mov	[rax+SQE_OPTVAL],rcx
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
	call	ring_get_sqe
	pop	rcx
	mov	byte [rax+SQE_OPCODE],IORING_OP_BIND
	mov	byte [rax+SQE_FLAGS],IOSQE_FIXED_FILE or IOSQE_IO_LINK
	mov	[rax+SQE_FD],r12d
	mov	[rax+SQE_ADDR],rcx
	mov	edx,[rcx+28]
	mov	[rax+SQE_ADDR2],rdx
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
.u_connect:
	; the connect, then (hard-linked: whatever it gave) the pool's watch, which
	; would see a socket not yet connecting as hung up if it ran first
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_CONNECT
	mov	byte [rax+SQE_FLAGS],IOSQE_FIXED_FILE or IOSQE_IO_HARDLINK
	mov	[rax+SQE_FD],r12d
	lea	rcx,[r13+SV_SA]
	mov	[rax+SQE_ADDR],rcx
	mov	ecx,[r13+SV_SALEN]
	mov	[rax+SQE_OFF],rcx
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
	mov	edi,ebx
	mov	esi,r12d
	call	pool_put
	jc	@f
	call	pool_watch			; (the next SQE, linked: the connect's outcome)
	jmp	.ok
@@:
	mov	edi,r12d			; (not reached: room was looked at)
	call	pool_close_handle
	jmp	.fail
.epoll:
	mov	edi,[r13+SV_FAMILY]
	mov	esi,SOCK_STREAM or SOCK_NONBLOCK or SOCK_CLOEXEC
	xor	edx,edx
	mov	eax,SYS_socket
	syscall
	test	eax,eax
	js	.fail
	mov	r12d,eax
	cmp	dword [r13+SV_FAMILY],AF_UNIX
	je	.e_connect
	mov	edi,r12d
	mov	esi,IPPROTO_TCP
	mov	edx,TCP_NODELAY
	lea	r10,[one_int]
	mov	r8d,4
	mov	eax,SYS_setsockopt
	syscall
	mov	edi,[g_sv_pool+rbx*4]
	mov	esi,[r13+SV_FAMILY]
	call	pool_source
	test	rax,rax
	jz	.e_connect
	push	rax
	mov	edi,r12d
	mov	esi,IPPROTO_IP
	mov	edx,IP_BIND_ADDRESS_NO_PORT
	lea	r10,[one_int]
	mov	r8d,4
	mov	eax,SYS_setsockopt
	syscall
	pop	rsi
	mov	edi,r12d
	mov	edx,[rsi+28]
	mov	eax,SYS_bind
	syscall
	test	eax,eax
	jnz	.e_close
.e_connect:
	mov	edi,r12d
	lea	rsi,[r13+SV_SA]
	mov	edx,[r13+SV_SALEN]
	mov	eax,SYS_connect
	syscall
	test	eax,eax
	jz	@f
	cmp	eax,-EINPROGRESS
	jne	.e_close
@@:
	mov	rax,UPFD_POOL			; registered once (EK_UPFD), the pool's
	mov	[g_upfd_own+r12*8],rax
	mov	edi,r12d
	mov	esi,EPOLLIN or EPOLLOUT or EPOLLRDHUP or EPOLLET
	mov	edx,r12d
	mov	rcx,EK_UPFD shl 56
	or	rdx,rcx
	call	ep_add
	mov	[g_hd_server+r12*4],ebx
	mov	edi,ebx
	mov	esi,r12d
	call	pool_put			; (its ep_mod: the same registration)
	jnc	.ok
.e_close:
	mov	edi,r12d
	mov	eax,SYS_close
	syscall
.fail:
	stc
	jmp	.out
.ok:
	clc
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

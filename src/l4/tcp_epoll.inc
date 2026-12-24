; L4 TCP proxy on epoll: the engine for hosts where io_uring is blocked
; (Docker, containerd and Kubernetes default seccomp profiles, gVisor,
; kernel.io_uring_disabled) and the automatic fallback.
;
; Sessions, balancing, failover, idle lists and drain are shared with the
; io_uring engine; only the I/O differs. Sockets are non-blocking and
; edge-triggered. Each direction holds at most one buffer: bytes read
; from one side are written to the other before the next read, so a slow
; reader stops us reading from its peer (backpressure as with io_uring).
; Buffers come from a LIFO stack over the same reserved region, the most
; recently used first, and only when bytes are there to read.
;
; epoll data: index | generation << 32 | kind << 56. Kinds: client side,
; upstream side, listener, signalfd. The generation drops events that
; were already fetched for a session closed earlier in the same batch.

S_UPFD		:= 76		; upstream fd (epoll engine)
S_DEADLINE	:= 80		; q: connect deadline, monotonic ms
S_CPREV		:= 88		; pool connect list
S_CNEXT		:= 92

EK_CLIENT	:= 0
EK_UPSTREAM	:= 1
EK_LISTENER	:= 2
EK_SIGNAL	:= 3
EK_UPFD		:= 8				; an upstream descriptor: its owner in g_upfd_own

ENGINE_URING	:= 0
ENGINE_EPOLL	:= 1

EP_EVENTS	:= 256
EP_GROUP	:= 8		; events read, then their requests taken, then their answers written
EP_GROUP_LOAD	:= 16		; ... in a turn of that many events at least (fewer: each in turn)
ACCEPT_TURN	:= 8		; accepts, then the worker goes behind the others
ACCEPT_LOADED	:= 4096		; accepts a wake-up of a loaded worker, at most: its
				; listener comes round in the ready list once in a
				; while (behind thousands of busy connections), so
				; what waits is taken then (and ep_accept_poll)
ACCEPT_POLL_MS	:= 10		; a loaded worker tries its own sockets this often
ACCEPT_BATCH	:= 4		; accepts a wake-up of a lone worker (a burst is
				; taken in few turns). With more, every worker
				; waits on the one socket (exclusive: an arrival
				; wakes one idle worker) and takes the connection
				; it was woken for: 4 let the first ones woken take
				; a batch each (391 to 601 keep-alive clients a
				; worker, 64 let one take most)

bss
	align 8
end bss
hot
	align 4
	g_engine	dd ?
end hot
bss
end bss
hot
	align 4
	g_epfd		dd ?
end hot
bss
	g_ep_acc_sid	dd ?			; ep_accept's socket (ep_lrotate)
end bss
hot
	align 4
	g_ep_nev	dd ?			; events this turn of the loop
end hot
bss
	g_ep_apoll	dq ?			; ep_accept_poll: when it last looked
end bss
hot
	align 4
	g_ep_nopw2	dd ?			; 1: no epoll_pwait2 (before Linux 5.11)
end hot
bss
	align 8
end bss
hot
	align 8
	g_ep_wait_us	dq ?			; ep_wait_timeout: the wait, in µs
end hot
bss
end bss
hot
	align 8
	g_ep_ts		rq 2			; (as a timespec)
end hot
bss
	g_ep_acc_n	rd MAX_LISTENERS	; accepts since this worker went to the queue's end
end bss
hot
	align 8
	g_now_ms	dq ?
end hot
bss
end bss
hot
	align 8
	g_next_tick_ms	dq ?
end hot
bss
	g_buf_top	dd ?		; free buffer stack
	g_buf_hwm	dd ?		; buffers ever used
	g_cl_head	rd MAX_POOLS	; connecting sessions, oldest first
	g_cl_tail	rd MAX_POOLS
	g_buf_stack	rd BUF_MAX
	g_bufl_top	dd ?
	g_bufl_hwm	dd ?
	g_bufl_stack	rd BUFL_MAX
	g_ep_events:	rb EPOLL_EVENT * EP_EVENTS
	g_ep_sa:	rb 28
	g_ep_salen	dd ?
end bss

; Never returns.
ep_main:
	mov	dword [g_engine],ENGINE_EPOLL
	xor	ecx,ecx
@@:
	mov	dword [g_cl_head+rcx*4],NIL
	mov	dword [g_cl_tail+rcx*4],NIL
	inc	ecx
	cmp	ecx,MAX_POOLS
	jb	@b
	mov	dword [g_hready_head],NIL
	mov	dword [g_hready_tail],NIL
	mov	dword [g_hsd_head],NIL
	mov	dword [g_hsd_tail],NIL
	mov	dword [g_hlater_head],NIL
	mov	dword [g_hlater_tail],NIL
	mov	edi,EPOLL_CLOEXEC
	mov	eax,SYS_epoll_create1
	syscall
	test	eax,eax
	js	.no_epoll
	mov	[g_epfd],eax
	call	bulk_pipes_make			; (splice for large directions; before seccomp)
	call	ep_add_listeners
	call	mig_worker_init			; connections from the other workers (migrate.inc)
	call	acme_flags			; (acme.inc: whether a request looks at all)
	call	qs_worker_init			; http3: the UDP sockets
	call	udp_worker_init
	call	mq_worker_init
	call	hash_tables_init
	call	sv_live_worker
	mov	edi,[g_sigfd]
	mov	esi,EPOLLIN
	mov	rdx,EK_SIGNAL shl 56
	call	ep_add
	call	addon_ep_add
	call	ep_clock
	mov	rax,[g_now_ms]
	add	rax,1000
	mov	[g_next_tick_ms],rax
	call	priv_drop			; as `user` from here on
	call	worker_ready
	cmp	dword [g_plan_files],0
	jne	.with_files
	seccomp_for filter_worker_epoll
	jmp	.loop
.with_files:
	seccomp_for filter_worker_epoll_f
.loop:
	cmp	dword [g_draining],2
	jne	@f
	cmp	dword [g_active],0
	je	.drained
@@:
	call	ep_wait_timeout			; edx = ms
	cmp	dword [g_hs_count],0
	jne	.nosleep			; hellos waiting: do not sleep
	cmp	dword [g_hready_head],NIL
	jne	.nosleep			; deliveries made after this iteration's:
	cmp	dword [g_h2fl_n],0		; a send that completed in h2_flush woke
	je	@f				; streams (epoll writes at once)
.nosleep:
	xor	edx,edx
@@:
	cmp	dword [g_qc_count],0		; QUIC connections: their 10 ms clock
	je	@f
	cmp	edx,10
	jbe	@f
	mov	edx,10
@@:
	push	rdx
	call	addon_bells			; (an addon asleep: calls came)
	call	addon_spin			; (or one that polls: its answer, soon)
	pop	rdx
	test	eax,eax
	jz	@f
	xor	edx,edx				; it came: no sleep
@@:
	; the wait: to the µs when the kernel has epoll_pwait2 (a request held for
	; 10 ms was answered after 11 to 12: milliseconds rounded up, one more)
	imul	rax,rdx,1000
	mov	rcx,[g_ep_wait_us]
	cmp	rcx,rax
	cmova	rcx,rax
	mov	rax,rcx
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	mov	[g_ep_ts],rax			; seconds
	imul	rdx,rdx,1000
	mov	[g_ep_ts+8],rdx			; nanoseconds
	imul	rax,[g_ep_ts],1000		; (and in ms, for epoll_wait)
	mov	r10,[g_ep_ts+8]
	add	r10,999999
	push	rax
	mov	rax,r10
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	pop	r10
	add	r10,rax
	pin_wait_begin
	cmp	dword [g_ep_nopw2],0
	jne	.old_wait
	push	r10
	mov	edi,[g_epfd]
	lea	rsi,[g_ep_events]
	mov	edx,EP_EVENTS
	lea	r10,[g_ep_ts]
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_epoll_pwait2
	syscall
	pop	r10
	cmp	rax,-ENOSYS
	jne	.waited
	mov	dword [g_ep_nopw2],1
.old_wait:
	mov	edi,[g_epfd]
	lea	rsi,[g_ep_events]
	mov	edx,EP_EVENTS
	mov	eax,SYS_epoll_wait
	syscall
.waited:
	mov	r12,rax
	mov	[g_ep_nev],eax			; (ep_accept: how loaded this turn is)
	pin_wait_end
	call	ep_clock
	push	r12
	call	ph_fine				; (clocks of a fraction of a second)
	call	pace_run			; (limit_rate)
	pop	r12
	test	r12,r12
	jle	.timers
	xor	ebx,ebx
.event:
	cmp	rbx,r12
	jae	.timers
	; the next event's session (its state and its HTTP state) on its way to
	; the cache while this one runs: with thousands of connections they are
	; cold, and each would be a miss when its turn came
	lea	rcx,[rbx+1]
	cmp	rcx,r12
	jae	@f
	imul	rax,rcx,EPOLL_EVENT
	mov	rdx,[g_ep_events+rax+4]
	mov	rax,rdx
	shr	rax,56
	cmp	eax,1				; a session's side (client or backend)
	ja	@f
	mov	eax,edx
	mov	rcx,rax
	shl	rcx,S_SHIFT
	add	rcx,[g_sess_base]
	prefetcht0 [rcx]
	prefetcht0 [rcx+64]
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	prefetcht0 [rax]
	prefetcht0 [rax+64]
	prefetcht0 [rax+128]			; (H_READY, H_LT0)
	prefetcht0 [rax+320]			; (H_BUF)
@@:
	imul	rax,rbx,EPOLL_EVENT
	lea	rax,[g_ep_events+rax]
	mov	edi,[rax]			; events
	mov	rsi,[rax+4]			; data
	push	rbx
	push	r12
	call	ep_dispatch
	pop	r12
	pop	rbx
	inc	ebx
	; what EP_GROUP events read, taken then while their bytes are in the
	; cache (after the whole batch they were not: each read put others out),
	; the answers written after them (hep_send, hep_flush)
	cmp	dword [g_hready_head],NIL
	je	.event
	cmp	r12,EP_GROUP_LOAD		; (a light turn: each as it comes, its
	jb	.alone				; answer not kept for the others')
	test	ebx,EP_GROUP - 1
	jz	@f
	cmp	rbx,r12
	jb	.event
@@:
	push	rbx
	push	r12
	mov	byte [g_hs_defer],1
	mov	eax,HR_EVENT * EP_GROUP		; (as many as each event would have had)
	call	ep_http_ready_n
	mov	byte [g_hs_defer],0
	call	hep_flush
	pop	r12
	pop	rbx
	jmp	.event
.alone:
	push	rbx
	push	r12
	call	ep_http_ready_ev
	pop	r12
	pop	rbx
	jmp	.event
.timers:
	mov	byte [g_hs_defer],1
	call	ep_http_ready
	mov	byte [g_hs_defer],0
	call	hep_flush
	call	addon_flush			; addons' answers
	call	fault_flush			; requests held by fault delay=
	call	h2_flush			; HTTP/2: one send a connection an iteration
	call	qs_flush			; QUIC: the answers first,
	call	qs_resume			; then the datagrams that came
	call	ep_http_ready			; their requests' answers, made now: they go
						; in the datagram with the ACK (else the ACK
						; went alone, the answers in a second one)
	call	qs_tick				; QUIC: timers, then what connections send
	call	qs_flush
	call	hs_drain			; hellos that waited for the budget
	call	mg_turn				; (memguard.inc: just tight)
	call	ep_accept_poll
	call	ep_wake_waiters
	call	ep_connect_deadlines
	mov	rax,[g_now_ms]
	cmp	rax,[g_next_tick_ms]
	jb	.loop
	lea	rcx,[rax+1000]			; a second after this one ran (as tick_due:
	mov	[g_next_tick_ms],rcx		; never a short one, no replay of missed ticks)
	call	tick_work
	jmp	.loop
.drained:
	call	alog_flush
	call	cd_leave
	mov	edi,EXIT_OK
	jmp	exit_process
.no_epoll:
	push	rax
	call	log_begin
	out_lit 'epoll_create1 failed (errno '
	pop	rax
	neg	rax
	call	out_u64
	out_lit ')'
	call	log_end
	mov	edi,EXIT_FATAL
	jmp	exit_process

; g_now_ms = monotonic milliseconds: from the TSC between two readings of the
; clock a second apart (a syscall each iteration of the loop was one of the
; costs of every request: no libc, no vDSO), the clock itself when the TSC is
; not calibrated.
ep_clock:
	mov	rcx,[g_tsc_per_us]
	test	rcx,rcx
	jz	ep_clock_sys
	rdtsc
	shl	rdx,32
	or	rax,rdx
	mov	[g_turn_tsc],rax		; (when this turn's events came: alog_request)
	sub	rax,[g_clk_tsc]
	imul	rcx,rcx,1000			; TSC ticks a millisecond
	xor	edx,edx
	div	rcx
	cmp	rax,1000
	jae	ep_clock_sys			; a second since the clock: read it again
	add	rax,[g_clk_ms]
	mov	[g_now_ms],rax
	ret
ep_clock_sys:
	rdtsc
	shl	rdx,32
	or	rax,rdx
	mov	[g_clk_tsc],rax
	mov	[g_turn_tsc],rax
	call	.read
	mov	rax,[g_now_ms]
	mov	[g_clk_ms],rax
	ret
.read:
	sub	rsp,24
	mov	edi,CLOCK_MONOTONIC
	mov	rsi,rsp
	mov	eax,SYS_clock_gettime
	syscall
	imul	rax,[rsp],1000
	mov	rcx,rax
	mov	rax,[rsp+8]
	xor	edx,edx
	mov	r8d,1000000
	div	r8
	add	rax,rcx
	mov	[g_now_ms],rax
	add	rsp,24
	ret

bss
end bss
hot
	align 8
	g_clk_tsc	dq ?		; ep_clock: the TSC at the last reading of the clock
end hot
bss
end bss
hot
	align 8
	g_clk_ms	dq ?		; and the clock then
end hot
bss
end bss
hot
	align 8
	g_turn_tsc	dq ?		; the TSC as this turn of the loop began
end hot
bss
end bss

; edx = milliseconds until the next tick or connect deadline.
ep_wait_timeout:
	mov	r8,[g_next_tick_ms]
	mov	rax,[g_ph_due]			; (a phase clock of a fraction of a second)
	test	rax,rax
	jz	@f
	cmp	rax,r8
	cmovb	r8,rax
@@:
	mov	rax,[g_pc_due]			; (limit_rate's wheel)
	test	rax,rax
	jz	@f
	cmp	rax,r8
	cmovb	r8,rax
@@:
	xor	ecx,ecx
.pool:
	cmp	ecx,[g_plan_pools]
	jae	.done
	mov	eax,[g_cl_head+rcx*4]
	cmp	eax,NIL
	je	.next
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	rax,[rax+S_DEADLINE]
	cmp	rax,r8
	cmovb	r8,rax
.next:
	inc	ecx
	jmp	.pool
.done:
	mov	rax,r8
	sub	rax,[g_now_ms]
	jge	@f
	xor	eax,eax
@@:
	inc	eax				; round up: never wake before a deadline
	mov	rcx,[g_qpace_next]		; QUIC: data pacing holds
	mov	rdx,[g_fd_next]			; or a request fault delay= holds
	mov	r8,rcx
	or	r8,rdx
	jz	.one_clock
	push	rax				; (µs from now: the clock read now, not
	push	rcx				; when something last read it - held
	push	rdx				; requests answered milliseconds late, and
	call	qs_clock			; a pacing gap waited as long as the clock
	pop	rdx				; was old: QUIC through a lossy path took
	pop	rcx				; 20 to 40 s instead of 1 on a busy host)
	pop	rax
	test	rdx,rdx
	jz	.one_clock
	test	rcx,rcx
	jz	.fault_clock
	cmp	rdx,rcx
	jae	.one_clock
.fault_clock:
	mov	rcx,rdx
.one_clock:
	test	rcx,rcx
	jz	@f
	sub	rcx,[g_qnow]
	jle	.pace_now
	imul	rdx,rax,1000
	cmp	rcx,rdx
	jae	@f
	mov	[g_ep_wait_us],rcx		; that clock, to the µs (epoll_pwait2)
	add	rcx,999
	shr	rcx,10				; (µs to about ms, rounded up: epoll_wait)
	lea	eax,[rcx+1]
	mov	edx,eax
	ret
.pace_now:
	mov	eax,1
	mov	qword [g_ep_wait_us],0
	mov	edx,eax
	ret
@@:
	mov	edx,eax
	imul	rax,rax,1000
	mov	[g_ep_wait_us],rax
	ret

; edi = fd, esi = events, rdx = data.
ep_add:
	sub	rsp,16
	mov	[rsp],esi
	mov	[rsp+4],rdx
	mov	r10,rsp
	mov	edx,edi
	mov	edi,[g_epfd]
	mov	esi,EPOLL_CTL_ADD
	mov	eax,SYS_epoll_ctl
	syscall
	add	rsp,16
	ret

ep_add_listeners:
	lea	rsi,[ep_add_socket]
	jmp	for_each_socket

; edi = socket id.
ep_add_socket:
	mov	edx,edi
	mov	rcx,EK_LISTENER shl 56
	or	rdx,rcx
	push	rdx
	call	listener_fd
	pop	rdx
	mov	edi,eax
	; level-triggered (accept in batches), and exclusive: an arrival wakes
	; one worker waiting on the socket, not every one (64 workers waiting,
	; idle on their CPUs, all woke for each connection and all but one
	; found nothing: short-lived connections at a third of their rate)
	mov	esi,EPOLLIN or EPOLLEXCLUSIVE
	jmp	ep_add

; Drain: stop watching the listeners (connections wait in the kernel queue).
ep_stop_accepting:
	lea	rsi,[ep_del_socket]
	jmp	for_each_socket

ep_del_socket:
	call	listener_fd
	mov	edx,eax
	mov	edi,[g_epfd]
	mov	esi,EPOLL_CTL_DEL
	xor	r10d,r10d
	mov	eax,SYS_epoll_ctl
	syscall
	ret

; A worker with no room on the listener goes to the end of its queue: an
; arrival wakes the first idle worker waiting (exclusive), and a worker
; registered again waits behind all the others. Those with room are woken
; first; when none has, the first refuses, as each did. Without it the
; first in the queue, idle, took each new client of a quiet listener
; until full, then refused them while the others had room. A lone worker
; or a draining one stays as it is. Keeps rbx, r12-r15.
ep_lrotate:
	cmp	dword [g_workers],1
	jbe	.out
	mov	eax,[g_ep_acc_sid]		; (a socket of its own: nobody to go behind)
	and	eax,SID_LISTENER
	cmp	dword [g_lsocks+rax*4],1
	ja	.out
	cmp	dword [g_draining],0
	jne	.out
	mov	edi,[g_ep_acc_sid]
	call	ep_del_socket
	mov	edi,[g_ep_acc_sid]
	call	ep_add_socket
.out:
	ret

; edi = events, rsi = data.
ep_dispatch:
	mov	rax,rsi
	shr	rax,56
	cmp	eax,EK_UPFD
	je	.upfd
	cmp	eax,EK_LISTENER
	je	.listener
	cmp	eax,EK_SIGNAL
	je	.signal
	cmp	eax,EK_POOL
	je	.pooled
	cmp	eax,EK_QUIC
	jne	@f
	and	esi,QS_MAX - 1			; a QUIC socket is readable: read at
	bts	[g_qs_pend],esi			; the turn's end, after the answers
	ret
@@:
	cmp	eax,EK_UDP
	je	udp_ready
	cmp	eax,EK_MQ
	je	mq_ready
	cmp	eax,EK_ADDON
	je	addon_ep_ready
	cmp	eax,EK_MIG
	je	mig_ep_ready
	; a session side: check the generation
	mov	r8d,eax				; side
	mov	r9,rsi
	shr	r9,32
	and	r9d,0xFFFFFF
	mov	ebx,esi
	mov	[g_cur_sess],ebx		; (for quarantine.inc, should it crash)
	sess_ptr
	mov	ecx,[rax+S_GEN]
	and	ecx,0xFFFFFF
	cmp	ecx,r9d
	jne	.stale
	cmp	dword [rax+S_STATE],ST_CONNECTING
	je	.connecting
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.stale
	test	dword [rax+S_FLAGS],SF_TLS_HS
	jnz	hep_event			; a tcp session in its TLS handshake
	mov	ecx,[rax+S_LST]
	imul	rcx,rcx,LS_SIZE
	cmp	dword [g_listeners+rcx+LS_KIND],LK_HTTP
	jne	@f
	test	dword [rax+S_FLAGS],SF_TUNNEL
	jz	hep_event
@@:
	; writable first: a flushed buffer lets the source be read again
	mov	r12d,edi
	mov	r13d,r8d
	test	r12d,EPOLLOUT
	jz	.readable
	mov	edi,ebx
	mov	esi,r13d			; destination side
	call	ep_resume
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.stale
.readable:
	test	r12d,EPOLLIN or EPOLLRDHUP or EPOLLHUP or EPOLLERR
	jz	.stale
	mov	edi,ebx
	mov	esi,r13d			; source side
	jmp	ep_pump
.connecting:
	cmp	r8d,EK_UPSTREAM
	je	.connecting_up
	; client bytes wait until connected; their event is this one (edge-
	; triggered: no other comes for them), so the client's last read being
	; short says nothing now: the next one reads (HEP_DRY, hep_recv)
	test	edi,EPOLLIN or EPOLLRDHUP or EPOLLHUP or EPOLLERR
	jz	.stale
	mov	eax,ebx
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	and	dword [rax+H_EPPEEK],not HEP_DRY
	jmp	.stale
.connecting_up:
	test	edi,EPOLLOUT or EPOLLERR or EPOLLHUP
	jz	.stale
	mov	edi,ebx
	jmp	ep_connect_result
.listener:
	mov	edi,esi
	jmp	ep_accept
.pooled:
	; an idle pooled connection: the backend closed it or sent something
	mov	edi,esi
	jmp	pool_drop_handle
.upfd:
	; an upstream descriptor: the event is its owner's now
	mov	eax,esi
	mov	rcx,[g_upfd_own+rax*8]
	bt	rcx,62
	jc	.upfd_session
	bt	rcx,61
	jnc	.stale				; (none: not one of ours any more)
	test	edi,EPOLLIN or EPOLLRDHUP or EPOLLHUP or EPOLLERR
	jz	.stale				; (writable while idle: nothing to do)
	mov	edi,eax
	jmp	pool_drop_handle
.upfd_session:
	mov	rsi,UPFD_MASK
	and	rsi,rcx
	mov	rcx,EK_UPSTREAM shl 56
	or	rsi,rcx
	jmp	ep_dispatch
.signal:
	sub	rsp,8
	mov	edi,[g_sigfd]
	lea	rsi,[g_sig_buf]
	mov	edx,SIGINFO_SIZE
	xor	eax,eax
	syscall
	add	rsp,8
	jmp	drain_begin
.stale:
	ret

; Each turn: a loaded worker (many events, deliveries waiting) looks at its own
; listening sockets every ACCEPT_POLL_MS without waiting for their event, which
; comes only when the ready list has gone round (under a flood of busy
; connections, a new client waited seconds for its accept).
ep_accept_poll:
	cmp	dword [g_workers],1
	jbe	.out
	cmp	dword [g_draining],0
	jne	.out
	cmp	dword [g_hready_head],NIL
	jne	@f
	cmp	dword [g_ep_nev],8
	jb	.out
@@:
	mov	rax,[g_now_ms]
	mov	rcx,rax
	sub	rcx,[g_ep_apoll]
	cmp	rcx,ACCEPT_POLL_MS
	jb	.out
	mov	[g_ep_apoll],rax
	lea	rsi,[.one]
	jmp	for_each_socket
; edi = socket id: its own socket (one a worker), not UDP: what waits
.one:
	mov	eax,edi
	and	eax,SID_LISTENER
	cmp	dword [g_lsocks+rax*4],1
	jbe	.out
	imul	rcx,rax,LS_SIZE
	cmp	dword [g_listeners+rcx+LS_KIND],LK_UDP
	je	.out
	jmp	ep_accept
.out:
	ret

; edi = socket id: accept a batch.
ep_accept:
	push	rbx
	push	r12
	push	r13
	push	r15
	call	listener_fd
	mov	r15d,eax
	mov	[g_ep_acc_sid],edi
	and	edi,SID_LISTENER
	mov	r13d,edi			; listener
	; a loaded worker (its turn brought many events) takes more than an idle
	; one: none waits for the next arrival then, and a few a turn left a
	; burst of new connections (and a client's one behind them) seconds in
	; the kernel's queue while each turn went through hundreds of busy ones
	mov	r12d,ACCEPT_LOADED
	cmp	dword [g_hready_head],NIL	; deliveries waiting (a turn's worth of
	jne	@f				; work behind it), or many events: loaded
	cmp	dword [g_hlater_head],NIL
	jne	@f
	cmp	dword [g_ep_nev],8
	jae	@f
	mov	r12d,[g_ep_nev]
@@:
	mov	eax,ACCEPT_BATCH
	cmp	dword [g_workers],1		; a socket of its own (or a lone worker):
	jbe	.base				; a batch; one every worker waits on: the
	cmp	dword [g_lsocks+r13*4],1	; one it was woken for, when it has little
	ja	.base				; else to do
	mov	eax,1
.base:
	cmp	r12d,eax
	jae	.next
	mov	r12d,eax
.next:
	dec	r12d
	js	.done
	mov	edi,r15d
	xor	esi,esi
	xor	edx,edx
	imul	rax,r13,LS_SIZE
	test	dword [g_listeners+rax+LS_FLAGS],LSF_PEER
	jz	@f
	mov	dword [g_ep_salen],28
	lea	rsi,[g_ep_sa]
	lea	rdx,[g_ep_salen]
@@:
	mov	r10d,SOCK_NONBLOCK or SOCK_CLOEXEC
	mov	eax,SYS_accept4
	syscall
	test	eax,eax
	js	.done				; EAGAIN, or an error for this one only
	mov	r14d,eax
	mov	eax,[g_ls_active+r13*4]
	cmp	eax,[g_ls_cap+r13*4]
	jae	.refuse
	call	session_alloc
	cmp	eax,NIL
	je	.refuse
	mov	ebx,eax
	inc	dword [g_ls_active+r13*4]
	inc	qword [g_st_l_accepted+r13*8]
	inc	dword [g_active]
	mov	eax,[g_ls_active+r13*4]		; full now: behind the others
	cmp	eax,[g_ls_cap+r13*4]
	jae	.rotate
	inc	dword [g_ep_acc_n+r13*4]	; and every ACCEPT_TURN: the first worker
	cmp	dword [g_ep_acc_n+r13*4],ACCEPT_TURN	; waiting is woken for each
	jb	@f				; arrival, so a quiet listener's clients
.rotate:					; would all be its (and stay its when the
	mov	dword [g_ep_acc_n+r13*4],0	; load comes): they go round the workers
	call	ep_lrotate
@@:
	sess_ptr
	mov	dword [rax+S_STATE],ST_CONNECTING
	mov	dword [rax+S_FLAGS],0
	mov	[rax+S_CLIENT],r14d
	mov	[rax+S_LST],r13d
	mov	dword [rax+S_TRIES],0
	mov	dword [rax+S_SERVER],NIL
	mov	dword [rax+S_CU_BID],NIL
	mov	dword [rax+S_UC_BID],NIL
	mov	ecx,[g_tick]
	mov	[rax+S_LAST],ecx
	imul	rcx,r13,LS_SIZE
	mov	ecx,[g_listeners+rcx+LS_POOL]
	mov	[rax+S_POOL],ecx
	mov	edi,ebx
	call	idle_append
	call	l4log_open			; (tcp access_log: its clock and counts)
	mov	edi,r14d
	mov	esi,EPOLLIN or EPOLLOUT or EPOLLRDHUP or EPOLLET
	mov	edx,EK_CLIENT
	call	ep_session_data
	call	ep_add
	imul	rax,r13,LS_SIZE
	test	dword [g_listeners+rax+LS_FLAGS],LSF_PEER
	jz	.connect
	sess_ptr
	or	dword [rax+S_FLAGS],SF_PEER
	call	peer_ptr
	mov	rdi,rax
	lea	rsi,[g_ep_sa]
	mov	ecx,28
	rep	movsb
	call	pp_in_wanted			; a PROXY header first: then admitted
	jc	.pp_in
	call	peer_admit			; per_source, PROXY header
	jc	.over
	imul	rax,r13,LS_SIZE
	cmp	dword [g_listeners+rax+LS_KIND],LK_HTTP
	jne	.connect
	push	r12
	push	r13
	push	r14
	push	r15
	call	http_start
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	jmp	.next
.pp_in:
	push	r12
	push	r13
	push	r14
	push	r15
	call	pp_in_start
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	jmp	.next
.over:
	dec	qword [g_st_l_accepted+r13*8]	; refused, not admitted (peer_admit counted why)
	mov	edi,ebx
	call	ep_close
	jmp	.next
.connect:
	call	tcp_tls_wanted
	test	rax,rax
	jz	.plain
	push	r12
	push	r13
	push	r14
	push	r15
	call	tcp_tls_start			; TLS first, then the upstream
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	jmp	.next
.plain:
	mov	edi,ebx
	call	ep_connect
	jmp	.next
.refuse:
	inc	qword [g_st_l_full+r13*8]
	mov	edi,r14d
	mov	eax,SYS_close
	syscall
	call	ep_lrotate			; (woken while full: the others first)
	jmp	.next
.done:
	pop	r15
	pop	r13
	pop	r12
	pop	rbx
	ret

; ebx = session, edx = kind. rdx = epoll data. Keeps edi, esi.
ep_session_data:
	shl	rdx,56
	sess_ptr
	mov	eax,[rax+S_GEN]
	and	eax,0xFFFFFF
	shl	rax,32
	or	rdx,rax
	mov	eax,ebx
	or	rdx,rax
	ret

; edi = an upstream descriptor, ebx = session: the session owns it now
; (g_upfd_own). Keeps all but rax, rcx, rdx.
upfd_own_session:
	push	rdi
	mov	edx,EK_UPSTREAM
	call	ep_session_data			; (EK_UPSTREAM, its generation, its number)
	pop	rdi
	mov	rcx,UPFD_MASK
	and	rdx,rcx
	mov	rcx,UPFD_SESS
	or	rdx,rcx
	mov	eax,edi
	mov	[g_upfd_own+rax*8],rdx
	ret

; edi = session: connect to a server of its pool.
ep_connect:
	push	rbx
	push	r12
	push	r13
	mov	ebx,edi
	sess_ptr
	mov	r12,rax
	inc	dword [r12+S_TRIES]
	call	session_uncount
	test	dword [r12+S_FLAGS],SF_UP_OPEN
	jz	@f
	and	dword [r12+S_FLAGS],not SF_UP_OPEN
	mov	edi,[r12+S_UPFD]
	mov	eax,SYS_close
	syscall
@@:
	mov	eax,[g_force_server]
	mov	dword [g_force_server],NIL
	cmp	eax,NIL
	jne	.forced
	mov	edx,[r12+S_POOL]		; `transparent`: where the client meant (tproxy.inc)
	inc	edx
	cmp	edx,[g_plan_tpxpool]
	jne	.pick
	call	tpx_dest
	jmp	.forced
.pick:
	call	pick_avoid_tried
	call	pick_key_l4
	mov	edi,[r12+S_POOL]
	mov	esi,[r12+S_SERVER]
	call	server_pick
.forced:
	cmp	eax,NIL
	je	.no_socket			; nowhere to go: close
	mov	edi,eax
	call	sv_claim			; full since it was chosen: wait, or go
	jnc	.no_socket
	mov	ecx,[r12+S_SERVER]
	mov	[r12+S_SERVER2],ecx
	mov	[r12+S_SERVER],eax
	call	sv_connect_start
	or	dword [r12+S_FLAGS],SF_COUNTED
	imul	r13,rax,SV_SIZE
	lea	r13,[g_servers+r13]
	cmp	eax,[g_tpx_sv]			; (the hidden server: the session's own record)
	jne	.not_tpx
	call	tpx_rec
.not_tpx:
	mov	edi,[r13+SV_FAMILY]
	mov	esi,SOCK_STREAM or SOCK_NONBLOCK or SOCK_CLOEXEC
	xor	edx,edx
	mov	eax,SYS_socket
	syscall
	test	eax,eax
	js	.no_socket
	mov	[r12+S_UPFD],eax
	or	dword [r12+S_FLAGS],SF_UP_OPEN
	cmp	dword [r13+SV_FAMILY],AF_UNIX
	je	@f
	mov	edi,eax
	mov	esi,IPPROTO_TCP
	mov	edx,TCP_NODELAY
	lea	r10,[one_int]
	mov	r8d,4
	mov	eax,SYS_setsockopt
	syscall
@@:
	mov	edi,[r12+S_UPFD]
	call	upfd_own_session		; (registered once: its owner changes in memory)
	mov	esi,EPOLLIN or EPOLLOUT or EPOLLRDHUP or EPOLLET
	mov	edx,edi
	mov	rcx,EK_UPFD shl 56
	or	rdx,rcx
	call	ep_add
	; the pool's `source`: bound to the next address, the port left to the
	; connect (so a port is free per destination, not per host)
	mov	edi,[r12+S_POOL]
	mov	esi,[r13+SV_FAMILY]
	call	pool_source
	test	rax,rax
	jz	.bound
	push	rax
	mov	edi,[r12+S_UPFD]
	mov	esi,IPPROTO_IP
	mov	edx,IP_BIND_ADDRESS_NO_PORT
	lea	r10,[one_int]
	mov	r8d,4
	mov	eax,SYS_setsockopt
	syscall
	pop	rsi
	mov	edi,[r12+S_UPFD]
	mov	edx,[rsi+28]
	mov	eax,SYS_bind
	syscall
	test	eax,eax
	jnz	.failed				; (an address not this host's: as a refusal)
.bound:
	mov	edi,[r12+S_UPFD]
	lea	rsi,[r13+SV_SA]
	mov	edx,[r13+SV_SALEN]
	mov	eax,SYS_connect
	syscall
	test	eax,eax
	jz	.connected
	cmp	eax,-EINPROGRESS
	jne	.failed
	; wait for writability, with the pool's connect timeout
	mov	eax,[r12+S_POOL]
	imul	rcx,rax,PL_SIZE
	imul	rdx,[g_pools+rcx+PL_TIMEOUT],1000
	mov	r8,rax
	mov	rax,[g_pools+rcx+PL_TIMEOUT+8]
	push	rdx
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	pop	rdx
	add	rax,rdx
	add	rax,[g_now_ms]
	mov	[r12+S_DEADLINE],rax
	mov	edi,ebx
	mov	esi,r8d
	call	connect_list_append
	jmp	.out
.connected:
	mov	edi,ebx
	call	ep_connected
	jmp	.out
.failed:
	mov	edi,ebx
	movsxd	rsi,eax
	call	ep_connect_failed
	jmp	.out
.no_socket:
	if_http .http_nowhere
	mov	edi,ebx
	call	ep_close
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret
.http_nowhere:
	call	http_connect_failed		; as with the rings: an answer, not a close
	jmp	.out

; edi = session, esi = pool: append to the pool's connect list.
connect_list_append:
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	edx,[g_cl_tail+rsi*4]
	mov	[rax+S_CPREV],edx
	mov	dword [rax+S_CNEXT],NIL
	mov	[g_cl_tail+rsi*4],edi
	cmp	edx,NIL
	je	.first
	shl	rdx,S_SHIFT
	add	rdx,[g_sess_base]
	mov	[rdx+S_CNEXT],edi
	ret
.first:
	mov	[g_cl_head+rsi*4],edi
	ret

; edi = session: unlink from its pool's connect list, if on it.
connect_list_remove:
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	cmp	dword [rax+S_DEADLINE],0
	jne	@f
	cmp	dword [rax+S_DEADLINE+4],0
	je	.done				; not on a list
@@:
	mov	qword [rax+S_DEADLINE],0
	mov	ecx,[rax+S_POOL]
	mov	edx,[rax+S_CPREV]
	mov	r8d,[rax+S_CNEXT]
	cmp	edx,NIL
	je	.head
	mov	r9d,edx
	shl	r9,S_SHIFT
	add	r9,[g_sess_base]
	mov	[r9+S_CNEXT],r8d
	jmp	.next
.head:
	mov	[g_cl_head+rcx*4],r8d
.next:
	cmp	r8d,NIL
	je	.tail
	mov	r9d,r8d
	shl	r9,S_SHIFT
	add	r9,[g_sess_base]
	mov	[r9+S_CPREV],edx
	ret
.tail:
	mov	[g_cl_tail+rcx*4],edx
.done:
	ret

; Sessions whose connect took too long: oldest first per pool.
ep_connect_deadlines:
	push	rbx
	push	r12
	xor	r12d,r12d
.pool:
	cmp	r12d,[g_plan_pools]
	jae	.done
.head:
	mov	ebx,[g_cl_head+r12*4]
	cmp	ebx,NIL
	je	.next
	sess_ptr
	mov	rcx,[rax+S_DEADLINE]
	cmp	rcx,[g_now_ms]
	ja	.next
	mov	edi,ebx
	mov	rsi,-ECANCELED			; reported as "timed out"
	call	ep_connect_failed
	jmp	.head
.next:
	inc	r12d
	jmp	.pool
.done:
	pop	r12
	pop	rbx
	ret

; edi = session in ST_CONNECTING whose upstream became writable.
ep_connect_result:
	push	rbx
	mov	ebx,edi
	sess_ptr
	sub	rsp,16
	mov	dword [rsp],0
	mov	dword [rsp+8],4
	mov	edi,[rax+S_UPFD]
	mov	esi,SOL_SOCKET
	mov	edx,SO_ERROR
	mov	r10,rsp
	lea	r8,[rsp+8]
	mov	eax,SYS_getsockopt
	syscall
	mov	ecx,[rsp]
	add	rsp,16
	test	eax,eax
	js	.failed
	test	ecx,ecx
	jz	.connected
	cmp	ecx,ECONNRESET			; reset after the handshake (refused before
	jne	.error				; it is ECONNREFUSED): connected, and what the
.connected:					; backend sent before is read, then its end
	mov	edi,ebx
	call	ep_connected
	pop	rbx
	ret
.error:
	neg	ecx
	movsxd	rax,ecx
.failed:
	mov	edi,ebx
	mov	rsi,rax
	call	ep_connect_failed
	pop	rbx
	ret

; edi = session: connected. Start moving bytes; the client may have sent
; some already (its edge passed while we were connecting).
ep_connected:
	push	rbx
	mov	ebx,edi
	call	connect_list_remove
	sess_ptr
	mov	dword [rax+S_STATE],ST_OPEN
	mov	edi,[rax+S_SERVER]
	call	server_ok
	call	sv_connect_sample
	sess_ptr
	mov	ecx,[rax+S_LST]
	imul	rcx,rcx,LS_SIZE
	cmp	dword [g_listeners+rcx+LS_KIND],LK_HTTP
	jne	@f
	call	http_up_ready			; a TLS pool runs its handshake first
	pop	rbx
	ret
@@:
	mov	byte [g_uptls_ok+rbx],0
	; a PROXY protocol header goes first; on a fresh connection it fits
	; the send buffer, so one write sends it all or the session ends
	sess_ptr
	mov	ecx,[rax+S_LST]
	imul	rcx,rcx,LS_SIZE
	test	dword [g_listeners+rcx+LS_FLAGS],LSF_PP_V1 or LSF_PP_V2
	jz	.relay
	mov	edi,[rax+S_UPFD]
	call	px_ptr
	call	px_bytes			; (its own, or with TLS TLVs: pptls.inc)
	mov	edx,[rax+PX_HLEN]
	push	rdx
	mov	eax,SYS_write
	syscall
	pop	rdx
	cmp	eax,edx
	je	.relay
	mov	edi,ebx
	call	ep_close
	pop	rbx
	ret
.relay:
	; a TLS pool: its handshake now (after the PROXY header, in the clear),
	; then back here (ep_l4_go)
	sess_ptr
	mov	ecx,[rax+S_POOL]
	imul	rcx,rcx,PL_SIZE
	cmp	dword [g_pools+rcx+PL_TLS],0
	je	@f
	cmp	byte [g_uptls_ok+rbx],0
	jne	@f
	call	tcp_uptls_start
	pop	rbx
	ret
@@:
	; tls passthrough: the ClientHello read before connecting goes first
	; (a fresh connection's buffer takes it whole, as the PROXY header)
	sess_ptr
	test	dword [rax+S_FLAGS],SF_PREFIX
	jz	.pump
	and	dword [rax+S_FLAGS],not SF_PREFIX
	mov	edi,[rax+S_UPFD]
	mov	r8d,ebx
	shl	r8,H_SHIFT
	add	r8,[g_http_base]
	mov	rsi,[r8+H_BUF]
	mov	edx,[r8+H_INLEN]
	push	rdx
	mov	eax,SYS_write
	syscall
	pop	rdx
	cmp	eax,edx
	je	.pump
	mov	edi,ebx
	call	ep_close
	pop	rbx
	ret
.pump:
	mov	edi,ebx
	mov	esi,EK_CLIENT
	call	ep_pump
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	@f
	mov	edi,ebx
	mov	esi,EK_UPSTREAM
	call	ep_pump
@@:
	pop	rbx
	ret

; ebx = a tcp session through its upstream TLS: on as ep_connected goes
ep_l4_go:
	push	rbx
	jmp	ep_connected.relay

; edi = session, rsi = -errno: try another server or give up.
ep_connect_failed:
	push	rbx
	push	r12
	mov	ebx,edi
	call	connect_list_remove
	sess_ptr
	mov	r12,rax
	mov	edi,[r12+S_SERVER]
	call	server_failed
	cmp	dword [r12+S_TRIES],MAX_TRIES
	jae	.give_up
	mov	eax,[r12+S_POOL]
	imul	rax,rax,PL_SIZE
	mov	ecx,[g_pools+rax+PL_COUNT]
	cmp	[r12+S_TRIES],ecx
	jae	.give_up
	mov	edi,ebx
	call	ep_connect
	jmp	.out
.give_up:
	sess_ptr
	mov	ecx,[rax+S_LST]
	imul	rcx,rcx,LS_SIZE
	cmp	dword [g_listeners+rcx+LS_KIND],LK_HTTP
	jne	@f
	call	http_connect_failed
	jmp	.out
@@:
	mov	edi,ebx
	call	ep_close
.out:
	pop	r12
	pop	rbx
	ret

; edi = a socket: its close resets (SO_LINGER 0). Keeps edi.
ep_linger0:
	push	rdi
	mov	esi,SOL_SOCKET
	mov	edx,SO_LINGER
	lea	r10,[linger0]
	mov	r8d,8
	mov	eax,SYS_setsockopt
	syscall
	pop	rdi
	ret

; ---------------------------------------------------------------- buffers

; edi: nonzero for a large one (none left: a small one). eax = buffer id
; or NIL.
ep_buf_get:
	test	edi,edi
	jz	.small
	mov	ecx,[g_bufl_top]
	test	ecx,ecx
	jz	.lfresh
	dec	ecx
	mov	[g_bufl_top],ecx
	mov	eax,[g_bufl_stack+rcx*4]
	ret
.lfresh:
	mov	eax,[g_bufl_hwm]
	cmp	eax,BUFL_MAX
	jae	.small
	inc	dword [g_bufl_hwm]
	add	eax,BUF_MAX
	ret
.small:
	mov	ecx,[g_buf_top]
	test	ecx,ecx
	jz	.fresh
	dec	ecx
	mov	[g_buf_top],ecx
	mov	eax,[g_buf_stack+rcx*4]
	ret
.fresh:
	mov	eax,[g_buf_hwm]
	cmp	eax,BUF_MAX
	jae	.none
	inc	dword [g_buf_hwm]
	ret
.none:
	mov	eax,NIL
	ret

; edi = buffer id.
ep_buf_put:
	test	edi,BK_PIPE
	jz	@f
	xor	esi,esi				; a pipe, empty here (bulk.inc)
	jmp	bulk_pipe_put
@@:
	cmp	edi,BUF_MAX
	jae	.large
	mov	ecx,[g_buf_top]
	mov	[g_buf_stack+rcx*4],edi
	inc	ecx
	mov	[g_buf_top],ecx
	ret
.large:
	mov	ecx,[g_bufl_top]
	mov	[g_bufl_stack+rcx*4],edi
	inc	ecx
	mov	[g_bufl_top],ecx
	ret

; Sessions that waited for a buffer: pump them while buffers are free.
ep_wake_waiters:
	push	rbx
.client:
	mov	ebx,[g_waitq_c_head]
	cmp	ebx,NIL
	je	.upstream
	call	ep_buf_available
	jc	.done
	sess_ptr
	mov	ecx,[rax+S_WAIT_C]
	mov	[g_waitq_c_head],ecx
	test	dword [rax+S_FLAGS],SF_C_WAIT
	jz	.client
	and	dword [rax+S_FLAGS],not SF_C_WAIT
	mov	edi,ebx
	mov	esi,EK_CLIENT
	call	ep_pump
	jmp	.client
.upstream:
	mov	ebx,[g_waitq_u_head]
	cmp	ebx,NIL
	je	.done
	call	ep_buf_available
	jc	.done
	sess_ptr
	mov	ecx,[rax+S_WAIT_U]
	mov	[g_waitq_u_head],ecx
	test	dword [rax+S_FLAGS],SF_U_WAIT
	jz	.upstream
	and	dword [rax+S_FLAGS],not SF_U_WAIT
	mov	edi,ebx
	mov	esi,EK_UPSTREAM
	call	ep_pump
	jmp	.upstream
.done:
	pop	rbx
	ret

; CF when no buffer can be had.
ep_buf_available:
	cmp	dword [g_buf_top],0
	jne	.yes
	cmp	dword [g_buf_hwm],BUF_MAX
	jb	.yes
	stc
	ret
.yes:
	clc
	ret

; ------------------------------------------------------------- data path

; Direction registers for a source side esi of session ebx:
;   r12 = session, r13d = source fd, r14d = destination fd,
;   r15 = offset of the direction's BID field (LEN at +4, OFF at +8),
;   ebp = its EOF flag, and the waiting flag in [rsp] (pushed).
macro ep_direction
	sess_ptr
	mov	r12,rax
	mov	r13d,[r12+S_CLIENT]
	mov	r14d,[r12+S_UPFD]
	mov	r15d,S_CU_BID
	mov	ebp,SF_C_EOF
	cmp	esi,EK_CLIENT
	je	@f
	xchg	r13d,r14d
	mov	r15d,S_UC_BID
	mov	ebp,SF_U_EOF
@@:
end macro

; limit_rate on a tcp listener: reg at most a read's most for the direction
; ep_pump moves (its source side in [rsp]). Uses rcx.
macro ep_cap reg
	local up, no
	mov	ecx,[r12+S_LST]
	add	ecx,ecx
	cmp	dword [rsp],EK_CLIENT
	je	up
	inc	ecx
up:
	mov	ecx,[g_ls_rcap+rcx*4]
	test	ecx,ecx
	jz	no
	cmp	reg,ecx
	cmova	reg,ecx
no:
end macro

; edi = session, esi = source side: read from it and write to the other
; side until the source has nothing more, or the destination is full.
ep_pump:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	mov	ebx,edi
	push	rsi
	ep_direction
.again:
	cmp	dword [r12+S_STATE],ST_OPEN
	jne	.out
	cmp	dword [r12+r15],NIL
	jne	.out				; a buffer is still being written
	test	[r12+S_FLAGS],ebp
	jnz	.out				; source already ended
	cmp	qword [g_pc_base],0
	je	.unpaced
	xor	esi,esi				; limit_rate: its time first
	cmp	dword [rsp],EK_CLIENT
	setne	sil
	call	pace_l4_wait
	jc	.out				; (pace_l4_wake pumps it then)
.unpaced:
	cmp	byte [g_utun+rbx],0		; a user-space TLS client: records
	jne	.utun				; (http/utun.inc), small buffers
	movzx	edi,byte [g_sbig+rbx]
	and	edi,ebp				; this direction on large buffers
	jz	.copy
	; large: through a pipe when one is free (bulk.inc), the bytes stay in
	; the kernel
	cmp	dword [g_bkp_off],0
	jne	.copy
	mov	ecx,[g_bkp_nfree]
	test	ecx,ecx
	jz	.copy
	dec	ecx
	mov	[g_bkp_nfree],ecx
	mov	eax,[g_bkp_free+rcx*4]
	mov	ecx,eax
	or	eax,BK_PIPE
	mov	[r12+r15],eax
	mov	edi,r13d
	xor	esi,esi
	mov	edx,[g_bkp_fd+rcx*8+4]		; the pipe's write end
	xor	r10d,r10d
	mov	r8d,BK_PSZ
	ep_cap	r8d
	mov	r9d,SPLICE_F_MOVE or SPLICE_F_NONBLOCK
	mov	eax,SYS_splice
	syscall
	cmp	rax,-EINVAL
	jne	.spliced
	mov	dword [g_bkp_off],1		; no splice here: buffers from now on
	mov	edi,[r12+r15]
	mov	dword [r12+r15],NIL
	xor	esi,esi
	call	bulk_pipe_put
	movzx	edi,byte [g_sbig+rbx]
	and	edi,ebp
	jmp	.copy
.spliced:
	test	rax,rax
	jle	.no_data
	jmp	.sized				; (stays large)
.copy:
	call	ep_buf_get
	cmp	eax,NIL
	je	.wait
	mov	[r12+r15],eax
	mov	edi,r13d
	mov	esi,eax
	mov	edx,BUF_SIZE
	cmp	eax,BUF_MAX
	jb	@f
	mov	edx,BUFL_SIZE
@@:
	buf_ptr rsi, esi
	ep_cap	edx
	xor	eax,eax				; SYS_read
	syscall
	test	rax,rax
	jle	.no_data
	; the next read's size: large after a small one came full, small after
	; a large one held less than a small one
	cmp	dword [r12+r15],BUF_MAX
	jae	.was_large
	cmp	eax,BUF_SIZE
	jb	.sized
	or	[g_sbig+rbx],bpl
	jmp	.sized
.was_large:
	cmp	eax,BUF_SIZE
	jae	.sized
	mov	ecx,ebp
	not	ecx
	and	[g_sbig+rbx],cl
.sized:
	mov	ecx,[r12+S_LST]
	lea	rdx,[g_st_l_in+rcx*8]
	cmp	dword [rsp],EK_CLIENT
	je	@f
	lea	rdx,[g_st_l_out+rcx*8]
@@:
	add	[rdx],rax
	cmp	byte [g_ls_l4log+rcx],0
	je	.l4_counted
	mov	rdx,rbx				; (tcp access_log: this session's)
	shl	rdx,L4L_SHIFT
	add	rdx,[g_l4l_base]
	add	rdx,L4L_IN
	cmp	dword [rsp],EK_CLIENT
	je	@f
	add	rdx,L4L_OUT - L4L_IN
@@:
	add	[rdx],rax
.l4_counted:
	cmp	qword [g_pc_base],0
	je	@f
	push	rax				; limit_rate: its clock on
	mov	ecx,[r12+S_LST]
	xor	esi,esi
	cmp	dword [rsp+8],EK_CLIENT
	setne	sil
	call	pace_l4_note
	pop	rax
@@:
	mov	[r12+r15+4],eax			; LEN
	mov	dword [r12+r15+8],0		; OFF
	mov	edi,ebx
	call	idle_touch
	call	ep_flush_dir
	jnc	.again				; written out: read more
	jmp	.out
.utun:
	xor	edi,edi
	call	ep_buf_get
	cmp	eax,NIL
	je	.wait
	mov	[r12+r15],eax
	cmp	dword [rsp],EK_CLIENT
	jne	.ut_up
	; from the client: what the records gathered open to first, then more
	mov	edi,eax
	buf_ptr rdi, edi
	mov	esi,BUF_SIZE
	call	ut_out
	test	eax,eax
	jg	.ut_opened
	js	.ut_end
	call	ut_room
	mov	edx,eax
	cmp	edx,BUF_SIZE
	jbe	@f
	mov	edx,BUF_SIZE
@@:
	ep_cap	edx
	mov	esi,[r12+r15]
	buf_ptr rsi, esi
	mov	edi,r13d
	xor	eax,eax				; SYS_read
	syscall
	test	rax,rax
	jle	.no_data
	mov	ecx,eax
	call	ut_in				; (rsi: the buffer still)
	jc	.ut_broke
	mov	edi,[r12+r15]
	buf_ptr rdi, edi
	mov	esi,BUF_SIZE
	call	ut_out
	test	eax,eax
	jg	.ut_opened
	js	.ut_end
	mov	edi,[r12+r15]			; no whole record yet
	mov	dword [r12+r15],NIL
	call	ep_buf_put
	jmp	.again
.ut_opened:
	mov	eax,eax
	jmp	.sized
.ut_end:
	push	rax
	mov	edi,[r12+r15]
	mov	dword [r12+r15],NIL
	call	ep_buf_put
	pop	rax
	cmp	eax,-2
	je	.eof				; close_notify: the client's end
	jmp	.broke
.ut_broke:
	mov	edi,[r12+r15]
	mov	dword [r12+r15],NIL
	call	ep_buf_put
	jmp	.broke
.ut_up:
	; from the backend: one record's worth, sealed where it lies
	mov	edx,UT_SEAL_ROOM
	ep_cap	edx
	mov	esi,[r12+r15]
	buf_ptr rsi, esi
	mov	edi,r13d
	xor	eax,eax				; SYS_read
	syscall
	test	rax,rax
	jle	.no_data
	mov	ecx,eax
	mov	edi,[r12+r15]
	buf_ptr rdi, edi
	call	ut_seal
	jmp	.sized
.no_data:
	push	rax
	mov	edi,[r12+r15]
	mov	dword [r12+r15],NIL
	call	ep_buf_put
	pop	rax
	test	rax,rax
	jz	.eof
	cmp	rax,-EAGAIN
	je	.out
	cmp	rax,-EINTR
	je	.again
	cmp	rax,-5				; -EIO on a kTLS upstream: a control record
	jne	.broke				; (a NewSessionTicket): taken, then on
	cmp	dword [rsp],EK_UPSTREAM
	jne	.broke
	cmp	byte [g_uptls_ok+rbx],0
	je	.broke
	call	l4_ktls_drain
	cmp	rax,-EAGAIN
	je	.out
	test	rax,rax
	jns	.again
.broke:
	mov	eax,SX_RST_U			; the source broke: reset the other side
	cmp	ebp,SF_C_EOF
	je	@f
	mov	eax,SX_RST_C
@@:
	or	[g_sbig+rbx],al
	mov	edi,ebx
	call	ep_close
	jmp	.out
.eof:
	; pass the FIN on and keep the other direction open
	or	[r12+S_FLAGS],ebp
	cmp	ebp,SF_U_EOF			; the backend's end: a TLS client is
	jne	@f				; told first (pptls.inc)
	call	l4_close_notify
@@:
	mov	eax,[r12+S_FLAGS]
	and	eax,SF_C_EOF or SF_U_EOF
	cmp	eax,SF_C_EOF or SF_U_EOF
	je	.both
	mov	edi,r14d
	mov	esi,SHUT_WR
	mov	eax,SYS_shutdown
	syscall
	jmp	.out
.both:
	mov	edi,ebx
	call	ep_close
	jmp	.out
.wait:
	; no buffer: queue the session, ep_wake_waiters pumps it later
	cmp	dword [rsp],EK_CLIENT
	jne	.wait_u
	test	dword [r12+S_FLAGS],SF_C_WAIT
	jnz	.out
	or	dword [r12+S_FLAGS],SF_C_WAIT
	mov	dword [r12+S_WAIT_C],NIL
	mov	eax,[g_waitq_c_head]
	cmp	eax,NIL
	jne	@f
	mov	[g_waitq_c_head],ebx
	mov	[g_waitq_c_tail],ebx
	jmp	.out
@@:
	mov	eax,[g_waitq_c_tail]
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	[rax+S_WAIT_C],ebx
	mov	[g_waitq_c_tail],ebx
	jmp	.out
.wait_u:
	test	dword [r12+S_FLAGS],SF_U_WAIT
	jnz	.out
	or	dword [r12+S_FLAGS],SF_U_WAIT
	mov	dword [r12+S_WAIT_U],NIL
	mov	eax,[g_waitq_u_head]
	cmp	eax,NIL
	jne	@f
	mov	[g_waitq_u_head],ebx
	mov	[g_waitq_u_tail],ebx
	jmp	.out
@@:
	mov	eax,[g_waitq_u_tail]
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	[rax+S_WAIT_U],ebx
	mov	[g_waitq_u_tail],ebx
.out:
	pop	rsi
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

; Write the direction's buffer (registers as in ep_pump). CF when it is
; not all written yet (the destination is full) or the session closed.
ep_flush_dir:
.again:
	mov	eax,[r12+r15+8]			; OFF
	mov	edx,[r12+r15+4]			; LEN
	sub	edx,eax
	jz	.done
	mov	esi,[r12+r15]
	test	esi,BK_PIPE
	jnz	.from_pipe
	buf_ptr rsi, esi
	add	rsi,rax
	mov	edi,r14d
	mov	eax,SYS_write
	syscall
.wrote:
	test	rax,rax
	jle	.short
	add	[r12+r15+8],eax
	jmp	.again
.short:
	cmp	rax,-EINTR
	je	.again
	cmp	rax,-EAGAIN
	je	.pending
	mov	eax,SX_RST_C			; the destination broke: reset the source
	cmp	ebp,SF_C_EOF
	je	@f
	mov	eax,SX_RST_U
@@:
	or	[g_sbig+rbx],al
	mov	edi,ebx
	call	ep_close
.pending:
	stc
	ret
.done:
	mov	edi,[r12+r15]
	mov	dword [r12+r15],NIL
	call	ep_buf_put
	clc
	ret
.from_pipe:					; pipe -> destination, in the kernel
	and	esi,not BK_PIPE
	mov	r8d,edx				; len
	mov	edi,[g_bkp_fd+rsi*8]		; the pipe's read end
	mov	edx,r14d
	xor	esi,esi
	xor	r10d,r10d
	mov	r9d,SPLICE_F_MOVE or SPLICE_F_NONBLOCK
	mov	eax,SYS_splice
	syscall
	jmp	.wrote

; edi = session, esi = side that became writable: finish the buffer that
; was waiting for it, then read its source again (edge-triggered).
ep_resume:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	mov	ebx,edi
	; the buffer waiting for side esi belongs to the other side's direction
	xor	esi,1
	push	rsi
	ep_direction
	cmp	dword [r12+r15],NIL
	je	.out
	call	ep_flush_dir
	jc	.out
	mov	edi,ebx
	mov	esi,[rsp]
	call	ep_pump
.out:
	pop	rsi
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

; edi = session: close both sockets and free it at once.
ep_close:
	push	rbx
	push	r12
	mov	ebx,edi
	sess_ptr
	mov	r12,rax
	mov	eax,[r12+S_STATE]
	cmp	eax,ST_FREE
	je	.done
	cmp	eax,ST_CLOSING
	je	.done
	mov	dword [r12+S_STATE],ST_CLOSING
	call	l4log_session			; (tcp access_log: its line)
	call	hep_counted_release		; a body's pipe (counted.inc)
	call	cache_gone
	mov	edi,ebx
	call	idle_remove
	mov	edi,ebx
	call	ph_disarm
	mov	edi,ebx
	call	connect_list_remove
	test	dword [r12+S_FLAGS],SF_H2C
	jz	@f
	call	h2c_closing			; an HTTP/2 connection: its streams first
@@:
	test	dword [r12+S_FLAGS],SF_UPH2
	jz	@f
	call	h2u_detach			; its upstream stream goes too
@@:
	call	h3u_detach			; (an HTTP/3 one: g_uph3)
	call	mq_detach			; (a UDP tunnel: its socket)
	test	dword [r12+S_FLAGS],SF_H2U
	jz	@f
	call	h2uc_closing			; an upstream HTTP/2 connection
	jmp	.client_closed
@@:
	test	dword [r12+S_FLAGS],SF_H2S
	jz	@f
	call	h2s_closing			; a stream: no socket of its own
	jmp	.client_closed
@@:
	test	dword [r12+S_FLAGS],SF_QC
	jz	@f
	call	qc_closing			; a QUIC connection: no socket of its own
	jmp	.client_closed
@@:
	test	dword [r12+S_FLAGS],SF_H3S
	jz	@f
	call	h3s_closing			; an HTTP/3 stream: no socket either
	jmp	.client_closed
@@:
	test	dword [r12+S_FLAGS],SF_MIR
	jz	@f
	dec	dword [g_mir_n]			; a mirrored request: no client at all
	call	fwd_gone
	jmp	.client_closed
@@:
	mov	edi,[r12+S_CLIENT]
	test	byte [g_sbig+rbx],SX_RST_C
	jz	@f
	call	ep_linger0
@@:
	mov	eax,SYS_close
	syscall
.client_closed:
	test	dword [r12+S_FLAGS],SF_UP_OPEN
	jz	@f
	mov	edi,[r12+S_UPFD]
	test	byte [g_sbig+rbx],SX_RST_U
	jz	.up_close
	call	ep_linger0
.up_close:
	mov	eax,SYS_close
	syscall
@@:
	mov	edi,[r12+S_CU_BID]
	cmp	edi,NIL
	je	@f
	mov	esi,[r12+S_CU_LEN]
	sub	esi,[r12+S_CU_OFF]
	call	.give_back
@@:
	mov	edi,[r12+S_UC_BID]
	cmp	edi,NIL
	je	@f
	mov	esi,[r12+S_UC_LEN]
	sub	esi,[r12+S_UC_OFF]
	call	.give_back
@@:
	mov	dword [r12+S_CU_BID],NIL
	mov	dword [r12+S_UC_BID],NIL
	call	session_uncount
	test	dword [r12+S_FLAGS],SF_PEER
	jz	@f
	call	src_release
@@:
	mov	ecx,[r12+S_FLAGS]
	and	dword [r12+S_FLAGS],0
	mov	dword [r12+S_STATE],ST_FREE
	inc	dword [r12+S_GEN]
	test	ecx,SF_MIR			; (a copy was not counted)
	jnz	@f
	mov	eax,[r12+S_LST]
	dec	dword [g_ls_active+rax*4]
	dec	dword [g_active]
@@:
	call	hbuf_freed			; (its buffers go back in a while)
	mov	eax,[g_sess_free]
	mov	[r12+S_NEXT],eax
	mov	[g_sess_free],ebx
.done:
	pop	r12
	pop	rbx
	ret
; edi = a direction's buffer id, esi = bytes it held still on their way:
; a buffer back to its stack, a pipe of bulk.inc emptied and back to its pool
.give_back:
	test	edi,BK_PIPE
	jnz	bulk_pipe_put			; (keeps rbx, r12)
	jmp	ep_buf_put

; Connections move between workers (io_uring, HTTP/1.1 in the clear).
;
; A worker keeps the connections it accepted, and the kernel spreads them
; well enough while they all carry load. When the load becomes uneven, a few
; workers busy and the rest idle (clients that go quiet but stay
; connected), the busy ones would stay at one CPU each while the others
; wait. So each worker counts its busy connections (those that finished an
; exchange during the last tick) and says it in its heartbeat line
; (HB_BUSY_OFF). One with over twice the mean plus MIG_SLACK hands its excess
; to the workers below the mean: between two exchanges, with nothing read
; ahead and nothing in flight but its poll, the socket goes to the other
; worker over a datagram (SCM_RIGHTS), with its listener and client address,
; and the session here closes its own descriptor only. The other worker
; takes it as an accepted connection.
;
; The datagram sockets: one socketpair per worker, made by the supervisor
; before any fork (a respawned worker finds its own still there). Worker i
; reads end 1 of pair i (one recvmsg on its ring), the others write end 0.
; Only connections with nothing of their own beyond the socket move: no TLS,
; no HTTP/2, no upstream held, no PROXY header listener, no body replay.

MIG_SLACK	:= 32		; busy connections over twice the mean before any move
; Light load, with `consolidate on`: the work on fewer workers. Each worker says the CPU it used over
; the last tick (HB_UTIL_OFF, percent of one); the workers wanted are the sum
; over CONS_UTIL each (and the sessions over CONS_SESS each), and those past
; that number (by index) park: their accepts rest and their connections go to
; the ones before them, as moves do. A request that wakes a sleeping worker
; costs the scheduler's wake on an idle CPU each time (10,000 requests a
; second on 8 workers: 13.0 us of CPU each, on one: 10.8); a few awake take
; them for less. More load wants more workers at once (the next tick); less
; parks them only after CONS_PERSIST ticks of it.
CONS_UTIL	:= 40		; percent of a CPU a working worker is given, about
CONS_SESS	:= 32768	; sessions a working worker is given, at most
CONS_PERSIST	:= 3		; ticks wanting fewer before they park
CONS_LOW	:= 100		; percent of a CPU, all workers summed: below, fewer may work
CONS_HIGH	:= 150		; and past this, all of them (between: as they are; at
				; 125,000 requests a second on 8 workers, 1.3 CPUs, four
				; working ran one at 82%: its tail, 55 us to 353 us)
CONS_MANY	:= 16384	; sessions, all workers summed: past this, all of them work
				; (a light load on many held connections: parked ones
				; went on taking their accept queue's share and handing
				; each one over, mid-window, and the first few ended
				; with three times the others' connections for good)
CONS_HOT	:= 75		; one worker past this percent of a CPU: all of them work
CONS_QUOTA	:= 64		; connections a parked worker hands over a tick, at most
				; (load that comes all at once unparks it first)
HB_UTIL_OFF	:= 32		; d: CPU percent over the last tick (heartbeat line)
MIG_COOL	:= 2		; ticks after a move before the next decision
MIG_PERSIST	:= 2		; ticks running over the bound before a move
MIG_MAGIC	:= 'OKMG'
MIG_PL		:= 48		; d magic, d generation, d listener, d 0, 28 address, pad
MIG_CMSG_CLOEXEC := 0x40000000
MIG_NOSIGNAL	:= 0x4000
HB_BUSY_OFF	:= 28		; d: busy connections over the last tick (heartbeat line)
OP_MIG		:= 54		; a connection from another worker (its datagram)
EK_MIG		:= 10		; epoll: the same
MIG_EP_BATCH	:= 64		; datagrams an epoll event takes, at most

bss
	align 8
end bss
hot
	align 4
	g_mig_n		dd ?		; pairs made (0: no moves)
	g_mig_over	dd ?		; ticks running this worker was over the bound
end hot
bss
end bss
hot
	align 4
	g_mig_busy	dd ?		; busy connections seen this tick
end hot
bss
end bss
hot
	align 4
	g_mig_quota	dd ?		; connections still to hand over this tick
end hot
bss
	g_mig_cool	dd ?
	g_cons_a	dd ?		; workers working (the others park), 0 not known yet
	g_cons_low	dd ?		; ticks running that wanted fewer
	g_cons_parked	dd ?		; 1 while this worker parks
	g_cons_bsum	dd ?		; busy connections, all workers, at the last tick
	align 8
	g_cons_cpu	dq ?		; this worker's CPU (ns) at the last tick
	g_cons_wall	dq ?		; and the clock
	g_mig_ntgt	dd ?
	g_mig_rr	dd ?
	g_mig_armed	dd ?		; the recvmsg is in the ring
	g_mig_out	dq ?		; moved away (counters, for tests)
	g_mig_in	dq ?		; taken in
	g_mig_fd	rd MAX_WORKERS * 2
	g_mig_tgt	rd MAX_WORKERS
	align 8
	g_mig_rmsg	rb 56		; recvmsg: msghdr
	g_mig_riov	rq 2
	g_mig_rctl	rq 3
	g_mig_rpl	rb MIG_PL
	g_mig_smsg	rb 56		; sendmsg
	g_mig_siov	rq 2
	g_mig_sctl	rq 3
	g_mig_spl	rb MIG_PL
	g_mig_seen	rb 1 shl 20	; a session's tick + 1 when it last counted busy
end bss

; Supervisor, before any fork: one socketpair per worker.
mig_sup_init:
	mov	dword [g_mig_n],0
	cmp	dword [g_workers],2
	jb	.out
	push	rbx
	xor	ebx,ebx
.pair:
	cmp	ebx,[g_workers]
	jae	.done
	mov	edi,AF_UNIX
	mov	esi,SOCK_DGRAM or SOCK_CLOEXEC	; blocking: the ring's recvmsg waits
	xor	edx,edx				; with a poll; writes say MSG_DONTWAIT
	lea	r10,[g_mig_fd+rbx*8]
	mov	eax,SYS_socketpair
	syscall
	test	eax,eax
	js	.failed
	inc	ebx
	jmp	.pair
.failed:
	; (descriptors short: no moves, whatever pairs were made stay unused)
	xor	ebx,ebx
.done:
	mov	[g_mig_n],ebx
	pop	rbx
.out:
	ret

; Worker, after its accepts: its recvmsg armed (io_uring), or its socket
; in the epoll set.
mig_worker_init:
	cmp	qword [g_hb],0
	je	.off
	mov	eax,[g_worker_id]
	cmp	eax,[g_mig_n]
	jae	.off
	cmp	dword [g_engine],ENGINE_EPOLL
	jne	mig_arm
	mov	edi,[g_mig_fd+rax*8+4]
	mov	esi,EPOLLIN
	mov	rdx,EK_MIG shl 56
	jmp	ep_add
.off:
	mov	dword [g_mig_n],0		; (this worker neither gives nor takes)
	ret

mig_arm:
	cmp	dword [g_mig_armed],0
	jne	.out
	mov	dword [g_mig_armed],1
	call	mig_rmsg_reset
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_RECVMSG
	mov	ecx,[g_worker_id]
	mov	ecx,[g_mig_fd+rcx*8+4]
	mov	[rax+SQE_FD],ecx
	lea	rcx,[g_mig_rmsg]
	mov	[rax+SQE_ADDR],rcx
	mov	dword [rax+SQE_LEN],1
	mov	dword [rax+SQE_OP_FLAGS],MIG_CMSG_CLOEXEC
	mov	rcx,OP_MIG shl 56
	mov	[rax+SQE_USER_DATA],rcx
.out:
	ret

; g_mig_rmsg ready for the next datagram. Clobbers rax, rcx.
mig_rmsg_reset:
	lea	rax,[g_mig_rpl]
	mov	qword [g_mig_riov],rax
	mov	qword [g_mig_riov+8],MIG_PL
	xor	eax,eax
	mov	qword [g_mig_rmsg],rax		; no name
	mov	qword [g_mig_rmsg+8],rax
	lea	rcx,[g_mig_riov]
	mov	qword [g_mig_rmsg+16],rcx
	mov	qword [g_mig_rmsg+24],1
	lea	rcx,[g_mig_rctl]
	mov	qword [g_mig_rmsg+32],rcx
	mov	qword [g_mig_rmsg+40],24
	mov	qword [g_mig_rmsg+48],rax
	mov	qword [g_mig_rctl],rax
	mov	qword [g_mig_rctl+8],rax
	mov	qword [g_mig_rctl+16],rax
	mov	dword [g_mig_rpl],0
	ret

; stop_accepting: no more connections from the others either.
mig_stop:
	cmp	dword [g_mig_armed],0
	je	.out
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_ASYNC_CANCEL
	mov	rcx,OP_MIG shl 56
	mov	[rax+SQE_ADDR],rcx
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
.out:
	ret

; epoll: stop_accepting
mig_ep_stop:
	cmp	dword [g_mig_n],0
	je	.out
	sub	rsp,16
	mov	r10,rsp
	mov	edi,[g_epfd]
	mov	esi,EPOLL_CTL_DEL
	mov	eax,[g_worker_id]
	mov	edx,[g_mig_fd+rax*8+4]
	mov	eax,SYS_epoll_ctl
	syscall
	add	rsp,16
.out:
	ret

; epoll: its socket is readable. The datagrams waiting, each a connection.
mig_ep_ready:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12d,MIG_EP_BATCH
.next:
	dec	r12d
	js	.done
	call	mig_rmsg_reset
	mov	eax,[g_worker_id]
	mov	edi,[g_mig_fd+rax*8+4]
	lea	rsi,[g_mig_rmsg]
	mov	edx,MSG_DONTWAIT or MIG_CMSG_CLOEXEC
	mov	eax,SYS_recvmsg
	syscall
	test	rax,rax
	js	.done				; (EAGAIN: all taken)
	call	mig_taken
	jc	.next
	; r14d = its descriptor, r13d = its listener, g_acc_addr its client
	inc	qword [g_mig_in]
	mov	eax,[g_ls_active+r13*4]
	cmp	eax,[g_ls_cap+r13*4]
	jae	.refuse
	call	session_alloc
	cmp	eax,NIL
	je	.refuse
	mov	ebx,eax
	inc	dword [g_ls_active+r13*4]
	inc	dword [g_active]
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
	call	l4log_open
	mov	edi,r14d
	mov	esi,EPOLLIN or EPOLLOUT or EPOLLRDHUP or EPOLLET
	mov	edx,EK_CLIENT
	call	ep_session_data
	call	ep_add
	imul	rax,r13,LS_SIZE
	test	dword [g_listeners+rax+LS_FLAGS],LSF_PEER
	jz	.start
	sess_ptr
	or	dword [rax+S_FLAGS],SF_PEER
	call	peer_ptr
	mov	rdi,rax
	lea	rsi,[g_acc_addr]
	mov	ecx,28
	rep	movsb
	call	peer_admit
	jnc	.start
	mov	edi,ebx
	call	ep_close
	jmp	.next
.start:
	push	r12
	call	http_start
	pop	r12
	jmp	.next
.refuse:
	inc	qword [g_st_l_full+r13*8]
	mov	edi,r14d
	mov	eax,SYS_close
	syscall
	jmp	.next
.done:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rax = bytes of a datagram in g_mig_rmsg: NC with r14d = its descriptor,
; r13d = its listener, its client in g_acc_addr; CF when it is not one to
; take (its descriptor, if it came with one, closed).
mig_taken:
	mov	r14d,-1
	cmp	rax,16
	jb	.bad
	cmp	qword [g_mig_rmsg+40],20
	jb	.bad
	cmp	dword [g_mig_rctl+8],SOL_SOCKET
	jne	.bad
	cmp	dword [g_mig_rctl+12],SCM_RIGHTS_
	jne	.bad
	mov	r14d,dword [g_mig_rctl+16]
	cmp	dword [g_mig_rpl],MIG_MAGIC
	jne	.drop
	mov	eax,dword [g_mig_rpl+4]
	cmp	eax,[g_gen]
	jne	.drop				; (another generation's listeners)
	mov	r13d,dword [g_mig_rpl+8]
	cmp	r13d,[g_plan_listeners]
	jae	.drop
	imul	rax,r13,LS_SIZE
	cmp	dword [g_listeners+rax+LS_KIND],LK_HTTP
	jne	.drop
	cmp	dword [g_mig_rpl+12],MIG_FRESH	; (just accepted: nothing of TLS yet)
	je	@f
	cmp	dword [g_listeners+rax+LS_TLS],0
	jne	.drop
@@:
	lea	rsi,[g_mig_rpl+16]
	lea	rdi,[g_acc_addr]
	mov	ecx,28
	rep	movsb
	clc
	ret
.drop:
	mov	edi,r14d
	mov	eax,SYS_close
	syscall
.bad:
	stc
	ret

; on_accept_a, a connection just accepted (r14 = its descriptor, r13d = its
; listener, its client in g_acc_addr), nothing of it read yet: handed at once
; to another worker that holds fewer sessions, the better of two (one other
; at random against this one, each saying its count in its heartbeat line
; at its accepts). With a listening socket a worker (accept_queue worker)
; the kernel spreads connections at random: 4096 long-lived ones on 64
; workers left some with 85 and others with 45, and those idled while the
; first were full (60 of 64 CPUs busy); new short ones the same, all the
; time. One taken in so is never handed on again (on_mig adopts it), so
; nothing goes round. CF when it went (its descriptor closed here); NC
; keeps r13, r14 and g_acc_addr. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
MIG_FRESH	:= 1		; the datagram's d at +12: a connection just accepted
HB_PEND_OFF	:= 36		; d: connections handed to this worker, not yet taken in
				; (others add one as they send, it takes one off as it
				; adopts: its own count, HB_LOAD_OFF, does not have them)
ACC_HAND_SLACK	:= 2		; sessions over the other's, and a sixty-fourth, before one goes
acc_hand:
	cmp	dword [g_plan_accq],1		; (a shared queue: acc_rest balances)
	jne	.keep
	cmp	dword [g_mig_n],2
	jb	.keep
	cmp	dword [g_draining],0
	jne	.keep
	cmp	dword [g_cons_parked],0		; (parked: consolidate hands them on)
	jne	.keep
	mov	rsi,[g_hb]
	test	rsi,rsi
	jz	.keep
	imul	rax,r13,LS_SIZE
	cmp	dword [g_listeners+rax+LS_KIND],LK_HTTP
	jne	.keep
	mov	ecx,[g_hb_slot]			; this one's count, said, and with what
	mov	r8d,[g_active]			; is on its way to it
	mov	[rsi+rcx+HB_LOAD_OFF],r8d
	mov	eax,[rsi+rcx+HB_PEND_OFF]
	test	eax,eax
	js	@f				; (a respawn's: none)
	add	r8d,eax
@@:
	call	rand64				; another, at random
	shr	rax,32
	mov	ecx,[g_mig_n]
	dec	ecx
	imul	rax,rcx
	shr	rax,32
	cmp	eax,[g_worker_id]
	jb	@f
	inc	eax				; (not this one)
@@:
	mov	r9d,eax				; its index
	mov	eax,[g_gen]
	and	eax,1
	imul	eax,eax,MAX_WORKERS
	add	eax,r9d
	shl	rax,6
	lea	r10,[rsi+rax]			; its line
	cmp	dword [r10+HB_READY_OFF],0
	je	.keep
	cmp	r9d,[g_cons_a]			; (parked there: it takes none)
	jae	.keep
	mov	eax,[r10+HB_PEND_OFF]
	test	eax,eax
	jns	@f
	xor	eax,eax
@@:
	add	eax,[r10+HB_LOAD_OFF]
	add	eax,ACC_HAND_SLACK
	mov	ecx,r8d
	shr	ecx,6
	add	eax,ecx
	cmp	r8d,eax
	jbe	.keep				; (as light as that one, or nearly)
	; the datagram: who it is, and its socket
	mov	dword [g_mig_spl],MIG_MAGIC
	mov	eax,[g_gen]
	mov	dword [g_mig_spl+4],eax
	mov	dword [g_mig_spl+8],r13d
	mov	dword [g_mig_spl+12],MIG_FRESH
	lea	rdi,[g_mig_spl+16]
	lea	rsi,[g_acc_addr]
	mov	ecx,28
	rep	movsb
	lea	rax,[g_mig_spl]
	mov	qword [g_mig_siov],rax
	mov	qword [g_mig_siov+8],MIG_PL
	xor	eax,eax
	mov	qword [g_mig_smsg],rax
	mov	qword [g_mig_smsg+8],rax
	lea	rcx,[g_mig_siov]
	mov	qword [g_mig_smsg+16],rcx
	mov	qword [g_mig_smsg+24],1
	lea	rcx,[g_mig_sctl]
	mov	qword [g_mig_smsg+32],rcx
	mov	qword [g_mig_smsg+40],24
	mov	qword [g_mig_smsg+48],rax
	mov	qword [g_mig_sctl],20		; cmsg_len
	mov	dword [g_mig_sctl+8],SOL_SOCKET
	mov	dword [g_mig_sctl+12],SCM_RIGHTS_
	mov	dword [g_mig_sctl+16],r14d
	mov	dword [g_mig_sctl+20],0
	mov	edi,[g_mig_fd+r9*8]
	lea	rsi,[g_mig_smsg]
	mov	edx,MSG_DONTWAIT or MIG_NOSIGNAL
	mov	eax,SYS_sendmsg_
	syscall
	test	rax,rax
	js	.keep				; (its queue full: kept here)
	inc	qword [g_mig_out]
	lock inc dword [r10+HB_PEND_OFF]	; (on its way there, said at once)
	call	ring_get_sqe			; ours closed: the socket lives on there
	mov	byte [rax+SQE_OPCODE],IORING_OP_CLOSE
	mov	[rax+SQE_FD],r14d
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
	stc
	ret
.keep:
	clc
	ret

; Its completion: r14 = bytes or -errno.
on_mig:
	mov	dword [g_mig_armed],0
	cmp	r14,-ECANCELED
	je	.out
	test	r14,r14
	js	.again
	mov	rax,r14
	call	mig_taken
	jc	.again
	cmp	dword [g_draining],0
	jne	@f
	call	mig_arm				; (the next one, before this one goes on)
@@:
	inc	qword [g_mig_in]
	cmp	dword [g_mig_rpl+12],MIG_FRESH	; (just accepted there: counted here
	jne	@f				; only, and no longer on its way)
	mov	rax,[g_hb]
	mov	ecx,[g_hb_slot]
	lock dec dword [rax+rcx+HB_PEND_OFF]
	jmp	acc_adopt
@@:
	dec	qword [g_st_l_accepted+r13*8]	; (accepted by the other worker: once)
	jmp	acc_adopt
.again:
	cmp	dword [g_draining],0
	jne	.out
	jmp	mig_arm
.out:
	ret

; Once a tick (io_uring): this worker's busy connections published, and,
; when it holds far more than the others, how many to hand over.
mig_tick:
	cmp	dword [g_mig_n],0
	je	.out
	push	rbx
	push	r12
	push	r13
	xor	eax,eax
	xchg	eax,[g_mig_busy]
	mov	r12d,eax			; this worker's
	mov	rsi,[g_hb]
	mov	ecx,[g_hb_slot]
	mov	[rsi+rcx+HB_BUSY_OFF],eax
	mov	dword [g_mig_quota],0
	call	cons_tick
	cmp	dword [g_draining],0
	jne	.done
	mov	rsi,[g_hb]
	; this generation's lines: the mean over the ready workers
	mov	eax,[g_gen]
	and	eax,1
	imul	eax,eax,MAX_WORKERS
	shl	rax,6
	add	rsi,rax
	cmp	dword [g_cons_parked],0
	jne	.park
	cmp	dword [g_mig_cool],0
	je	@f
	dec	dword [g_mig_cool]
	jmp	.done
@@:
	xor	ecx,ecx
	xor	r8d,r8d				; sum
	xor	r9d,r9d				; workers
.sum:
	cmp	ecx,[g_mig_n]
	jae	.mean
	mov	eax,ecx
	shl	eax,6
	cmp	ecx,[g_worker_id]
	je	@f
	cmp	dword [rsi+rax+HB_READY_OFF],0
	je	.sum_next
	add	r8d,[rsi+rax+HB_BUSY_OFF]
	inc	r9d
	jmp	.sum_next
@@:
	add	r8d,r12d
	inc	r9d
.sum_next:
	inc	ecx
	jmp	.sum
.mean:
	cmp	r9d,2
	jb	.done
	mov	eax,r8d
	xor	edx,edx
	div	r9d
	mov	r13d,eax			; mean
	lea	eax,[rax*2+MIG_SLACK]
	cmp	r12d,eax
	jbe	.even
	; over it a second tick running: a load that stays uneven, not the
	; passing skew of connections still being made (moving on that one sent
	; the excess of a moment to a few workers, and left them heavy for good)
	inc	dword [g_mig_over]
	cmp	dword [g_mig_over],MIG_PERSIST
	jb	.done
	; the lighter ones: below the mean
	xor	ecx,ecx
	xor	edx,edx
.pick:
	cmp	ecx,[g_mig_n]
	jae	.picked
	cmp	ecx,[g_worker_id]
	je	.pick_next
	mov	eax,ecx
	shl	eax,6
	cmp	dword [rsi+rax+HB_READY_OFF],0
	je	.pick_next
	cmp	ecx,[g_cons_a]			; (a parked one takes none)
	jae	.pick_next
	cmp	[rsi+rax+HB_BUSY_OFF],r13d
	jae	.pick_next
	mov	[g_mig_tgt+rdx*4],ecx
	inc	edx
.pick_next:
	inc	ecx
	jmp	.pick
.picked:
	test	edx,edx
	jz	.done
	mov	[g_mig_ntgt],edx
	mov	eax,[g_worker_id]		; (each giver starts elsewhere)
	xor	edx,edx
	div	dword [g_mig_ntgt]
	mov	[g_mig_rr],edx
	mov	eax,r12d
	sub	eax,r13d
	mov	[g_mig_quota],eax
	mov	dword [g_mig_cool],MIG_COOL
.even:
	mov	dword [g_mig_over],0
.done:
	pop	r13
	pop	r12
	pop	rbx
.out:
	ret
.park:
	; parked: every connection to the working ones, at its next exchange
	xor	ecx,ecx
	xor	edx,edx
.ptgt:
	cmp	ecx,[g_cons_a]
	jae	.ptgt_done
	cmp	ecx,[g_mig_n]
	jae	.ptgt_done
	mov	eax,ecx
	shl	eax,6
	cmp	dword [rsi+rax+HB_READY_OFF],0
	je	@f
	mov	[g_mig_tgt+rdx*4],ecx
	inc	edx
@@:
	inc	ecx
	jmp	.ptgt
.ptgt_done:
	test	edx,edx
	jz	.done
	mov	[g_mig_ntgt],edx
	mov	eax,[g_worker_id]
	xor	edx,edx
	div	dword [g_mig_ntgt]
	mov	[g_mig_rr],edx
	mov	eax,[g_active]
	cmp	eax,CONS_QUOTA
	jbe	@f
	mov	eax,CONS_QUOTA
@@:
	mov	[g_mig_quota],eax
	mov	dword [g_mig_over],0
	jmp	.done

; mig_tick: this worker's CPU over the tick said (HB_UTIL_OFF), and the
; workers wanted worked out from everyone's: g_cons_a, g_cons_parked.
; Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
cons_tick:
	cmp	dword [g_plan_cons],0
	je	.all
	call	load_publish			; (its sessions: HB_LOAD_OFF, read below)
	sub	rsp,16
	mov	edi,CLOCK_PROCESS_CPUTIME_ID
	mov	rsi,rsp
	mov	eax,SYS_clock_gettime
	syscall
	imul	r8,[rsp],1000000000
	add	r8,[rsp+8]
	mov	edi,CLOCK_MONOTONIC
	mov	rsi,rsp
	mov	eax,SYS_clock_gettime
	syscall
	imul	r9,[rsp],1000000000
	add	r9,[rsp+8]
	add	rsp,16
	mov	rcx,r8
	xchg	rcx,[g_cons_cpu]
	mov	rdx,r9
	xchg	rdx,[g_cons_wall]
	test	rdx,rdx
	jz	.out				; (the first tick: from now on)
	sub	r9,rdx
	jz	.out
	sub	r8,rcx
	imul	rax,r8,100
	xor	edx,edx
	div	r9				; percent of one CPU
	mov	rsi,[g_hb]
	mov	ecx,[g_hb_slot]
	mov	[rsi+rcx+HB_UTIL_OFF],eax
	; everyone's: CPU and sessions summed
	mov	eax,[g_gen]
	and	eax,1
	imul	eax,eax,MAX_WORKERS
	shl	rax,6
	add	rsi,rax
	xor	ecx,ecx
	xor	r8d,r8d				; CPU, percent
	xor	r9d,r9d				; sessions
	xor	r10d,r10d			; ready workers
	xor	edi,edi				; the most one used
	mov	dword [g_cons_bsum],0		; busy connections
.sum:
	cmp	ecx,[g_mig_n]
	jae	.summed
	mov	eax,ecx
	shl	eax,6
	cmp	dword [rsi+rax+HB_READY_OFF],0
	je	@f
	mov	edx,[rsi+rax+HB_UTIL_OFF]
	add	r8d,edx
	cmp	edx,edi
	jbe	.lower
	mov	edi,edx
.lower:
	add	r9d,[rsi+rax+HB_LOAD_OFF]
	mov	edx,[rsi+rax+HB_BUSY_OFF]
	add	[g_cons_bsum],edx
	inc	r10d
@@:
	inc	ecx
	jmp	.sum
.summed:
	cmp	r10d,2
	jb	.all
	mov	r11d,[g_mig_n]			; busy: all of them
	cmp	r9d,CONS_MANY			; (many held: all of them too)
	jae	.want
	cmp	r8d,CONS_HIGH
	jae	.want
	cmp	edi,CONS_HOT			; (one of them hot: the same)
	jae	.want
	mov	r11d,[g_cons_a]			; between: as they are
	test	r11d,r11d
	jnz	@f
	mov	r11d,[g_mig_n]			; (all, to start with)
@@:
	cmp	r8d,CONS_LOW
	jae	.want
	cmp	dword [g_cons_bsum],0		; idle (no exchange anywhere): as they are
	jz	.want				; (parked before any load, every connection
	lea	eax,[r8+CONS_UTIL-1]		; a benchmark then opened went to the first
						; worker; a light load's CPU, in whole percent,
						; is 0 too, so not that)
	xor	edx,edx
	mov	ecx,CONS_UTIL
	div	ecx
	mov	r11d,eax			; wanted for the CPU
	lea	eax,[r9+CONS_SESS-1]
	xor	edx,edx
	mov	ecx,CONS_SESS
	div	ecx
	cmp	eax,r11d
	jbe	@f
	mov	r11d,eax			; for the sessions
@@:
	cmp	r11d,1
	jae	@f
	mov	r11d,1
@@:
.want:
	cmp	r11d,[g_mig_n]
	jbe	@f
	mov	r11d,[g_mig_n]
@@:
	mov	eax,[g_cons_a]
	test	eax,eax
	jnz	@f
	mov	eax,[g_mig_n]			; (all work to start with)
	mov	[g_cons_a],eax
@@:
	cmp	r11d,eax
	jae	.set				; more: at once
	inc	dword [g_cons_low]
	cmp	dword [g_cons_low],CONS_PERSIST
	jb	.park_or_not
.set:
	mov	[g_cons_a],r11d
	mov	dword [g_cons_low],0
.park_or_not:
	xor	eax,eax
	mov	ecx,[g_worker_id]
	cmp	ecx,[g_cons_a]
	setae	al
	mov	[g_cons_parked],eax
.out:
	ret
.all:
	mov	eax,[g_mig_n]
	mov	[g_cons_a],eax
	mov	dword [g_cons_parked],0
	ret

; http_next_request, between two exchanges of a client connection (ebx,
; r15 = its record; nothing read ahead): counted busy for this tick, and
; handed to another worker when this one has some to give. CF when it went
; (the session is closing here). Keeps rbx, r15 when NC.
mig_mark:
	mov	eax,[g_tick]
	inc	eax
	cmp	[g_mig_seen+rbx],al
	je	@f
	mov	[g_mig_seen+rbx],al
	inc	dword [g_mig_busy]
@@:
	cmp	dword [g_mig_quota],0
	jne	mig_give
	clc
	ret

mig_give:
	cmp	dword [g_draining],0
	jne	.keep
	cmp	byte [g_ad_rep+rbx],0
	jne	.keep
	cmp	dword [r15+H_PIPEN],0
	jne	.keep
	cmp	dword [r15+H_UTLS],0
	jne	.keep
	test	dword [r15+H_FLAGS],HX_CLOSE
	jnz	.keep
	sess_ptr
	mov	ecx,[rax+S_FLAGS]
	cmp	dword [g_engine],ENGINE_EPOLL	; (epoll: all of them normal descriptors;
	je	@f				; io_uring: a direct one stays here)
	test	ecx,SF_RAW
	jz	.keep
@@:
	test	ecx,SF_UP_OPEN or SF_TUNNEL or SF_TLS_HS or SF_H2C or SF_H2S or SF_H3S or SF_QC or SF_MIR or SF_H2U or SF_UPH2 or SF_FDS_CLOSING or SF_C_EOF
	jnz	.keep
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.keep
	mov	edx,[rax+S_LST]
	imul	r8,rdx,LS_SIZE
	cmp	dword [g_listeners+r8+LS_KIND],LK_HTTP
	jne	.keep
	cmp	dword [g_listeners+r8+LS_TLS],0
	jne	.keep
	test	dword [g_listeners+r8+LS_FLAGS],LSF_PP_IN
	jnz	.keep
	push	rdx				; a multishot read armed: cancelled first,
	call	hms_may_go			; it goes when its last completion is in
	pop	rdx				; (mshot.inc)
	jnc	.keep
	sess_ptr
	mov	ecx,[rax+S_FLAGS]
	; the datagram: who it is, and its socket
	mov	dword [g_mig_spl],MIG_MAGIC
	mov	r8d,[g_gen]
	mov	dword [g_mig_spl+4],r8d
	mov	dword [g_mig_spl+8],edx
	mov	dword [g_mig_spl+12],0
	mov	r9d,[rax+S_CLIENT]
	lea	rdi,[g_mig_spl+16]
	xor	r8d,r8d
	mov	[rdi],r8
	mov	[rdi+8],r8
	mov	[rdi+16],r8
	mov	[rdi+20],r8
	test	ecx,SF_PEER
	jz	@f
	call	peer_ptr
	lea	rsi,[rax+P_PEER]
	lea	rdi,[g_mig_spl+16]
	mov	ecx,28
	rep	movsb
@@:
	lea	rax,[g_mig_spl]
	mov	qword [g_mig_siov],rax
	mov	qword [g_mig_siov+8],MIG_PL
	xor	eax,eax
	mov	qword [g_mig_smsg],rax
	mov	qword [g_mig_smsg+8],rax
	lea	rcx,[g_mig_siov]
	mov	qword [g_mig_smsg+16],rcx
	mov	qword [g_mig_smsg+24],1
	lea	rcx,[g_mig_sctl]
	mov	qword [g_mig_smsg+32],rcx
	mov	qword [g_mig_smsg+40],24
	mov	qword [g_mig_smsg+48],rax
	mov	qword [g_mig_sctl],20		; cmsg_len
	mov	dword [g_mig_sctl+8],SOL_SOCKET
	mov	dword [g_mig_sctl+12],SCM_RIGHTS_
	mov	dword [g_mig_sctl+16],r9d
	mov	dword [g_mig_sctl+20],0
	; the next lighter worker, round
	mov	eax,[g_mig_rr]
	mov	ecx,[g_mig_tgt+rax*4]
	inc	eax
	cmp	eax,[g_mig_ntgt]
	jb	@f
	xor	eax,eax
@@:
	mov	[g_mig_rr],eax
	mov	edi,[g_mig_fd+rcx*8]
	lea	rsi,[g_mig_smsg]
	mov	edx,MSG_DONTWAIT or MIG_NOSIGNAL
	mov	eax,SYS_sendmsg_
	syscall
	test	rax,rax
	js	.full				; (its queue full: kept here, and no more this tick)
	dec	dword [g_mig_quota]
	dec	dword [g_mig_busy]		; (counted here this tick: there from now on)
	inc	qword [g_mig_out]
	cmp	dword [g_engine],ENGINE_EPOLL
	jne	.close
	sub	rsp,16				; (out of this worker's set: its file lives
	mov	r10,rsp				; on there, and so would its events here)
	sess_ptr
	mov	edx,[rax+S_CLIENT]
	mov	edi,[g_epfd]
	mov	esi,EPOLL_CTL_DEL
	mov	eax,SYS_epoll_ctl
	syscall
	add	rsp,16
.close:
	mov	edi,ebx
	call	session_close			; (its descriptor only: the socket lives on there)
	stc
	ret
.full:
	mov	dword [g_mig_quota],0
.keep:
	clc
	ret

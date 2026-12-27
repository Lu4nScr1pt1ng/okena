; io_uring: one ring per worker, used from a single thread.
; Derived from fasm2crud's ring, where these choices were measured.
;
; Setup flags:
;   SINGLE_ISSUER + DEFER_TASKRUN  completions are processed only when we ask,
;                                  on our own thread, without IPIs
;   TASKRUN_FLAG                   and the kernel says so in sq_flags
;                                  (IORING_SQ_TASKRUN): a busy poll looks there,
;                                  and enters only when something waits
;   SUBMIT_ALL                     a failing SQE does not stall the ones after it
;   NO_SQARRAY                     SQ tail indexes the SQE array directly
;   CQSIZE                         completion queue 4x the submission queue
;   R_DISABLED                     created disabled, enabled by ring_lockdown
;                                  once its restrictions are in place

bss
	align 8
	g_sq_head_ptr	dq ?
	g_sq_tail_ptr	dq ?
	g_sq_flags_ptr	dq ?		; IORING_SQ_TASKRUN: completions wait for an enter
	g_sqes		dq ?
	g_cq_head_ptr	dq ?
	g_sq_sbytes	dq ?		; bytes of sends queued since the last submit
	g_cq_batch	dd ?		; completions ring_reap found at its start
end bss
hot
	align 4
	g_sq_gen	dd ?		; enters so far: an SQE taken at this count has
end hot
bss
					; not reached the kernel while it holds
	g_cq_tail_ptr	dq ?
	g_cqes		dq ?
	g_ring_fd	dd ?
	g_sq_entries	dd ?
	g_sq_mask	dd ?
	g_cq_mask	dd ?
	g_sq_tail	dd ?		; local tail, published on ring_enter
	g_sq_flushed	dd ?		; SQEs the kernel has consumed
	g_enter_fd	dd ?		; ring fd, or its registered index
	g_enter_flags	dd ?
	g_reaped	dd ?		; completions handled so far
	g_uparams:	rb UP_SIZE
	align 8
	g_wait_ts	rq 2		; __kernel_timespec: how long a wait may last
	g_wait_arg	rq 3		; io_uring_getevents_arg: no sigmask, ts = g_wait_ts
	g_wt_armed	dq ?		; TSC the wake timer in the ring comes, 0 none
end bss

; eax = 0 or -errno (or -1 when the kernel lacks a required feature).
; The rings need contiguous kernel memory. When the kernel has none at
; that moment (ENOMEM: fragmentation, dying processes not torn down yet),
; try again with rings half the size, down to an eighth, pausing a little
; between attempts, before giving up.
RING_MIN_SHIFT	:= 3

ring_init:
	push	rbx
	push	r12
	push	r13
	xor	r13d,r13d			; size reduction (shift)
.attempt:
	lea	rdi,[g_uparams]
	xor	eax,eax
	mov	ecx,UP_SIZE/8
	rep	stosq
	mov	dword [g_uparams+UP_FLAGS],IORING_SETUP_SINGLE_ISSUER or IORING_SETUP_DEFER_TASKRUN or IORING_SETUP_TASKRUN_FLAG or IORING_SETUP_SUBMIT_ALL or IORING_SETUP_NO_SQARRAY or IORING_SETUP_CQSIZE or IORING_SETUP_CLAMP or IORING_SETUP_R_DISABLED
	mov	eax,CQ_ENTRIES
	mov	ecx,r13d
	shr	eax,cl
	mov	[g_uparams+UP_CQ_ENTRIES],eax
	mov	edi,RING_ENTRIES
	shr	edi,cl
	lea	rsi,[g_uparams]
	mov	eax,SYS_io_uring_setup
	syscall
	cmp	eax,-ENOMEM
	jne	.created
	cmp	r13d,RING_MIN_SHIFT
	jae	.done				; still no memory: the caller decides
	inc	r13d
	mov	eax,20
	call	sleep_ms
	jmp	.attempt
.created:
	test	eax,eax
	js	.done
	mov	[g_ring_fd],eax
	test	r13d,r13d
	jz	@f
	push	rax
	call	log_begin
	out_lit 'kernel memory was short: io_uring rings made '
	mov	eax,1
	mov	ecx,r13d
	shl	eax,cl
	call	out_u64
	out_lit ' times smaller'
	call	log_end
	pop	rax
@@:
	mov	ebx,eax

	mov	eax,[g_uparams+UP_FEATURES]
	and	eax,IORING_FEAT_SINGLE_MMAP or IORING_FEAT_NODROP
	cmp	eax,IORING_FEAT_SINGLE_MMAP or IORING_FEAT_NODROP
	mov	eax,-1
	jne	.done

	; SQ and CQ rings share one mapping; it must cover the larger of the two.
	mov	eax,[g_uparams+UP_SQ_ENTRIES]
	mov	[g_sq_entries],eax
	shl	eax,2
	add	eax,[g_uparams+UP_SQ_ARRAY]
	mov	ecx,[g_uparams+UP_CQ_ENTRIES]
	shl	ecx,4
	add	ecx,[g_uparams+UP_CQ_CQES]
	cmp	ecx,eax
	cmova	eax,ecx
	xor	edi,edi
	mov	esi,eax
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_SHARED or MAP_POPULATE
	mov	r8d,ebx
	mov	r9d,IORING_OFF_SQ_RING
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4095
	jae	.done
	mov	r12,rax

	mov	eax,[g_uparams+UP_SQ_HEAD]
	add	rax,r12
	mov	[g_sq_head_ptr],rax
	mov	eax,[g_uparams+UP_SQ_TAIL]
	add	rax,r12
	mov	[g_sq_tail_ptr],rax
	mov	eax,[g_uparams+UP_SQ_MASK]
	mov	eax,[r12+rax]
	mov	[g_sq_mask],eax
	mov	eax,[g_uparams+UP_SQ_FLAGS]
	add	rax,r12
	mov	[g_sq_flags_ptr],rax
	mov	eax,[g_uparams+UP_CQ_HEAD]
	add	rax,r12
	mov	[g_cq_head_ptr],rax
	mov	eax,[g_uparams+UP_CQ_TAIL]
	add	rax,r12
	mov	[g_cq_tail_ptr],rax
	mov	eax,[g_uparams+UP_CQ_MASK]
	mov	eax,[r12+rax]
	mov	[g_cq_mask],eax
	mov	eax,[g_uparams+UP_CQ_CQES]
	add	rax,r12
	mov	[g_cqes],rax

	xor	edi,edi
	mov	esi,[g_sq_entries]
	shl	esi,6
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_SHARED or MAP_POPULATE
	mov	r8d,ebx
	mov	r9d,IORING_OFF_SQES
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4095
	jae	.done
	mov	[g_sqes],rax

	; Register the ring fd itself, so io_uring_enter skips the fd table
	; lookup on every call. Optional: fall back to the plain fd.
	mov	[g_enter_fd],ebx
	mov	dword [g_enter_flags],IORING_ENTER_GETEVENTS
	sub	rsp,16
	mov	dword [rsp],-1			; offset: any free slot
	mov	dword [rsp+4],0
	mov	[rsp+8],rbx			; data: the ring fd
	mov	edi,ebx
	mov	esi,IORING_REGISTER_RING_FDS
	mov	rdx,rsp
	mov	r10d,1
	mov	eax,SYS_io_uring_register
	syscall
	mov	ecx,[rsp]
	add	rsp,16
	cmp	eax,1
	jne	.registered
	mov	[g_enter_fd],ecx
	mov	dword [g_enter_flags],IORING_ENTER_GETEVENTS or IORING_ENTER_REGISTERED_RING
.registered:
	xor	eax,eax
.done:
	pop	r13
	pop	r12
	pop	rbx
	ret

; Direct descriptors: a sparse table of 3 * sessions. Accepts allocate
; from the first third (the kernel picks a free slot); upstream sockets
; take slots from the rest through upslot_alloc, so an idle upstream
; connection can outlive its session in a pool. Sockets never enter
; the process fd table, which saves the fd lookup and reference counting
; on every operation. eax = 0 or -errno.
ring_register_files:
	sub	rsp,40
	mov	dword [g_zc_room],ZC_PIPES * 2
.again:
	mov	eax,[g_sessions]		; upstreams: twice the clients when there
	add	eax,eax				; are pools to connect to, else a few
	cmp	dword [g_plan_pools],0		; (the table is kernel memory: 8 bytes
	jne	@f				; an entry)
	mov	eax,UPSLOT_FEW
@@:
	mov	[g_us_cap],eax
	add	eax,[g_sessions]		; clients, then the upstreams,
	add	eax,[g_zc_room]			; then the pipes of zero copy (zc.inc)
	mov	[rsp],eax				; nr
	mov	dword [rsp+4],IORING_RSRC_REGISTER_SPARSE
	xor	eax,eax
	mov	[rsp+8],rax				; resv2
	mov	[rsp+16],rax				; data
	mov	[rsp+24],rax				; tags
	mov	edi,[g_ring_fd]
	mov	esi,IORING_REGISTER_FILES2
	mov	rdx,rsp
	mov	r10d,32
	mov	eax,SYS_io_uring_register
	syscall
	test	eax,eax
	jns	@f
	cmp	dword [g_zc_room],0		; (past the descriptor limit: no pipes,
	je	.done				; bodies are copied)
	mov	dword [g_zc_room],0
	jmp	.again
@@:
	; struct io_uring_file_index_range { off, len, resv }
	mov	dword [rsp],0
	mov	eax,[g_sessions]
	mov	[rsp+4],eax
	mov	qword [rsp+8],0
	mov	edi,[g_ring_fd]
	mov	esi,IORING_REGISTER_FILE_ALLOC_RANGE
	mov	rdx,rsp
	xor	r10d,r10d
	mov	eax,SYS_io_uring_register
	syscall
.done:
	add	rsp,40
	ret

; Seccomp does not see io_uring operations, so the ring gets its own
; allowlist: only the opcodes and SQE flags okena uses, and no
; io_uring_register operation at all once it is enabled. eax = 0 or -errno.
rodata
	align 8
	ring_restrictions:
	irp op, IORING_OP_NOP, IORING_OP_TIMEOUT, IORING_OP_ACCEPT, IORING_OP_ASYNC_CANCEL, \
		IORING_OP_LINK_TIMEOUT, IORING_OP_CONNECT, IORING_OP_CLOSE, IORING_OP_READ, \
		IORING_OP_SEND, IORING_OP_RECV, IORING_OP_SHUTDOWN, IORING_OP_SOCKET, \
		IORING_OP_URING_CMD, IORING_OP_POLL_ADD, IORING_OP_RECVMSG, IORING_OP_SPLICE, \
		IORING_OP_SENDMSG, IORING_OP_FILES_UPDATE
		dw IORING_RESTRICTION_SQE_OP
		db op, 0
		dd 0, 0, 0
	end irp
	dw IORING_RESTRICTION_SQE_FLAGS_ALLOWED
	db IOSQE_FIXED_FILE or IOSQE_IO_LINK or IOSQE_IO_HARDLINK or IOSQE_BUFFER_SELECT or IOSQE_CQE_SKIP_SUCCESS, 0
	dd 0, 0, 0
	; last, so that a kernel that does not know them can be given the rest:
	; without FIXED_FD_INSTALL (6.8) zero copy splices, without BIND (6.11)
	; a pool's `source` is not used
	dw IORING_RESTRICTION_SQE_OP
	db IORING_OP_FIXED_FD_INSTALL, 0
	dd 0, 0, 0
	dw IORING_RESTRICTION_SQE_OP
	db IORING_OP_BIND, 0
	dd 0, 0, 0
	RING_RESTRICTIONS_COUNT = ($ - ring_restrictions) / 16
end rodata

bss
	g_uring_bind	dd ?		; the ring takes IORING_OP_BIND
end bss

ring_lockdown:
	mov	dword [g_zc_inst],1
	mov	dword [g_uring_bind],1
	mov	edi,[g_ring_fd]
	mov	esi,IORING_REGISTER_RESTRICTIONS
	lea	rdx,[ring_restrictions]
	mov	r10d,RING_RESTRICTIONS_COUNT
	mov	eax,SYS_io_uring_register
	syscall
	cmp	eax,-EINVAL
	jne	@f
	mov	dword [g_uring_bind],0		; (an operation it does not know)
	mov	edi,[g_ring_fd]
	mov	esi,IORING_REGISTER_RESTRICTIONS
	lea	rdx,[ring_restrictions]
	mov	r10d,RING_RESTRICTIONS_COUNT - 1
	mov	eax,SYS_io_uring_register
	syscall
	cmp	eax,-EINVAL
	jne	@f
	mov	dword [g_zc_inst],0
	mov	edi,[g_ring_fd]
	mov	esi,IORING_REGISTER_RESTRICTIONS
	lea	rdx,[ring_restrictions]
	mov	r10d,RING_RESTRICTIONS_COUNT - 2
	mov	eax,SYS_io_uring_register
	syscall
@@:
	test	eax,eax
	js	.done
	mov	edi,[g_ring_fd]
	mov	esi,IORING_REGISTER_ENABLE_RINGS
	xor	edx,edx
	xor	r10d,r10d
	mov	eax,SYS_io_uring_register
	syscall
.done:
	ret

; rax = zeroed SQE. Flushes the queue when it is full, or when the sends
; queued since the last submit add up to RING_SEND_FLUSH bytes: a batch of
; completions writes the answers of many connections (static-h2: tens of KiB
; of ciphertext each), and held until the batch's end they had left the
; cache before the kernel copied them (io_uring 260k vs epoll 430k static-h2,
; epoll writing each at once). The SQEs before this one are whole here.
RING_SEND_FLUSH	:= 128 * 1024
ring_get_sqe:
	cmp	qword [g_sq_sbytes],RING_SEND_FLUSH
	jb	@f
	irp r, rsi,rdi,r8,r9,r10,r11		; (its usual path keeps all but rax,
		push	r			; rcx, rdx: callers count on it)
	end irp
	call	ring_flush
	irp r, r11,r10,r9,r8,rdi,rsi
		pop	r
	end irp
@@:
	mov	eax,[g_sq_tail]
	mov	rdx,[g_sq_head_ptr]
	mov	ecx,eax
	sub	ecx,[rdx]
	cmp	ecx,[g_sq_entries]
	jae	.full
.take:
	mov	ecx,eax
	and	ecx,[g_sq_mask]
	shl	rcx,6
	add	rcx,[g_sqes]
	inc	eax
	mov	[g_sq_tail],eax
	vpxor	xmm0,xmm0,xmm0
	vmovdqu	[rcx],xmm0
	vmovdqu	[rcx+16],xmm0
	vmovdqu	[rcx+32],xmm0
	vmovdqu	[rcx+48],xmm0
	mov	rax,rcx
	ret
.full:
	call	ring_flush
	mov	eax,[g_sq_tail]
	mov	rdx,[g_sq_head_ptr]
	mov	ecx,eax
	sub	ecx,[rdx]
	cmp	ecx,[g_sq_entries]
	jb	.take
	; The kernel refused new work: crash this worker and let the supervisor
	; start a clean one instead of spinning.
	call	log_begin
	log_lit 'submission queue stuck'
	call	log_end
	mov	edi,EXIT_FAILURE
	jmp	exit_process

; Submit pending SQEs without waiting.
ring_flush:
	mov	qword [g_sq_sbytes],0
	xor	edi,edi
	jmp	ring_enter

; Submit pending SQEs and wait for at least edi completions, but not past the
; next tick (g_tick_due, worker.inc): the wait ends there (-ETIME), and the loop
; runs the tick.
ring_enter_tick:
	test	edi,edi
	jz	ring_enter
	mov	rcx,[g_tick_due]
	test	rcx,rcx
	jz	ring_enter
	cmp	dword [g_acc_resting],0		; accepts resting: awake again at their
	je	@f				; next look (acc_resume), not asleep
	cmp	rcx,[g_acc_rchk]		; while the others may not take any
	jbe	@f
	mov	rcx,[g_acc_rchk]
@@:
	cmp	dword [g_qc_count],0		; QUIC connections: their 10 ms clock
	je	@f				; (qs_tick_due)
	cmp	qword [g_qt_len],0
	je	@f
	cmp	rcx,[g_qt_due]
	jbe	@f
	mov	rcx,[g_qt_due]
@@:
	rdtsc
	shl	rdx,32
	or	rax,rdx
	sub	rcx,rax
	jbe	.due
	mov	rax,rcx
	tsc_us					; µs to the tick
	inc	rax				; (never early)
	mov	rcx,[g_ph_due]			; a phase clock of a fraction of a second,
	mov	rdx,[g_pc_due]			; or limit_rate's wheel: the earlier
	test	rcx,rcx
	jz	@f
	test	rdx,rdx
	jz	.one
	cmp	rdx,rcx
	jae	.one
@@:
	mov	rcx,rdx
.one:
	test	rcx,rcx
	je	.wait
	push	rcx
	push	rax
	call	ep_clock
	pop	rax
	pop	rcx
	sub	rcx,[g_now_ms]
	jg	@f
	mov	eax,1				; due: a turn at once
	jmp	.wait
@@:
	imul	rcx,rcx,1000
	cmp	rcx,rax
	cmovb	rax,rcx
.wait:
	; rax = µs at most asleep. A timer in the ring wakes us, armed only when
	; none is armed that comes as soon: a wait with its own timeout set up
	; and took down a kernel timer every sleep, a request each at a low rate
	; (most of them for the one-second tick, the same deadline each time)
	mov	r8,rax
	rdtsc
	shl	rdx,32
	or	rax,rdx
	mov	rcx,r8
	imul	rcx,[g_tsc_per_us]
	add	rcx,rax				; the deadline (TSC)
	mov	rdx,[g_wt_armed]
	test	rdx,rdx
	jz	.arm
	cmp	rdx,rcx
	jbe	.asleep				; (one as soon or sooner: it wakes us)
.arm:
	mov	[g_wt_armed],rcx
	imul	rax,r8,1000
	xor	edx,edx
	mov	ecx,1000000000
	div	rcx
	mov	[g_wait_ts],rax
	mov	[g_wait_ts+8],rdx
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_TIMEOUT
	lea	rcx,[g_wait_ts]
	mov	[rax+SQE_ADDR],rcx
	mov	dword [rax+SQE_LEN],1
	mov	dword [rax+SQE_OP_FLAGS],0
	mov	rcx,OP_WAKE shl 56 or 0xFFFFFFFF
	mov	[rax+SQE_USER_DATA],rcx
.asleep:
	mov	edi,1
	jmp	ring_enter
.due:
	xor	edi,edi				; due already: no wait

; Submit pending SQEs and wait for at least edi completions.
; A busy poll's turn: into the kernel only when something waits there - SQEs
; to submit, completions it holds for us (DEFER_TASKRUN: IORING_SQ_TASKRUN,
; TASKRUN_FLAG), a full CQ - not once a turn for nothing (each a system call:
; most of a TLS handshake's kernel time when polling).
ring_poke:
	mov	eax,[g_sq_tail]
	cmp	eax,[g_sq_flushed]
	jne	.enter
	mov	rax,[g_sq_flags_ptr]
	test	dword [rax],IORING_SQ_TASKRUN or IORING_SQ_CQ_OVERFLOW
	jnz	.enter
	ret
.enter:
	xor	edi,edi
ring_enter:
	mov	r10d,[g_enter_flags]
	xor	r8d,r8d
	xor	r9d,r9d
; r8 = io_uring_getevents_arg or 0, r9 = its size, r10d = the flags
ring_enter_arg:
	mov	eax,[g_sq_tail]
	mov	rdx,[g_sq_tail_ptr]
	mov	[rdx],eax			; x86 stores are ordered: SQE contents first
	mov	esi,eax
	sub	esi,[g_sq_flushed]
	inc	dword [g_sq_gen]		; (h2_append: what is queued may go now)
	mov	edx,edi
	mov	edi,[g_enter_fd]
	mov	eax,SYS_io_uring_enter
	syscall
	test	eax,eax
	js	.done				; EINTR, EBUSY, ...: the caller just retries
	add	[g_sq_flushed],eax
.done:
	ret

; Completion dispatch. user_data = op << 56 | generation << 32 | index.
; Every handler receives:
;   ebx = index, r12d = generation, r14 = res (sign extended),
;   r15d = cqe flags. Handlers may clobber rbx, r12-r15 but keep rbp.
OP_ACCEPT	:= 0
OP_TIMER	:= 1
OP_SIGNAL	:= 2
OP_IGNORE	:= 3
OP_S_SOCKET	:= 4		; session ops from here on
OP_S_CONNECT	:= 5
OP_S_LTIMEOUT	:= 6
OP_S_RECV_C	:= 7		; from the client
OP_S_RECV_U	:= 8		; from the upstream
OP_S_SEND_C	:= 9		; to the client
OP_S_SEND_U	:= 10		; to the upstream
OP_S_SHUT	:= 11
OP_S_CLOSE	:= 12
OP_S_CANCEL	:= 13
OP_S_OPT	:= 14
OP_ACCEPT_A	:= 15		; single-shot accept with the client's address
OP_S_SEND_PP	:= 16		; PROXY protocol header
OP_H_RECV_C	:= 17		; http
OP_H_RECV_U	:= 18
OP_H_SEND_C	:= 19
OP_H_SEND_U	:= 20
OP_POOL_WATCH	:= 21		; an idle pooled connection changed
OP_H_KTLS	:= 22		; https: the keys are in the kernel
OP_H_ULP	:= 23		; https: the TLS ULP on the socket (its errno kept)
OP_S_SEND_PFX	:= 24		; tls passthrough: the ClientHello, upstream
OP_H_UKTLS	:= 25		; upstream TLS: the keys are in the kernel
OP_H_UDRAIN	:= 26		; upstream TLS: drain a kTLS control record (a ticket)
OP_H_KTLS12	:= 27		; TLS 1.2 server: the keys are in the kernel
OP_H2_RECV	:= 28		; HTTP/2: frames (or records) from the client
OP_H2_SEND	:= 29		; HTTP/2: frames (or records) to the client
OP_H2_DRAIN	:= 30		; HTTP/2 upstream: a kTLS control record taken
OP_H2T_SEND	:= 31		; WebSocket over an HTTP/2 stream: bytes to the backend
OP_QPOLL	:= 32		; QUIC: a UDP socket is readable (the low bits: its slot)
OP_QTIMER	:= 33		; QUIC: the 10 ms clock
OP_QPACE	:= 34		; QUIC: pacing lets data go before the next tick
OP_FDELAY	:= 35		; fault delay=: a held request's time has come
OP_UPOLL	:= 36		; udp: its epoll is readable
OP_ZC_IN	:= 37		; zero copy (zc.inc): file -> pipe
OP_ZC_OUT	:= 38		; pipe -> client
OP_ZC_DRAIN	:= 39		; a pipe given back with bytes in it
OP_ZC_FD	:= 40		; zero copy: a descriptor of the client's own, made
OP_ZC_POLL	:= 41		; and room on its socket
OP_B_FD_C	:= 42		; bulk.inc: the client's normal descriptor
OP_B_FD_U	:= 43		; the upstream's
OP_B_RD_c	:= 44		; the client is readable
OP_B_RD_u	:= 45
OP_B_WR_c	:= 46		; room to the upstream (client to upstream)
OP_B_WR_u	:= 47		; room to the client
OP_H_PEEK	:= 49		; http: a pooled connection looked at before reuse
OP_UD_SEND	:= 50		; udp: a datagram to a backend failed (udp.inc)
OP_UD_RECV	:= 51		; udp: a backend's answer came into a slot
OP_H_POLL	:= 52		; http: a client between reads has bytes (read as epoll does)
OP_MPOLL	:= 53		; masque: its epoll is readable
OP_H_RECV_B	:= 55		; http: a client's read into a provided buffer (engine.inc)
OP_WAKE		:= 56		; the loop's wake timer (ring_enter_tick)
OP_H_RECV_M	:= 57		; http: a client's multishot read (mshot.inc)
OP_S_FIXREG	:= 58		; a client's socket into the direct table too (tcp.inc's cfix_reg)
OP_COUNT	:= 59			; (OP_ADDON = 48: addon/worker.inc; OP_MIG = 54: migrate.inc)

rodata
	align 8
	dispatch_tbl	dq on_accept, on_timer, on_signal, on_ignore
			dq on_s_socket, on_s_connect, on_s_done, on_s_recv_c, on_s_recv_u
			dq on_s_send_c, on_s_send_u, on_s_done, on_s_done, on_s_done, on_s_done
			dq on_accept_a, on_s_send_pp
			dq on_h_recv_c, on_h_recv_u, on_h_send_c, on_h_send_u
			dq on_pool_watch, on_h_ktls, on_h_ulp, on_s_send_pfx
			dq on_h_uktls, on_h_udrain, on_h_ktls12
			dq on_h2_recv, on_h2_send, on_h2_drain, on_h2t_send
			dq on_qpoll, on_qtimer, on_qpace, on_fdelay, on_upoll
			dq on_zc_in, on_zc_out, on_zc_drain
			dq on_zc_fd, on_zc_poll
			dq on_b_fd_c, on_b_fd_u, on_b_rd_c, on_b_rd_u, on_b_wr_c, on_b_wr_u
			dq on_addon, on_h_peek, on_ud_send, on_ud_recv, on_h_poll, on_mpoll, on_mig, on_h_recv_b, on_wake, on_h_recv_m
			dq on_s_fixreg
end rodata

; the wake timer came (or went: a ring torn down)
on_wake:
	mov	qword [g_wt_armed],0
	ret

ring_reap:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	mov	ebp,REAP_BUDGET
	mov	rax,[g_cq_head_ptr]		; this batch's size (h_send_sock: a
	mov	ecx,[rax]			; light one writes even short answers
	mov	rdx,[g_cq_tail_ptr]		; at once, nothing to batch them with)
	mov	eax,[rdx]
	sub	eax,ecx
	mov	[g_cq_batch],eax
.next:
	mov	rax,[g_cq_head_ptr]
	mov	ecx,[rax]
	mov	rdx,[g_cq_tail_ptr]
	cmp	ecx,[rdx]
	je	.drained
.have:
	mov	edx,ecx
	and	edx,[g_cq_mask]
	shl	edx,4
	add	rdx,[g_cqes]
	mov	rbx,[rdx+CQE_USER_DATA]
	movsxd	r14,dword [rdx+CQE_RES]
	mov	r15d,[rdx+CQE_FLAGS]
	inc	ecx
	mov	[rax],ecx			; release the CQE before handling it
	; the next completion's session (its state, its HTTP state) on its way
	; to the cache while this one runs (as tcp_epoll.inc does per event)
	mov	rdx,[g_cq_tail_ptr]
	cmp	ecx,[rdx]
	je	@f
	mov	edx,ecx
	and	edx,[g_cq_mask]
	shl	edx,4
	add	rdx,[g_cqes]
	push	rdx				; the bytes of the third one after it,
	mov	rdx,[g_cq_tail_ptr]		; when they came in a small provided
	mov	edx,[rdx]			; buffer (at its start): their line on its
	sub	edx,ecx				; way well before they are read
	cmp	edx,3
	pop	rdx
	jbe	.data_pf
	add	ecx,2
	and	ecx,[g_cq_mask]
	shl	ecx,4
	add	rcx,[g_cqes]
	mov	ecx,[rcx+CQE_FLAGS]
	test	ecx,IORING_CQE_F_BUFFER
	jz	.data_pf
	shr	ecx,IORING_CQE_BUFFER_SHIFT
	cmp	ecx,BUF_MAX
	jae	.data_pf
	shl	rcx,BUF_SHIFT
	add	rcx,[g_buf_base]
	prefetcht0 [rcx]
.data_pf:
	mov	rdx,[rdx+CQE_USER_DATA]
	mov	rax,rdx
	shr	rax,56
	cmp	eax,OP_S_SOCKET
	jb	@f
	cmp	eax,OP_COUNT
	jae	@f
	mov	eax,edx
	cmp	eax,[g_sessions]
	jae	@f
	mov	rdx,rax
	shl	rdx,S_SHIFT
	add	rdx,[g_sess_base]
	prefetcht0 [rdx]
	prefetcht0 [rdx+64]
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	prefetcht0 [rax]
	prefetcht0 [rax+64]
	prefetcht0 [rax+128]			; (H_READY, H_LT0)
	prefetcht0 [rax+320]			; (H_BUF)
	prefetcht0 [rax+384]			; (H_UTLS, H_TXP)
@@:
	mov	rax,rbx
	shr	rax,56
	mov	r12,rbx
	shr	r12,32
	and	r12d,0xFFFFFF
	mov	ebx,ebx
	cmp	eax,OP_COUNT
	jae	.next
	inc	dword [g_reaped]
	; a session's op done: out of its bits (g_sops), unless more completions
	; are to come (multishot) or the slot is another session's by now
	cmp	eax,OP_S_SOCKET
	jb	.dispatch
	test	r15d,IORING_CQE_F_MORE
	jnz	.dispatch
	cmp	ebx,[g_sessions]
	jae	.dispatch
	mov	rcx,rbx
	shl	rcx,S_SHIFT
	add	rcx,[g_sess_base]
	mov	edx,[rcx+S_GEN]
	and	edx,0xFFFFFF
	cmp	edx,r12d
	jne	.dispatch
	btr	qword [g_sops+rbx*8],rax
.dispatch:
	call	qword [dispatch_tbl+rax*8]
	cmp	dword [g_hready_head],NIL	; what it delivered (an HTTP/2 stream's
	je	@f				; request, its answer), taken now while
	push	rbp				; its bytes are in the cache: after the
	call	ep_http_ready			; whole batch the others' had put them
	pop	rbp				; out (as tcp_epoll.inc does per event)
@@:
	dec	ebp
	jnz	.next
	jmp	.done
	; The queue is empty but the kernel holds more of our completions:
	; with DEFER_TASKRUN an enter runs at most IO_LOCAL_TW_DEFAULT_MAX (20)
	; of them, the rest wait for the next enter. A worker holding requests
	; (async: a thousand connections each answered 10 ms on) answers a
	; hundred of them a turn and read only twenty: the reads fell behind,
	; the requests came in clumps, and the worker slept between clumps with
	; its answers late (8 workers, 8000 connections: 537K a second against
	; epoll's 744K, on 4.8 CPUs of 8). So in again while the budget lasts.
	; Not without held requests: a short turn's next wait takes the rest
	; soon enough, and baseline lost 2% to the extra enters.
.drained:
	cmp	dword [g_fd_n],0
	je	.done
	mov	rax,[g_sq_flags_ptr]
	test	dword [rax],IORING_SQ_TASKRUN
	jz	.done
	xor	edi,edi
	call	ring_enter
	mov	rax,[g_cq_head_ptr]
	mov	ecx,[rax]
	mov	rdx,[g_cq_tail_ptr]
	mov	eax,[rdx]
	sub	eax,ecx
	jz	.done
	add	[g_cq_batch],eax
	mov	rax,[g_cq_head_ptr]
	jmp	.have
	; A long batch ends here, the rest left in the queue: the loop's own work
	; (the tick, HTTP/2 and QUIC sends, hellos waiting for the budget) comes
	; between batches, and its next wait returns at once for what is left.
	; Flushing and reaping on instead never ended under steady load (each
	; flush ran more completions): 0.3-1.2 s without a tick at 2000
	; connections.
.done:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret

on_ignore:
	ret

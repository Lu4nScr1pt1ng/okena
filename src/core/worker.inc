; Worker process: one per CPU, shared-nothing, single-threaded event loop.

bss
	g_sigfd		dd ?
end bss
hot
	align 4
	g_tick		dd ?
end hot
bss
end bss
hot
	align 4
	g_draining	dd ?		; 0 serving, 1 drain delay, 2 draining
end hot
bss
	align 8
	g_drain_until	dq ?		; ms (g_now_ms) that end the current phase: the
				; whole time asked for, never less (a tick may be a second late)
	g_sig_buf:	rb SIGINFO_SIZE
	align 8
end bss
hot
	align 8
	g_tsc_per_us	dq ?
end hot
bss
end bss
hot
	align 8
	g_tsc_us_mul	dq ?		; 2^40 / g_tsc_per_us (tsc_us)
end hot
bss
	g_tsc_ns_mul	dq ?		; 1000 * 2^40 / g_tsc_per_us (tsc_ns)
	g_spin_ticks	dq ?		; `busy_poll` set: how long, in TSC ticks
	g_spin_until	dq ?
	g_spin_n	dd ?		; polling turns (every 64th: the clocks, the bells)
	g_bp_auto	dd ?		; `busy_poll` not set: polls when events come close
	g_bp_max	dq ?		; BP_AUTO_US in ticks
	g_bp_gap	dq ?		; the recent gap between events (moving average)
	g_bp_t0		dq ?		; when this wait began
	g_sat_win	dq ?		; saturated: a millisecond in TSC ticks
	g_sat_t0	dq ?		; this window's start (TSC)
	g_sat_cpu0	dq ?		; its CPU time then (ns)
	g_sat_spin	dq ?		; TSC ticks polled in it
	g_sat_s0	dq ?		; this poll's start, 0 none
	g_sat_on	dd ?		; 1: polls (busy 90% or more in the last window)
	g_reaped_mark	dd ?
	g_tick_due	dq ?		; TSC of the next tick (0: the ring's timer drives it)
	g_tick_len	dq ?		; a second, in TSC ticks
end bss

rodata
	align 8
	ts_tick		dq 1, 0			; __kernel_timespec: one second
	ts_calibrate	dq 0, 10000000		; 10 ms
	worker_name	db 'okena-worker',0
end rodata

; edi = worker index. Never returns.
worker_main:
	mov	[g_worker_id],edi
	mov	dword [g_is_worker],1
	mov	ebx,edi
	; Die with the supervisor, and never outlive one we lost the race with.
	mov	edi,PR_SET_PDEATHSIG
	mov	esi,SIGKILL
	mov	eax,SYS_prctl
	syscall
	mov	eax,SYS_getppid
	syscall
	cmp	eax,[g_sup_pid]
	je	@f
	mov	edi,EXIT_OK
	jmp	exit_process
@@:
	mov	edi,PR_SET_NAME
	lea	rsi,[worker_name]
	mov	eax,SYS_prctl
	syscall
	mov	edi,ebx
	call	pin_to_cpu
	call	census_init
	chk call chk_init
	; sockets a reload is about to close are not ours to keep open
	xor	ebx,ebx
@@:
	cmp	ebx,[g_close_count]
	jae	@f
	mov	edi,[g_close_fd+rbx*4]
	mov	eax,SYS_close
	syscall
	inc	ebx
	jmp	@b
@@:

	; SIGTERM/SIGINT stay blocked (inherited) and arrive through a signalfd
	; read on the ring. It is a blocking fd on purpose: io_uring then waits
	; for it with an internal poll instead of failing with EAGAIN.
	mov	qword [g_sigmask],(1 shl (SIGTERM-1)) or (1 shl (SIGINT-1)) or (1 shl (SIGUSR1-1))
	mov	edi,-1
	lea	rsi,[g_sigmask]
	mov	edx,8
	mov	r10d,SFD_CLOEXEC
	mov	eax,SYS_signalfd4
	syscall
	test	eax,eax
	js	.no_signalfd
	mov	[g_sigfd],eax

	call	sessions_init
	test	eax,eax
	js	.no_memory
	call	addon_worker_init
	call	qz_worker_init			; a crash notes the request it was on
	call	cache_init
	call	files_init
	call	zip_init
	call	certcomp_init			; (certcomp.inc: before seccomp, which allows no mmap)
	call	groups_refresh
	call	hs_init
	cmp	dword [g_plan_engine],2
	je	ep_main
	; io_uring, with epoll as the fallback unless io_engine says io_uring
	lea	r12,[str_why_setup]
	call	ring_init
	test	eax,eax
	js	.no_uring
	lea	r12,[str_why_files]
	call	ring_register_files
	test	eax,eax
	js	.no_uring
	call	zc_init				; (none made: bodies are copied)
	lea	r12,[str_why_pbuf]
	call	pbuf_register
	test	eax,eax
	js	.no_uring
	lea	r12,[str_why_lockdown]
	call	ring_lockdown
	test	eax,eax
	js	.no_uring
	call	bulk_pipes_init			; (after the lockdown, which says whether the
						; ring makes normal descriptors; before seccomp)
	call	arm_accepts
	call	mig_worker_init			; connections from the other workers (migrate.inc)
	call	acme_flags			; (acme.inc: whether a request looks at all)
	call	hms_plan			; listeners read multishot (mshot.inc)
	call	tick_clock_init
	call	arm_signal
	call	addon_arm
	call	qs_worker_init			; http3: the UDP sockets
	call	udp_worker_init
	call	mq_worker_init
	call	hash_tables_init
	call	sv_live_worker
	mov	rax,[g_plan_busy_poll]
	cmp	rax,-1
	je	.confine			; `busy_poll 0`
	mov	edx,2
	cmp	rax,BP_SATURATED
	je	.bp_auto
	test	rax,rax
	jnz	.bp_fixed
	mov	edx,1				; not set: auto
.bp_auto:
	mov	rax,[g_tsc_per_us]
	test	rax,rax
	jz	.confine
	imul	rax,rax,BP_AUTO_US
	mov	[g_bp_max],rax
	shl	rax,2
	mov	[g_bp_gap],rax			; (until gaps are seen: none to poll for)
	mov	[g_bp_auto],edx
	shr	rax,2
	imul	rax,rax,1000 / BP_AUTO_US	; (a millisecond)
	mov	[g_sat_win],rax
	jmp	.confine
.bp_fixed:
	push	rax
	call	tsc_calibrate
	pop	rax
	imul	rax,[g_tsc_per_us]
	mov	[g_spin_ticks],rax
.confine:
	; set up: from here on only what serving needs, as `user`
	call	priv_drop
	call	worker_ready			; (its accepts go in with the first wait)
	cmp	dword [g_ud_on],0
	jne	.with_udp
	cmp	dword [g_plan_mq],0		; (`tunnel udp`: sockets of its own too)
	jne	.with_udp
	cmp	dword [g_plan_files],0
	jne	.with_files
	seccomp_for filter_worker_uring
	jmp	.confined
.with_udp:
	seccomp_for filter_worker_uring_u
	jmp	.confined
.with_files:
	seccomp_for filter_worker_uring_f
.confined:

	; With busy_poll set, keep polling the ring for that long after the
	; last completion instead of sleeping: a sleep and a wakeup per
	; message cost more than the message. When the window passes, block.
.loop:
	call	tick_due
	call	acc_resume			; accepts left to the others, back
	cmp	dword [g_draining],2
	jne	.poll
	cmp	dword [g_active],0
	jne	.poll
	cmp	dword [g_acc_live],0		; accepts not cancelled yet may still
	je	.drained			; bring a connection: it is served
.poll:
	mov	rcx,[g_spin_ticks]
	test	rcx,rcx
	jnz	.spin_for
	cmp	dword [g_bp_auto],0
	je	.block
	cmp	dword [g_bp_auto],2
	je	.saturated
	; auto: events have come within BP_AUTO_US of each other of late
	; (a backend's answer, a client's next request): poll twice that long
	; rather than sleep and be woken, which costs more than the wait. Gaps
	; past it: sleep as always, and polling costs nothing.
	rdtsc
	shl	rdx,32
	or	rax,rdx
	mov	[g_bp_t0],rax
	cmp	dword [g_pinned],0		; only on a core of its own: polling on a
	je	.block				; shared one takes it from the others
	mov	rcx,[g_bp_gap]
	cmp	rcx,[g_bp_max]
	jae	.block
	add	rcx,rcx
	cmp	rcx,[g_bp_max]
	jbe	.spin_for
	mov	rcx,[g_bp_max]
	jmp	.spin_for
	; saturated: a worker busy 90% of its time or more of late (its CPU
	; time a millisecond, the kernel's work for it included, what it
	; polled left out) polls up to BP_AUTO_US instead of sleeping: the
	; moments its clients' next bytes are on their way cost no sleep and
	; no wakeup (a closed loop's throughput: the CPU a sleep leaves idle).
	; One with time to spare sleeps as always (a fixed rate: its CPU a
	; request stays). The wait's own time cannot tell (the kernel runs its
	; receives in it).
.saturated:
	cmp	dword [g_pinned],0		; (as auto: on a core of its own only)
	je	.block
	rdtsc
	shl	rdx,32
	or	rax,rdx
	mov	rcx,rax
	sub	rcx,[g_sat_t0]
	cmp	rcx,[g_sat_win]
	jb	@f
	call	sat_measure
@@:
	cmp	dword [g_sat_on],0
	je	.block
	mov	[g_sat_s0],rax			; (what it polls: not work)
	mov	rcx,[g_bp_max]
.spin_for:
	rdtsc
	shl	rdx,32
	or	rax,rdx
	add	rax,rcx
	mov	[g_spin_until],rax
.spin:
	; an idle turn costs a look: nothing waiting in the kernel or the
	; completion queue, nothing the turn before left queued, and not one
	; of the 64th turns (clocks, addons' bells): straight to the pause.
	; Running the whole turn each time (the clocks, the flushes, the QUIC
	; queues) was most of what a polling worker spent.
	inc	dword [g_spin_n]
	test	dword [g_spin_n],63
	jz	.spin_work
	mov	eax,[g_sq_tail]
	cmp	eax,[g_sq_flushed]
	jne	.spin_work
	mov	rax,[g_sq_flags_ptr]
	test	dword [rax],IORING_SQ_TASKRUN or IORING_SQ_CQ_OVERFLOW
	jnz	.spin_work
	mov	rax,[g_cq_head_ptr]
	mov	ecx,[rax]
	mov	rax,[g_cq_tail_ptr]
	cmp	ecx,[rax]
	jne	.spin_work
	cmp	dword [g_hready_head],NIL
	jne	.spin_work
	mov	eax,[g_hs_count]
	or	eax,[g_h2fl_n]
	or	eax,[g_qs_pend]
	or	eax,[g_ud_pend]
	or	eax,[g_bk_pn]
	jnz	.spin_work
	jmp	.spin_idle
.spin_work:
	call	sat_polled			; (the work it found: work)
	mov	eax,[g_reaped]
	mov	[g_reaped_mark],eax
	call	addon_bells
	call	ring_poke			; (only when something waits in the kernel)
	call	ep_clock			; (g_now_ms: the phase clocks)
	call	ph_fine
	call	pace_run			; (limit_rate)
	call	ring_reap
	call	qs_tick_due			; QUIC: timers, when due (where the
						; ring's timer ran them)
	call	ep_http_ready			; user-space TLS deliveries
	call	addon_flush			; addons' answers
	call	fault_flush			; requests held by fault delay=
	call	h2_flush			; HTTP/2: one send a connection an iteration
	call	qs_flush			; QUIC: the answers first,
	call	qs_resume			; then the datagrams that came
	call	ep_http_ready			; (their answers: with the ACK)
	call	udp_resume
	call	bulk_resume			; bulk directions whose turn ran out
	call	qs_flush			; QUIC: what connections send
	call	hs_drain			; hellos that waited for the budget
	call	mg_turn				; (memguard.inc: just tight)
	mov	eax,[g_reaped]
	cmp	eax,[g_reaped_mark]
	jne	.spin_hit			; progress: restart the window
	call	tick_due
	cmp	dword [g_bp_auto],2
	jne	.spin_idle
	rdtsc					; (polling on)
	shl	rdx,32
	or	rax,rdx
	mov	[g_sat_s0],rax
.spin_idle:
	; MONITORX/MWAITX: the poll waits on the line of the ring's flags,
	; where the kernel sets IORING_SQ_TASKRUN when completions come for
	; it (DEFER_TASKRUN), until it is written or the window ends: no
	; spinning on a core a sibling thread shares, and on at once
	cmp	byte [g_mwx],0
	je	.spin_pause
	cmp	qword [g_ad_side],0		; (addons: their rings looked at often)
	jne	.spin_pause
	mov	rax,[g_sq_flags_ptr]
	xor	ecx,ecx
	xor	edx,edx
	db	0x0F,0x01,0xFA			; monitorx rax
	test	dword [rax],IORING_SQ_TASKRUN or IORING_SQ_CQ_OVERFLOW
	jnz	.spin				; (it came before the wait)
	rdtsc
	shl	rdx,32
	or	rax,rdx
	mov	rcx,[g_spin_until]
	sub	rcx,rax
	jbe	.block
	push	rbx
	mov	ebx,ecx				; (at most the window: 32 bits)
	xor	eax,eax				; C0
	mov	ecx,2				; the timer in ebx (TSC ticks)
	db	0x0F,0x01,0xFB			; mwaitx
	pop	rbx
	jmp	.spin
.spin_pause:
	pause
	rdtsc
	shl	rdx,32
	or	rax,rdx
	cmp	rax,[g_spin_until]
	jb	.spin
.block:
	call	sat_polled
	xor	edi,edi				; hellos waiting: do not sleep
	cmp	dword [g_hs_count],0
	jne	@f
	cmp	dword [g_hready_head],NIL	; nor deliveries made after this
	jne	@f				; iteration's
	cmp	dword [g_h2fl_n],0
	jne	@f
	cmp	dword [g_qs_pend],0		; nor datagrams left to read
	jne	@f
	cmp	dword [g_ud_pend],0
	jne	@f
	cmp	dword [g_bk_pn],0
	jne	@f
	mov	edi,1
@@:
	cmp	dword [g_bp_auto],1
	jne	@f
	cmp	qword [g_bp_t0],0
	jne	@f
	rdtsc					; (no poll this turn: the wait starts here)
	shl	rdx,32
	or	rax,rdx
	mov	[g_bp_t0],rax
@@:
	push	rdi
	call	addon_bells			; (an addon asleep: calls came)
	call	addon_spin			; (or one that polls: its answer, soon)
	pop	rdi
	test	eax,eax
	jz	@f
	xor	edi,edi				; it came: no sleep
@@:
	pin_wait_begin
	call	ring_enter_tick			; (asleep no later than the next tick)
	pin_wait_end
	call	ep_clock			; (g_now_ms: the phase clocks)
	call	ph_fine
	call	pace_run			; (limit_rate)
	call	bp_seen
	call	ring_reap
	call	qs_tick_due			; QUIC: timers, when due (where the
						; ring's timer ran them)
	call	ep_http_ready			; user-space TLS deliveries
	call	addon_flush			; addons' answers
	call	fault_flush			; requests held by fault delay=
	call	h2_flush			; HTTP/2: one send a connection an iteration
	call	qs_flush			; QUIC: the answers first,
	call	qs_resume			; then the datagrams that came
	call	ep_http_ready			; (their answers: with the ACK)
	call	udp_resume
	call	bulk_resume			; bulk directions whose turn ran out
	call	qs_flush			; QUIC: what connections send
	call	hs_drain			; hellos that waited for the budget
	call	mg_turn				; (memguard.inc: just tight)
	jmp	.loop
.spin_hit:
	call	sat_polled
	call	bp_seen
	jmp	.loop
.drained:
	call	alog_flush
	call	cd_leave
	mov	edi,EXIT_OK
	jmp	exit_process

.no_signalfd:
	push	rax
	call	log_begin
	out_lit 'signalfd failed (errno '
	jmp	.fatal
.no_memory:
	push	rax
	call	log_begin
	out_lit 'cannot reserve memory (errno '
	jmp	.fatal
.no_uring:
	; r12 = which step failed, eax = -errno
	mov	r13d,eax
	cmp	dword [g_plan_engine],1
	je	.uring_required
	mov	edi,[g_ring_fd]
	test	edi,edi
	jz	@f
	mov	eax,SYS_close			; drop the half-built ring
	syscall
@@:
	cmp	dword [g_worker_id],0
	jne	ep_main				; one line for the whole service
	call	log_begin
	out_lit 'io_uring unavailable ('
	call	.why
	out_lit '): using the epoll engine'
	call	log_end
	jmp	ep_main
.uring_required:
	call	log_begin
	out_lit 'io_uring unavailable ('
	call	.why
	out_lit ') and io_engine is io_uring'
	call	log_end
	mov	edi,EXIT_FATAL
	jmp	exit_process
.why:
	mov	rsi,r12
	call	out_cstr
	out_lit ', errno '
	mov	eax,r13d
	neg	eax
	push	rax
	call	out_u64
	pop	rax
	cmp	eax,EPERM
	jne	@f
	out_lit ': blocked by seccomp or kernel.io_uring_disabled'
@@:
	cmp	eax,ENOSYS
	jne	@f
	out_lit ': blocked by seccomp or not in this kernel'
@@:
	ret
.fatal:
	pop	rax
	neg	rax
	call	out_u64
	out_lit ')'
	call	log_end
	mov	edi,EXIT_FATAL
	jmp	exit_process

; TSC ticks per microsecond (the TSC is invariant on every x86-64-v3 CPU):
; the ticks over a sleep, against the clock's own reading of how long it
; was (a loaded machine sleeps longer than asked: taking 10 ms for granted
; made every duration short). Each reading is bracketed by two TSC reads,
; the tightest of a few kept, so a preemption between them costs nothing.
; busy_poll auto: an event came; the gap since the wait began into the
; moving average (an eighth; a long sleep counts as 4 BP_AUTO_US at most,
; so a few close events bring polling back). Keeps everything but rax,
; rcx, rdx.
BP_AUTO_US	:= 50
BP_SATURATED	:= -3		; g_plan_busy_poll: `busy_poll saturated`
bp_seen:
	cmp	dword [g_bp_auto],0
	je	.out
	mov	rcx,[g_bp_t0]
	test	rcx,rcx
	jz	.out
	mov	qword [g_bp_t0],0
	rdtsc
	shl	rdx,32
	or	rax,rdx
	sub	rax,rcx				; this gap
	mov	rcx,[g_bp_max]
	shl	rcx,2
	cmp	rax,rcx
	jbe	@f
	mov	rax,rcx
@@:
	sub	rax,[g_bp_gap]			; gap += (this - gap) / 8
	sar	rax,3
	add	[g_bp_gap],rax
.out:
	ret

; busy_poll saturated, rax = TSC now: the window's CPU share (its CPU time
; less what it polled, against the time gone) sets g_sat_on, and a new
; window starts. Keeps everything but rcx, rdx.
sat_measure:
	push	rax
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	mov	r8,rax
	sub	rsp,16
	mov	edi,CLOCK_PROCESS_CPUTIME_ID	; (a worker is a process of one thread)
	mov	rsi,rsp
	mov	eax,SYS_clock_gettime
	syscall
	imul	r9,[rsp],1000000000
	add	r9,[rsp+8]			; CPU ns now
	add	rsp,16
	mov	rax,r8
	xchg	rax,[g_sat_t0]
	mov	r10,r9
	xchg	r10,[g_sat_cpu0]
	xor	ecx,ecx
	xchg	rcx,[g_sat_spin]
	test	rax,rax
	jz	.out				; (the first: a window starts)
	sub	r8,rax				; ticks gone
	sub	r8,rcx				; less those polled
	jbe	.off
	sub	r9,r10				; CPU ns
	mov	rax,rcx				; less those polled
	tsc_ns
	sub	r9,rax
	jbe	.off
	mov	rax,r8
	tsc_ns					; ns gone (not polled)
	imul	r9,r9,10
	imul	rax,rax,9
	cmp	r9,rax
	jb	.off
	mov	dword [g_sat_on],1
	jmp	.out
.off:
	mov	dword [g_sat_on],0
.out:
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rax
	ret

; busy_poll saturated: a poll ended (an event, or its time out): its
; ticks are not work. Keeps everything but rax, rcx, rdx.
sat_polled:
	mov	rcx,[g_sat_s0]
	test	rcx,rcx
	jz	.out
	mov	qword [g_sat_s0],0
	rdtsc
	shl	rdx,32
	or	rax,rdx
	sub	rax,rcx
	add	[g_sat_spin],rax
.out:
	ret

tsc_calibrate:
	cmp	qword [g_tsc_per_us],0
	jne	.known				; measured by the supervisor, inherited
	push	rbx
	push	r12
	push	r13
	call	.pair
	mov	rbx,rax				; TSC
	mov	r12,rdx				; ns
	lea	rdi,[ts_calibrate]
	xor	esi,esi
	mov	eax,SYS_nanosleep
	syscall
	call	.pair
	sub	rax,rbx
	sub	rdx,r12				; ns between them (about 10 ms or more)
	mov	rcx,rdx
	mov	edx,1000
	mul	rdx				; ticks * 1000
	div	rcx				; / ns
	mov	[g_tsc_per_us],rax
	mov	rcx,rax				; the reciprocals (tsc_us, tsc_ns)
	xor	edx,edx
	mov	rax,1 shl 40
	div	rcx
	mov	[g_tsc_us_mul],rax
	xor	edx,edx
	mov	rax,1000 shl 40
	div	rcx
	mov	[g_tsc_ns_mul],rax
	pop	r13
	pop	r12
	pop	rbx
.known:
	ret
; rax = TSC, rdx = CLOCK_MONOTONIC_RAW ns, read together (the TSC is the
; middle of the tightest of 8 brackets around the clock; r8, r9 hold the
; best, which a system call keeps)
.pair:
	push	rbx
	push	r12
	push	r13
	mov	r13,-1				; the tightest bracket so far
	mov	r12d,8
	sub	rsp,16
.try:
	rdtsc
	shl	rdx,32
	or	rax,rdx
	mov	rbx,rax
	mov	edi,CLOCK_MONOTONIC_RAW
	mov	rsi,rsp
	mov	eax,SYS_clock_gettime
	syscall
	rdtsc
	shl	rdx,32
	or	rax,rdx
	sub	rax,rbx				; the bracket
	cmp	rax,r13
	jae	.next
	mov	r13,rax
	shr	rax,1
	lea	r8,[rbx+rax]
	imul	r9,[rsp],1000000000
	add	r9,[rsp+8]
.next:
	dec	r12d
	jnz	.try
	add	rsp,16
	mov	rax,r8
	mov	rdx,r9
	pop	r13
	pop	r12
	pop	rbx
	ret

; The one-second tick (idle timeouts, drain deadlines, the heartbeat, the
; overload manager's lateness) runs on the loop's own clock, as the epoll
; engine's does: the loop looks at the TSC each turn and never sleeps past the
; next tick. The ring's own timer was the clock before; under a burst of new
; connections its completion came 0.3-1.4 s late while the loop turned every
; millisecond, so a late tick said the loop was late when it was not (overload
; level 2-4: `Connection: close` on every answer halved the rate at 400
; connections and up), and a heartbeat that late is near the watchdog's 2 s.
; Without a calibrated TSC, the ring's multishot timer stays.
tick_clock_init:
	mov	rcx,[g_tsc_per_us]
	test	rcx,rcx
	jz	arm_timer
	imul	rcx,rcx,1000000
	mov	[g_tick_len],rcx
	rdtsc
	shl	rdx,32
	or	rax,rdx
	add	rax,rcx
	mov	[g_tick_due],rax
	ret

; Each turn of the loop: the tick when it is due. Clobbers what tick_work does.
tick_due:
	mov	rcx,[g_tick_due]
	test	rcx,rcx
	jz	.no
	rdtsc
	shl	rdx,32
	or	rax,rdx
	cmp	rax,rcx
	jb	.no
	mov	rcx,rax				; the next one a second after this one ran,
	add	rcx,[g_tick_len]		; not after when it was due: a late tick
						; followed by a short second closed an idle
						; connection of 1 s at 0.99 s (timeouts in
						; seconds are never early); and no replay of
						; ticks a stopped worker missed
	mov	[g_tick_due],rcx
	jmp	tick_work
.no:
	ret

; Multishot one-second tick, without a TSC clock.
arm_timer:
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_TIMEOUT
	lea	rcx,[ts_tick]
	mov	[rax+SQE_ADDR],rcx
	mov	dword [rax+SQE_LEN],1
	mov	dword [rax+SQE_OP_FLAGS],IORING_TIMEOUT_MULTISHOT
	mov	rcx,OP_TIMER shl 56
	mov	[rax+SQE_USER_DATA],rcx
	ret

cstring str_why_setup, 'io_uring_setup',0
cstring str_why_files, 'registering descriptors',0
cstring str_why_pbuf, 'registering provided buffers, kernel 5.19+',0
cstring str_why_lockdown, 'restricting operations',0

on_timer:
	test	r15d,IORING_CQE_F_MORE
	jnz	tick_work
	call	arm_timer

; Once a second, both engines: heartbeat, idle timeouts, drain deadlines.
tick_work:
	inc	dword [g_tick]
	call	date_tick			; (Date: on okena's heads)
	call	groups_refresh
	call	health_follow
	call	hash_tick
	call	pool_expire
	call	pool_warm			; `connect warm=`
	call	stats_publish
	call	udp_tick
	call	pin_tick			; pin_workers auto
	cmp	dword [g_engine],ENGINE_EPOLL
	je	@f
	call	accept_watch			; (io_uring: a lost wakeup)
	call	pbuf_tick			; the provided ring's wanted size
@@:
	call	mig_tick			; busy connections: said, and handed over (migrate.inc)
	mov	eax,[g_hb_slot]
	add	rax,[g_hb]
	inc	qword [rax]
	call	idle_expire
	call	zone_tick			; (zones: local servers up, per pool)
	call	ph_expire
	call	hbuf_tick			; freed sessions' buffers back to the kernel
	call	wsb_tick			; and WebSocket spools free a whole tick
	call	addon_bb_tick			; addons' body buffers of sessions gone
	call	overload_tick
	call	mg_tick				; near the cgroup's memory limit (memguard.inc)
	call	jwt_tick
	call	od_tick				; handshakes waiting for an on-demand certificate
	call	jwks_tick
	call	retry_budget_tick
	call	cc_tick				; `concurrency adaptive`
	call	alog_tick
	call	h2_drain_tick			; GOAWAY to HTTP/2 clients when draining
	cmp	dword [g_draining],0
	je	.done
	mov	rax,[g_now_ms]
	cmp	rax,[g_drain_until]
	jb	.done
	cmp	dword [g_draining],1
	je	stop_accepting
	; drain timeout: close what is left
	call	sessions_close_all
	call	udp_close_all			; (flows waiting for answers too)
	mov	dword [g_acc_live],0		; (and go, whatever the kernel still holds)
.done:
	ret

arm_signal:
	call	ring_get_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_READ
	mov	ecx,[g_sigfd]
	mov	[rax+SQE_FD],ecx
	lea	rcx,[g_sig_buf]
	mov	[rax+SQE_ADDR],rcx
	mov	dword [rax+SQE_LEN],SIGINFO_SIZE
	mov	rcx,OP_SIGNAL shl 56
	mov	[rax+SQE_USER_DATA],rcx
	ret

; SIGTERM/SIGINT: keep serving for the drain delay, then stop accepting
; and give open connections until the drain timeout.
on_signal:
	call	arm_signal

drain_begin:
	; SIGUSR1: a reload replaced this worker; stop accepting right away
	cmp	dword [g_sig_buf],SIGUSR1
	jne	.term
	cmp	dword [g_draining],2
	jae	.done
	mov	dword [g_draining],1
	jmp	stop_accepting
.term:
	cmp	dword [g_draining],0
	jne	.done
	mov	dword [g_draining],1
	mov	rax,[g_plan_drain_delay]
	call	us_after
	cmp	qword [g_plan_drain_delay],0
	je	stop_accepting
.done:
	ret

; rax = microseconds: g_drain_until that long from now (ms, rounded up)
us_after:
	add	rax,999
	xor	edx,edx
	mov	ecx,1000
	div	rcx
	add	rax,[g_now_ms]
	mov	[g_drain_until],rax
	ret


stop_accepting:
	call	udp_stop
	mov	dword [g_draining],2
	mov	rax,[g_plan_drain_timeout]
	call	us_after
	cmp	dword [g_engine],ENGINE_EPOLL
	jne	.ring
	call	ep_stop_accepting
	call	mig_ep_stop
	jmp	.said
.ring:
	call	mig_stop
	lea	rsi,[cancel_accept]
	call	for_each_socket
	call	ring_flush			; (the cancels in the kernel's hands now, not at the turn's end)
.said:
	; said to the supervisor: a reload is done once the old workers take no
	; new connection (what `okena reload` and `okena routes` wait for)
	mov	rax,[g_stats_tbl]
	lock inc qword [rax+SG_OFF+SG_STOPPED]
	ret

; edi = socket id: cancel its multishot accept.
cancel_accept:
	push	rdi
	call	ring_get_sqe
	pop	rdi
	push	rax
	call	listener_fd
	mov	ecx,eax
	pop	rax
	mov	byte [rax+SQE_OPCODE],IORING_OP_ASYNC_CANCEL
	mov	[rax+SQE_FD],ecx
	mov	dword [rax+SQE_OP_FLAGS],IORING_ASYNC_CANCEL_FD or IORING_ASYNC_CANCEL_ALL
	mov	rcx,OP_IGNORE shl 56
	mov	[rax+SQE_USER_DATA],rcx
	ret

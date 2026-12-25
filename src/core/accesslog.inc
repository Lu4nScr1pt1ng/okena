; Access logs: one JSON line per HTTP exchange, written by a logger
; process so that no worker ever waits on a disk.
;
; Workers build lines in a private 4 KiB buffer and hand it over with one
; non-blocking write to a pipe the supervisor made at start (writes of at
; most PIPE_BUF bytes are atomic, so lines of different workers never mix;
; the pipe holds 1 MiB). When the pipe is full the lines are dropped and
; counted (okena_access_log_dropped_total): a slow disk costs log lines,
; never latency. Buffers go out when full and once a tick.
;
; Each line starts with its destination's number (one byte, 1 .. 32): the
; logger strips it and appends the line to that file. A reload or SIGUSR1
; makes the logger reopen its files (logrotate).

P_PID		:= 1
ALOG_BUF	:= 4096
LG_IN		:= 1 shl 16
LG_OUT		:= 1 shl 16

bss
	align 8
	g_alog_rfd	dd ?
	g_alog_wfd	dd ?
	g_logger_pid	dd ?
	g_seed		dq ?
	g_alog_len	dd ?		; worker: bytes waiting in the buffer
	g_alog_lines	dd ?		; and how many lines they are
	g_alog_base_ns	dq ?		; wall clock at the last tick
	g_alog_base_tsc	dq ?		; and the TSC then
	g_alog_buf	rb ALOG_BUF
	g_alog_line	rb ALOG_BUF
	; logger
	g_lg_fd		rd ALOG_MAX
	g_lg_sigfd	dd ?
	g_lg_ep		dd ?
	g_lg_carry	dd ?		; bytes of an unfinished record kept in front
	g_lg_cur	dd ?		; destination of what is in OUT
	g_lg_outlen	dd ?
	g_lg_si		rb 128
	g_lg_ev		rb EPOLL_EVENT * 4
	g_lg_in		rb LG_IN
	g_lg_out	rb LG_OUT
end bss

rodata
	logger_name	db 'okena-logger',0
	str_stdout	db 'stdout',0
	str_stderr	db 'stderr',0
end rodata

; ------------------------------------------------------------ supervisor

; At start, before the filters: the pipe.
alog_pipe_init:
	call	pow_key_init			; (the challenge's key: pow.inc)
	lea	rdi,[g_seed]			; (also: 8 random bytes for every worker)
	mov	esi,8
	xor	edx,edx
	mov	eax,SYS_getrandom_
	syscall
	sub	rsp,8
	mov	rdi,rsp
	mov	esi,O_NONBLOCK or O_CLOEXEC
	mov	eax,SYS_pipe2
	syscall
	test	eax,eax
	js	.none
	mov	eax,[rsp]
	mov	[g_alog_rfd],eax
	mov	eax,[rsp+4]
	mov	[g_alog_wfd],eax
	mov	edi,[g_alog_rfd]
	mov	esi,F_SETPIPE_SZ
	mov	edx,1 shl 20
	mov	eax,SYS_fcntl
	syscall				; best effort: 64 KiB is the default
.none:
	add	rsp,8
	ret

spawn_logger:
	cmp	dword [g_alog_count],0
	je	.none
	cmp	dword [g_logger_pid],0
	jne	.none
	mov	eax,SYS_fork
	syscall
	test	rax,rax
	jz	logger_main
	js	.none
	mov	[g_logger_pid],eax
.none:
	ret

; Reload: a new logger with the current destinations (the reaper starts
; it once the old one has written what it holds).
logger_restart:
	mov	edi,[g_logger_pid]
	test	edi,edi
	jz	spawn_logger
	mov	esi,SIGTERM
	mov	eax,SYS_kill
	syscall
	ret

; Shutdown, every worker gone: let the logger empty the pipe, wait for it.
logger_finish:
	mov	esi,[g_logger_pid]
	test	esi,esi
	jz	.done
	mov	edi,esi
	mov	esi,SIGTERM
	mov	eax,SYS_kill
	syscall
	mov	edi,P_PID
	mov	esi,[g_logger_pid]
	lea	rdx,[g_siginfo]
	mov	r10d,WEXITED
	xor	r8d,r8d
	mov	eax,SYS_waitid
	syscall
	mov	dword [g_logger_pid],0
.done:
	ret

; ---------------------------------------------------------------- logger

; Never returns.
logger_main:
	mov	dword [g_is_worker],0
	mov	edi,PR_SET_PDEATHSIG
	mov	esi,SIGKILL
	mov	eax,SYS_prctl
	syscall
	mov	eax,SYS_getppid
	syscall
	cmp	eax,[g_sup_pid]
	je	@f
	xor	edi,edi
	jmp	exit_process
@@:
	mov	edi,PR_SET_NAME
	lea	rsi,[logger_name]
	mov	eax,SYS_prctl
	syscall
	call	priv_drop			; as `user`: its logs are that user's
	call	ll_confine_logger		; Landlock first: its logs' directories, even to open them
	call	logger_open_all
	call	ln_setup			; syslog and OTLP destinations
	; TERM and USR1 are blocked (inherited): read them from a signalfd
	sub	rsp,8
	mov	qword [rsp],(1 shl (SIGTERM-1)) or (1 shl (SIGUSR1-1))
	mov	edi,-1
	mov	rsi,rsp
	mov	edx,8
	mov	r10d,SFD_NONBLOCK or SFD_CLOEXEC
	mov	eax,SYS_signalfd4
	syscall
	add	rsp,8
	mov	[g_lg_sigfd],eax
	mov	edi,EPOLL_CLOEXEC
	mov	eax,SYS_epoll_create1
	syscall
	mov	[g_lg_ep],eax
	mov	edi,[g_alog_rfd]
	call	logger_watch
	mov	edi,[g_lg_sigfd]
	call	logger_watch
	mov	dword [g_lg_cur],0
	call	helper_close_sockets
	seccomp_for filter_logger
.loop:
	call	ln_tick				; OTLP batches due; how long to sleep
	movsxd	r10,eax
	mov	edi,[g_lg_ep]
	lea	rsi,[g_lg_ev]
	mov	edx,4
	mov	eax,SYS_epoll_wait
	syscall
	call	logger_drain
	mov	edi,[g_lg_sigfd]
	lea	rsi,[g_lg_si]
	mov	edx,128
	xor	eax,eax				; SYS_read
	syscall
	test	rax,rax
	jle	.loop
	cmp	dword [g_lg_si],SIGUSR1
	jne	.term
	call	logger_close_all
	call	logger_open_all
	jmp	.loop
.term:
	call	logger_drain			; what is left, then out
	call	ln_finish
	xor	edi,edi
	jmp	exit_process

; edi = descriptor: readable events wake the logger.
logger_watch:
	sub	rsp,16
	mov	dword [rsp],EPOLLIN
	mov	[rsp+4],edi
	mov	edx,edi
	mov	edi,[g_lg_ep]
	mov	esi,EPOLL_CTL_ADD
	mov	r10,rsp
	mov	eax,SYS_epoll_ctl
	syscall
	add	rsp,16
	ret

logger_open_all:
	push	rbx
	xor	ebx,ebx
.next:
	cmp	ebx,[g_alog_count]
	jae	.done
	imul	rdi,rbx,ALOG_PATH
	lea	rdi,[g_alog_dest+rdi]
	mov	dword [g_lg_fd+rbx*4],1
	lea	rsi,[str_stdout]
	call	cstr_eq
	test	eax,eax
	jnz	.opened
	mov	dword [g_lg_fd+rbx*4],2
	lea	rsi,[str_stderr]
	call	cstr_eq
	test	eax,eax
	jnz	.opened
	mov	dword [g_lg_fd+rbx*4],-1
	cmp	byte [rdi],'/'
	jne	.opened				; syslog, OTLP: the logger's sinks
	mov	rsi,rdi
	mov	edi,AT_FDCWD
	mov	edx,O_WRONLY or O_APPEND or O_CREAT or O_CLOEXEC
	mov	r10d,0644o
	mov	eax,SYS_openat
	syscall
	mov	[g_lg_fd+rbx*4],eax
	test	eax,eax
	jns	.opened
	push	rax
	call	log_begin
	out_lit 'access log '
	imul	rsi,rbx,ALOG_PATH
	lea	rsi,[g_alog_dest+rsi]
	call	out_cstr
	out_lit ': cannot open it (errno '
	pop	rax
	neg	rax
	call	out_u64
	out_lit '); its lines are dropped'
	call	log_end
	mov	dword [g_lg_fd+rbx*4],-1
.opened:
	inc	ebx
	jmp	.next
.done:
	pop	rbx
	ret

logger_close_all:
	push	rbx
	xor	ebx,ebx
.next:
	cmp	ebx,[g_alog_count]
	jae	.done
	mov	edi,[g_lg_fd+rbx*4]
	cmp	edi,2
	jle	@f
	mov	eax,SYS_close
	syscall
@@:
	inc	ebx
	jmp	.next
.done:
	pop	rbx
	ret

; Read the pipe until it is empty; write each run of lines for one
; destination with one write.
logger_drain:
	push	rbx
	push	r12
	push	r13
.read:
	mov	edi,[g_alog_rfd]
	mov	eax,[g_lg_carry]
	lea	rsi,[g_lg_in+rax]
	mov	edx,LG_IN
	sub	edx,eax
	xor	eax,eax				; SYS_read
	syscall
	test	rax,rax
	jle	.done				; empty (EAGAIN) or no writer left
	lea	r12,[g_lg_in]			; record start
	mov	r13d,[g_lg_carry]
	add	r13,rax
	add	r13,r12				; end
.record:
	mov	rdi,r12
	mov	rcx,r13
	sub	rcx,rdi
	jz	.consumed
	mov	al,10
	repne	scasb
	jne	.partial			; no newline: the rest comes next read
	; [r12] = destination, r12+1 .. rdi = the line with its newline
	movzx	ebx,byte [r12]
	cmp	ebx,[g_lg_cur]
	je	@f
	push	rdi
	call	logger_flush
	pop	rdi
	mov	[g_lg_cur],ebx
@@:
	lea	rsi,[r12+1]
	mov	rcx,rdi
	sub	rcx,rsi
	mov	eax,[g_lg_outlen]
	add	eax,ecx
	cmp	eax,LG_OUT
	jbe	@f
	push	rdi
	push	rsi
	push	rcx
	call	logger_flush
	pop	rcx
	pop	rsi
	pop	rdi
@@:
	mov	r12,rdi				; next record
	mov	eax,[g_lg_outlen]
	lea	rdi,[g_lg_out+rax]
	add	[g_lg_outlen],ecx
	rep	movsb
	jmp	.record
.partial:
	mov	rcx,r13
	sub	rcx,r12
	mov	[g_lg_carry],ecx
	mov	rsi,r12
	lea	rdi,[g_lg_in]
	rep	movsb
	call	logger_flush
	jmp	.read
.consumed:
	mov	dword [g_lg_carry],0
	call	logger_flush
	jmp	.read
.done:
	call	logger_flush
	pop	r13
	pop	r12
	pop	rbx
	ret

; OUT to its destination's file (all of it, even in pieces).
logger_flush:
	push	rbx
	mov	ebx,[g_lg_cur]
	mov	ecx,[g_lg_outlen]
	mov	dword [g_lg_outlen],0
	test	ecx,ecx
	jz	.done
	dec	ebx
	cmp	ebx,[g_alog_count]
	jae	.done				; not a destination: dropped
	mov	rax,[g_ln]
	test	rax,rax
	jz	.file
	imul	rdx,rbx,LN_SIZE
	cmp	dword [rax+rdx+LN_KIND],LKS_FILE
	je	.file
	lea	rsi,[g_lg_out]
	mov	edx,ecx
	call	ln_out
	jmp	.done
.file:
	mov	edi,[g_lg_fd+rbx*4]
	test	edi,edi
	js	.done
	lea	rsi,[g_lg_out]
	mov	edx,ecx
.write:
	mov	eax,SYS_write
	push	rdi
	push	rsi
	push	rdx
	syscall
	pop	rdx
	pop	rsi
	pop	rdi
	cmp	rax,-EINTR
	je	.write
	test	rax,rax
	jle	.done				; a broken file: drop the batch
	add	rsi,rax
	sub	edx,eax
	jnz	.write
.done:
	pop	rbx
	ret

; ---------------------------------------------------------------- worker

; Tick (and before the first line): the wall clock and the TSC together,
; so a line's time costs no system call.
alog_clock:
	sub	rsp,16
	mov	edi,CLOCK_REALTIME
	mov	rsi,rsp
	mov	eax,SYS_clock_gettime
	syscall
	rdtsc
	shl	rdx,32
	or	rax,rdx
	mov	[g_alog_base_tsc],rax
	imul	rax,[rsp],1000000000
	add	rax,[rsp+8]
	mov	[g_alog_base_ns],rax
	add	rsp,16
	ret

alog_tick:
	call	alog_clock
	jmp	alog_flush

; The buffer to the pipe. Keeps rbx and r12-r15.
alog_flush:
	mov	edx,[g_alog_len]
	test	edx,edx
	jz	.done
	mov	edi,[g_alog_wfd]
	lea	rsi,[g_alog_buf]
	mov	eax,SYS_write
	syscall
	cmp	eax,[g_alog_len]
	je	@f
	mov	eax,[g_alog_lines]		; pipe full: these lines are lost
	add	[g_st_alog_dropped],rax
@@:
	mov	dword [g_alog_len],0
	mov	dword [g_alog_lines],0
.done:
	ret

; ebx = session: what the request was, while it is still parsed in g_hm.
alog_request:
	sess_ptr
	mov	eax,[rax+S_LST]
	imul	rax,rax,LS_SIZE
	push	r15
	h_rec
	lea	rcx,[g_listeners+rax]
	; when it began: for its duration (latency), logged or not. Its bytes
	; came with this turn's events: the turn's TSC (one read a turn, not
	; one a request; a pipelined batch's requests all came then)
	mov	rax,[g_turn_tsc]
	test	rax,rax
	jnz	@f
	rdtsc
	shl	rdx,32
	or	rax,rdx
@@:
	mov	[r15+H_LT0],rax
	push	rcx
	call	trace_begin			; (and a trace from before is forgotten)
	pop	rcx
	cmp	dword [rcx+LS_ALOG],0
	jne	@f
	cmp	dword [rcx+LS_TRACE],0
	jne	@f
	cmp	qword [g_ad_side],0		; (addons' response and log phases read them too)
	je	.out
@@:
	lea	r8,[g_hm]
	mov	rsi,[r8+HM_METHOD]
	mov	ecx,[r8+HM_MLEN]
	mov	edx,H_LTEXT_M_CAP
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_LTEXT_M]
	call	.copy
	mov	[r15+H_LMLEN],ecx
	xor	ecx,ecx
	mov	eax,[r8+HM_HOST]
	cmp	eax,-1
	je	@f
	shl	eax,5				; HF_SIZE
	lea	rax,[r8+HM_HDRS+rax]
	mov	rsi,[rax+HF_VALUE]
	mov	ecx,[rax+HF_VLEN]
	mov	edx,H_LTEXT_H_CAP
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_LTEXT_H]
	call	.copy
@@:
	mov	[r15+H_LHLEN],ecx
	mov	rsi,[r8+HM_TARGET]
	mov	ecx,[r8+HM_TLEN]
	mov	edx,H_LTEXT_T_CAP
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_LTEXT_T]
	call	.copy
	mov	[r15+H_LTLEN],ecx
.out:
	pop	r15
	ret
; rsi/ecx = text, rdi = room of edx bytes. ecx = bytes kept.
.copy:
	cmp	ecx,edx
	jbe	@f
	mov	ecx,edx
@@:
	push	rcx
	rep	movsb
	pop	rcx
	ret

; ebx = session, esi = 0 when the backend answered, 1 when okena did:
; one line for the exchange that just ended. Keeps rbx.
alog_exchange:
	push	rsi
	call	lat_record
	pop	rsi
	call	obs_count			; per server, per `metrics` route
	sess_ptr
	mov	ecx,[rax+S_LST]
	imul	rcx,rcx,LS_SIZE
	mov	edx,[g_listeners+rcx+LS_ALOG]
	or	edx,[g_listeners+rcx+LS_TRACE]
	jz	.none
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	lea	r14,[g_listeners+rcx]
	mov	r12d,esi
	mov	r13,rax				; the session
	h_rec
	mov	edx,[r14+LS_ALOG]
	test	edx,edx
	jz	.span
	call	alog_route_says			; `log off`, `log sample=`: CF not this one
	jc	.span
	mov	edx,[r14+LS_ALOG]
	lea	rdi,[g_alog_line]
	mov	[rdi],dl
	inc	rdi
	call	alf_format			; format=combined, common: an NCSA line
	test	eax,eax
	jz	.json
	call	alf_clf
	call	.append
	jmp	.span
.json:
	memit '{"time":"'
	call	alog_fmt_time
	mov	byte [rdi],'"'
	inc	rdi
	; with tracing, the ids that tie it to its span
	mov	rax,[r15+H_BUF]
	test	dword [rax+HB_TRC+TRC_FLAGS],TF_ON
	jz	@f
	push	rax
	memit ',"trace_id":"'
	pop	rax
	lea	rsi,[rax+HB_TRC+TRC_ID]
	mov	ecx,32
	rep	movsb
	push	rax
	memit '","span_id":"'
	pop	rax
	lea	rsi,[rax+HB_TRC+TRC_SPAN]
	mov	ecx,16
	rep	movsb
	mov	byte [rdi],'"'
	inc	rdi
@@:
	call	.fields
	call	.append
.span:
	; a kept span: once, at its exchange's end (rbx is the session: the
	; trace is found from r15 each time)
	mov	edx,[r14+LS_TRACE]
	test	edx,edx
	jz	.reset
	mov	rax,[r15+H_BUF]
	test	dword [rax+HB_TRC+TRC_FLAGS],TF_EMIT
	jz	.reset
	and	dword [rax+HB_TRC+TRC_FLAGS],not TF_EMIT
	lea	rdi,[g_alog_line]
	mov	[rdi],dl
	inc	rdi
	memit '{"trace_id":"'
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_TRC+TRC_ID]
	mov	ecx,32
	rep	movsb
	memit '","span_id":"'
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_TRC+TRC_SPAN]
	mov	ecx,16
	rep	movsb
	mov	byte [rdi],'"'
	inc	rdi
	mov	rax,[r15+H_BUF]
	test	dword [rax+HB_TRC+TRC_FLAGS],TF_PARENT
	jz	@f
	memit ',"parent_span_id":"'
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_TRC+TRC_PARENT]
	mov	ecx,16
	rep	movsb
	mov	byte [rdi],'"'
	inc	rdi
@@:
	memit ',"start_ns":'
	mov	rax,[r15+H_BUF]
	mov	rax,[rax+HB_TRC+TRC_T0]
	call	fmt_u64
	memit ',"end_ns":'
	push	rdi
	call	wall_ns
	pop	rdi
	call	fmt_u64
	call	.fields
	call	.append
.reset:
	; this exchange is logged; the next one on the connection starts clean
	mov	qword [r15+H_LT0],0
	mov	qword [r15+H_XBYTES],0
	mov	dword [r15+H_LMLEN],0
	mov	dword [r15+H_LHLEN],0
	mov	dword [r15+H_LTLEN],0
	mov	dword [r15+H_CKIND],0
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
.none:
	ret

; rdi = the line: its fields from the listener on, to its end
.fields:
	memit ',"listener":"'
	mov	rsi,[r14+LS_TEXT]
	mov	edx,[r14+LS_TLEN]
	mov	ecx,256
	call	json_text
	memit '","client":"'
	call	peer_ptr
	push	rdi
	lea	rdi,[g_ip_a]
	lea	rsi,[rax+P_PEER]
	call	peer_normalize
	pop	rdi
	push	rax
	lea	rsi,[g_ip_a]
	mov	edx,eax
	cmp	dword [r15+H_CKIND],0
	je	@f
	lea	rsi,[r15+H_CLIENT]		; what trusted proxies said
	mov	edx,[r15+H_CKIND]
@@:
	call	fmt_ip
	memit '","peer":"'
	pop	rdx
	lea	rsi,[g_ip_a]
	call	fmt_ip
	memit '","request_id":"'
	lea	rsi,[r15+H_RID]
	mov	edx,[r15+H_RIDLEN]
	mov	ecx,RID_MAX + 8
	call	json_text
	memit '","method":"'
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_LTEXT_M]
	mov	edx,[r15+H_LMLEN]
	mov	ecx,128
	call	json_text
	memit '","host":"'
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_LTEXT_H]
	mov	edx,[r15+H_LHLEN]
	mov	ecx,768
	call	json_text
	memit '","target":"'
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_LTEXT_T]
	mov	edx,[r15+H_LTLEN]
	mov	ecx,1600
	call	json_text
	memit '","status":'
	mov	eax,[r15+H_STATUS]
	call	fmt_u64
	memit ',"bytes":'
	mov	rax,[r15+H_XBYTES]
	call	fmt_u64
	memit ',"duration_ms":'
	call	alog_fmt_duration
	memit ',"upstream":'
	test	r12d,r12d
	jnz	.no_upstream
	mov	eax,[r13+S_SERVER]
	cmp	eax,NIL
	je	.no_upstream
	imul	rax,rax,SV_SIZE
	mov	byte [rdi],'"'
	inc	rdi
	mov	rsi,[g_servers+rax+SV_TEXT]
	mov	edx,[g_servers+rax+SV_TLEN]
	mov	ecx,256
	call	json_text
	mov	byte [rdi],'"'
	inc	rdi
	jmp	.source
.no_upstream:
	memit 'null'
.source:
	test	r12d,r12d
	jnz	@f
	memit ',"source":"backend"'
	jmp	.extra
@@:
	memit ',"source":"okena"'
.extra:
	call	alx_fields			; user_agent, referer, tls, upstream_ms, bytes_in
	call	ppt_log				; "proxy": a PROXY header's TLVs
	call	ja4_log				; "ja4": the client's TLS fingerprint
	call	alf_fields			; fields= (alf.inc)
.retried:
	test	dword [r15+H_FLAGS],HX_RETRIED
	jz	@f
	memit ',"retried":true}',10
	ret
@@:
	memit ',"retried":false}',10
	ret

; rdi = the line's end: it, into the buffer for the pipe
.append:
	lea	rsi,[g_alog_line]
	mov	rcx,rdi
	sub	rcx,rsi
	mov	eax,[g_alog_len]
	add	eax,ecx
	cmp	eax,ALOG_BUF
	jbe	@f
	push	rcx
	call	alog_flush
	pop	rcx
	lea	rsi,[g_alog_line]
@@:
	mov	eax,[g_alog_len]
	lea	rdi,[g_alog_buf+rax]
	add	[g_alog_len],ecx
	inc	dword [g_alog_lines]
	rep	movsb
	ret

bss
	align 8
end bss
hot
	align 8
	g_lat_us	dq ?			; the exchange lat_record timed, µs, -1 none
end hot
bss
end bss

; r15 = record: CF when its route says this exchange gets no line (`log off`,
; or not drawn by `log sample=`). Keeps all but rax, rcx, rdx.
alog_route_says:
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.yes
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	ecx,[g_acts+rax+RA_LOG]
	test	ecx,ecx
	jz	.yes
	cmp	ecx,-1
	je	.no
	push	rcx
	call	trace_rand
	pop	rcx
	xor	edx,edx
	push	rcx
	mov	ecx,10000
	div	rcx
	pop	rcx
	cmp	edx,ecx
	jb	.yes
.no:
	stc
	ret
.yes:
	clc
	ret

; ebx = session, esi = 0 when the backend answered: the exchange that ends,
; counted for its server (backend answers) and its route (`metrics NAME`).
; Keeps rbx, rsi.
obs_count:
	push	rsi
	push	r15
	h_rec
	mov	eax,[r15+H_STATUS]		; its class, 1..5: status / 100 as a
	imul	eax,eax,1311			; multiply (exact up to 999), no divide
	shr	eax,17
	dec	eax
	cmp	eax,4
	jbe	@f
	mov	eax,4
@@:
	mov	r8d,eax
	test	esi,esi
	jnz	.route				; okena's own answer: no server's
	sess_ptr
	mov	ecx,[rax+S_SERVER]
	cmp	ecx,NIL
	je	.route
	lea	eax,[rcx*4+rcx]
	add	eax,r8d
	inc	qword [g_st_s_resp+rax*8]
	mov	rax,[g_lat_us]
	test	rax,rax
	js	.route
	add	[g_st_s_tsum+rcx*8],rax
.route:
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.out
	dec	eax
	imul	rax,rax,RA_SIZE
	mov	ecx,[g_acts+rax+RA_MIDX]
	test	ecx,ecx
	jz	.out
	dec	ecx
	lea	eax,[rcx*4+rcx]
	add	eax,r8d
	inc	qword [g_st_r_resp+rax*8]
	mov	rax,[g_lat_us]
	test	rax,rax
	js	.out
	add	[g_st_r_tsum+rcx*8],rax
	xor	edx,edx				; its exported bucket: the first that holds it
.bucket:
	cmp	edx,LAT_EXPORT - 1
	jae	.counted
	cmp	rax,[lat_export+rdx*8]
	jbe	.counted
	inc	edx
	jmp	.bucket
.counted:
	imul	ecx,ecx,LAT_EXPORT
	add	ecx,edx
	inc	qword [g_st_r_lat+rcx*8]
.out:
	pop	r15
	pop	rsi
	ret

; Request durations, from the head to the end of the answer, in µs, into a
; log-linear histogram (HdrHistogram's idea): below 16 µs one bucket a µs,
; then each power of two cut in 8, so a bucket is at most 1/8 of its value
; wide and a percentile read from it is that close; past 2^26 µs (67 s), the
; last bucket. The index is a bsr away: nothing to search.
LAT_B		:= 16 + 22 * 8

; ebx = session: the exchange that ends, into its listener's histogram
; (once: its clock is stopped). Keeps rbx.
lat_record:
	mov	qword [g_lat_us],-1		; (none, unless timed below)
	h_rec
	mov	rcx,[r15+H_LT0]
	test	rcx,rcx
	jz	.none
	cmp	qword [g_tsc_per_us],0
	je	.none
	rdtsc
	shl	rdx,32
	or	rax,rdx
	sub	rax,rcx
	jb	.none
	tsc_us
	mov	[g_lat_us],rax			; (obs_count: the same duration)
	push	rax
	sess_ptr
	mov	ecx,[rax+S_LST]
	pop	rax
	call	lat_add
	cmp	dword [r15+H_LMLEN],0		; (a logged one's clock goes on to its line)
	jne	.none
	cmp	dword [r15+H_LTLEN],0
	jne	.none
	mov	qword [r15+H_LT0],0
.none:
	ret

; rax = µs, ecx = listener: into its histogram and sum. Keeps rbx, rsi,
; rdi, r8-r15.
lat_add:
	add	[g_st_l_latsum+rcx*8],rax
	push	rcx				; (the listener, for the bucket)
	mov	ecx,eax
	cmp	rax,16
	jb	@f				; (one a µs)
	bsr	rcx,rax				; its power of two, e >= 4
	cmp	ecx,25
	ja	.last
	mov	rdx,rax
	sub	ecx,3
	shr	rdx,cl				; 1mmm: its top four bits
	and	edx,7
	lea	ecx,[rcx*8 - 8 + 16]		; 16 + (e - 4) * 8 ...
	add	ecx,edx				; ... + m
	jmp	@f
.last:
	mov	ecx,LAT_B - 1
@@:
	pop	rax
	imul	eax,eax,LAT_B
	add	eax,ecx
	inc	qword [g_st_l_lat+rax*8]
	ret

; rdi = output, rsi/edx = text, ecx = most bytes to write. JSON string
; content: " \ and control or non-ASCII bytes escaped. rdi = after it.
json_text:
	lea	r8,[rdi+rcx-6]			; room for the widest escape
	xor	ecx,ecx
.next:
	cmp	ecx,edx
	jae	.done
	cmp	rdi,r8
	jae	.done				; cut: the line stays bounded
	movzx	eax,byte [rsi+rcx]
	inc	ecx
	cmp	al,'"'
	je	.slash
	cmp	al,'\'
	je	.slash
	cmp	al,0x20
	jb	.hex
	cmp	al,0x7F
	jae	.hex
	mov	[rdi],al
	inc	rdi
	jmp	.next
.slash:
	mov	byte [rdi],'\'
	mov	[rdi+1],al
	add	rdi,2
	jmp	.next
.hex:
	mov	dword [rdi],'\u00'
	mov	r9d,eax
	shr	r9d,4
	mov	r9b,[hex_digits+r9]
	mov	[rdi+4],r9b
	and	eax,15
	mov	al,[hex_digits+rax]
	mov	[rdi+5],al
	add	rdi,6
	jmp	.next
.done:
	ret

rodata
	hex_digits	db '0123456789abcdef'
end rodata

; rdi = output, rax = value, ecx = digits (zero-padded). rdi = after it.
fmt_pad:
	add	rdi,rcx
	mov	r8,rdi
	mov	r9d,10
@@:
	xor	edx,edx
	div	r9
	add	dl,'0'
	dec	r8
	mov	[r8],dl
	dec	ecx
	jnz	@b
	ret

; rax = the wall clock now, nanoseconds since the epoch (the tick's
; reading extended with the TSC: no system call). Clobbers rdx, rcx.
wall_ns:
	cmp	qword [g_alog_base_ns],0
	jne	@f
	push	rdi
	push	rsi
	call	alog_clock
	pop	rsi
	pop	rdi
@@:
	rdtsc
	shl	rdx,32
	or	rax,rdx
	sub	rax,[g_alog_base_tsc]
	tsc_ns
	add	rax,[g_alog_base_ns]
	ret

; rdi = output: the wall clock now, 2026-10-29T12:34:56.789Z.
alog_fmt_time:
	cmp	qword [g_tsc_per_us],0
	jne	.tsc
	; (a process that has not calibrated the TSC, as the supervisor and the
	; control process: the clock itself)
	push	rdi
	call	alog_clock
	pop	rdi
	mov	rax,[g_alog_base_ns]
	jmp	.ns
.tsc:
	cmp	qword [g_alog_base_ns],0
	jne	@f
	push	rdi
	call	alog_clock
	pop	rdi
@@:
	rdtsc
	shl	rdx,32
	or	rax,rdx
	sub	rax,[g_alog_base_tsc]
	tsc_ns					; ns since the tick
	add	rax,[g_alog_base_ns]
.ns:
	xor	edx,edx
	mov	ecx,1000000000
	div	rcx
	push	rdx				; ns of the second
	xor	edx,edx
	mov	ecx,86400
	div	rcx
	push	rdx				; seconds of the day
	; days since 1970-01-01 -> civil date (H. Hinnant's algorithm)
	add	rax,719468
	xor	edx,edx
	mov	ecx,146097
	div	rcx				; rax = era, rdx = day of era
	mov	r10,rax
	mov	r11,rdx				; doe
	mov	rax,r11
	xor	edx,edx
	mov	ecx,1460
	div	rcx
	mov	rsi,r11
	sub	rsi,rax
	mov	rax,r11
	xor	edx,edx
	mov	ecx,36524
	div	rcx
	add	rsi,rax
	mov	rax,r11
	xor	edx,edx
	mov	ecx,146096
	div	rcx
	sub	rsi,rax
	mov	rax,rsi
	xor	edx,edx
	mov	ecx,365
	div	rcx				; yoe
	mov	rsi,rax
	imul	r10,r10,400
	add	r10,rsi				; year (March-based)
	; doy = doe - (365 yoe + yoe/4 - yoe/100)
	imul	rax,rsi,365
	mov	rcx,rsi
	shr	rcx,2
	add	rax,rcx
	push	rax
	mov	rax,rsi
	xor	edx,edx
	mov	ecx,100
	div	rcx
	pop	rcx
	sub	rcx,rax
	mov	rax,r11
	sub	rax,rcx				; doy
	mov	r11,rax
	imul	rax,rax,5
	add	rax,2
	xor	edx,edx
	mov	ecx,153
	div	rcx				; mp
	mov	rsi,rax
	imul	rax,rax,153
	add	rax,2
	xor	edx,edx
	mov	ecx,5
	div	rcx
	sub	r11,rax
	inc	r11				; day
	lea	rax,[rsi+3]			; month
	cmp	rsi,10
	jb	@f
	sub	rax,12
@@:
	cmp	rax,2
	ja	@f
	inc	r10
@@:
	push	rax
	mov	rax,r10
	mov	ecx,4
	call	fmt_pad
	mov	byte [rdi],'-'
	inc	rdi
	pop	rax
	mov	ecx,2
	call	fmt_pad
	mov	byte [rdi],'-'
	inc	rdi
	mov	rax,r11
	mov	ecx,2
	call	fmt_pad
	mov	byte [rdi],'T'
	inc	rdi
	pop	rax				; seconds of the day
	xor	edx,edx
	mov	ecx,3600
	div	rcx
	push	rdx
	mov	ecx,2
	call	fmt_pad
	mov	byte [rdi],':'
	inc	rdi
	pop	rax
	xor	edx,edx
	mov	ecx,60
	div	rcx
	push	rdx
	mov	ecx,2
	call	fmt_pad
	mov	byte [rdi],':'
	inc	rdi
	pop	rax
	mov	ecx,2
	call	fmt_pad
	mov	byte [rdi],'.'
	inc	rdi
	pop	rax				; ns
	xor	edx,edx
	mov	ecx,1000000
	div	rcx
	mov	ecx,3
	call	fmt_pad
	mov	byte [rdi],'Z'
	inc	rdi
	ret

; rdi = output, r15 = record: milliseconds since the request head, three
; decimals.
alog_fmt_duration:
	mov	rcx,[r15+H_LT0]
	test	rcx,rcx
	jz	.zero
	rdtsc
	shl	rdx,32
	or	rax,rdx
	sub	rax,rcx
	tsc_us					; microseconds
	xor	edx,edx
	mov	ecx,1000
	div	rcx
	push	rdx
	call	fmt_u64
	mov	byte [rdi],'.'
	inc	rdi
	pop	rax
	mov	ecx,3
	jmp	fmt_pad
.zero:
	mov	dword [rdi],'0.00'
	mov	byte [rdi+4],'0'
	add	rdi,5
	ret

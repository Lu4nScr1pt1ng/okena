; WebSocket (RFC 6455) answered by a handler module: okena takes the upgrade
; and the framing, the module the messages.
;
; A module's handler (modules.inc) accepts a request as a WebSocket by
; putting its message function in g_mod_wsfn and returning 101. okena then
; checks the upgrade (GET over HTTP/1.1, Upgrade: websocket, Connection:
; upgrade, Sec-WebSocket-Version: 13, a Sec-WebSocket-Key of 16 bytes:
; else 426 or 400, the request answered as any other), answers 101 with
; its Sec-WebSocket-Accept, and from then on reads frames. Each whole
; message (a frame, or the fragments of one, unmasked and put together) is
; given to the message function:
;
;   rdi = where an answer may go, esi = room there
;   rdx = the message, ecx = its length, r8d = 1 text, 2 binary
;
; which returns eax = the answer's opcode (1 text, 2 binary, 0 no answer),
; edx = its length, rcx = 0 when it is where rdi pointed, or where it is
; (the message itself, the module's memory). It keeps rbx, rbp, r12-r15 and
; must not block. Pings are answered with pongs, pongs dropped, a close
; answered with a close (its code) and the connection closed after it. What
; breaks the protocol (an unmasked frame, reserved bits, a bad opcode, a
; control frame too long or fragmented, fragments out of order, text that is
; not UTF-8) is closed with 1002 or 1007; a message past WS_BIG_MAX with 1009.
; Every frame that came whole in a read is answered in one send.
;
; While it waits for frames a connection holds no buffer (epoll: lent ones,
; proxy.inc), as one between requests.
;
; A message whose frames do not fit IN moves to a spool of the worker's
; (WSB_N, address space taken at the worker's start): read there until it is whole,
; answered there (the module's answer, when it lies in the message, gets its
; head written in front of it and goes in a send of its own, after what OUT
; holds), and what came after it goes back to IN. With no spool free it is
; closed with 1009, as one past WS_BIG_MAX is.

HS_WS_UP	:= 59		; the 101 going out
HS_WS		:= 60		; reading frames
HS_WS_SEND	:= 61		; answers going out
HS_WS_CLOSE	:= 62		; our close going out: then the connection is closed
H_WSFN		:= H_RREMAIN	; q: the module's message function (no response body here)
WS_MSG_MAX	:= H_IN_CAP - 14	; a message and its frames' heads fit IN
WS_OUT_CAP	:= H_OUT_CAP - 16	; (HB_TAIL at OUT's end)
HS_WS_BIG	:= 68		; reading a message's frames into its spool
WS_BIG_MAX	:= 1 shl 20	; a message's bytes, at most
WS_CTL_MAX	:= 8192		; control frames among one message's fragments (their pongs fit OUT)
WSB_N		:= 32		; a worker's spools
WSB_CAP		:= WS_BIG_MAX + (64 shl 10)	; a spool's frames: the message, heads, control frames
WSB_OVER	:= 16		; spooled messages closed for size, halved each tick: past it no spool
				; is lent (a flood of them reads WS_BIG_MAX a connection, and new
				; connections wait behind it); a message must fit IN until it cools
WSB_GIVE	:= 256 shl 10	; past this, a spool's pages go back once it stayed free a tick
; a spool
WB_SESS		:= 0		; d: whose, -1 free
WB_GEN		:= 4		; d
WB_LEN		:= 8		; d: frames' bytes in
WB_DONE		:= 12		; d: the message answered, its bytes (dropped once its answer is out)
WB_SENDN	:= 16		; d: its answer's bytes, to send; 0 none
WB_HI		:= 20		; d: the most it held
WB_SENDP	:= 24		; q: its answer
WB_RES		:= 32		; d: the most it held since its pages last went back
WB_AGED		:= 36		; d: free at a tick already (wsb_tick)
WB_DATA		:= 64		; (32 bytes before it free: an answer's head goes in front of a message)
WSB_SLOT	:= (WB_DATA + WSB_CAP + 4095) and not 4095

bss
	align 8
end bss
hot
	align 8
	g_mod_wsfn	dq ?		; set by a handler that returns 101
end hot
bss
	g_ws_close	dd ?		; ws_frames: the close code to send, 0 none
	g_ws_closing	dd ?		; and the connection ends after it
	g_ws_mmax	dd ?		; ws_scan: a message's bytes, at most
	g_ws_fmax	dd ?		; and its frames' (past either: 1009)
	g_ws_need	dd ?		; ws_scan, 0 (not all here): the bytes it needs at least
	g_ws_ctl	dd ?		; ws_scan: control frames' bytes among fragments
	g_ws_big	dd ?		; ws_message: 1 for a message in a spool
	align 8
	g_ws_lo		dq ?		; and where an answer's head may start, at the lowest
	g_ws_hi		dq ?		; and its frames' end
	g_ws_bigp	dq ?		; ws_message: an answer in the spool, its head in front
	g_ws_bign	dd ?		; and its bytes (0 none)
	g_wsb_top	dd ?
	g_wsb_over	dd ?		; spooled messages closed for size (WSB_OVER)
	g_wsb_base	dq ?		; the spools, 0 none (no handlers, or no memory)
	g_wsb_free	rd WSB_N
	g_wsb_of	rb 1 shl 20	; a session's spool + 1, 0 none
end bss

cstring ws_guid, '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
cstring ws_n_upgrade, 'upgrade'
cstring ws_n_conn, 'connection'
cstring ws_n_ver, 'sec-websocket-version'
cstring ws_n_key, 'sec-websocket-key'
cstring ws_426, 'Upgrade: websocket',13,10,'Connection: Upgrade',13,10,'Sec-WebSocket-Version: 13',13,10
cstring ws_101a, 'HTTP/1.1 101 Switching Protocols',13,10,'Upgrade: websocket',13,10,'Connection: Upgrade',13,10,'Sec-WebSocket-Accept: '

; ---------------------------------------------------------------- upgrade

; rsi/ecx = a field's value, rdi/edx = a token (lowercase): ZF when the
; value's comma-separated list has it (case aside).
ws_has_token:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	mov	r13d,edx
	lea	rbx,[rsi+rcx]			; the end
.item:
	cmp	rsi,rbx
	jae	.no
	movzx	eax,byte [rsi]
	cmp	al,' '
	je	.skip
	cmp	al,9
	je	.skip
	cmp	al,','
	je	.skip
	; an item: up to ',' (trailing spaces aside)
	mov	rdi,rsi
@@:
	cmp	rsi,rbx
	jae	@f
	cmp	byte [rsi],','
	je	@f
	inc	rsi
	jmp	@b
@@:
	mov	rcx,rsi				; its end, spaces off
@@:
	cmp	rcx,rdi
	jbe	.item
	cmp	byte [rcx-1],' '
	je	.trim
	cmp	byte [rcx-1],9
	jne	@f
.trim:
	dec	rcx
	jmp	@b
@@:
	sub	rcx,rdi
	cmp	ecx,r13d
	jne	.item
	push	rsi
	mov	rsi,r12
	mov	edx,r13d
	call	mem_eq_nocase
	pop	rsi
	test	eax,eax
	jz	.item
	cmp	eax,eax				; ZF
	jmp	.out
.skip:
	inc	rsi
	jmp	.item
.no:
	or	eax,1				; NZ
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

; mod_request: the handler returned 101. ebx = session, r15 = record.
mod_ws:
	mov	rax,[g_mod_wsfn]
	test	rax,rax
	jz	.broken
	mov	[r15+H_WSFN],rax
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S
	jnz	.bad				; (RFC 8441's CONNECT is not this one)
	test	dword [r15+H_FLAGS],HX_HTTP10
	jnz	.bad
	cmp	dword [g_hm+HM_MLEN],3
	jne	.bad
	mov	rax,[g_hm+HM_METHOD]
	cmp	word [rax],'GE'
	jne	.bad
	cmp	byte [rax+2],'T'
	jne	.bad
	lea	rdi,[ws_n_upgrade]
	mov	esi,ws_n_upgrade.len
	call	limit_find
	test	ecx,ecx
	jz	.upgrade_required
	lea	rdi,[.websocket]
	mov	edx,9
	call	ws_has_token
	jne	.upgrade_required
	lea	rdi,[ws_n_conn]
	mov	esi,ws_n_conn.len
	call	limit_find
	lea	rdi,[ws_n_upgrade]
	mov	edx,ws_n_upgrade.len
	call	ws_has_token
	jne	.upgrade_required
	lea	rdi,[ws_n_ver]
	mov	esi,ws_n_ver.len
	call	limit_find
	cmp	ecx,2
	jne	.upgrade_required
	cmp	word [rsi],'13'
	jne	.upgrade_required
	lea	rdi,[ws_n_key]
	mov	esi,ws_n_key.len
	call	limit_find
	cmp	ecx,24				; 16 bytes, base64
	jne	.bad
	push	rsi
	sub	rsp,32
	mov	rdi,rsp
	mov	edx,ecx
	call	base64_decode
	add	rsp,32
	pop	rsi
	cmp	rax,16
	jne	.bad
	; the answer: Sec-WebSocket-Accept = base64(SHA-1(key . GUID))
	sub	rsp,96
	mov	rdi,rsp				; key . GUID (60 bytes)
	mov	ecx,24
	rep	movsb
	lea	rsi,[ws_guid]
	mov	ecx,ws_guid.len
	rep	movsb
	lea	rdi,[rsp+64]
	mov	rsi,rsp
	mov	edx,24 + ws_guid.len
	call	sha1
	push	rbx
	push	r15
	call	mod_used_up			; (what came after the head: the frames')
	pop	r15
	pop	rbx
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_OUT]
	lea	rsi,[ws_101a]
	mov	ecx,ws_101a.len
	rep	movsb
	lea	rsi,[rsp+64]
	mov	edx,20
	call	base64_encode
	mov	dword [rdi],0x0A0D0A0D
	add	rdi,4
	add	rsp,96
	or	dword [r15+H_FLAGS],HX_SELF or HX_STARTED
	mov	dword [r15+H_STATUS],101
	push	rdi
	mov	edi,101
	mov	esi,5
	call	http_count
	mov	edi,ebx
	call	ph_disarm			; (a WebSocket waits as long as it likes)
	call	hms_upgrade			; (a multishot read stops: frames are not
	pop	rsi				; heads, mshot.inc); the answer's end
	h_rec
	mov	dword [r15+H_STATE],HS_WS_UP
	mov	rdi,[r15+H_BUF]
	add	rdi,HB_OUT
	sub	rsi,rdi
	mov	ecx,SIDE_CLIENT
	jmp	h_send
.upgrade_required:
	lea	rax,[ws_426]
	mov	[g_mod_xh],rax
	mov	dword [g_mod_xhlen],ws_426.len
	mov	eax,426
	jmp	.answer
.bad:
	mov	eax,400
.answer:
	xor	edx,edx
	xor	ecx,ecx
	xor	esi,esi
	push	rax
	call	mod_used_up
	pop	rax
	xor	edx,edx
	xor	ecx,ecx
	xor	esi,esi
	jmp	mod_answer
.broken:
	mov	edi,500
	jmp	http_error
.websocket	db 'websocket'

; the 101 is out: frames from now on
ws_upgraded:
	h_rec
	mov	esi,1
	call	alog_exchange			; the 101 exchange; then frames, unlogged
	h_rec
	and	dword [r15+H_FLAGS],not (HX_SELF or HX_STARTED)
	jmp	ws_frames

; an answer is out (or our close)
ws_sent:
	h_rec
	jmp	ws_frames

ws_closed:
	call	wsb_drop
	mov	edi,ebx
	jmp	session_close

; bytes came (rax: how many, 0 at the end, negative on an error)
ws_in:
	h_rec
	test	rax,rax
	jle	ws_closed
	add	[r15+H_INLEN],eax
; ebx = session: the whole frames in IN answered, then a send, or a read.
ws_frames:
	h_rec
	call	wsb_mine
	jnc	ws_big				; a message in its spool
	push	r12
	push	r13
	push	r14
	mov	dword [g_ws_close],0
	mov	dword [g_ws_closing],0
	mov	r12,[r15+H_BUF]
	lea	r13,[r12+HB_OUT]		; where answers go
	mov	dword [g_ws_mmax],WS_BIG_MAX
	mov	dword [g_ws_fmax],WSB_CAP
	cmp	ebx,1 shl 20
	jb	.next
	mov	dword [g_ws_mmax],WS_MSG_MAX	; (no spool for it: IN is all)
	mov	dword [g_ws_fmax],H_IN_CAP
.next:
	mov	eax,[r15+H_INOFF]
	mov	ecx,[r15+H_INLEN]
	sub	ecx,eax
	jz	.done
	lea	rsi,[r12+HB_IN+rax]		; a message, its frames whole?
	; The usual message, read at once: one frame, FIN, text or binary, no
	; RSV, masked, under 126 bytes, all here. Unmasked in ymm registers
	; straight to where its echo goes (OUT, after a 2-byte head), checked
	; ASCII there for text (anything else: ws_scan and ws_message), no
	; stores of the tail in pieces read back at once. The module's function
	; then as ws_message calls it.
	cmp	ecx,6
	jb	.scan
	movzx	edx,word [rsi]
	cmp	dl,0x81
	je	@f
	cmp	dl,0x82
	jne	.scan
@@:
	test	dh,0x80
	jz	.scan				; (unmasked: refused there)
	mov	r9d,edx
	shr	r9d,8
	and	r9d,0x7F
	cmp	r9d,126
	jae	.scan
	lea	r14d,[r9+6]			; the frame's bytes
	cmp	r14d,ecx
	ja	.scan
	mov	rax,r13				; room: the frame, the head, the stores'
	sub	rax,r12				; overrun
	sub	rax,HB_OUT
	add	rax,r14
	add	rax,48
	cmp	rax,WS_OUT_CAP
	ja	.scan
	vpbroadcastd ymm1,[rsi+2]
	lea	rdi,[r13+2]
	xor	r10d,r10d			; non-ASCII bytes seen (bits)
	xor	ecx,ecx
.fu_chunk:
	cmp	ecx,r9d
	jae	.fu_done
	vpxor	ymm0,ymm1,[rsi+rcx+6]
	vmovdqu	[rdi+rcx],ymm0
	vpmovmskb eax,ymm0
	mov	r11d,r9d
	sub	r11d,ecx			; the bytes of this chunk that are its
	cmp	r11d,32
	jae	@f
	bzhi	eax,eax,r11d
@@:
	or	r10d,eax
	add	ecx,32
	jmp	.fu_chunk
.fu_done:
	vzeroupper
	and	edx,15
	cmp	edx,1
	jne	@f
	test	r10d,r10d
	jnz	.scan				; (text past ASCII: the whole UTF-8 check)
@@:
	hms_rec	r8				; (as hms_ws_seen for such a frame)
	test	byte [r8+HMS_FL],HMF_ONE
	jnz	@f
	or	byte [r8+HMS_FL],HMF_OK
@@:
	mov	r8d,edx				; 1 text, 2 binary
	mov	rdx,rdi				; the message
	mov	ecx,r9d
	add	rdi,r9				; an answer goes after it
	lea	rsi,[r12+HB_OUT+WS_OUT_CAP]
	sub	rsi,rdi
	call	qword [r15+H_WSFN]		; (keeps rbx, rbp, r12-r15)
	test	eax,eax
	jz	.fu_next			; nothing to answer
	cmp	eax,2
	ja	.fu_1011
	mov	edx,edx
	lea	rdi,[r13+2]
	test	rcx,rcx
	jnz	@f
	lea	rcx,[rdi+r14-6]			; (written where it was told)
@@:
	lea	r8,[r12+HB_OUT+WS_OUT_CAP]
	sub	r8,r13
	sub	r8,4
	cmp	rdx,r8
	ja	.fu_1011			; (more than the room)
	or	al,0x80
	mov	[r13],al
	cmp	edx,126
	jb	@f
	mov	byte [r13+1],126
	mov	eax,edx
	xchg	al,ah
	mov	[r13+2],ax
	add	rdi,2
	jmp	.fu_move
@@:
	mov	[r13+1],dl
	cmp	rcx,rdi
	je	.fu_placed			; (the message itself: the echo)
.fu_move:
	mov	rsi,rcx				; its bytes to after the head: forwards
	mov	ecx,edx				; unless they lie just below and over
	cmp	rsi,rdi
	jae	.fu_fwd
	lea	rax,[rsi+rcx]
	cmp	rax,rdi
	jbe	.fu_fwd
	lea	rsi,[rsi+rcx-1]			; backwards
	lea	rdi,[rdi+rcx-1]
	std
	rep	movsb
	cld
	jmp	.fu_placed
.fu_fwd:
	rep	movsb
.fu_placed:
	lea	r13,[r13+2+rdx]
	cmp	edx,126
	jb	.fu_next
	add	r13,2
.fu_next:
	add	[r15+H_INOFF],r14d
	jmp	.next
.fu_1011:
	mov	dword [g_ws_close],1011
	jmp	.close_now
.scan:
	mov	eax,[r15+H_INOFF]
	mov	ecx,[r15+H_INLEN]
	sub	ecx,eax
	lea	rsi,[r12+HB_IN+rax]
	call	ws_scan				; eax = its bytes (0 not all here), edx = flags
	test	eax,eax
	jz	.partial
	js	.proto				; (-code: closed with it)
	mov	r14d,eax
	mov	ecx,[r15+H_INOFF]		; what it is: read multishot or not (mshot.inc)
	mov	al,[r12+HB_IN+rcx]
	mov	ecx,r14d
	call	hms_ws_seen
	; room for the answer, at most its length and a head
	mov	rax,r13
	sub	rax,r12
	sub	rax,HB_OUT
	add	rax,r14
	add	rax,16
	cmp	rax,WS_OUT_CAP
	ja	.send				; (the rest after this send)
	mov	eax,[r15+H_INOFF]
	lea	rsi,[r12+HB_IN+rax]
	mov	ecx,r14d
	call	ws_message			; r13 past what it answers; CF: closing
	jc	.close_now
	add	[r15+H_INOFF],r14d
	jmp	.next
.partial:
	; not all here: room for it?
	mov	eax,[r15+H_INOFF]
	test	eax,eax
	jz	.full
	mov	ecx,[r15+H_INLEN]		; to the front
	sub	ecx,eax
	lea	rsi,[r12+HB_IN+rax]
	lea	rdi,[r12+HB_IN]
	mov	[r15+H_INLEN],ecx
	mov	dword [r15+H_INOFF],0
	rep	movsb
.full:
	cmp	dword [g_ws_need],H_IN_CAP
	jbe	.done
	; more than IN takes: to a spool
	call	wsb_take
	jc	.too_big
	wsb_ptr
	mov	ecx,[r15+H_INLEN]
	mov	[rax+WB_LEN],ecx
	mov	[rax+WB_HI],ecx
	lea	rdi,[rax+WB_DATA]
	lea	rsi,[r12+HB_IN]
	rep	movsb
	xor	eax,eax
	mov	[r15+H_INLEN],eax
	mov	[r15+H_INOFF],eax
	lea	rax,[r12+HB_OUT]
	cmp	r13,rax
	jne	.send				; (the answers before it first)
	movzx	eax,byte [g_wsb_of+rbx]
	dec	eax
	pop	r14
	pop	r13
	pop	r12
	jmp	ws_big
.too_big:
	mov	dword [g_ws_close],1009		; a message past what okena takes
	jmp	.close_now
.proto:
	neg	eax
	mov	[g_ws_close],eax
.close_now:
	; our close (its code) after what was answered, then the end
	mov	eax,[g_ws_close]
	test	eax,eax
	jz	.send_close			; (the client's close answered already)
	mov	word [r13],0x0288		; FIN close, 2 bytes
	xchg	al,ah
	mov	[r13+2],ax
	add	r13,4
.send_close:
	mov	dword [r15+H_STATE],HS_WS_CLOSE
	jmp	.out_send
.done:
	mov	eax,[r15+H_INLEN]		; all answered: from the front again
	cmp	eax,[r15+H_INOFF]
	jne	@f
	mov	dword [r15+H_INLEN],0
	mov	dword [r15+H_INOFF],0
@@:
	lea	rax,[r12+HB_OUT]
	cmp	r13,rax
	jne	.send
	; nothing to send: read
	mov	dword [r15+H_STATE],HS_WS
	pop	r14
	pop	r13
	pop	r12
	mov	eax,[r15+H_INLEN]
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_IN+rax]
	mov	esi,H_IN_CAP
	sub	esi,eax
	mov	ecx,SIDE_CLIENT
	mov	byte [g_h_pf],1			; (its echoes are out: the next frame is
	jmp	h_recv				; rarely there yet, io_uring polls first)
.send:
	mov	dword [r15+H_STATE],HS_WS_SEND
.out_send:
	lea	rdi,[r12+HB_OUT]
	mov	rsi,r13
	sub	rsi,rdi
	pop	r14
	pop	r13
	pop	r12
	mov	ecx,SIDE_CLIENT
	jmp	h_send

; rsi = IN's next byte, ecx = bytes there: eax = the bytes of the next
; message (its frames, and control frames among its fragments), 0 when not
; all here, -code when it breaks the protocol (1002) or is too large (1009).
; Nothing is changed. Keeps rbx, r12-r15.
ws_scan:
	push	rbx
	push	rbp
	mov	rbp,rsi
	lea	r11,[rsi+rcx]			; the end
	xor	r10d,r10d			; message bytes so far
	xor	r9d,r9d				; 1 within a fragmented message
	mov	dword [g_ws_ctl],0
.frame:
	lea	r8,[rsi+2]
	cmp	r8,r11
	ja	.short
	movzx	eax,byte [rsi]
	movzx	edx,byte [rsi+1]
	test	al,0x70
	jnz	.p1002				; reserved bits (no extension agreed)
	test	dl,0x80
	jz	.p1002				; a client's frame is masked
	mov	ecx,edx
	and	ecx,127
	mov	ebx,6				; head: 2, the key 4
	cmp	ecx,126
	jb	.len
	je	.l16
	lea	r8,[rsi+10]
	cmp	r8,r11
	ja	.short
	mov	rcx,[rsi+2]
	bswap	rcx
	mov	ebx,14
	mov	r8d,[g_ws_mmax]
	cmp	rcx,r8
	ja	.p1009
	cmp	ecx,65536
	jb	.p1002				; (minimal length: RFC 6455 5.2)
	jmp	.len
.l16:
	lea	r8,[rsi+4]
	cmp	r8,r11
	ja	.short
	movzx	ecx,word [rsi+2]
	xchg	cl,ch
	mov	ebx,8
	cmp	ecx,126
	jb	.p1002
.len:
	mov	edx,eax
	and	edx,15				; the opcode
	cmp	edx,8
	jae	.control
	cmp	edx,3
	jae	.p1002				; 3-7 reserved
	test	edx,edx
	jnz	.data
	test	r9d,r9d				; a continuation: only within a message
	jz	.p1002
	jmp	.data_ok
.data:
	test	r9d,r9d				; a new message within one: no
	jnz	.p1002
.data_ok:
	add	r10d,ecx
	cmp	r10d,[g_ws_mmax]
	ja	.p1009
	lea	r8,[rsi+rbx]
	add	r8,rcx
	cmp	r8,r11
	ja	.short
	mov	rsi,r8
	test	al,0x80
	jz	.more				; FIN not set: fragments follow
	mov	eax,esi
	sub	eax,ebp
	pop	rbp
	pop	rbx
	ret
.more:
	mov	r9d,1
	jmp	.frame
.control:
	cmp	edx,10
	ja	.p1002				; 11-15 reserved
	test	al,0x80
	jz	.p1002				; never fragmented
	cmp	ecx,125
	ja	.p1002
	test	r9d,r9d
	jz	@f
	lea	r8d,[rcx+2]			; among fragments: its pong goes in OUT
	add	[g_ws_ctl],r8d
	cmp	dword [g_ws_ctl],WS_CTL_MAX
	ja	.p1008
@@:
	lea	r8,[rsi+rbx]
	add	r8,rcx
	cmp	r8,r11
	ja	.short
	mov	rsi,r8
	test	r9d,r9d
	jnz	.frame				; among fragments: part of the message's span
	mov	eax,esi				; alone: its own
	sub	eax,ebp
	pop	rbp
	pop	rbx
	ret
.short:
	; r8 = where what is known of it ends: it could still fit? wait
	sub	r8,rbp
	mov	eax,[g_ws_fmax]
	cmp	r8,rax
	ja	.p1009
	mov	[g_ws_need],r8d
	xor	eax,eax
	pop	rbp
	pop	rbx
	ret
.p1002:
	mov	eax,-1002
	pop	rbp
	pop	rbx
	ret
.p1008:
	mov	eax,-1008
	pop	rbp
	pop	rbx
	ret
.p1009:
	mov	eax,-1009
	pop	rbp
	pop	rbx
	ret

; rsi = the frame's payload, ecx = its length, edx = the key: unmasked in
; place. Keeps everything but rdx.
ws_unmask:
	push	rax
	push	rcx
	push	rsi
	mov	eax,edx
	shl	rdx,32
	or	rdx,rax				; the key, twice
@@:
	cmp	ecx,8
	jb	@f
	xor	[rsi],rdx
	add	rsi,8
	sub	ecx,8
	jmp	@b
@@:
	; under 8 left: 4, 2 and 1 at a time (the key repeats every 4 bytes:
	; after 4 it is where it was, after 2 turned by 16 bits)
	test	ecx,4
	jz	@f
	xor	[rsi],edx
	add	rsi,4
@@:
	test	ecx,2
	jz	@f
	xor	[rsi],dx
	add	rsi,2
	ror	rdx,16
@@:
	test	ecx,1
	jz	@f
	xor	[rsi],dl
@@:
	pop	rsi
	pop	rcx
	pop	rax
	ret

; rsi = a message's frames (ws_scan said them whole), ecx = their bytes;
; r13 = where answers go (r12 = the session's buffers): the message's answer
; and its control frames' answers, r13 past them. CF: a close (g_ws_close:
; our code, 0 when the client's close is answered at r13 already). Keeps
; rbx, r12, r14, r15.
WM_END		:= 0		; q: the frames' end
WM_START	:= 8		; q: the message's first byte, 0 none yet
WM_AT		:= 16		; q: where the next payload goes
WM_OP		:= 24		; d: its opcode
WM_SIZE		:= 32
ws_message:
	push	rbp
	push	r14
	push	r15
	sub	rsp,WM_SIZE
	mov	rbp,rsi				; the next frame
	lea	rax,[rsi+rcx]
	mov	[rsp+WM_END],rax
	mov	qword [rsp+WM_START],0
	mov	dword [rsp+WM_OP],0
.frame:
	cmp	rbp,[rsp+WM_END]
	jae	.whole
	movzx	eax,byte [rbp]
	movzx	ecx,byte [rbp+1]
	and	ecx,127
	lea	rsi,[rbp+2]
	cmp	ecx,126
	jb	.key
	je	.l16
	mov	rcx,[rbp+2]
	bswap	rcx
	lea	rsi,[rbp+10]
	jmp	.key
.l16:
	movzx	ecx,word [rbp+2]
	xchg	cl,ch
	lea	rsi,[rbp+4]
.key:
	mov	edx,[rsi]
	add	rsi,4
	call	ws_unmask
	lea	rbp,[rsi+rcx]			; the next frame
	mov	edx,eax
	and	edx,15
	cmp	edx,8
	jae	.control
	cmp	qword [rsp+WM_START],0
	jne	.append
	mov	[rsp+WM_START],rsi		; the first: where the message starts
	mov	[rsp+WM_OP],edx
	add	rsi,rcx
	mov	[rsp+WM_AT],rsi
	jmp	.frame
.append:
	mov	rdi,[rsp+WM_AT]			; after the payloads before it (always
	rep	movsb				; to lower addresses: forwards is safe)
	mov	[rsp+WM_AT],rdi
	jmp	.frame
.control:
	cmp	edx,9
	je	.ping
	cmp	edx,10
	je	.frame				; a pong: nothing
	; a close: its code back, then the end
	cmp	ecx,1
	je	.c1002
	jb	.close_empty
	movzx	eax,word [rsi]
	xchg	al,ah
	cmp	eax,1000
	jb	.c1002
	cmp	eax,1004
	jb	.code_ok
	cmp	eax,1007
	jb	.c1002				; 1004-1006: never on the wire
	cmp	eax,1012
	jb	.code_ok
	cmp	eax,3000
	jb	.c1002
	cmp	eax,5000
	jae	.c1002
.code_ok:
	push	rsi
	push	rcx
	add	rsi,2				; its reason: UTF-8
	sub	ecx,2
	call	ws_utf8
	pop	rcx
	pop	rsi
	jc	.c1007
	mov	word [r13],0x0288
	mov	ax,[rsi]
	mov	[r13+2],ax
	add	r13,4
	jmp	.closing
.close_empty:
	mov	word [r13],0x0088
	add	r13,2
.closing:
	mov	dword [g_ws_close],0
	jmp	.cf
.c1002:
	mov	dword [g_ws_close],1002
	jmp	.cf
.c1007:
	mov	dword [g_ws_close],1007
	jmp	.cf
.c1011:
	mov	dword [g_ws_close],1011
.cf:
	add	rsp,WM_SIZE
	pop	r15
	pop	r14
	pop	rbp
	stc
	ret
.ping:
	mov	byte [r13],0x8A			; its pong, the same payload
	mov	[r13+1],cl
	lea	rdi,[r13+2]
	rep	movsb
	mov	r13,rdi
	jmp	.frame
.whole:
	mov	rdx,[rsp+WM_START]
	test	rdx,rdx
	jz	.out				; control frames only
	mov	rcx,[rsp+WM_AT]
	sub	rcx,rdx				; its length
	cmp	dword [rsp+WM_OP],1
	jne	.call
	push	rdx
	push	rcx
	mov	rsi,rdx
	call	ws_utf8				; text: UTF-8, or 1007
	pop	rcx
	pop	rdx
	jc	.c1007
.call:
	lea	rdi,[r13+4]			; (room for the longest head it needs)
	lea	rsi,[r12+HB_OUT+WS_OUT_CAP]
	sub	rsi,rdi
	mov	r8d,[rsp+WM_OP]
	mov	r14,rsi				; the room
	push	rbx
	push	r12
	push	r13
	h_rec
	call	qword [r15+H_WSFN]
	pop	r13
	pop	r12
	pop	rbx
	test	eax,eax
	jz	.out				; nothing to answer
	cmp	eax,2
	ja	.c1011
	mov	edx,edx
	cmp	dword [g_ws_big],0
	je	.room
	; a message in a spool: an answer that lies in it is sent from there,
	; its head written in front of it
	test	rcx,rcx
	jz	.room
	cmp	rcx,[g_ws_lo]
	jb	.room
	lea	rdi,[rcx+rdx]
	cmp	rdi,[g_ws_hi]
	ja	.room
	or	al,0x80
	mov	r8d,2
	cmp	edx,126
	jb	@f
	mov	r8d,4
	cmp	edx,65536
	jb	@f
	mov	r8d,10
@@:
	mov	rdi,rcx
	sub	rdi,r8
	cmp	rdi,[g_ws_lo]
	jb	.c1011
	mov	[rdi],al
	cmp	r8d,2
	jne	@f
	mov	[rdi+1],dl
	jmp	.big_head
@@:
	cmp	r8d,4
	jne	@f
	mov	byte [rdi+1],126
	mov	eax,edx
	xchg	al,ah
	mov	[rdi+2],ax
	jmp	.big_head
@@:
	mov	byte [rdi+1],127
	mov	rax,rdx
	bswap	rax
	mov	[rdi+2],rax
.big_head:
	mov	[g_ws_bigp],rdi
	add	edx,r8d
	mov	[g_ws_bign],edx
	jmp	.out
.room:
	cmp	rdx,r14
	ja	.c1011				; (a module that says more than room)
	or	al,0x80
	mov	[r13],al
	cmp	edx,126
	jb	.short
	mov	byte [r13+1],126
	mov	eax,edx
	xchg	al,ah
	mov	[r13+2],ax
	lea	rdi,[r13+4]
	test	rcx,rcx
	jz	.in_place			; (written where it goes)
	mov	rsi,rcx
	mov	ecx,edx
	rep	movsb
	mov	r13,rdi
	jmp	.out
.in_place:
	add	rdi,rdx
	mov	r13,rdi
	jmp	.out
.short:
	mov	[r13+1],dl
	lea	rdi,[r13+2]
	test	rcx,rcx
	jnz	@f
	lea	rcx,[r13+4]			; written 2 bytes further: moved back
@@:
	mov	rsi,rcx
	mov	ecx,edx
	; under 126 bytes: two loads that overlap, then the stores (the
	; message moved back 2 bytes onto itself is safe so: every byte is
	; read before any is written). rep movsb's start was most of an echo's
	; time in ws_message
	cmp	ecx,16
	ja	.s32
	cmp	ecx,8
	jae	.s16
	cmp	ecx,4
	jae	.s8
	test	ecx,ecx
	jz	.s_done
	mov	r10d,ecx
	shr	r10d,1
	movzx	eax,byte [rsi]
	movzx	r8d,byte [rsi+rcx-1]
	movzx	r9d,byte [rsi+r10]
	mov	[rdi],al
	mov	[rdi+r10],r9b
	mov	[rdi+rcx-1],r8b
	jmp	.s_done
.s8:
	mov	eax,[rsi]
	mov	r8d,[rsi+rcx-4]
	mov	[rdi],eax
	mov	[rdi+rcx-4],r8d
	jmp	.s_done
.s16:
	mov	rax,[rsi]
	mov	r8,[rsi+rcx-8]
	mov	[rdi],rax
	mov	[rdi+rcx-8],r8
	jmp	.s_done
.s32:
	cmp	ecx,32
	ja	.s_long
	vmovdqu	xmm0,[rsi]
	vmovdqu	xmm1,[rsi+rcx-16]
	vmovdqu	[rdi],xmm0
	vmovdqu	[rdi+rcx-16],xmm1
	jmp	.s_done
.s_long:
	rep	movsb
	mov	r13,rdi
	jmp	.out
.s_done:
	add	rdi,rcx
	mov	r13,rdi
.out:
	add	rsp,WM_SIZE
	pop	r15
	pop	r14
	pop	rbp
	clc
	ret

; rsi = bytes, ecx = how many: CF unless they are UTF-8 (RFC 3629: no
; overlong forms, no surrogates, nothing past U+10FFFF). Keeps rbx, r12-r15.
ws_utf8:
	lea	rdx,[rsi+rcx]
	mov	r8,0x8080808080808080
	; all ASCII, the usual text: whole words, then the last bytes in one
	; look (words that overlap what was seen), not one at a time
	cmp	ecx,8
	jb	.small
.words:
	lea	rax,[rsi+8]
	cmp	rax,rdx
	ja	.tail8
	test	[rsi],r8
	jnz	.byte
	add	rsi,8
	jmp	.words
.tail8:
	test	[rdx-8],r8
	jz	.ok
	jmp	.byte
.small:
	cmp	ecx,4
	jb	.tiny
	mov	eax,[rsi]
	or	eax,[rdx-4]
	test	eax,0x80808080
	jz	.ok
	jmp	.byte
.tiny:
	test	ecx,ecx
	jz	.ok
	mov	al,[rsi]
	or	al,[rdx-1]
	shr	ecx,1
	or	al,[rsi+rcx]
	test	al,0x80
	jz	.ok
	jmp	.byte
.ascii:
	lea	rax,[rsi+8]
	cmp	rax,rdx
	ja	.byte
	test	[rsi],r8
	jnz	.byte
	add	rsi,8
	jmp	.ascii
.byte:
	cmp	rsi,rdx
	jae	.ok
	movzx	eax,byte [rsi]
	cmp	al,0x80
	jae	.multi
	inc	rsi
	jmp	.ascii
.multi:
	cmp	al,0xC2
	jb	.bad				; continuation, or overlong 2-byte lead
	cmp	al,0xE0
	jb	.two
	cmp	al,0xF0
	jb	.three
	cmp	al,0xF5
	jae	.bad
	; four: F0 90-BF, F4 80-8F, else 80-BF
	lea	r9,[rsi+4]
	cmp	r9,rdx
	ja	.bad
	movzx	ecx,byte [rsi+1]
	cmp	al,0xF0
	jne	@f
	cmp	cl,0x90
	jb	.bad
@@:
	cmp	al,0xF4
	jne	@f
	cmp	cl,0x8F
	ja	.bad
@@:
	call	.cont1
	jc	.bad
	movzx	ecx,byte [rsi+2]
	call	.cont1
	jc	.bad
	movzx	ecx,byte [rsi+3]
	call	.cont1
	jc	.bad
	add	rsi,4
	jmp	.ascii
.three:
	lea	r9,[rsi+3]
	cmp	r9,rdx
	ja	.bad
	movzx	ecx,byte [rsi+1]
	cmp	al,0xE0
	jne	@f
	cmp	cl,0xA0				; overlong
	jb	.bad
@@:
	cmp	al,0xED
	jne	@f
	cmp	cl,0x9F				; surrogates
	ja	.bad
@@:
	call	.cont1
	jc	.bad
	movzx	ecx,byte [rsi+2]
	call	.cont1
	jc	.bad
	add	rsi,3
	jmp	.ascii
.two:
	lea	r9,[rsi+2]
	cmp	r9,rdx
	ja	.bad
	movzx	ecx,byte [rsi+1]
	call	.cont1
	jc	.bad
	add	rsi,2
	jmp	.ascii
; cl a continuation byte (80-BF)? CF when not
.cont1:
	and	ecx,0xC0
	cmp	ecx,0x80
	jne	.cont_bad
	clc
	ret
.cont_bad:
	stc
	ret
.ok:
	clc
	ret
.bad:
	stc
	ret

; ------------------------------------------------------------ the spools

macro wsb_ptr
	imul	rax,rax,WSB_SLOT
	add	rax,[g_wsb_base]
end macro

; CF unless session ebx has a spool (that names it still); eax = its index.
; A spool left by a session gone is let go here. Keeps rbx, r12-r15.
wsb_mine:
	cmp	ebx,1 shl 20
	jae	.no
	movzx	eax,byte [g_wsb_of+rbx]
	test	eax,eax
	jz	.no
	dec	eax
	push	rax
	wsb_ptr
	mov	rdx,rax
	sess_ptr
	mov	ecx,[rax+S_GEN]
	pop	rax
	cmp	[rdx+WB_SESS],ebx
	jne	.stale
	cmp	[rdx+WB_GEN],ecx
	jne	.stale
	clc
	ret
.stale:
	mov	byte [g_wsb_of+rbx],0		; (another session's, or one gone)
	cmp	[rdx+WB_SESS],ebx
	jne	.no
	call	wsb_put
.no:
	stc
	ret

; Worker: the spools' address space, when the plan has handlers (a module's
; WebSocket); pages come with use.
wsb_worker_init:
	cmp	dword [g_plan_mods],0
	je	.out
	xor	edi,edi
	mov	esi,WSB_SLOT * WSB_N
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	ja	.out				; (none: such messages get 1009)
	mov	[g_wsb_base],rax
	mov	ecx,WSB_N
	mov	[g_wsb_top],ecx
.each:
	dec	ecx
	js	.out
	mov	[g_wsb_free+rcx*4],ecx
	mov	eax,ecx
	wsb_ptr
	mov	dword [rax+WB_SESS],-1
	jmp	.each
.out:
	ret

; session ebx: a spool (eax its index, g_wsb_of set), CF none. When none is
; free, those of sessions gone are let go. Keeps rbx, r12-r15.
wsb_take:
	cmp	ebx,1 shl 20
	jae	.none
	cmp	dword [g_wsb_over],WSB_OVER
	jae	.none
	cmp	qword [g_wsb_base],0
	je	.none
.have:
	cmp	dword [g_wsb_top],0
	jne	.take
	push	rbx
	push	r12
	xor	r12d,r12d
.sweep:
	cmp	r12d,WSB_N
	jae	.swept
	mov	eax,r12d
	wsb_ptr
	mov	r8,rax
	mov	ebx,[r8+WB_SESS]
	cmp	ebx,-1
	je	.next
	sess_ptr
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r8+WB_GEN]
	jne	.gone
	cmp	dword [rax+S_STATE],ST_OPEN
	je	.next
.gone:
	mov	eax,r12d
	call	wsb_put
.next:
	inc	r12d
	jmp	.sweep
.swept:
	pop	r12
	pop	rbx
	cmp	dword [g_wsb_top],0
	jne	.take
.none:
	stc
	ret
.take:
	dec	dword [g_wsb_top]
	mov	ecx,[g_wsb_top]
	mov	ecx,[g_wsb_free+rcx*4]
	lea	eax,[rcx+1]
	mov	[g_wsb_of+rbx],al
	mov	eax,ecx
	wsb_ptr
	mov	rdx,rax
	mov	[rdx+WB_SESS],ebx
	sess_ptr
	mov	eax,[rax+S_GEN]
	mov	[rdx+WB_GEN],eax
	xor	eax,eax
	mov	[rdx+WB_LEN],eax
	mov	[rdx+WB_DONE],eax
	mov	[rdx+WB_SENDN],eax
	mov	[rdx+WB_HI],eax
	mov	eax,ecx
	clc
	ret

; eax = a spool: free again (its pages back when it held much). Keeps rbx,
; r12-r15.
wsb_put:
	mov	ecx,eax
	wsb_ptr
	cmp	dword [rax+WB_SESS],-1
	je	.out
	mov	edx,[rax+WB_SESS]
	mov	dword [rax+WB_SESS],-1
	cmp	edx,1 shl 20
	jae	@f
	lea	r8d,[rcx+1]
	cmp	[g_wsb_of+rdx],r8b		; (only when it still names this one)
	jne	@f
	mov	byte [g_wsb_of+rdx],0
@@:
	; its pages stay: the next message past IN takes the spool freed last,
	; its memory already there. Given back at once, each of a flood's 1 MiB
	; messages (ws-fragment-bomb) faulted in and zeroed its pages anew: the
	; most of the worker's time. wsb_tick gives them back once it stayed
	; free a whole tick.
	mov	edx,[rax+WB_HI]
	cmp	edx,[rax+WB_RES]
	jbe	@f
	mov	[rax+WB_RES],edx
@@:
	mov	dword [rax+WB_AGED],0
.free:
	mov	eax,[g_wsb_top]
	mov	[g_wsb_free+rax*4],ecx
	inc	dword [g_wsb_top]
.out:
	ret

; Each second: the pages of a spool that held much and was free at the
; tick before too go back to the kernel.
wsb_tick:
	shr	dword [g_wsb_over],1
	cmp	qword [g_wsb_base],0
	je	.out
	push	rbx
	xor	ebx,ebx
.each:
	mov	eax,ebx
	wsb_ptr
	cmp	dword [rax+WB_SESS],-1
	jne	.next
	cmp	dword [rax+WB_RES],WSB_GIVE
	jbe	.next
	cmp	dword [rax+WB_AGED],0
	jne	.give
	mov	dword [rax+WB_AGED],1
	jmp	.next
.give:
	mov	dword [rax+WB_RES],0
	mov	dword [rax+WB_AGED],0
	lea	rdi,[rax+4096]
	mov	esi,WSB_SLOT - 4096
	mov	edx,MADV_DONTNEED
	mov	eax,SYS_madvise
	syscall
.next:
	inc	ebx
	cmp	ebx,WSB_N
	jb	.each
	pop	rbx
.out:
	ret

; session ebx: its spool, if any, let go. Keeps rbx, r12-r15.
wsb_drop:
	cmp	ebx,1 shl 20
	jae	.out
	movzx	eax,byte [g_wsb_of+rbx]
	test	eax,eax
	jz	.out
	mov	byte [g_wsb_of+rbx],0
	dec	eax
	jmp	wsb_put
.out:
	ret

; http_recv_plain, HS_WS_BIG: rax more bytes in the spool (0 at the end,
; negative on an error)
ws_big_in:
	h_rec
	test	rax,rax
	jle	ws_closed
	push	rax
	call	wsb_mine
	pop	rcx
	jc	ws_closed
	wsb_ptr
	add	[rax+WB_LEN],ecx
	mov	ecx,[rax+WB_LEN]
	cmp	ecx,[rax+WB_HI]
	jbe	ws_frames
	mov	[rax+WB_HI],ecx
	jmp	ws_frames

; ws_frames, session ebx with a spool (eax its index): its message's answer
; sent, what came after it back to IN; or the message read on, answered.
ws_big:
	push	r12
	push	r13
	push	r14
	wsb_ptr
	mov	r14,rax
	mov	dword [g_ws_close],0
	mov	dword [g_ws_closing],0
	mov	r12,[r15+H_BUF]
	lea	r13,[r12+HB_OUT]
.again:
	cmp	dword [r14+WB_SENDN],0
	jne	.send_big
	cmp	dword [r14+WB_DONE],0
	jne	.consume
	mov	ecx,[r14+WB_LEN]
	test	ecx,ecx
	jz	.read
	mov	dword [g_ws_mmax],WS_BIG_MAX
	mov	dword [g_ws_fmax],WSB_CAP
	lea	rsi,[r14+WB_DATA]
	call	ws_scan
	test	eax,eax
	jz	.read
	js	.proto
	; whole: answered where it lies
	mov	[r14+WB_DONE],eax
	lea	rsi,[r14+WB_DATA]
	lea	rdx,[rsi-32]
	mov	[g_ws_lo],rdx
	lea	rdx,[rsi+rax]
	mov	[g_ws_hi],rdx
	mov	qword [g_ws_bigp],0
	mov	dword [g_ws_bign],0
	mov	dword [g_ws_big],1
	mov	ecx,eax
	call	ws_message			; r13 past what it put in OUT
	mov	dword [g_ws_big],0
	jc	ws_frames.close_now
	mov	rax,[g_ws_bigp]
	test	rax,rax
	jz	@f
	mov	[r14+WB_SENDP],rax
	mov	eax,[g_ws_bign]
	mov	[r14+WB_SENDN],eax
@@:
	lea	rax,[r12+HB_OUT]
	cmp	r13,rax
	jne	ws_frames.send			; OUT's (pongs) first, then its answer
	jmp	.again
.send_big:
	mov	rdi,[r14+WB_SENDP]
	mov	esi,[r14+WB_SENDN]
	mov	dword [r14+WB_SENDN],0
	mov	dword [r15+H_STATE],HS_WS_SEND
	pop	r14
	pop	r13
	pop	r12
	mov	ecx,SIDE_CLIENT
	jmp	h_send
.consume:
	; the message is done with: what came after it
	mov	eax,[r14+WB_DONE]
	mov	ecx,[r14+WB_LEN]
	sub	ecx,eax
	mov	dword [r14+WB_DONE],0
	lea	rsi,[r14+WB_DATA+rax]
	cmp	ecx,H_IN_CAP
	ja	.shift
	mov	[r15+H_INLEN],ecx		; back to IN, the spool free
	mov	dword [r15+H_INOFF],0
	lea	rdi,[r12+HB_IN]
	rep	movsb
	call	wsb_drop
	pop	r14
	pop	r13
	pop	r12
	jmp	ws_frames
.shift:
	mov	[r14+WB_LEN],ecx		; another large one: to the spool's front
	lea	rdi,[r14+WB_DATA]
	rep	movsb				; (forwards: to lower addresses)
	jmp	.again
.read:
	mov	dword [r15+H_STATE],HS_WS_BIG
	mov	eax,[r14+WB_LEN]
	lea	rdi,[r14+WB_DATA+rax]
	mov	esi,WSB_CAP
	sub	esi,eax
	pop	r14
	pop	r13
	pop	r12
	mov	ecx,SIDE_CLIENT
	jmp	h_recv
.proto:
	neg	eax
	mov	[g_ws_close],eax
	cmp	eax,1009
	jne	ws_frames.close_now
	inc	dword [g_wsb_over]		; past WS_BIG_MAX in its spool
	jmp	ws_frames.close_now

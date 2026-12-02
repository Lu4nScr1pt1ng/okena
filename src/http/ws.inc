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
; not UTF-8) is closed with 1002 or 1007; a message past WS_MSG_MAX with 1009.
; Every frame that came whole in a read is answered in one send.
;
; While it waits for frames a connection holds no buffer (epoll: lent ones,
; proxy.inc), as one between requests.

HS_WS_UP	:= 59		; the 101 going out
HS_WS		:= 60		; reading frames
HS_WS_SEND	:= 61		; answers going out
HS_WS_CLOSE	:= 62		; our close going out: then the connection is closed
H_WSFN		:= H_RREMAIN	; q: the module's message function (no response body here)
WS_MSG_MAX	:= H_IN_CAP - 14	; a message and its frames' heads fit IN
WS_OUT_CAP	:= H_OUT_CAP - 16	; (HB_TAIL at OUT's end)

bss
	align 8
	g_mod_wsfn	dq ?		; set by a handler that returns 101
	g_ws_close	dd ?		; ws_frames: the close code to send, 0 none
	g_ws_closing	dd ?		; and the connection ends after it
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
	pop	rsi				; the answer's end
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
	push	r12
	push	r13
	push	r14
	mov	dword [g_ws_close],0
	mov	dword [g_ws_closing],0
	mov	r12,[r15+H_BUF]
	lea	r13,[r12+HB_OUT]		; where answers go
.next:
	mov	eax,[r15+H_INOFF]
	mov	ecx,[r15+H_INLEN]
	sub	ecx,eax
	jz	.done
	lea	rsi,[r12+HB_IN+rax]		; a message, its frames whole?
	call	ws_scan				; eax = its bytes (0 not all here), edx = flags
	test	eax,eax
	jz	.partial
	js	.proto				; (-code: closed with it)
	mov	r14d,eax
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
	jmp	.done
.full:
	cmp	dword [r15+H_INLEN],H_IN_CAP
	jb	.done
	mov	dword [g_ws_close],1009		; a message past what IN takes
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
.frame:
	lea	rax,[rsi+2]
	cmp	rax,r11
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
	cmp	rcx,WS_MSG_MAX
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
	cmp	r10d,WS_MSG_MAX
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
	mov	eax,esi
	sub	eax,ebp
	add	eax,14
	cmp	eax,H_IN_CAP			; it could still fit: wait
	ja	.p1009
	xor	eax,eax
	pop	rbp
	pop	rbx
	ret
.p1002:
	mov	eax,-1002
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
	test	ecx,ecx
	jz	@f
	xor	[rsi],dl
	ror	rdx,8
	inc	rsi
	dec	ecx
	jmp	@b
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
	rep	movsb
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

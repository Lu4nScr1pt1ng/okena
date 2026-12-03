; Extensible priorities (RFC 9218) for HTTP/2 and HTTP/3 responses.
;
; A request's `priority` field (urgency u=0..7, 3 by default, the lower the
; sooner; i: incremental), or a PRIORITY_UPDATE frame later (HTTP/2's type
; 0x10, HTTP/3's 0xF0700 on the control stream), gives its stream a place in
; what its connection sends: HTTP/3's sender picks, among the streams with
; something to send, the most urgent; among those, the incremental ones take
; turns and the others go one after another in the order they came; HTTP/2's
; streams waiting for room or window are kept by urgency, the most urgent
; tried first. A connection where no stream said anything sends as before
; (in turn). Kept a byte a session (g_sprio): 0 none said (u=3, not
; incremental), else 0x80 | u | i << 3.

PRIO_SET	:= 0x80
PRIO_INC	:= 8

bss
	g_sprio		rb 1 shl 20		; a stream session's priority, 0 the default
end bss

; rsi/ecx = a priority field's value: eax = its byte (PRIO_SET | u | i),
; members it does not know ignored, a u out of 0..7 too. Keeps all but rax,
; rcx, rdx, rsi, r8.
prio_parse:
	push	rbx
	mov	ebx,3				; u
	xor	edx,edx				; i
	add	rcx,rsi				; (the end)
.member:
	cmp	rsi,rcx
	jae	.done
	movzx	eax,byte [rsi]
	cmp	al,' '
	je	.skip1
	cmp	al,9
	je	.skip1
	cmp	al,','
	je	.skip1
	cmp	al,'u'
	je	.u
	cmp	al,'i'
	je	.i
.other:						; another member: to its end
	cmp	rsi,rcx
	jae	.done
	cmp	byte [rsi],','
	je	.member
	inc	rsi
	jmp	.other
.skip1:
	inc	rsi
	jmp	.member
.u:
	lea	rax,[rsi+3]			; u=N
	cmp	rax,rcx
	ja	.other
	cmp	byte [rsi+1],'='
	jne	.other
	movzx	eax,byte [rsi+2]
	sub	eax,'0'
	cmp	eax,7
	ja	.other
	lea	r8,[rsi+3]			; (u=10: not one)
	cmp	r8,rcx
	je	@f
	movzx	r8d,byte [rsi+3]
	cmp	r8d,','
	je	@f
	cmp	r8d,' '
	je	@f
	cmp	r8d,';'
	jne	.other
@@:
	mov	ebx,eax
	add	rsi,3
	jmp	.other
.i:
	lea	rax,[rsi+1]			; i, i=?1, i=?0
	cmp	rax,rcx
	je	.i_true
	movzx	eax,byte [rsi+1]
	cmp	al,'='
	jne	.i_bare
	lea	rax,[rsi+4]
	cmp	rax,rcx
	ja	.other
	cmp	byte [rsi+2],'?'
	jne	.other
	cmp	byte [rsi+3],'1'
	je	.i_true
	cmp	byte [rsi+3],'0'
	jne	.other
	xor	edx,edx
	jmp	.other
.i_bare:
	cmp	al,','
	je	.i_true
	cmp	al,' '
	je	.i_true
	cmp	al,';'
	jne	.other
.i_true:
	mov	edx,PRIO_INC
	jmp	.other
.done:
	lea	eax,[rbx+rdx+PRIO_SET]
	pop	rbx
	ret

; edi = a stream session: eax = its urgency (0..7, 3 when none said).
; Keeps all but rax.
prio_urgency:
	movzx	eax,byte [g_sprio+rdi]
	test	al,PRIO_SET
	jz	.default
	and	eax,7
	ret
.default:
	mov	eax,3
	ret

; rsi/ecx = a field's name (lower case), r8 = its value, r9d = its length:
; eax = its priority byte when it is `priority`, else 0. Keeps all but rax,
; rcx, rdx, rsi.
prio_field:
	xor	eax,eax
	cmp	ecx,8
	jne	.out
	mov	rcx,'priority'
	cmp	[rsi],rcx
	jne	.out
	mov	rsi,r8
	mov	ecx,r9d
	jmp	prio_parse
.out:
	ret

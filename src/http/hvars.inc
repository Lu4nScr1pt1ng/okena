; Variables in header values: `header set x-original-host ${host}`,
; `response header set x-served-for ${client.ip}`.
;
;   ${client.ip} ${client.country} ${client.asn}   who the client is (after
;                                                  trusted_proxies)
;   ${request.id} ${time.us} ${time.s}
;   ${tls.ja4} ${tls.sni}                          its TLS fingerprint, the
;                                                  name it asked for
;   ${tls.version} ${tls.cipher} ${tls.client.*}  the TLS and the client's
;                                                  certificate (ccinfo.inc)
;   ${proxy.NAME}                                  a PROXY v2 TLV
;   ${scheme} ${method} ${host} ${target} ${path} ${query}
;   ${query.NAME} ${header.NAME} ${cookie.NAME}    one parameter, field, cookie
;   ${auth.user}                                   who `auth` proved
;
; ${host} is the Host without its port; ${target} the request target as the
; client sent it, ${path} and ${query} its two halves (without the "?").
; Something that is not there is empty. A request's own fields and cookies
; are gone once its response comes, so a `response header` cannot name
; them; the method, host and target are kept for those that use them
; (hv_keep, when the route is chosen).

HV_CLIENT_IP	:= 0
HV_RID		:= 1
HV_TIME_US	:= 2
HV_TIME_S	:= 3
HV_JA4		:= 4
HV_PROXY	:= 5
HV_HOST		:= 6
HV_METHOD	:= 7
HV_PATH		:= 8
HV_QUERY	:= 9
HV_TARGET	:= 10
HV_SCHEME	:= 11
HV_HEADER	:= 12
HV_COOKIE	:= 13
HV_QARG		:= 14
HV_AUTH		:= 15
HV_COUNTRY	:= 16
HV_ASN		:= 17
HV_SNI		:= 18
HV_TLS		:= 19				; ${tls.version} .. ${tls.client.xfcc}: HV_TLS + CCV_* (ccinfo.inc)
HV_MAP		:= HV_TLS + CCV_XFCC + 1		; ${map.NAME} (map.inc)
HV_COUNT	:= HV_MAP + 1

; (each: its length, the name, its id, 1 when a NAME follows it)
rodata
hv_names:
	db 9,'client.ip',HV_CLIENT_IP,0
	db 10,'request.id',HV_RID,0
	db 7,'time.us',HV_TIME_US,0
	db 6,'time.s',HV_TIME_S,0
	db 7,'tls.ja4',HV_JA4,0
	db 7,'tls.sni',HV_SNI,0
	db 4,'host',HV_HOST,0
	db 6,'method',HV_METHOD,0
	db 4,'path',HV_PATH,0
	db 5,'query',HV_QUERY,0
	db 6,'target',HV_TARGET,0
	db 6,'scheme',HV_SCHEME,0
	db 9,'auth.user',HV_AUTH,0
	db 14,'client.country',HV_COUNTRY,0
	db 10,'client.asn',HV_ASN,0
	db 11,'tls.version',HV_TLS + CCV_VER,0
	db 10,'tls.cipher',HV_TLS + CCV_CIPHER,0
	db 17,'tls.client.verify',HV_TLS + CCV_VERIFY,0
	db 18,'tls.client.subject',HV_TLS + CCV_SUBJECT,0
	db 17,'tls.client.issuer',HV_TLS + CCV_ISSUER,0
	db 13,'tls.client.cn',HV_TLS + CCV_CN,0
	db 17,'tls.client.serial',HV_TLS + CCV_SERIAL,0
	db 22,'tls.client.fingerprint',HV_TLS + CCV_FP,0
	db 21,'tls.client.not_before',HV_TLS + CCV_NB,0
	db 20,'tls.client.not_after',HV_TLS + CCV_NA,0
	db 14,'tls.client.san',HV_TLS + CCV_SAN,0
	db 14,'tls.client.dns',HV_TLS + CCV_DNS,0
	db 14,'tls.client.uri',HV_TLS + CCV_URI,0
	db 16,'tls.client.email',HV_TLS + CCV_EMAIL,0
	db 15,'tls.client.cert',HV_TLS + CCV_CERT,0
	db 15,'tls.client.xfcc',HV_TLS + CCV_XFCC,0
	db 6,'proxy.',HV_PROXY,1
	db 4,'map.',HV_MAP,1
	db 7,'header.',HV_HEADER,1
	db 7,'cookie.',HV_COOKIE,1
	db 6,'query.',HV_QARG,1
	db 0
hv_jump:
	dq hv_value.client_ip, hv_value.rid, hv_value.time_us, hv_value.time_s
	dq hv_value.ja4, hv_value.proxy, hv_value.host, hv_value.method
	dq hv_value.path, hv_value.query, hv_value.target, hv_value.scheme
	dq hv_value.header, hv_value.cookie, hv_value.qarg, hv_value.auth
	dq hv_value.country, hv_value.asn, hv_value.sni
	repeat CCV_XFCC + 1
	dq hv_value.tls
	end repeat
	dq hv_value.map
end rodata

bss
	g_hv_tmp	rb 64
end bss

; rsi = a variable's name (after "${"), ecx = the bytes from there on: eax =
; its HV_*, edx = its name's length (up to the "}"), r8/r9d = the NAME after
; a prefix (proxy., header., cookie., query.). CF: not closed, or not one.
; Keeps rbx, rcx, rsi, rdi, r10-r15.
hvar_parse:
	push	rdi
	push	rcx
	xor	edx,edx
.len:
	cmp	edx,ecx
	jae	.bad
	cmp	byte [rsi+rdx],'}'
	je	.named
	inc	edx
	jmp	.len
.named:
	lea	rdi,[hv_names]
.entry:
	movzx	eax,byte [rdi]
	test	eax,eax
	jz	.bad
	cmp	byte [rdi+rax+2],0
	jne	.prefix
	cmp	eax,edx
	jne	.next
	jmp	.compare
.prefix:
	cmp	eax,edx
	jae	.next				; (a NAME after it, one byte at least)
.compare:
	push	rsi
	push	rdi
	mov	ecx,eax
	inc	rdi
	repe	cmpsb
	pop	rdi
	pop	rsi
	jne	.next
	movzx	ecx,byte [rdi]
	lea	r8,[rsi+rcx]
	mov	r9d,edx
	sub	r9d,ecx
	movzx	eax,byte [rdi+rcx+1]
	pop	rcx
	pop	rdi
	clc
	ret
.next:
	movzx	eax,byte [rdi]
	lea	rdi,[rdi+rax+3]
	jmp	.entry
.bad:
	pop	rcx
	pop	rdi
	stc
	ret

; rsi/ecx = a whole name (`match tls.client.cn=`, fields=tls.version): eax
; = its HV_*, CF none (or one that takes a NAME after it). Keeps all but rax.
hvar_lookup:
	push	rdi
	push	rdx
	lea	rdi,[hv_names]
.entry:
	movzx	eax,byte [rdi]
	test	eax,eax
	jz	.bad
	cmp	eax,ecx
	jne	.next
	cmp	byte [rdi+rax+2],0
	jne	.next
	push	rsi
	push	rdi
	push	rcx
	inc	rdi
	repe	cmpsb
	pop	rcx
	pop	rdi
	pop	rsi
	jne	.next
	movzx	eax,byte [rdi]
	movzx	eax,byte [rdi+rax+1]
	pop	rdx
	pop	rdi
	clc
	ret
.next:
	movzx	eax,byte [rdi]
	lea	rdi,[rdi+rax+3]
	jmp	.entry
.bad:
	pop	rdx
	pop	rdi
	stc
	ret

; eax = an HV_* the plan reads: what it needs to keep noted. Keeps all.
hvar_need:
	cmp	eax,HV_TLS
	jb	.out
	mov	dword [g_plan_tlsv],1
	cmp	eax,HV_TLS + CCV_CERTS
	jb	.out
	mov	dword [g_plan_ccert],1
.out:
	ret

; rdi/esi = a header value, edx = 1 for a response's: CF when a ${...} in it
; is not one a value of that side can use (eax = 1 unknown, 2 a request's
; field or cookie in a response). The plan's needs noted (JA4, SNI, the
; request kept: g_hv_keep). Keeps rdi, rsi, rbx, r12-r15.
hvar_check:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r12,rdi
	mov	r13d,esi
	mov	r14d,edx
	xor	ebx,ebx
.scan:
	lea	eax,[rbx+1]
	cmp	eax,r13d
	jae	.ok
	cmp	word [r12+rbx],'${'
	je	.var
	inc	ebx
	jmp	.scan
.var:
	lea	rsi,[r12+rbx+2]
	mov	ecx,r13d
	sub	ecx,ebx
	sub	ecx,2
	call	hvar_parse
	jc	.unknown
	lea	ebx,[rbx+rdx+3]			; past "${", the name, "}"
	cmp	eax,HV_PROXY
	jne	@f
	push	rax
	mov	rsi,r8
	mov	ecx,r9d
	call	ppt_kind
	test	eax,eax
	pop	rax
	jz	.unknown
@@:
	cmp	eax,HV_HEADER
	jne	.not_header
	test	r14d,r14d
	jnz	.response_only
	xor	ecx,ecx				; a field name: tchars
.hchar:
	cmp	ecx,r9d
	jae	.scan
	movzx	edx,byte [r8+rcx]
	cmp	byte [http_tchar+rdx],0
	je	.unknown
	inc	ecx
	jmp	.hchar
.not_header:
	cmp	eax,HV_COOKIE
	jne	@f
	test	r14d,r14d
	jnz	.response_only
@@:
	cmp	eax,HV_JA4
	jne	@f
	mov	dword [g_plan_ja4],1
@@:
	cmp	eax,HV_SNI
	jne	@f
	mov	dword [g_plan_sni],1
@@:
	call	hvar_need			; (${tls.*}: ccinfo.inc)
	cmp	eax,HV_MAP
	jne	@f
	call	map_name_known			; (a map the configuration has)
	jc	.unknown
@@:
	test	r14d,r14d			; a response's request text: kept for it
	jz	.scan
	cmp	eax,HV_HOST
	je	.keep
	cmp	eax,HV_METHOD
	je	.keep
	cmp	eax,HV_PATH
	je	.keep
	cmp	eax,HV_QUERY
	je	.keep
	cmp	eax,HV_TARGET
	je	.keep
	cmp	eax,HV_QARG
	jne	.scan
.keep:
	mov	dword [g_hv_keep],1
	jmp	.scan
.ok:
	mov	rdi,r12
	mov	esi,r13d
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	clc
	ret
.unknown:
	mov	eax,1
	jmp	.bad
.response_only:
	mov	eax,2
.bad:
	mov	[g_hv_why],eax
	mov	rdi,r12
	mov	esi,r13d
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	stc
	ret

bss
	g_hv_keep	dd ?			; hvar_check: a response's value reads the request's text
	g_hv_why	dd ?			; and why it refused one (its eax)
end bss

; rdi = output, rsi/ecx = a header value with ${...} in it (checked at
; load), edx = 1 for a response's, r15 = record, r13 = the room's end: the
; value with each variable written, rdi after it, room for a CRLF left. CF:
; it does not fit. Keeps rbx, r8, r9, r12-r15.
hvar_expand:
	push	rbx
	push	r8
	push	r9
	push	r10
	push	r11
	push	r12
	push	r14
	mov	r12d,edx
	mov	rbx,r15				; (the session: of the record)
	sub	rbx,[g_http_base]
	shr	rbx,H_SHIFT
.byte:
	test	ecx,ecx
	jz	.done
	cmp	ecx,2
	jb	.copy
	cmp	word [rsi],'${'
	jne	.copy
	add	rsi,2
	sub	ecx,2
	call	hvar_parse
	jnc	.var
	sub	rsi,2				; (never: checked at load)
	add	ecx,2
	jmp	.copy
.var:
	push	rsi
	push	rcx
	push	rdx
	call	hv_value
	lea	rax,[rdi+rcx+2]
	cmp	rax,r13
	ja	.full_pop
	rep	movsb
	pop	rdx
	pop	rcx
	pop	rsi
	lea	rsi,[rsi+rdx+1]
	sub	ecx,edx
	dec	ecx
	jmp	.byte
.copy:
	lea	rax,[rdi+3]
	cmp	rax,r13
	ja	.full
	movsb
	dec	ecx
	jmp	.byte
.done:
	clc
	jmp	.out
.full_pop:
	add	rsp,24
.full:
	stc
.out:
	pop	r14
	pop	r12
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rbx
	ret

; eax = HV_*, r8/r9d = its NAME, r12d = 1 on the response's side, ebx =
; session, r15 = record: rsi/ecx = its value (ecx = 0: empty). Keeps rbx,
; rdi, r12, r13, r15.
hv_value:
	jmp	qword [hv_jump+rax*8]
.none:
	xor	ecx,ecx
	ret
.client_ip:
	mov	edx,[r15+H_CKIND]
	test	edx,edx
	jz	.none
	push	rdi
	lea	rdi,[g_hv_tmp]
	lea	rsi,[r15+H_CLIENT]
	call	fmt_ip
	jmp	.tmp
.rid:
	lea	rsi,[r15+H_RID]
	mov	ecx,[r15+H_RIDLEN]
	ret
.time_us:
	mov	r8d,1000
	jmp	.time
.time_s:
	mov	r8d,1000000000
.time:
	call	wall_ns
	xor	edx,edx
	div	r8
	push	rdi
	lea	rdi,[g_hv_tmp]
	call	fmt_u64
.tmp:						; (pushed rdi; what g_hv_tmp holds up to rdi)
	lea	rsi,[g_hv_tmp]
	mov	rcx,rdi
	sub	rcx,rsi
	pop	rdi
	ret
.ja4:
	call	ja4_rec
	test	rax,rax
	jz	.none
	mov	rsi,rax
	mov	ecx,JA_LEN
	ret
.sni:
	call	sni_rec
	mov	rsi,rax
	ret
.tls:
	sub	eax,HV_TLS
	jmp	cci_value
.map:
	jmp	map_value
.proxy:
	mov	rsi,r8
	mov	ecx,r9d
	call	ppt_kind
	test	eax,eax
	jz	.none
	mov	ecx,eax
	push	rdi
	lea	rdi,[g_ppt_val]
	call	ppt_value
	pop	rdi
	jc	.none
	lea	rsi,[g_ppt_val]
	mov	rcx,rax
	sub	rcx,rsi
	ret
.scheme:
	call	http_tls_cred
	lea	rsi,[.https]
	mov	ecx,5
	test	rax,rax
	jnz	@f
	mov	ecx,4
@@:
	ret
.https	db 'https'
.auth:
	mov	eax,[r15+H_ACT]			; (only when its route proved someone:
	test	eax,eax				; the buffer may hold an older request's)
	jz	.none
	dec	eax
	imul	rax,rax,RA_SIZE
	cmp	dword [g_acts+rax+RA_AUTH],0
	je	.none
	mov	rsi,[r15+H_BUF]
	mov	ecx,[rsi+HB_AUTHL]
	lea	rsi,[rsi+HB_AUTHN]
	cmp	ecx,AUTH_NAME_MAX
	jbe	@f
	xor	ecx,ecx
@@:
	ret
.country:
	mov	edx,[r15+H_CKIND]
	test	edx,edx
	jz	.none
	lea	rsi,[r15+H_CLIENT]
	call	geo_country
	test	eax,eax
	jz	.none
	mov	word [g_hv_tmp],ax
	lea	rsi,[g_hv_tmp]
	mov	ecx,2
	ret
.asn:
	mov	edx,[r15+H_CKIND]
	test	edx,edx
	jz	.none
	lea	rsi,[r15+H_CLIENT]
	call	geo_asn
	test	eax,eax
	jz	.none
	push	rdi
	lea	rdi,[g_hv_tmp]
	call	fmt_u64
	jmp	.tmp
.method:
	test	r12d,r12d
	jnz	@f
	mov	rsi,[g_hm+HM_METHOD]
	mov	ecx,[g_hm+HM_MLEN]
	ret
@@:
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_LTEXT_M]
	mov	ecx,[r15+H_LMLEN]
	ret
.host:
	test	r12d,r12d
	jnz	.host_kept
	mov	eax,[g_hm+HM_HOST]
	cmp	eax,-1
	je	.none
	imul	rax,rax,HF_SIZE
	mov	rsi,[g_hm+HM_HDRS+rax+HF_VALUE]
	mov	ecx,[g_hm+HM_HDRS+rax+HF_VLEN]
	jmp	.noport
.host_kept:
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_LTEXT_H]
	mov	ecx,[r15+H_LHLEN]
.noport:					; "name:8080", "[::1]:8080": without the port
	mov	edx,ecx
.digit:
	test	edx,edx
	jz	.whole
	dec	edx
	movzx	eax,byte [rsi+rdx]
	cmp	al,':'
	je	.colon
	sub	al,'0'
	cmp	al,9
	jbe	.digit
.whole:
	ret
.colon:
	mov	ecx,edx
	ret
.target:
	call	.text
	ret
.path:
	call	.text
	xor	edx,edx
@@:
	cmp	edx,ecx
	jae	@f
	cmp	byte [rsi+rdx],'?'
	je	@f
	inc	edx
	jmp	@b
@@:
	mov	ecx,edx
	ret
.query:
	call	.text
.after_q:
	test	ecx,ecx
	jz	.none
	dec	ecx
	lodsb
	cmp	al,'?'
	jne	.after_q
	ret
.qarg:
	call	.text
	call	.after_q
	test	ecx,ecx
	jz	.none
	lea	rdx,[rsi+rcx]
	push	rdi
	mov	rdi,r8
	mov	ecx,r9d
	mov	r8b,'&'
	call	limit_field
	pop	rdi
	ret
; the request's target: rsi/ecx (as it came, or as kept)
.text:
	test	r12d,r12d
	jnz	@f
	mov	rsi,[g_hm+HM_TARGET]
	mov	ecx,[g_hm+HM_TLEN]
	ret
@@:
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_LTEXT_T]
	mov	ecx,[r15+H_LTLEN]
	ret
.header:
	test	r12d,r12d
	jnz	.none
	push	rdi
	mov	rdi,r8
	mov	esi,r9d
	call	limit_find
	pop	rdi
	ret
.cookie:
	test	r12d,r12d
	jnz	.none
	push	rdi
	push	r8
	push	r9
	lea	rdi,[limit_key.cookie_name]
	mov	esi,6
	call	limit_find
	pop	r9
	pop	r8
	test	ecx,ecx
	jz	@f
	lea	rdx,[rsi+rcx]
	mov	rdi,r8
	mov	ecx,r9d
	mov	r8b,';'
	call	limit_field
@@:
	pop	rdi
	ret

; ebx = session, r15 = record, g_hm = the request, edx = its route's action
; + 1: when its response's header values read the request's method, host or
; target, those are kept where the response can read them (the access
; log's copies). Keeps all.
hv_keep:
	test	edx,edx
	jz	.out
	push	rax
	lea	eax,[rdx-1]
	imul	rax,rax,RA_SIZE
	cmp	dword [g_acts+rax+RA_HVKEEP],0
	pop	rax
	je	.out
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	mov	rsi,[g_hm+HM_METHOD]
	mov	ecx,[g_hm+HM_MLEN]
	mov	edx,H_LTEXT_M_CAP
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_LTEXT_M]
	call	.copy
	mov	[r15+H_LMLEN],ecx
	xor	ecx,ecx
	mov	eax,[g_hm+HM_HOST]
	cmp	eax,-1
	je	@f
	imul	rax,rax,HF_SIZE
	mov	rsi,[g_hm+HM_HDRS+rax+HF_VALUE]
	mov	ecx,[g_hm+HM_HDRS+rax+HF_VLEN]
	mov	edx,H_LTEXT_H_CAP
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_LTEXT_H]
	call	.copy
@@:
	mov	[r15+H_LHLEN],ecx
	mov	rsi,[g_hm+HM_TARGET]
	mov	ecx,[g_hm+HM_TLEN]
	mov	edx,H_LTEXT_T_CAP
	mov	rdi,[r15+H_BUF]
	lea	rdi,[rdi+HB_LTEXT_T]
	call	.copy
	mov	[r15+H_LTLEN],ecx
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
.out:
	ret
.copy:
	cmp	ecx,edx
	jbe	@f
	mov	ecx,edx
@@:
	push	rcx
	rep	movsb
	pop	rcx
	ret

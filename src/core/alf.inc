; Access log lines of one's choosing, on an http listener:
;
;   access_log /var/log/okena/access.log fields=header:x-user,response_header:content-type,cookie:sess,query:page,user,protocol,sni,cache,country,asn
;   access_log /var/log/okena/access.log format=combined     (or common)
;
; fields= adds to the JSON line, after the usual ones: "header.x-user",
; "response_header.content-type" (the backend's), "cookie.sess",
; "query.page" (null when not there, values cut to 240 bytes), "user" (who
; `auth` proved), "protocol" ("HTTP/1.1", "HTTP/2", "HTTP/3"...), "sni",
; "cache" (hit, miss, stored, bypass, method; null on a route without
; `cache`), "country" and "asn" (with the GeoIP databases). A request's
; values are kept when its head is parsed, a response's when the backend's
; head comes, in a table of their own mapped only when some listener names
; fields (each session's record touched only for its listener's).
;
; format=combined writes NCSA's combined lines (Apache's, nginx's default)
; for the tools that read them, GoAccess, fail2ban, AWStats:
;
;   127.0.0.1 - ann [04/Dec/2026:13:10:01 +0000] "GET /a?b=1 HTTP/1.1" 200 1234 "https://r/" "curl/8"
;
; and common the same without the referer and the user agent. The client is
; the one trusted_proxies say; the time UTC; "-" for what is not there.

AF_KIND		:= 0				; d: AFK_*
AF_NLEN		:= 4				; d
AF_NAME		:= 8				; q
AF_SIZE		:= 16
AFK_HEADER	:= 1
AFK_RHEADER	:= 2
AFK_COOKIE	:= 3
AFK_QUERY	:= 4
AFK_USER	:= 5
AFK_PROTO	:= 6
AFK_SNI		:= 7
AFK_CACHE	:= 8
AFK_COUNTRY	:= 9
AFK_ASN		:= 10
AFK_TLS		:= 16				; tls.version .. tls.client.xfcc: AFK_TLS + CCV_* (ccinfo.inc)
ALF_MAX		:= 16				; a listener's fields
MAX_ALF		:= 4096				; all of them
ALF_SHIFT	:= 12				; a session's record: lengths, then values
ALF_LENS	:= 0				; d each, -1 not there
ALF_VALS	:= 64
ALF_CAP		:= 240
assert ALF_VALS + ALF_MAX * ALF_CAP <= 1 shl ALF_SHIFT
ALFMT_JSON	:= 0
ALFMT_COMBINED	:= 1
ALFMT_COMMON	:= 2

bss
	align 8
	g_alf_base	dq ?			; the sessions' records, 0 none
	g_plan_alf	dd ?			; fields in g_alf
	g_plan_alfs	dd ?			; some listener keeps values (the table is needed)
	g_cmp_alf	dd ?			; the listener being compiled: first + 1 | count << 16
	g_cmp_alfmt	dd ?			; and its format
	g_ls_alf	rd MAX_LISTENERS
	g_ls_alfmt	rb MAX_LISTENERS
	g_alf:		rb AF_SIZE * MAX_ALF
	g_alf_time	rb 32
end bss

rodata
	alf_kinds:				; (length, name, kind, 1 when :NAME follows)
		db 6,'header',AFK_HEADER,1
		db 15,'response_header',AFK_RHEADER,1
		db 6,'cookie',AFK_COOKIE,1
		db 5,'query',AFK_QUERY,1
		db 4,'user',AFK_USER,0
		db 8,'protocol',AFK_PROTO,0
		db 3,'sni',AFK_SNI,0
		db 5,'cache',AFK_CACHE,0
		db 7,'country',AFK_COUNTRY,0
		db 3,'asn',AFK_ASN,0
		db 11,'tls.version',AFK_TLS + CCV_VER,0
		db 10,'tls.cipher',AFK_TLS + CCV_CIPHER,0
		db 17,'tls.client.verify',AFK_TLS + CCV_VERIFY,0
		db 18,'tls.client.subject',AFK_TLS + CCV_SUBJECT,0
		db 17,'tls.client.issuer',AFK_TLS + CCV_ISSUER,0
		db 13,'tls.client.cn',AFK_TLS + CCV_CN,0
		db 17,'tls.client.serial',AFK_TLS + CCV_SERIAL,0
		db 22,'tls.client.fingerprint',AFK_TLS + CCV_FP,0
		db 21,'tls.client.not_before',AFK_TLS + CCV_NB,0
		db 20,'tls.client.not_after',AFK_TLS + CCV_NA,0
		db 14,'tls.client.san',AFK_TLS + CCV_SAN,0
		db 14,'tls.client.dns',AFK_TLS + CCV_DNS,0
		db 14,'tls.client.uri',AFK_TLS + CCV_URI,0
		db 16,'tls.client.email',AFK_TLS + CCV_EMAIL,0
		db 15,'tls.client.cert',AFK_TLS + CCV_CERT,0
		db 15,'tls.client.xfcc',AFK_TLS + CCV_XFCC,0
		db 0
	alf_months	db 'JanFebMarAprMayJunJulAugSepOctNovDec'
end rodata

cstring str_key_alfields, 'fields',0
cstring str_key_alformat, 'format',0

; --------------------------------------------------------------- the plan

; rdi = an http listener's access_log line: its fields= and format= into
; g_cmp_alf, g_cmp_alfmt (exits on a bad one). Keeps rbx, r12-r15.
alf_compile:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	rbx,rdi
	mov	dword [g_cmp_alf],0
	mov	dword [g_cmp_alfmt],ALFMT_JSON
	lea	rsi,[str_key_alformat]
	call	node_option
	test	rax,rax
	jz	.fields
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	lea	rdx,[e_alogfmt]
	call	list_index
	test	eax,eax
	js	alf_bad
	mov	[g_cmp_alfmt],eax
	test	eax,eax
	jz	.fields
	mov	rax,[rbx+N_ARGS]		; (OTLP takes JSON lines: their fields are its attributes)
	mov	rax,[rax+A_VAL]
	cmp	dword [rax],'otlp'
	je	alf_bad_otlp
.fields:
	mov	rdi,rbx
	lea	rsi,[str_key_alfields]
	call	node_option
	test	rax,rax
	jz	.done
	mov	r12,[rax+A_VAL]			; the list
	mov	r13d,[rax+A_VLEN]
	mov	r14d,[g_plan_alf]		; its first
.item:
	test	r13d,r13d
	jz	.listed
	xor	ecx,ecx				; this item: up to a comma
@@:
	cmp	ecx,r13d
	jae	@f
	cmp	byte [r12+rcx],','
	je	@f
	inc	ecx
	jmp	@b
@@:
	test	ecx,ecx
	jz	alf_bad
	mov	eax,[g_plan_alf]
	cmp	eax,MAX_ALF
	jae	alf_bad
	mov	edx,eax
	sub	edx,r14d
	cmp	edx,ALF_MAX
	jae	alf_bad
	push	rcx
	mov	rdi,r12
	mov	esi,ecx
	call	alf_item			; eax = kind, rdx/ecx = name; CF bad
	pop	r8
	jc	alf_bad
	mov	r9d,[g_plan_alf]
	inc	dword [g_plan_alf]
	shl	r9,4				; AF_SIZE
	mov	[g_alf+r9+AF_KIND],eax
	mov	[g_alf+r9+AF_NAME],rdx
	mov	[g_alf+r9+AF_NLEN],ecx
	cmp	eax,AFK_QUERY
	ja	@f
	mov	dword [g_plan_alfs],1		; (a value kept)
@@:
	cmp	eax,AFK_SNI
	jne	@f
	mov	dword [g_plan_sni],1
@@:
	cmp	eax,AFK_TLS
	jb	@f
	push	rax
	add	eax,HV_TLS - AFK_TLS
	call	hvar_need			; (the TLS kept: ccinfo.inc)
	pop	rax
@@:
	add	r12,r8				; past it and its comma
	sub	r13d,r8d
	jz	.listed
	inc	r12
	dec	r13d
	jz	alf_bad				; (a comma at the end)
	jmp	.item
.listed:
	mov	eax,[g_plan_alf]
	sub	eax,r14d
	jz	.done
	shl	eax,16
	lea	eax,[rax+r14+1]
	mov	[g_cmp_alf],eax
.done:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi/esi = an item of fields=: eax = its kind, rdx/ecx = the name after
; "kind:" (lower case, tchars). CF: not one.
alf_item:
	lea	r8,[alf_kinds]
.kind:
	movzx	eax,byte [r8]
	test	eax,eax
	jz	.bad
	cmp	byte [r8+rax+2],0
	jne	.named
	cmp	eax,esi
	jne	.next
	jmp	.compare
.named:
	lea	edx,[rax+1]			; "kind:" and one byte at least
	cmp	edx,esi
	jae	.next
	cmp	byte [rdi+rax],':'
	jne	.next
.compare:
	push	rsi
	push	rdi
	mov	ecx,eax
	lea	rsi,[r8+1]
	repe	cmpsb
	pop	rdi
	pop	rsi
	jne	.next
	movzx	ecx,byte [r8]
	movzx	eax,byte [r8+rcx+1]
	cmp	byte [r8+rcx+2],0
	je	.plain
	lea	rdx,[rdi+rcx+1]			; the name
	neg	ecx
	lea	ecx,[rsi+rcx-1]
	xor	r9d,r9d
@@:
	movzx	r10d,byte [rdx+r9]
	cmp	r10b,'A'
	jb	.tchar
	cmp	r10b,'Z'
	jbe	.bad				; (names as they are matched: lower case)
.tchar:
	cmp	byte [http_tchar+r10],0
	je	.bad
	inc	r9d
	cmp	r9d,ecx
	jb	@b
	clc
	ret
.plain:
	mov	rdx,rdi				; (its own name, for the line)
	mov	ecx,esi
	clc
	ret
.next:
	movzx	eax,byte [r8]
	lea	r8,[r8+rax+3]
	jmp	.kind
.bad:
	stc
	ret

alf_bad:
	call	log_begin
	out_lit 'access_log: fields= is a comma-separated list of header:NAME, response_header:NAME, cookie:NAME, query:NAME, user, protocol, sni, cache, country, asn, tls.version, tls.cipher, tls.client.* (16 at most); format= is json, combined or common'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process
alf_bad_otlp:
	call	log_begin
	out_lit 'access_log: an otlp:// destination takes JSON lines (their fields become its attributes): format=combined and common are for files, stdout and syslog'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process
alf_bad_l4:
	call	log_begin
	out_lit 'access_log: fields= and format= are for http listeners (a tcp or udp line has its fixed fields)'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

; rdi = a tcp or udp listener's access_log line: no fields=, no format=
alf_compile_l4:
	push	rdi
	lea	rsi,[str_key_alfields]
	call	node_option
	pop	rdi
	test	rax,rax
	jnz	alf_bad_l4
	lea	rsi,[str_key_alformat]
	call	node_option
	test	rax,rax
	jnz	alf_bad_l4
	mov	dword [g_cmp_alf],0
	mov	dword [g_cmp_alfmt],0
	ret

; ------------------------------------------------------------- the worker

; worker start: the table, when some listener keeps values. eax = 0
alf_worker_init:
	cmp	dword [g_plan_alfs],0
	je	.none
	xor	edi,edi
	mov	esi,[g_sessions]
	shl	rsi,ALF_SHIFT
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	ja	.none
	mov	[g_alf_base],rax
.none:
	xor	eax,eax
	ret

; ebx = session: r8 = its listener's first field, ecx = how many; ZF none.
; Keeps all but rax, rcx, r8, flags.
alf_list:
	sess_ptr
	mov	eax,[rax+S_LST]
	mov	ecx,[g_ls_alf+rax*4]
	test	ecx,ecx
	jz	.out
	movzx	eax,cx
	dec	eax
	shl	rax,4				; AF_SIZE
	lea	r8,[g_alf+rax]
	shr	ecx,16				; (not 0)
.out:
	ret

; ebx = session: rax = its record of values, ZF none. Keeps all but rax.
alf_rec:
	mov	rax,[g_alf_base]
	test	rax,rax
	jz	.out
	push	rcx
	mov	ecx,ebx
	shl	rcx,ALF_SHIFT
	add	rax,rcx
	pop	rcx
.out:
	ret

; ebx = session, r15 = record, g_hm = its request: the values its
; listener's fields want, kept (the response's not there yet). Keeps rbx,
; r12-r15.
alf_request:
	call	alf_list
	jz	.out
	mov	rax,[r15+H_BUF]			; (the cache's verdict: this request's, not
	mov	dword [rax+HB_CST],0		; one before it on these buffers)
	cmp	qword [g_alf_base],0
	je	.out
	push	r12
	push	r13
	push	r14
	mov	r13,r8
	mov	r14d,ecx
	call	alf_rec
	mov	r12,rax
	xor	ecx,ecx
.field:
	cmp	ecx,r14d
	jae	.done
	push	rcx
	mov	dword [r12+ALF_LENS+rcx*4],-1
	mov	eax,[r13+AF_KIND]
	cmp	eax,AFK_HEADER
	je	.header
	cmp	eax,AFK_COOKIE
	je	.cookie
	cmp	eax,AFK_QUERY
	je	.query
	jmp	.next
.header:
	mov	rdi,[r13+AF_NAME]
	mov	esi,[r13+AF_NLEN]
	call	limit_find
	jmp	.keep
.cookie:
	lea	rdi,[limit_key.cookie_name]
	mov	esi,6
	call	limit_find
	test	ecx,ecx
	jz	.next
	lea	rdx,[rsi+rcx]
	mov	rdi,[r13+AF_NAME]
	mov	ecx,[r13+AF_NLEN]
	mov	r8b,';'
	call	limit_field
	jmp	.keep
.query:
	mov	rsi,[g_hm+HM_TARGET]
	mov	ecx,[g_hm+HM_TLEN]
@@:
	test	ecx,ecx
	jz	.next
	dec	ecx
	lodsb
	cmp	al,'?'
	jne	@b
	lea	rdx,[rsi+rcx]
	mov	rdi,[r13+AF_NAME]
	mov	ecx,[r13+AF_NLEN]
	mov	r8b,'&'
	call	limit_field
.keep:						; rsi/ecx: the value, 0 none
	test	ecx,ecx
	jz	.next
	mov	eax,[rsp]
	call	alf_put
.next:
	pop	rcx
	inc	ecx
	add	r13,AF_SIZE
	jmp	.field
.done:
	pop	r14
	pop	r13
	pop	r12
.out:
	ret

; r12 = a record, eax = a field's place, rsi/ecx = its value: kept, cut to
; ALF_CAP. Keeps r12-r15, rbx.
alf_put:
	cmp	ecx,ALF_CAP
	jbe	@f
	mov	ecx,ALF_CAP
@@:
	mov	[r12+ALF_LENS+rax*4],ecx
	imul	eax,eax,ALF_CAP
	lea	rdi,[r12+ALF_VALS+rax]
	rep	movsb
	ret

; ebx = session, g_hm = the backend's final head: the response fields its
; listener's fields want, kept. Keeps all.
alf_response:
	cmp	qword [g_alf_base],0
	je	.out
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r8
	push	r12
	push	r13
	push	r14
	call	alf_list
	jz	.done
	mov	r13,r8
	mov	r14d,ecx
	call	alf_rec
	mov	r12,rax
	xor	ecx,ecx
.field:
	cmp	ecx,r14d
	jae	.done
	cmp	dword [r13+AF_KIND],AFK_RHEADER
	jne	.next
	push	rcx
	mov	rdi,[r13+AF_NAME]
	mov	esi,[r13+AF_NLEN]
	call	limit_find
	test	ecx,ecx
	jz	@f
	mov	eax,[rsp]
	call	alf_put
@@:
	pop	rcx
.next:
	inc	ecx
	add	r13,AF_SIZE
	jmp	.field
.done:
	pop	r14
	pop	r13
	pop	r12
	pop	r8
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
.out:
	ret

; rdi = the line, ebx = session, r15 = record: its listener's fields, each
; a ,"name":value. Keeps rbx, r12-r15.
alf_fields:
	call	alf_list
	jz	.out
	push	r12
	push	r13
	push	r14
	push	rbp
	mov	r13,r8
	mov	r14d,ecx
	call	alf_rec
	mov	r12,rax				; (0: no values kept)
	xor	ebp,ebp
.field:
	cmp	ebp,r14d
	jae	.done
	mov	eax,[r13+AF_KIND]
	cmp	eax,AFK_QUERY
	ja	.computed
	; ,"header.NAME":
	lea	rsi,[.p_header]
	cmp	eax,AFK_RHEADER
	jne	@f
	lea	rsi,[.p_rheader]
@@:
	cmp	eax,AFK_COOKIE
	jne	@f
	lea	rsi,[.p_cookie]
@@:
	cmp	eax,AFK_QUERY
	jne	@f
	lea	rsi,[.p_query]
@@:
	movzx	ecx,byte [rsi]
	inc	rsi
	rep	movsb
	mov	rsi,[r13+AF_NAME]
	mov	ecx,[r13+AF_NLEN]
	rep	movsb
	mov	word [rdi],'":'
	add	rdi,2
	test	r12,r12
	jz	.null
	mov	edx,[r12+ALF_LENS+rbp*4]
	cmp	edx,-1
	je	.null
	mov	eax,ebp
	imul	eax,eax,ALF_CAP
	lea	rsi,[r12+ALF_VALS+rax]
	jmp	.string
.computed:
	cmp	eax,AFK_USER
	je	.user
	cmp	eax,AFK_PROTO
	je	.proto
	cmp	eax,AFK_SNI
	je	.sni
	cmp	eax,AFK_CACHE
	je	.cache
	cmp	eax,AFK_COUNTRY
	je	.country
	cmp	eax,AFK_TLS
	jae	.tls
	; asn
	memit ',"asn":'
	call	.geo_client
	jz	.null
	call	geo_asn
	test	eax,eax
	jz	.null
	call	fmt_u64
	jmp	.next
.country:
	memit ',"country":'
	call	.geo_client
	jz	.null
	call	geo_country
	test	eax,eax
	jz	.null
	mov	byte [rdi],'"'
	mov	[rdi+1],ax
	mov	byte [rdi+3],'"'
	add	rdi,4
	jmp	.next
.user:
	memit ',"user":'
	call	alf_user
	jc	.null
	jmp	.string
.proto:
	memit ',"protocol":"'
	call	alf_proto
	rep	movsb
	mov	byte [rdi],'"'
	inc	rdi
	jmp	.next
.sni:
	memit ',"sni":'
	call	sni_rec
	test	ecx,ecx
	jz	.null
	mov	rsi,rax
	mov	edx,ecx
	jmp	.string
.tls:						; ,"tls.client.cn":"..."
	sub	eax,AFK_TLS
	push	rax
	mov	word [rdi],',"'
	add	rdi,2
	mov	rsi,[r13+AF_NAME]
	mov	ecx,[r13+AF_NLEN]
	rep	movsb
	mov	word [rdi],'":'
	add	rdi,2
	pop	rax
	call	cci_value
	test	ecx,ecx
	jz	.null
	mov	edx,ecx
	jmp	.string
.cache:
	memit ',"cache":'
	call	alf_cache
	jc	.null
	mov	byte [rdi],'"'
	inc	rdi
	rep	movsb
	mov	byte [rdi],'"'
	inc	rdi
	jmp	.next
.string:					; rsi/edx: a value, as a JSON string, as room allows
	lea	rcx,[g_alog_line+ALOG_BUF-128]
	sub	rcx,rdi
	jbe	.null
	cmp	ecx,ALF_CAP * 6
	jbe	@f
	mov	ecx,ALF_CAP * 6
@@:
	mov	byte [rdi],'"'
	inc	rdi
	call	json_text
	mov	byte [rdi],'"'
	inc	rdi
	jmp	.next
.null:
	mov	dword [rdi],'null'
	add	rdi,4
.next:
	inc	ebp
	add	r13,AF_SIZE
	jmp	.field
.done:
	pop	rbp
	pop	r14
	pop	r13
	pop	r12
.out:
	ret
; rsi, edx = the client for a GeoIP lookup; ZF none
.geo_client:
	lea	rsi,[r15+H_CLIENT]
	mov	edx,[r15+H_CKIND]
	test	edx,edx
	ret
.p_header	db 9,',"header.'
.p_rheader	db 18,',"response_header.'
.p_cookie	db 9,',"cookie.'
.p_query	db 8,',"query.'

; r15 = record: rsi/edx = who its route's `auth` proved; CF none. Keeps all
; but rax, rdx, rsi, flags.
alf_user:
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.none
	dec	eax
	imul	rax,rax,RA_SIZE
	cmp	dword [g_acts+rax+RA_AUTH],0
	je	.none
	mov	rsi,[r15+H_BUF]
	mov	edx,[rsi+HB_AUTHL]
	test	edx,edx
	jz	.none
	cmp	edx,AUTH_NAME_MAX
	ja	.none
	lea	rsi,[rsi+HB_AUTHN]
	clc
	ret
.none:
	stc
	ret

; ebx = session, r15 = record: rsi/ecx = its protocol ("HTTP/2"). Keeps all
; but rax, rcx, rsi.
alf_proto:
	sess_ptr
	mov	eax,[rax+S_FLAGS]
	lea	rsi,[.h2]
	mov	ecx,6
	test	eax,SF_H2S
	jnz	.out
	lea	rsi,[.h3]
	test	eax,SF_H3S
	jnz	.out
	lea	rsi,[.h10]
	mov	ecx,8
	test	dword [r15+H_FLAGS],HX_HTTP10
	jnz	.out
	lea	rsi,[.h11]
.out:
	ret
.h2	db 'HTTP/2'
.h3	db 'HTTP/3'
.h10	db 'HTTP/1.0'
.h11	db 'HTTP/1.1'

; ebx = session, r15 = record: rsi/ecx = what its route's cache made of it
; (hit, miss, stored, bypass, method); CF: no `cache` on the route. Keeps
; all but rax, rcx, rsi, flags.
alf_cache:
	mov	eax,[r15+H_ACT]
	test	eax,eax
	jz	.none
	dec	eax
	imul	rax,rax,RA_SIZE
	cmp	dword [g_acts+rax+RA_CACHE],0
	je	.none
	mov	rax,[r15+H_BUF]
	mov	eax,[rax+HB_CST]
	lea	rsi,[.hit]
	mov	ecx,3
	cmp	eax,CST_HIT
	je	.out
	mov	ecx,6
	lea	rsi,[.stored]
	cmp	eax,CST_STORED
	je	.out
	lea	rsi,[.bypass]
	cmp	eax,CST_BYPASS
	je	.out
	lea	rsi,[.method]
	cmp	eax,CST_METHOD
	je	.out
	lea	rsi,[.miss]
	mov	ecx,4
	cmp	eax,CST_MISS
	jne	.none				; (it never got to the cache: a 401...)
.out:
	clc
	ret
.none:
	stc
	ret
.hit	db 'hit'
.stored	db 'stored'
.bypass	db 'bypass'
.method	db 'method'
.miss	db 'miss'

; ebx = session: its listener's format (ALFMT_*). Keeps all but rax.
alf_format:
	sess_ptr
	mov	eax,[rax+S_LST]
	movzx	eax,byte [g_ls_alfmt+rax]
	ret

; rdi = the line (past its destination's byte), ebx = session (r13 its
; pointer), r15 = record, r12d = 0 when the backend answered, eax = the
; format: an NCSA line, to its newline. Keeps rbx, r12-r15.
alf_clf:
	push	rbp
	mov	ebp,eax
	; the client
	call	peer_ptr
	push	rdi
	lea	rdi,[g_ip_a]
	lea	rsi,[rax+P_PEER]
	call	peer_normalize
	pop	rdi
	lea	rsi,[g_ip_a]
	mov	edx,eax
	cmp	dword [r15+H_CKIND],0
	je	@f
	lea	rsi,[r15+H_CLIENT]
	mov	edx,[r15+H_CKIND]
@@:
	call	fmt_ip
	memit ' - '
	call	alf_user
	jc	.no_user
	mov	ecx,AUTH_NAME_MAX * 4
	call	clf_text
	jmp	.time
.no_user:
	mov	byte [rdi],'-'
	inc	rdi
.time:
	; [04/Dec/2026:13:10:01 +0000], from 2026-12-04T13:10:01.123Z
	mov	byte [rdi],' '
	inc	rdi
	push	rdi
	lea	rdi,[g_alf_time]
	call	alog_fmt_time
	pop	rdi
	lea	rsi,[g_alf_time]
	mov	byte [rdi],'['
	mov	ax,[rsi+8]			; day
	mov	[rdi+1],ax
	mov	byte [rdi+3],'/'
	movzx	eax,byte [rsi+5]		; month
	sub	eax,'0'
	imul	eax,eax,10
	movzx	ecx,byte [rsi+6]
	lea	eax,[rax+rcx-'0'-1]
	imul	eax,eax,3
	mov	cx,word [alf_months+rax]
	mov	[rdi+4],cx
	mov	cl,[alf_months+rax+2]
	mov	[rdi+6],cl
	mov	byte [rdi+7],'/'
	mov	eax,[rsi]			; year
	mov	[rdi+8],eax
	mov	byte [rdi+12],':'
	mov	rax,[rsi+11]			; 13:10:01
	mov	[rdi+13],rax
	mov	dword [rdi+21],' +00'
	mov	dword [rdi+25],'00] '
	add	rdi,28
	memit ' "'
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_LTEXT_M]
	mov	edx,[r15+H_LMLEN]
	mov	ecx,64
	call	clf_text
	mov	byte [rdi],' '
	inc	rdi
	mov	rsi,[r15+H_BUF]
	lea	rsi,[rsi+HB_LTEXT_T]
	mov	edx,[r15+H_LTLEN]
	mov	ecx,1600
	call	clf_text
	mov	byte [rdi],' '
	inc	rdi
	call	alf_proto
	rep	movsb
	memit '" '
	mov	eax,[r15+H_STATUS]
	call	fmt_u64
	mov	byte [rdi],' '
	inc	rdi
	mov	rax,[r15+H_XBYTES]
	test	rax,rax
	jnz	@f
	mov	byte [rdi],'-'
	inc	rdi
	jmp	.sent
@@:
	call	fmt_u64
.sent:
	cmp	ebp,ALFMT_COMBINED
	jne	.end
	call	alx_rec
	jz	.no_rf
	push	r12
	mov	r12,rax
	memit ' "'
	lea	rsi,[r12+ALX_RF]
	mov	edx,[r12+ALX_RFL]
	call	.or_dash
	memit '" "'
	lea	rsi,[r12+ALX_UA]
	mov	edx,[r12+ALX_UAL]
	call	.or_dash
	mov	byte [rdi],'"'
	inc	rdi
	pop	r12
	jmp	.end
.no_rf:
	memit ' "-" "-"'
.end:
	mov	byte [rdi],10
	inc	rdi
	pop	rbp
	ret
.or_dash:
	test	edx,edx
	jnz	@f
	mov	byte [rdi],'-'
	inc	rdi
	ret
@@:
	mov	ecx,ALX_UA_CAP * 4 + 16
	jmp	clf_text

; rdi = output, rsi/edx = text, ecx = most bytes to write: as Apache logs a
; field, " and \ and bytes that are not printable ASCII as \xHH. rdi after.
clf_text:
	lea	r8,[rdi+rcx-4]
	xor	ecx,ecx
.next:
	cmp	ecx,edx
	jae	.done
	cmp	rdi,r8
	jae	.done
	movzx	eax,byte [rsi+rcx]
	inc	ecx
	cmp	al,'"'
	je	.esc
	cmp	al,'\'
	je	.esc
	cmp	al,' '
	jb	.esc
	cmp	al,126
	ja	.esc
	mov	[rdi],al
	inc	rdi
	jmp	.next
.esc:
	mov	word [rdi],'\x'
	mov	r9d,eax
	shr	eax,4
	movzx	eax,byte [.hex+rax]
	mov	[rdi+2],al
	and	r9d,15
	movzx	eax,byte [.hex+r9]
	mov	[rdi+3],al
	add	rdi,4
	jmp	.next
.done:
	ret
.hex	db '0123456789abcdef'

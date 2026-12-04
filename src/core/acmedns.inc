; DNS-01 through more providers' APIs (acme.inc has Cloudflare, RFC 2136 and
; Route 53):
;
;   dns=digitalocean dns_token=FILE      api.digitalocean.com, records by id
;   dns=gandi        dns_token=FILE      LiveDNS (a personal access token), record sets
;   dns=desec        dns_token=FILE      deSEC, record sets (TTL 3600, its least)
;   dns=porkbun      dns_key=FILE        "APIKEY:SECRETKEY", records by id
;   dns=acme-dns     dns_api=URL dns_key=FILE
;                                        an acme-dns server (joohoi/acme-dns): FILE its
;                                        /register answer (JSON); each name's
;                                        _acme-challenge a CNAME to its fulldomain
;   dns=httpreq      dns_api=URL [dns_key=FILE]
;                                        lego's HTTP request protocol: POST URL/present
;                                        and URL/cleanup {"fqdn":..., "value":...},
;                                        Basic auth with FILE's "USER:PASSWORD": any
;                                        DNS that a small hook can write
;
; dns_api= (another base URL), dns_wait= and dns_trust= as for Cloudflare. The
; zone is found as Cloudflare's is, the name, then each parent, the first the
; account holds. Where a provider keeps one record set a name (Gandi, deSEC), a
; wildcard and its parent, one name to DNS, get both values in it.

DX_DO		:= 4
DX_GANDI	:= 5
DX_DESEC	:= 6
DX_PORKBUN	:= 7
DX_ACMEDNS	:= 8
DX_HTTPREQ	:= 9
DX_REL		:= 256				; a record's name in its zone, each authorization

bss
	g_dx_vals:	rb 44 * ACME_NAMES	; each authorization's value (43)
	g_dx_rel:	rb DX_REL * ACME_NAMES
	g_dx_rell:	rd ACME_NAMES
	g_dx_tmp:	rb 512
end bss

enumdef e_dnsx, 'digitalocean', 'gandi', 'desec', 'porkbun', 'acme-dns', 'httpreq'

rodata
	dx_apis:				; defaults (acme-dns and httpreq: none)
		dq dx_api_do, dx_api_gandi, dx_api_desec, dx_api_pb, 0, 0
	dx_apil	dd 26, 21, 17, 23, 0, 0
	dx_api_do	db 'https://api.digitalocean.com'
	dx_api_gandi	db 'https://api.gandi.net'
	dx_api_desec	db 'https://desec.io'
	dx_api_pb	db 'https://api.porkbun.com'
end rodata

; ----------------------------------------------------------------- the plan

; rbx = the acme node, rsi/[rax+A_VLEN] = a dns= that is not Cloudflare,
; RFC 2136 or Route 53: one of these, its options read. Exits on a bad one.
compile_acme_dnsx:
	mov	rdi,rsi
	mov	esi,[rax+A_VLEN]
	lea	rdx,[e_dnsx]
	call	list_index
	test	eax,eax
	js	dx_bad
	lea	ecx,[rax+DX_DO]
	mov	[g_plan_acme+ACM_DNS],ecx
	mov	rcx,[dx_apis+rax*8]
	mov	[g_plan_acme+ACM_DNSAPI],rcx
	mov	ecx,[dx_apil+rax*4]
	mov	[g_plan_acme+ACM_DNSAPIL],ecx
	mov	dword [g_plan_acme+ACM_DNSWAIT],20000
	cmp	eax,DX_DESEC - DX_DO		; (deSEC's servers take a while)
	jne	@f
	mov	dword [g_plan_acme+ACM_DNSWAIT],60000
@@:
	mov	dword [g_plan_acme+ACM_DNSTOKL],0
	; dns_api=
	mov	rdi,rbx
	lea	rsi,[compile_acme_dns.k_api]
	call	node_option
	test	rax,rax
	jz	.api_done
	mov	rsi,[rax+A_VAL]
	mov	ecx,[rax+A_VLEN]
	cmp	ecx,9
	jb	dx_bad
	cmp	ecx,200
	ja	dx_bad
	mov	rdx,'https://'
	cmp	[rsi],rdx
	jne	dx_bad
	call	acme_safe
	jc	dx_bad
	cmp	byte [rsi+rcx-1],'/'
	jne	@f
	dec	ecx
@@:
	mov	[g_plan_acme+ACM_DNSAPI],rsi
	mov	[g_plan_acme+ACM_DNSAPIL],ecx
.api_done:
	cmp	dword [g_plan_acme+ACM_DNSAPIL],0
	je	dx_bad				; (acme-dns, httpreq: their URL is needed)
	; dns_wait=
	mov	rdi,rbx
	lea	rsi,[compile_acme_dns.k_wait]
	call	node_option
	test	rax,rax
	jz	@f
	mov	rdi,[rax+A_VAL]
	mov	esi,[rax+A_VLEN]
	call	parse_duration
	jc	dx_bad
	xor	edx,edx
	mov	ecx,1000
	div	rcx
	cmp	rax,600000
	ja	dx_bad
	mov	[g_plan_acme+ACM_DNSWAIT],eax
@@:
	; the credentials
	mov	eax,[g_plan_acme+ACM_DNS]
	cmp	eax,DX_PORKBUN
	jb	.token
	cmp	eax,DX_ACMEDNS
	je	.acmedns
	lea	rsi,[compile_acme_rfc2136.k_key]	; porkbun, httpreq: dns_key=FILE, a line
	call	dx_line
	jnc	.check_key
	cmp	dword [g_plan_acme+ACM_DNS],DX_HTTPREQ
	je	.trust				; (httpreq: no auth, if so)
	jmp	dx_bad
.check_key:
	cmp	dword [g_plan_acme+ACM_DNS],DX_PORKBUN
	jne	.trust
	call	dx_split			; APIKEY:SECRET
	jc	dx_bad
	jmp	.trust
.token:
	lea	rsi,[compile_acme_dns.k_tok]
	call	dx_line
	jc	dx_bad
	jmp	.trust
.acmedns:
	call	dx_acmedns_creds
	jc	dx_bad
.trust:
	jmp	compile_acme_dns.dns_trust

; rbx = the node, rsi = a key (dns_token, dns_key) naming a file: its first
; line (printable, 255 bytes at most) in ACM_DNSTOK. CF: no key, or a bad file.
dx_line:
	mov	rdi,rbx
	call	node_option
	test	rax,rax
	jz	.no
	call	dx_file
	jc	.no
	xor	ecx,ecx
@@:
	cmp	ecx,edx
	jae	@f
	cmp	byte [rax+rcx],0x20
	jb	@f
	cmp	byte [rax+rcx],0x7E
	ja	.no
	inc	ecx
	jmp	@b
@@:
	test	ecx,ecx
	jz	.no
	cmp	ecx,255
	ja	.no
	mov	[g_plan_acme+ACM_DNSTOKL],ecx
	mov	rsi,rax
	lea	rdi,[g_plan_acme+ACM_DNSTOK]
	rep	movsb
	clc
	ret
.no:
	stc
	ret

; rax = an option naming a file: rax = its contents, rdx their length. CF: none.
dx_file:
	mov	rsi,[rax+A_VAL]
	mov	ecx,[rax+A_VLEN]
	cmp	ecx,4096
	jae	.no
	lea	rdi,[g_trust_path]
	push	rcx
	rep	movsb
	pop	rcx
	mov	byte [g_trust_path+rcx],0
	lea	rdi,[g_trust_path]
	lea	rsi,[g_ar_text]
	call	read_file
	test	rax,rax
	js	.no
	clc
	ret
.no:
	stc
	ret

; ACM_DNSTOK "A:B": CF unless both are there. eax = A's length.
dx_split:
	xor	eax,eax
	mov	ecx,[g_plan_acme+ACM_DNSTOKL]
@@:
	cmp	eax,ecx
	jae	.no
	cmp	byte [g_plan_acme+ACM_DNSTOK+rax],':'
	je	@f
	inc	eax
	jmp	@b
@@:
	test	eax,eax
	jz	.no
	lea	edx,[rax+1]
	cmp	edx,ecx
	jae	.no
	clc
	ret
.no:
	stc
	ret

; rbx = the node: dns_key=FILE, acme-dns's /register answer: its username,
; password and subdomain into ACM_DNSTOK as "USER:PASSWORD:SUBDOMAIN". CF: bad.
dx_acmedns_creds:
	push	r12
	push	r13
	mov	rdi,rbx
	lea	rsi,[compile_acme_rfc2136.k_key]
	call	node_option
	test	rax,rax
	jz	.no
	call	dx_file
	jc	.no
	mov	r12,rax
	lea	r13,[rax+rdx]
	mov	rsi,r12
	mov	rdx,r13
	call	json_valid
	jc	.no
	lea	rdi,[g_plan_acme+ACM_DNSTOK]
	cstring .n_user, 'username'
	lea	rsi,[.n_user]
	mov	ecx,8
	call	.field
	jc	.no
	mov	byte [rdi],':'
	inc	rdi
	cstring .n_pass, 'password'
	lea	rsi,[.n_pass]
	mov	ecx,8
	call	.field
	jc	.no
	mov	byte [rdi],':'
	inc	rdi
	cstring .n_sub, 'subdomain'
	lea	rsi,[.n_sub]
	mov	ecx,9
	call	.field
	jc	.no
	lea	rax,[g_plan_acme+ACM_DNSTOK]
	sub	rdi,rax
	mov	[g_plan_acme+ACM_DNSTOKL],edi
	clc
	jmp	.out
.no:
	stc
.out:
	pop	r13
	pop	r12
	ret
; rsi/ecx = a name, rdi = out: its string value, safe (letters, digits, - _ .),
; rdi past it; CF none, or not one
.field:
	push	rdi
	mov	rdi,rsi
	mov	rsi,r12
	mov	rdx,r13
	call	json_get
	pop	rdi
	jc	.f_no
	test	rax,rax
	jz	.f_no
	lea	rcx,[g_plan_acme+ACM_DNSTOK+250]
	sub	rcx,rdi
	cmp	ecx,8
	jb	.f_no
	mov	rsi,rax
	push	rdi
	call	json_string
	pop	rdi
	jc	.f_no
	test	eax,eax
	jz	.f_no
	xor	ecx,ecx
@@:
	movzx	edx,byte [rdi+rcx]
	cmp	dl,'-'
	je	.f_ok
	cmp	dl,'_'
	je	.f_ok
	cmp	dl,'.'
	je	.f_ok
	cmp	dl,'0'
	jb	.f_no
	cmp	dl,'9'
	jbe	.f_ok
	or	dl,0x20
	cmp	dl,'a'
	jb	.f_no
	cmp	dl,'z'
	ja	.f_no
.f_ok:
	inc	ecx
	cmp	ecx,eax
	jb	@b
	add	rdi,rax
	clc
	ret
.f_no:
	stc
	ret

dx_bad:
	call	log_begin
	out_lit 'acme challenge=dns-01: dns= is cloudflare, route53, rfc2136, digitalocean, gandi, desec (dns_token=FILE), porkbun (dns_key=FILE of APIKEY:SECRETKEY), acme-dns (dns_api=URL dns_key=FILE, its /register answer) or httpreq (dns_api=URL, dns_key=FILE of USER:PASSWORD if it asks); dns_api=https://URL, dns_wait= (10 min at most), dns_trust=FILE as wanted'
	call	log_end
	mov	edi,EXIT_CONFIG
	jmp	exit_process

; --------------------------------------------------------------- requests

; dns_request's header lines for these providers: g_ac_xhdr. Keeps rsi, rcx,
; rdx, r8, r9.
dx_header:
	push	rsi
	push	rcx
	push	rdx
	push	r8
	lea	rdi,[g_ac_xbuf]
	mov	eax,[g_plan_acme+ACM_DNS]
	cmp	eax,DX_DESEC
	je	.token
	cmp	eax,DX_PORKBUN
	je	.done				; (its keys go in the body)
	cmp	eax,DX_ACMEDNS
	je	.acmedns
	cmp	eax,DX_HTTPREQ
	je	.basic
	memit_x 'Authorization: Bearer '
	jmp	.tok
.token:
	memit_x 'Authorization: Token '
.tok:
	lea	rsi,[g_plan_acme+ACM_DNSTOK]
	mov	ecx,[g_plan_acme+ACM_DNSTOKL]
	rep	movsb
	memit_x 13,10
	jmp	.done
.basic:
	cmp	dword [g_plan_acme+ACM_DNSTOKL],0
	je	.done
	memit_x 'Authorization: Basic '
	lea	rsi,[g_plan_acme+ACM_DNSTOK]
	mov	edx,[g_plan_acme+ACM_DNSTOKL]
	call	base64_encode
	memit_x 13,10
	jmp	.done
.acmedns:					; USER:PASSWORD:SUBDOMAIN
	memit_x 'X-Api-User: '
	lea	rsi,[g_plan_acme+ACM_DNSTOK]
@@:
	lodsb
	cmp	al,':'
	je	@f
	stosb
	jmp	@b
@@:
	push	rsi				; (memit_x takes rsi)
	memit_x 13,10,'X-Api-Key: '
	pop	rsi
@@:
	lodsb
	cmp	al,':'
	je	@f
	stosb
	jmp	@b
@@:
	memit_x 13,10
.done:
	lea	rax,[g_ac_xbuf]
	mov	[g_ac_xhdr],rax
	sub	rdi,rax
	mov	[g_ac_xhdrl],edi
	lea	rax,[dns_request.ct_json]
	mov	[g_ac_ctype],rax
	pop	r8
	pop	rdx
	pop	rcx
	pop	rsi
	ret

; rdi = out, the URL's start in g_ac_durl: rsi/rcx the URL, rdx/r8 the body
; in g_ac_pay up to rbx, r9 the method; a request; CF: no answer. (A helper
; for the calls below.)
macro dx_call meth
	lea	rsi,[g_ac_durl]
	mov	rcx,rdi
	sub	rcx,rsi
	lea	rdx,[g_ac_pay]
	mov	r8,rbx
	sub	r8,rdx
	match =0, meth
		xor	r9d,r9d
	else
		lea	r9,[meth]
	end match
	call	dns_request
end macro

cstring dx_m_put, 'PUT ',0
cstring dx_m_patch, 'PATCH ',0
cstring dx_m_delete, 'DELETE ',0

; ebx' caller: r12d = the authorization, g_ac_ident its name, g_ac_txt its
; value: the record made. CF: failed (g_ac_why).
dx_create:
	push	rbx
	push	r13
	push	r14
	imul	edi,r12d,44			; its value, kept (record sets, httpreq's cleanup)
	lea	rdi,[g_dx_vals+rdi]
	lea	rsi,[g_ac_txt]
	mov	ecx,43
	rep	movsb
	cstring .w_api, 'the DNS API would not make the TXT record',0
	lea	rax,[.w_api]
	mov	[g_ac_why],rax
	mov	eax,[g_plan_acme+ACM_DNS]
	cmp	eax,DX_ACMEDNS
	je	.acmedns
	cmp	eax,DX_HTTPREQ
	je	.httpreq
	call	dx_zone				; g_ac_dzone, the record's name in it
	jc	.out
	mov	eax,[g_plan_acme+ACM_DNS]
	cmp	eax,DX_GANDI
	je	.gandi
	cmp	eax,DX_DESEC
	je	.desec
	cmp	eax,DX_PORKBUN
	je	.porkbun
	; DigitalOcean: POST /v2/domains/ZONE/records
	lea	rdi,[g_ac_durl]
	call	dns_base
	memit_x '/v2/domains/'
	call	dx_zone_put
	memit_x '/records'
	lea	rbx,[g_ac_pay]
	xchg	rbx,rdi
	memit_x '{"type":"TXT","name":"'
	call	dx_rel_put
	memit_x '","data":"'
	call	dx_val_put
	memit_x '","ttl":60}'
	xchg	rbx,rdi
	dx_call 0
	jc	.out
	call	dx_2xx
	jc	.out
	cstring .n_rec, 'domain_record'
	lea	rsi,[.n_rec]
	mov	ecx,13
	call	dx_id
	jmp	.out
.porkbun:					; POST /api/json/v3/dns/create/ZONE
	lea	rdi,[g_ac_durl]
	call	dns_base
	memit_x '/api/json/v3/dns/create/'
	call	dx_zone_put
	lea	rbx,[g_ac_pay]
	xchg	rbx,rdi
	call	dx_pb_keys
	memit_x ',"name":"'
	call	dx_rel_put
	memit_x '","type":"TXT","content":"'
	call	dx_val_put
	memit_x '","ttl":"600"}'
	xchg	rbx,rdi
	dx_call 0
	jc	.out
	call	dx_pb_ok
	jc	.out
	xor	esi,esi				; its "id", at the top
	call	dx_id
	jmp	.out
.gandi:						; PUT /v5/livedns/domains/ZONE/records/REL/TXT
	call	dx_gandi_url
	lea	rbx,[g_ac_pay]
	xchg	rbx,rdi
	memit_x '{"rrset_ttl":300,"rrset_values":['
	xor	edx,edx
	call	dx_vals_put
	memit_x ']}'
	xchg	rbx,rdi
	dx_call dx_m_put
	jc	.out
	call	dx_2xx
	jc	.out
	jmp	.mark
.desec:						; PATCH /api/v1/domains/ZONE/rrsets/ [{...}]
	lea	rdi,[g_ac_durl]
	call	dns_base
	memit_x '/api/v1/domains/'
	call	dx_zone_put
	memit_x '/rrsets/'
	lea	rbx,[g_ac_pay]
	xchg	rbx,rdi
	memit_x '[{"subname":"'
	call	dx_rel_put
	memit_x '","type":"TXT","ttl":3600,"records":['
	mov	edx,1				; (each value quoted inside)
	call	dx_vals_put
	memit_x ']}]'
	xchg	rbx,rdi
	dx_call dx_m_patch
	jc	.out
	call	dx_2xx
	jc	.out
	jmp	.mark
.acmedns:					; POST URL/update
	lea	rdi,[g_ac_durl]
	call	dns_base
	memit_x '/update'
	lea	rbx,[g_ac_pay]
	xchg	rbx,rdi
	memit_x '{"subdomain":"'
	lea	rsi,[g_plan_acme+ACM_DNSTOK]	; (after the second ':')
	mov	ecx,2
@@:
	lodsb
	cmp	al,':'
	jne	@b
	loop	@b
	lea	rcx,[g_plan_acme+ACM_DNSTOK]
	add	ecx,[g_plan_acme+ACM_DNSTOKL]
	sub	rcx,rsi
	rep	movsb
	memit_x '","txt":"'
	call	dx_val_put
	memit_x '"}'
	xchg	rbx,rdi
	dx_call 0
	jc	.out
	call	dx_2xx
	jc	.out
	jmp	.mark
.httpreq:
	call	dx_name_keep			; (the name, for the cleanup too)
	cstring .p_present, '/present',0
	lea	rsi,[.p_present]
	call	dx_hook
	jc	.out
.mark:
	mov	dword [g_ac_didl+r12*4],1	; (something to remove: dns_clean comes here)
	clc
.out:
	pop	r14
	pop	r13
	pop	rbx
	ret

; r12d: the record made, removed. Keeps r12.
dx_clean:
	push	rbx
	mov	eax,[g_plan_acme+ACM_DNS]
	cmp	eax,DX_ACMEDNS
	je	.done				; (acme-dns keeps the last two: nothing to remove)
	cmp	eax,DX_HTTPREQ
	je	.httpreq
	cmp	eax,DX_GANDI
	je	.gandi
	cmp	eax,DX_DESEC
	je	.desec
	cmp	eax,DX_PORKBUN
	je	.porkbun
	lea	rdi,[g_ac_durl]			; DigitalOcean: DELETE .../records/ID
	call	dns_base
	memit_x '/v2/domains/'
	call	dx_zone_put
	memit_x '/records/'
	call	dx_did_put
	lea	rbx,[g_ac_pay]
	dx_call dx_m_delete
	jmp	.done
.porkbun:					; POST .../dns/delete/ZONE/ID
	lea	rdi,[g_ac_durl]
	call	dns_base
	memit_x '/api/json/v3/dns/delete/'
	call	dx_zone_put
	mov	byte [rdi],'/'
	inc	rdi
	call	dx_did_put
	lea	rbx,[g_ac_pay]
	xchg	rbx,rdi
	call	dx_pb_keys
	mov	byte [rdi],'}'
	inc	rdi
	xchg	rbx,rdi
	dx_call 0
	jmp	.done
.gandi:
	call	dx_gandi_url
	lea	rbx,[g_ac_pay]
	dx_call dx_m_delete
	jmp	.done
.desec:						; DELETE .../rrsets/REL/TXT/
	lea	rdi,[g_ac_durl]
	call	dns_base
	memit_x '/api/v1/domains/'
	call	dx_zone_put
	memit_x '/rrsets/'
	call	dx_rel_put
	memit_x '/TXT/'
	lea	rbx,[g_ac_pay]
	dx_call dx_m_delete
	jmp	.done
.httpreq:
	lea	rsi,[.p_cleanup]
	call	dx_hook
.done:
	mov	dword [g_ac_didl+r12*4],0
	pop	rbx
	ret
cstring .p_cleanup, '/cleanup',0

; rsi = "/present" or "/cleanup", r12d = the authorization: lego's httpreq
; call, {"fqdn":"_acme-challenge.NAME.","value":"..."}. CF: failed.
dx_hook:
	push	rbx
	lea	rdi,[g_ac_durl]
	push	rsi
	call	dns_base
	pop	rsi
	call	fmt_cstr
	lea	rbx,[g_ac_pay]
	xchg	rbx,rdi
	memit_x '{"fqdn":"_acme-challenge.'
	imul	eax,r12d,256			; (the name, kept at present)
	lea	rsi,[g_ac_dname+rax]
	mov	ecx,[g_ac_dnamel+r12*4]
	rep	movsb
	memit_x '.","value":"'
	call	dx_val_put
	memit_x '"}'
	xchg	rbx,rdi
	dx_call 0
	jc	.out
	call	dx_2xx
.out:
	pop	rbx
	ret

; r12d: g_ac_ident kept as the authorization's name (g_ac_dname)
dx_name_keep:
	imul	edi,r12d,256
	lea	rdi,[g_ac_dname+rdi]
	lea	rsi,[g_ac_ident]
	mov	ecx,[g_ac_identl]
	cmp	ecx,255
	jbe	@f
	mov	ecx,255
@@:
	mov	[g_ac_dnamel+r12*4],ecx
	rep	movsb
	ret

; r12d = the authorization, g_ac_ident its name: the zone holding it (the
; name, then each parent, the first the account has) in g_ac_dzone, the
; record's name in it (_acme-challenge[.SUB]) in g_dx_rel. CF: none.
dx_zone:
	push	rbx
	push	r13
	call	dx_name_keep
	cstring .w_zone, 'no DNS zone of the account holds the name',0
	lea	rax,[.w_zone]
	mov	[g_ac_why],rax
	xor	r13d,r13d			; the candidate: the name + r13
.cand:
	lea	rsi,[g_ac_ident+r13]
	mov	ecx,[g_ac_identl]
	sub	ecx,r13d
	cmp	ecx,63
	ja	.parent
	mov	rdi,rsi				; (a zone has a dot in it)
	mov	al,'.'
	push	rcx
	repne	scasb
	pop	rcx
	jne	.fail
	; its own name, as the zone, for the probe
	imul	edi,r12d,64
	lea	rdi,[g_ac_dzone+rdi]
	mov	[g_ac_dzonel+r12*4],ecx
	rep	movsb
	lea	rdi,[g_ac_durl]
	call	dns_base
	lea	rbx,[g_ac_pay]
	mov	eax,[g_plan_acme+ACM_DNS]
	cmp	eax,DX_GANDI
	je	.gandi
	cmp	eax,DX_DESEC
	je	.desec
	cmp	eax,DX_PORKBUN
	je	.porkbun
	memit_x '/v2/domains/'			; DigitalOcean
	call	dx_zone_put
	jmp	.get
.gandi:
	memit_x '/v5/livedns/domains/'
	call	dx_zone_put
	jmp	.get
.desec:
	memit_x '/api/v1/domains/'
	call	dx_zone_put
	mov	byte [rdi],'/'
	inc	rdi
.get:
	lea	rbx,[g_ac_pay]
	xor	r8d,r8d
	lea	rsi,[g_ac_durl]
	mov	rcx,rdi
	sub	rcx,rsi
	xor	edx,edx
	xor	r9d,r9d
	call	dns_request
	jc	.out
	cmp	dword [g_ac_st],200
	je	.found
	jmp	.parent
.porkbun:					; POST .../dns/retrieve/ZONE, "SUCCESS"
	memit_x '/api/json/v3/dns/retrieve/'
	call	dx_zone_put
	xchg	rbx,rdi
	call	dx_pb_keys
	mov	byte [rdi],'}'
	inc	rdi
	xchg	rbx,rdi
	dx_call 0
	jc	.out
	call	dx_pb_ok
	jnc	.found
.parent:
	inc	r13d
	cmp	r13d,[g_ac_identl]
	jae	.fail
	cmp	byte [g_ac_ident+r13-1],'.'
	jne	.parent
	jmp	.cand
.found:
	; _acme-challenge, then the labels above the zone
	imul	edi,r12d,DX_REL
	lea	rdi,[g_dx_rel+rdi]
	mov	rbx,rdi
	memit_x '_acme-challenge'
	test	r13d,r13d
	jz	@f
	mov	byte [rdi],'.'
	inc	rdi
	lea	rsi,[g_ac_ident]
	lea	ecx,[r13-1]			; (without the dot before the zone)
	cmp	ecx,DX_REL - 20
	ja	.fail
	rep	movsb
@@:
	sub	rdi,rbx
	mov	[g_dx_rell+r12*4],edi
	clc
	jmp	.out
.fail:
	stc
.out:
	pop	r13
	pop	rbx
	ret

; rdi = out: the authorization's zone (r12d), its record's name, its value,
; its record's id. rdi past it.
dx_zone_put:
	imul	esi,r12d,64
	lea	rsi,[g_ac_dzone+rsi]
	mov	ecx,[g_ac_dzonel+r12*4]
	rep	movsb
	ret
dx_rel_put:
	imul	esi,r12d,DX_REL
	lea	rsi,[g_dx_rel+rsi]
	mov	ecx,[g_dx_rell+r12*4]
	rep	movsb
	ret
dx_val_put:
	imul	esi,r12d,44
	lea	rsi,[g_dx_vals+rsi]
	mov	ecx,43
	rep	movsb
	ret
dx_did_put:
	imul	esi,r12d,64
	lea	rsi,[g_ac_did+rsi]
	mov	ecx,[g_ac_didl+r12*4]
	rep	movsb
	ret

; rdi = out, edx = 1 to quote each inside (deSEC): "V","V" for every
; authorization up to r12d whose record is this one's (the same zone and name:
; a wildcard and its parent). rdi past it.
dx_vals_put:
	push	r13
	push	r14
	mov	r14d,edx
	xor	r13d,r13d
.one:
	cmp	r13d,r12d
	ja	.done
	; the same zone and record name as r12d's?
	mov	eax,[g_ac_dzonel+r13*4]
	cmp	eax,[g_ac_dzonel+r12*4]
	jne	.next
	mov	eax,[g_dx_rell+r13*4]
	cmp	eax,[g_dx_rell+r12*4]
	jne	.next
	push	rdi
	imul	esi,r13d,DX_REL
	lea	rsi,[g_dx_rel+rsi]
	imul	edi,r12d,DX_REL
	lea	rdi,[g_dx_rel+rdi]
	mov	ecx,eax
	repe	cmpsb
	jne	.differs
	imul	esi,r13d,64
	lea	rsi,[g_ac_dzone+rsi]
	imul	edi,r12d,64
	lea	rdi,[g_ac_dzone+rdi]
	mov	ecx,[g_ac_dzonel+r12*4]
	repe	cmpsb
.differs:
	pop	rdi
	jne	.next
	cmp	r13d,0				; (a comma between them)
	je	@f
	cmp	byte [rdi-1],'['
	je	@f
	mov	byte [rdi],','
	inc	rdi
@@:
	mov	byte [rdi],'"'
	inc	rdi
	test	r14d,r14d
	jz	@f
	mov	word [rdi],'\"'
	add	rdi,2
@@:
	imul	esi,r13d,44
	lea	rsi,[g_dx_vals+rsi]
	mov	ecx,43
	rep	movsb
	test	r14d,r14d
	jz	@f
	mov	word [rdi],'\"'
	add	rdi,2
@@:
	mov	byte [rdi],'"'
	inc	rdi
.next:
	inc	r13d
	jmp	.one
.done:
	pop	r14
	pop	r13
	ret

; rdi = out: Gandi's record set URL, .../domains/ZONE/records/REL/TXT
dx_gandi_url:
	lea	rdi,[g_ac_durl]
	call	dns_base
	memit_x '/v5/livedns/domains/'
	call	dx_zone_put
	memit_x '/records/'
	call	dx_rel_put
	memit_x '/TXT'
	ret

; rdi = out: {"secretapikey":"...","apikey":"..." (no closing brace)
dx_pb_keys:
	memit_x '{"secretapikey":"'
	lea	rsi,[g_plan_acme+ACM_DNSTOK]
	mov	ecx,[g_plan_acme+ACM_DNSTOKL]
	xor	edx,edx				; (APIKEY:SECRET)
@@:
	cmp	byte [rsi+rdx],':'
	je	@f
	inc	edx
	jmp	@b
@@:
	push	rsi
	push	rdx
	lea	rsi,[rsi+rdx+1]
	sub	ecx,edx
	dec	ecx
	rep	movsb
	memit_x '","apikey":"'
	pop	rcx
	pop	rsi
	rep	movsb
	mov	byte [rdi],'"'
	inc	rdi
	ret

; the answer: CF unless a 2xx
dx_2xx:
	mov	eax,[g_ac_st]
	sub	eax,200
	cmp	eax,100
	cmc
	ret

; Porkbun's answer: CF unless 200 with "status":"SUCCESS"
dx_pb_ok:
	cmp	dword [g_ac_st],200
	jne	.no
	mov	rsi,[g_ac_rb]
	mov	edx,[g_ac_rbl]
	add	rdx,rsi
	cstring .n_status, 'status'
	lea	rdi,[.n_status]
	mov	ecx,6
	call	json_get
	jc	.no
	test	rax,rax
	jz	.no
	mov	rsi,rax
	lea	rdi,[g_dx_tmp]
	mov	ecx,16
	call	json_string
	jc	.no
	cmp	eax,7
	jne	.no
	cmp	dword [g_dx_tmp],'SUCC'
	jne	.no
	clc
	ret
.no:
	stc
	ret

; rsi/ecx = an object of the answer holding "id" (0: the answer itself): its
; id (a number or a safe string) into g_ac_did, r12d's. CF: none.
dx_id:
	cstring .w_id, 'the DNS API did not say the record',39,'s id',0
	lea	rax,[.w_id]
	mov	[g_ac_why],rax
	push	rsi
	push	rcx
	mov	rsi,[g_ac_rb]
	mov	edx,[g_ac_rbl]
	add	rdx,rsi
	pop	rcx
	pop	rdi
	test	rdi,rdi
	jz	.top
	call	json_get
	jc	.no
	test	rax,rax
	jz	.no
	mov	rsi,rax
	mov	rdx,r8
	cmp	byte [rsi],'{'
	jne	.no
.top:
	cstring .n_id, 'id'
	lea	rdi,[.n_id]
	mov	ecx,2
	call	json_get
	jc	.no
	test	rax,rax
	jz	.no
	mov	rsi,rax
	imul	edi,r12d,64
	lea	rdi,[g_ac_did+rdi]
	cmp	byte [rsi],'"'
	jne	.number
	push	rdi
	mov	ecx,63
	call	json_string
	pop	rdi
	jc	.no
	jmp	.check
.number:
	xor	eax,eax
@@:
	movzx	ecx,byte [rsi+rax]
	sub	cl,'0'
	cmp	cl,9
	ja	@f
	add	cl,'0'
	mov	[rdi+rax],cl
	inc	eax
	cmp	eax,63
	jb	@b
@@:
.check:
	test	eax,eax
	jz	.no
	xor	ecx,ecx
@@:
	movzx	edx,byte [rdi+rcx]
	cmp	dl,'-'
	je	.ch
	cmp	dl,'_'
	je	.ch
	cmp	dl,'0'
	jb	.no
	cmp	dl,'9'
	jbe	.ch
	or	dl,0x20
	cmp	dl,'a'
	jb	.no
	cmp	dl,'z'
	ja	.no
.ch:
	inc	ecx
	cmp	ecx,eax
	jb	@b
	mov	[g_ac_didl+r12*4],eax
	clc
	ret
.no:
	stc
	ret

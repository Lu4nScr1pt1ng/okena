; The TLS a session came over and the certificate its client showed, for
; `${tls.version}`, `${tls.cipher}` and `${tls.client.*}` (header values,
; redirects, `match`, access log fields):
;
;   ${tls.version}               TLSv1.3, TLSv1.2
;   ${tls.cipher}                TLS_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_...
;   ${tls.client.verify}         SUCCESS when a certificate was verified, else NONE
;   ${tls.client.subject}        its subject, as RFC 4514 writes a name
;   ${tls.client.issuer}         its issuer, the same way
;   ${tls.client.cn}             the subject's commonName
;   ${tls.client.serial}         the serial number, hex
;   ${tls.client.fingerprint}    SHA-256 of the certificate, hex
;   ${tls.client.not_before}     2026-12-04T10:00:00Z
;   ${tls.client.not_after}
;   ${tls.client.san}            DNS:a.example,URI:spiffe://x/y,email:a@b,IP:10.0.0.1
;   ${tls.client.dns}            its DNS names, URIs, e-mail addresses alone
;   ${tls.client.uri}
;   ${tls.client.email}
;   ${tls.client.cert}           the certificate in PEM, URL-encoded (nginx's
;                                $ssl_client_escaped_cert)
;   ${tls.client.xfcc}           Envoy's x-forwarded-client-cert element:
;                                Hash=..;Subject="..";URI=..;DNS=..
;
; Kept only when the configuration reads them. Each session has a 16-byte
; record (CV_*: the version and the suite, written when its handshake is
; done) and, for certificates, a 4 KiB one (CD_*: the leaf's DER and its
; SHA-256), both mapped untouched and touched only by the sessions that
; need them. An HTTP/2 or HTTP/3 stream reads its connection's.
;
; A resumption carries no certificate. A ticket of a `client_ca` listener
; names the certificate by its SHA-256 (TKP_FP, TK12P_FP), and a store the
; workers share (CCS_SLOTS records, keyed by it) gives the certificate back;
; a ticket whose certificate is not there any more is not taken, and the
; client shows its certificate again in a full handshake. So what a backend
; is told never depends on how the connection began.
;
; The handshake leaves the certificate in g_ccl (cci_stage, after it was
; verified; cci_resume, from the store), with the TS it is for; the
; session's caller takes it (cci_take) in the same turn of the loop. A
; staged certificate whose TS is not the session's is never taken, and
; every hello starts with none staged (cci_hello_reset).

TV_SHIFT	:= 4
TV_GEN		:= 0				; d: the session's generation then
TV_VER		:= 4				; d: 12, 13; 0 none
TV_SUITE	:= 8				; d: the suite's IANA code
CR_SHIFT	:= 12
CR_GEN		:= 0				; d: the session's generation then (the store: a lock)
CR_LEN		:= 4				; d: the leaf's DER, 0 none
CR_FP		:= 8				; its SHA-256 (32)
CR_DER		:= 48
CR_DER_MAX	:= (1 shl CR_SHIFT) - CR_DER	; a larger certificate is not kept
CCS_SLOTS	:= 4096				; the store: 16 MiB, touched as used
CCI_TMP		:= 65536
CCI_B64		:= 8192
CCI_RDN_MAX	:= 64

CCV_VER		:= 0
CCV_CIPHER	:= 1
CCV_VERIFY	:= 2
CCV_SUBJECT	:= 3
CCV_ISSUER	:= 4
CCV_CN		:= 5
CCV_SERIAL	:= 6
CCV_FP		:= 7
CCV_NB		:= 8
CCV_NA		:= 9
CCV_SAN		:= 10
CCV_DNS		:= 11
CCV_URI		:= 12
CCV_EMAIL	:= 13
CCV_CERT	:= 14
CCV_XFCC	:= 15
CCV_CERTS	:= CCV_VERIFY			; from here on the certificate is needed

bss
	align 8
	g_cv_base	dq ?			; the sessions' records, 0 none
	g_ccd_base	dq ?
	g_ccs_shm	dq ?			; the store (supervisor's, shared), 0 none
	g_ccl_ts	dq ?			; g_ccl is staged for this TS, 0 none
	g_ccl_src	dd ?			; 1 a full handshake's, 2 the store's
	g_plan_tlsv	dd ?			; ${tls.version}, ${tls.cipher}: the CV records
	g_plan_ccert	dd ?			; ${tls.client.*}: the CD records and the store
	g_cci_t14	rb 16
	align 8
	g_cci_rdn	rq CCI_RDN_MAX		; a name's RDNs, to write them last first
	g_cci_rdne	rq CCI_RDN_MAX
	align 16
	g_ccl:		rb 1 shl CR_SHIFT
	g_cci_tmp:	rb CCI_TMP
	g_cci_b64:	rb CCI_B64
end bss

rodata
	; a name's attributes: the OID's length, the OID, the name's length, the name
	cci_attrs:
	db 3, 0x55,0x04,0x03, 2,'CN'
	db 3, 0x55,0x04,0x06, 1,'C'
	db 3, 0x55,0x04,0x07, 1,'L'
	db 3, 0x55,0x04,0x08, 2,'ST'
	db 3, 0x55,0x04,0x09, 6,'STREET'
	db 3, 0x55,0x04,0x0A, 1,'O'
	db 3, 0x55,0x04,0x0B, 2,'OU'
	db 3, 0x55,0x04,0x05, 12,'serialNumber'
	db 3, 0x55,0x04,0x0C, 5,'title'
	db 3, 0x55,0x04,0x04, 2,'SN'
	db 3, 0x55,0x04,0x2A, 2,'GN'
	db 3, 0x55,0x04,0x2B, 8,'initials'
	db 3, 0x55,0x04,0x2E, 11,'dnQualifier'
	db 3, 0x55,0x04,0x11, 10,'postalCode'
	db 3, 0x55,0x04,0x41, 9,'pseudonym'
	db 10, 0x09,0x92,0x26,0x89,0x93,0xF2,0x2C,0x64,0x01,0x19, 2,'DC'
	db 10, 0x09,0x92,0x26,0x89,0x93,0xF2,0x2C,0x64,0x01,0x01, 3,'UID'
	db 9, 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x09,0x01, 12,'emailAddress'
	db 0
	; suites: the code, the name's length, the name
	cci_suites:
	dw 0x1301
	db 22,'TLS_AES_128_GCM_SHA256'
	dw 0x1302
	db 22,'TLS_AES_256_GCM_SHA384'
	dw 0x1303
	db 28,'TLS_CHACHA20_POLY1305_SHA256'
	dw 0xC02B
	db 39,'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256'
	dw 0xC02C
	db 39,'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384'
	dw 0xCCA9
	db 45,'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256'
	dw 0xC02F
	db 37,'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'
	dw 0xC030
	db 37,'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'
	dw 0xCCA8
	db 43,'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256'
	dw 0
	cci_suites13	dw 0x1301, 0x1303, 0x1302	; TS13_AES128, TS13_CHACHA, TS13_AES256
	cci_hexu	db '0123456789ABCDEF'
	cci_hexl	db '0123456789abcdef'
	cci_pem_b	db '-----BEGIN CERTIFICATE-----',10
	CCI_PEM_B_LEN	:= $ - cci_pem_b
	cci_pem_e	db '-----END CERTIFICATE-----',10
	CCI_PEM_E_LEN	:= $ - cci_pem_e
	cci_oid_san	db 0x55,0x1D,0x11
end rodata

; ----------------------------------------------------------- the tables

; worker start: the records, when the plan reads them. eax = 0
cci_worker_init:
	mov	eax,[g_plan_tlsv]
	or	eax,[g_plan_ccert]
	jz	.done
	mov	esi,[g_sessions]
	shl	rsi,TV_SHIFT
	call	.map
	jc	.done
	mov	[g_cv_base],rax
	cmp	dword [g_plan_ccert],0
	je	.done
	mov	esi,[g_sessions]
	shl	rsi,CR_SHIFT
	call	.map
	jc	.done
	mov	[g_ccd_base],rax
.done:
	xor	eax,eax
	ret
; rsi = bytes: rax = a private mapping of them, CF none
.map:
	xor	edi,edi
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_PRIVATE or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	cmc
	ret

; supervisor, at start and each reload, before workers fork: the store,
; once, when certificates are read
ccs_init:
	cmp	dword [g_plan_ccert],0
	je	.out
	cmp	qword [g_ccs_shm],0
	jne	.out
	xor	edi,edi
	mov	esi,CCS_SLOTS shl CR_SHIFT
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_SHARED or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	ja	.out
	mov	[g_ccs_shm],rax
.out:
	ret

; rsi = a SHA-256: rdx = its slot in the store, locked. CF: no store, or the
; slot busy (another worker in it now: as if it were not there). Keeps all
; but rdx, flags.
ccs_slot:
	mov	rdx,[g_ccs_shm]
	test	rdx,rdx
	jz	.none
	push	rax
	mov	eax,[rsi]
	and	eax,CCS_SLOTS - 1
	shl	rax,CR_SHIFT
	add	rdx,rax
	mov	eax,1
	xchg	eax,[rdx+CR_GEN]
	test	eax,eax
	pop	rax
	jnz	.none
	clc
	ret
.none:
	stc
	ret

; ----------------------------------------------------------- the handshake

; rdi = a TS, a hello beginning: nothing staged, no certificate named.
; Keeps all.
cci_hello_reset:
	mov	qword [g_ccl_ts],0
	push	rax
	xor	eax,eax
	mov	[rdi+TS_CFP],rax
	mov	[rdi+TS_CFP+8],rax
	mov	[rdi+TS_CFP+16],rax
	mov	[rdi+TS_CFP+24],rax
	pop	rax
	ret

; rbx = ts, rsi = the client's leaf certificate (DER), edx = its length, all
; of it verified: staged for the session, named in TS_CFP (its tickets).
; Keeps all.
cci_stage:
	cmp	qword [g_ccd_base],0
	je	.out
	cmp	edx,CR_DER_MAX
	ja	.out
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	mov	[g_ccl+CR_LEN],edx
	push	rsi
	push	rdx
	lea	rdi,[g_ccl+CR_FP]
	mov	edx,edx
	call	sha256
	pop	rcx
	pop	rsi
	lea	rdi,[g_ccl+CR_DER]
	rep	movsb
	lea	rsi,[g_ccl+CR_FP]
	lea	rdi,[rbx+TS_CFP]
	mov	ecx,32
	rep	movsb
	mov	[g_ccl_ts],rbx
	mov	dword [g_ccl_src],1
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
.out:
	ret

; rbx = ts, rsi = a ticket's certificate SHA-256 (32), ecx = its client's
; name's length (0: it showed none): the ticket names it in TS_CFP again;
; when certificates are read, the certificate staged from the store. CF: the
; ticket is not to be taken (its certificate is not there). Keeps all but
; flags.
cci_resume:
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	push	rcx
	push	rsi
	lea	rdi,[rbx+TS_CFP]
	mov	ecx,32
	rep	movsb
	pop	rsi
	pop	rcx
	cmp	qword [g_ccd_base],0
	je	.yes
	test	ecx,ecx
	jz	.yes				; (no certificate: none to find)
	mov	rax,[rsi]
	or	rax,[rsi+8]
	or	rax,[rsi+16]
	or	rax,[rsi+24]
	jz	.no				; (issued without one named)
	call	ccs_slot
	jc	.no
	mov	rax,[rsi]
	cmp	rax,[rdx+CR_FP]
	jne	.miss
	mov	rax,[rsi+8]
	cmp	rax,[rdx+CR_FP+8]
	jne	.miss
	mov	rax,[rsi+16]
	cmp	rax,[rdx+CR_FP+16]
	jne	.miss
	mov	rax,[rsi+24]
	cmp	rax,[rdx+CR_FP+24]
	jne	.miss
	mov	ecx,[rdx+CR_LEN]
	test	ecx,ecx
	jz	.miss
	cmp	ecx,CR_DER_MAX
	ja	.miss
	add	ecx,CR_DER - CR_LEN
	lea	rsi,[rdx+CR_LEN]
	lea	rdi,[g_ccl+CR_LEN]
	rep	movsb
	mov	dword [rdx+CR_GEN],0		; (unlocked)
	mov	[g_ccl_ts],rbx
	mov	dword [g_ccl_src],2
.yes:
	clc
	jmp	.out
.miss:
	mov	dword [rdx+CR_GEN],0
.no:
	stc
.out:
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
	ret

; what was staged, from a full handshake with tickets on: into the store, for
; its resumptions. Keeps all but rcx, rdx, rsi, rdi, flags.
ccs_keep:
	cmp	dword [g_ccl_src],1
	jne	.out
	cmp	qword [g_tks],0
	je	.out				; (no tickets: nothing to resume)
	lea	rsi,[g_ccl+CR_FP]
	call	ccs_slot
	jc	.out
	mov	ecx,[g_ccl+CR_LEN]
	add	ecx,CR_DER - CR_LEN
	lea	rsi,[g_ccl+CR_LEN]
	lea	rdi,[rdx+CR_LEN]
	rep	movsb
	mov	dword [rdx+CR_GEN],0		; (unlocked)
.out:
	ret

; ebx = session, r15 = its record: what was staged for its TS, its own (and,
; from a full handshake with tickets on, the store's). Keeps all but flags.
cci_take:
	cmp	qword [g_ccl_ts],0
	je	.out
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	mov	rax,[r15+H_BUF]
	add	rax,HB_TS
	cmp	rax,[g_ccl_ts]
	jne	.done
	mov	qword [g_ccl_ts],0
	mov	rdi,[g_ccd_base]
	mov	eax,ebx
	shl	rax,CR_SHIFT
	add	rdi,rax
	sess_ptr
	mov	eax,[rax+S_GEN]
	mov	[rdi+CR_GEN],eax
	mov	ecx,[g_ccl+CR_LEN]
	add	ecx,CR_DER - CR_LEN
	lea	rsi,[g_ccl+CR_LEN]
	add	rdi,CR_LEN
	rep	movsb
	call	ccs_keep
.done:
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
.out:
	ret

; ebx = session, r15 = record, edx = 0 (TLS 1.2) or 1 (1.3): its handshake
; done: its version and suite kept, what was staged taken. Keeps all but
; flags.
cci_done:
	cmp	qword [g_cv_base],0
	je	cci_take
	push	rax
	push	rcx
	push	rsi
	mov	rsi,[g_cv_base]
	mov	eax,ebx
	shl	rax,TV_SHIFT
	add	rsi,rax
	sess_ptr
	mov	eax,[rax+S_GEN]
	mov	[rsi+TV_GEN],eax
	lea	eax,[rdx+12]
	mov	[rsi+TV_VER],eax
	mov	rax,[r15+H_BUF]
	test	edx,edx
	jz	.t12
	mov	eax,[rax+HB_TS+TS_SUITE]
	cmp	eax,2
	ja	.nosuite
	movzx	eax,word [cci_suites13+rax*2]
	jmp	.suite
.t12:
	mov	ecx,[rax+HB_C12+C12_KEYTYPE]
	cmp	ecx,1
	ja	.nosuite
	imul	ecx,ecx,T12_SUITES
	add	ecx,[rax+HB_T2+T2_SUITE]
	cmp	ecx,2 * T12_SUITES
	jae	.nosuite
	movzx	eax,word [tls12_suites+rcx*2]
	jmp	.suite
.nosuite:
	xor	eax,eax
.suite:
	mov	[rsi+TV_SUITE],eax
	pop	rsi
	pop	rcx
	pop	rax
	jmp	cci_take

; QUIC: ebx = the connection's session, rdi = its TS, its handshake done:
; its version (1.3) and suite kept, its client's certificate (staged by the
; flight, cc_check_cert) taken. Its streams read them (cci_owner). Keeps all
; but flags.
cci_quic_done:
	push	rax
	push	rcx
	push	rdx
	push	rsi
	push	rdi
	mov	rdx,rdi
	cmp	qword [g_cv_base],0
	je	.cert
	mov	rsi,[g_cv_base]
	mov	eax,ebx
	shl	rax,TV_SHIFT
	add	rsi,rax
	sess_ptr
	mov	eax,[rax+S_GEN]
	mov	[rsi+TV_GEN],eax
	mov	dword [rsi+TV_VER],13
	mov	eax,[rdx+TS_SUITE]
	xor	ecx,ecx
	cmp	eax,2
	ja	@f
	movzx	ecx,word [cci_suites13+rax*2]
@@:
	mov	[rsi+TV_SUITE],ecx
.cert:
	cmp	qword [g_ccl_ts],0
	je	.out
	cmp	rdx,[g_ccl_ts]
	jne	.out
	mov	qword [g_ccl_ts],0
	mov	rdi,[g_ccd_base]
	mov	eax,ebx
	shl	rax,CR_SHIFT
	add	rdi,rax
	sess_ptr
	mov	eax,[rax+S_GEN]
	mov	[rdi+CR_GEN],eax
	mov	ecx,[g_ccl+CR_LEN]
	add	ecx,CR_DER - CR_LEN
	lea	rsi,[g_ccl+CR_LEN]
	add	rdi,CR_LEN
	rep	movsb
	call	ccs_keep			; (a full handshake's: for its resumptions)
.out:
	pop	rdi
	pop	rsi
	pop	rdx
	pop	rcx
	pop	rax
	ret

; ----------------------------------------------------------- reading them

; ebx = session, r15 = record: edx = the session whose handshake it was (its
; connection's, for an HTTP/2 or HTTP/3 stream: H_H3C is H_H2C). Keeps all
; but rdx, flags (CF clear).
cci_owner:
	push	rax
	sess_ptr
	mov	eax,[rax+S_FLAGS]
	mov	edx,ebx
	test	eax,SF_H2S or SF_H3S
	jz	@f
	mov	edx,[r15+H_H2C]
@@:
	pop	rax
	clc
	ret

; ebx = session, r15 = record: rax = its CV record, 0 none. Keeps all but rax.
cci_cv:
	cmp	qword [g_cv_base],0
	je	.zero
	push	rcx
	push	rdx
	call	cci_owner
	jc	.none
	mov	eax,edx
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	ecx,[rax+S_GEN]
	mov	eax,edx
	shl	rax,TV_SHIFT
	add	rax,[g_cv_base]
	cmp	ecx,[rax+TV_GEN]
	jne	.none
	cmp	dword [rax+TV_VER],0
	jne	.out
.none:
	xor	eax,eax
.out:
	pop	rdx
	pop	rcx
	ret
.zero:
	xor	eax,eax
	ret

; ebx = session, r15 = record: rax = its CD record (a certificate), 0 none.
; Keeps all but rax.
cci_cd:
	cmp	qword [g_ccd_base],0
	je	.zero
	push	rcx
	push	rdx
	call	cci_owner
	jc	.none
	mov	eax,edx
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	ecx,[rax+S_GEN]
	mov	eax,edx
	shl	rax,CR_SHIFT
	add	rax,[g_ccd_base]
	cmp	ecx,[rax+CR_GEN]
	jne	.none
	mov	ecx,[rax+CR_LEN]
	test	ecx,ecx
	jz	.none
	cmp	ecx,CR_DER_MAX
	jbe	.out
.none:
	xor	eax,eax
.out:
	pop	rdx
	pop	rcx
	ret
.zero:
	xor	eax,eax
	ret

; eax = CCV_*, ebx = session, r15 = record: rsi/ecx = its value (ecx = 0:
; none). Keeps rbx, rdi, rbp, r12-r15.
cci_value:
	push	rdi
	push	rbp
	push	r12
	push	r13
	push	r14
	mov	r12d,eax
	lea	rdi,[g_cci_tmp]
	mov	r13,rdi
	cmp	r12d,CCV_CERTS
	jae	.cert
	call	cci_cv
	test	rax,rax
	jz	.no_cv
	cmp	r12d,CCV_VER
	jne	.cipher
	mov	dword [rdi],'TLSv'
	mov	word [rdi+4],'1.'
	mov	ecx,[rax+TV_VER]
	sub	ecx,10
	add	cl,'0'
	mov	[rdi+6],cl
	add	rdi,7
	jmp	.end
.no_cv:
	cmp	r12d,CCV_VER			; an HTTP/3 stream: TLS 1.3, always
	jne	.end
	call	cci_owner
	jnc	.end
	mov	dword [rdi],'TLSv'
	mov	dword [rdi+4],'1.3'
	add	rdi,7
	jmp	.end
.cipher:
	mov	eax,[rax+TV_SUITE]
	lea	rsi,[cci_suites]
.suite:
	movzx	ecx,word [rsi]
	test	ecx,ecx
	jz	.end
	movzx	edx,byte [rsi+2]
	cmp	ecx,eax
	je	@f
	lea	rsi,[rsi+rdx+3]
	jmp	.suite
@@:
	add	rsi,3
	mov	ecx,edx
	rep	movsb
	jmp	.end
.cert:
	call	cci_cd
	mov	rbp,rax
	cmp	r12d,CCV_VERIFY
	jne	.need
	lea	rsi,[.none_t]
	mov	ecx,4
	test	rbp,rbp
	jz	@f
	lea	rsi,[.ok_t]
	mov	ecx,7
@@:
	rep	movsb
	jmp	.end
.need:
	test	rbp,rbp
	jz	.end
	cmp	r12d,CCV_FP
	jne	@f
	lea	rsi,[rbp+CR_FP]
	mov	ecx,32
	lea	r8,[cci_hexl]
	call	cci_hex
	jmp	.end
@@:
	cmp	r12d,CCV_CERT
	jne	@f
	call	cci_pem
	jmp	.end
@@:
	cmp	r12d,CCV_CN
	jne	@f
	lea	rsi,[rbp+CR_DER]
	mov	edx,[rbp+CR_LEN]
	push	rdi
	call	cert_common_name
	pop	rdi
	mov	rsi,rax
	xor	edx,edx
	call	cci_safe
	jmp	.end
@@:
	lea	rsi,[rbp+CR_DER]
	mov	edx,[rbp+CR_LEN]
	push	rdi
	call	x509_locate
	pop	rdi
	test	eax,eax
	jz	.end
	cmp	r12d,CCV_SUBJECT
	jne	@f
	mov	rsi,[g_x509_subj]
	mov	rdx,[g_x509_subjend]
	call	cci_dn
	jmp	.end
@@:
	cmp	r12d,CCV_ISSUER
	jne	@f
	mov	rsi,[g_x509_iss]
	mov	rdx,[g_x509_issend]
	call	cci_dn
	jmp	.end
@@:
	cmp	r12d,CCV_SERIAL
	jne	@f
	mov	rsi,[g_x509_ser]
	mov	ecx,[g_x509_serlen]
.lead:
	cmp	ecx,1
	jbe	.serial
	cmp	byte [rsi],0
	jne	.serial
	inc	rsi
	dec	ecx
	jmp	.lead
.serial:
	lea	r8,[cci_hexu]
	call	cci_hex
	jmp	.end
@@:
	cmp	r12d,CCV_NB
	je	.time
	cmp	r12d,CCV_NA
	je	.time
	cmp	r12d,CCV_XFCC
	je	.xfcc
	; the SANs: CCV_SAN, CCV_DNS, CCV_URI, CCV_EMAIL
	mov	edx,r12d
	sub	edx,CCV_SAN
	call	cci_san
	jmp	.end
.time:
	mov	rsi,[g_x509_val]
	mov	rdx,[g_x509_valend]
	call	der_read			; notBefore
	jc	.end
	cmp	r12d,CCV_NA
	jne	@f
	mov	rsi,r8
	mov	rdx,[g_x509_valend]
	call	der_read			; notAfter
	jc	.end
@@:
	push	rdi
	lea	rdi,[g_cci_t14]
	call	x509_time_norm
	pop	rdi
	jc	.end
	lea	rsi,[g_cci_t14]			; YYYY-MM-DDTHH:MM:SSZ
	movsd
	mov	byte [rdi],'-'
	inc	rdi
	movsw
	mov	byte [rdi],'-'
	inc	rdi
	movsw
	mov	byte [rdi],'T'
	inc	rdi
	movsw
	mov	byte [rdi],':'
	inc	rdi
	movsw
	mov	byte [rdi],':'
	inc	rdi
	movsw
	mov	byte [rdi],'Z'
	inc	rdi
	jmp	.end
.xfcc:
	mov	dword [rdi],'Hash'
	mov	byte [rdi+4],'='
	add	rdi,5
	lea	rsi,[rbp+CR_FP]
	mov	ecx,32
	lea	r8,[cci_hexl]
	call	cci_hex
	mov	r14,rdi
	mov	dword [rdi],';Sub'
	mov	dword [rdi+4],'ject'
	mov	word [rdi+8],'="'
	add	rdi,10
	push	rdi
	mov	rsi,[g_x509_subj]
	mov	rdx,[g_x509_subjend]
	call	cci_dn
	pop	rax
	cmp	rdi,rax
	jne	@f
	mov	rdi,r14				; (no subject: no element)
	jmp	.xsan
@@:
	mov	byte [rdi],'"'
	inc	rdi
.xsan:
	mov	edx,4
	call	cci_san
.end:
	mov	rcx,rdi
	sub	rcx,r13
	mov	rsi,r13
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rdi
	ret
.none_t	db 'NONE'
.ok_t	db 'SUCCESS'

; rsi = bytes, ecx = how many, r8 = the digits, rdi = out: hex. rdi after.
; Keeps all but rax, rcx, rsi, rdi.
cci_hex:
	test	ecx,ecx
	jz	.out
.b:
	movzx	eax,byte [rsi]
	shr	eax,4
	mov	al,[r8+rax]
	mov	[rdi],al
	movzx	eax,byte [rsi]
	and	eax,15
	mov	al,[r8+rax]
	mov	[rdi+1],al
	add	rdi,2
	inc	rsi
	dec	ecx
	jnz	.b
.out:
	ret

; rsi = bytes, ecx = how many, rdi = out: as they are, but what would break
; a header field or a list (control bytes, DEL, and the byte in dl when it is
; not 0) as %XX. rdi after. Keeps all but rax, rcx, rsi, rdi.
cci_safe:
	test	ecx,ecx
	jz	.out
.b:
	lodsb
	cmp	al,0x20
	jb	.esc
	cmp	al,0x7F
	je	.esc
	test	dl,dl
	jz	.put
	cmp	al,dl
	je	.esc
	cmp	al,'%'				; (a list's values: % itself too, so
	jne	.put				; that what was escaped can be undone)
	cmp	dl,','
	je	.esc
.put:
	stosb
	dec	ecx
	jnz	.b
.out:
	ret
.esc:
	mov	byte [rdi],'%'
	movzx	eax,al
	push	rax
	shr	eax,4
	mov	al,[cci_hexu+rax]
	mov	[rdi+1],al
	pop	rax
	and	eax,15
	mov	al,[cci_hexu+rax]
	mov	[rdi+2],al
	add	rdi,3
	dec	ecx
	jnz	.b
	ret

; rsi..rdx = a Name's content (a SEQUENCE of RDNs), rdi = out: as RFC 4514
; writes it (the last RDN first, its attributes joined by +, RDNs by ,).
; rdi after. Keeps rbx, rbp, r12-r15.
cci_dn:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12,rdx
	xor	ebx,ebx
.collect:
	cmp	rsi,r12
	jae	.write
	cmp	ebx,CCI_RDN_MAX
	jae	.write
	mov	rdx,r12
	call	der_read
	jc	.write
	cmp	al,0x31				; a SET: one RDN
	jne	.skip
	mov	[g_cci_rdn+rbx*8],rsi
	mov	[g_cci_rdne+rbx*8],r8
	inc	ebx
.skip:
	mov	rsi,r8
	jmp	.collect
.write:
	xor	r13d,r13d			; an RDN written
.rdn:
	test	ebx,ebx
	jz	.done
	dec	ebx
	test	r13d,r13d
	jz	@f
	mov	byte [rdi],','
	inc	rdi
@@:
	mov	r13d,1
	mov	rsi,[g_cci_rdn+rbx*8]
	mov	r12,[g_cci_rdne+rbx*8]
	xor	r14d,r14d			; an attribute written in it
.ava:
	cmp	rsi,r12
	jae	.rdn
	mov	rdx,r12
	call	der_read			; AttributeTypeAndValue
	jc	.rdn
	mov	r15,r8
	cmp	al,0x30
	jne	.next
	lea	rdx,[rsi+rcx]
	push	rdx
	call	der_read			; its type
	pop	rdx
	jc	.next
	cmp	al,6
	jne	.next
	test	r14d,r14d
	jz	@f
	mov	byte [rdi],'+'
	inc	rdi
@@:
	mov	r14d,1
	push	r8				; (its value)
	push	rdx
	call	cci_attr
	pop	rdx
	pop	rsi
	mov	byte [rdi],'='
	inc	rdi
	push	rsi
	call	der_read
	pop	r9				; (the value's element: #hex of it)
	jc	.next
	cmp	al,0x0C				; UTF8String
	je	.string
	cmp	al,0x13				; PrintableString
	je	.string
	cmp	al,0x16				; IA5String
	je	.string
	cmp	al,0x14				; TeletexString
	je	.string
	cmp	al,0x1A				; VisibleString
	je	.string
	cmp	al,0x12				; NumericString
	je	.string
	mov	byte [rdi],'#'			; the rest (BMPString...): its DER in hex
	inc	rdi
	mov	rcx,r8
	sub	rcx,r9
	mov	rsi,r9
	push	r8
	lea	r8,[cci_hexl]
	call	cci_hex
	pop	r8
	jmp	.next
.string:
	call	cci_dn_str
.next:
	mov	rsi,r15
	jmp	.ava
.done:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rsi/ecx = an attribute type's OID, rdi = out: its short name, or its dotted
; numbers. rdi after. Keeps rbx, r12-r15.
cci_attr:
	lea	r8,[cci_attrs]
.entry:
	movzx	eax,byte [r8]
	test	eax,eax
	jz	.dotted
	cmp	eax,ecx
	jne	.next
	push	rcx
	push	rsi
	push	rdi
	lea	rdi,[r8+1]
	repe	cmpsb
	pop	rdi
	pop	rsi
	pop	rcx
	jne	.next
	movzx	eax,byte [r8]
	lea	rsi,[r8+rax+2]
	movzx	ecx,byte [r8+rax+1]
	rep	movsb
	ret
.next:
	movzx	eax,byte [r8]
	movzx	edx,byte [r8+rax+1]
	add	r8,rax
	lea	r8,[r8+rdx+2]
	jmp	.entry
.dotted:
	; the first arc pair from the first number, then each base-128 number
	lea	r9,[rsi+rcx]
	xor	r10d,r10d			; numbers written
.number:
	cmp	rsi,r9
	jae	.out
	xor	eax,eax
.septet:
	cmp	rsi,r9
	jae	.out
	movzx	edx,byte [rsi]
	inc	rsi
	shl	rax,7
	mov	ecx,edx
	and	ecx,0x7F
	or	rax,rcx
	test	dl,0x80
	jnz	.septet
	test	r10d,r10d
	jnz	.later
	push	rax
	xor	ecx,ecx
	cmp	rax,40
	jb	.first
	inc	ecx
	sub	rax,40
	cmp	rax,40
	jb	.first
	inc	ecx
.first:
	lea	eax,[rcx+'0']
	mov	[rdi],al
	mov	byte [rdi+1],'.'
	add	rdi,2
	pop	rax
	imul	ecx,ecx,40
	sub	rax,rcx
.later:
	test	r10d,r10d
	jz	@f
	mov	byte [rdi],'.'
	inc	rdi
@@:
	inc	r10d
	push	rsi
	push	r9
	push	r10
	call	fmt_u64
	pop	r10
	pop	r9
	pop	rsi
	jmp	.number
.out:
	ret

; rsi/ecx = an attribute's string value, rdi = out: RFC 4514's escaping
; (\ before , + " \ < > ; and before a leading # or space and a trailing
; space; \XX for control bytes and DEL). rdi after. Keeps rbx, r12-r15.
cci_dn_str:
	xor	edx,edx				; the index
.b:
	cmp	edx,ecx
	jae	.out
	movzx	eax,byte [rsi+rdx]
	cmp	al,0x20
	jb	.hex
	cmp	al,0x7F
	je	.hex
	cmp	al,','
	je	.bs
	cmp	al,'+'
	je	.bs
	cmp	al,'"'
	je	.bs
	cmp	al,'\'
	je	.bs
	cmp	al,'<'
	je	.bs
	cmp	al,'>'
	je	.bs
	cmp	al,';'
	je	.bs
	test	edx,edx
	jnz	@f
	cmp	al,'#'
	je	.bs
	cmp	al,' '
	je	.bs
@@:
	lea	r8d,[rdx+1]
	cmp	r8d,ecx
	jne	.put
	cmp	al,' '
	je	.bs
.put:
	mov	[rdi],al
	inc	rdi
	inc	edx
	jmp	.b
.bs:
	mov	byte [rdi],'\'
	mov	[rdi+1],al
	add	rdi,2
	inc	edx
	jmp	.b
.hex:
	mov	byte [rdi],'\'
	mov	r8d,eax
	shr	eax,4
	mov	al,[cci_hexu+rax]
	mov	[rdi+1],al
	and	r8d,15
	mov	al,[cci_hexu+r8]
	mov	[rdi+2],al
	add	rdi,3
	inc	edx
	jmp	.b
.out:
	ret

; g_x509_* of the certificate (x509_locate), rdi = out, edx = 0 every
; name with its kind (DNS:, URI:, email:, IP:), 1 the DNS names alone, 2
; the URIs, 3 the e-mail addresses, 4 Envoy's ;URI=..;DNS=.. elements. A
; list's items are joined by commas. rdi after. Keeps rbx, rbp, r12-r15.
cci_san:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r14d,edx
	; the subjectAltName extension: its GeneralNames' content in r12..r13
	mov	rsi,[g_x509_ext]
	test	rsi,rsi
	jz	.done
	mov	r15,[g_x509_extend]
.ext:
	cmp	rsi,r15
	jae	.done
	mov	rdx,r15
	call	der_read			; Extension
	jc	.done
	mov	rbx,r8
	cmp	al,0x30
	jne	.ext_next
	lea	r12,[rsi+rcx]
	mov	rdx,r12
	call	der_read			; extnID
	jc	.ext_next
	cmp	al,6
	jne	.ext_next
	push	rdi
	lea	rdi,[cci_oid_san]
	mov	edx,3
	call	der_oid_is
	pop	rdi
	jne	.ext_next
	mov	rsi,r8
	mov	rdx,r12
	call	der_read			; critical, or the value
	jc	.done
	cmp	al,1
	jne	@f
	mov	rsi,r8
	mov	rdx,r12
	call	der_read
	jc	.done
@@:
	cmp	al,4				; OCTET STRING
	jne	.done
	lea	rdx,[rsi+rcx]
	call	der_read			; GeneralNames
	jc	.done
	cmp	al,0x30
	jne	.done
	mov	r12,rsi
	lea	r13,[rsi+rcx]
	jmp	.found
.ext_next:
	mov	rsi,rbx
	jmp	.ext
.found:
	cmp	r14d,4
	jne	.list
	mov	r15d,0x86			; Envoy's: the URIs, then the DNS names
	call	.walk
	mov	r15d,0x82
	call	.walk
	jmp	.done
.list:
	xor	r15d,r15d
	cmp	r14d,1
	jne	@f
	mov	r15d,0x82
@@:
	cmp	r14d,2
	jne	@f
	mov	r15d,0x86
@@:
	cmp	r14d,3
	jne	@f
	mov	r15d,0x81
@@:
	call	.walk
.done:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret
; the names in r12..r13 of kind r15d (0: all), written; rbx = how many so far
.walk:
	push	r12
	xor	ebx,ebx
.name:
	cmp	r12,r13
	jae	.walked
	mov	rsi,r12
	mov	rdx,r13
	call	der_read
	jc	.walked
	mov	r12,r8
	cmp	al,0x81
	je	@f
	cmp	al,0x82
	je	@f
	cmp	al,0x86
	je	@f
	cmp	al,0x87
	jne	.name
@@:
	test	r15d,r15d
	jz	@f
	cmp	eax,r15d
	jne	.name
@@:
	cmp	r14d,4
	je	.envoy
	test	ebx,ebx
	jz	@f
	mov	byte [rdi],','
	inc	rdi
@@:
	inc	ebx
	test	r14d,r14d
	jnz	.value
	cmp	al,0x82				; its kind first
	jne	@f
	mov	dword [rdi],'DNS:'
	add	rdi,4
	jmp	.value
@@:
	cmp	al,0x86
	jne	@f
	mov	dword [rdi],'URI:'
	add	rdi,4
	jmp	.value
@@:
	cmp	al,0x81
	jne	@f
	mov	dword [rdi],'emai'
	mov	word [rdi+4],'l:'
	add	rdi,6
	jmp	.value
@@:
	mov	dword [rdi],'IP:'
	add	rdi,3
.value:
	cmp	al,0x87
	je	.ip
	mov	dl,','
	call	cci_safe
	jmp	.name
.ip:
	call	cci_ip
	jmp	.name
.envoy:
	cmp	al,0x86
	jne	@f
	mov	dword [rdi],';URI'
	jmp	.eq
@@:
	mov	dword [rdi],';DNS'
.eq:
	mov	byte [rdi+4],'='
	add	rdi,5
	call	cci_xfcc_val
	jmp	.name
.walked:
	pop	r12
	ret

; rsi/ecx = an iPAddress name (4 or 16 bytes), rdi = out: written. rdi
; after. Keeps rbx, r12-r15.
cci_ip:
	cmp	ecx,4
	je	.v4
	cmp	ecx,16
	jne	.out
	xor	edx,edx
.group:
	test	edx,edx
	jz	@f
	mov	byte [rdi],':'
	inc	rdi
@@:
	movzx	eax,word [rsi+rdx*2]
	xchg	al,ah
	push	rdx
	push	rsi
	call	fmt_hex
	pop	rsi
	pop	rdx
	inc	edx
	cmp	edx,8
	jb	.group
	ret
.v4:
	xor	edx,edx
.octet:
	test	edx,edx
	jz	@f
	mov	byte [rdi],'.'
	inc	rdi
@@:
	movzx	eax,byte [rsi+rdx]
	push	rdx
	push	rsi
	call	fmt_u64
	pop	rsi
	pop	rdx
	inc	edx
	cmp	edx,4
	jb	.octet
.out:
	ret

; rsi/ecx = a value for an x-forwarded-client-cert element, rdi = out: as it
; is, or in quotes (with \ before " and \) when it holds , ; = or "; control
; bytes as %XX. rdi after. Keeps rbx, r12-r15.
cci_xfcc_val:
	xor	edx,edx
	xor	eax,eax
.scan:
	cmp	edx,ecx
	jae	.scanned
	mov	al,[rsi+rdx]
	inc	edx
	cmp	al,','
	je	.quote
	cmp	al,';'
	je	.quote
	cmp	al,'='
	je	.quote
	cmp	al,'"'
	je	.quote
	jmp	.scan
.scanned:
	xor	edx,edx
	jmp	cci_safe
.quote:
	mov	byte [rdi],'"'
	inc	rdi
.b:
	test	ecx,ecx
	jz	.closed
	lodsb
	dec	ecx
	cmp	al,'"'
	je	.bs
	cmp	al,'\'
	je	.bs
	cmp	al,0x20
	jb	.ctl
	cmp	al,0x7F
	je	.ctl
	stosb
	jmp	.b
.bs:
	mov	byte [rdi],'\'
	mov	[rdi+1],al
	add	rdi,2
	jmp	.b
.ctl:
	push	rcx
	push	rsi
	dec	rsi
	mov	ecx,1
	xor	edx,edx
	call	cci_safe
	pop	rsi
	pop	rcx
	jmp	.b
.closed:
	mov	byte [rdi],'"'
	inc	rdi
	ret

; rbp = a CD record, rdi = out: its certificate in PEM, URL-encoded (what is
; not A-Z a-z 0-9 - . _ ~ as %XX). rdi after. Keeps rbx, rbp, r12-r15.
cci_pem:
	push	rdi
	lea	rdi,[g_cci_b64]
	lea	rsi,[rbp+CR_DER]
	mov	edx,[rbp+CR_LEN]
	call	base64_encode
	pop	rdi
	mov	r10,rax				; its characters
	lea	rsi,[cci_pem_b]
	mov	ecx,CCI_PEM_B_LEN
	call	.url
	lea	r11,[g_cci_b64]
.line:
	test	r10,r10
	jz	.lines
	mov	ecx,64
	cmp	r10,rcx
	jae	@f
	mov	rcx,r10
@@:
	sub	r10,rcx
	mov	rsi,r11
	add	r11,rcx
	call	.url
	mov	al,10
	call	.char
	jmp	.line
.lines:
	lea	rsi,[cci_pem_e]
	mov	ecx,CCI_PEM_E_LEN
	jmp	.url
; rsi/ecx: URL-encoded
.url:
	test	ecx,ecx
	jz	.urled
	lodsb
	call	.char
	dec	ecx
	jmp	.url
.urled:
	ret
.char:
	cmp	al,'A'
	jb	@f
	cmp	al,'Z'
	jbe	.plain
	cmp	al,'a'
	jb	@f
	cmp	al,'z'
	jbe	.plain
@@:
	cmp	al,'0'
	jb	@f
	cmp	al,'9'
	jbe	.plain
@@:
	cmp	al,'-'
	je	.plain
	cmp	al,'.'
	je	.plain
	cmp	al,'_'
	je	.plain
	cmp	al,'~'
	je	.plain
	mov	byte [rdi],'%'
	movzx	edx,al
	shr	edx,4
	mov	dl,[cci_hexu+rdx]
	mov	[rdi+1],dl
	movzx	edx,al
	and	edx,15
	mov	dl,[cci_hexu+rdx]
	mov	[rdi+2],dl
	add	rdi,3
	ret
.plain:
	stosb
	ret

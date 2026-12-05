; X.509 (DER): the generic parser, the OIDs okena knows, and the ECDSA
; P-256 certificate-signature check (used by certificate loading in
; src/tls/certs.inc and, later, by TLS towards upstreams). No dependency
; on the configuration layer, so a test harness can include this alone.

rodata
	oid_ec_public_key	db 0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01		; 1.2.840.10045.2.1
	oid_prime256v1		db 0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07	; 1.2.840.10045.3.1.7
	oid_rsa_encryption	db 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01	; 1.2.840.113549.1.1.1
	oid_ecdsa_sha256	db 0x2A,0x86,0x48,0xCE,0x3D,0x04,0x03,0x02	; 1.2.840.10045.4.3.2
	oid_sha256_rsa		db 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0B	; 1.2.840.113549.1.1.11
	X509_DEPTH_MAX		:= 8
	oid_ed25519		db 0x2B,0x65,0x70				; 1.3.101.112 (key and signature)
	oid_san			db 0x55,0x1D,0x11				; 2.5.29.17 subjectAltName
	oid_cn			db 0x55,0x04,0x03				; 2.5.4.3 commonName
	oid_bc			db 0x55,0x1D,0x13				; 2.5.29.19 basicConstraints
	oid_ku			db 0x55,0x1D,0x0F				; 2.5.29.15 keyUsage
	oid_eku			db 0x55,0x1D,0x25				; 2.5.29.37 extKeyUsage
	oid_clientauth		db 0x2B,0x06,0x01,0x05,0x05,0x07,0x03,0x02	; 1.3.6.1.5.5.7.3.2
	oid_anyeku		db 0x55,0x1D,0x25,0x00				; 2.5.29.37.0
	pem_begin		db '-----BEGIN CERTIFICATE-----'
	PEM_BEGIN_LEN		:= $ - pem_begin
	pem_end			db '-----END CERTIFICATE-----'
	PEM_END_LEN		:= $ - pem_end
end rodata

; A public key a certificate carries: EC P-256 or RSA, in one blob.
PK_TYPE		:= 0		; d: 1 = EC P-256, 2 = RSA, 3 = Ed25519
PK_NLEN		:= 4		; d: RSA modulus length in bytes
PK_E		:= 8		; d: RSA public exponent
PK_DATA		:= 16		; EC point (04|X|Y, 65), RSA modulus (big-endian) or Ed25519 key (32)
PK_SIZE		:= PK_DATA + 528

; rsi = element, rdx = end of the enclosing content. al = tag, rsi = its
; content, ecx = content length, r8 = the next element. CF when it does
; not fit or the length is not a definite one of at most 3 bytes.
der_read:
	lea	rax,[rsi+2]
	cmp	rax,rdx
	ja	.bad
	movzx	eax,byte [rsi]
	movzx	ecx,byte [rsi+1]
	add	rsi,2
	test	cl,0x80
	jz	.content
	and	ecx,0x7F
	jz	.bad				; indefinite: not DER
	cmp	ecx,3
	ja	.bad
	lea	r8,[rsi+rcx]
	cmp	r8,rdx
	ja	.bad
	mov	r9d,ecx
	xor	ecx,ecx
@@:
	shl	ecx,8
	mov	cl,[rsi]
	inc	rsi
	dec	r9d
	jnz	@b
.content:
	lea	r8,[rsi+rcx]
	cmp	r8,rdx
	ja	.bad
	clc
	ret
.bad:
	stc
	ret

; rsi..rdx = an ECDSA P-256 signature in DER, all of it: SEQUENCE { INTEGER
; r, INTEGER s } and nothing past it, r into rdi[32], s into r9[32] (big
; endian, right-aligned). CF unless it is DER exactly: definite short-form
; lengths (P-256's never need more), INTEGER tags, each integer
; non-negative, minimal (a leading 0 only before a high bit) and at most 32
; bytes past it. Wycheproof's BER and malleability cases are refused here,
; before the arithmetic (tests/wycheproof). Keeps rbx, rbp, r12-r15.
ecdsa_sig_rs:
	mov	rax,rdx
	sub	rax,rsi
	cmp	rax,8				; 30 L 02 1 r 02 1 s at the least,
	jb	.bad
	cmp	rax,2 + 2 * (2 + 33)		; 72 at the most
	ja	.bad
	cmp	byte [rsi],0x30
	jne	.bad
	movzx	ecx,byte [rsi+1]
	test	cl,0x80
	jnz	.bad
	lea	r8,[rsi+rcx+2]
	cmp	r8,rdx
	jne	.bad				; (all of it, no more)
	add	rsi,2
	call	.int
	jc	.bad
	mov	rdi,r9
	call	.int
	jc	.bad
	cmp	rsi,rdx
	jne	.bad
	clc
	ret
.bad:
	stc
	ret
; rsi = an INTEGER (rdx its bound): its value into rdi[32], rsi past it
.int:
	lea	rax,[rsi+3]
	cmp	rax,rdx
	ja	.int_bad
	cmp	byte [rsi],2
	jne	.int_bad
	movzx	ecx,byte [rsi+1]
	test	ecx,ecx
	jz	.int_bad			; (no content)
	cmp	ecx,33
	ja	.int_bad
	lea	r8,[rsi+2]
	lea	rax,[r8+rcx]
	cmp	rax,rdx
	ja	.int_bad
	test	byte [r8],0x80
	jnz	.int_bad			; negative
	cmp	ecx,1
	je	.int_val
	cmp	byte [r8],0
	jne	.int_val
	test	byte [r8+1],0x80
	jz	.int_bad			; a leading 0 not needed: not minimal
	inc	r8
	dec	ecx
.int_val:
	cmp	ecx,32
	ja	.int_bad
	mov	qword [rdi],0
	mov	qword [rdi+8],0
	mov	qword [rdi+16],0
	mov	qword [rdi+24],0
	lea	rsi,[r8+rcx]			; (past it)
	push	rsi
	mov	rsi,r8
	lea	rdi,[rdi+32]
	sub	rdi,rcx
	rep	movsb
	pop	rsi
	clc
	ret
.int_bad:
	stc
	ret

; rsi/ecx = an OID's content, rdi/edx = the expected bytes: ZF when equal.
der_oid_is:
	cmp	ecx,edx
	jne	.out
	push	rsi
	push	rdi
	push	rcx
	repe	cmpsb
	pop	rcx
	pop	rdi
	pop	rsi
.out:
	ret

bss
	align 8
	g_x509_tbs	dq ?			; the TBSCertificate's bytes
	g_x509_tbslen	dd ?
	g_x509_dig	rb 32			; its SHA-256
	g_x509_r	rb 32
	g_x509_s	rb 32
	g_x509_val	dq ?			; validity: content start / end
	g_x509_valend	dq ?
	g_x509_subj	dq ?			; subject Name: content start / end
	g_x509_subjend	dq ?
	g_x509_ser	dq ?			; serialNumber: content, length
	g_x509_serlen	dd ?
	g_x509_iss	dq ?			; issuer Name: content start / end
	g_x509_issend	dq ?
	g_x509_ext	dq ?			; extensions SEQUENCE: content / end (0 if none)
	g_x509_extend	dq ?
	g_time_a	rb 14			; normalised YYYYMMDDHHMMSS scratch
	g_time_b	rb 14
	g_x509_issuer	rb PK_SIZE		; an issuer key pulled from the chain
	g_x509_anchor	rb PK_SIZE		; a trust anchor's key (for tests/loading)
end bss

; rsi = certificate DER, edx = its length, rdi = the issuer's public key
; (04|X|Y, 65 bytes): eax = 1 when the certificate's ECDSA P-256 / SHA-256
; signature verifies under that key, else 0 (also for RSA or any shape
; okena does not check). Hashes the TBSCertificate, decodes the signature
; and calls p256_verify.
cert_verify:
	push	rbx
	push	r12
	push	r13
	push	r14
	sub	rsp,8
	mov	r14,rdi				; issuer pub
	lea	rdx,[rsi+rdx]			; end of the certificate
	call	der_read			; Certificate SEQUENCE
	jc	.bad
	cmp	al,0x30
	jne	.bad
	mov	r13,r8				; the certificate's end
	mov	rdx,r8
	mov	rbx,rsi				; tbsCertificate starts here (with its header)
	call	der_read			; tbsCertificate
	jc	.bad
	cmp	al,0x30
	jne	.bad
	mov	r12,r8				; and ends here (= signatureAlgorithm start)
	; hash the TBSCertificate's raw DER [rbx, r12)
	mov	[g_x509_tbs],rbx
	mov	eax,r12d
	sub	eax,ebx
	mov	[g_x509_tbslen],eax
	lea	rdi,[g_x509_dig]
	mov	rsi,rbx
	mov	edx,eax
	call	sha256
	; signatureAlgorithm must be ecdsa-with-SHA256
	mov	rsi,r12
	mov	rdx,r13
	call	der_read			; AlgorithmIdentifier SEQUENCE
	jc	.bad
	cmp	al,0x30
	jne	.bad
	mov	r12,r8				; signatureValue starts here
	mov	rdx,r8
	call	der_read			; its OID
	jc	.bad
	cmp	al,6
	jne	.bad
	lea	rdi,[oid_ecdsa_sha256]
	mov	edx,8
	call	der_oid_is
	je	.is_ecdsa
	lea	rdi,[oid_sha256_rsa]
	mov	edx,9
	call	der_oid_is
	je	.is_rsa
	lea	rdi,[oid_ed25519]
	mov	edx,3
	call	der_oid_is
	je	.is_ed25519
	jmp	.bad
.is_ed25519:
	cmp	dword [r14+PK_TYPE],3		; the issuer key must be Ed25519
	jne	.bad
	mov	rsi,r12				; signatureValue: BIT STRING of 00 | R | S
	mov	rdx,r13
	call	der_read
	jc	.bad
	cmp	al,3
	jne	.bad
	cmp	ecx,65
	jne	.bad
	cmp	byte [rsi],0
	jne	.bad
	lea	rcx,[rsi+1]			; the signature, over the TBSCertificate itself
	lea	rdi,[r14+PK_DATA]
	mov	rsi,[g_x509_tbs]
	mov	edx,[g_x509_tbslen]
	call	ed25519_verify
	jmp	.out
.is_ecdsa:
	cmp	dword [r14+PK_TYPE],1		; the issuer key must be EC
	jne	.bad
	; signatureValue: BIT STRING of 00 | SEQUENCE { INTEGER r, INTEGER s }
	mov	rsi,r12
	mov	rdx,r13
	call	der_read
	jc	.bad
	cmp	al,3
	jne	.bad
	cmp	ecx,1
	jb	.bad
	cmp	byte [rsi],0			; no unused bits
	jne	.bad
	inc	rsi				; past the unused-bits octet
	mov	rdx,r8				; the BIT STRING's end
	lea	rdi,[g_x509_r]			; SEQUENCE { r, s }, strict DER
	lea	r9,[g_x509_s]
	call	ecdsa_sig_rs
	jc	.bad
	; verify
	lea	rdi,[r14+PK_DATA]
	lea	rsi,[g_x509_dig]
	lea	rdx,[g_x509_r]
	lea	rcx,[g_x509_s]
	call	p256_verify
	jmp	.out
.is_rsa:
	cmp	dword [r14+PK_TYPE],2		; the issuer key must be RSA
	jne	.bad
	mov	rsi,r12				; signatureValue: BIT STRING of 00 | signature
	mov	rdx,r13
	call	der_read
	jc	.bad
	cmp	al,3
	jne	.bad
	cmp	ecx,1
	jb	.bad
	cmp	byte [rsi],0
	jne	.bad
	inc	rsi				; rsi = the raw RSA signature
	mov	rdx,rsi				; sig
	lea	rdi,[r14+PK_DATA]		; modulus
	mov	esi,[r14+PK_NLEN]		; nbytes
	mov	ecx,[r14+PK_E]			; exponent
	lea	r8,[g_x509_dig]			; the TBS hash
	call	rsa_pkcs1_verify
	jmp	.out
.bad:
	xor	eax,eax
.out:
	add	rsp,8
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rsi = certificate DER, edx = its length, rdi = out[65]: the subject EC
; P-256 public key (04|X|Y) written to out. eax = 1, or 0 when the cert is
; not an uncompressed P-256 key (RSA, another curve, or unparsable).
cert_extract_pubkey:
	push	rbx
	push	r12
	mov	r12,rdi				; out
	lea	rdx,[rsi+rdx]
	call	der_read			; Certificate SEQUENCE
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rdx,r8
	call	der_read			; tbsCertificate
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rdx,r8
	call	der_read			; [0] version, or the serial
	jc	.no
	mov	ebx,5
	cmp	al,0xA0
	jne	@f
	inc	ebx
@@:
	mov	rsi,r8
	dec	ebx
	jz	.spki
@@:
	call	der_read
	jc	.no
	mov	rsi,r8
	dec	ebx
	jnz	@b
.spki:
	call	der_read			; SubjectPublicKeyInfo
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rdx,r8
	call	der_read			; AlgorithmIdentifier
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rbx,r8				; the BIT STRING follows
	mov	rdx,r8
	call	der_read			; algorithm OID
	jc	.no
	cmp	al,6
	jne	.no
	lea	rdi,[oid_ec_public_key]
	mov	edx,7
	call	der_oid_is
	jne	.no
	mov	rsi,r8
	mov	rdx,rbx
	call	der_read			; the named curve
	jc	.no
	lea	rdi,[oid_prime256v1]
	mov	edx,8
	call	der_oid_is
	jne	.no
	mov	rsi,rbx
	mov	rdx,rbx				; (bounded by the SPKI already read)
	add	rdx,256
	call	der_read			; BIT STRING: 00 04 X Y
	jc	.no
	cmp	al,3
	jne	.no
	cmp	ecx,66
	jne	.no
	cmp	word [rsi],0x0400
	jne	.no
	inc	rsi
	mov	rdi,r12
	mov	ecx,65
	rep	movsb
	mov	eax,1
	jmp	.out
.no:
	xor	eax,eax
.out:
	pop	r12
	pop	rbx
	ret

; rsi = certificate DER, edx = its length. Parses the TBSCertificate and
; records, as (start, end) pairs of raw DER content, the validity
; (g_x509_val/g_x509_valend), the subject Name (g_x509_subj/..end) and the
; extensions SEQUENCE (g_x509_ext/..end, both 0 when absent). eax = 1, or 0
; when the certificate does not parse. Shared by cert_time_valid and
; cert_match_host; uses der_read, preserves r14/r15 for its callers.
x509_locate:
	push	rbx
	push	r12
	push	r13
	lea	rdx,[rsi+rdx]
	call	der_read			; Certificate SEQUENCE
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rdx,r8
	call	der_read			; tbsCertificate
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	r13,r8				; the bound for the TBS children
	mov	rdx,r13
	call	der_read			; [0] version, or serialNumber
	jc	.no
	cmp	al,0xA0
	jne	.haveserial
	mov	rsi,r8				; skip the explicit version
	mov	rdx,r13
	call	der_read			; serialNumber
	jc	.no
.haveserial:
	mov	[g_x509_ser],rsi
	mov	[g_x509_serlen],ecx
	mov	rsi,r8
	mov	rdx,r13
	call	der_read			; signature AlgorithmIdentifier
	jc	.no
	mov	rsi,r8
	mov	rdx,r13
	call	der_read			; issuer
	jc	.no
	mov	[g_x509_iss],rsi
	mov	[g_x509_issend],r8
	mov	rsi,r8
	mov	rdx,r13
	call	der_read			; validity SEQUENCE
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	[g_x509_val],rsi
	mov	[g_x509_valend],r8
	mov	rsi,r8
	mov	rdx,r13
	call	der_read			; subject
	jc	.no
	mov	[g_x509_subj],rsi
	mov	[g_x509_subjend],r8
	mov	rsi,r8
	mov	rdx,r13
	call	der_read			; subjectPublicKeyInfo
	jc	.no
	mov	qword [g_x509_ext],0
	mov	qword [g_x509_extend],0
.opt:
	mov	rsi,r8
	cmp	rsi,r13
	jae	.ok
	mov	rdx,r13
	call	der_read			; issuerUniqueID / subjectUniqueID / extensions
	jc	.ok
	cmp	al,0xA3				; extensions [3]
	jne	.opt
	mov	rdx,r8
	call	der_read			; the Extensions SEQUENCE
	jc	.ok
	cmp	al,0x30
	jne	.ok
	mov	[g_x509_ext],rsi
	mov	[g_x509_extend],r8
.ok:
	mov	eax,1
	jmp	.out
.no:
	xor	eax,eax
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

; al = tag, rsi = content, ecx = length, rdi = out[14]: writes the time as
; 14 ASCII digits YYYYMMDDHHMMSS. UTCTime (0x17) gets its century from the
; RFC 5280 rule (YY < 50 => 20xx, else 19xx); GeneralizedTime (0x18) is
; copied as is. CF on an unexpected tag or a short value.
x509_time_norm:
	cmp	al,0x17
	je	.utc
	cmp	al,0x18
	je	.gen
	stc
	ret
.utc:
	cmp	ecx,12
	jb	.err
	mov	word [rdi],0x3032		; "20"
	cmp	byte [rsi],'5'
	jb	@f
	mov	word [rdi],0x3931		; "19"
@@:
	add	rdi,2
	mov	ecx,12
	rep	movsb
	clc
	ret
.gen:
	cmp	ecx,14
	jb	.err
	mov	ecx,14
	rep	movsb
	clc
	ret
.err:
	stc
	ret

; rsi = a[14], rdi = b[14]: eax = -1/0/1 for a <, =, > b (ASCII order).
x509_time_cmp:
	xor	eax,eax
.l:
	cmp	eax,14
	jae	.eq
	movzx	edx,byte [rsi+rax]
	movzx	ecx,byte [rdi+rax]
	cmp	dl,cl
	jb	.lt
	ja	.gt
	inc	eax
	jmp	.l
.eq:
	xor	eax,eax
	ret
.lt:
	mov	eax,-1
	ret
.gt:
	mov	eax,1
	ret

; rsi = certificate DER, edx = its length, rdi = now[14] (YYYYMMDDHHMMSS):
; eax = 1 when notBefore <= now <= notAfter, else 0 (also on a parse error).
cert_time_valid:
	push	rbx
	push	r13
	mov	r13,rdi				; now
	call	x509_locate
	test	eax,eax
	jz	.no
	mov	rsi,[g_x509_val]
	mov	rdx,[g_x509_valend]
	call	der_read			; notBefore
	jc	.no
	mov	rbx,r8
	lea	rdi,[g_time_a]
	call	x509_time_norm
	jc	.no
	mov	rsi,rbx
	mov	rdx,[g_x509_valend]
	call	der_read			; notAfter
	jc	.no
	lea	rdi,[g_time_b]
	call	x509_time_norm
	jc	.no
	lea	rsi,[g_time_a]
	mov	rdi,r13
	call	x509_time_cmp			; notBefore vs now
	test	eax,eax
	jg	.no				; not yet valid
	lea	rsi,[g_time_b]
	mov	rdi,r13
	call	x509_time_cmp			; notAfter vs now
	test	eax,eax
	jl	.no				; expired
	mov	eax,1
	jmp	.out
.no:
	xor	eax,eax
.out:
	pop	r13
	pop	rbx
	ret

; rdi = host, ecx = host length, rsi = candidate, r8d = candidate length:
; eax = 1 when the candidate DNS name matches the host, case-insensitively,
; with a single leftmost "*." wildcard that matches exactly one label.
; A leaf helper: it preserves rbx, r12, r14, r15 for cert_match_host.
x509_host_eq:
	cmp	r8d,2
	jb	.plain
	cmp	word [rsi],0x2E2A		; "*."
	jne	.plain
	add	rsi,2				; the candidate past "*."
	sub	r8d,2
	xor	eax,eax				; find the host's first dot
.find:
	cmp	eax,ecx
	jae	.no
	cmp	byte [rdi+rax],'.'
	je	.dot
	inc	eax
	jmp	.find
.dot:
	test	eax,eax
	jz	.no				; an empty first label
	inc	eax				; move past the dot
	add	rdi,rax
	sub	ecx,eax
.plain:
	cmp	ecx,r8d
	jne	.no
	xor	eax,eax
.cmp:
	cmp	eax,ecx
	jae	.yes
	movzx	edx,byte [rdi+rax]
	movzx	r9d,byte [rsi+rax]
	or	dl,0x20				; fold ASCII case
	or	r9b,0x20
	cmp	dl,r9b
	jne	.no
	inc	eax
	jmp	.cmp
.yes:
	mov	eax,1
	ret
.no:
	xor	eax,eax
	ret

bss
	g_cmh_ip	rb 16		; cert_match_host: the host as an address
	g_cmh_kind	dd ?		; 4, 6, or 0 (a name)
end bss

; rdi = text, ecx = its length, rdx = 16 bytes: an IPv4 (dotted, 4 bytes
; out) or IPv6 address (hex groups, one "::" at most, brackets allowed; 16
; bytes out). eax = 4, 6, or 0 when it is neither. Keeps rbx, r12-r15.
x509_ip_text:
	push	rbx
	push	r12
	push	r13
	mov	r8,rdi
	lea	r9,[rdi+rcx]
	cmp	rdi,r9
	jae	.no
	cmp	byte [r8],'['
	jne	@f
	inc	r8
	cmp	byte [r9-1],']'
	jne	.no
	dec	r9
@@:
	; a colon anywhere: IPv6
	mov	rsi,r8
.scan:
	cmp	rsi,r9
	jae	.v4
	cmp	byte [rsi],':'
	je	.v6
	inc	rsi
	jmp	.scan
.v4:
	xor	ebx,ebx				; octets done
	mov	rsi,r8
.oct:
	xor	eax,eax
	xor	ecx,ecx				; digits
.dig:
	cmp	rsi,r9
	jae	.octend
	movzx	r10d,byte [rsi]
	cmp	r10b,'.'
	je	.octend
	sub	r10d,'0'
	cmp	r10d,9
	ja	.no
	imul	eax,eax,10
	add	eax,r10d
	cmp	eax,255
	ja	.no
	inc	ecx
	cmp	ecx,3
	ja	.no
	inc	rsi
	jmp	.dig
.octend:
	test	ecx,ecx
	jz	.no
	mov	[rdx+rbx],al
	inc	ebx
	cmp	rsi,r9
	jae	.v4end
	inc	rsi				; past '.'
	cmp	ebx,4
	jb	.oct
	jmp	.no
.v4end:
	cmp	ebx,4
	jne	.no
	mov	eax,4
	jmp	.out
.v6:
	; groups before "::" from the front, after it from the back
	xor	eax,eax
	mov	[rdx],rax
	mov	[rdx+8],rax
	xor	ebx,ebx				; groups written at the front
	mov	r12d,-1				; where "::" was (group index), -1 none
	xor	r13d,r13d			; groups after "::"
	mov	rsi,r8
	cmp	word [rsi],'::'
	jne	.grp
	mov	r12d,0
	add	rsi,2
	cmp	rsi,r9
	jae	.v6end
.grp:
	xor	eax,eax
	xor	ecx,ecx
.hex:
	cmp	rsi,r9
	jae	.grpend
	movzx	r10d,byte [rsi]
	cmp	r10b,':'
	je	.grpend
	or	r10d,0x20			; (letters to lower case; digits keep)
	sub	r10d,'0'
	cmp	r10d,9
	jbe	@f
	sub	r10d,'a' - '0' - 10
	cmp	r10d,10
	jb	.no
	cmp	r10d,15
	ja	.no
@@:
	shl	eax,4
	or	eax,r10d
	inc	ecx
	cmp	ecx,4
	ja	.no
	inc	rsi
	jmp	.hex
.grpend:
	test	ecx,ecx
	jz	.no
	lea	ecx,[rbx+r13]
	cmp	ecx,8
	jae	.no
	xchg	al,ah				; network order
	cmp	r12d,0
	jge	.after_gap
	mov	[rdx+rbx*2],ax
	inc	ebx
	jmp	@f
.after_gap:
	mov	[g_cmh_tail+r13*2],ax		; (placed at the end once all are read)
	inc	r13d
@@:
	cmp	rsi,r9
	jae	.v6end
	inc	rsi				; past ':'
	cmp	rsi,r9
	jae	.no				; a trailing single ':'
	cmp	byte [rsi],':'
	jne	.grp
	cmp	r12d,0
	jge	.no				; a second "::"
	mov	r12d,ebx
	inc	rsi
	cmp	rsi,r9
	jb	.grp
.v6end:
	cmp	r12d,0
	jge	.gap
	cmp	ebx,8
	jne	.no
	mov	eax,6
	jmp	.out
.gap:
	lea	ecx,[rbx+r13]
	cmp	ecx,7
	ja	.no				; "::" must stand for one group at least
	; the groups after "::" go at the end
	mov	ecx,8
	sub	ecx,r13d			; first index of the tail
	xor	r10d,r10d
@@:
	cmp	r10d,r13d
	jae	@f
	mov	ax,[g_cmh_tail+r10*2]
	lea	r11d,[rcx+r10]
	mov	[rdx+r11*2],ax
	inc	r10d
	jmp	@b
@@:
	mov	eax,6
	jmp	.out
.no:
	xor	eax,eax
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

bss
	g_cmh_tail	rw 8
end bss

; rsi = certificate DER, edx = its length, rdi = host, ecx = host length:
; eax = 1 when the certificate identifies the host. A subjectAltName, when
; present, is authoritative (its dNSName entries are matched and the CN is
; ignored); otherwise the subject commonName is matched. A host that is an
; address (a CA or a backend reached by IP) matches only an iPAddress entry
; of the same address (RFC 6125 6.2.1, 1.7.2), never a name or the CN.
; 0 otherwise.
cert_match_host:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r14,rdi				; host
	mov	r15d,ecx			; host length
	push	rsi
	push	rdx
	lea	rdx,[g_cmh_ip]
	call	x509_ip_text
	mov	[g_cmh_kind],eax
	pop	rdx
	pop	rsi
	call	x509_locate
	test	eax,eax
	jz	.no
	cmp	qword [g_x509_ext],0
	je	.cn
	xor	r13d,r13d			; "a SAN was seen"
	mov	r12,[g_x509_ext]
.ext:
	cmp	r12,[g_x509_extend]
	jae	.after
	mov	rsi,r12
	mov	rdx,[g_x509_extend]
	call	der_read			; Extension SEQUENCE
	jc	.after
	cmp	al,0x30
	jne	.after
	mov	rbx,r8				; the next extension
	mov	rdx,r8
	call	der_read			; extnID
	jc	.nextext
	cmp	al,6
	jne	.nextext
	lea	rdi,[oid_san]
	mov	edx,3
	push	r8
	call	der_oid_is
	pop	r8
	jne	.nextext
	mov	r13b,1
	mov	rsi,r8				; the critical BOOLEAN or the value
	mov	rdx,rbx
	call	der_read
	jc	.no
	cmp	al,1				; skip an optional critical BOOLEAN
	jne	@f
	mov	rsi,r8
	mov	rdx,rbx
	call	der_read
	jc	.no
@@:
	cmp	al,4				; extnValue OCTET STRING
	jne	.no
	mov	rdx,r8
	call	der_read			; GeneralNames SEQUENCE
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rbx,rsi				; iterate the names
	mov	r12,r8
.gn:
	cmp	rbx,r12
	jae	.no				; SAN present, no dNSName matched
	mov	rsi,rbx
	mov	rdx,r12
	call	der_read
	jc	.no
	mov	rbx,r8
	cmp	al,0x87				; iPAddress [7]
	je	.ipsan
	cmp	al,0x82				; dNSName [2]
	jne	.gn
	cmp	dword [g_cmh_kind],0
	jne	.gn				; (an address is no name)
	mov	r8d,ecx				; candidate length
	mov	ecx,r15d
	mov	rdi,r14
	call	x509_host_eq
	test	eax,eax
	jnz	.yes
	jmp	.gn
.ipsan:
	mov	eax,[g_cmh_kind]
	cmp	eax,4
	je	.ip4
	cmp	eax,6
	jne	.gn				; a name: iPAddress entries say nothing of it
	cmp	ecx,16				; IPv6: 16 bytes, all equal
	jne	.gn
	mov	rax,[rsi]
	cmp	rax,qword [g_cmh_ip]
	jne	.gn
	mov	rax,[rsi+8]
	cmp	rax,qword [g_cmh_ip+8]
	jne	.gn
	jmp	.yes
.ip4:
	cmp	ecx,4				; IPv4: 4 bytes
	jne	.gn
	mov	eax,[rsi]
	cmp	eax,dword [g_cmh_ip]
	jne	.gn
	jmp	.yes
.nextext:
	mov	r12,rbx
	jmp	.ext
.after:
	test	r13b,r13b
	jnz	.no				; a SAN existed but nothing matched
	cmp	dword [g_cmh_kind],0
	jne	.no				; an address: never by the CN
.cn:
	mov	rsi,[g_x509_subj]
	mov	r12,[g_x509_subjend]
.rdn:
	cmp	rsi,r12
	jae	.no
	mov	rdx,r12
	call	der_read			; RelativeDistinguishedName SET
	jc	.no
	mov	rbx,r8
	cmp	al,0x31
	jne	.rdnnext
	mov	rdx,r8
	call	der_read			; AttributeTypeAndValue SEQUENCE
	jc	.rdnnext
	cmp	al,0x30
	jne	.rdnnext
	mov	rdx,r8
	call	der_read			; the attribute type
	jc	.rdnnext
	cmp	al,6
	jne	.rdnnext
	lea	rdi,[oid_cn]
	mov	edx,3
	push	r8
	call	der_oid_is
	pop	r8
	jne	.rdnnext
	mov	rsi,r8
	mov	rdx,rbx
	call	der_read			; the attribute value (a string)
	jc	.rdnnext
	mov	r8d,ecx
	mov	ecx,r15d
	mov	rdi,r14
	call	x509_host_eq
	test	eax,eax
	jnz	.yes
.rdnnext:
	mov	rsi,rbx
	jmp	.rdn
.yes:
	mov	eax,1
	jmp	.out
.no:
	xor	eax,eax
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rsi = ptr, r8 = end: reads one TLS CertificateEntry (opaque cert<1..2^24-1>
; then an Extensions vector). rax = certificate DER, ecx = its length,
; rdx = the next entry. CF when it runs past the end.
chain_entry:
	lea	r9,[rsi+3]
	cmp	r9,r8
	ja	.bad
	movzx	ecx,byte [rsi]
	shl	ecx,16
	movzx	eax,byte [rsi+1]
	shl	eax,8
	or	ecx,eax
	movzx	eax,byte [rsi+2]
	or	ecx,eax				; the certificate length
	mov	rax,r9				; the certificate DER
	lea	r9,[rax+rcx]			; its end
	cmp	r9,r8
	ja	.bad
	lea	r10,[r9+2]
	cmp	r10,r8
	ja	.bad
	movzx	edx,word [r9]			; the Extensions length
	rol	dx,8
	movzx	edx,dx
	lea	rdx,[r10+rdx]			; the next entry
	cmp	rdx,r8
	ja	.bad
	clc
	ret
.bad:
	stc
	ret

; rdi = trust-anchor public key (04|X|Y, 65), rsi = the CertificateEntry
; list, edx = its length: eax = 1 when the chain verifies, that is the leaf
; is signed by the next certificate's key, each in turn, and the last by
; the anchor. 0 on any signature or parse failure. The list is leaf first,
; as sent in the TLS Certificate message (the anchor itself is not in it).
; Each certificate that signs another must be allowed to (cert_is_ca): whoever
; holds a leaf of this authority could otherwise sign one for any name. Validity
; is cert_chain_times'.
cert_chain_verify:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	push	rbp
	mov	ebp,X509_DEPTH_MAX
	mov	r14,rdi				; the anchor
	lea	r13,[rsi+rdx]			; the list end
	mov	r15,rsi				; the current entry
	cmp	r15,r13
	jae	.no				; an empty chain
.loop:
	dec	ebp
	js	.no
	mov	rsi,r15
	mov	r8,r13
	call	chain_entry
	jc	.no
	mov	rbx,rax				; the certificate to check
	mov	r12d,ecx
	mov	r15,rdx				; the next entry
	cmp	r15,r13
	jae	.anchor
	; the issuer key comes from the next certificate in the chain
	mov	rsi,r15
	mov	r8,r13
	call	chain_entry
	jc	.no
	push	rax
	push	rcx
	mov	rsi,rax
	mov	edx,ecx
	call	cert_is_ca
	mov	r9d,eax
	pop	rcx
	pop	rax
	test	r9d,r9d
	jz	.no
	lea	rdi,[g_x509_issuer]
	mov	rsi,rax
	mov	edx,ecx
	call	cert_pubkey
	test	eax,eax
	jz	.no
	lea	rdi,[g_x509_issuer]
	jmp	.check
.anchor:
	mov	rdi,r14
.check:
	mov	rsi,rbx
	mov	edx,r12d
	call	cert_verify
	test	eax,eax
	jz	.no
	cmp	r15,r13
	jb	.loop
	mov	eax,1
	jmp	.out
.no:
	xor	eax,eax
.out:
	pop	rbp
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rsi = the CertificateEntry list, edx = its length, rdi = now[14]: eax = 1 when
; every certificate in it is within its validity window.
cert_chain_times:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi
	lea	r13,[rsi+rdx]
	mov	rbx,rsi
	cmp	rbx,r13
	jae	.no
.next:
	mov	rsi,rbx
	mov	r8,r13
	call	chain_entry
	jc	.no
	mov	rbx,rdx
	mov	rsi,rax
	mov	edx,ecx
	mov	rdi,r12
	call	cert_time_valid
	test	eax,eax
	jz	.no
	cmp	rbx,r13
	jb	.next
	mov	eax,1
	jmp	.out
.no:
	xor	eax,eax
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

; rsi = certificate DER, edx = its length: eax = 1 when it has no extended key
; usage, or one that allows client authentication.
cert_client_usage:
	push	rbx
	push	r12
	call	x509_locate
	test	eax,eax
	jz	.no
	mov	r12,[g_x509_ext]
	test	r12,r12
	jz	.yes
.ext:
	cmp	r12,[g_x509_extend]
	jae	.yes
	mov	rsi,r12
	mov	rdx,[g_x509_extend]
	call	der_read
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rbx,r8
	mov	r12,r8
	mov	rdx,r8
	call	der_read
	jc	.no
	cmp	al,6
	jne	.no
	lea	rdi,[oid_eku]
	mov	edx,3
	push	r8
	call	der_oid_is
	pop	r8
	jne	.ext
	mov	rsi,r8
	mov	rdx,rbx
	call	der_read
	jc	.no
	cmp	al,1
	jne	@f
	mov	rsi,r8
	mov	rdx,rbx
	call	der_read
	jc	.no
@@:
	cmp	al,4
	jne	.no
	mov	rdx,r8
	call	der_read			; the SEQUENCE of purposes
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rbx,r8
.purpose:
	cmp	rsi,rbx
	jae	.no				; none of them
	mov	rdx,rbx
	call	der_read
	jc	.no
	cmp	al,6
	jne	.no
	push	r8
	lea	rdi,[oid_clientauth]
	mov	edx,8
	call	der_oid_is
	pop	r8
	je	.yes
	push	r8
	lea	rdi,[oid_anyeku]
	mov	edx,4
	call	der_oid_is
	pop	r8
	je	.yes
	mov	rsi,r8
	jmp	.purpose
.yes:
	mov	eax,1
	jmp	.out
.no:
	xor	eax,eax
.out:
	pop	r12
	pop	rbx
	ret

; rsi = certificate DER, edx = its length: rax = the subject's commonName, ecx = its
; length, 0 none.
cert_common_name:
	push	rbx
	push	r12
	call	x509_locate
	test	eax,eax
	jz	.none
	mov	rsi,[g_x509_subj]
	mov	r12,[g_x509_subjend]
.rdn:
	cmp	rsi,r12
	jae	.none
	mov	rdx,r12
	call	der_read
	jc	.none
	mov	rbx,r8
	cmp	al,0x31
	jne	.next
	mov	rdx,r8
	call	der_read
	jc	.next
	cmp	al,0x30
	jne	.next
	mov	rdx,r8
	call	der_read
	jc	.next
	cmp	al,6
	jne	.next
	lea	rdi,[oid_cn]
	mov	edx,3
	push	r8
	call	der_oid_is
	pop	r8
	jne	.next
	mov	rsi,r8
	mov	rdx,rbx
	call	der_read
	jc	.next
	mov	rax,rsi
	jmp	.out
.next:
	mov	rsi,rbx
	jmp	.rdn
.none:
	xor	ecx,ecx
.out:
	pop	r12
	pop	rbx
	ret

; rsi = certificate DER, edx = its length: eax = 1 when it may sign certificates:
; basicConstraints says cA, and keyUsage, when it is there, has keyCertSign.
cert_is_ca:
	push	rbx
	push	r12
	push	r13
	call	x509_locate
	test	eax,eax
	jz	.no
	xor	r13d,r13d			; cA seen
	mov	r12,[g_x509_ext]
	test	r12,r12
	jz	.no
.ext:
	cmp	r12,[g_x509_extend]
	jae	.end
	mov	rsi,r12
	mov	rdx,[g_x509_extend]
	call	der_read			; Extension SEQUENCE
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rbx,r8				; its end
	mov	r12,r8
	mov	rdx,r8
	call	der_read			; extnID
	jc	.no
	cmp	al,6
	jne	.no
	push	rsi
	push	rcx
	push	r8
	lea	rdi,[oid_bc]
	mov	edx,3
	call	der_oid_is
	pop	r8
	pop	rcx
	pop	rsi
	sete	r9b
	push	r9
	push	r8
	lea	rdi,[oid_ku]
	mov	edx,3
	call	der_oid_is
	pop	r8
	pop	r9
	sete	r10b
	mov	al,r9b
	or	al,r10b
	jz	.ext
	push	r9
	mov	rsi,r8				; the critical BOOLEAN or the value
	mov	rdx,rbx
	call	der_read
	jc	.no1
	cmp	al,1
	jne	@f
	mov	rsi,r8
	mov	rdx,rbx
	call	der_read
	jc	.no1
@@:
	pop	r9
	cmp	al,4				; extnValue OCTET STRING
	jne	.no
	mov	rdx,r8
	test	r9b,r9b
	jz	.usage
	cmp	rsi,r8
	jae	.no
	call	der_read			; BasicConstraints SEQUENCE
	jc	.no
	cmp	al,0x30
	jne	.no
	cmp	rsi,r8
	jae	.no				; (cA defaults to false)
	mov	rdx,r8
	call	der_read
	jc	.no
	cmp	al,1
	jne	.no
	cmp	ecx,1
	jne	.no
	cmp	byte [rsi],0
	je	.no
	mov	r13d,1
	jmp	.ext
.usage:
	call	der_read			; KeyUsage BIT STRING
	jc	.no
	cmp	al,3
	jne	.no
	cmp	ecx,2
	jb	.no
	test	byte [rsi+1],4			; keyCertSign
	jz	.no
	jmp	.ext
.no1:
	pop	r9
.no:
	xor	r13d,r13d
.end:
	mov	eax,r13d
	pop	r13
	pop	r12
	pop	rbx
	ret

; rsi = input, ecx = length, rdi = output: decodes base64, skipping any
; whitespace and stopping at '=' padding or the end. eax = the number of
; bytes written. Lenient: a stray character that is not base64 is skipped.
pem_b64:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	mov	r12,rsi
	mov	r13d,ecx
	mov	r14,rdi
	xor	ebx,ebx				; input index
	xor	r15d,r15d			; output index
	xor	r8d,r8d				; bit accumulator
	xor	r9d,r9d				; bits held
.next:
	cmp	ebx,r13d
	jae	.done
	movzx	eax,byte [r12+rbx]
	inc	ebx
	cmp	al,'A'
	jb	.nu
	cmp	al,'Z'
	ja	.nu
	sub	al,'A'
	jmp	.have
.nu:
	cmp	al,'a'
	jb	.nl
	cmp	al,'z'
	ja	.nl
	sub	al,'a'-26
	jmp	.have
.nl:
	cmp	al,'0'
	jb	.nd
	cmp	al,'9'
	ja	.nd
	sub	al,'0'-52
	jmp	.have
.nd:
	cmp	al,'+'
	je	.plus
	cmp	al,'/'
	je	.slash
	cmp	al,'='
	je	.done
	jmp	.next				; whitespace or anything else
.plus:
	mov	al,62
	jmp	.have
.slash:
	mov	al,63
.have:
	movzx	eax,al
	shl	r8d,6
	or	r8d,eax
	add	r9d,6
	cmp	r9d,8
	jb	.next
	sub	r9d,8
	mov	eax,r8d
	mov	cl,r9b
	shr	eax,cl
	mov	[r14+r15],al
	inc	r15d
	jmp	.next
.done:
	mov	eax,r15d
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rsi = haystack, ecx = its length, rdi = needle, edx = its length:
; rax = a pointer to the first occurrence, or 0. A plain scan (cold path).
find_sub:
	push	rbx
	mov	r8d,ecx
	sub	r8d,edx				; the last possible start
	js	.no
	xor	ecx,ecx
.i:
	cmp	ecx,r8d
	jg	.no
	lea	r9,[rsi+rcx]
	xor	ebx,ebx
.j:
	cmp	ebx,edx
	jae	.found
	mov	al,[r9+rbx]
	cmp	al,[rdi+rbx]
	jne	.ni
	inc	ebx
	jmp	.j
.found:
	lea	rax,[rsi+rcx]
	pop	rbx
	ret
.ni:
	inc	ecx
	jmp	.i
.no:
	xor	eax,eax
	pop	rbx
	ret

; rsi = PEM text, edx = its length, rdi = output for the DER: decodes the
; first CERTIFICATE block. eax = the DER length, or 0 when there is none.
; Used to turn a trust file into anchors (with cert_extract_pubkey).
pem_first_cert:
	push	rbx
	push	r12
	push	r13
	push	r14
	mov	r12,rsi
	mov	r13d,edx
	mov	r14,rdi
	mov	ecx,r13d
	lea	rdi,[pem_begin]
	mov	edx,PEM_BEGIN_LEN
	call	find_sub
	test	rax,rax
	jz	.none
	add	rax,PEM_BEGIN_LEN		; the base64 begins after the marker
	mov	rbx,rax
	mov	rsi,rbx
	mov	rcx,r12
	add	rcx,r13
	sub	rcx,rbx				; the bytes that remain
	lea	rdi,[pem_end]
	mov	edx,PEM_END_LEN
	call	find_sub
	test	rax,rax
	jz	.none
	mov	rsi,rbx				; the base64 span [rbx, rax)
	mov	rcx,rax
	sub	rcx,rbx
	mov	rdi,r14
	call	pem_b64
	jmp	.out
.none:
	xor	eax,eax
.out:
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rsi = certificate DER, edx = its length, rdi = out (a PK_SIZE blob): the
; subject public key, EC P-256, RSA or Ed25519. eax = 1, or 0 when unparsable or an
; unsupported key type. Used to build the issuer keys for a chain.
cert_pubkey:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdi				; blob
	lea	rdx,[rsi+rdx]
	call	der_read			; Certificate SEQUENCE
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rdx,r8
	call	der_read			; tbsCertificate
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rdx,r8
	call	der_read			; [0] version, or the serial
	jc	.no
	mov	ebx,5
	cmp	al,0xA0
	jne	@f
	inc	ebx
@@:
	mov	rsi,r8
	dec	ebx
	jz	.spki
@@:
	call	der_read
	jc	.no
	mov	rsi,r8
	dec	ebx
	jnz	@b
.spki:
	call	der_read			; SubjectPublicKeyInfo
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	r13,r8				; SPKI end
	mov	rdx,r8
	call	der_read			; AlgorithmIdentifier
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rbx,r8				; the subjectPublicKey BIT STRING
	mov	rdx,r8
	call	der_read			; algorithm OID
	jc	.no
	cmp	al,6
	jne	.no
	lea	rdi,[oid_ec_public_key]
	mov	edx,7
	call	der_oid_is
	je	.ec
	lea	rdi,[oid_rsa_encryption]
	mov	edx,9
	call	der_oid_is
	je	.rsa
	lea	rdi,[oid_ed25519]
	mov	edx,3
	call	der_oid_is
	je	.ed25519
	jmp	.no
.ed25519:
	mov	rsi,rbx				; BIT STRING: 00 | the 32-byte key
	mov	rdx,r13
	call	der_read
	jc	.no
	cmp	al,3
	jne	.no
	cmp	ecx,33
	jne	.no
	cmp	byte [rsi],0
	jne	.no
	inc	rsi
	lea	rdi,[r12+PK_DATA]
	mov	ecx,32
	rep	movsb
	mov	dword [r12+PK_TYPE],3
	mov	eax,1
	jmp	.out
.ec:
	mov	rsi,rbx				; BIT STRING: 00 04 X Y
	mov	rdx,r13
	call	der_read
	jc	.no
	cmp	al,3
	jne	.no
	cmp	ecx,66
	jne	.no
	cmp	word [rsi],0x0400
	jne	.no
	inc	rsi
	lea	rdi,[r12+PK_DATA]
	mov	ecx,65
	rep	movsb
	mov	dword [r12+PK_TYPE],1
	mov	eax,1
	jmp	.out
.rsa:
	mov	rsi,rbx				; BIT STRING: 00 | SEQUENCE { n, e }
	mov	rdx,r13
	call	der_read
	jc	.no
	cmp	al,3
	jne	.no
	cmp	ecx,1
	jb	.no
	cmp	byte [rsi],0
	jne	.no
	inc	rsi				; past the unused-bits octet
	mov	rdx,r8
	call	der_read			; SEQUENCE { INTEGER n, INTEGER e }
	jc	.no
	cmp	al,0x30
	jne	.no
	mov	rdx,r8
	call	der_read			; INTEGER n
	jc	.no
	cmp	al,2
	jne	.no
	cmp	byte [rsi],0			; strip a leading sign byte
	jne	@f
	inc	rsi
	dec	ecx
@@:
	cmp	ecx,528				; modulus too big for the blob
	ja	.no
	mov	[r12+PK_NLEN],ecx
	push	r8
	lea	rdi,[r12+PK_DATA]
	rep	movsb				; copy the modulus (big-endian)
	pop	r8
	mov	rsi,r8
	mov	rdx,r13
	call	der_read			; INTEGER e
	jc	.no
	cmp	al,2
	jne	.no
	xor	eax,eax
.erd:
	shl	eax,8
	movzx	edx,byte [rsi]
	or	eax,edx
	inc	rsi
	dec	ecx
	jnz	.erd
	mov	[r12+PK_E],eax
	mov	dword [r12+PK_TYPE],2
	mov	eax,1
	jmp	.out
.no:
	xor	eax,eax
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

; TLS 1.3 server handshake (RFC 8446): TLS_AES_128_GCM_SHA256, the x25519
; and secp256r1 groups and ecdsa_secp256r1_sha256 signatures, the set every TLS 1.3
; client offers. One round trip, no state between the two calls but the
; TS block: everything the client Finished needs is computed with the
; server's flight.
;
;   tls_hello(rdi ts, rsi credentials (a TL entry), rdx in, ecx in length,
;             r8 out, r9d out room)
;       in: what the client sent so far (the ClientHello's records).
;       eax = TH_MORE: incomplete, call again with more.
;       eax = TH_SEND: out holds the server's flight, edx bytes:
;             ServerHello, a ChangeCipherSpec for middlebox compatibility
;             when the client sent a session id, then EncryptedExtensions,
;             Certificate, CertificateVerify and Finished under the
;             server's handshake key.
;       eax = TH_RETRY: out holds a HelloRetryRequest (edx bytes): the
;             client offered x25519 but sent another group's share; read
;             its second ClientHello and call again, with in holding
;             only that (a ChangeCipherSpec before it is skipped).
;       eax = TH_FAIL: edx bytes of a plaintext alert in out; close.
;   tls_finished(rdi ts, rsi in, ecx in length)
;       in: the client's records after the flight (an optional
;       ChangeCipherSpec, then its Finished).
;       eax = TH_MORE, or TH_DONE with edx = bytes taken (application data
;       may follow in the same buffer), or TH_FAIL (close).
;       Once done the TS block holds the application traffic keys, for
;       kTLS or for tls_seal / tls_open.
;
; out must hold room for the flight twice (the plaintext is built at its
; end, then sealed into records at its start): 64 KiB covers the largest
; chain the configuration accepts (TLS_CHAIN_MAX). The ClientHello is
; copied out of its records into out first, so in is left as it was.
;
; Key exchange is X25519MLKEM768 (the post-quantum hybrid: ML-KEM-768
; encapsulation to the client's key, plus x25519), x25519 or secp256r1,
; in that order of preference among the shares the client sent. A client
; offering a supported group without a share for it gets a
; HelloRetryRequest (RFC 8446 4.1.4) naming x25519, or
; secp256r1 when that is the only one it offered; one that offers neither,
; a handshake_failure alert.
; Client certificates are in clientauth.inc.

; a traffic key is 16 bytes (AES-128-GCM) or 32 (ChaCha20-Poly1305,
; AES-256-GCM), its IV (12) TS_IVOFF after it
TS_IVOFF	:= 32
TS_CHS_KEY	:= 0				; client handshake traffic: key
TS_CHS_IV	:= TS_CHS_KEY + TS_IVOFF	; and IV (12)
TS_CFIN		:= 48				; the client Finished expected (32, 48 with SHA-384)
TS_RX_KEY	:= 96				; client application traffic
TS_RX_IV	:= TS_RX_KEY + TS_IVOFF
TS_TX_KEY	:= 144				; server application traffic
TS_TX_IV	:= TS_TX_KEY + TS_IVOFF
TS_RX_SEQ	:= 192				; q: records opened
TS_TX_SEQ	:= 200				; q: records sealed
TS_FLAGS	:= 208				; d: TF_*
TS_SUITE	:= 212				; d: TS13_* (the AEAD type: aead_init's)
TS_KEYLEN	:= 216				; d: its key length
TS_RX_GCM	:= 224				; user-space records only (tls_records)
TS_TX_GCM	:= TS_RX_GCM + AEAD_SIZE
TS_HRR_SHA	:= TS_TX_GCM + AEAD_SIZE	; after a HelloRetryRequest: the transcript so far
TS_CERT		:= TS_HRR_SHA + SHA512_CTX_SIZE	; q: the entry SNI chose, 0 = the default
TS_QT		:= TS_CERT + 8			; q: QUIC (TF_QUIC): its QT block
TS_ANCHOR	:= TS_QT + 8			; q: `client_ca`: its public key
TS_MCFK		:= TS_ANCHOR + 8		; the client's finished key (32)
TS_MSHA		:= TS_MCFK + 32			; the transcript through the server Finished
TS_PEERL	:= TS_MSHA + SHA256_CTX_SIZE	; d: who the client's certificate says, 0 none
TS_PEER		:= TS_PEERL + 4			; (MTLS_NAME_MAX)
TS_ANCHORN	:= TS_PEER + MTLS_NAME_MAX + 4	; d: `client_ca`: how many anchors from TS_ANCHOR
TS_TKCCA	:= TS_ANCHORN + 4		; d: `client_ca` (first | count << 16) for tickets, 0 none
TS_TKNOW	:= TS_TKCCA + 4			; d: the hello's time (a ticket's issue)
TS_TKCERT	:= TS_TKNOW + 4			; q: the certificate a ticket names
TS_RMS		:= TS_TKCERT + 8		; the master secret, until the client's flight (32)
TS_TKT		:= TS_RMS + 32			; a ticket to send after it (TK_SIZE), its
TS_TKAGE	:= TS_TKT + TK_SIZE		; d: age_add
TS_RXSEC	:= TS_TKAGE + 4			; the client's application traffic secret (48)
TS_TXSEC	:= TS_RXSEC + 48		; ours: KeyUpdate derives the next from each
TS_CHTAIL	:= TS_TXSEC + 48		; d: bytes read after the ClientHello (the next step's)
TS_EDREM	:= TS_CHTAIL + 4		; d: TF_HRRED, of a 0-RTT record being dropped: what is to come
TS_EDTOT	:= TS_EDREM + 4			; d: and dropped in all (ED_SKIP_MAX)
TS_FNOFF	:= TS_EDTOT + 4			; d: tls_finished, a Finished in pieces: where it goes on
TS_FNSEQ	:= TS_FNOFF + 4			; d: (records opened in place there: not read again)
TS_FNACCN	:= TS_FNSEQ + 4			; d
TS_FNCCS	:= TS_FNACCN + 4		; d
TS_FNSKIP	:= TS_FNCCS + 4			; d
TS_FNACC	:= TS_FNSKIP + 4		; 64
TS_CFP		:= TS_FNACC + 64		; the client's certificate's SHA-256, 0 none (its tickets: ccinfo.inc)
TS_SIZE		:= TS_CFP + 32

; QUIC (RFC 9001): the handshake without records. The caller sets TF_QUIC
; and TS_QT; tls_hello then takes the ClientHello message itself (from
; Initial CRYPTO frames), wants ALPN h3 and the client's transport
; parameters, answers with ours (QT_TPS) and ALPN h3 in EncryptedExtensions,
; and returns in out the ServerHello (QT_SHLEN bytes, for the Initial
; level) followed by EncryptedExtensions .. Finished (the Handshake level),
; plaintext; the traffic secrets go to QT. No middlebox ChangeCipherSpec,
; no HelloRetryRequest, no tickets. quic_tls_finished checks the client
; Finished (a message from Handshake CRYPTO frames).
QT_CHS		:= 0				; client handshake traffic secret (32)
QT_SHS		:= 32				; server
QT_CAP		:= 64				; client application traffic secret
QT_SAP		:= 96				; server
QT_SHLEN	:= 128				; d: the ServerHello's length in out
QT_AEAD		:= 132				; d: 0 AES-128-GCM, 1 ChaCha20-Poly1305
QT_TPSLEN	:= 136				; d: our transport parameters (set by the caller)
QT_TPS		:= 140				; (256)
QT_TPCLEN	:= QT_TPS + 256			; d: the client's
QT_TPC		:= QT_TPCLEN + 4		; (QT_TPC_MAX)
QT_TPC_MAX	:= 1024
QT_HQ		:= QT_TPC + QT_TPC_MAX		; d: ALPN hq-interop (HTTP/0.9), not h3
QT_NSTLEN	:= QT_HQ + 4			; d: a NewSessionTicket after the flight in
						; out (1-RTT CRYPTO once the handshake is done)
QT_EARLY	:= QT_NSTLEN + 4		; d: the client's early data is taken (0-RTT)
QT_CET		:= QT_EARLY + 4			; client_early_traffic_secret (32)
QT_SIZE		:= QT_CET + 32

TF_ALPN_H1	:= 1				; set by the caller: answer ALPN with http/1.1
TF_GOT_H1	:= 2				; the client asked for http/1.1
TF_HRR		:= 4				; a HelloRetryRequest went out: this is the second hello
TF_ALPN_H2	:= 8				; set by the caller: h2 may be chosen (preferred)
TF_GOT_H2	:= 16				; h2 was chosen
TF_QUIC		:= 32				; set by the caller: QUIC (TS_QT)
TF_0RTT		:= 64				; set by the caller: QUIC early data may be taken
MTLS_NAME_MAX	:= 64				; a client certificate's name
TF_CCA		:= 128				; set by the caller: ask for a client certificate
TF_CCA_REQ	:= 256				; and with none, refuse
TF_RESUMED	:= 512				; a ticket of ours resumed it
TF_GOT_ACME	:= 1024
TF_T12		:= 4096				; TLS 1.2 records, sealed here (tls12_srv.inc)
TF_KTLS		:= 8192				; the kernel has the keys (set after the wipe: close_notify)
TF_ECHHRR	:= 2048				; ECH opened before a HelloRetryRequest (its context in TS_TKT)
TF_ECHREJ	:= 32768			; ECH not opened before it (retry_configs in the flight)
TF_NO13		:= 131072			; set by the caller: TLS 1.3 is not taken (`versions 1.2`)
TF_H1FIRST	:= 262144			; set by the caller: http/1.1 before h2 (`alpn http/1.1 h2`)
TF_EDSKIP	:= 1048576			; TCP: early data offered (never taken): skipped
TF_HRRED	:= 2097152			; TCP: early data offered before a retry: skipped
TF_ALPN_PG	:= 4194304			; set by the caller: ALPN postgresql may be chosen (l4/pgssl.inc)
TF_GOT_PG	:= 8388608			; it was
TF_KUSEND	:= 524288			; the client asked for our KeyUpdate: sent before the next data
TF_NST		:= 16384			; TS_TKT: a ticket to send once the client's flight is good				; acme-tls/1 chosen: the challenge's certificate

TH_MORE		:= 0
TH_SEND		:= 1
TH_DONE		:= 1
TH_FAIL		:= 2
TH_TLS12	:= 4		; the client offered no TLS 1.3: try a 1.2 handshake (not TH_RETRY)
TH_RETRY	:= 3				; tls_hello: send out, then read a second ClientHello

TLS_RECORD_MAX	:= 16384			; plaintext of one record

; Session tickets (RFC 8446 4.6.1), stateless: the state is sealed into
; the ticket with a key made at the start and shared by the workers.
; ticket = key id (4) | nonce (12) | sealed (TK_PT) | tag (16), the key
; id as additional data. One per handshake, in the server's flight: the
; resumption secret needs the client Finished, already known then.
TK_ID		:= 0
TK_NONCE	:= 4
TK_SEALED	:= 16
TKP_VERSION	:= 0				; in the sealed part: 1
TKP_ISSUED	:= 4				; d: seconds (CLOCK_MONOTONIC)
TKP_AGE_ADD	:= 8
TKP_CERT	:= 16				; 8 bytes of the certificate's key: tickets of
						; another certificate do not resume
TKP_PSK		:= 24				; 32
TKP_CCA		:= 56				; d: the listener's `client_ca` (first | count << 16), 0 none:
						; a ticket resumes only where the same CAs are asked
TKP_PEERL	:= 60				; d: who the client's certificate said, 0 none
TKP_PEER	:= 64				; (MTLS_NAME_MAX)
TKP_FP		:= 128				; its certificate's SHA-256 (32), 0 none (ccinfo.inc)
TK_PT		:= 160
TK_SIZE		:= TK_SEALED + TK_PT + 16	; 192
; NewSessionTicket: lifetime (4), age_add (4), an empty nonce (1), the ticket
; (2 + TK_SIZE), no extensions (2)
NST_BODY	:= 13 + TK_SIZE
NST_MSG		:= 4 + NST_BODY
NST_HDR		:= 4 or (((NST_BODY shr 16) and 255) shl 8) or (((NST_BODY shr 8) and 255) shl 16) or ((NST_BODY and 255) shl 24)
NST_HDR0	:= 4 or ((((NST_BODY + 8) shr 16) and 255) shl 8) or ((((NST_BODY + 8) shr 8) and 255) shl 16) or (((NST_BODY + 8) and 255) shl 24)
NST_TKLEN	:= ((TK_SIZE and 255) shl 8) or (TK_SIZE shr 8)
NST_RECLEN	:= (((NST_MSG + 17) and 255) shl 8) or ((NST_MSG + 17) shr 8)
TICKET_ROTATE	:= 3600				; seconds a key issues tickets (OKENA_TICKET_ROTATE)
; The keys: a page shared by the supervisor and the workers (mapped before
; they fork), three slots. Tickets come from the current key and are
; taken under it or the previous one: valid one to two periods. The
; supervisor rotates into the third slot, then moves TKS_CUR, so the two
; slots in use are never the one being written.
TKS_CUR		:= 0				; d: the current slot, 0..2
TKS_SLOTS	:= 64
TKS_ID		:= 0				; d: the key id (never 0), 0 = empty slot
TKS_GCM		:= 16
TKS_SLOT	:= (TKS_GCM + GCM_SIZE + 63) and not 63
assert TKS_SLOTS + 3 * TKS_SLOT <= 4096
CH_MAX		:= 16384			; a ClientHello (a post-quantum one is ~1.8 KiB)

; alert descriptions
AL_UNEXPECTED	:= 10
AL_OVERFLOW	:= 22
AL_HANDSHAKE	:= 40
AL_ILLEGAL	:= 47
AL_DECODE	:= 50
AL_VERSION	:= 70
AL_DECRYPT	:= 51
AL_INTERNAL	:= 80
AL_NO_ALPN	:= 120

rodata
	; HKDF-Extract(0, 0) and Derive-Secret(that, "derived", ""): without a
	; PSK they never change
	tls13_hrr_random	db 0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11,0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91
				db 0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e,0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c
end rodata

bss
	align 16
	g_tks		dq ?			; the shared keys, 0 = no tickets
	g_tk_period	dd ?			; seconds between rotations
	g_tk_next	dd ?			; the next one (supervisor)
	g_tk_fixed	dd ?			; 1: keys from a ticket_keys file, no rotation here
	g_tk_life	dd ?			; a ticket's lifetime: the period, an hour with a file
end bss

rodata
end rodata

; ---------------------------------------------------------------- hello

HL_TS		:= 0
HL_TL		:= 8
HL_OUT		:= 16
HL_ROOM		:= 24
HL_MLEN		:= 28				; the ClientHello, header included
HL_SIDLEN	:= 32
HL_GOT		:= 36				; G_*
HL_W		:= 40				; where the encrypted records go
HL_SEQ		:= 48
HL_SID		:= 64				; 32
HL_KS		:= 96				; the client's x25519 share (32)
HL_RAND		:= 128				; server random (32) | x25519 secret (32) | ticket nonce (12) | age_add (4)
HL_PUB		:= 208
HL_SHARED	:= 240
HL_HS		:= 272				; handshake secret (secrets: 32 bytes, 48 with SHA-384)
HL_MS		:= 336				; master secret
HL_CHT		:= 400				; client / server handshake traffic
HL_SHT		:= 464
HL_TMP		:= 528
HL_SFK		:= 592				; finished keys
HL_CFK		:= 656
HL_TH		:= 720				; a transcript hash
HL_NONCE	:= 784
HL_SIG		:= 800				; r | s
HL_DIG		:= 864
HL_SHA		:= 896				; the transcript (SHA-256 or SHA-384)
HL_SHA2		:= HL_SHA + SHA512_CTX_SIZE
HL_GCM		:= HL_SHA2 + SHA512_CTX_SIZE
HL_CV		:= HL_GCM + AEAD_SIZE		; the content CertificateVerify signs (130, 146)
HL_TICKET	:= HL_CV + 152			; a ticket (TK_SIZE): the client's, opened; then ours
HL_PSK		:= HL_TICKET + TK_SIZE		; (the ticket whole: its name is read after the PSK is made)
HL_EARLY	:= HL_PSK + 32			; early secret, from the PSK
HL_IDP		:= HL_EARLY + 32		; q: the client's first PSK identity
HL_BINP		:= HL_IDP + 8			; q: its binder
HL_IDLEN	:= HL_BINP + 8
HL_BINOFF	:= HL_IDLEN + 4			; the ClientHello up to its binders
HL_SHLEN	:= HL_BINOFF + 4		; the ServerHello's record length
HL_NOW		:= HL_SHLEN + 4			; seconds (CLOCK_MONOTONIC)
HL_SNIP		:= HL_NOW + 4			; q: the client's server_name
HL_SNILEN	:= HL_SNIP + 8
HL_PEER256	:= HL_SNILEN + 4		; the client's secp256r1 point (65)
HL_PUB256	:= HL_PEER256 + 72		; the server's (65)
HL_GROUP	:= HL_PUB256 + 72		; d: 0 = x25519, 1 = secp256r1, 2 = X25519MLKEM768
HL_KSEXT	:= HL_GROUP + 4			; d: the key_share extension's wire length
HL_MLEK		:= HL_KSEXT + 4			; q: the client's ML-KEM-768 key (in the ClientHello)
HL_MLX		:= HL_MLEK + 8			; the client's x25519 half of the hybrid share (32)
HL_MLM		:= HL_MLX + 32			; the encapsulation's randomness (32)
HL_SH64		:= HL_MLM + 32			; hybrid secret: ML-KEM's (32) | x25519's (32)
HL_MLCT		:= HL_SH64 + 64			; the ML-KEM ciphertext (1088)
HL_SKEY		:= HL_MLCT + MLKEM_CT		; server handshake key (16 or 32)
HL_SIV		:= HL_SKEY + 32			; and IV (12)
HL_ECH		:= HL_SIV + 16			; d: ECH (ech.inc): 0 none, 1 opened, 2 not (retry_configs)
HL_ECHRND	:= HL_ECH + 16			; the ClientHelloInner's random (32)
HL_HRRLEN	:= HL_ECHRND + 32		; d: a HelloRetryRequest's length
HL_HQFIRST	:= HL_HRRLEN + 4		; d: ALPN lists hq-interop before h3
HL_PGALPN	:= HL_HQFIRST + 4		; d: ALPN offers postgresql
HL_SIZE		:= ((HL_PGALPN + 4 + 15) and not 15) + 8	; rsp 16-aligned at calls

G_TLS13		:= 1
G_SUITE		:= 2
G_SIGALG	:= 4
G_KS		:= 8
G_ALPN		:= 16
G_H1		:= 32
G_GROUP		:= 64				; x25519 in supported_groups
G_KS256		:= 2048				; the client sent a secp256r1 key share
G_GROUP256	:= 4096				; secp256r1 in supported_groups
G_KSMLKEM	:= 32768			; the client sent an X25519MLKEM768 key share
G_CHACHA	:= 65536			; TLS_CHACHA20_POLY1305_SHA256 offered
G_CHACHA1	:= 131072			; ... as the client's first suite: it has no
						; AES in hardware (OpenSSL's PRIORITIZE_CHACHA)
G_PSK		:= 128				; pre_shared_key: a ticket-sized identity, a 32-byte binder
G_PSKDHE	:= 256				; psk_key_exchange_modes has psk_dhe_ke
G_RESUME	:= 512				; the ticket opened and the binder is right: resumption
G_TICKET	:= 1024				; a ticket to send after the flight
G_SIGALG_RSA	:= 8192				; rsa_pss_rsae_sha256 offered (TLS 1.3 CertificateVerify)
G_SIGALG_RSA1	:= 16384			; rsa_pkcs1_sha256 offered (a legacy 1.2 client)
G_SIGALG_ED	:= 262144			; ed25519 offered
G_H2		:= 524288			; ALPN offers h2
G_H3		:= 1048576			; ALPN offers h3 (QUIC)
G_QTP		:= 2097152			; quic_transport_parameters (QUIC)
G_HQ		:= 4194304			; ALPN offers hq-interop (QUIC, the interop runner)
G_EARLY		:= 8388608			; early_data: the client sends 0-RTT data
G_ACME		:= 16777216			; ALPN offers acme-tls/1 (TLS-ALPN-01, acme.inc)
G_CCOMP		:= 67108864			; compress_certificate offers brotli (certcomp.inc)
G_CCZLIB	:= 134217728			; or zlib
G_OCSP		:= 33554432			; status_request (OCSP): a staple wanted (ocsp.inc)
G_AES256	:= 268435456			; TLS_AES_256_GCM_SHA384 offered
G_KSEXT		:= 536870912			; the key_share extension came (a share or not)
G_SVEXT		:= 1073741824			; supported_versions came
G_SV12		:= 2147483648			; and it lists TLS 1.2

TS13_AES128	:= 0				; TS_SUITE: TLS_AES_128_GCM_SHA256
TS13_CHACHA	:= 1				; TLS_CHACHA20_POLY1305_SHA256
TS13_AES256	:= 2				; TLS_AES_256_GCM_SHA384

; the transcript: rsi = bytes, rdx = length (its suite's hash: hs_*)
macro th_add
	lea	rdi,[rbp+HL_SHA]
	call	thx_update
end macro

; HL_TH = the hash of the transcript so far (the transcript goes on)
macro th_snapshot
	lea	rsi,[rbp+HL_SHA]
	lea	rdi,[rbp+HL_SHA2]
	mov	ecx,SHA512_CTX_SIZE
	rep	movsb
	lea	rdi,[rbp+HL_SHA2]
	lea	rsi,[rbp+HL_TH]
	call	thx_final
end macro

; tls_label with the handshake's hash (thx_label): n and clen may be [g_hlen]
macro thx_tlabel out*, n*, secret*, label*, ctx, clen
	lea	rdi,out
	mov	esi,n
	lea	rdx,secret
	lea	rcx,[label]
	match , ctx
		xor	r8d,r8d
		xor	r9d,r9d
	else
		lea	r8,ctx
		mov	r9d,clen
	end match
	call	thx_label
end macro


tls_hello:
	mov	dword [g_ja4_ok],0
	mov	dword [g_sni_ok],0
	call	cci_hello_reset			; (nothing staged: ccinfo.inc)
	call	thx_sha256			; (until the suite says otherwise)
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	sub	rsp,HL_SIZE
	mov	rbp,rsp
	mov	rbx,rdi				; ts
	mov	r12,r8				; out
	mov	r13,rdx				; in
	mov	r14d,ecx			; in length
	mov	r15,rsi				; credentials
	mov	rdi,rbp				; the frame starts zeroed
	mov	ecx,HL_SIZE
	xor	eax,eax
	rep	stosb
	mov	[rbp+HL_TS],rbx
	mov	[rbp+HL_TL],r15
	mov	[rbp+HL_OUT],r12
	mov	[rbp+HL_ROOM],r9d
	cmp	r9d,CH_MAX + 64
	jb	.internal
	test	dword [rbx+TS_FLAGS],TF_QUIC
	jnz	.quic_in

	; The ClientHello out of its records, into out. rsi = record, r13 = the
	; end of input, rdi = where its payload goes, r14d = bytes gathered.
	add	r13,r14
	mov	rsi,rdx
	mov	rdi,r12
	xor	r14d,r14d
.record:
	mov	rax,r13
	sub	rax,rsi
	cmp	rax,5
	jb	.more
	movzx	ecx,word [rsi+3]
	rol	cx,8
	cmp	byte [rsi],22			; handshake
	je	@f
	cmp	byte [rsi],20			; ChangeCipherSpec, after a retry only
	jne	.not_handshake
	test	dword [rbx+TS_FLAGS],TF_HRR
	jz	.unexpected
	test	r14d,r14d
	jnz	.unexpected
	cmp	ecx,1
	jne	.unexpected
	cmp	rax,6
	jb	.more
	cmp	byte [rsi+5],1
	jne	.unexpected
	add	rsi,6
	jmp	.record
@@:
	test	ecx,ecx
	jz	.unexpected
	cmp	ecx,TLS_RECORD_MAX
	ja	.overflow
	sub	rax,5
	cmp	rax,rcx
	jb	.more
	lea	eax,[r14+rcx]
	cmp	eax,CH_MAX
	ja	.overflow
	add	rsi,5
	mov	r14d,eax
	rep	movsb
	cmp	r14d,4
	jb	.record
	cmp	byte [r12],1			; client_hello
	jne	.unexpected
	mov	eax,[r12]			; type | uint24 length
	bswap	eax
	and	eax,0xFFFFFF
	add	eax,4
	cmp	eax,CH_MAX
	ja	.overflow
	cmp	r14d,eax
	jb	.record
	jne	.unexpected			; something after it in the same records
	mov	rcx,r13				; what came after its records: kept for
	sub	rcx,rsi				; the client's next flight (http_tls_*)
	mov	[rbx+TS_CHTAIL],ecx
	cmp	rsi,r13
	je	@f
	cmp	byte [rsi],20			; (a compatibility CCS after it, in the
	je	@f				; same read, or 0-RTT data, never taken
	cmp	byte [rsi],23			; over TCP: skipped, RFC 8446 4.2.10)
	jne	.unexpected
@@:
	mov	[rbp+HL_MLEN],eax
	jmp	.parse
.quic_in:
	; QUIC: the message itself, whole or not yet
	cmp	r14d,4
	jb	.more
	cmp	byte [r13],1			; client_hello
	jne	.unexpected
	mov	eax,[r13]
	bswap	eax
	and	eax,0xFFFFFF
	add	eax,4
	cmp	eax,CH_MAX
	ja	.overflow
	cmp	r14d,eax
	jb	.more
	jne	.unexpected			; anything after it at this level
	mov	[rbp+HL_MLEN],eax
	mov	rsi,r13
	mov	rdi,r12
	mov	ecx,eax
	rep	movsb

.parse:
	; Encrypted Client Hello (ech.inc): the inner hello opened, in its place
	test	dword [rbx+TS_FLAGS],TF_HRR
	jz	.first_hello
	; the second hello: ECH as the first one had it
	mov	dword [rbp+HL_ECH],2
	test	dword [rbx+TS_FLAGS],TF_ECHREJ
	jnz	.ech_done			; (not opened then: retry_configs now)
	mov	dword [rbp+HL_ECH],0
	test	dword [rbx+TS_FLAGS],TF_ECHHRR
	jz	.ech_done
	mov	dword [g_eh_second],1		; opened then: this one with the same context
	call	ech_open
	mov	dword [g_eh_second],0
	mov	[rbp+HL_ECH],eax
	cmp	eax,1
	jne	.decrypt_error			; (it must open)
	jmp	.ech_done
.first_hello:
	cmp	dword [g_plan_ja4],0		; its fingerprint, as it came (ja4.inc)
	je	.ech_first
	mov	ecx,[rbp+HL_MLEN]
	xor	edx,edx
	test	dword [rbx+TS_FLAGS],TF_QUIC
	setnz	dl
	call	ja4_hello
.ech_first:
	call	ech_open
	mov	[rbp+HL_ECH],eax
	cmp	eax,3
	je	.illegal
.ech_done:
	; Parse. rsi = cursor, r13 = the end of the message.
	mov	eax,[rbp+HL_MLEN]
	lea	r13,[r12+rax]
	lea	rsi,[r12+4]
	lea	rax,[rsi+35]
	cmp	rax,r13
	ja	.decode
	cmp	byte [rsi],3			; legacy_version: past SSL 3.0 (RFC 8446 D.5:
	jb	.proto				; 0x0300 or less, protocol_version); what
	ja	@f				; is taken is supported_versions' (4.2.1);
	cmp	byte [rsi+1],0			; one past ours (4.x) is answered with ours
	je	.proto				; (RFC 5246 E.1)
@@:
	add	rsi,34
	movzx	ecx,byte [rsi]			; legacy_session_id, echoed
	inc	rsi
	cmp	ecx,32
	ja	.decode
	lea	rax,[rsi+rcx]
	cmp	rax,r13
	ja	.decode
	mov	[rbp+HL_SIDLEN],ecx
	lea	rdi,[rbp+HL_SID]
	rep	movsb
	; cipher_suites
	lea	rax,[rsi+2]
	cmp	rax,r13
	ja	.decode
	movzx	ecx,word [rsi]
	rol	cx,8
	add	rsi,2
	test	ecx,ecx
	jz	.decode
	test	ecx,1
	jnz	.decode
	lea	rdx,[rsi+rcx]
	cmp	rdx,r13
	ja	.decode
.suite:
	cmp	word [rsi],0x0113		; TLS_AES_128_GCM_SHA256
	jne	@f
	or	dword [rbp+HL_GOT],G_SUITE
@@:
	cmp	word [rsi],0x0313		; TLS_CHACHA20_POLY1305_SHA256
	jne	@f
	or	dword [rbp+HL_GOT],G_CHACHA
	lea	rax,[rsi+rcx]
	cmp	rax,rdx
	jne	@f
	or	dword [rbp+HL_GOT],G_CHACHA1	; the client's first suite
@@:
	cmp	word [rsi],0x0213		; TLS_AES_256_GCM_SHA384
	jne	@f
	or	dword [rbp+HL_GOT],G_AES256
@@:
	add	rsi,2
	cmp	rsi,rdx
	jb	.suite
	; legacy_compression_methods: exactly "null"
	cmp	rsi,r13
	jae	.decode
	movzx	ecx,byte [rsi]
	inc	rsi
	lea	rdx,[rsi+rcx]
	cmp	rdx,r13
	ja	.decode
	cmp	ecx,1
	jne	.illegal
	cmp	byte [rsi],0
	jne	.illegal
	inc	rsi
	; extensions, to the end of the message
	lea	rax,[rsi+2]
	cmp	rax,r13
	ja	.version			; none: not a TLS 1.3 client
	movzx	ecx,word [rsi]
	rol	cx,8
	add	rsi,2
	lea	rdx,[rsi+rcx]
	cmp	rdx,r13
	jne	.decode
.ext:
	cmp	rsi,r13
	jae	.ext_done
	lea	rax,[rsi+4]
	cmp	rax,r13
	ja	.decode
	movzx	eax,word [rsi]
	rol	ax,8
	movzx	ecx,word [rsi+2]
	rol	cx,8
	add	rsi,4
	lea	r14,[rsi+rcx]			; the end of this extension
	cmp	r14,r13
	ja	.decode
	cmp	eax,43
	je	.versions
	cmp	eax,51
	je	.key_share
	cmp	eax,13
	je	.sigalgs
	cmp	eax,16
	je	.alpn
	cmp	eax,10
	je	.groups
	cmp	eax,45
	je	.modes
	test	eax,eax
	je	.server_name
	cmp	eax,41
	je	.psk
	cmp	eax,57
	je	.qtp
	cmp	eax,42
	je	.early_ext
	cmp	eax,5
	je	.status_req
	cmp	eax,27
	je	.compress_cert
.ext_next:
	mov	rsi,r14
	jmp	.ext

.early_ext:					; early_data: empty
	test	dword [rbx+TS_FLAGS],TF_HRR	; never in the second hello (4.2.10)
	jnz	.illegal
	or	dword [rbp+HL_GOT],G_EARLY
	jmp	.ext_next

.compress_cert:					; compress_certificate: u8 length, u16s (RFC 8879 §3)
	cmp	ecx,3				; one algorithm at least
	jb	.decode
	movzx	edx,byte [rsi]
	lea	rax,[rsi+rdx+1]
	cmp	rax,r14				; the list fills the extension exactly
	jne	.decode
	test	edx,1
	jnz	.decode
	lea	rax,[rsi+1]
.cc_alg:
	cmp	edx,2
	jb	.ext_next
	cmp	word [rax],0x0200		; brotli
	jne	.cc_zlib
	or	dword [rbp+HL_GOT],G_CCOMP
.cc_zlib:
	cmp	word [rax],0x0100		; zlib
	jne	.cc_next
	or	dword [rbp+HL_GOT],G_CCZLIB
.cc_next:
	add	rax,2
	sub	edx,2
	jmp	.cc_alg

.status_req:					; status_request: ocsp (1), lists
	test	ecx,ecx
	jz	.ext_next
	cmp	byte [rsi],1
	jne	.ext_next
	or	dword [rbp+HL_GOT],G_OCSP
	jmp	.ext_next

.versions:					; supported_versions: u8 length, u16s
	or	dword [rbp+HL_GOT],G_SVEXT
	test	ecx,ecx
	jz	.decode
	movzx	edx,byte [rsi]
	inc	rsi
	lea	rax,[rsi+rdx]
	cmp	rax,r14
	jne	.decode
	test	edx,1
	jnz	.decode
.version_item:
	cmp	rsi,r14
	jae	.ext_next
	cmp	word [rsi],0x0403		; TLS 1.3
	jne	@f
	test	dword [rbx+TS_FLAGS],TF_NO13	; (`versions 1.2`: as if not offered)
	jnz	@f
	or	dword [rbp+HL_GOT],G_TLS13
@@:
	cmp	word [rsi],0x0303		; TLS 1.2
	jne	@f
	or	dword [rbp+HL_GOT],G_SV12
@@:
	add	rsi,2
	jmp	.version_item

.sigalgs:					; signature_algorithms: u16 length, u16s
	cmp	ecx,2
	jb	.decode
	movzx	edx,word [rsi]
	rol	dx,8
	add	rsi,2
	lea	rax,[rsi+rdx]
	cmp	rax,r14
	jne	.decode
	test	edx,1
	jnz	.decode
.sigalg_item:
	cmp	rsi,r14
	jae	.ext_next
	cmp	word [rsi],0x0304		; ecdsa_secp256r1_sha256
	jne	@f
	or	dword [rbp+HL_GOT],G_SIGALG
@@:
	cmp	word [rsi],0x0408		; rsa_pss_rsae_sha256
	jne	@f
	or	dword [rbp+HL_GOT],G_SIGALG_RSA
@@:
	cmp	word [rsi],0x0708		; ed25519 (0x0807)
	jne	@f
	or	dword [rbp+HL_GOT],G_SIGALG_ED
@@:
	cmp	word [rsi],0x0104		; rsa_pkcs1_sha256 (a legacy 1.2 client)
	jne	@f
	or	dword [rbp+HL_GOT],G_SIGALG_RSA1
@@:
	add	rsi,2
	jmp	.sigalg_item

.key_share:					; u16 length, { u16 group, u16 length, key }
	or	dword [rbp+HL_GOT],G_KSEXT
	cmp	ecx,2
	jb	.decode
	movzx	edx,word [rsi]
	rol	dx,8
	add	rsi,2
	lea	rax,[rsi+rdx]
	cmp	rax,r14
	jne	.decode
.share:
	cmp	rsi,r14
	jae	.ext_next
	lea	rax,[rsi+4]
	cmp	rax,r14
	ja	.decode
	movzx	eax,word [rsi]
	movzx	edx,word [rsi+2]
	rol	dx,8
	add	rsi,4
	lea	r8,[rsi+rdx]
	cmp	r8,r14
	ja	.decode
	cmp	ax,0x1D00			; x25519
	jne	.ks_p256
	cmp	edx,32
	jne	.illegal
	lea	rdi,[rbp+HL_KS]
	mov	ecx,32
	rep	movsb
	or	dword [rbp+HL_GOT],G_KS
	jmp	.share_next
.ks_p256:
	cmp	ax,0xEC11			; X25519MLKEM768 (0x11EC): ML-KEM-768 key | x25519
	je	.ks_mlkem
	cmp	ax,0x1700			; secp256r1
	jne	.share_next
	cmp	edx,65				; uncompressed, the only form TLS 1.3 has
	jne	.illegal			; (RFC 8446 4.2.8.2): else illegal_parameter
	cmp	byte [rsi],4
	jne	.illegal
	lea	rdi,[rbp+HL_PEER256]
	mov	ecx,65
	rep	movsb
	or	dword [rbp+HL_GOT],G_KS256
.share_next:
	mov	rsi,r8
	jmp	.share
.ks_mlkem:
	cmp	edx,MLKEM_EK + 32
	jne	.illegal
	mov	[rbp+HL_MLEK],rsi		; checked when it is used
	add	rsi,MLKEM_EK
	lea	rdi,[rbp+HL_MLX]
	mov	ecx,32
	rep	movsb
	or	dword [rbp+HL_GOT],G_KSMLKEM
	jmp	.share_next

.server_name:					; u16 length, { u8 type, u16 length, name }
	cmp	ecx,5
	jb	.decode
	movzx	edx,word [rsi]
	rol	dx,8
	add	rsi,2
	lea	rax,[rsi+rdx]
	cmp	rax,r14
	jne	.decode
	cmp	byte [rsi],0			; host_name (the only type there is)
	jne	.ext_next
	movzx	ecx,word [rsi+1]
	rol	cx,8
	lea	rax,[rsi+3+rcx]
	cmp	rax,r14
	ja	.decode
	add	rsi,3
	mov	[rbp+HL_SNIP],rsi
	mov	[rbp+HL_SNILEN],ecx
	jmp	.ext_next

.modes:						; psk_key_exchange_modes: u8 length, modes
	test	ecx,ecx
	jz	.decode
	movzx	edx,byte [rsi]
	inc	rsi
	lea	rax,[rsi+rdx]
	cmp	rax,r14
	jne	.decode
.mode_item:
	cmp	rsi,r14
	jae	.ext_next
	cmp	byte [rsi],1			; psk_dhe_ke
	jne	@f
	or	dword [rbp+HL_GOT],G_PSKDHE
@@:
	inc	rsi
	jmp	.mode_item

.psk:						; pre_shared_key, the last extension:
	cmp	r14,r13				; identities, then binders
	jne	.illegal
	cmp	ecx,2
	jb	.decode
	movzx	edx,word [rsi]
	rol	dx,8
	add	rsi,2
	lea	r8,[rsi+rdx]			; the identities' end
	cmp	r8,r14
	ja	.decode
	cmp	edx,7
	jb	.decode
	movzx	ecx,word [rsi]			; the first identity
	rol	cx,8
	add	rsi,2
	test	ecx,ecx
	jz	.decode
	lea	rax,[rsi+rcx+4]			; and its age
	cmp	rax,r8
	ja	.decode
	mov	[rbp+HL_IDP],rsi
	mov	[rbp+HL_IDLEN],ecx
	mov	rsi,r8
	mov	rax,rsi				; the binders: the transcript stops here
	sub	rax,r12
	mov	[rbp+HL_BINOFF],eax
	lea	rax,[rsi+2]
	cmp	rax,r14
	ja	.decode
	movzx	edx,word [rsi]
	rol	dx,8
	add	rsi,2
	lea	rax,[rsi+rdx]
	cmp	rax,r14
	jne	.decode
	cmp	edx,33
	jb	.decode
	movzx	ecx,byte [rsi]			; the first binder
	inc	rsi
	lea	rax,[rsi+rcx]
	cmp	rax,r14
	ja	.decode
	cmp	ecx,32
	jne	.ext_next			; not ours (another hash)
	mov	[rbp+HL_BINP],rsi
	or	dword [rbp+HL_GOT],G_PSK
	jmp	.ext_next

.qtp:						; quic_transport_parameters, kept for QUIC
	test	dword [rbx+TS_FLAGS],TF_QUIC
	jz	.ext_next
	test	dword [rbp+HL_GOT],G_QTP
	jnz	.illegal			; twice
	cmp	ecx,QT_TPC_MAX
	ja	.illegal
	mov	rdi,[rbx+TS_QT]
	mov	[rdi+QT_TPCLEN],ecx
	add	rdi,QT_TPC
	rep	movsb
	or	dword [rbp+HL_GOT],G_QTP
	jmp	.ext_next

.groups:					; supported_groups: u16 length, u16s
	cmp	ecx,2
	jb	.decode
	movzx	edx,word [rsi]
	rol	dx,8
	add	rsi,2
	lea	rax,[rsi+rdx]
	cmp	rax,r14
	jne	.decode
	test	edx,1
	jnz	.decode
.group_item:
	cmp	rsi,r14
	jae	.ext_next
	cmp	word [rsi],0x1D00		; x25519
	jne	.grp_p256
	or	dword [rbp+HL_GOT],G_GROUP
	jmp	.grp_adv
.grp_p256:
	cmp	word [rsi],0x1700		; secp256r1
	jne	.grp_adv
	or	dword [rbp+HL_GOT],G_GROUP256
.grp_adv:
	add	rsi,2
	jmp	.group_item

.alpn:						; u16 length, { u8 length, name }
	cmp	ecx,2
	jb	.decode
	movzx	edx,word [rsi]
	rol	dx,8
	add	rsi,2
	lea	rax,[rsi+rdx]
	cmp	rax,r14
	jne	.decode
	or	dword [rbp+HL_GOT],G_ALPN
.protocol:
	cmp	rsi,r14
	jae	.ext_next
	movzx	ecx,byte [rsi]
	inc	rsi
	test	ecx,ecx
	jz	.decode
	lea	r8,[rsi+rcx]
	cmp	r8,r14
	ja	.decode
	cmp	ecx,2
	jne	@f
	cmp	word [rsi],'h3'
	jne	.not_h3
	or	dword [rbp+HL_GOT],G_H3
	jmp	.protocol_next
.not_h3:
	cmp	word [rsi],'h2'
	jne	.protocol_next
	or	dword [rbp+HL_GOT],G_H2
	jmp	.protocol_next
@@:
	cmp	ecx,10
	jne	@f
	mov	rax,'acme-tls'
	cmp	[rsi],rax
	jne	.not_acme
	cmp	word [rsi+8],'/1'
	jne	.protocol_next
	or	dword [rbp+HL_GOT],G_ACME
	jmp	.protocol_next
.not_acme:
	mov	rax,'postgres'
	cmp	[rsi],rax
	jne	.not_pg
	cmp	word [rsi+8],'ql'
	jne	.protocol_next
	mov	dword [rbp+HL_PGALPN],1
	jmp	.protocol_next
.not_pg:
	mov	rax,'hq-inter'
	cmp	[rsi],rax
	jne	.protocol_next
	cmp	word [rsi+8],'op'
	jne	.protocol_next
	test	dword [rbp+HL_GOT],G_H3
	jnz	.hq_after
	mov	dword [rbp+HL_HQFIRST],1	; (the client's preference, before h3)
.hq_after:
	or	dword [rbp+HL_GOT],G_HQ
	jmp	.protocol_next
@@:
	cmp	ecx,8
	jne	.protocol_next
	mov	rax,'http/1.1'
	cmp	[rsi],rax
	jne	.protocol_next
	or	dword [rbp+HL_GOT],G_H1
.protocol_next:
	mov	rsi,r8
	jmp	.protocol

.ext_done:
	; the certificate for the name asked (SNI), before anything uses it; then
	; prefer ECDSA and fall back to RSA by what the client's ClientHello offers
	mov	rsi,[rbp+HL_SNIP]		; (the name, for ${tls.sni}: ja4.inc)
	mov	edx,[rbp+HL_SNILEN]
	call	sni_note
	and	dword [rbx+TS_FLAGS],not TF_GOT_ACME
	cmp	dword [rbp+HL_SNILEN],0
	je	.cert_default
	mov	eax,[rbp+HL_GOT]		; a CA proving the name (TLS-ALPN-01): its
	and	eax,G_ACME or G_TLS13		; certificate, made by the acme process
	cmp	eax,G_ACME or G_TLS13
	jne	.cert_named
	test	dword [rbx+TS_FLAGS],TF_QUIC
	jnz	.cert_named
	mov	rsi,[rbp+HL_SNIP]
	mov	edx,[rbp+HL_SNILEN]
	call	acme_tls_cert
	test	rax,rax
	jz	.cert_named
	mov	[rbp+HL_TL],rax
	mov	[rbx+TS_CERT],rax
	or	dword [rbx+TS_FLAGS],TF_GOT_ACME
	jmp	.cert_done
.cert_named:
	mov	rdi,[rbp+HL_TL]			; the listener's default entry
	mov	rsi,[rbp+HL_SNIP]
	mov	edx,[rbp+HL_SNILEN]
	call	tls_cert_named			; rax = entry (or 0), rdx = its sibling
	test	rax,rax
	jz	.cert_default
	mov	rdi,rax
	mov	rsi,rdx
	mov	edx,[rbp+HL_GOT]
	call	tls_cert_select			; prefer ECDSA, else RSA
	mov	[rbp+HL_TL],rax
	mov	[rbx+TS_CERT],rax		; the chosen cert (TLS 1.2 reads it too);
	jmp	.cert_done			; both siblings name the host for the 421 check
.cert_default:
	cmp	dword [rbp+HL_SNILEN],0		; on demand (ondemand.inc): a name none has
	je	.cert_listener
	test	dword [rbx+TS_FLAGS],TF_QUIC
	jnz	.cert_listener
	mov	rdi,[rbp+HL_TL]
	mov	rsi,[rbp+HL_SNIP]
	mov	edx,[rbp+HL_SNILEN]
	call	od_hello			; rax = its entry, or 0 (edx = 1: one is coming)
	test	rax,rax
	jz	@f
	mov	[rbp+HL_TL],rax
	mov	[rbx+TS_CERT],rax
	jmp	.cert_done
@@:
	test	edx,edx
	jz	.cert_listener
	test	dword [rbx+TS_FLAGS],TF_ODWAITED
	jnz	.cert_listener
	mov	eax,TH_WAIT			; the caller parks it, and asks again
	xor	edx,edx
	jmp	.out
.cert_listener:
	mov	rdi,[rbp+HL_TL]			; reload: tls_cert_named clobbers scratch
	call	tls_cert_sibling		; rdi preserved, rax = sibling or 0
	mov	rsi,rax
	mov	edx,[rbp+HL_GOT]
	call	tls_cert_select
	mov	[rbp+HL_TL],rax
.cert_done:
	mov	eax,[rbp+HL_GOT]
	test	eax,G_TLS13
	jz	.version
	; the suite: AES-128-GCM (AES-NI here), unless ChaCha20-Poly1305 is
	; the client's first choice or the only one it shares
	mov	dword [rbx+TS_SUITE],TS13_AES128
	mov	dword [rbx+TS_KEYLEN],16
	test	eax,G_CHACHA1
	jnz	.chacha
	test	eax,G_SUITE
	jnz	.suite_done
	test	eax,G_CHACHA
	jnz	.chacha
	; AES-256-GCM with SHA-384: for a client that offers neither of those (a
	; policy that takes AES-256 only); not over QUIC, with ECH or with client
	; certificates asked (those keep SHA-256), and never resumed (no PSK, no
	; ticket)
	test	eax,G_AES256
	jz	.handshake
	test	dword [rbx+TS_FLAGS],TF_QUIC or TF_CCA
	jnz	.handshake
	cmp	dword [rbp+HL_ECH],1
	je	.handshake
	mov	dword [rbx+TS_SUITE],TS13_AES256
	mov	dword [rbx+TS_KEYLEN],32
	call	thx_select
	jmp	.suite_done
.chacha:
	mov	dword [rbx+TS_SUITE],TS13_CHACHA
	mov	dword [rbx+TS_KEYLEN],32
.suite_done:
	mov	rcx,[rbp+HL_TL]
	cmp	dword [rcx+TL_KEYTYPE],1
	je	.req_rsa
	cmp	dword [rcx+TL_KEYTYPE],2
	je	.req_ed
	test	eax,G_SIGALG
	jz	.handshake
	jmp	.sig_ok
.req_ed:
	test	eax,G_SIGALG_ED
	jz	.handshake
	jmp	.sig_ok
.req_rsa:
	test	eax,G_SIGALG_RSA
	jz	.handshake
.sig_ok:
	mov	dword [rbp+HL_GROUP],2		; the key-exchange group: the hybrid first,
	mov	dword [rbp+HL_KSEXT],8 + MLKEM_CT + 32	; its key_share extension length
	test	eax,G_KSMLKEM
	jnz	.have_share
	mov	dword [rbp+HL_GROUP],0		; then x25519
	mov	dword [rbp+HL_KSEXT],40
	test	eax,G_KS
	jnz	.have_share
	test	eax,G_KS256
	jz	.no_share
	mov	dword [rbp+HL_GROUP],1		; secp256r1
	mov	dword [rbp+HL_KSEXT],73
.have_share:
	test	dword [rbx+TS_FLAGS],TF_QUIC	; QUIC: h3 and the transport parameters,
	jz	.tls_alpn			; no resumption
	test	eax,G_QTP
	jz	.missing_ext
	mov	rcx,[rbx+TS_QT]
	mov	dword [rcx+QT_HQ],0
	test	eax,G_HQ			; h3, or hq-interop when the client lists it
	jz	.h3_only			; first (the interop runner's clients offer
	test	eax,G_H3			; both, and speak what they listed first)
	jz	.hq
	cmp	dword [rbp+HL_HQFIRST],0
	je	@f
.hq:
	mov	dword [rcx+QT_HQ],1
	jmp	@f
.h3_only:
	test	eax,G_H3
	jz	.no_alpn
@@:
	mov	edx,[rbx+TS_SUITE]
	mov	[rcx+QT_AEAD],edx
	call	tls_now_s
	mov	[rbp+HL_NOW],eax
	jmp	.psk_check			; a ticket of ours resumes (no early data)
.tls_alpn:
	and	dword [rbx+TS_FLAGS],not (TF_GOT_H1 or TF_GOT_H2 or TF_EDSKIP)
	test	eax,G_EARLY			; 0-RTT offered over TCP: not taken (no
	jz	@f				; early_data in the flight), its records
	or	dword [rbx+TS_FLAGS],TF_EDSKIP	; skipped (RFC 8446 4.2.10)
@@:
	test	dword [rbx+TS_FLAGS],TF_GOT_ACME
	jnz	.alpn_done
	and	dword [rbx+TS_FLAGS],not TF_GOT_PG
	test	dword [rbx+TS_FLAGS],TF_ALPN_PG	; PostgreSQL's direct TLS names itself
	jz	@f
	cmp	dword [rbp+HL_PGALPN],0
	je	.alpn_done
	or	dword [rbx+TS_FLAGS],TF_GOT_PG
	jmp	.alpn_done
@@:
	test	dword [rbx+TS_FLAGS],TF_ALPN_H1 or TF_ALPN_H2
	jz	.alpn_done
	test	eax,G_ALPN
	jz	.alpn_done
	test	dword [rbx+TS_FLAGS],TF_H1FIRST	; (`alpn http/1.1 h2`: http/1.1 when offered)
	jz	.alpn_h2
	test	dword [rbx+TS_FLAGS],TF_ALPN_H1
	jz	.alpn_h2
	test	eax,G_H1
	jz	.alpn_h2
	or	dword [rbx+TS_FLAGS],TF_GOT_H1
	jmp	.alpn_done
.alpn_h2:
	test	dword [rbx+TS_FLAGS],TF_ALPN_H2	; h2 first, when the listener takes it
	jz	.alpn_h1
	test	eax,G_H2
	jz	.alpn_h1
	or	dword [rbx+TS_FLAGS],TF_GOT_H2
	jmp	.alpn_done
.alpn_h1:
	test	dword [rbx+TS_FLAGS],TF_ALPN_H1
	jz	.no_alpn
	test	eax,G_H1
	jz	.no_alpn			; RFC 7301: no protocol in common
	or	dword [rbx+TS_FLAGS],TF_GOT_H1
.alpn_done:
	call	tls_now_s
	mov	[rbp+HL_NOW],eax
.psk_check:
	cmp	dword [rbx+TS_SUITE],TS13_AES256
	je	.full				; (SHA-384: not resumed)
	mov	eax,[rbp+HL_GOT]
	and	eax,G_PSK or G_PSKDHE
	cmp	eax,G_PSK or G_PSKDHE
	jne	.full
	cmp	qword [g_tks],0
	je	.full
	cmp	dword [rbp+HL_IDLEN],TK_SIZE
	jne	.full
	; open the ticket (a copy: the identity stays in the transcript)
	mov	rsi,[rbp+HL_IDP]
	lea	rdi,[rbp+HL_TICKET]
	mov	ecx,TK_SIZE
	rep	movsb
	mov	eax,[rbp+HL_TICKET+TK_ID]
	call	tls_ticket_key			; rdi = its key, or CF
	jc	.full				; another key, or retired: a full handshake
	lea	rsi,[rbp+HL_TICKET+TK_NONCE]
	lea	rdx,[rbp+HL_TICKET+TK_ID]
	mov	ecx,4
	lea	r8,[rbp+HL_TICKET+TK_SEALED]
	mov	r9d,TK_PT
	call	gcm_open
	test	eax,eax
	jz	.full
	cmp	byte [rbp+HL_TICKET+TK_SEALED+TKP_VERSION],1
	jne	.full
	mov	eax,[rbp+HL_NOW]
	sub	eax,[rbp+HL_TICKET+TK_SEALED+TKP_ISSUED]
	mov	ecx,[g_tk_life]
	add	ecx,ecx
	cmp	eax,ecx
	ja	.full				; expired
	mov	r15,[rbp+HL_TL]
	mov	rax,[r15+TL_PUB+1]
	cmp	rax,[rbp+HL_TICKET+TK_SEALED+TKP_CERT]
	jne	.full				; issued for another certificate
	mov	eax,[rbx+TS_TKCCA]
	cmp	eax,[rbp+HL_TICKET+TK_SEALED+TKP_CCA]
	jne	.full				; another listener's CAs (or none, or some)
	test	eax,eax
	jz	@f
	lea	rsi,[rbp+HL_TICKET+TK_SEALED+TKP_FP]	; its certificate, when it is read
	mov	ecx,[rbp+HL_TICKET+TK_SEALED+TKP_PEERL]	; (ccinfo.inc): from the store, or
	call	cci_resume			; a full handshake
	jc	.full
@@:
	lea	rsi,[rbp+HL_TICKET+TK_SEALED+TKP_PSK]
	lea	rdi,[rbp+HL_PSK]
	mov	ecx,32
	rep	movsb
	; the binder: HMAC over the ClientHello up to the binders (after the
	; retry's transcript, if there was one), with a key from the PSK
	lea	rdi,[rbp+HL_EARLY]
	lea	rsi,[tls13_zero32]
	mov	edx,32
	lea	rcx,[rbp+HL_PSK]
	mov	r8d,32
	call	hkdf_extract
	tls_label [rbp+HL_TMP], 32, [rbp+HL_EARLY], lbl_res_binder, [sha256_empty], 32
	tls_label [rbp+HL_SFK], 32, [rbp+HL_TMP], lbl_finished
	lea	rdi,[rbp+HL_SHA2]
	call	sha256_init
	test	dword [rbx+TS_FLAGS],TF_HRR
	jz	@f
	lea	rsi,[rbx+TS_HRR_SHA]
	lea	rdi,[rbp+HL_SHA2]
	mov	ecx,SHA256_CTX_SIZE
	rep	movsb
@@:
	lea	rdi,[rbp+HL_SHA2]
	mov	rsi,r12
	mov	edx,[rbp+HL_BINOFF]
	call	sha256_update
	lea	rdi,[rbp+HL_SHA2]
	lea	rsi,[rbp+HL_TH]
	call	sha256_final
	lea	rdi,[rbp+HL_DIG]
	lea	rsi,[rbp+HL_SFK]
	mov	edx,32
	lea	rcx,[rbp+HL_TH]
	mov	r8d,32
	call	hmac_sha256
	lea	rdi,[rbp+HL_DIG]
	mov	rsi,[rbp+HL_BINP]
	mov	edx,32
	call	ct_equal
	test	eax,eax
	jz	.bad_binder
	or	dword [rbp+HL_GOT],G_RESUME
	or	dword [rbx+TS_FLAGS],TF_RESUMED	; (counted: okena_tls_handshakes_total)
	test	dword [rbx+TS_FLAGS],TF_CCA
	jz	.full
	; client certificates asked: resumed, who the client is comes from the
	; ticket, and none is asked for (no CertificateRequest in a resumption)
	and	dword [rbx+TS_FLAGS],not (TF_CCA or TF_CCA_REQ)
	mov	ecx,[rbp+HL_TICKET+TK_SEALED+TKP_PEERL]
	cmp	ecx,MTLS_NAME_MAX
	jbe	@f
	xor	ecx,ecx
@@:
	mov	[rbx+TS_PEERL],ecx
	lea	rsi,[rbp+HL_TICKET+TK_SEALED+TKP_PEER]
	lea	rdi,[rbx+TS_PEER]
	rep	movsb
.full:

	; the transcript starts with the ClientHello, or after a retry with
	; what the first one left
	test	dword [rbx+TS_FLAGS],TF_HRR
	jnz	.second_hello
	lea	rdi,[rbp+HL_SHA]
	call	thx_init
	jmp	.hello_hashed
.second_hello:
	lea	rsi,[rbx+TS_HRR_SHA]
	lea	rdi,[rbp+HL_SHA]
	mov	ecx,SHA512_CTX_SIZE
	rep	movsb
.hello_hashed:
	lea	rdi,[rbp+HL_SHA]
	mov	rsi,r12
	mov	edx,[rbp+HL_MLEN]
	call	thx_update
	; QUIC 0-RTT (RFC 9001 4.6): a resumption that asks for it, where the
	; caller takes it and the ticket's age is what the client says (within
	; 11 s: replays from long ago are not): client_early_traffic_secret
	; over the ClientHello
	test	dword [rbx+TS_FLAGS],TF_QUIC
	jz	.no_early
	mov	rax,[rbx+TS_QT]
	mov	dword [rax+QT_EARLY],0
	test	dword [rbx+TS_FLAGS],TF_0RTT
	jz	.no_early
	mov	eax,[rbp+HL_GOT]
	and	eax,G_RESUME or G_EARLY
	cmp	eax,G_RESUME or G_EARLY
	jne	.no_early
	mov	rsi,[rbp+HL_IDP]
	mov	ecx,[rbp+HL_IDLEN]
	mov	eax,[rsi+rcx]			; obfuscated_ticket_age
	bswap	eax
	mov	edx,[rbp+HL_TICKET+TK_SEALED+TKP_AGE_ADD]
	bswap	edx
	sub	eax,edx				; the client's age, ms
	mov	ecx,[rbp+HL_NOW]
	sub	ecx,[rbp+HL_TICKET+TK_SEALED+TKP_ISSUED]
	imul	ecx,ecx,1000			; ours (to the second)
	sub	eax,ecx
	jns	@f
	neg	eax
@@:
	cmp	eax,11000
	ja	.no_early
	th_snapshot				; H(ClientHello)
	tls_label [rbp+HL_TMP], 32, [rbp+HL_EARLY], lbl_c_e, [rbp+HL_TH], 32
	mov	rdi,[rbx+TS_QT]
	mov	dword [rdi+QT_EARLY],1
	add	rdi,QT_CET
	lea	rsi,[rbp+HL_TMP]
	mov	ecx,32
	rep	movsb
.no_early:

	; server random and the ephemeral x25519 key
	lea	rdi,[rbp+HL_RAND]
	mov	esi,80
	call	rnd_bytes			; (the pool: no syscall a handshake)
	jc	.internal
	cmp	dword [rbp+HL_GROUP],1
	je	.eph_p256
	jb	.eph_x25519
	; X25519MLKEM768: encapsulate to the client's key (its modulus checked
	; there), then x25519 with its half; the secret is ML-KEM's | x25519's
	lea	rdi,[rbp+HL_MLM]
	mov	esi,32
	call	rnd_bytes
	jc	.internal
	lea	rdi,[rbp+HL_MLCT]
	lea	rsi,[rbp+HL_SH64]
	mov	rdx,[rbp+HL_MLEK]
	lea	rcx,[rbp+HL_MLM]
	call	mlkem768_encaps
	test	eax,eax
	jz	.illegal			; not a valid encapsulation key
	lea	rsi,[rbp+HL_MLX]		; the x25519 below uses the hybrid's half
	lea	rdi,[rbp+HL_KS]
	mov	ecx,32
	rep	movsb
.eph_x25519:
	; x25519: the ephemeral public and the shared secret
	lea	rdi,[rbp+HL_PUB]
	lea	rsi,[rbp+HL_RAND+32]
	call	x25519_base			; the fixed-base table: a third of the ladder
	lea	rdi,[rbp+HL_SHARED]
	lea	rsi,[rbp+HL_RAND+32]
	lea	rdx,[rbp+HL_KS]
	call	x25519
	mov	rax,[rbp+HL_SHARED]		; an all-zero secret: a small-order point
	or	rax,[rbp+HL_SHARED+8]
	or	rax,[rbp+HL_SHARED+16]
	or	rax,[rbp+HL_SHARED+24]
	jz	.illegal
	cmp	dword [rbp+HL_GROUP],2
	jne	.eph_done
	lea	rsi,[rbp+HL_SHARED]
	lea	rdi,[rbp+HL_SH64+32]
	mov	ecx,32
	rep	movsb
	jmp	.eph_done
.eph_p256:
	; secp256r1: scalar * G for the public key, scalar * peer for the secret
	lea	rdi,[rbp+HL_PUB256]
	lea	rsi,[rbp+HL_RAND+32]
	call	p256_public
	lea	rdi,[rbp+HL_SHARED]
	lea	rsi,[rbp+HL_RAND+32]
	lea	rdx,[rbp+HL_PEER256]
	call	p256_ecdh
	test	eax,eax
	jz	.illegal			; the peer point was invalid
.eph_done:

	; ServerHello, its record header first
	mov	edx,[rbp+HL_SIDLEN]
	add	edx,50
	add	edx,[rbp+HL_KSEXT]		; the record's length (one message)
	test	dword [rbp+HL_GOT],G_RESUME
	jz	@f
	add	edx,6				; + pre_shared_key
@@:
	mov	[rbp+HL_SHLEN],edx
	mov	rdi,r12
	mov	byte [rdi],22
	mov	word [rdi+1],0x0303
	mov	[rdi+3],dh
	mov	[rdi+4],dl
	mov	byte [rdi+5],2			; server_hello
	lea	ecx,[rdx-4]
	put24	rdi+6, ecx
	mov	word [rdi+9],0x0303
	add	rdi,11
	lea	rsi,[rbp+HL_RAND]
	mov	ecx,32
	rep	movsb
	mov	ecx,[rbp+HL_SIDLEN]
	mov	[rdi],cl
	inc	rdi
	lea	rsi,[rbp+HL_SID]
	rep	movsb
	mov	dword [rdi],0x00000113		; the suite, null compression, ...
	mov	eax,[rbx+TS_SUITE]
	mov	al,[ts13_codes+rax]
	mov	[rdi+1],al			; (13 01, 13 03 or 13 02)
	mov	eax,[rbp+HL_SHLEN]
	sub	eax,[rbp+HL_SIDLEN]
	sub	eax,44
	mov	[rdi+3],ah			; ... the extensions' length (a hybrid
	mov	[rdi+4],al			; share takes it past 255)
	mov	dword [rdi+5],0x02002B00	; supported_versions: TLS 1.3
	mov	word [rdi+9],0x0403
	add	rdi,11
	; key_share: the negotiated group and the server's public key
	mov	word [rdi],0x3300		; extension type key_share (0x0033)
	mov	eax,[rbp+HL_KSEXT]
	sub	eax,4				; the extension body length
	rol	ax,8
	mov	[rdi+2],ax
	cmp	dword [rbp+HL_GROUP],1
	je	.sh_p256
	jb	.sh_x25519
	mov	dword [rdi+4],0x6004_EC11	; X25519MLKEM768, 1120 bytes:
	add	rdi,8
	lea	rsi,[rbp+HL_MLCT]		; the ciphertext, then our x25519 key
	mov	ecx,MLKEM_CT
	rep	movsb
	lea	rsi,[rbp+HL_PUB]
	mov	ecx,32
	rep	movsb
	jmp	.sh_ks_done
.sh_x25519:
	mov	dword [rdi+4],0x2000_1D00	; x25519, 32 bytes
	add	rdi,8
	lea	rsi,[rbp+HL_PUB]
	mov	ecx,32
	rep	movsb
	jmp	.sh_ks_done
.sh_p256:
	mov	dword [rdi+4],0x4100_1700	; secp256r1, 65 bytes
	add	rdi,8
	lea	rsi,[rbp+HL_PUB256]
	mov	ecx,65
	rep	movsb
.sh_ks_done:
	test	dword [rbp+HL_GOT],G_RESUME
	jz	@f
	mov	dword [rdi],0x02002900		; pre_shared_key: identity 0
	mov	word [rdi+4],0
	add	rdi,6
@@:
	mov	[rbp+HL_W],rdi
	cmp	dword [rbp+HL_ECH],1		; ECH taken: its confirmation in the random
	jne	@f
	mov	edx,[rbp+HL_SHLEN]
	call	ech_confirm
@@:
	lea	rsi,[r12+5]
	mov	edx,[rbp+HL_SHLEN]
	th_add
	th_snapshot				; H(ClientHello..ServerHello)

	; the handshake secrets; resumed, the early secret is the PSK's
	lea	rsi,[tls13_derived_early]
	cmp	dword [g_h384],0
	je	@f
	lea	rsi,[tls13_derived_early384]
@@:
	test	dword [rbp+HL_GOT],G_RESUME
	jz	@f
	tls_label [rbp+HL_TMP], 32, [rbp+HL_EARLY], lbl_derived, [sha256_empty], 32
	lea	rsi,[rbp+HL_TMP]
@@:
	lea	rdi,[rbp+HL_HS]
	mov	edx,[g_hlen]
	lea	rcx,[rbp+HL_SHARED]
	mov	r8d,32
	cmp	dword [rbp+HL_GROUP],2
	jne	@f
	lea	rcx,[rbp+HL_SH64]		; the hybrid: 64 bytes
	mov	r8d,64
@@:
	call	thx_extract
	thx_tlabel [rbp+HL_CHT], [g_hlen], [rbp+HL_HS], lbl_c_hs, [rbp+HL_TH], [g_hlen]
	thx_tlabel [rbp+HL_SHT], [g_hlen], [rbp+HL_HS], lbl_s_hs, [rbp+HL_TH], [g_hlen]
	thx_tlabel [rbp+HL_TMP], [g_hlen], [rbp+HL_HS], lbl_derived, [g_hs_empty], [g_hlen]
	lea	rdi,[rbp+HL_MS]
	lea	rsi,[rbp+HL_TMP]
	mov	edx,[g_hlen]
	lea	rcx,[tls13_zero48]
	mov	r8d,[g_hlen]
	call	thx_extract
	thx_tlabel [rbp+HL_SKEY], [rbx+TS_KEYLEN], [rbp+HL_SHT], lbl_key
	thx_tlabel [rbp+HL_SIV], 12, [rbp+HL_SHT], lbl_iv
	thx_tlabel [rbx+TS_CHS_KEY], [rbx+TS_KEYLEN], [rbp+HL_CHT], lbl_key
	thx_tlabel [rbx+TS_CHS_IV], 12, [rbp+HL_CHT], lbl_iv
	thx_tlabel [rbp+HL_SFK], [g_hlen], [rbp+HL_SHT], lbl_finished
	thx_tlabel [rbp+HL_CFK], [g_hlen], [rbp+HL_CHT], lbl_finished

	; middlebox compatibility (RFC 8446 D.4): a ChangeCipherSpec after the
	; ServerHello when the client sent a session id
	mov	rdi,[rbp+HL_W]
	cmp	dword [rbp+HL_SIDLEN],0
	je	@f
	test	dword [rbx+TS_FLAGS],TF_HRR or TF_QUIC
	jnz	@f				; it went after the HelloRetryRequest
	mov	dword [rdi],0x00030314
	mov	word [rdi+4],0x0101
	add	rdi,6
	mov	[rbp+HL_W],rdi
@@:

	; The encrypted messages, built at the end of out: r13 = their start,
	; r14 = the cursor.
	mov	r15,[rbp+HL_TL]
	mov	dword [g_oc_n],0		; OCSP: the answer to staple, if one
	test	dword [rbp+HL_GOT],G_OCSP
	jz	@f
	test	dword [rbx+TS_FLAGS],TF_QUIC or TF_GOT_ACME
	jnz	@f
	push	rdi
	mov	rdi,r15
	call	ocsp_staple
	pop	rdi
@@:
	mov	ecx,[r15+TL_CLEN]
	add	ecx,[g_oc_n]
	add	ecx,8
	lea	eax,[rcx+192+300]		; EE (QUIC: + parameters) + Certificate
						; + CV + Finished
	cmp	dword [r15+TL_KEYTYPE],1		; an RSA CertificateVerify carries
	jne	@f				; an nbytes signature, not ~72 for ECDSA
	add	eax,[r15+TL_RSA_NLEN]
@@:
	mov	edx,[rbp+HL_ROOM]
	sub	edx,eax
	and	edx,not 15
	lea	r13,[r12+rdx]
	lea	rdx,[rdi+rax+256]		; the records (at most two) and a ticket's
	cmp	rdx,r13
	ja	.internal
	mov	r14,r13
	; EncryptedExtensions
	test	dword [rbx+TS_FLAGS],TF_QUIC
	jz	.ee_tls
	; QUIC: ALPN h3 (or hq-interop), our transport parameters
	mov	rcx,[rbx+TS_QT]
	mov	edx,[rcx+QT_TPSLEN]
	mov	r9d,[rcx+QT_EARLY]		; early_data (4) when 0-RTT is taken
	shl	r9d,2
	cmp	dword [rcx+QT_HQ],0
	jne	.ee_hq
	lea	r8d,[rdx+r9+9+4+2]		; the message body
	mov	byte [r14],8
	put24	r14+1, r8d			; (takes eax)
	lea	eax,[rdx+r9+9+4]		; extensions: ALPN (9), parameters (4 + n)
	xchg	al,ah				; (big endian)
	mov	[r14+4],ax
	mov	dword [r14+6],0x05001000	; ALPN, 5 bytes, a 3-byte list,
	mov	dword [r14+10],0x68020300	; 'h3'
	mov	byte [r14+14],'3'
	add	r14,15
	jmp	.ee_tp
.ee_hq:
	lea	r8d,[rdx+r9+17+4+2]
	mov	byte [r14],8
	put24	r14+1, r8d
	lea	eax,[rdx+r9+17+4]
	xchg	al,ah
	mov	[r14+4],ax
	mov	dword [r14+6],0x0D001000	; ALPN, 13 bytes, an 11-byte list,
	mov	word [r14+10],0x0B00
	mov	byte [r14+12],10
	mov	rax,'hq-inter'
	mov	[r14+13],rax
	mov	word [r14+21],'op'
	add	r14,23
.ee_tp:
	mov	rcx,[rbx+TS_QT]
	mov	word [r14],0x3900		; quic_transport_parameters
	mov	eax,edx
	xchg	al,ah
	mov	[r14+2],ax
	lea	rdi,[r14+4]
	lea	rsi,[rcx+QT_TPS]
	mov	ecx,edx
	rep	movsb
	test	r9d,r9d
	jz	@f
	mov	dword [rdi],0x00002A00		; early_data, empty: taken
	add	rdi,4
@@:
	mov	r14,rdi
	jmp	.ee_done
.ee_tls:
	test	dword [rbx+TS_FLAGS],TF_GOT_ACME
	jz	.ee_h2
	mov	dword [r14],0x13000008		; 19 bytes:
	mov	dword [r14+4],0x10001100	; 17 of extensions: ALPN,
	mov	dword [r14+8],0x0B000D00	; 13 bytes, an 11-byte list,
	mov	byte [r14+12],10
	mov	rax,'acme-tls'
	mov	[r14+13],rax
	mov	word [r14+21],'/1'
	add	r14,23
	jmp	.ee_done
.ee_h2:
	test	dword [rbx+TS_FLAGS],TF_GOT_PG
	jz	.ee_not_pg
	mov	dword [r14],0x13000008		; 19 bytes: 17 of extensions: ALPN,
	mov	dword [r14+4],0x10001100	; 13 bytes, an 11-byte list,
	mov	dword [r14+8],0x0B000D00
	mov	byte [r14+12],10
	mov	rax,'postgres'
	mov	[r14+13],rax
	mov	word [r14+21],'ql'
	add	r14,23
	jmp	.ee_done
.ee_not_pg:
	test	dword [rbx+TS_FLAGS],TF_GOT_H2
	jz	.ee_h1
	mov	dword [r14],0x0B000008		; 11 bytes:
	mov	dword [r14+4],0x10000900	; 9 of extensions: ALPN,
	mov	dword [r14+8],0x03000500	; 5 bytes, a 3-byte list,
	mov	byte [r14+12],2
	mov	word [r14+13],'h2'
	add	r14,15
	jmp	.ee_done
.ee_h1:
	test	dword [rbx+TS_FLAGS],TF_GOT_H1
	jz	.ee_empty
	mov	dword [r14],0x11000008		; 17 bytes:
	mov	dword [r14+4],0x10000F00	; 15 of extensions: ALPN,
	mov	dword [r14+8],0x09000B00	; 11 bytes, a 9-byte list,
	mov	byte [r14+12],8
	mov	rax,'http/1.1'
	mov	[r14+13],rax
	add	r14,21
	jmp	.ee_done
.ee_empty:
	mov	dword [r14],0x02000008
	mov	word [r14+4],0
	add	r14,6
.ee_done:
	cmp	dword [rbp+HL_ECH],2		; ECH not opened: the keys to try again with
	jne	@f
	call	ech_retry_configs
@@:
	test	dword [rbp+HL_GOT],G_RESUME
	jz	.certificate
	mov	rsi,r13				; resumed: no Certificate, no CertificateVerify
	mov	rdx,r14
	sub	rdx,r13
	th_add
	th_snapshot
	jmp	.finished
.certificate:
	test	dword [rbx+TS_FLAGS],TF_CCA
	jz	.no_request
	; CertificateRequest: empty context, signature_algorithms
	mov	dword [r14],0x0F00000D
	mov	byte [r14+4],0
	mov	word [r14+5],0x0C00
	mov	dword [r14+7],0x08000D00
	mov	dword [r14+11],0x03040600
	mov	dword [r14+15],0x07080408
	add	r14,19
.no_request:
	; Certificate: empty context, the certificate_list as loaded
	mov	[g_ccz_msg],r14
	cmp	dword [g_oc_n],0
	jne	.stapled
.cert_list:
	mov	byte [r14],11
	mov	ecx,[r15+TL_CLEN]
	add	ecx,4
	put24	r14+1, ecx
	mov	byte [r14+4],0
	mov	ecx,[r15+TL_CLEN]
	put24	r14+5, ecx
	lea	rdi,[r14+8]
	mov	esi,[r15+TL_CHAIN]
	lea	rsi,[g_tls_store+rsi]
	rep	movsb
	jmp	.cert_done_list
.stapled:
	; the leaf's entry with a status_request extension: CertificateStatus
	; { ocsp, the OCSPResponse } (RFC 8446 4.4.2.1); the rest as loaded
	mov	esi,[r15+TL_CHAIN]
	lea	rsi,[g_tls_store+rsi]
	movzx	edx,byte [rsi]
	shl	edx,16
	movzx	eax,word [rsi+1]
	xchg	al,ah
	or	edx,eax				; the leaf's length
	lea	eax,[rdx+5]
	cmp	eax,[r15+TL_CLEN]
	ja	.cert_list
	cmp	word [rsi+rdx+3],0		; (its extensions: none, as loaded)
	jne	.cert_list
	mov	r8d,[g_oc_n]
	lea	r9d,[r8+8]			; the extensions' length
	mov	ecx,[r15+TL_CLEN]
	add	ecx,r9d
	mov	byte [r14],11
	lea	eax,[rcx+4]
	put24	r14+1, eax
	mov	byte [r14+4],0
	put24	r14+5, ecx
	lea	rdi,[r14+8]
	lea	ecx,[rdx+3]			; the leaf, its length first
	rep	movsb
	add	rsi,2				; (past its empty extensions)
	mov	eax,r9d
	xchg	al,ah
	mov	[rdi],ax
	mov	word [rdi+2],0x0500		; status_request
	lea	eax,[r8+4]
	xchg	al,ah
	mov	[rdi+4],ax
	mov	byte [rdi+6],1			; ocsp
	put24	rdi+7, r8d
	add	rdi,10
	push	rsi
	lea	rsi,[g_oc_tmp]
	mov	ecx,r8d
	rep	movsb
	pop	rsi
	mov	ecx,[r15+TL_CHAIN]		; the rest of the chain
	add	ecx,[r15+TL_CLEN]
	lea	rax,[g_tls_store]
	add	rcx,rax
	sub	rcx,rsi
	rep	movsb
.cert_done_list:
	mov	dword [g_ccz_alg],2		; brotli offered (or zlib): CompressedCertificate
	test	dword [rbp+HL_GOT],G_CCOMP
	jnz	.compress_it
	mov	dword [g_ccz_alg],1
	test	dword [rbp+HL_GOT],G_CCZLIB
	jz	@f
.compress_it:
	mov	rsi,[g_ccz_msg]
	call	cert_compress			; rdi = the end
@@:
	mov	rsi,r13
	mov	rdx,rdi
	sub	rdx,r13
	mov	r14,rdi
	th_add
	th_snapshot				; H(ClientHello..Certificate)
	; CertificateVerify: ECDSA over 64 spaces | context | 0 | the hash
	lea	rsi,[tls13_cv_prefix]
	lea	rdi,[rbp+HL_CV]
	mov	ecx,TLS13_CV_PREFIX
	rep	movsb
	lea	rsi,[rbp+HL_TH]
	mov	ecx,[g_hlen]
	rep	movsb
	lea	rdi,[rbp+HL_DIG]
	lea	rsi,[rbp+HL_CV]
	mov	edx,TLS13_CV_PREFIX
	add	edx,[g_hlen]
	call	sha256
	cmp	dword [r15+TL_KEYTYPE],1
	je	.cv_rsa
	cmp	dword [r15+TL_KEYTYPE],2
	je	.cv_ed25519
	lea	rdi,[rbp+HL_SIG]
	lea	rsi,[r15+TL_KEY]
	lea	rdx,[rbp+HL_DIG]
	call	p256_sign
	test	eax,eax
	jz	.internal
	lea	rdi,[r14+8]
	lea	rsi,[rbp+HL_SIG]
	call	ecdsa_der
	mov	byte [r14],15
	lea	ecx,[rax+4]
	mov	edx,eax
	put24	r14+1, ecx
	mov	word [r14+4],0x0304		; ecdsa_secp256r1_sha256
	jmp	.cv_len
.cv_ed25519:
	lea	rdi,[r14+8]			; Ed25519 over the content itself
	lea	rsi,[r15+TL_KEY]
	lea	rdx,[r15+TL_PUB]
	lea	rcx,[rbp+HL_CV]
	mov	r8d,TLS13_CV_PREFIX
	add	r8d,[g_hlen]
	call	ed25519_sign
	mov	byte [r14],15
	mov	ecx,64 + 4
	put24	r14+1, ecx
	mov	word [r14+4],0x0708		; ed25519
	mov	edx,64
	jmp	.cv_len
.cv_rsa:
	lea	rax,[r15+TL_CRT]
	mov	[g_rsa_crt],rax
	lea	rdi,[r14+8]			; RSA-PSS signature, written in place
	lea	rsi,[r15+TL_RSA_N]
	mov	edx,[r15+TL_RSA_NLEN]
	lea	rcx,[r15+TL_RSA_D]
	lea	r8,[rbp+HL_DIG]
	call	rsa_pss_sign
	mov	byte [r14],15
	mov	eax,[r15+TL_RSA_NLEN]
	lea	ecx,[rax+4]
	mov	edx,eax
	put24	r14+1, ecx
	mov	word [r14+4],0x0408		; rsa_pss_rsae_sha256
.cv_len:
	rol	dx,8
	mov	[r14+6],dx
	rol	dx,8
	mov	rsi,r14
	add	edx,8
	add	r14,rdx
	th_add
	th_snapshot				; H(ClientHello..CertificateVerify)
.finished:
	mov	eax,[g_hlen]			; Finished, of the hash's length
	shl	eax,24
	or	eax,0x14
	mov	[r14],eax
	lea	rdi,[r14+4]
	lea	rsi,[rbp+HL_SFK]
	mov	edx,[g_hlen]
	lea	rcx,[rbp+HL_TH]
	mov	r8d,[g_hlen]
	call	thx_hmac
	mov	rsi,r14
	mov	edx,[g_hlen]
	add	edx,4
	add	r14,rdx
	th_add
	th_snapshot				; H(ClientHello..server Finished)

	; the application secrets and the client Finished to expect
	thx_tlabel [rbp+HL_TMP], [g_hlen], [rbp+HL_MS], lbl_c_ap, [rbp+HL_TH], [g_hlen]
	thx_tlabel [rbx+TS_RX_KEY], [rbx+TS_KEYLEN], [rbp+HL_TMP], lbl_key
	thx_tlabel [rbx+TS_RX_IV], 12, [rbp+HL_TMP], lbl_iv
	lea	rsi,[rbp+HL_TMP]		; (kept: a KeyUpdate's next keys come from it)
	lea	rdi,[rbx+TS_RXSEC]
	mov	ecx,48
	rep	movsb
	test	dword [rbx+TS_FLAGS],TF_QUIC
	jz	@f
	mov	rdi,[rbx+TS_QT]
	add	rdi,QT_CAP
	lea	rsi,[rbp+HL_TMP]
	mov	ecx,32
	rep	movsb
@@:
	thx_tlabel [rbp+HL_TMP], [g_hlen], [rbp+HL_MS], lbl_s_ap, [rbp+HL_TH], [g_hlen]
	thx_tlabel [rbx+TS_TX_KEY], [rbx+TS_KEYLEN], [rbp+HL_TMP], lbl_key
	thx_tlabel [rbx+TS_TX_IV], 12, [rbp+HL_TMP], lbl_iv
	lea	rsi,[rbp+HL_TMP]
	lea	rdi,[rbx+TS_TXSEC]
	mov	ecx,48
	rep	movsb
	lea	rdi,[rbx+TS_CFIN]
	lea	rsi,[rbp+HL_CFK]
	mov	edx,[g_hlen]
	lea	rcx,[rbp+HL_TH]
	mov	r8d,[g_hlen]
	call	thx_hmac
	xor	eax,eax
	mov	[rbx+TS_RX_SEQ],rax
	mov	[rbx+TS_TX_SEQ],rax
	test	dword [rbx+TS_FLAGS],TF_QUIC
	jz	@f
	mov	rdi,[rbx+TS_QT]			; QUIC: the server application secret now
	lea	rsi,[rbp+HL_TMP]		; (the ticket takes HL_TMP)
	lea	rdi,[rdi+QT_SAP]
	mov	ecx,32
	rep	movsb
@@:
	test	dword [rbx+TS_FLAGS],TF_CCA
	jz	.no_cca
	lea	rsi,[rbp+HL_CFK]
	lea	rdi,[rbx+TS_MCFK]
	mov	ecx,32
	rep	movsb
	lea	rsi,[rbp+HL_SHA]
	lea	rdi,[rbx+TS_MSHA]
	mov	ecx,SHA256_CTX_SIZE
	rep	movsb
	; its ticket comes after the client's flight (clientauth.inc), which the
	; resumption secret covers: what it needs from here
	lea	rsi,[rbp+HL_MS]
	lea	rdi,[rbx+TS_RMS]
	mov	ecx,32
	rep	movsb
	mov	rax,[rbp+HL_TL]
	mov	rax,[rax+TL_PUB+1]
	mov	[rbx+TS_TKCERT],rax
	mov	eax,[rbp+HL_NOW]
	mov	[rbx+TS_TKNOW],eax
	jmp	.no_ticket
.no_cca:
	cmp	qword [g_tks],0
	je	.no_ticket
	cmp	dword [rbx+TS_SUITE],TS13_AES256
	je	.no_ticket			; (SHA-384: not resumed)
	; the ticket: resumption_master_secret over the transcript through the
	; client Finished we expect, the PSK from it, sealed with the key
	mov	dword [rbp+HL_CV],0x20000014
	lea	rsi,[rbx+TS_CFIN]
	lea	rdi,[rbp+HL_CV+4]
	mov	ecx,32
	rep	movsb
	lea	rsi,[rbp+HL_CV]
	mov	edx,36
	th_add
	th_snapshot
	tls_label [rbp+HL_TMP], 32, [rbp+HL_MS], lbl_res_master, [rbp+HL_TH], 32
	lea	rdi,[rbp+HL_TICKET]
	mov	ecx,TK_SIZE
	xor	eax,eax
	rep	stosb
	tls_label [rbp+HL_TICKET+TK_SEALED+TKP_PSK], 32, [rbp+HL_TMP], lbl_resumption
	mov	byte [rbp+HL_TICKET+TK_SEALED+TKP_VERSION],1
	mov	eax,[rbp+HL_NOW]
	mov	[rbp+HL_TICKET+TK_SEALED+TKP_ISSUED],eax
	mov	eax,[rbp+HL_RAND+76]
	mov	[rbp+HL_TICKET+TK_SEALED+TKP_AGE_ADD],eax
	mov	rax,[rbp+HL_TL]
	mov	rax,[rax+TL_PUB+1]
	mov	[rbp+HL_TICKET+TK_SEALED+TKP_CERT],rax
	mov	eax,[rbx+TS_TKCCA]		; (a resumption on client_ca's listener: who
	mov	[rbp+HL_TICKET+TK_SEALED+TKP_CCA],eax	; it was goes on)
	mov	ecx,[rbx+TS_PEERL]
	mov	[rbp+HL_TICKET+TK_SEALED+TKP_PEERL],ecx
	lea	rsi,[rbx+TS_PEER]
	lea	rdi,[rbp+HL_TICKET+TK_SEALED+TKP_PEER]
	rep	movsb
	lea	rsi,[rbx+TS_CFP]
	lea	rdi,[rbp+HL_TICKET+TK_SEALED+TKP_FP]
	mov	ecx,32
	rep	movsb
	lea	rsi,[rbp+HL_RAND+64]
	lea	rdi,[rbp+HL_TICKET+TK_NONCE]
	mov	ecx,12
	rep	movsb
	mov	rdi,[g_tks]			; the current key
	mov	eax,[rdi+TKS_CUR]
	imul	eax,eax,TKS_SLOT
	lea	rdi,[rdi+TKS_SLOTS+rax]
	mov	eax,[rdi+TKS_ID]
	mov	[rbp+HL_TICKET+TK_ID],eax
	add	rdi,TKS_GCM
	lea	rsi,[rbp+HL_TICKET+TK_NONCE]
	lea	rdx,[rbp+HL_TICKET+TK_ID]
	mov	ecx,4
	lea	r8,[rbp+HL_TICKET+TK_SEALED]
	mov	r9d,TK_PT
	call	gcm_seal
	or	dword [rbp+HL_GOT],G_TICKET
.no_ticket:
	test	dword [rbx+TS_FLAGS],TF_QUIC
	jnz	.quic_out

	; Seal them into records: r13 = plaintext left, r14 = its end,
	; r15 = the record being written.
	lea	rdi,[rbp+HL_GCM]
	lea	rsi,[rbp+HL_SKEY]
	mov	edx,[rbx+TS_SUITE]
	call	aead_init
	mov	r15,[rbp+HL_W]
.seal:
	mov	rcx,r14
	sub	rcx,r13
	jz	.sealed
	cmp	rcx,TLS_RECORD_MAX
	jbe	@f
	mov	ecx,TLS_RECORD_MAX
@@:
	mov	[rbp+HL_MLEN],ecx		; reused: this record's plaintext
	lea	edx,[rcx+17]			; + content type + tag
	mov	dword [r15],0x00030317
	rol	dx,8
	mov	[r15+3],dx
	lea	rdi,[r15+5]
	mov	rsi,r13
	rep	movsb
	mov	byte [rdi],22			; inner content type: handshake
	mov	r13,rsi
	lea	rdi,[rbp+HL_NONCE]
	lea	rsi,[rbp+HL_SIV]
	mov	rdx,[rbp+HL_SEQ]
	call	tls_nonce
	lea	rdi,[rbp+HL_GCM]
	lea	rsi,[rbp+HL_NONCE]
	mov	rdx,r15
	mov	ecx,5
	lea	r8,[r15+5]
	mov	r9d,[rbp+HL_MLEN]
	inc	r9d
	call	aead_seal
	mov	eax,[rbp+HL_MLEN]
	lea	r15,[r15+rax+22]
	inc	qword [rbp+HL_SEQ]
	jmp	.seal
.sealed:
	test	dword [rbp+HL_GOT],G_TICKET
	jz	.flight_done
	; NewSessionTicket, under the server's application key (record 0): in the
	; flight, which RFC 8446 4.6.1 allows a server that asks for no client
	; certificate (it computes the client's Finished itself); a client that
	; closes right after its Finished still gets it
	mov	rdi,r15
	mov	dword [rdi],0x00030317
	mov	word [rdi+3],NST_RECLEN		; the message + type + tag
	mov	dword [rdi+5],NST_HDR		; new_session_ticket
	mov	eax,[g_tk_life]			; lifetime: at least this long
	bswap	eax
	mov	[rdi+9],eax
	mov	eax,[rbp+HL_RAND+76]
	mov	[rdi+13],eax			; ticket_age_add
	mov	byte [rdi+17],0			; no ticket_nonce
	mov	word [rdi+18],NST_TKLEN		; the ticket
	lea	rsi,[rbp+HL_TICKET]
	add	rdi,20
	mov	ecx,TK_SIZE
	rep	movsb
	mov	word [rdi],0			; no extensions
	mov	byte [rdi+2],22			; inner content type: handshake
	lea	rdi,[rbp+HL_GCM]
	lea	rsi,[rbx+TS_TX_KEY]
	mov	edx,[rbx+TS_SUITE]
	call	aead_init
	lea	rdi,[rbp+HL_GCM]
	lea	rsi,[rbx+TS_TX_IV]		; sequence 0
	mov	rdx,r15
	mov	ecx,5
	lea	r8,[r15+5]
	mov	r9d,NST_MSG + 1
	call	aead_seal
	add	r15,5 + NST_MSG + 1 + 16
	mov	qword [rbx+TS_TX_SEQ],1		; the application records follow it
.flight_done:
	mov	rdx,r15
	sub	rdx,r12
	mov	eax,TH_SEND
	jmp	.out
.quic_out:
	; QUIC: the secrets, then out = ServerHello | EE .. Finished, and after
	; it (not counted in the flight) a NewSessionTicket
	mov	rdi,[rbx+TS_QT]
	lea	rsi,[rbp+HL_CHT]		; CHT, then SHT (QUIC: 32 bytes each)
	mov	ecx,32
	rep	movsb
	lea	rsi,[rbp+HL_SHT]
	mov	ecx,32
	rep	movsb
	mov	rdi,r12				; the ServerHello without its record header
	lea	rsi,[r12+5]
	mov	ecx,[rbp+HL_SHLEN]
	mov	rax,[rbx+TS_QT]
	mov	[rax+QT_SHLEN],ecx
	rep	movsb
	mov	rsi,r13
	mov	rcx,r14
	sub	rcx,r13
	rep	movsb
	mov	rdx,rdi
	sub	rdx,r12
	mov	rax,[rbx+TS_QT]
	mov	dword [rax+QT_NSTLEN],0
	test	dword [rbp+HL_GOT],G_TICKET
	jz	@f
	mov	dword [rax+QT_NSTLEN],NST_MSG
	mov	dword [rdi],NST_HDR		; new_session_ticket
	test	dword [rbx+TS_FLAGS],TF_0RTT
	jz	.nst_head
	mov	dword [rax+QT_NSTLEN],NST_MSG + 8	; (with early_data: 0-RTT allowed)
	mov	dword [rdi],NST_HDR0		; new_session_ticket
.nst_head:
	mov	eax,[g_tk_life]
	bswap	eax
	mov	[rdi+4],eax
	mov	eax,[rbp+HL_RAND+76]
	mov	[rdi+8],eax			; ticket_age_add
	mov	byte [rdi+12],0			; no ticket_nonce
	mov	word [rdi+13],NST_TKLEN		; the ticket
	lea	rsi,[rbp+HL_TICKET]
	add	rdi,15
	mov	ecx,TK_SIZE
	rep	movsb
	mov	word [rdi],0			; no extensions (no early data)
	test	dword [rbx+TS_FLAGS],TF_0RTT
	jz	@f
	mov	word [rdi],0x0800		; early_data: max_early_data_size
	mov	dword [rdi+2],0x04002A00	; 0xffffffff, as QUIC has it (RFC 9001
	mov	dword [rdi+6],0xFFFFFFFF	; 4.6.1)
@@:
	mov	eax,TH_SEND
	jmp	.out
.missing_ext:
	mov	ecx,109				; missing_extension
	jmp	.alert
.bad_binder:
	mov	ecx,AL_DECRYPT			; a ticket of ours, a binder that is not
	jmp	.alert

.no_share:
	; no key_share at all: missing_extension (RFC 8446 4.2.8, 9.2); a group
	; offered without its share: a HelloRetryRequest, once
	test	eax,G_KSEXT
	jz	.missing_ext
	test	eax,G_GROUP or G_GROUP256
	jz	.handshake			; no group in common
	test	dword [rbx+TS_FLAGS],TF_QUIC
	jnz	.handshake			; (not over QUIC yet)
	test	dword [rbx+TS_FLAGS],TF_HRR
	jnz	.illegal			; asked already, and still no share

	; transcript: message_hash(Hash(ClientHello1)), then the retry request
	lea	rdi,[rbp+HL_TH]
	mov	rsi,r12
	mov	edx,[rbp+HL_MLEN]
	call	thx_oneshot
	lea	rdi,[rbp+HL_SHA]
	call	thx_init
	mov	eax,[g_hlen]			; message_hash, of the hash's length
	shl	eax,24
	or	eax,0xFE
	mov	[rbp+HL_CV],eax
	lea	rsi,[rbp+HL_TH]
	lea	rdi,[rbp+HL_CV+4]
	mov	ecx,[g_hlen]
	rep	movsb
	lea	rsi,[rbp+HL_CV]
	mov	edx,[g_hlen]
	add	edx,4
	th_add
	; the HelloRetryRequest: a ServerHello with the special random
	mov	rdi,r12
	mov	edx,[rbp+HL_SIDLEN]
	add	edx,56
	cmp	dword [rbp+HL_ECH],1
	jne	@f
	add	edx,12				; (ECH's confirmation in it)
@@:
	mov	[rbp+HL_HRRLEN],edx
	mov	byte [rdi],22
	mov	word [rdi+1],0x0303
	mov	[rdi+3],dh
	mov	[rdi+4],dl
	mov	byte [rdi+5],2
	lea	ecx,[rdx-4]
	put24	rdi+6, ecx
	mov	word [rdi+9],0x0303
	add	rdi,11
	lea	rsi,[tls13_hrr_random]
	mov	ecx,32
	rep	movsb
	mov	ecx,[rbp+HL_SIDLEN]
	mov	[rdi],cl
	inc	rdi
	lea	rsi,[rbp+HL_SID]
	rep	movsb
	mov	dword [rdi],0x00000113		; the suite, null compression, ...
	mov	eax,[rbx+TS_SUITE]
	mov	al,[ts13_codes+rax]
	mov	[rdi+1],al			; (13 01, 13 03 or 13 02)
	mov	byte [rdi+4],12			; ... 12 bytes of extensions
	mov	dword [rdi+5],0x02002B00	; supported_versions: TLS 1.3
	mov	word [rdi+9],0x0403
	mov	dword [rdi+11],0x02003300	; key_share: a group, please
	mov	word [rdi+15],0x1D00		; x25519 by default
	test	dword [rbp+HL_GOT],G_GROUP
	jnz	@f
	mov	word [rdi+15],0x1700		; only secp256r1 offered
@@:
	add	rdi,17
	call	ech_hrr				; (ech.inc: ECH's part of it, its context kept)
	push	rdi
	lea	rsi,[r12+5]
	mov	edx,[rbp+HL_HRRLEN]
	th_add
	pop	rdi
	cmp	dword [rbp+HL_SIDLEN],0
	je	@f
	mov	dword [rdi],0x00030314		; middlebox compatibility: its CCS
	mov	word [rdi+4],0x0101
	add	rdi,6
@@:
	push	rdi
	lea	rsi,[rbp+HL_SHA]
	lea	rdi,[rbx+TS_HRR_SHA]
	mov	ecx,SHA512_CTX_SIZE
	rep	movsb
	pop	rdi
	or	dword [rbx+TS_FLAGS],TF_HRR
	test	dword [rbp+HL_GOT],G_EARLY	; its 0-RTT records come before the
	jz	@f				; second hello: skipped
	or	dword [rbx+TS_FLAGS],TF_HRRED
	mov	dword [rbx+TS_EDREM],0
	mov	dword [rbx+TS_EDTOT],0
@@:
	mov	rdx,rdi
	sub	rdx,r12
	mov	eax,TH_RETRY
	jmp	.out
.more:
	xor	edx,edx
	mov	eax,TH_MORE
	jmp	.out
.not_handshake:
	cmp	byte [rsi],23			; the 0-RTT data sent with the first hello,
	jne	.nh_alert			; before the retry: skipped (RFC 8446 4.2.10)
	test	dword [rbx+TS_FLAGS],TF_HRRED
	jz	.unexpected
	test	r14d,r14d			; (not inside the second hello)
	jnz	.unexpected
	sub	rax,5
	cmp	rax,rcx
	jb	.more
	lea	rsi,[rsi+rcx+5]
	jmp	.record
.nh_alert:
	cmp	byte [rsi],21			; the client's alert: just close
	jne	.unexpected
	xor	edx,edx
	mov	eax,TH_FAIL
	jmp	.out
.unexpected:
	mov	ecx,AL_UNEXPECTED
	jmp	.alert
.overflow:
	mov	ecx,AL_OVERFLOW
	jmp	.alert
.handshake:
	mov	ecx,AL_HANDSHAKE
	jmp	.alert
.illegal:
	mov	ecx,AL_ILLEGAL
	jmp	.alert
.proto:
	mov	ecx,70				; protocol_version
	jmp	.alert
.decrypt_error:
	mov	ecx,51				; decrypt_error
	jmp	.alert
.decode:
	mov	ecx,AL_DECODE
	jmp	.alert
.version:
	cmp	dword [rbp+HL_ECH],1
	je	.illegal			; (an inner hello is TLS 1.3)
	cmp	byte [r12+4],3			; (a major version past 3: TLS 1.2 is ours)
	ja	@f
	cmp	byte [r12+5],3			; no TLS 1.3, and below TLS 1.2: no version
	jb	.proto				; in common (protocol_version)
@@:
	mov	eax,[rbp+HL_GOT]		; supported_versions without 1.2 either
	and	eax,G_SVEXT or G_SV12		; (RFC 8446 4.2.1)
	cmp	eax,G_SVEXT
	je	.proto
	mov	eax,TH_TLS12			; no TLS 1.3 offered: let the caller try 1.2
	xor	edx,edx
	jmp	.out
.no_alpn:
	mov	ecx,AL_NO_ALPN
	jmp	.alert
.internal:
	mov	ecx,AL_INTERNAL
.alert:
	mov	rdi,[rbp+HL_OUT]
	mov	dword [rdi],0x00030315		; alert record, 2 bytes: fatal, ecx
	mov	word [rdi+4],0x0202
	mov	[rdi+6],cl
	mov	edx,7
	mov	eax,TH_FAIL
.out:
	push	rax
	push	rdx
	mov	rdi,rbp				; wipe the frame
	mov	ecx,HL_SIZE
	call	secure_zero
	pop	rdx
	pop	rax
	add	rsp,HL_SIZE
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret


; ------------------------------------------------------------- finished

ED_SKIP_MAX	:= 65536			; early data skipped, at most
FN_GCM		:= 0
FN_NONCE	:= AEAD_SIZE
FN_CCS		:= AEAD_SIZE + 16			; d: compatibility CCSs seen in this look
FN_SKIP		:= AEAD_SIZE + 20			; d: early data bytes skipped in it
FN_SEQ		:= AEAD_SIZE + 40			; d: records opened (the next one's sequence)
FN_ACCN		:= AEAD_SIZE + 44			; d: bytes of the Finished so far (all said)
FN_ACC		:= AEAD_SIZE + 48			; 64: the Finished, across records
FN_SIZE		:= AEAD_SIZE + 120		; rsp 16-aligned at calls

tls_finished:
	test	dword [rdi+TS_FLAGS],TF_CCA
	jnz	tls_client_flight
	call	thx_of_ts			; (the hash of its suite)
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	sub	rsp,FN_SIZE
	mov	dword [rsp+FN_CCS],0
	mov	dword [rsp+FN_SKIP],0
	mov	dword [rsp+FN_SEQ],0
	mov	dword [rsp+FN_ACCN],0
	mov	rbx,rdi
	mov	r12,rsi
	lea	r13,[rsi+rcx]
	mov	r14,rsi
	; a Finished begun in records opened (in place) by an earlier look: on from
	; there, with what they held
	mov	eax,[rbx+TS_FNOFF]
	test	eax,eax
	jz	.record
	add	r14,rax
	mov	eax,[rbx+TS_FNSEQ]
	mov	[rsp+FN_SEQ],eax
	mov	eax,[rbx+TS_FNACCN]
	mov	[rsp+FN_ACCN],eax
	mov	eax,[rbx+TS_FNCCS]
	mov	[rsp+FN_CCS],eax
	mov	eax,[rbx+TS_FNSKIP]
	mov	[rsp+FN_SKIP],eax
	lea	rsi,[rbx+TS_FNACC]
	lea	rdi,[rsp+FN_ACC]
	mov	ecx,64
	rep	movsb
.record:
	mov	rax,r13
	sub	rax,r14
	cmp	rax,5
	jb	.more
	movzx	ecx,word [r14+3]
	rol	cx,8
	cmp	ecx,TLS_RECORD_MAX + 256
	ja	.f_overflow
	lea	r15,[r14+5+rcx]			; the record's end
	cmp	r15,r13
	ja	.more
	cmp	byte [r14],20			; ChangeCipherSpec, compatibility mode
	je	.ccs
	cmp	byte [r14],23			; application_data: an encrypted record
	je	@f
	cmp	byte [r14],21			; a plaintext alert: the client's end,
	je	.f_quiet			; not answered
	jmp	.f_unexpected
@@:
	cmp	ecx,17
	jb	.f_mac
	lea	rdi,[rsp+FN_GCM]
	lea	rsi,[rbx+TS_CHS_KEY]
	mov	edx,[rbx+TS_SUITE]
	call	aead_init
	mov	rax,[rbx+TS_CHS_IV]		; the nonce: the IV and its sequence
	mov	[rsp+FN_NONCE],rax
	mov	eax,[rbx+TS_CHS_IV+8]
	mov	[rsp+FN_NONCE+8],eax
	mov	eax,[rsp+FN_SEQ]
	bswap	eax
	xor	[rsp+FN_NONCE+8],eax
	lea	rdi,[rsp+FN_GCM]
	lea	rsi,[rsp+FN_NONCE]
	mov	rdx,r14
	mov	ecx,5
	lea	r8,[r14+5]
	lea	r9,[r15-16]
	sub	r9,r8
	call	aead_open
	test	eax,eax
	jnz	.opened
	; not under the handshake key: the 0-RTT data of a client whose early data
	; was not taken is skipped, up to a bound (RFC 8446 4.2.10), until one
	; opens (its second flight has begun); else forged
	cmp	dword [rsp+FN_SEQ],0
	jne	.f_mac
	test	dword [rbx+TS_FLAGS],TF_EDSKIP
	jz	.f_mac
	mov	rax,r15
	sub	rax,r14
	add	[rsp+FN_SKIP],eax
	cmp	dword [rsp+FN_SKIP],ED_SKIP_MAX
	ja	.f_mac
	mov	r14,r15
	jmp	.record
.opened:
	inc	dword [rsp+FN_SEQ]
	lea	rax,[r15-16]			; TLSInnerPlaintext: 2^14 + 1 at most (5.4)
	sub	rax,r14
	sub	rax,5
	cmp	rax,TLS_RECORD_MAX + 1
	ja	.f_overflow
	; the inner plaintext: content, its type, zero padding
	lea	rdi,[r15-17]
	lea	rsi,[r14+5]
.unpad:
	cmp	rdi,rsi
	jb	.f_unexpected			; all zeros: no content type
	cmp	byte [rdi],0
	jne	@f
	dec	rdi
	jmp	.unpad
@@:
	cmp	byte [rdi],22			; handshake
	je	@f
	cmp	byte [rdi],21			; an alert from the client: not answered,
	jne	.f_unexpected			; unless it is not one (empty, or longer);
	sub	rdi,rsi				; application data before it, ...
	cmp	rdi,2
	je	.f_quiet
	jmp	.f_unexpected
@@:
	; the Finished, whole in this record or in pieces across several (5.1)
	sub	rdi,rsi
	jz	.f_decode			; (an empty fragment: none of a message)
	mov	r8,rdi
	mov	ecx,[rsp+FN_ACCN]
	add	[rsp+FN_ACCN],r8d
	cmp	dword [rsp+FN_ACCN],TLS_RECORD_MAX * 4
	ja	.f_unexpected
	mov	eax,64				; (what the buffer holds of it)
	sub	eax,ecx
	jbe	@f
	cmp	r8d,eax
	cmova	r8d,eax
	lea	rdi,[rsp+FN_ACC+rcx]
	mov	ecx,r8d
	rep	movsb
@@:
	cmp	dword [rsp+FN_ACCN],4
	jb	.next
	lea	rsi,[rsp+FN_ACC]
	cmp	byte [rsi],0			; (zeros before it: not a message)
	je	.f_decode
	cmp	byte [rsi],0x14			; another message than Finished
	jne	.f_unexpected
	mov	eax,[g_hlen]
	shl	eax,24
	or	eax,0x14
	cmp	[rsi],eax			; its length the hash's (else decode_error)
	jne	.f_decode
	mov	eax,[g_hlen]
	add	eax,4
	cmp	[rsp+FN_ACCN],eax		; Finished, and nothing else
	ja	.f_unexpected			; (more after it: a KeyUpdate, ...)
	jb	.next				; (the rest in the next record)
	lea	rdi,[rsi+4]
	lea	rsi,[rbx+TS_CFIN]
	mov	edx,[g_hlen]
	call	ct_equal
	test	eax,eax
	jz	.f_decrypt
	mov	rdx,r15
	sub	rdx,r12
	mov	eax,TH_DONE
	jmp	.out
.next:
	mov	rax,r15				; (kept: this record is plaintext now)
	sub	rax,r12
	mov	[rbx+TS_FNOFF],eax
	mov	eax,[rsp+FN_SEQ]
	mov	[rbx+TS_FNSEQ],eax
	mov	eax,[rsp+FN_ACCN]
	mov	[rbx+TS_FNACCN],eax
	mov	eax,[rsp+FN_CCS]
	mov	[rbx+TS_FNCCS],eax
	mov	eax,[rsp+FN_SKIP]
	mov	[rbx+TS_FNSKIP],eax
	lea	rsi,[rsp+FN_ACC]
	lea	rdi,[rbx+TS_FNACC]
	mov	ecx,64
	rep	movsb
	mov	r14,r15
	jmp	.record
.ccs:
	cmp	ecx,1
	jne	.f_unexpected
	cmp	byte [r14+5],1
	jne	.f_unexpected
	inc	dword [rsp+FN_CCS]		; one, dropped; a second is
	cmp	dword [rsp+FN_CCS],1		; unexpected_message (RFC 8446 5)
	ja	.f_unexpected
	mov	r14,r15
	jmp	.record
.more:
	xor	edx,edx
	mov	eax,TH_MORE
	jmp	.keep
.f_overflow:
	mov	edx,22				; record_overflow
	jmp	.failed
.f_mac:
	mov	edx,20				; bad_record_mac
	jmp	.failed
.f_unexpected:
	mov	edx,10				; unexpected_message
	jmp	.failed
.f_decode:
	mov	edx,50				; decode_error
	jmp	.failed
.f_decrypt:
	mov	edx,51				; decrypt_error: not the Finished expected
	jmp	.failed
.f_quiet:
.fail:
	xor	edx,edx				; (no alert back)
.failed:
	mov	eax,TH_FAIL
.out:
	; the handshake keys are done with, either way
	push	rax
	push	rdx
	lea	rdi,[rbx+TS_CHS_KEY]
	mov	ecx,TS_RX_KEY - TS_CHS_KEY
	call	secure_zero
	pop	rdx
	pop	rax
.keep:
	push	rax
	push	rdx
	lea	rdi,[rsp+16+FN_GCM]
	mov	ecx,AEAD_SIZE
	call	secure_zero
	pop	rdx
	pop	rax
	add	rsp,FN_SIZE
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; rdi = ts, rsi = in, ecx = its length: the client Finished, a message
; from Handshake CRYPTO frames (QUIC). eax = TH_MORE, TH_DONE (edx = 36),
; or TH_FAIL.
quic_tls_finished:
	test	dword [rdi+TS_FLAGS],TF_CCA
	jnz	quic_client_flight		; Certificate, CertificateVerify first (clientauth.inc)
	test	ecx,ecx
	jz	.more
	cmp	byte [rsi],0x14			; another message than Finished (an
	jne	.unexpected			; EndOfEarlyData: none over QUIC)
	cmp	ecx,4
	jb	.more
	cmp	dword [rsi],0x20000014
	jne	.decode
	cmp	ecx,36
	jb	.more
	jne	.unexpected			; more after it (a KeyUpdate: never in QUIC)
	push	rdi
	lea	rdi,[rsi+4]
	lea	rsi,[rdi+TS_CFIN]
	mov	rsi,[rsp]
	add	rsi,TS_CFIN
	mov	edx,32
	call	ct_equal
	pop	rdi
	test	eax,eax
	jz	.fail
	mov	edx,36
	mov	eax,TH_DONE
	ret
.more:
	xor	edx,edx
	mov	eax,TH_MORE
	ret
.unexpected:
	mov	edx,10				; TH_FAIL, edx = the alert: unexpected_message,
	mov	eax,TH_FAIL
	ret
.decode:
	mov	edx,50				; decode_error,
	mov	eax,TH_FAIL
	ret
.fail:
	mov	edx,51				; decrypt_error (its MAC is not ours)
	mov	eax,TH_FAIL
	ret

; ------------------------------------------------- user-space records
; When the kernel's TLS is not there: records sealed and opened here.

; rdi = ts: the application keys expanded for tls_seal and tls_open.
tls_records:
	push	rbx
	mov	rbx,rdi
	lea	rdi,[rbx+TS_RX_GCM]
	lea	rsi,[rbx+TS_RX_KEY]
	mov	edx,[rbx+TS_SUITE]
	call	aead_init
	lea	rdi,[rbx+TS_TX_GCM]
	lea	rsi,[rbx+TS_TX_KEY]
	mov	edx,[rbx+TS_SUITE]
	call	aead_init
	pop	rbx
	ret

; rdi = ts, rsi = record (5 bytes for the header, then the plaintext),
; edx = plaintext length (<= TLS_RECORD_MAX), ecx = content type: the
; record sealed in place, eax = its length (plaintext + 22).
tls_seal:
	test	dword [rdi+TS_FLAGS],TF_T12
	jnz	utls12_seal
	push	rbx
	push	r12
	push	r13
	sub	rsp,16
	mov	rbx,rdi
	mov	r12,rsi
	mov	r13d,edx
	mov	[rsi+5+rdx],cl
	lea	eax,[rdx+17]
	mov	dword [rsi],0x00030317
	mov	[rsi+3],ah
	mov	[rsi+4],al
	mov	rdi,rsp
	lea	rsi,[rbx+TS_TX_IV]
	mov	rdx,[rbx+TS_TX_SEQ]
	call	tls_nonce
	inc	qword [rbx+TS_TX_SEQ]
	lea	rdi,[rbx+TS_TX_GCM]
	mov	rsi,rsp
	mov	rdx,r12
	mov	ecx,5
	lea	r8,[r12+5]
	lea	r9d,[r13+1]
	call	aead_seal
	lea	eax,[r13+22]
	add	rsp,16
	pop	r13
	pop	r12
	pop	rbx
	ret

; tls_seal with the plaintext elsewhere: rdi = ts, rsi = the record (5 bytes
; for the header, then room for the plaintext + 17), r8 = the plaintext, edx
; its length, ecx = content type. AES-GCM seals it from where it is, but its
; last len mod 128 bytes, copied with the type after them; else it is copied
; whole first. Nothing is written where the plaintext is. eax = the record's
; length.
;
; With g_txh_len set (fm_head_body, for this one record): the plaintext is a
; head (g_txh_ptr, g_txh_len bytes) and then what r8 holds from that offset
; on (r8 below it is not read). The head and the bytes up to the next 128
; after it go in place; the rest is sealed from r8 as above.
bss
	align 8
	g_txh_ptr	dq ?		; a head before the bytes
	g_txh_len	dd ?		; its length (0: none), for one record
end bss
tls_seal_from:
	mov	eax,[g_txh_len]
	test	eax,eax
	jnz	.head
.from:
	test	dword [rdi+TS_FLAGS],TF_T12
	jnz	.copy
	cmp	dword [rdi+TS_TX_GCM+AEAD_TYPE],AEAD_CHACHA
	je	.copy
	push	rbx
	push	r12
	push	r13
	push	r14
	sub	rsp,24
	mov	rbx,rdi
	mov	r12,rsi
	mov	r13d,edx
	mov	r14,r8
	; the tail and the type, in the record
	mov	eax,edx
	and	eax,127
	mov	[rsp+16],eax
	mov	byte [r12+5+rdx],cl
	push	rcx
	mov	ecx,eax
	mov	esi,edx
	sub	esi,eax				; where the tail starts
	lea	rdi,[r12+5+rsi]
	add	rsi,r14
	call	copy_rep
	pop	rcx
	lea	eax,[r13+17]
	mov	dword [r12],0x00030317
	xchg	al,ah				; (big-endian length)
	mov	[r12+3],ax
	mov	rdi,rsp
	lea	rsi,[rbx+TS_TX_IV]
	mov	rdx,[rbx+TS_TX_SEQ]
	call	tls_nonce
	inc	qword [rbx+TS_TX_SEQ]
	lea	rax,[r12+5]
	mov	rcx,r14
	sub	rcx,rax
	mov	[g_gcm_sd],rcx			; plaintext - ciphertext
	mov	ecx,r13d
	sub	ecx,[rsp+16]
	add	rax,rcx
	mov	[g_gcm_lim],rax			; up to the tail
	lea	rdi,[rbx+TS_TX_GCM]
	mov	rsi,rsp
	mov	rdx,r12
	mov	ecx,5
	lea	r8,[r12+5]
	lea	r9d,[r13+1]
	call	aead_seal
	mov	qword [g_gcm_sd],0
	mov	qword [g_gcm_from],0
	lea	eax,[r13+22]
	add	rsp,24
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret
.copy:
	push	rdi
	push	rsi
	push	rdx
	push	rcx
	lea	rdi,[rsi+5]
	mov	rsi,r8
	mov	ecx,edx
	call	copy_rep
	pop	rcx
	pop	rdx
	pop	rsi
	pop	rdi
	jmp	tls_seal
.head:
	mov	dword [g_txh_len],0
	push	rdi
	push	rsi
	push	rdx
	push	rcx
	push	r8
	lea	rdi,[rsi+5]			; the head, in place
	mov	rsi,[g_txh_ptr]
	mov	ecx,eax
	call	copy_rep
	mov	rcx,[rsp+32]			; (TLS 1.2, ChaCha20: as .copy)
	test	dword [rcx+TS_FLAGS],TF_T12
	jnz	.head_all
	cmp	dword [rcx+TS_TX_GCM+AEAD_TYPE],AEAD_CHACHA
	je	.head_all
	mov	rcx,[rsp+16]			; (the length)
	mov	r9d,ecx
	and	r9d,-128			; where the tail starts
	lea	r10d,[rax+127]
	and	r10d,-128			; the first 128 after the head
	cmp	r10d,r9d
	jae	.head_all			; (none whole between: all in place)
	mov	ecx,r10d			; the bytes up to it, in place
	sub	ecx,eax
	lea	rsi,[r8+rax]
	call	copy_rep
	mov	rax,[rsp+24]			; then from r8
	lea	rax,[rax+5+r10]
	mov	[g_gcm_from],rax
	pop	r8
	pop	rcx
	pop	rdx
	pop	rsi
	pop	rdi
	jmp	.from
.head_all:
	mov	ecx,[rsp+16]			; the rest, in place, and sealed there
	sub	ecx,eax
	lea	rsi,[r8+rax]
	call	copy_rep
	pop	r8
	pop	rcx
	pop	rdx
	pop	rsi
	pop	rdi
	jmp	tls_seal

; rdi = ts: the next generation of the client's application keys (RFC 8446
; 7.2: secret_N+1 = HKDF-Expand-Label(secret_N, "traffic upd", "", Hash.length)),
; for records opened here; their sequence starts again. Keeps rbx, rbp, r12-r15.
ku_rx:
	push	rbx
	mov	rbx,rdi
	sub	rsp,64
	call	thx_of_ts
	thx_tlabel [rsp], [g_hlen], [rbx+TS_RXSEC], lbl_tupd
	mov	rsi,rsp
	lea	rdi,[rbx+TS_RXSEC]
	mov	ecx,48
	rep	movsb
	thx_tlabel [rbx+TS_RX_KEY], [rbx+TS_KEYLEN], [rbx+TS_RXSEC], lbl_key
	thx_tlabel [rbx+TS_RX_IV], 12, [rbx+TS_RXSEC], lbl_iv
	lea	rdi,[rbx+TS_RX_GCM]
	lea	rsi,[rbx+TS_RX_KEY]
	mov	edx,[rbx+TS_SUITE]
	call	aead_init
	mov	qword [rbx+TS_RX_SEQ],0
	mov	rdi,rsp
	mov	ecx,64
	call	secure_zero
	add	rsp,64
	pop	rbx
	ret

; rdi = ts: ours, the same way (after our KeyUpdate went under the old ones).
ku_tx:
	push	rbx
	mov	rbx,rdi
	sub	rsp,64
	call	thx_of_ts
	thx_tlabel [rsp], [g_hlen], [rbx+TS_TXSEC], lbl_tupd
	mov	rsi,rsp
	lea	rdi,[rbx+TS_TXSEC]
	mov	ecx,48
	rep	movsb
	thx_tlabel [rbx+TS_TX_KEY], [rbx+TS_KEYLEN], [rbx+TS_TXSEC], lbl_key
	thx_tlabel [rbx+TS_TX_IV], 12, [rbx+TS_TXSEC], lbl_iv
	lea	rdi,[rbx+TS_TX_GCM]
	lea	rsi,[rbx+TS_TX_KEY]
	mov	edx,[rbx+TS_SUITE]
	call	aead_init
	mov	qword [rbx+TS_TX_SEQ],0
	mov	rdi,rsp
	mov	ecx,64
	call	secure_zero
	add	rsp,64
	pop	rbx
	ret

; rdi = ts, rsi = received bytes, edx = their length: the first record
; opened in place. eax = TH_MORE (incomplete), TH_FAIL (forged, or not a
; record: edx = the alert it calls for), or TH_DONE with rsi = its plaintext,
; ecx = the plaintext length, r8d = the content type, edx = the bytes it took.
tls_open:
	test	dword [rdi+TS_FLAGS],TF_T12
	jnz	utls12_open
	push	rbx
	push	r12
	push	r13
	sub	rsp,16
	mov	rbx,rdi
	mov	r12,rsi
	cmp	edx,5
	jb	.more
	cmp	byte [rsi],23
	jne	.f_unexpected
	movzx	ecx,word [rsi+3]
	rol	cx,8
	cmp	ecx,TLS_RECORD_MAX + 256
	ja	.f_overflow
	cmp	ecx,17
	jb	.f_mac
	lea	r13d,[rcx+5]			; the record's length
	cmp	edx,r13d
	jb	.more
	mov	rdi,rsp
	lea	rsi,[rbx+TS_RX_IV]
	mov	rdx,[rbx+TS_RX_SEQ]
	call	tls_nonce
	lea	rdi,[rbx+TS_RX_GCM]
	mov	rsi,rsp
	mov	rdx,r12
	mov	ecx,5
	lea	r8,[r12+5]
	lea	r9d,[r13-21]
	call	aead_open
	test	eax,eax
	jz	.f_mac
	inc	qword [rbx+TS_RX_SEQ]
	lea	eax,[r13-21]			; TLSInnerPlaintext: 2^14 + 1 at most (5.4)
	cmp	eax,TLS_RECORD_MAX + 1
	ja	.f_overflow
	lea	rsi,[r12+5]
	lea	rdi,[r12+r13-17]
.unpad:
	cmp	rdi,rsi
	jb	.f_unexpected			; (all zeros: no content type)
	movzx	r8d,byte [rdi]
	test	r8d,r8d
	jnz	@f
	dec	rdi
	jmp	.unpad
@@:
	mov	rcx,rdi
	sub	rcx,rsi
	cmp	ecx,TLS_RECORD_MAX		; (its plaintext past 2^14)
	ja	.f_overflow
	mov	edx,r13d
	mov	eax,TH_DONE
	jmp	.out
.more:
	mov	eax,TH_MORE
	jmp	.out
.f_unexpected:
	mov	edx,10				; TH_FAIL, edx = the alert: unexpected_message,
	jmp	.fail
.f_overflow:
	mov	edx,22				; record_overflow,
	jmp	.fail
.f_mac:
	mov	edx,20				; bad_record_mac
.fail:
	mov	eax,TH_FAIL
.out:
	add	rsp,16
	pop	r13
	pop	r12
	pop	rbx
	ret

; eax = seconds on CLOCK_MONOTONIC: ticket ages.
tls_now_s:
	sub	rsp,24
	mov	edi,CLOCK_MONOTONIC
	mov	rsi,rsp
	mov	eax,SYS_clock_gettime
	syscall
	mov	eax,[rsp]
	add	rsp,24
	ret

; The ticket keys, once (in the supervisor, before the workers fork, so
; they all share the page; kept across reloads). Without them no ticket is
; issued or taken.
tls_tickets_init:
	cmp	qword [g_tks],0
	jne	.done
	mov	dword [g_tk_period],TICKET_ROTATE
	lea	rdi,[env_okena_ticket_rotate]
	mov	esi,env_okena_ticket_rotate.len
	call	getenv
	test	rax,rax
	jz	.mapped_period
	xor	ecx,ecx				; seconds, for tests
.digit:
	movzx	edx,byte [rax]
	sub	edx,'0'
	cmp	edx,9
	ja	.digits
	imul	ecx,ecx,10
	add	ecx,edx
	inc	rax
	jmp	.digit
.digits:
	test	ecx,ecx
	jz	.mapped_period
	mov	[g_tk_period],ecx
.mapped_period:
	xor	edi,edi
	mov	esi,4096
	mov	edx,PROT_READ or PROT_WRITE
	mov	r10d,MAP_SHARED or MAP_ANONYMOUS or MAP_NORESERVE
	mov	r8,-1
	xor	r9d,r9d
	mov	eax,SYS_mmap
	syscall
	cmp	rax,-4096
	ja	.done				; no page: no tickets
	mov	[g_tks],rax
	mov	eax,[g_tk_period]
	mov	[g_tk_life],eax
	xor	edi,edi
	call	tls_ticket_fill
	call	tls_now_s
	add	eax,[g_tk_period]
	mov	[g_tk_next],eax
.done:
	ret

; Supervisor, once a second: a new key when the period is over.
tls_tickets_tick:
	cmp	qword [g_tks],0
	je	.done
	cmp	dword [g_tk_fixed],0
	jne	.done				; the file's keys: rotated by whoever writes it
	call	tls_now_s
	cmp	eax,[g_tk_next]
	jb	.done
	add	eax,[g_tk_period]
	mov	[g_tk_next],eax
	mov	rax,[g_tks]
	mov	edi,[rax+TKS_CUR]
	inc	edi
	cmp	edi,3
	jb	@f
	xor	edi,edi
@@:
	push	rdi
	call	tls_ticket_fill
	pop	rdi
	mov	rax,[g_tks]
	mov	[rax+TKS_CUR],edi		; after the slot is whole (x86 keeps the order)
.done:
	ret

; edi = slot: a new key in it (its id last, so a half-written slot never
; matches a ticket).
tls_ticket_fill:
	push	rbx
	sub	rsp,32
	push	rdi
	lea	rdi,[rsp+8]
	mov	esi,20
	xor	edx,edx
	mov	eax,SYS_getrandom
	syscall
	pop	rdi
	cmp	rax,20
	jne	.empty				; left empty: its tickets just do not resume
	mov	rsi,rsp
	call	tls_ticket_set
	jmp	.out
.empty:
	imul	eax,edi,TKS_SLOT
	mov	rbx,[g_tks]
	mov	dword [rbx+TKS_SLOTS+rax+TKS_ID],0
.out:
	mov	rdi,rsp
	mov	ecx,32
	call	secure_zero
	add	rsp,32
	pop	rbx
	ret

; edi = slot, rsi = key (16) then id (4): the slot holds that key; its id
; is written last (0 means empty, so 1 is or-ed in).
tls_ticket_set:
	push	rbx
	push	r12
	sub	rsp,8
	imul	eax,edi,TKS_SLOT
	mov	rbx,[g_tks]
	lea	rbx,[rbx+TKS_SLOTS+rax]
	mov	r12,rsi
	mov	dword [rbx+TKS_ID],0
	lea	rdi,[rbx+TKS_GCM]
	call	gcm_init
	mov	eax,[r12+16]
	or	eax,1
	mov	[rbx+TKS_ID],eax
	add	rsp,8
	pop	r12
	pop	rbx
	ret

; eax = a ticket's key id: rdi = the current or previous key's context
; with that id, or CF.
tls_ticket_key:
	mov	rdi,[g_tks]
	mov	ecx,[rdi+TKS_CUR]
	mov	edx,2				; the current, then the one before
.slot:
	imul	r8d,ecx,TKS_SLOT
	lea	r8,[rdi+TKS_SLOTS+r8]
	cmp	dword [r8+TKS_ID],0
	je	.next
	cmp	[r8+TKS_ID],eax
	je	.found
.next:
	add	ecx,2				; (slot + 2) mod 3 = the previous
	cmp	ecx,3
	jb	@f
	sub	ecx,3
@@:
	dec	edx
	jnz	.slot
	stc
	ret
.found:
	lea	rdi,[r8+TKS_GCM]
	clc
	ret

cstring env_okena_ticket_rotate, 'OKENA_TICKET_ROTATE='

; ------------------------------------------------------- passthrough
;
; rdi = what the client sent, esi = its length, rdx = scratch (CH_MAX):
; the server_name of its ClientHello, without taking part in the
; handshake. eax = TH_MORE (incomplete), TH_FAIL (not a TLS ClientHello),
; or TH_DONE with rsi = the name (in scratch) and ecx = its length (0 when
; it sent none).
tls_sni_peek:
	xor	r8d,r8d				; server_name
	call	tls_ext_peek
	cmp	eax,TH_DONE
	jne	.out
	test	rsi,rsi
	jz	.none
	cmp	ecx,5
	jb	.fail
	cmp	byte [rsi+2],0			; host_name
	jne	.none
	lea	rdx,[rsi+rcx]
	movzx	ecx,word [rsi+3]
	rol	cx,8
	lea	rax,[rsi+5+rcx]
	cmp	rax,rdx
	ja	.fail
	add	rsi,5
	mov	eax,TH_DONE
	ret
.none:
	xor	ecx,ecx
	mov	eax,TH_DONE
	ret
.fail:
	mov	eax,TH_FAIL
.out:
	ret

; rdi = what the client sent, esi = its length, rdx = scratch (CH_MAX),
; r8d = an extension type: find it in the ClientHello without taking part
; in the handshake. eax = TH_MORE (incomplete), TH_FAIL (not a TLS
; ClientHello), or TH_DONE with rsi = the extension's data (in scratch)
; and ecx = its length, or rsi = 0 when the client did not send it.
tls_ext_peek:
	push	rbx
	push	r12
	push	r13
	mov	r12,rdx				; the message, gathered
	lea	r13,[rdi+rsi]			; the end of input
	mov	rsi,rdi
	mov	rdi,rdx
	xor	ebx,ebx				; bytes gathered
.record:
	mov	rax,r13
	sub	rax,rsi
	cmp	rax,5
	jb	.more
	cmp	byte [rsi],22
	jne	.fail
	movzx	ecx,word [rsi+3]
	rol	cx,8
	test	ecx,ecx
	jz	.fail
	cmp	ecx,TLS_RECORD_MAX
	ja	.fail
	sub	rax,5
	cmp	rax,rcx
	jb	.more
	lea	eax,[rbx+rcx]
	cmp	eax,CH_MAX
	ja	.fail
	add	rsi,5
	mov	ebx,eax
	rep	movsb
	cmp	ebx,4
	jb	.record
	cmp	byte [r12],1			; client_hello
	jne	.fail
	mov	eax,[r12]
	bswap	eax
	and	eax,0xFFFFFF
	add	eax,4
	cmp	eax,CH_MAX
	ja	.fail
	cmp	ebx,eax
	jb	.record
	; parse just far enough: r13 = the message's end
	lea	r13,[r12+rax]
	lea	rsi,[r12+4+34]
	cmp	rsi,r13
	jae	.fail
	movzx	eax,byte [rsi]			; session id
	lea	rsi,[rsi+rax+1]
	lea	rax,[rsi+2]
	cmp	rax,r13
	ja	.fail
	movzx	eax,word [rsi]			; cipher suites
	rol	ax,8
	lea	rsi,[rsi+rax+2]
	cmp	rsi,r13
	jae	.fail
	movzx	eax,byte [rsi]			; compression
	lea	rsi,[rsi+rax+1]
	lea	rax,[rsi+2]
	cmp	rax,r13
	ja	.none				; no extensions
	add	rsi,2
	rol	r8w,8				; the type as it is on the wire
.ext:
	lea	rax,[rsi+4]
	cmp	rax,r13
	ja	.none
	movzx	eax,word [rsi]
	movzx	ecx,word [rsi+2]
	rol	cx,8
	add	rsi,4
	lea	rdx,[rsi+rcx]
	cmp	rdx,r13
	ja	.fail
	cmp	ax,r8w
	je	.found
	mov	rsi,rdx
	jmp	.ext
.found:
	mov	eax,TH_DONE
	jmp	.out
.none:
	xor	esi,esi
	xor	ecx,ecx
	mov	eax,TH_DONE
	jmp	.out
.more:
	mov	eax,TH_MORE
	jmp	.out
.fail:
	mov	eax,TH_FAIL
.out:
	pop	r13
	pop	r12
	pop	rbx
	ret

; --------------------------------------------- the handshake's hash (SHA-256 or SHA-384)
;
; Set by the suite once it is chosen (thx_select; thx_of_ts later), read by what
; follows: SHA-256 unless TLS_AES_256_GCM_SHA384. The plain SHA-256 functions
; stay as they are for the TLS client and QUIC.

rodata
	tls13_derived_early384	db 0x15,0x91,0xda,0xc5,0xcb,0xbf,0x03,0x30,0xa4,0xa8,0x4d,0xe9,0xc7,0x53,0x33,0x0e
				db 0x92,0xd0,0x1f,0x0a,0x88,0x21,0x4b,0x44,0x64,0x97,0x2f,0xd6,0x68,0x04,0x9e,0x93
				db 0xe5,0x2f,0x2b,0x16,0xfa,0xd9,0x22,0xfd,0xc0,0x58,0x44,0x78,0x42,0x8f,0x28,0x2b
	sha384_empty		db 0x38,0xb0,0x60,0xa7,0x51,0xac,0x96,0x38,0x4c,0xd9,0x32,0x7e,0xb1,0xb1,0xe3,0x6a
				db 0x21,0xfd,0xb7,0x11,0x14,0xbe,0x07,0x43,0x4c,0x0c,0xc7,0xbf,0x63,0xf6,0xe1,0xda
				db 0x27,0x4e,0xde,0xbf,0xe7,0x6f,0x65,0xfb,0xd5,0x1a,0xd2,0xf1,0x48,0x98,0xb9,0x5b
	tls13_zero48		db 48 dup 0
	ts13_codes		db 0x01, 0x03, 0x02	; TS13_*: the suite's low byte
end rodata

bss
	g_h384		dd ?			; 1: SHA-384 (TLS_AES_256_GCM_SHA384)
	g_hlen		dd ?			; 32 or 48
	g_hs_empty	rb 48			; the hash of nothing, with it
end bss

; SHA-256 for what follows. Keeps the registers.
thx_sha256:
	mov	dword [g_h384],0
	mov	dword [g_hlen],32
	push	rsi
	push	rdi
	push	rcx
	lea	rsi,[sha256_empty]
	lea	rdi,[g_hs_empty]
	mov	ecx,32
	rep	movsb
	pop	rcx
	pop	rdi
	pop	rsi
	ret

; SHA-384 for what follows (the suite chosen). Keeps the registers.
thx_select:
	mov	dword [g_h384],1
	mov	dword [g_hlen],48
	push	rsi
	push	rdi
	push	rcx
	lea	rsi,[sha384_empty]
	lea	rdi,[g_hs_empty]
	mov	ecx,48
	rep	movsb
	pop	rcx
	pop	rdi
	pop	rsi
	ret

; rdi = TS: its suite's hash for what follows. Keeps the registers.
thx_of_ts:
	cmp	dword [rdi+TS_SUITE],TS13_AES256
	je	thx_select
	jmp	thx_sha256

; rdi = a transcript context: begun
thx_init:
	cmp	dword [g_h384],0
	jne	sha384_init
	jmp	sha256_init

; rdi = context, rsi = bytes, rdx = length
thx_update:
	cmp	dword [g_h384],0
	jne	sha512_update
	jmp	sha256_update

; rdi = context, rsi = out (32 or 48)
thx_final:
	cmp	dword [g_h384],0
	jne	sha384_final
	jmp	sha256_final

; rdi = out, rsi = data, rdx = length
thx_oneshot:
	cmp	dword [g_h384],0
	jne	sha384
	jmp	sha256

; hmac_sha256's arguments
thx_hmac:
	cmp	dword [g_h384],0
	jne	hmac_sha384
	jmp	hmac_sha256

; hkdf_extract's arguments
thx_extract:
	cmp	dword [g_h384],0
	jne	hkdf384_extract
	jmp	hkdf_extract

; tls13_expand_label's arguments
thx_label:
	cmp	dword [g_h384],0
	jne	tls13_expand_label384
	jmp	tls13_expand_label

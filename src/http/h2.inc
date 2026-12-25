; HTTP/2 (RFC 9113) towards clients, on http listeners with `http2 on`:
; prior knowledge on plain listeners, ALPN h2 on TLS ones.
;
; A connection is a session in HS_H2 whose client socket carries frames,
; read and written at the same time (its own operations on io_uring, its
; own event handling on epoll, its own TLS records when they are sealed in
; user space). Each stream is a session of its own (SF_H2S) running the
; HTTP/1.1 exchange of proxy.inc unchanged (routing, pools, retries,
; upstream TLS, rewrites, logs), its client side served by the connection
; instead of a socket:
;
;   h_recv on a stream (h2s_recv) gets the request: a head written from
;       the HEADERS (and CONTINUATION) fields, then the DATA payloads
;       (chunk-framed when the client gave no content-length);
;   h_send on a stream (h2s_send) gives the response: its head becomes a
;       HEADERS frame, its body DATA frames, within the flow-control
;       windows; the end of the exchange is an empty DATA with END_STREAM.
;
; Connection buffers (in the session's area past the HTTP and TLS ones):
; the state and stream table, frames in, frames out, the HPACK decoder and
; what a header block decodes to.

HS_H2		:= 40				; H_STATE of a connection

H2_PREFACE_LEN	:= 24
H2_MAXS		:= 128				; streams a connection tracks (100 open, plus closing)
H2_MAX_OPEN	:= 100				; SETTINGS_MAX_CONCURRENT_STREAMS
H2_INIT_WIN	:= 32768			; our SETTINGS_INITIAL_WINDOW_SIZE
H2_CONN_WIN	:= 1048576			; our connection window
H2_MAX_HLIST	:= 16384			; SETTINGS_MAX_HEADER_LIST_SIZE
H2_INCAP	:= 33280
assert H2_INCAP >= 16384 + 9 + TLS_RECORD_MAX + 256	; a frame not yet whole, and the record
							; that ends it: with less, neither
							; ever moves and the worker spins
H2_OUTCAP	:= 65536				; OUT (and the worker's, g_h2_wout): a read's
						; answers in one send or two, not four (the sends
						; and their segments and ACKs: json-h2c's kernel
						; time a request, 1.32 us to 0.90 with 32 KiB)
H2_OUTCAP_TLS	:= 32768				; user-space TLS's: two records a send, so the
						; rest of a bigger OUT moved up each time
H2_HBCAP	:= 16384			; a header block (HEADERS + CONTINUATION)
H2_STRCAP	:= 16384
H2_MAXFIELDS	:= 128
H2_RST_BUDGET	:= 200				; resets a client may cause in a second
H2_CHEAP_BUDGET	:= 2000				; frames that ask work and carry nothing, a second
H2_CHEAP_CREDIT	:= 4				; more of them for each DATA or HEADERS sent
H2_CONT_MAX	:= 64				; CONTINUATION frames in one header block
H2_INLINE	:= 8				; h2_stream_new: a new stream's deliveries made at once
H2_LOCAL	:= 1024				; h2_process_all: what its frames delivered, made at once

; frame types and flags
H2F_DATA	:= 0
H2F_HEADERS	:= 1
H2F_PRIORITY	:= 2
H2F_RST		:= 3
H2F_SETTINGS	:= 4
H2F_PUSH	:= 5
H2F_PING	:= 6
H2F_GOAWAY	:= 7
H2F_WINDOW	:= 8
H2F_PRIOUPD	:= 0x10				; PRIORITY_UPDATE (RFC 9218)
H2F_CONT	:= 9
H2_END_STREAM	:= 1
H2_ACK		:= 1
H2_END_HEADERS	:= 4
H2_PADDED	:= 8
H2_PRIO		:= 0x20

; error codes
H2E_NO_ERROR	:= 0
H2E_PROTOCOL	:= 1
H2E_INTERNAL	:= 2
H2E_FLOW	:= 3
H2E_CLOSED	:= 5
H2E_FRAME_SIZE	:= 6
H2E_REFUSED	:= 7
H2E_CANCEL	:= 8
H2E_COMPRESSION	:= 9
H2E_CALM	:= 11

; the connection's buffers
HB_H2		:= 1 shl 17
C2_FLAGS	:= 0				; d: C2F_*
C2_INLEN	:= 4
C2_INOFF	:= 8
C2_OUTLEN	:= 12				; frames queued in OUT
C2_OSEND	:= 16				; plain: OUT bytes in the send in flight
C2_CLEN		:= 20				; user-space TLS: sealed bytes at HB_TXC
C2_COFF		:= 24				;   and how many went out
C2_RXC		:= 28				; user-space TLS: received records at HB_RXC
C2_SWIN		:= 32				; d (signed): what we may still send on the connection
C2_RWIN		:= 36				; what the client may still send us
C2_ROWED	:= 40				; connection credit not yet given back
C2_PINIT	:= 44				; the client's SETTINGS_INITIAL_WINDOW_SIZE
C2_PMAXF	:= 48				; its SETTINGS_MAX_FRAME_SIZE
C2_LASTSID	:= 52				; the highest stream it opened
C2_NSTR		:= 56				; streams in the table
C2_HBSID	:= 60				; a header block waiting for CONTINUATION (0 none)
C2_HBLEN	:= 64
C2_HBEND	:= 68				; its HEADERS had END_STREAM
C2_BLKH		:= 72				; streams waiting for room or window (sessions)
C2_BLKT		:= 76
C2_PREF		:= 80				; preface bytes matched
C2_RSTN		:= 84				; resets this second
C2_RSTT		:= 88				; and the tick they count in
C2_CHEAPN	:= 92				; cheap frames this second
C2_CHEAPT	:= 96				; and the tick they count in
C2_HBN		:= 100				; CONTINUATION frames in the block
C2_AWAY		:= 104				; streams in the table away from their home slot
C2_TAIL		:= 112				; OUT's tail: bytes of last DATA frames (h2_frame)
C2_CBASE	:= 120				; q: where the C2_CLEN sealed bytes are (HB_TXC,
						; or an arena slot: tls.inc's txa_take)
C2_SQG		:= 108				; io_uring: g_sq_gen when the send was queued
C2_SQI		:= 116				;   and its SQE (h2_append; a server's: 108
						;   is h2u.inc's on a backend connection)
; HPACK, our encoder's dynamic table (hpack_encode_dyn): the client's
; SETTINGS_HEADER_TABLE_SIZE, the size we use + 1 (0: no block yet), entries
; inserted and evicted (counts: an entry's index is 61 + inserted - its
; number), their bytes as RFC 7541 4.1 counts them
; (after the stream table: 104 on are the client's in h2u.inc)
C2_ST		:= 128				; the stream table: H2_MAXS of S2_*
S2_SID		:= 0
S2_SESS		:= 4
S2_GEN		:= 8
S2_SIZE		:= 16
HB_H2IN		:= HB_H2 + 4096
HB_H2OUT	:= (1 shl HB_SHIFT) - H2_OUTCAP	; at the buffer's end, past the memos (a
						; read's answers go in the worker's own,
						; g_h2_wout: this one is for what is left)
HB_H2HP		:= HB_H2IN + H2_INCAP		; the HPACK decoder
HB_H2FLD	:= HB_H2HP + 8192		; decoded fields
HB_H2STR	:= HB_H2FLD + H2_MAXFIELDS * HP_SIZE
HB_H2HB		:= HB_H2STR + H2_STRCAP
assert C2_ST + H2_MAXS * S2_SIZE <= 4096
; the sizes of the last HT_RING entries inserted (all the decoder can hold:
; 4096 / 32), then HT_SLOTS of them as they were, to be named again
HT_RING		:= 128
HT_SLOTS	:= 12
HT_SLOT		:= 128				; d its number + 1, b name, b value lengths, them
C2_HTPEER	:= C2_ST + H2_MAXS * S2_SIZE
C2_HTMAX	:= C2_HTPEER + 4
C2_HTINS	:= C2_HTPEER + 8
C2_HTEV		:= C2_HTPEER + 12
C2_HTSZ		:= C2_HTPEER + 16
C2_HTSIZES	:= C2_HTPEER + 32
C2_HTSLOT	:= C2_HTSIZES + 2 * HT_RING
assert C2_HTSLOT + HT_SLOTS * HT_SLOT <= 4000
C2_OPTR		:= 4000				; q: where OUT is (HB_H2OUT, or an arena slot's
						; tail on io_uring: h2_send)
C2_OSLOT	:= 4008				; q: that slot, 0 none
C2_OCAP		:= 4016				; d: OUT's size (H2_OUTCAP, or _TLS: c2_ocap)
C2_OT0		:= 4020				; d: where its tail starts (that less H2_TAILCAP)
assert HPD_BYTES <= 8192
assert HB_H2HB + H2_HBCAP <= HB_LOW
; The last answer head h2_head_out encoded, and its block: the same head again
; (the same flags, the encoder's table as it was then, a block that changed
; nothing in it) is the same block, copied, not parsed and encoded again
HB_H2RM		:= HB_H2HB + H2_HBCAP
H2RM_VALID	:= 0				; d
H2RM_TLEN		:= 4				; d: the head's length
H2RM_BLEN		:= 8				; d: the block's
H2RM_KEY		:= 12				; d: 1 WebSocket, 2 HEAD, 4 okena's own answer
H2RM_HT		:= 16				; 5 d: C2_HTPEER, HTMAX, HTINS, HTEV, HTSZ
H2RM_CL0		:= 36				; d: g_h2_cl0
H2RM_ST		:= 40				; d: the status' first two characters (r9d)
H2RM_DL		:= 48				; q: g_h2_dl
H2RM_TEXT		:= 64
H2RM_TCAP		:= 512
H2RM_BLOCK	:= H2RM_TEXT + H2RM_TCAP
H2RM_BCAP		:= 512
H2RM_SIZE		:= H2RM_BLOCK + H2RM_BCAP
assert HB_H2RM + H2RM_SIZE <= HB_LOW
; The last request header block decoded (a client's next is often the same
; bytes): when it changed nothing in the decoder's table (HPD_GEN) and the
; table has not changed since, the same bytes decode to the fields still in
; HB_H2FLD, HB_H2STR, which nothing else writes on a server's connection
HB_H2RQ		:= HB_H2RM + H2RM_SIZE
H2Q_VALID	:= 0				; d
H2Q_BLEN		:= 4				; d
H2Q_GEN		:= 8				; d: the decoder's HPD_GEN after it
H2Q_NF		:= 12				; d: its fields
H2Q_NOFLD	:= 16				; d: 1 when HB_H2FLD is not its fields (a
						; memo taken back from H2C: its head only)
H2Q_BLOCK	:= 64
H2Q_BCAP		:= 512
H2Q_SIZE		:= H2Q_BLOCK + H2Q_BCAP
assert HB_H2RQ + H2Q_SIZE <= HB_LOW
; The HTTP/1.1 head h2_stream_new wrote from the fields of H2Q's block (their
; checks passed): the same block again is the same head, copied
HB_H2T		:= HB_H2RQ + H2Q_SIZE
H2T_VALID	:= 0				; d: valid while H2Q's block is what it was made of
H2T_LEN		:= 4				; d
H2T_HBEND	:= 8				; d: C2_HBEND it was made with (its framing)
H2T_CHUNKED	:= 12				; d: Q_CHUNKED
H2T_CLEN	:= 16				; q: Q_CLEN
H2T_PRIO	:= 24				; d: its priority field's byte (prio.inc)
H2T_TEXT	:= 64
H2T_TCAP	:= 512
H2T_SIZE	:= H2T_TEXT + H2T_TCAP
assert HB_H2T + H2T_SIZE <= HB_LOW
; The last head a stream of the connection had parsed (http_parse_request: a
; function of the text alone) and what it gave, pointers as offsets into the
; text: the same text again is the same message
HB_H2P		:= HB_H2T + H2T_SIZE
H2P_VALID	:= 0				; d
H2P_TLEN	:= 4				; d
H2P_HMAX	:= 16				; fields kept at most
H2P_HM		:= 64				; HM_HDRS + H2P_HMAX fields
H2P_TEXT	:= H2P_HM + HM_HDRS + H2P_HMAX * HF_SIZE
H2P_TCAP	:= 512
H2P_SIZE	:= H2P_TEXT + H2P_TCAP
assert HB_H2P + H2P_SIZE <= HB_LOW
; An HTTP/1.1 client's: the same, past HB_LOW (what only an HTTP/3 stream
; uses there; HTTP/1.1 uses the HTTP/2 area for its own, HB_PIPE among them)
HB_H1P		:= HB_LOW
assert HB_H1P + H2P_SIZE <= 1 shl HB_SHIFT
; A connection's memos of request blocks before the last (H2C): a client
; that goes round a few requests (json-h2c's 7 paths, each on the next
; stream) had the last one's memo miss at every block. Each entry is an
; H2Q and its H2T; a new stream's block found here is the same head (its
; decoder table as it was then: the generation, unique to the connection,
; says so), swapped in as the last one's. Past HB_LOW: an HTTP/2
; connection has nothing else there.
H2C_N		:= 8
H2C_E		:= H2Q_SIZE + H2T_SIZE
HB_H2C		:= HB_LOW + 4096		; d: the next entry to take, then the entries
H2C_ENT		:= 64
assert HB_H1P + H2P_SIZE <= HB_H2C
assert HB_H2C + H2C_ENT + H2C_N * H2C_E <= 1 shl HB_SHIFT
; and of the answer heads before the last (H2RM's): a client going round
; a few requests had their heads differ at every answer (a length each)
H2RC_N		:= 8
HB_H2RC		:= HB_H2C + H2C_ENT + H2C_N * H2C_E	; d: the next entry, then them
assert HB_H2RC + H2C_ENT + H2RC_N * H2RM_SIZE <= HB_H2OUT

C2F_RECV	:= 1				; a receive in flight
C2F_SEND	:= 2				; a send in flight
C2F_CLOSING	:= 4				; GOAWAY queued: close once it is out
C2F_PEERGONE	:= 8				; the client sent GOAWAY
C2F_EPOUT	:= 16				; epoll: the socket was full
C2F_FLUSHQ	:= 32				; in the flush list: its send goes at the iteration's end
C2F_SACKED	:= 128				; the client acknowledged our SETTINGS
C2F_DRAIN	:= 256				; our GOAWAY (NO_ERROR) went: no new stream, close when none is left
H2_FLUSH_MAX	:= 4096
H2_RESERVE	:= 17				; OUT keeps room for a GOAWAY
H2_CTRL		:= 512				; DATA and HEADERS leave this much for the
						; acks, window updates and resets (OUT full of
						; them is a peer that does not read: CALM)

; a stream session's fields (the end of its H record) and request queue
H_H2C		:= 472				; d: its connection's session
H_H2CG		:= 476				; d: that session's generation
H_H2SID		:= 480				; d: the stream id
H_H2SWIN	:= 484				; d (signed): what it may still send
H_H2F		:= 488				; d: S2F_*
H_H2PP		:= 496				; q: response bytes waiting for room or window
H_H2PL		:= 504				; d: how many
H_H2BL		:= 508				; d: next in the connection's waiting list
S2F_HEAD	:= 1				; the final response head went out
S2F_END		:= 2				; END_STREAM went out
S2F_RST		:= 4				; reset (by either side)
S2F_WAITING	:= 8				; in the waiting list
S2F_FINISH	:= 16				; END_STREAM waits for room
S2F_CREDIT	:= 32				; stream credit waits for room
S2F_SENDING	:= 64				; an h_send is pending
S2F_WS		:= 128				; extended CONNECT for WebSocket (RFC 8441)
S2F_TM		:= 256				; its head was the connection's H2T text when made
						; (a hint: its parse memo still compares the text)
SF_H2C		:= 4096				; S_FLAGS: an HTTP/2 connection
SF_H2S		:= 8192				; S_FLAGS: a stream of one

; a stream's request queue: past the HTTP buffers, over the TLS area (a
; stream has no TLS of its own), room for a whole default window (65535,
; what a client may send before it has our SETTINGS) with its head
HB_CORS		:= HB_TRAIL + CK_TRAIL_MAX	; d, then the Origin let in
HB_SPLIT	:= HB_CORS + 4 + CORS_ORIGIN_MAX	; d: `split`: the number a client is given
HB_AUTHL	:= HB_SPLIT + 4		; d: `auth`: who was proved: how long
HB_AUTHN	:= HB_AUTHL + 4		; and the name
HB_JHLEN	:= HB_AUTHN + AUTH_NAME_MAX	; d: jwt: what the backend is told: how long
HB_JHDR		:= HB_JHLEN + 4		; and it
HB_MIRS		:= HB_JHDR + JWT_HDR_MAX	; d: `mirror`: the copy this body is teed to
HB_MIRG		:= HB_MIRS + 4		; d: (its generation)
HB_HLIVE	:= HB_MIRG + 4		; d: `hedge`: the request has a copy
HB_HPS		:= HB_HLIVE + 4		; d: a copy: its request
HB_HPG		:= HB_HPS + 4		; d: (its generation)
HB_HT0		:= HB_HPG + 4		; q: µs when it set out
HB_HDUE		:= HB_HT0 + 8		; q: µs of its hedge
HB_FST		:= HB_HDUE + 8		; d: `auth forward`: what was decided, FR_*
HB_FGEN		:= HB_FST + 4		; d: for which generation of the session
HB_FSTAT	:= HB_FGEN + 4		; d: the status it answered
HB_WOKEN	:= HB_FSTAT + 4		; d: its turn in a queue came: it passes those still waiting
HB_FDUE		:= HB_FSTAT + 8		; q: the time it was given (see below)
HB_FKEYP	:= HB_FDUE + 8		; q: its place in the cache, 0 not kept
HB_FKEY		:= HB_FKEYP + 8		; 32
HB_CK		:= HB_FKEY		; `cache`: this request's key (one at a time)
HB_CE		:= HB_CK + 32		; d: the entry it reads or fills
HB_CW		:= HB_CE + 4		; d: times it looked
HB_CPASS	:= HB_CW + 4		; d: on to the backend, no looking
assert HB_CPASS = HB_CW + 4		; (cleared with it, one qword, when a session starts)
HB_CPOSB	:= HB_CPASS + 4		; d: a hit: the block it reads
HB_CPOS		:= HB_CPOSB + 4		; d: where in it
HB_CLEFT	:= HB_CPOS + 4		; d: what is left of the body
HB_FFD		:= HB_CPOS			; d: `files`: its descriptor (-1: kept in memory)
HB_FMEM		:= HB_CLEFT			; d: `files` from memory: where in the store + 1
HB_FLEFT	:= HB_CK			; q: what is left of it
HB_ZOK		:= HB_CLEFT + 4		; d: `compress`: may be, past this size
HB_ZC		:= HB_ZOK + 4		; d: its context
HB_EH		:= HB_ZC + 4		; d: `early_hints`: still to go
HB_HOLD		:= HB_FDUE		; q: `hold`: when it stops waiting, 0 not yet (a request is held for one thing at a time)
HB_SVGEN	:= HB_EH + 4		; d: the generation of the server slot its upstream was made for
HB_ZCP		:= HB_CK + 8		; d: zero copy: its pipe + 1, 0 none (zc.inc). A hit from
HB_ZCF		:= HB_CK + 12		; d: disk or a file is past its key. Operations in flight
HB_H2Q		:= (HB_SVGEN + 4 + 63) and not 63
; `cache`: the request's validators, for a hit's 304 (cond_fix), at the end of
; HB_TRAIL: that holds a backend's trailers, and a request served from the
; cache has no backend answer
HB_INM_MAX	:= 120
HB_INML		:= HB_TRAIL + CK_TRAIL_MAX - 160	; d: If-None-Match: how long (0 none)
HB_INM		:= HB_INML + 4		; and it (HB_INM_MAX)
HB_IMSL		:= HB_INM + HB_INM_MAX	; d: If-Modified-Since: how long
HB_IMS		:= HB_IMSL + 4		; and it (32)
assert HB_IMS + 32 <= HB_TRAIL + CK_TRAIL_MAX
; `cache`: the request's fields as hashes (name, value: d each), for a Vary on
; fields vary= does not name (cache.inc), below those
VT_MAX		:= 48
HB_VN		:= HB_INML - 8 - 8 * VT_MAX	; d: how many
HB_VT		:= HB_VN + 8
Q_LEN		:= 0
Q_OFF		:= 4
Q_DST		:= 8				; q: a receive parked here
Q_ROOM		:= 16
Q_WAIT		:= 20
Q_PEND		:= 24				; payload bytes queued, credited back once drained
Q_RWIN		:= 28				; what the client may still send on this stream
Q_ENDED		:= 32				; the client ended the stream
Q_CHUNKED	:= 36				; DATA goes out chunk-framed (no content-length)
Q_CLEN		:= 40				; q: the declared content-length, -1 = none
Q_GOT		:= 48				; q: body bytes received
Q_DATA		:= 64
Q_CAP		:= (1 shl 16) - Q_DATA		; (an upstream response queue)
H2Q_CAP		:= (1 shl 17) - HB_H2Q - Q_DATA	; a stream's request queue
assert H2Q_CAP >= 65535 + 2048

bss
	align 8
	g_h2tmp:	rb 20480		; a response head's HPACK block
end bss
hot
	align 4
	g_h2fl_n	dd ?			; connections whose send waits for the iteration's end
end hot
bss
end bss
hot
	align 4
	g_h2_now	dd ?			; h2_stream_new: the stream it starts + 1, while it does
end hot
bss
	g_h2_nowc	dd ?			; (its connection)
	g_h2_procc	dd ?			; h2_process_all: the connection + 1, while it runs
	g_h2_sync	db ?			; h2_flush: io_uring sends written at once (h2_sock_send)
	align 4
	g_h2_gen0	dd ?			; h2_start: the last connection's first HPD_GEN
	g_h2_wown	dd ?			; h2_wout_on: the connection whose OUT is g_h2_wout, + 1
	align 64
	g_h2_wout	rb H2_OUTCAP		; a read's answers, in the worker's one OUT (hot) while it is answered
	align 8
	g_h2c_tmp	rb H2C_E		; h2_h2c_find's swap
	g_h2rc_tmp	rb H2RM_SIZE		; h2_rc_find's
	g_h2_inl	db ?			; h2_append: and h2_sent only counts what went
	g_h2_sh		dd ?			; and the queue it set aside
	g_h2_st		dd ?
	g_h2_pk		dd ?			; and the delivery hep_queue kept for it: its kind (0 none),
	g_h2_ps		dd ?			; side
	g_h2_pr		dq ?			; and result
	g_h2_left	dd ?			; hep_inline: how many more it makes
	g_h2_isess	dd ?			; for this session
	g_h2fl:		rq H2_FLUSH_MAX		; (session, generation) each
	g_h2tmp_es	dd ?			; h2_head_out: END_STREAM on the HEADERS
	g_h2_totail	db ?			; h2_frame: this DATA frame to OUT's tail
	g_h2_cl0	dd ?			; h2_head_out: content-length: 0 among its fields
	g_ht_save	rd 4			; h2_head_out: the encoder's table before the block
	g_rm_key	dd ?			; h2_head_out: this head's H2RM_KEY
	g_rm_staged	dd ?			; its text in H2RM_TEXT, to keep with its block
	align 8
	g_h2_dl		dq ?			; h2_head_out: the content-length it says, -1 none
end bss
; a stream's DATA bytes still to come before its END_STREAM (the final head's
; content-length), -1 not known: the DATA frame that ends the body carries
; END_STREAM, not an empty one after it (a frame less for the client). A
; stream's H_TXP: user-space TLS is its connection's, never its own
H_H2DL		:= H_TXP

rodata
	h2_preface	db 'PRI * HTTP/2.0',13,10,13,10,'SM',13,10,13,10
	; our SETTINGS: extended CONNECT, MAX_CONCURRENT_STREAMS,
	; INITIAL_WINDOW_SIZE, ENABLE_PUSH 0; then a WINDOW_UPDATE for the
	; connection (a client's settings skip the first). MAX_HEADER_LIST_SIZE
	; is not said: advisory (H2_MAX_HLIST is enforced all the same), and a
	; client that knows it measures every request against it
	h2_settings	db 0,0,30, H2F_SETTINGS, 0, 0,0,0,0
			db 0,8, 0,0,0,1			; ENABLE_CONNECT_PROTOCOL (RFC 8441)
			db 0,9, 0,0,0,1			; NO_RFC7540_PRIORITIES (RFC 9218: prio.inc)
			db 0,3, 0,0,0,H2_MAX_OPEN
			db 0,4, 0,0,H2_INIT_WIN shr 8,0
			db 0,2, 0,0,0,0
			db 0,0,4, H2F_WINDOW, 0, 0,0,0,0
			db (H2_CONN_WIN - 65535) shr 24, ((H2_CONN_WIN - 65535) shr 16) and 255
			db ((H2_CONN_WIN - 65535) shr 8) and 255, (H2_CONN_WIN - 65535) and 255
	h2_settings.len = $ - h2_settings
	; a client's (towards backends): the same but extended CONNECT
	h2_settings_c	db 0,0,24, H2F_SETTINGS, 0, 0,0,0,0
			db 0,3, 0,0,0,H2_MAX_OPEN
			db 0,4, 0,0,H2_INIT_WIN shr 8,0
			db 0,2, 0,0,0,0
			db 0,6, 0,0,H2_MAX_HLIST shr 8,0
			db 0,0,4, H2F_WINDOW, 0, 0,0,0,0
			db (H2_CONN_WIN - 65535) shr 24, ((H2_CONN_WIN - 65535) shr 16) and 255
			db ((H2_CONN_WIN - 65535) shr 8) and 255, (H2_CONN_WIN - 65535) and 255
	h2_settings_c.len = $ - h2_settings_c
end rodata

; edi = session: rax = its H record, rdx = its buffers, rcx = its C2 area
h2_ptrs:
	mov	eax,edi
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	rdx,[rax+H_BUF]
	lea	rcx,[rdx+HB_H2]
	ret

; Registers through the connection code: ebx = the connection's session,
; r15 = its H record, r14 = its buffers, r13 = its C2 area.
macro c2_regs
	h_rec
	mov	r14,[r15+H_BUF]
	lea	r13,[r14+HB_H2]
end macro

; c2 registers, a connection starting: OUT's size, by its TLS. Clobbers eax.
macro c2_ocap
	local tls
	mov	eax,H2_OUTCAP
	cmp	dword [r15+H_UTLS],0
	je	tls
	mov	eax,H2_OUTCAP_TLS
tls:
	mov	[r13+C2_OCAP],eax
	sub	eax,H2_TAILCAP
	mov	[r13+C2_OT0],eax
end macro

; ------------------------------------------------------------ the start

; ebx = an http session that turns into an HTTP/2 connection; edi = how
; much of the preface it consumed already (18: "PRI * HTTP/2.0\r\n\r\n"
; read as a request head on a plain listener; 0 after ALPN h2); bytes
; read past that are at HB_IN from H_INOFF to H_INLEN.
h2_start:
	push	rdi
	h_rec
	call	lend_unlend			; (its tables live in its own slot; on
						; io_uring its poll goes on: h2_recv)
	sess_ptr
	or	dword [rax+S_FLAGS],SF_H2C
	mov	edi,ebx
	call	ph_disarm
	c2_regs
	mov	dword [r15+H_STATE],HS_H2
	mov	rdi,r13				; the state and the stream table
	xor	eax,eax
	mov	ecx,4096 / 8
	rep	stosq
	pop	rax
	mov	[r13+C2_PREF],eax
	mov	dword [r13+C2_SWIN],65535
	mov	dword [r13+C2_PINIT],65535
	mov	dword [r13+C2_PMAXF],16384
	mov	dword [r13+C2_HTPEER],4096
	lea	rax,[r14+HB_H2OUT]
	mov	[r13+C2_OPTR],rax
	c2_ocap
	mov	dword [r13+C2_RWIN],H2_CONN_WIN
	lea	rdi,[r14+HB_H2HP]
	mov	esi,4096
	call	hpack_init
	c2_regs
	; the decoder's generation unique to this connection in the worker:
	; memos a slot's earlier connection left (H2Q, H2C) never match its
	; blocks, which read another table
	add	dword [g_h2_gen0],1 shl 16
	mov	eax,[g_h2_gen0]
	mov	[r14+HB_H2HP+HPD_GEN],eax
	mov	dword [r14+HB_H2RQ+H2Q_VALID],0
	mov	dword [r14+HB_H2T+H2T_VALID],0
	mov	dword [r14+HB_H2RM+H2RM_VALID],0
	xor	eax,eax				; (and H2C's, H2RC's: whatever the slot held
	mov	ecx,H2C_N			; past HB_LOW, an HTTP/3 stream's ring among it)
@@:
	imul	edx,eax,H2C_E
	mov	dword [r14+HB_H2C+H2C_ENT+rdx+H2Q_VALID],0
	imul	edx,eax,H2RM_SIZE
	mov	dword [r14+HB_H2RC+H2C_ENT+rdx+H2RM_VALID],0
	inc	eax
	loop	@b
	assert H2C_N = H2RC_N
	mov	ecx,[r15+H_INLEN]		; what was read already
	mov	eax,[r15+H_INOFF]
	sub	ecx,eax
	jbe	@f
	lea	rsi,[r14+HB_IN+rax]
	lea	rdi,[r14+HB_H2IN]
	mov	[r13+C2_INLEN],ecx
	rep	movsb
@@:
	lea	rsi,[h2_settings]		; our side of the preface
	mov	ecx,h2_settings.len
	call	h2_out_raw
	call	mg_new_conn			; near the memory limit (memguard.inc):
	jc	.calm				; GOAWAY before it asks anything
	call	h2_process_all
	jmp	h2_pump
.calm:
	c2_regs
	mov	edx,H2E_CALM
	call	h2_goaway
	jmp	h2_pump

; ---------------------------------------------------------------- output

; rsi = bytes, ecx = length: appended to OUT (room checked by the caller).
; c2 registers.
h2_out_raw:
	mov	eax,[r13+C2_OUTLEN]
	mov	rdi,[r13+C2_OPTR]
	lea	rdi,[rdi+rax]
	add	[r13+C2_OUTLEN],ecx
	rep	movsb
	ret

; eax = room in OUT. c2 registers.
h2_room:
	mov	eax,[r13+C2_OCAP]
	cmp	dword [r13+C2_TAIL],0
	je	@f
	mov	eax,[r13+C2_OT0]		; (the tail is in use: up to it)
@@:
	sub	eax,[r13+C2_OUTLEN]
	ret

; OUT's tail: a stream's last DATA frame, when small, goes at H2_T0 instead
; of after the frames before it, and joins them before anything is sent:
; a batch's HEADERS go first, all together, then its DATA (h2o's order). A
; client decodes the heads in one run, then ends the streams and opens new
; ones in another, instead of going from one to the other each answer: 6%
; fewer of its cycles an answer (h2load, the same instructions). A stream's
; HEADERS are always before its DATA; a frame of any other kind joins the
; tail first, so nothing else moves. Keeps all but flags.
H2_TAILCAP	:= 4096
H2_CL_QUIET	:= 1024				; h2_head_out: a body this small, no content-length

; hreg = a request's record: ZF when okena answers it itself (no server
; picked for it: a handler, `respond`, files). rax goes.
macro h_own_answer hreg
	mov	rax,hreg
	sub	rax,[g_http_base]
	shr	rax,H_SHIFT
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	cmp	dword [rax+S_SERVER],NIL
end macro
H2_T0		:= H2_OUTCAP - H2_TAILCAP
h2_merge:
	cmp	dword [r13+C2_TAIL],0
	je	.out
	push	rax
	push	rcx
	push	rsi
	push	rdi
	mov	eax,[r13+C2_OUTLEN]
	mov	rdi,[r13+C2_OPTR]
	lea	rdi,[rdi+rax]
	mov	rsi,[r13+C2_OPTR]
	mov	ecx,[r13+C2_OT0]
	add	rsi,rcx
	mov	ecx,[r13+C2_TAIL]
	add	eax,ecx
	mov	[r13+C2_OUTLEN],eax
	mov	dword [r13+C2_TAIL],0
	rep	movsb				; (down: dst below src)
	pop	rdi
	pop	rsi
	pop	rcx
	pop	rax
.out:
	ret

; esi = length, dl = type, cl = flags, r8d = stream: a frame header at the
; end of OUT, rdi = where its payload goes (OUTLEN counts header and
; payload). c2 registers.
h2_frame:
	; what we send earns the peer cheap frames: a client's flow control
	; and pings follow the DATA it gets (gRPC: a window update for the
	; stream and one for the connection, a BDP ping, per read)
	cmp	dl,H2F_HEADERS
	ja	@f
	mov	eax,[r13+C2_CHEAPN]
	sub	eax,H2_CHEAP_CREDIT
	jae	.credit
	xor	eax,eax
.credit:
	mov	[r13+C2_CHEAPN],eax
@@:
	cmp	byte [g_h2_totail],0
	jne	.tail
	cmp	dl,H2F_HEADERS			; a head (its stream's DATA is not in the
	je	.front				; tail), a head's continuation: OUT's end
	cmp	dl,H2F_CONT
	je	.front
	call	h2_merge			; anything else after what the tail holds
.front:
	mov	eax,[r13+C2_OUTLEN]
	mov	rdi,[r13+C2_OPTR]
	lea	rdi,[rdi+rax]
	lea	eax,[rax+rsi+9]
	mov	[r13+C2_OUTLEN],eax
	jmp	.header
.tail:
	mov	byte [g_h2_totail],0
	mov	eax,[r13+C2_TAIL]
	mov	rdi,[r13+C2_OPTR]
	add	rdi,rax
	push	rax
	mov	eax,[r13+C2_OT0]
	add	rdi,rax
	pop	rax
	lea	eax,[rax+rsi+9]
	mov	[r13+C2_TAIL],eax
.header:
	mov	eax,esi
	bswap	eax
	shr	eax,8				; 24-bit length, big endian
	mov	[rdi],ax
	shr	eax,16
	mov	[rdi+2],al
	mov	[rdi+3],dl
	mov	[rdi+4],cl
	mov	eax,r8d
	bswap	eax
	mov	[rdi+5],eax
	add	rdi,9
	ret

; esi = stream: a whole answer of 431 (HEADERS, END_STREAM), when there is room.
; ":status" is index 8 of the static table; 431 is not there: a literal.
h2_out_431:
	call	h2_room
	cmp	eax,14 + H2_RESERVE
	jb	.out
	mov	r8d,esi
	mov	esi,5
	mov	dl,H2F_HEADERS
	mov	cl,H2_END_STREAM or H2_END_HEADERS
	call	h2_frame
	mov	dword [rdi],0x33340308		; 08 03 '4' '3'
	mov	byte [rdi+4],'1'
.out:
	ret

; esi = stream, edx = error: RST_STREAM, when there is room
h2_out_rst:
	call	h2_room
	cmp	eax,13 + H2_RESERVE
	jb	.out
	push	rdx
	mov	r8d,esi
	mov	esi,4
	mov	dl,H2F_RST
	xor	ecx,ecx
	call	h2_frame
	pop	rax
	bswap	eax
	mov	[rdi],eax
.out:
	ret

; esi = stream (0: the connection), edx = increment: WINDOW_UPDATE. CF
; when there is no room.
h2_out_window:
	call	h2_room
	cmp	eax,13 + H2_RESERVE
	jb	.full
	push	rdx
	mov	r8d,esi
	mov	esi,4
	mov	dl,H2F_WINDOW
	xor	ecx,ecx
	call	h2_frame
	pop	rax
	bswap	eax
	mov	[rdi],eax
	clc
	ret
.full:
	stc
	ret

; edx = error: GOAWAY with the last stream we took, then close once it
; is out. Streams are closed now.
h2_goaway:
	test	dword [r13+C2_FLAGS],C2F_CLOSING
	jnz	.out
	or	dword [r13+C2_FLAGS],C2F_CLOSING
	push	rdx
	call	h2_room
	pop	rdx
	cmp	eax,17
	jb	.closed
	push	rdx
	mov	esi,8
	mov	dl,H2F_GOAWAY
	xor	ecx,ecx
	xor	r8d,r8d
	call	h2_frame
	mov	eax,[r13+C2_LASTSID]
	bswap	eax
	mov	[rdi],eax
	pop	rax
	bswap	eax
	mov	[rdi+4],eax
.closed:
	call	h2_streams_close
.out:
	ret

; ebx = a client's HTTP/2 connection, c2 registers: GOAWAY (NO_ERROR) with
; the last stream taken, once; the streams open go on to their end, a new
; one is refused (REFUSED_STREAM: the client may send it again elsewhere),
; and the connection closes when none is left
h2_goaway_soft:
	test	dword [r13+C2_FLAGS],C2F_CLOSING or C2F_DRAIN or C2F_CLIENT
	jnz	.out
	call	h2_room
	cmp	eax,17
	jb	.out				; (no room yet: the next tick)
	or	dword [r13+C2_FLAGS],C2F_DRAIN
	mov	esi,8
	mov	dl,H2F_GOAWAY
	xor	ecx,ecx
	xor	r8d,r8d
	call	h2_frame
	mov	eax,[r13+C2_LASTSID]
	bswap	eax
	mov	[rdi],eax
	mov	dword [rdi+4],0			; NO_ERROR
.out:
	ret

; The worker's tick, while it drains (it stopped accepting) or the instance
; is drained (`okena drain`): every HTTP/2 connection of a client told to go
h2_drain_tick:
	cmp	dword [g_draining],2
	jae	.all
	mov	rax,[g_api_ov]
	cmp	dword [rax+AP_DRAIN],0
	je	.out
.all:
	push	rbx
	xor	ebx,ebx
.next:
	cmp	ebx,[g_sess_hwm]
	jae	.done
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2C
	jz	.skip
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.skip
	c2_regs
	test	dword [r13+C2_FLAGS],C2F_CLOSING or C2F_DRAIN or C2F_CLIENT
	jnz	.skip
	call	h2_goaway_soft
	c2_regs
	test	dword [r13+C2_FLAGS],C2F_DRAIN
	jz	.skip
	call	h2_pump				; (its GOAWAY out; idle: it closes)
.skip:
	inc	ebx
	jmp	.next
.done:
	pop	rbx
.out:
	ret

; ------------------------------------------------------------- the pump

; Start what can start: the send of what OUT holds, the next receive;
; close the connection when it is over. ebx = the connection.
h2_pump:
	c2_regs
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.out
	call	h2_want_send
	c2_regs
	test	dword [r13+C2_FLAGS],C2F_CLOSING
	jnz	.closing
	test	dword [r13+C2_FLAGS],C2F_DRAIN
	jz	@f
	cmp	dword [r13+C2_NSTR],0
	jne	@f
	or	dword [r13+C2_FLAGS],C2F_CLOSING	; drained: the last stream is over
	jmp	.closing
@@:
	test	dword [r13+C2_FLAGS],C2F_PEERGONE
	jz	.recv
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jz	.recv				; a client's GOAWAY: it closes when it wants
	cmp	dword [r13+C2_NSTR],0
	jne	.recv
	xor	edx,edx				; the client left and nothing is open
	call	h2_goaway
	jmp	h2_pump
.recv:
	jmp	h2_recv
.closing:
	test	dword [r13+C2_FLAGS],C2F_SEND
	jnz	.out
	cmp	dword [r13+C2_OUTLEN],0
	jne	.out
	cmp	dword [r13+C2_TAIL],0
	jne	.out
	cmp	dword [r13+C2_CLEN],0
	jne	.out
	call	h2_oslot_free
	mov	edi,ebx				; the GOAWAY is out
	jmp	session_close
.out:
	ret

; c2 registers: the send of what OUT holds goes at the end of this loop
; iteration (h2_flush), so frames from every stream answered in it go in
; one send; at once when the list is full.
h2_want_send:
	test	dword [r13+C2_FLAGS],C2F_SEND or C2F_FLUSHQ
	jnz	.out
	cmp	dword [r13+C2_OUTLEN],0
	jne	@f
	cmp	dword [r13+C2_TAIL],0
	jne	@f
	cmp	dword [r13+C2_CLEN],0
	je	.out
@@:
	mov	eax,[g_h2fl_n]
	cmp	eax,H2_FLUSH_MAX
	jae	h2_send
	inc	dword [g_h2fl_n]
	or	dword [r13+C2_FLAGS],C2F_FLUSHQ
	mov	[g_h2fl+rax*8],ebx
	sess_ptr
	mov	ecx,[rax+S_GEN]
	mov	eax,[g_h2fl_n]
	mov	[g_h2fl+rax*8-4],ecx
.out:
	ret

; The worker's loop, after the deliveries: every connection that asked
; sends what it has.
h2_flush:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	xor	r12d,r12d
.next:
	cmp	r12d,[g_h2fl_n]
	jae	.done
	mov	ebx,[g_h2fl+r12*8]
	mov	ecx,[g_h2fl+r12*8+4]
	inc	r12d
	sess_ptr
	cmp	[rax+S_GEN],ecx
	jne	.next				; gone (or another session now)
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.next
	test	dword [rax+S_FLAGS],SF_H2C or SF_H2U
	jz	.next
	c2_regs
	and	dword [r13+C2_FLAGS],not C2F_FLUSHQ
	mov	byte [g_h2_sync],1		; (io_uring: written at once, as on epoll)
	call	h2_send
	mov	byte [g_h2_sync],0
	jmp	.next
.done:
	mov	dword [g_h2fl_n],0
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; the send of what OUT holds, unless one is in flight. c2 registers.
h2_send:
	test	dword [r13+C2_FLAGS],C2F_SEND
	jnz	h2_append
	call	h2_merge
	cmp	dword [r15+H_UTLS],0
	jne	.sealed
	cmp	dword [r13+C2_CLEN],0
	jne	.cipher				; (an arena slot's bytes still to go)
	mov	esi,[r13+C2_OUTLEN]
	test	esi,esi
	jz	.out
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.plain
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.plain
	cmp	qword [r13+C2_OSLOT],0		; written at once from its own OUT (the
	jne	.slotted			; loop's flush, a normal descriptor:
	cmp	byte [g_h2_sync],0		; h2_sock_send), no slot needed: a send
	je	.slotted			; the socket does not take wholly holds
	push	rax				; OUT until it completes, as before
	sess_ptr
	test	dword [rax+S_FLAGS],SF_RAW
	pop	rax
	jnz	.plain
.slotted:
	; io_uring: OUT is the tail of an arena slot, sent from where it is;
	; OUT goes on after it (h2_oroom), free at once for the streams as
	; epoll's write leaves it, not held until the send completes
	cmp	qword [r13+C2_OSLOT],0
	jne	.from_slot
	call	txa_take			; the first: OUT moves into one
	jc	.plain
	mov	[r13+C2_OSLOT],rax
	mov	rdi,rax
	mov	rsi,[r13+C2_OPTR]
	mov	ecx,[r13+C2_OUTLEN]
	rep	movsb
	mov	[r13+C2_OPTR],rax
.from_slot:
	mov	rax,[r13+C2_OPTR]
	mov	[r13+C2_CBASE],rax
	mov	ecx,[r13+C2_OUTLEN]
	mov	[r13+C2_CLEN],ecx
	mov	dword [r13+C2_COFF],0
	mov	dword [r13+C2_OUTLEN],0
	add	rax,rcx
	mov	[r13+C2_OPTR],rax
	call	h2_oroom
	jmp	.cipher
.plain:
	mov	[r13+C2_OSEND],esi
	mov	rdi,[r13+C2_OPTR]
	jmp	h2_sock_send
.sealed:
	cmp	dword [r13+C2_CLEN],0
	jne	.cipher				; sealed bytes still to go
	cmp	dword [r13+C2_OUTLEN],0
	je	.out
	; seal up to two records of OUT into HB_TXC; what is left of OUT moves to
	; its start once, after them
	push	r12
	push	rbp
	lea	r12,[r14+HB_TXC]
	cmp	dword [g_engine],ENGINE_EPOLL	; epoll: sealed in the worker's scratch
	je	.scr				; and written at once (tls.inc's g_utx_scr);
	cmp	byte [g_h2_sync],0		; io_uring too in the loop's flush, a
	je	.arena				; client's normal descriptor (h2_sock_send)
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.arena
	push	rax
	sess_ptr
	test	dword [rax+S_FLAGS],SF_RAW
	pop	rax
	jz	.arena
.scr:
	lea	r12,[g_utx_scr]
	jmp	@f
.arena:
	call	txa_take			; io_uring: a slot of the send arena (the
	jc	@f				; connection's own area is a cold one)
	mov	r12,rax
@@:
	mov	[r13+C2_CBASE],r12
	xor	ebp,ebp				; OUT's bytes sealed
	mov	ecx,UTLS_TX_RECS
.rec:
	push	rcx
	mov	edx,[r13+C2_OUTLEN]
	sub	edx,ebp
	cmp	edx,TLS_RECORD_MAX
	jbe	@f
	mov	edx,TLS_RECORD_MAX
@@:
	push	rdx
	mov	r8,[r13+C2_OPTR]
	lea	r8,[r8+rbp]		; (sealed from OUT, not copied first)
	lea	rdi,[r14+HB_TS]
	mov	rsi,r12
	mov	ecx,23
	call	tls_seal_from
	add	r12,rax
	pop	rdx
	add	ebp,edx
	pop	rcx
	cmp	ebp,[r13+C2_OUTLEN]
	jae	.sealed_all
	dec	ecx
	jnz	.rec
.sealed_all:
	mov	ecx,[r13+C2_OUTLEN]		; OUT loses what was sealed
	sub	ecx,ebp
	mov	[r13+C2_OUTLEN],ecx
	jz	@f
	mov	rdi,[r13+C2_OPTR]
	lea	rsi,[rdi+rbp]
	rep	movsb
@@:
	lea	rax,[g_utx_scr]
	cmp	r12,rax
	jb	.own_place
	cmp	r12,g_utx_scr + UTLS_TX_CAP + 64
	ja	.own_place
	; from the scratch: written now (all of it: sent, as h2_sock_send would
	; say); what did not go moves to HB_TXC and goes on from there
	sub	r12,rax
	mov	[r13+C2_CLEN],r12d
	mov	dword [r13+C2_COFF],0
	pop	rbp
	pop	r12
	or	dword [r13+C2_FLAGS],C2F_SEND
	call	h2_fd
	mov	edi,eax
	lea	rsi,[g_utx_scr]
	mov	edx,[r13+C2_CLEN]
	push	r8
	push	r9
	push	r10
	mov	r10d,MSG_NOSIGNAL or MSG_DONTWAIT	; send, not write (past the files' layer)
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_sendto
	syscall
	pop	r10
	pop	r9
	pop	r8
	cmp	eax,[r13+C2_CLEN]
	je	h2_sent
	push	rax
	lea	rdi,[r14+HB_TXC]
	mov	[r13+C2_CBASE],rdi
	lea	rsi,[g_utx_scr]
	mov	ecx,[r13+C2_CLEN]
	rep	movsb
	pop	rax
	cmp	rax,-EAGAIN
	jne	h2_sent				; (part of it, or an error)
	cmp	dword [g_engine],ENGINE_EPOLL
	jne	.ring_rest			; io_uring: the ring sends it from HB_TXC
	or	dword [r13+C2_FLAGS],C2F_EPOUT	; again when it is writable
	ret
.ring_rest:
	and	dword [r13+C2_FLAGS],not C2F_SEND
	mov	rdi,[r13+C2_CBASE]
	mov	esi,[r13+C2_CLEN]
	mov	byte [g_h2_sync],0		; (not written again now: the ring's)
	call	h2_sock_send
	mov	byte [g_h2_sync],1
	ret
.own_place:
	sub	r12,[r13+C2_CBASE]		; (HB_TXC, or an arena slot)
	mov	[r13+C2_CLEN],r12d
	mov	dword [r13+C2_COFF],0
	pop	rbp
	pop	r12
.cipher:
	mov	eax,[r13+C2_COFF]
	mov	rdi,[r13+C2_CBASE]
	add	rdi,rax
	mov	esi,[r13+C2_CLEN]
	sub	esi,eax
	jmp	h2_sock_send
.out:
	ret

; OUT full while a stream has more (c2 registers): on epoll, a client's
; cleartext connection with no send in flight writes what OUT holds now and
; the stream goes on, its answer taken while it is in the cache, instead of
; waiting for the iteration's flush (and moving to its own buffer, a cold
; one). CF: nothing went (a send in flight, TLS, a full socket, io_uring).
; Keeps all but rax, rcx, rdx, rsi, rdi.
h2_out_now:
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.now
	test	dword [r13+C2_FLAGS],C2F_SEND or C2F_CLIENT
	jnz	h2_append			; io_uring: into the send not gone yet
	push	rax
	mov	eax,ebx				; (user-space TLS: its own way, h2_append)
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	cmp	dword [rax+H_UTLS],0
	jne	.ring
	sess_ptr
	test	dword [rax+S_FLAGS],SF_RAW	; a client's normal descriptor, nothing
	pop	rax				; in flight, cleartext: as on epoll,
	jz	h2_append			; written now
	jmp	.now
.ring:
	pop	rax
	jmp	h2_append
.now:
	test	dword [r13+C2_FLAGS],C2F_SEND or C2F_EPOUT or C2F_CLIENT
	jnz	.no
	call	h2_merge
	mov	edx,[r13+C2_OUTLEN]
	test	edx,edx
	jz	.no
	mov	eax,ebx				; (the connection's record: user-space TLS?)
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	cmp	dword [rax+H_UTLS],0
	jne	.no
	push	r8
	push	r9
	push	r10
	push	r11
	call	h2_fd
	mov	edi,eax
	mov	rsi,[r13+C2_OPTR]
	mov	edx,[r13+C2_OUTLEN]
	push	r8
	push	r9
	push	r10
	mov	r10d,MSG_NOSIGNAL or MSG_DONTWAIT	; send, not write (past the files' layer)
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_sendto
	syscall
	pop	r10
	pop	r9
	pop	r8
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	test	rax,rax
	jle	.no				; (full, or gone: the flush sees it)
	mov	ecx,[r13+C2_OUTLEN]		; what went leaves OUT
	sub	ecx,eax
	mov	[r13+C2_OUTLEN],ecx
	mov	rdi,[r13+C2_OPTR]
	lea	rsi,[rdi+rax]
	rep	movsb
	clc
	ret
.no:
	stc
	ret

; io_uring, user-space TLS (c2 registers): OUT sealed after the sealed bytes
; of the connection's send while that send is still in the queue (no enter
; has taken its SQE: C2_SQG), into the rest of its arena slot, the SQE's
; length grown to match. On epoll a connection writes on while its streams'
; answers are in the cache; here a send was two records (OUT's 32 KiB) and
; the next waited for its completion, each turn finding the connection cold
; again (static-h2 0.62x epoll). CF: nothing added (none queued, gone to the
; kernel, not in a slot, no room, nothing in OUT). Keeps all but rax, rcx,
; rdx, rsi, rdi.
h2_append:
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.no
	test	dword [r13+C2_FLAGS],C2F_CLIENT	; (a client's only: a backend
	jnz	.no				; connection has no C2_SQG)
	test	dword [r13+C2_FLAGS],C2F_SEND
	jz	.first
	mov	eax,[r13+C2_SQG]
	cmp	eax,[g_sq_gen]
	jne	.no
	cmp	dword [r13+C2_COFF],0
	jne	.no
	mov	eax,ebx				; (user-space TLS?)
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	cmp	dword [rax+H_UTLS],0
	je	.plain
	mov	rax,[r13+C2_CBASE]		; its bytes in an arena slot (from its start)
	sub	rax,[g_txa_base]
	jb	.no
	cmp	rax,TXA_N shl TXA_SHIFT
	jae	.no
	call	h2_merge
	cmp	dword [r13+C2_OUTLEN],0
	je	.no
	irp r, r8,r9,r10,r11,r12,rbp
		push	r
	end irp
	mov	r12d,[r13+C2_CLEN]
	add	r12,[r13+C2_CBASE]		; where the next record goes
	xor	ebp,ebp				; OUT's bytes sealed
.rec:
	mov	rax,[r13+C2_CBASE]
	add	rax,(1 shl TXA_SHIFT) - 64 - (TLS_RECORD_MAX + 29)
	cmp	r12,rax
	ja	.full
	mov	edx,[r13+C2_OUTLEN]
	sub	edx,ebp
	jz	.full
	cmp	edx,TLS_RECORD_MAX
	jbe	@f
	mov	edx,TLS_RECORD_MAX
@@:
	push	rdx
	mov	r8,[r13+C2_OPTR]
	lea	r8,[r8+rbp]
	lea	rdi,[r14+HB_TS]
	mov	rsi,r12
	mov	ecx,23
	call	tls_seal_from
	add	r12,rax
	pop	rdx
	add	ebp,edx
	jmp	.rec
.full:
	test	ebp,ebp
	jz	.none
	mov	ecx,[r13+C2_OUTLEN]		; OUT loses what was sealed
	sub	ecx,ebp
	mov	[r13+C2_OUTLEN],ecx
	jz	@f
	mov	rdi,[r13+C2_OPTR]
	lea	rsi,[rdi+rbp]
	rep	movsb
@@:
	sub	r12,[r13+C2_CBASE]		; the send's new length
	mov	eax,r12d
	sub	eax,[r13+C2_CLEN]
	add	[g_sq_sbytes],rax		; (ring_get_sqe: submitted while hot)
	mov	[r13+C2_CLEN],r12d
	mov	ecx,[r13+C2_SQI]
	and	ecx,[g_sq_mask]
	shl	rcx,6
	add	rcx,[g_sqes]
	mov	[rcx+SQE_LEN],r12d
	irp r, rbp,r12,r11,r10,r9,r8
		pop	r
	end irp
	clc					; (the streams waiting go on at the
	ret					; send's completion, as before)
.none:
	irp r, rbp,r12,r11,r10,r9,r8
		pop	r
	end irp
.no:
	stc
	ret
.plain:
	; cleartext: OUT goes on right after the queued send's bytes in its
	; slot (h2_send): the send grows over them, nothing copied
	cmp	qword [r13+C2_OSLOT],0
	je	.no
	call	h2_merge
	mov	ecx,[r13+C2_OUTLEN]
	test	ecx,ecx
	jz	.no
	mov	rax,[r13+C2_CBASE]
	mov	edx,[r13+C2_CLEN]
	add	rax,rdx
	cmp	rax,[r13+C2_OPTR]
	jne	.no
	add	[g_sq_sbytes],rcx		; (ring_get_sqe: submitted while hot)
	add	[r13+C2_CLEN],ecx
	add	[r13+C2_OPTR],rcx
	mov	dword [r13+C2_OUTLEN],0
	mov	eax,[r13+C2_CLEN]
	mov	ecx,[r13+C2_SQI]
	and	ecx,[g_sq_mask]
	shl	rcx,6
	add	rcx,[g_sqes]
	mov	[rcx+SQE_LEN],eax
	call	h2_oroom
	clc
	ret
.first:
	; no send queued yet: this OUT starts one (sealed into a slot), the
	; next ones grow it while it waits in the queue
	test	dword [r13+C2_FLAGS],C2F_CLIENT or C2F_EPOUT
	jnz	.no
	mov	eax,ebx
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	cmp	dword [r13+C2_OUTLEN],0
	je	.no
	cmp	dword [r13+C2_CLEN],0		; (sealed bytes still to go: not now)
	jne	.no
	irp r, r8,r9,r10,r11,r15
		push	r
	end irp
	mov	r15,rax				; (h2_send works on the connection's
	sess_ptr				; record: r15 is a stream's here)
	test	dword [rax+S_FLAGS],SF_RAW	; a normal descriptor: written now from
	jz	@f				; the scratch, as on epoll (h2_sent only
	mov	byte [g_h2_sync],1		; counts it: g_h2_inl)
	mov	byte [g_h2_inl],1
@@:
	call	h2_send
	mov	byte [g_h2_sync],0
	mov	byte [g_h2_inl],0
	irp r, r15,r11,r10,r9,r8
		pop	r
	end irp
	mov	eax,[r13+C2_OCAP]
	sub	eax,4096
	cmp	[r13+C2_OUTLEN],eax		; room made?
	jae	.no
	clc
	ret

; rdi = bytes, esi = length: to the client socket (c2 registers)
h2_sock_send:
	or	dword [r13+C2_FLAGS],C2F_SEND
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.epoll
	; io_uring, the loop's flush, a client's normal descriptor: written now
	; while the bytes are in the cache (OUT, the scratch, a slot taken back
	; at once), as epoll does; what the socket will not take yet goes to
	; the ring (the bytes stay where they are until it is done)
	cmp	byte [g_h2_sync],0
	je	.ring
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.ring
	sess_ptr
	test	dword [rax+S_FLAGS],SF_RAW
	jz	.ring
	push	rdi
	push	rsi
	push	r8
	push	r9
	push	r10
	mov	edx,esi
	mov	rsi,rdi
	mov	edi,[rax+S_CLIENT]
	mov	r10d,MSG_NOSIGNAL or MSG_DONTWAIT
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_sendto
	syscall
	pop	r10
	pop	r9
	pop	r8
	pop	rsi
	pop	rdi
	cmp	rax,-EAGAIN
	jne	h2_sent				; (all, part, or an error: as a completion)
.ring:
	lea	rax,[g_h2_wout]
	cmp	rdi,rax
	jb	@f
	lea	rax,[g_h2_wout+H2_OUTCAP]
	cmp	rdi,rax
	jae	@f
	sub	rdi,[r13+C2_OPTR]		; the worker's OUT: to the connection's
	push	rcx				; own first (the ring reads it later)
	call	h2_wout_move
	pop	rcx
	add	rdi,[r13+C2_OPTR]
@@:
	push	rdi
	push	rsi
	mov	edi,OP_H2_SEND
	mov	esi,ebx
	call	sess_sqe			; rax = SQE, rdx = session
	pop	rsi
	pop	rdi
	test	dword [r13+C2_FLAGS],C2F_CLIENT	; (a backend connection's 108 is
	jnz	@f				; h2u.inc's C2_NEXTSID)
	mov	ecx,[g_sq_gen]			; (h2_append: still in the queue while
	mov	[r13+C2_SQG],ecx		; no enter took it)
	mov	ecx,[g_sq_tail]
	dec	ecx
	mov	[r13+C2_SQI],ecx
@@:
	mov	byte [rax+SQE_OPCODE],IORING_OP_SEND
	mov	[rax+SQE_ADDR],rdi
	mov	[rax+SQE_LEN],esi
	mov	esi,esi
	add	[g_sq_sbytes],rsi		; (ring_get_sqe: submitted while hot)
	mov	dword [rax+SQE_OP_FLAGS],MSG_NOSIGNAL
	call	h2_side
	jmp	h_sqe_fd
.epoll:
	push	rdi
	push	rsi
	call	h2_fd
	mov	edi,eax
	pop	rdx
	pop	rsi
	push	r8
	push	r9
	push	r10
	mov	r10d,MSG_NOSIGNAL		; send, not write (past the files' layer)
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_sendto
	syscall
	pop	r10
	pop	r9
	pop	r8
	cmp	rax,-EAGAIN
	je	.full
	jmp	h2_sent
.full:
	or	dword [r13+C2_FLAGS],C2F_EPOUT	; again when it is writable
	ret

; a send of the connection finished: rax = bytes or -errno (c2 registers,
; C2F_SEND still set)
h2_sent:
	and	dword [r13+C2_FLAGS],not (C2F_SEND or C2F_EPOUT)
	test	rax,rax
	js	.gone_free
	cmp	dword [r13+C2_CLEN],0		; sealed bytes, or a cleartext copy in
	jne	.cipher				; an arena slot (h2_send)
	mov	ecx,[r13+C2_OUTLEN]		; plain: what went out leaves OUT
	sub	ecx,eax
	mov	[r13+C2_OUTLEN],ecx
	mov	rdi,[r13+C2_OPTR]
	lea	rsi,[rdi+rax]
	rep	movsb
	jmp	.more
.cipher:
	add	[r13+C2_COFF],eax
	mov	ecx,[r13+C2_COFF]
	cmp	ecx,[r13+C2_CLEN]
	jb	.more
	mov	dword [r13+C2_CLEN],0
	call	h2_txa_free			; (its arena slot, if it had one)
	cmp	qword [r13+C2_OSLOT],0		; OUT empty in its slot: back to the
	je	.more				; slot's start, lines still in the cache
	cmp	dword [r13+C2_OUTLEN],0		; (not on through the slot's cold ones)
	jne	.more
	cmp	dword [r13+C2_TAIL],0
	jne	.more
	mov	rax,[r13+C2_OSLOT]
	mov	[r13+C2_OPTR],rax
.more:
	cmp	byte [g_h2_inl],0		; written from within a stream's answer
	jne	h2_want_send			; (h2_append): no stream run from here,
	call	h2_unblock			; the rest at the loop's flush
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.ep
	jmp	h2_pump
.ep:
	c2_regs					; epoll: keep writing until it would block,
	cmp	dword [r13+C2_OUTLEN],0		; then the pump (a GOAWAY that went out
	jne	h2_send				; closes the connection)
	cmp	dword [r13+C2_TAIL],0
	jne	h2_send
	cmp	dword [r13+C2_CLEN],0
	jne	h2_send
	jmp	h2_pump
.gone_free:
	call	h2_txa_free
	call	h2_oslot_free
.gone:
	jmp	h2_drop

; c2 registers, OUT empty: room for a whole OUT after C2_OPTR in its slot,
; else a fresh slot (the one before goes when its send is done: h2_txa_free),
; else HB_H2OUT. Keeps all but rax.
h2_oroom:
	mov	rax,[r13+C2_OSLOT]
	test	rax,rax
	jz	.out
	add	rax,(1 shl TXA_SHIFT) - 64 - H2_OUTCAP
	cmp	[r13+C2_OPTR],rax
	jbe	.out
	mov	rax,[r13+C2_CBASE]		; the slot's start, when the send in
	sub	rax,[r13+C2_OSLOT]		; flight leaves room before it (a ring)
	cmp	rax,H2_OUTCAP + 64
	jb	.fresh
	mov	rax,[r13+C2_OSLOT]
	mov	[r13+C2_OPTR],rax
	ret
.fresh:
	call	txa_take
	jnc	@f
	lea	rax,[r14+HB_H2OUT]		; (none free: the connection's own)
	mov	[r13+C2_OPTR],rax
	xor	eax,eax
	mov	[r13+C2_OSLOT],rax
	ret
@@:
	mov	[r13+C2_OSLOT],rax
	mov	[r13+C2_OPTR],rax
.out:
	ret

; c2 registers: OUT's slot given back (the connection ends), OUT its own
h2_oslot_free:
	push	rdi
	mov	rdi,[r13+C2_OSLOT]
	test	rdi,rdi
	jz	@f
	call	txa_release
	mov	qword [r13+C2_OSLOT],0
	lea	rdi,[r14+HB_H2OUT]
	mov	[r13+C2_OPTR],rdi
@@:
	pop	rdi
	ret

; c2 registers: the sealed bytes' arena slot freed (none: no effect), and
; C2_CBASE no longer names it; not while OUT is in that slot still
h2_txa_free:
	push	rdi
	push	rax
	mov	rdi,[r13+C2_CBASE]
	mov	rax,[r13+C2_OSLOT]
	test	rax,rax
	jz	.free
	cmp	rdi,rax
	jb	.free
	add	rax,1 shl TXA_SHIFT
	cmp	rdi,rax
	jb	.kept
.free:
	call	txa_release
.kept:
	lea	rdi,[r14+HB_TXC]
	mov	[r13+C2_CBASE],rdi
	pop	rax
	pop	rdi
	ret

; the next receive, unless one is in flight (c2 registers)
h2_recv:
	test	dword [r13+C2_FLAGS],C2F_RECV
	jnz	.out
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.out				; epoll reads on events
	; io_uring: the ring reads it, into its own slot (where its tables are),
	; a read a turn done by the kernel with the others; its handshake's
	; poll (h_poll_arm, a peek) not left armed. (Read as on epoll, on the
	; poll's event, it took a recvfrom more each time to hear EAGAIN.)
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	@f
	call	h_poll_disarm
@@:
	cmp	dword [r15+H_UTLS],0
	jne	.sealed
	mov	eax,[r13+C2_INLEN]
	lea	rdi,[r14+HB_H2IN+rax]
	mov	esi,H2_INCAP
	sub	esi,eax
	jmp	.post
.sealed:
	mov	eax,[r13+C2_RXC]
	lea	rdi,[r14+HB_RXC+rax]
	mov	esi,UTLS_RX_CAP
	sub	esi,eax
.post:
	test	esi,esi
	jz	.out				; full: processing makes room first
	or	dword [r13+C2_FLAGS],C2F_RECV
	push	rdi
	push	rsi
	mov	edi,OP_H2_RECV
	mov	esi,ebx
	call	sess_sqe
	pop	rsi
	pop	rdi
	mov	byte [rax+SQE_OPCODE],IORING_OP_RECV
	mov	[rax+SQE_ADDR],rdi
	mov	[rax+SQE_LEN],esi
	mov	dword [rax+SQE_OP_FLAGS],0
	call	h2_side
	jmp	h_sqe_fd
.out:
	ret

; c2 registers: ecx = the socket's side (SIDE_UP for an upstream
; connection), keeps the rest but flags
h2_side:
	xor	ecx,ecx
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jz	@f
	mov	ecx,SIDE_UP
@@:
	ret

; c2 registers: eax = the socket (epoll), keeps the rest but rdx
h2_fd:
	sess_ptr
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	@f
	mov	eax,[rax+S_CLIENT]
	ret
@@:
	mov	eax,[rax+S_UPFD]
	ret

; an upstream connection's kTLS socket has a control record next (a
; NewSessionTicket): it is taken with recvmsg (a control buffer makes the
; kernel hand it over) into a scratch place, then receiving goes on.
; c2 registers; the scratch is the decoded-strings area, idle meanwhile.
h2_drain:
	lea	rax,[r14+HB_H2STR+256]
	mov	[r14+HB_H2STR+56],rax		; iovec
	mov	qword [r14+HB_H2STR+64],4096
	xor	eax,eax
	mov	[r14+HB_H2STR],rax		; msghdr: name, namelen
	mov	[r14+HB_H2STR+8],rax
	lea	rax,[r14+HB_H2STR+56]
	mov	[r14+HB_H2STR+16],rax
	mov	qword [r14+HB_H2STR+24],1
	lea	rax,[r14+HB_H2STR+72]
	mov	[r14+HB_H2STR+32],rax
	mov	qword [r14+HB_H2STR+40],64
	mov	dword [r14+HB_H2STR+48],0
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.epoll
	or	dword [r13+C2_FLAGS],C2F_RECV
	mov	edi,OP_H2_DRAIN
	mov	esi,ebx
	call	sess_sqe
	mov	byte [rax+SQE_OPCODE],IORING_OP_RECVMSG
	lea	rcx,[r14+HB_H2STR]
	mov	[rax+SQE_ADDR],rcx
	mov	dword [rax+SQE_LEN],0
	mov	dword [rax+SQE_OP_FLAGS],0
	mov	ecx,SIDE_UP
	jmp	h_sqe_fd
.epoll:
	call	h2_fd
	mov	edi,eax
	lea	rsi,[r14+HB_H2STR]
	mov	edx,MSG_DONTWAIT
	mov	eax,SYS_recvmsg
	syscall
	ret

on_h2_drain:
	call	sess_complete
	jc	.out
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	c2_regs
	and	dword [r13+C2_FLAGS],not C2F_RECV
	test	r14,r14
	js	h2_drop
	jmp	h2_pump
.closing:
	mov	edi,ebx
	jmp	session_maybe_free
.out:
	ret

; rax = bytes received (into the place h2_recv chose) or <= 0: the
; connection's input grows; the frames are processed. c2 registers.
h2_received:
	; C2F_RECV stays set while the frames are processed: a stream woken
	; meanwhile may pump the connection, which must not post a receive
	; into IN while IN is being read and compacted
	test	rax,rax
	jle	h2_drop				; the client is gone
	push	rax
	mov	edi,ebx
	call	idle_touch
	pop	rax
	c2_regs
	cmp	dword [r15+H_UTLS],0
	jne	.records
	add	[r13+C2_INLEN],eax
	jmp	.process
.records:
	add	[r13+C2_RXC],eax
.open:
	; a record is opened only when its plaintext fits in IN
	mov	edx,[r13+C2_RXC]
	cmp	edx,5
	jb	.process
	movzx	ecx,word [r14+HB_RXC+3]
	rol	cx,8
	mov	eax,H2_INCAP
	sub	eax,[r13+C2_INLEN]
	cmp	ecx,eax
	ja	.process			; IN must drain first
	lea	rdi,[r14+HB_TS]
	lea	rsi,[r14+HB_RXC]
	call	tls_open
	cmp	eax,TH_MORE
	je	.process
	cmp	eax,TH_FAIL
	je	h2_drop
	push	rdx				; the record's length
	cmp	r8d,23
	jne	.not_data
	mov	eax,[r13+C2_INLEN]
	lea	rdi,[r14+HB_H2IN+rax]
	add	[r13+C2_INLEN],ecx
	rep	movsb
	jmp	.drop_rec
.not_data:
	cmp	r8d,21				; an alert: the client closes
	jne	.drop_rec			; (post-handshake messages: not taken)
	pop	rdx
	jmp	h2_drop
.drop_rec:
	pop	rdx
	mov	ecx,[r13+C2_RXC]
	sub	ecx,edx
	mov	[r13+C2_RXC],ecx
	lea	rdi,[r14+HB_RXC]
	lea	rsi,[rdi+rdx]
	rep	movsb
	jmp	.open
.process:
	call	h2_wout_on
	call	h2_process_all
	c2_regs
	cmp	dword [r15+H_UTLS],0
	je	@f
	; a record that waited for room in IN, whole and fitting now. Not otherwise:
	; only a read can bring what is missing, and this must not go round without one
	mov	edx,[r13+C2_RXC]
	cmp	edx,5
	jb	@f
	movzx	ecx,word [r14+HB_RXC+3]
	rol	cx,8
	lea	eax,[rcx+5]
	cmp	eax,edx
	ja	@f
	mov	eax,H2_INCAP
	sub	eax,[r13+C2_INLEN]
	cmp	ecx,eax
	ja	@f
	xor	eax,eax
	jmp	.records
@@:
	and	dword [r13+C2_FLAGS],not C2F_RECV
	; io_uring, a client: what this read's streams answered goes now, not at
	; the end of the turn with every other connection's (h2_flush). Written
	; last, the turn's sends all left together and the reads armed right
	; after them found nothing yet: each read then woke for the first frames
	; of the next requests, and half as many requests went in each write
	; (json-h2c, 1024 clients of 32 streams: 1.65M a second, 1.85M so, the
	; client's CPU a third lower too: half the ACKs)
	cmp	dword [g_engine],ENGINE_EPOLL
	je	h2_pump
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	h2_pump
	mov	byte [g_h2_sync],1
	call	h2_send
	mov	byte [g_h2_sync],0
	c2_regs
	call	h2_wout_off
	jmp	h2_pump

; c2 registers, before a read's frames are processed: on io_uring, a client's
; cleartext connection on a normal descriptor with nothing waiting in OUT
; writes its answers in the worker's own OUT (g_h2_wout), one hot buffer for
; every connection instead of each one's own (thousands of them: cold, the
; writes and the kernel's copy both missing the cache); h2_wout_off after
; the read's send moves what did not go to the connection's OUT
h2_wout_on:
	cmp	dword [g_engine],ENGINE_EPOLL
	je	.out
	cmp	dword [g_h2_wown],0
	jne	.out				; (in use: one at a time)
	test	dword [r13+C2_FLAGS],C2F_CLIENT or C2F_SEND
	jnz	.out
	cmp	dword [r15+H_UTLS],0
	jne	.out
	cmp	qword [r13+C2_OSLOT],0
	jne	.out
	cmp	dword [r13+C2_OUTLEN],0
	jne	.out
	cmp	dword [r13+C2_TAIL],0
	jne	.out
	cmp	dword [r13+C2_CLEN],0
	jne	.out
	sess_ptr
	test	dword [rax+S_FLAGS],SF_RAW
	jz	.out
	lea	rax,[g_h2_wout]
	mov	[r13+C2_OPTR],rax
	lea	eax,[ebx+1]
	mov	[g_h2_wown],eax
.out:
	ret

; c2 registers: OUT back to the connection's own, what g_h2_wout still holds
; (OUT's bytes, its tail's) copied there. Keeps all but rax, rcx.
h2_wout_off:
	lea	rax,[g_h2_wout]
	cmp	[r13+C2_OPTR],rax
	jne	h2_wout_free			; (moved on already: a slot)
h2_wout_move:
	push	rsi
	push	rdi
	lea	rsi,[g_h2_wout]
	lea	rdi,[r14+HB_H2OUT]
	mov	[r13+C2_OPTR],rdi
	mov	ecx,[r13+C2_OUTLEN]
	rep	movsb
	mov	ecx,[r13+C2_TAIL]
	test	ecx,ecx
	jz	@f
	lea	rsi,[g_h2_wout+H2_T0]
	lea	rdi,[r14+HB_H2OUT+H2_T0]
	rep	movsb
@@:
	pop	rdi
	pop	rsi
h2_wout_free:
	mov	dword [g_h2_wown],0
	ret

; the connection ends at once (the socket failed or the client left):
; its streams close, then it does.
h2_drop:
	c2_regs
	or	dword [r13+C2_FLAGS],C2F_CLOSING
	test	dword [r13+C2_FLAGS],C2F_SEND	; (a send from it still in flight:
	jnz	@f				; its completion gives it back)
	call	h2_oslot_free
@@:
	call	h2_streams_close
	mov	edi,ebx
	jmp	session_close

; ------------------------------------------------------- io_uring, epoll

; completions: ebx = session, r12d = generation, r14 = res
on_h2_recv:
	call	sess_complete
	jc	.out
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	mov	rax,r14
	c2_regs
	cmp	rax,-5				; -EIO: a kTLS control record is next
	jne	h2_received
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jz	h2_received
	and	dword [r13+C2_FLAGS],not C2F_RECV
	jmp	h2_drain
.closing:
	mov	edi,ebx
	jmp	session_maybe_free
.out:
	ret

on_h2_send:
	call	sess_complete
	jc	.out
	cmp	dword [rax+S_STATE],ST_CLOSING
	je	.closing
	mov	rax,r14
	c2_regs
	jmp	h2_sent
.closing:
	c2_regs					; a send in flight held its arena slot
	call	h2_txa_free
	call	h2_oslot_free			; (and OUT's, h2_send)
	mov	edi,ebx
	jmp	session_maybe_free
.out:
	ret

; epoll: an event on a connection's socket, edi = events
h2_ep_event:
	push	rdi
	c2_regs
	pop	rdi
	test	edi,EPOLLOUT or EPOLLERR or EPOLLHUP
	jz	.read
	test	dword [r13+C2_FLAGS],C2F_EPOUT
	jz	.read
	push	rdi
	and	dword [r13+C2_FLAGS],not (C2F_EPOUT or C2F_SEND)
	call	h2_send
	pop	rdi
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.out
	c2_regs
.read:
	test	edi,EPOLLIN or EPOLLRDHUP or EPOLLHUP or EPOLLERR
	jz	.out
.again:
	; read until the socket is empty (edge-triggered)
	cmp	dword [r15+H_UTLS],0
	jne	.sealed
	mov	eax,[r13+C2_INLEN]
	lea	rsi,[r14+HB_H2IN+rax]
	mov	edx,H2_INCAP
	sub	edx,eax
	jmp	.read_now
.sealed:
	mov	eax,[r13+C2_RXC]
	lea	rsi,[r14+HB_RXC+rax]
	mov	edx,UTLS_RX_CAP
	sub	edx,eax
.read_now:
	test	edx,edx
	jz	.out				; full: the streams drain it first
	push	rsi
	push	rdx
	call	h2_fd
	mov	edi,eax
	pop	rdx
	pop	rsi
	mov	r10d,MSG_DONTWAIT
	xor	r8d,r8d
	xor	r9d,r9d
	mov	eax,SYS_recvfrom
	syscall
	cmp	rax,-EAGAIN
	je	.drained
	cmp	rax,-EINTR
	je	.again
	cmp	rax,-5				; a kTLS control record (an upstream's ticket)
	jne	.data
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jz	.data
	call	h2_drain
	test	rax,rax
	js	.drop
	jmp	.again
.drop:
	jmp	h2_drop
.data:
	call	h2_received
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.out
	c2_regs
	jmp	.again
.drained:
	jmp	h2_pump
.out:
	ret

; ------------------------------------------------------------- frames

; h2_process, then what its frames delivered (its streams' heads, bodies and
; answers) made before anything queued earlier: each turn's streams of a
; connection end while it is in the cache, not after every other connection's
; read (with 1024 clients of 100 streams, all of them alive at once). Its
; pump waits for the end (h2s_kick). c2 registers (kept).
h2_process_all:
	cmp	dword [g_h2_procc],0
	jne	h2_process			; (within another's: as it comes)
	lea	eax,[rbx+1]
	mov	[g_h2_procc],eax
	mov	eax,[g_hready_head]		; the queue so far waits
	mov	[g_h2_sh],eax
	mov	eax,[g_hready_tail]
	mov	[g_h2_st],eax
	mov	dword [g_hready_head],NIL
	mov	dword [g_hready_tail],NIL
	call	h2_process
	push	rbx
	mov	eax,[g_hr_left]
	push	rax
	mov	byte [g_hr_nolater],1
	mov	eax,H2_LOCAL
	call	ep_http_ready_n
	mov	byte [g_hr_nolater],0
	pop	rax
	mov	[g_hr_left],eax
	pop	rbx
	mov	dword [g_h2_procc],0
	mov	eax,[g_h2_sh]			; then what waited, after what is left
	cmp	eax,NIL
	je	.joined
	mov	ecx,[g_hready_tail]
	cmp	dword [g_hready_head],NIL
	jne	@f
	mov	[g_hready_head],eax
	jmp	.tail
@@:
	shl	rcx,H_SHIFT
	add	rcx,[g_http_base]
	mov	[rcx+H_RNEXT],eax
.tail:
	mov	eax,[g_h2_st]
	mov	[g_hready_tail],eax
.joined:
	c2_regs
	ret

; Every whole frame in IN, in order. c2 registers (kept).
h2_process:
	push	r12
.next:
	sess_ptr
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.done
	test	dword [r13+C2_FLAGS],C2F_CLOSING
	jnz	.done
	mov	ecx,[r13+C2_INLEN]
	mov	eax,[r13+C2_INOFF]
	sub	ecx,eax				; bytes on hand
	lea	r12,[r14+HB_H2IN+rax]
	mov	edx,[r13+C2_PREF]
	cmp	edx,H2_PREFACE_LEN
	jae	.frame
	; the client's preface, a byte at a time as it comes
	test	ecx,ecx
	jz	.compact
	mov	al,[r12]
	lea	rsi,[h2_preface]
	cmp	al,[rsi+rdx]
	jne	.bad_preface
	inc	dword [r13+C2_PREF]
	inc	dword [r13+C2_INOFF]
	jmp	.next
.bad_preface:
	mov	edx,H2E_PROTOCOL
	call	h2_goaway
	jmp	.done
.frame:
	cmp	ecx,9
	jb	.compact
	movzx	eax,word [r12]			; 24-bit length
	xchg	al,ah
	shl	eax,8
	movzx	edx,byte [r12+2]
	or	eax,edx
	cmp	eax,16384			; our SETTINGS_MAX_FRAME_SIZE
	ja	.too_big
	lea	edx,[rax+9]
	cmp	ecx,edx
	jb	.compact			; not all here yet
	add	[r13+C2_INOFF],edx		; consumed whatever happens
	mov	esi,eax				; esi = length
	mov	eax,[r12+5]
	bswap	eax
	and	eax,0x7FFFFFFF			; eax = stream
	movzx	edx,byte [r12+3]		; edx = type
	movzx	ecx,byte [r12+4]		; ecx = flags
	add	r12,9				; r12 = payload
	call	h2_frame_in
	jmp	.next
.too_big:
	mov	edx,H2E_FRAME_SIZE
	call	h2_goaway
	jmp	.done
.compact:
	mov	eax,[r13+C2_INOFF]		; what is left goes to the front
	test	eax,eax
	jz	.done
	mov	ecx,[r13+C2_INLEN]
	sub	ecx,eax
	mov	[r13+C2_INLEN],ecx
	mov	dword [r13+C2_INOFF],0
	lea	rdi,[r14+HB_H2IN]
	lea	rsi,[rdi+rax]
	rep	movsb
.done:
	pop	r12
	ret

; One frame: r12 = payload, esi = length, eax = stream, edx = type, ecx =
; flags. c2 registers (r12 may change).
h2_frame_in:
	; frames that ask work and carry nothing count against a budget:
	; PRIORITY, SETTINGS, PING, WINDOW_UPDATE, empty DATA without END_STREAM
	cmp	edx,H2F_PRIORITY
	je	.cheap
	cmp	edx,H2F_SETTINGS
	je	.cheap
	cmp	edx,H2F_PING
	je	.cheap
	cmp	edx,H2F_WINDOW
	je	.cheap
	cmp	edx,H2F_PRIOUPD
	je	.cheap
	cmp	edx,H2F_DATA
	jne	.counted
	test	esi,esi
	jnz	.counted
	test	ecx,H2_END_STREAM
	jnz	.counted
.cheap:
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.counted			; a backend okena was told to use: no budget
	push	rax
	mov	eax,[g_tick]
	cmp	eax,[r13+C2_CHEAPT]
	je	@f
	mov	[r13+C2_CHEAPT],eax
	mov	dword [r13+C2_CHEAPN],0
@@:
	pop	rax
	inc	dword [r13+C2_CHEAPN]
	cmp	dword [r13+C2_CHEAPN],H2_CHEAP_BUDGET
	ja	.calm
.counted:
	cmp	dword [r13+C2_HBSID],0		; a header block must go on uninterrupted
	je	@f
	cmp	edx,H2F_CONT
	jne	.protocol
	cmp	eax,[r13+C2_HBSID]
	jne	.protocol
@@:
	cmp	edx,H2F_DATA
	je	h2_in_data
	cmp	edx,H2F_HEADERS
	je	h2_in_headers
	cmp	edx,H2F_CONT
	je	h2_in_cont
	cmp	edx,H2F_PRIORITY
	je	.priority
	cmp	edx,H2F_RST
	je	h2_in_rst
	cmp	edx,H2F_SETTINGS
	je	h2_in_settings
	cmp	edx,H2F_PING
	je	h2_in_ping
	cmp	edx,H2F_GOAWAY
	je	.goaway
	cmp	edx,H2F_WINDOW
	je	h2_in_window
	cmp	edx,H2F_PUSH
	je	.protocol			; a client never pushes
	cmp	edx,H2F_PRIOUPD
	je	.prio_update
	ret					; unknown types are ignored
.prio_update:
	; PRIORITY_UPDATE (RFC 9218 7.1): on stream 0, a stream's ID then its
	; priority field; an open stream of ours takes it (prio.inc)
	test	eax,eax
	jnz	.protocol
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.ignore
	cmp	esi,4
	jb	.frame_size
	mov	eax,[r12]
	bswap	eax
	and	eax,0x7FFFFFFF
	jz	.protocol
	push	rax
	lea	ecx,[rsi-4]
	lea	rsi,[r12+4]
	call	prio_parse
	mov	r9d,eax
	pop	rax
	call	h2_find				; edi = its session, NIL none
	cmp	edi,NIL
	je	.ignore
	mov	[g_sprio+rdi],r9b
.ignore:
	ret
.priority:
	test	eax,eax
	jz	.protocol
	cmp	esi,5
	je	.priority_ok
	mov	esi,eax				; a stream error (RFC 9113 6.3)
	mov	edx,H2E_FRAME_SIZE
	push	rsi
	call	h2_find
	pop	rsi
	jmp	h2_stream_reset
.priority_ok:
	mov	edx,[r12]			; a stream cannot depend on itself
	bswap	edx
	and	edx,0x7FFFFFFF
	cmp	edx,eax
	jne	@f
	mov	esi,eax
	mov	edx,H2E_PROTOCOL
	push	rsi
	call	h2_find
	pop	rsi
	jmp	h2_stream_reset
@@:
	ret
.calm:
	mov	edx,H2E_CALM
	jmp	h2_goaway
.goaway:
	test	eax,eax
	jnz	.protocol
	cmp	esi,8
	jb	.frame_size
	or	dword [r13+C2_FLAGS],C2F_PEERGONE
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jz	@f
	mov	eax,[r12]			; client: streams above its last are not taken
	bswap	eax
	and	eax,0x7FFFFFFF
	jmp	h2u_goaway_streams
@@:
	ret
.protocol:
	mov	edx,H2E_PROTOCOL
	jmp	h2_goaway
.frame_size:
	mov	edx,H2E_FRAME_SIZE
	jmp	h2_goaway

; strips the padding of a PADDED frame: r12 = payload, esi = length ->
; r12/esi the content. CF when the padding does not fit (PROTOCOL_ERROR).
h2_unpad:
	test	ecx,H2_PADDED
	jz	.ok
	test	esi,esi
	jz	.bad
	movzx	edi,byte [r12]
	inc	r12
	dec	esi
	cmp	edi,esi
	ja	.bad
	sub	esi,edi
.ok:
	clc
	ret
.bad:
	stc
	ret

; eax = stream: edi = its session or NIL; r8 = its table entry. A stream
; sits in slot (id / 2) mod H2_MAXS when that was free (nearly always:
; ids are sequential, at most 100 are open), else anywhere.
; A stream sits in slot (id / 2) mod H2_MAXS when that was free; C2_AWAY
; counts those that are not, so a miss there (a new stream's id, a frame for
; one that ended) looks no further, nearly always: the whole table (2 KiB)
; was read for every request's HEADERS.
; op = add or sub, reg = an entry: C2_AWAY moved by one when it is away from
; its home. Keeps all but flags.
macro h2_away op*, reg*
	push	rax
	push	rcx
	mov	eax,[reg+S2_SID]
	shr	eax,1
	and	eax,H2_MAXS - 1
	shl	eax,4				; * S2_SIZE
	lea	rax,[r13+C2_ST+rax]
	cmp	rax,reg
	setne	cl
	movzx	ecx,cl
	op	[r13+C2_AWAY],ecx
	pop	rcx
	pop	rax
end macro

h2_find:
	mov	r8d,eax
	shr	r8d,1
	and	r8d,H2_MAXS - 1
	shl	r8d,4				; * S2_SIZE
	lea	r8,[r13+C2_ST+r8]
	cmp	[r8+S2_SID],eax
	jne	.scan
	mov	edi,[r8+S2_SESS]
	ret
.scan:
	cmp	dword [r13+C2_AWAY],0
	je	.none
	lea	r8,[r13+C2_ST]
	mov	ecx,H2_MAXS
.next:
	cmp	[r8+S2_SID],eax
	jne	.skip
	mov	edi,[r8+S2_SESS]
	ret
.none:
	mov	edi,NIL
	ret
.skip:
	add	r8,S2_SIZE
	dec	ecx
	jnz	.next
	mov	edi,NIL
	ret

h2_in_settings:
	test	eax,eax
	jnz	h2_frame_in.protocol
	test	ecx,H2_ACK
	jz	.values
	test	esi,esi
	jnz	h2_frame_in.frame_size
	test	dword [r13+C2_FLAGS],C2F_CLIENT or C2F_SACKED
	jnz	.acked
	; the client has our window now: streams it opened before had the
	; default one (RFC 9113 6.9.2), they get ours
	or	dword [r13+C2_FLAGS],C2F_SACKED
	push	r12
	lea	r12,[r13+C2_ST]
	mov	ecx,H2_MAXS
.ack_stream:
	cmp	dword [r12+S2_SID],0
	je	.ack_next
	mov	eax,[r12+S2_SESS]
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	edx,[rax+S_GEN]
	cmp	edx,[r12+S2_GEN]
	jne	.ack_next
	mov	eax,[r12+S2_SESS]
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	rax,[rax+H_BUF]
	sub	dword [rax+HB_H2Q+Q_RWIN],65535 - H2_INIT_WIN
.ack_next:
	add	r12,S2_SIZE
	dec	ecx
	jnz	.ack_stream
	pop	r12
.acked:
	ret
.values:
	mov	eax,esi
	xor	edx,edx
	mov	edi,6
	div	edi
	test	edx,edx
	jnz	h2_frame_in.frame_size
.setting:
	test	esi,esi
	jz	.ack
	movzx	eax,word [r12]
	xchg	al,ah
	mov	edx,[r12+2]
	bswap	edx
	add	r12,6
	sub	esi,6
	cmp	eax,2				; ENABLE_PUSH
	jne	@f
	cmp	edx,1
	ja	h2_frame_in.protocol
	jmp	.setting
@@:
	cmp	eax,1				; HEADER_TABLE_SIZE: our encoder's at most
	jne	@f
	mov	[r13+C2_HTPEER],edx
	jmp	.setting
@@:
	cmp	eax,4				; INITIAL_WINDOW_SIZE
	jne	@f
	cmp	edx,0x7FFFFFFF
	ja	.flow
	mov	ecx,edx				; every stream's window moves by the difference
	sub	ecx,[r13+C2_PINIT]
	mov	[r13+C2_PINIT],edx
	call	h2_windows_shift
	jc	.flow
	jmp	.setting
@@:
	cmp	eax,3				; MAX_CONCURRENT_STREAMS (what a server allows us)
	jne	@f
	mov	[r13+C2_PMAXS],edx
	jmp	.setting
@@:
	cmp	eax,5				; MAX_FRAME_SIZE
	jne	.setting
	cmp	edx,16384
	jb	h2_frame_in.protocol
	cmp	edx,(1 shl 24) - 1
	ja	h2_frame_in.protocol
	mov	[r13+C2_PMAXF],edx
	jmp	.setting
.ack:
	call	h2_room
	cmp	eax,9 + H2_RESERVE
	jb	.calm
	xor	esi,esi
	mov	dl,H2F_SETTINGS
	mov	cl,H2_ACK
	xor	r8d,r8d
	call	h2_frame
	jmp	h2_unblock
.flow:
	mov	edx,H2E_FLOW
	jmp	h2_goaway
.calm:
	mov	edx,H2E_CALM			; it does not read what we send
	jmp	h2_goaway

; ecx = difference of the initial window: every stream's send window
; moves by it. CF when one would pass 2^31 - 1.
h2_windows_shift:
	push	r12
	lea	r12,[r13+C2_ST]
	mov	r9d,H2_MAXS
.next:
	cmp	dword [r12+S2_SID],0
	je	.skip
	mov	edi,[r12+S2_SESS]
	mov	eax,edi
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	lea	r10,[rax+H_H2SWIN]
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jz	@f
	mov	r10,[rax+H_BUF]
	add	r10,HB_U2 + U2_SWIN
@@:
	movsxd	rdx,dword [r10]
	movsxd	r8,ecx
	add	rdx,r8
	cmp	rdx,0x7FFFFFFF
	jg	.over
	mov	[r10],edx
.skip:
	add	r12,S2_SIZE
	dec	r9d
	jnz	.next
	pop	r12
	clc
	ret
.over:
	pop	r12
	stc
	ret

h2_in_ping:
	test	eax,eax
	jnz	h2_frame_in.protocol
	cmp	esi,8
	jne	h2_frame_in.frame_size
	test	ecx,H2_ACK
	jnz	.out
	call	h2_room
	cmp	eax,17 + H2_RESERVE
	jb	h2_in_settings.calm		; pings it does not read the answers to
	mov	esi,8
	mov	dl,H2F_PING
	mov	cl,H2_ACK
	xor	r8d,r8d
	call	h2_frame
	mov	rax,[r12]
	mov	[rdi],rax
.out:
	ret

; eax = stream: CF when it is idle (never opened): above the last stream
; the client opened (server mode), at or above our next id (client mode).
; Keeps everything but flags.
h2_idle_sid:
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.client
	cmp	eax,[r13+C2_LASTSID]
	ja	.idle
	clc
	ret
.client:
	cmp	eax,[r13+C2_NEXTSID]
	jae	.idle
	clc
	ret
.idle:
	stc
	ret

h2_in_window:
	cmp	esi,4
	jne	h2_frame_in.frame_size
	mov	edx,[r12]
	bswap	edx
	and	edx,0x7FFFFFFF
	test	eax,eax
	jnz	.stream
	test	edx,edx
	jz	h2_frame_in.protocol
	movsxd	rax,dword [r13+C2_SWIN]
	add	rax,rdx
	cmp	rax,0x7FFFFFFF
	jg	h2_in_settings.flow
	mov	[r13+C2_SWIN],eax
	jmp	h2_unblock
.stream:
	call	h2_idle_sid
	jc	h2_frame_in.protocol		; an idle stream
	push	rdx
	push	rax
	call	h2_find
	pop	rsi				; the stream id
	pop	rdx
	test	edx,edx			; an increment of 0: a stream error, closed
	jz	.reset				; or not (RFC 9113 6.9: RST_STREAM may go)
	cmp	edi,NIL
	je	.out				; closed already: ignored
	mov	eax,edi
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	lea	r9,[rax+H_H2SWIN]
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jz	@f
	mov	r9,[rax+H_BUF]			; client mode: the request's U2 area
	add	r9,HB_U2 + U2_SWIN
@@:
	movsxd	rcx,dword [r9]
	add	rcx,rdx
	cmp	rcx,0x7FFFFFFF
	jg	.flow
	mov	[r9],ecx
	jmp	h2_unblock
.reset:
	mov	edx,H2E_PROTOCOL
	jmp	h2_stream_reset
.flow:
	mov	edx,H2E_FLOW
	jmp	h2_stream_reset
.out:
	ret

h2_in_rst:
	test	eax,eax
	jz	h2_frame_in.protocol
	cmp	esi,4
	jne	h2_frame_in.frame_size
	call	h2_idle_sid
	jc	h2_frame_in.protocol		; an idle stream
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.client
	call	h2_rst_count
	jc	.calm
	push	rax
	call	h2_find
	pop	rsi
	cmp	edi,NIL
	je	.out
	mov	eax,edi				; the client cancelled it: nothing back
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	or	dword [rax+H_H2F],S2F_RST or S2F_END
	call	h2_stream_abort
.out:
	ret
.calm:
	mov	edx,H2E_CALM			; rapid reset
	jmp	h2_goaway
.client:
	; the server reset one of our requests: it fails
	call	h2_find
	cmp	edi,NIL
	je	.out
	push	rbp
	mov	ebp,edi
	push	rdi
	call	h2_untable
	pop	rdi
	pop	rbp
	jmp	h2u_fail

; counts a reset the client caused; CF past the budget for this second
h2_rst_count:
	mov	ecx,[g_tick]
	cmp	ecx,[r13+C2_RSTT]
	je	@f
	mov	[r13+C2_RSTT],ecx
	mov	dword [r13+C2_RSTN],0
@@:
	inc	dword [r13+C2_RSTN]
	cmp	dword [r13+C2_RSTN],H2_RST_BUDGET
	ja	.over
	clc
	ret
.over:
	stc
	ret

h2_in_data:
	test	eax,eax
	jz	h2_frame_in.protocol
	; the whole frame, padding included, counts against the windows
	mov	edx,[r13+C2_RWIN]
	sub	edx,esi
	js	h2_in_settings.flow
	mov	[r13+C2_RWIN],edx
	add	[r13+C2_ROWED],esi
	mov	r9d,esi				; the frame's length
	push	rax
	push	r9
	call	h2_unpad
	pop	r9
	pop	rax
	jc	h2_frame_in.protocol
	push	r9
	push	rcx
	push	rsi
	push	rax
	call	h2_find
	pop	rax
	pop	rsi
	pop	rcx
	pop	rdx				; the frame's length
	cmp	edi,NIL
	je	.closed
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.client
	call	h2_stream_data
	jmp	h2_conn_credit
.client:
	call	h2u_data
	jmp	h2_conn_credit
.closed:
	call	h2_idle_sid
	jc	h2_frame_in.protocol		; an idle stream
	mov	esi,eax
	mov	edx,H2E_CLOSED
	call	h2_out_rst
	jmp	h2_conn_credit

; connection credit given back in batches
h2_conn_credit:
	cmp	dword [r13+C2_ROWED],H2_CONN_WIN / 4
	jb	.out
	xor	esi,esi
	mov	edx,[r13+C2_ROWED]
	call	h2_out_window
	jc	.out
	mov	eax,[r13+C2_ROWED]
	add	[r13+C2_RWIN],eax
	mov	dword [r13+C2_ROWED],0
.out:
	ret

; DATA for a stream: edi = its session, eax = stream id, r12 = content,
; esi = its length, edx = the frame's length (padding included), ecx =
; flags. Appended to its request queue (chunk-framed when it has no
; content-length); a receive parked there is served.
h2_stream_data:
	push	rbx
	push	rbp
	push	r12
	push	r14
	push	r15
	mov	ebp,eax				; stream id
	mov	ebx,edi
	h_rec
	mov	r14,[r15+H_BUF]
	add	r14,HB_H2Q			; r14 = the queue
	test	dword [r15+H_H2F],S2F_RST
	jnz	.done				; reset: dropped
	cmp	dword [r14+Q_ENDED],0
	jne	.closed				; DATA after END_STREAM
	sub	[r14+Q_RWIN],edx
	js	.flow
	sub	edx,esi				; padding: credited back at once
	add	[r14+Q_PEND],edx
	add	[r14+Q_GOT],rsi
	mov	r8,[r14+Q_CLEN]
	cmp	r8,-1
	je	@f
	cmp	[r14+Q_GOT],r8
	ja	.malformed			; more than its content-length
@@:
	; room: content, chunk framing, the last chunk
	push	rcx
	push	rsi
	call	h2q_compact			; (its copy takes rsi, rdi, rcx)
	pop	rsi
	pop	rcx
	mov	eax,[r14+Q_LEN]
	lea	eax,[rax+rsi+32]
	cmp	eax,H2Q_CAP
	ja	.flow				; beyond what its window allows
	add	[r14+Q_PEND],esi
	test	esi,esi
	jz	.end
	cmp	dword [r14+Q_CHUNKED],0
	je	.raw
	push	rcx
	push	rsi
	mov	eax,[r14+Q_LEN]
	lea	rdi,[r14+Q_DATA+rax]
	mov	eax,esi
	call	fmt_hex32
	mov	word [rdi],0x0A0D
	add	rdi,2
	lea	rax,[r14+Q_DATA]
	sub	rdi,rax
	mov	[r14+Q_LEN],edi
	pop	rsi
	pop	rcx
.raw:
	mov	eax,[r14+Q_LEN]
	lea	rdi,[r14+Q_DATA+rax]
	add	[r14+Q_LEN],esi
	push	rcx
	mov	rcx,rsi
	mov	rsi,r12
	rep	movsb
	pop	rcx
	cmp	dword [r14+Q_CHUNKED],0
	je	.end
	mov	word [rdi],0x0A0D
	add	dword [r14+Q_LEN],2
.end:
	test	ecx,H2_END_STREAM
	jz	.serve
	mov	dword [r14+Q_ENDED],1
	mov	r8,[r14+Q_CLEN]
	cmp	r8,-1
	je	@f
	cmp	[r14+Q_GOT],r8
	jne	.malformed			; less than its content-length
@@:
	cmp	dword [r14+Q_CHUNKED],0
	je	.serve
	mov	eax,[r14+Q_LEN]			; the last chunk: "0\r\n\r\n"
	mov	dword [r14+Q_DATA+rax],0x0D0A0D30
	mov	byte [r14+Q_DATA+rax+4],10
	add	dword [r14+Q_LEN],5
.serve:
	call	h2q_serve
.done:
	pop	r15
	pop	r14
	pop	r12
	pop	rbp
	pop	rbx
	ret
.closed:
	mov	edx,H2E_CLOSED
	jmp	.reset
.flow:
	mov	edx,H2E_FLOW
	jmp	.reset
.malformed:
	mov	edx,H2E_PROTOCOL
.reset:
	mov	esi,ebp
	mov	edi,ebx				; (rdi went to the copies)
	pop	r15
	pop	r14
	pop	r12
	pop	rbp
	pop	rbx
	jmp	h2_stream_reset

; ebx = stream, r14 = its queue: what was read leaves the front
h2q_compact:
	mov	eax,[r14+Q_OFF]
	test	eax,eax
	jz	.out
	mov	ecx,[r14+Q_LEN]
	sub	ecx,eax
	mov	[r14+Q_LEN],ecx
	mov	dword [r14+Q_OFF],0
	lea	rdi,[r14+Q_DATA]
	lea	rsi,[rdi+rax]
	rep	movsb
.out:
	ret

; ebx = stream, r15 = its record, r14 = its queue: a receive parked there
; gets what the queue holds
h2q_serve:
	test	dword [r15+H_FLAGS],HX_DUPLEX
	jnz	http_duplex_pump		; the body goes upstream beside the response
	test	dword [r15+H_FLAGS],HX_H2TUN
	jnz	http_h2tun_pump			; WebSocket bytes, to the backend
	cmp	dword [r14+Q_WAIT],0
	je	.out
	mov	ecx,[r14+Q_LEN]
	sub	ecx,[r14+Q_OFF]
	jnz	.give
	cmp	dword [r14+Q_ENDED],0
	je	.out
.give:
	mov	dword [r14+Q_WAIT],0
	mov	rdi,[r14+Q_DST]
	mov	esi,[r14+Q_ROOM]
	jmp	h2s_take
.out:
	ret

; edi = stream session, esi = stream id, edx = error: RST_STREAM it and
; end its exchange
h2_stream_reset:
	; a reset the client made us send counts as one it sent (MadeYouReset,
	; CVE-2025-8671: a WINDOW_UPDATE of 0 on each stream it opens has the
	; server open, answer and reset them as fast as rapid reset did)
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	@f
	push	rcx
	call	h2_rst_count
	pop	rcx
	jc	.calm
@@:
	push	rdi
	call	h2_out_rst
	pop	rdi
	cmp	edi,NIL
	je	.out
	mov	eax,edi
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	or	dword [rax+H_H2F],S2F_RST or S2F_END
	jmp	h2_stream_abort
.out:
	ret
.calm:
	mov	edx,H2E_CALM
	jmp	h2_goaway

; edi = stream session: its exchange stops (the connection code goes on)
h2_stream_abort:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	call	session_close
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; ------------------------------------------------------- header blocks

h2_in_headers:
	test	eax,eax
	jz	h2_frame_in.protocol
	test	eax,1
	jz	h2_frame_in.protocol		; client streams are odd
	push	rax
	call	h2_unpad
	pop	rax
	jc	h2_frame_in.protocol
	test	ecx,H2_PRIO
	jz	@f
	cmp	esi,5
	jb	h2_frame_in.frame_size
	mov	edx,[r12]			; a stream cannot depend on itself
	bswap	edx
	and	edx,0x7FFFFFFF
	cmp	edx,eax
	je	.self
	add	r12,5
	sub	esi,5
@@:
	mov	dword [r13+C2_HBLEN],0
	mov	dword [r13+C2_HBN],0
	mov	edx,ecx
	and	edx,H2_END_STREAM
	mov	[r13+C2_HBEND],edx
	call	h2_hb_add
	jc	.calm
	test	ecx,H2_END_HEADERS
	jnz	h2_block_done
	mov	[r13+C2_HBSID],eax
	ret
.self:
	mov	esi,eax
	mov	edx,H2E_PROTOCOL
	mov	edi,NIL
	jmp	h2_stream_reset
.calm:
	mov	edx,H2E_CALM
	jmp	h2_goaway

h2_in_cont:
	cmp	dword [r13+C2_HBSID],0
	je	h2_frame_in.protocol		; no header block to continue
	inc	dword [r13+C2_HBN]
	cmp	dword [r13+C2_HBN],H2_CONT_MAX
	ja	h2_in_headers.calm		; a CONTINUATION flood
	call	h2_hb_add
	jc	h2_in_headers.calm
	test	ecx,H2_END_HEADERS
	jz	.out
	mov	dword [r13+C2_HBSID],0
	jmp	h2_block_done
.out:
	ret

; r12/esi = a fragment: appended to the header block. CF when the block
; would be larger than we take. Keeps eax, ecx.
h2_hb_add:
	mov	edx,[r13+C2_HBLEN]
	lea	edi,[rdx+rsi]
	cmp	edi,H2_HBCAP
	ja	.big
	mov	[r13+C2_HBLEN],edi
	push	rcx
	lea	rdi,[r14+HB_H2HB+rdx]
	mov	ecx,esi
	mov	rsi,r12
	call	copy_rep
	pop	rcx
	clc
	ret
.big:
	stc
	ret

; The worker's memos of HTTP/1.1 heads: H1M_N of them, the oldest replaced.
H1M_N		:= 4
bss
	align 64
	g_h1m		rb H1M_N * H2P_SIZE
	g_h1m_next	rd 1
	g_h1m_hit	rq 1			; h1m_prefix's last match (0 none)
	g_h1m_hitp	rq 1			; and the text it was for
	g_h1m_hits	rd 1			; and whose
end bss

; r12 = a head's text, r13d = its length: ZF set and r14 = the memo whose
; text it is; else ZF clear and r14 = the one to replace, made invalid.
; Clobbers rax, rcx, rsi, rdi.
h1m_find:
	mov	r14,[g_h1m_hit]			; h1_head_end's match, for this text
	test	r14,r14
	jz	.look
	mov	qword [g_h1m_hit],0
	cmp	r12,[g_h1m_hitp]
	jne	.look
	cmp	ebx,[g_h1m_hits]
	jne	.look
	cmp	r13d,[r14+H2P_TLEN]
	jne	.look
	cmp	dword [r14+H2P_VALID],0
	je	.look
	cmp	eax,eax				; (ZF)
	ret
.look:
	lea	r14,[g_h1m]
	mov	eax,H1M_N
.next:
	cmp	dword [r14+H2P_VALID],0
	je	.skip
	cmp	r13d,[r14+H2P_TLEN]
	jne	.skip
	push	rax
	mov	rsi,r12
	lea	rdi,[r14+H2P_TEXT]
	mov	ecx,r13d
	call	mem_same
	pop	rax
	je	.out
.skip:
	add	r14,H2P_SIZE
	dec	eax
	jnz	.next
	mov	eax,[g_h1m_next]
	lea	ecx,[rax+1]
	and	ecx,H1M_N-1
	mov	[g_h1m_next],ecx
	imul	eax,eax,H2P_SIZE
	lea	r14,[g_h1m+rax]
	mov	dword [r14+H2P_VALID],0
	test	r14,r14				; (ZF clear)
.out:
	ret

; h1_head_end's: the memo whose text the bytes (rdi, esi of them) start
; with: CF clear and ecx = its length; else CF. Keeps rdi, rsi.
h1m_prefix:
	push	r14
	lea	r14,[g_h1m]
	mov	edx,H1M_N
.next:
	cmp	dword [r14+H2P_VALID],0
	je	.skip
	mov	ecx,[r14+H2P_TLEN]
	cmp	ecx,esi
	ja	.skip
	push	rdi
	push	rsi
	mov	rsi,rdi
	lea	rdi,[r14+H2P_TEXT]
	call	mem_same
	pop	rsi
	pop	rdi
	je	.found
.skip:
	add	r14,H2P_SIZE
	dec	edx
	jnz	.next
	pop	r14
	stc
	ret
.found:
	mov	ecx,[r14+H2P_TLEN]
	mov	[g_h1m_hit],r14			; (http_parse_head: no second compare)
	mov	[g_h1m_hitp],rdi
	mov	[g_h1m_hits],ebx
	pop	r14
	clc
	ret

; http_parse_request for http_request (same registers: rdi = the head, esi =
; its length, rdx = the message; eax = 0 or HE_*), ebx/r15 the session. A
; stream whose head was made from its connection's H2T (S2F_TM), and whose
; text is the head the connection last had parsed (H2P), is given that
; parse, its pointers moved to this head; a successful parse of such a head
; is kept (an HTTP/3 stream likewise: H3F_TM, its connection's QM_H3P).
; Anything else is parsed. H_H2F is a stream's only: an HTTP/1 session never
; writes it, and a slot that was a stream before keeps its old value (found
; by the check build, 2026-12-05: a reused slot took an HTTP/1 request into
; the memo of the stream's old connection, and wrote its parse there).
http_parse_head:
	sess_ptr
	test	dword [rax+S_FLAGS],SF_H2S or SF_H3S
	jnz	.stream
	; HTTP/1.1: the heads the worker parsed last (g_h1m, H1M_N of them). A
	; keep-alive or pipelining client sends the same heads again and again,
	; and so do many clients of one kind: the same text is the same message,
	; whoever sent it. (In each session's buffer, at HB_H1P, it was a cold
	; line or two a request under load, and one head only: a client that
	; goes round three missed it.)
	push	rbx
	push	r12
	push	r13
	push	r14
	push	rbp
	mov	r12,rdi
	mov	r13d,esi
	mov	rbp,rdx
	call	h1m_find			; r14 = the worker's memo of this text, ZF
	je	.same				; (else the entry to take, made invalid)
	jmp	.parse_keep
.stream:
	test	dword [r15+H_H2F],S2F_TM
	jz	http_parse_request
	push	rbx
	push	r12
	push	r13
	push	r14
	push	rbp
	mov	r12,rdi
	mov	r13d,esi
	mov	rbp,rdx
	; the connection's buffer, when it is still the stream's
	mov	ebx,[r15+H_H2C]
	sess_ptr
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r15+H_H2CG]
	jne	.parse_plain
	test	dword [rax+S_FLAGS],SF_H2C
	jnz	.on_h2
	test	dword [rax+S_FLAGS],SF_QC	; an HTTP/3 stream (H_H3C = H_H2C)
	jz	.parse_plain
	push	r15
	mov	r15d,ebx
	shl	r15,HB_SHIFT
	add	r15,[g_hbuf_base]
	call	qe_ptr
	pop	r15
	lea	r14,[rax+QM_H3P-QE_OFF]		; r14 = its H2P
	jmp	.memo
.on_h2:
	mov	r14d,ebx
	shl	r14,HB_SHIFT
	add	r14,[g_hbuf_base]
	add	r14,HB_H2P			; r14 = H2P
.memo:
	cmp	dword [r14+H2P_VALID],0
	je	.parse_keep
	cmp	r13d,[r14+H2P_TLEN]
	jne	.parse_keep
	mov	rsi,r12
	lea	rdi,[r14+H2P_TEXT]
	mov	ecx,r13d
	call	mem_same
	jne	.parse_keep
.same:
	; the same text: its message, moved here
	lea	rsi,[r14+H2P_HM]
	mov	rdi,rbp
	mov	ecx,[rsi+HM_NHDR]
	shl	ecx,5				; (HF_SIZE)
	add	ecx,HM_HDRS
	call	copy_small
	add	[rbp+HM_METHOD],r12
	add	[rbp+HM_TARGET],r12
	mov	ecx,[rbp+HM_NHDR]
	lea	rdx,[rbp+HM_HDRS]
@@:
	test	ecx,ecx
	jz	@f
	add	[rdx+HF_NAME],r12
	add	[rdx+HF_VALUE],r12
	add	rdx,HF_SIZE
	dec	ecx
	jmp	@b
@@:
	xor	eax,eax
	jmp	.out
.parse_keep:
	mov	dword [r14+H2P_VALID],0
	mov	rdi,r12
	mov	esi,r13d
	mov	rdx,rbp
	push	rbp
	push	rbp				; (16-aligned)
	call	http_parse_request
	pop	rbp
	pop	rbp
	test	eax,eax
	jnz	.out
	cmp	r13d,H2P_TCAP
	ja	.out
	mov	ecx,[rbp+HM_NHDR]
	cmp	ecx,H2P_HMAX
	ja	.out
	; every pointer in the text: kept as offsets
	lea	r8,[r12+r13]
	mov	rax,[rbp+HM_METHOD]
	call	.within
	jc	.out
	mov	rax,[rbp+HM_TARGET]
	call	.within
	jc	.out
	lea	rdx,[rbp+HM_HDRS]
@@:
	test	ecx,ecx
	jz	@f
	mov	rax,[rdx+HF_NAME]
	call	.within
	jc	.out
	mov	rax,[rdx+HF_VALUE]
	call	.within
	jc	.out
	add	rdx,HF_SIZE
	dec	ecx
	jmp	@b
@@:
	mov	rsi,rbp
	lea	rdi,[r14+H2P_HM]
	mov	ecx,[rbp+HM_NHDR]
	shl	ecx,5
	add	ecx,HM_HDRS
	rep	movsb
	sub	[r14+H2P_HM+HM_METHOD],r12
	sub	[r14+H2P_HM+HM_TARGET],r12
	mov	ecx,[rbp+HM_NHDR]
	lea	rdx,[r14+H2P_HM+HM_HDRS]
@@:
	test	ecx,ecx
	jz	@f
	sub	[rdx+HF_NAME],r12
	sub	[rdx+HF_VALUE],r12
	add	rdx,HF_SIZE
	dec	ecx
	jmp	@b
@@:
	mov	rsi,r12
	lea	rdi,[r14+H2P_TEXT]
	mov	ecx,r13d
	rep	movsb
	mov	[r14+H2P_TLEN],r13d
	mov	dword [r14+H2P_VALID],1
	xor	eax,eax
	jmp	.out
.parse_plain:
	mov	rdi,r12
	mov	esi,r13d
	mov	rdx,rbp
	call	http_parse_request
.out:
	pop	rbp
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret
; rax in [r12, r8]: CF clear
.within:
	cmp	rax,r12
	jb	.outside
	cmp	rax,r8
	ja	.outside
	clc
	ret
.outside:
	stc
	ret

; h2_rq_keep, before H2Q changes: the memo it holds (with its head, H2T)
; into H2C's next entry. c2 registers. Keeps all but rax, rcx, rsi, rdi.
h2_h2c_save:
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.out
	cmp	dword [r14+HB_H2RQ+H2Q_VALID],0
	je	.out
	cmp	dword [r14+HB_H2T+H2T_VALID],0
	je	.out
	mov	eax,[r14+HB_H2C]		; the entry
	inc	eax
	cmp	eax,H2C_N
	jb	@f
	xor	eax,eax
@@:
	mov	[r14+HB_H2C],eax
	imul	eax,eax,H2C_E
	lea	rdi,[r14+HB_H2C+H2C_ENT+rax]
	lea	rsi,[r14+HB_H2RQ]
	call	h2_h2c_copy
.out:
	ret

; rsi = an H2Q (its H2T after it, at H2Q_SIZE), rdi = where: the used bytes
; of both copied. Keeps all but rax, rcx, rsi, rdi.
h2_h2c_copy:
	push	rsi
	push	rdi
	mov	ecx,[rsi+H2Q_BLEN]
	add	ecx,H2Q_BLOCK
	call	copy_small
	pop	rdi
	pop	rsi
	; (H2T: HB_H2T follows HB_H2RQ at H2Q_SIZE, as in an entry)
	add	rsi,H2Q_SIZE
	add	rdi,H2Q_SIZE
	mov	ecx,[rsi+H2T_LEN]
	add	ecx,H2T_TEXT
	jmp	copy_small

; h2_block_done, a new stream's block not the last one: CF clear when it is
; one of H2C's (the same bytes, the decoder's table as that left it): that
; entry and the last one's change places, ecx = its fields (not decoded:
; H2Q_NOFLD, its head comes from H2T). c2 registers. Keeps rbx, r12-r15.
h2_h2c_find:
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.no
	mov	ecx,[r13+C2_HBLEN]
	cmp	ecx,H2Q_BCAP
	ja	.no
	mov	eax,[r14+HB_H2HP+HPD_GEN]
	lea	rdx,[r14+HB_H2RQ]		; the last one, its fields gone (a swap):
	cmp	dword [rdx+H2Q_VALID],0		; its head still
	je	.cache
	cmp	[rdx+H2Q_BLEN],ecx
	jne	.cache
	cmp	[rdx+H2Q_GEN],eax
	jne	.cache
	cmp	dword [rdx+H2Q_SIZE+H2T_VALID],0
	je	.cache
	push	rax
	push	rcx
	lea	rsi,[r14+HB_H2HB]
	lea	rdi,[rdx+H2Q_BLOCK]
	call	mem_same
	pop	rcx
	pop	rax
	jne	.cache
	mov	ecx,[r14+HB_H2RQ+H2Q_NF]
	clc
	ret
.cache:
	push	rbp
	xor	ebp,ebp
.entry:
	cmp	ebp,H2C_N
	jae	.none
	imul	edx,ebp,H2C_E
	lea	rdx,[r14+HB_H2C+H2C_ENT+rdx]
	inc	ebp
	cmp	dword [rdx+H2Q_VALID],0
	je	.entry
	cmp	[rdx+H2Q_BLEN],ecx
	jne	.entry
	cmp	[rdx+H2Q_GEN],eax
	jne	.entry
	cmp	dword [rdx+H2Q_SIZE+H2T_VALID],0
	je	.entry
	push	rax
	push	rcx
	push	rdx
	lea	rsi,[r14+HB_H2HB]
	lea	rdi,[rdx+H2Q_BLOCK]
	call	mem_same
	pop	rdx
	pop	rcx
	pop	rax
	jne	.entry
	; found: it and the last one change places (through the scratch)
	push	rdx
	lea	rsi,[r14+HB_H2RQ]
	lea	rdi,[g_h2c_tmp]
	mov	eax,[rsi+H2Q_VALID]
	call	h2_h2c_copy
	mov	rsi,[rsp]
	lea	rdi,[r14+HB_H2RQ]
	call	h2_h2c_copy
	pop	rdi
	lea	rsi,[g_h2c_tmp]
	cmp	dword [rsi+H2Q_VALID],0
	je	.no_last
	cmp	dword [rsi+H2Q_SIZE+H2T_VALID],0
	je	.no_last
	call	h2_h2c_copy
	jmp	.swapped
.no_last:
	mov	dword [rdi+H2Q_VALID],0
.swapped:
	mov	dword [r14+HB_H2RQ+H2Q_NOFLD],1
	mov	ecx,[r14+HB_H2RQ+H2Q_NF]
	pop	rbp
	clc
	ret
.none:
	pop	rbp
.no:
	stc
	ret

; h2_block_done's memo (HB_H2RQ), a server's connection: CF clear when the
; block (HB_H2HB, C2_HBLEN) is the last one decoded and the decoder's table is
; as that left it: ecx = its fields (in HB_H2FLD still). c2 registers. Keeps
; all but rax, rcx, rdx, rsi, rdi, flags.
h2_rq_same:
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.no
	lea	rdx,[r14+HB_H2RQ]
	cmp	dword [rdx+H2Q_VALID],0
	je	.no
	cmp	dword [rdx+H2Q_NOFLD],0		; (its fields are not in HB_H2FLD:
	jne	.no				; h2_h2c_find, for a new stream only)
	mov	ecx,[r13+C2_HBLEN]
	cmp	ecx,[rdx+H2Q_BLEN]
	jne	.no
	mov	eax,[r14+HB_H2HP+HPD_GEN]
	cmp	eax,[rdx+H2Q_GEN]
	jne	.no
	lea	rsi,[r14+HB_H2HB]
	lea	rdi,[rdx+H2Q_BLOCK]
	call	mem_same
	jne	.no
	mov	ecx,[rdx+H2Q_NF]
	clc
	ret
.no:
	stc
	ret

; after a decode: eax = hpack_decode's result, ecx = the fields, edx = the
; decoder's HPD_GEN before it. The block kept when it decoded whole and
; changed nothing in the table; otherwise the memo no longer says what
; HB_H2FLD holds. Keeps eax, ecx.
h2_rq_keep:
	push	rax
	push	rcx
	push	rsi
	push	rdi
	call	h2_h2c_save			; the last one's, kept in H2C
	lea	rdi,[r14+HB_H2RQ]
	mov	dword [rdi+H2Q_VALID],0
	mov	dword [rdi+H2Q_NOFLD],0
	mov	dword [r14+HB_H2T+H2T_VALID],0	; (its head was made of the fields before)
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	.out
	test	eax,eax
	jnz	.out
	cmp	edx,[r14+HB_H2HP+HPD_GEN]
	jne	.out
	mov	eax,[r13+C2_HBLEN]
	cmp	eax,H2Q_BCAP
	ja	.out
	mov	[rdi+H2Q_BLEN],eax
	mov	[rdi+H2Q_GEN],edx
	mov	[rdi+H2Q_NF],ecx
	mov	ecx,eax
	lea	rsi,[r14+HB_H2HB]
	push	rdi
	add	rdi,H2Q_BLOCK
	call	copy_rep
	pop	rdi
	mov	dword [rdi+H2Q_VALID],1
.out:
	pop	rdi
	pop	rsi
	pop	rcx
	pop	rax
	ret

; rsi, rdi = two areas of ecx bytes: ZF set when they are the same. 32 at a
; time (the last 32 over what came before). Clobbers rax, rcx.
mem_same:
	push	rdx
	xor	edx,edx
	cmp	ecx,32
	jb	.small
.v:
	lea	eax,[rdx+32]
	cmp	eax,ecx
	jbe	@f
	mov	edx,ecx
	sub	edx,32
@@:
	vmovdqu	ymm0,[rsi+rdx]
	vpcmpeqb ymm0,ymm0,[rdi+rdx]
	vpmovmskb eax,ymm0
	cmp	eax,-1
	jne	.diff
	add	edx,32
	cmp	edx,ecx
	jb	.v
	vzeroupper
	xor	eax,eax				; ZF
	pop	rdx
	ret
.diff:
	vzeroupper
	pop	rdx
	ret				; ZF clear
.small:
	cmp	edx,ecx
	jae	.eq
	mov	al,[rsi+rdx]
	cmp	al,[rdi+rdx]
	jne	.ne
	inc	edx
	jmp	.small
.eq:
	xor	eax,eax
	pop	rdx
	ret
.ne:
	pop	rdx
	ret

; eax = stream: its header block is complete. Decoded (always, for the
; table's sake); a new stream, or trailers of an open one.
h2_block_done:
	push	r12
	mov	r12d,eax			; the stream id
	call	h2d_conn_ok			; answered from its fields (h2d.inc):
	jnc	.decode				; decoded, never a memo's text
	call	h2_rq_same			; the same block as the last: decoded already
	jnc	.decoded
	cmp	r12d,[r13+C2_LASTSID]		; a new stream's: one of those before
	jbe	.decode
	call	h2_h2c_find
	jnc	.decoded
.decode:
	sub	rsp,HPO_SIZE
	lea	rax,[r14+HB_H2FLD]		; where it decodes to
	mov	[rsp+HPO_FIELDS],rax
	mov	dword [rsp+HPO_FMAX],H2_MAXFIELDS
	lea	rax,[r14+HB_H2STR]
	mov	[rsp+HPO_BUF],rax
	mov	dword [rsp+HPO_BCAP],H2_STRCAP
	lea	rdi,[r14+HB_H2HP]
	lea	rsi,[r14+HB_H2HB]
	mov	edx,[r13+C2_HBLEN]
	mov	rcx,rsp
	push	qword [r14+HB_H2HP+HPD_GEN]	; (the table before it)
	call	hpack_decode
	pop	rdx
	mov	ecx,[rsp+HPO_COUNT]
	add	rsp,HPO_SIZE
	call	h2_rq_keep
	cmp	eax,HPE_COMPRESSION
	je	.compression
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jz	.server
	test	eax,eax
	jnz	.calm				; a backend's head larger than we take
	jmp	@f
.server:
	cmp	eax,HPE_TOO_BIG
	je	.too_big			; (decoded to its end: the table is right)
	test	eax,eax
	jnz	.calm				; a bomb: stopped mid-block
	jmp	.decoded
@@:
	mov	eax,r12d			; client mode: a response's head or trailers
	call	h2u_block_done
	jmp	.out
.decoded:
	push	rcx
	mov	eax,r12d
	call	h2_find
	pop	rcx
	cmp	edi,NIL
	jne	.trailers
	cmp	r12d,[r13+C2_LASTSID]
	jbe	.closed_stream
	mov	[r13+C2_LASTSID],r12d
	test	dword [r13+C2_FLAGS],C2F_PEERGONE or C2F_DRAIN
	jnz	.refuse				; (after our GOAWAY: REFUSED_STREAM, safe to send again)
	cmp	dword [r13+C2_NSTR],H2_MAX_OPEN
	jae	.refuse
	cmp	qword [g_mg_hi],0		; a cgroup memory limit: near it, refused
	je	.mem_ok				; (memguard.inc)
	inc	dword [g_mg_count]
	test	dword [g_mg_count],MG_EVERY - 1
	jnz	@f
	push	rcx
	call	mg_check
	pop	rcx
@@:
	cmp	dword [g_mg_tight],0
	jne	.refuse
.mem_ok:
	; a client that gives streams no window at all (INITIAL_WINDOW_SIZE 0)
	; while one of its answers already waits for some: a new stream refused
	; (REFUSED_STREAM: it may send it again) instead of answered into memory
	; to wait as well (window-stall: 64 streams of a large answer on each of
	; 32768 connections took the box's CPUs for seconds, and memory)
	cmp	dword [r13+C2_PINIT],0
	jne	@f
	cmp	dword [r13+C2_BLKH],0
	jne	.refuse
@@:
	mov	edi,ecx				; how many fields
	mov	esi,r12d
	push	rcx
	call	h2d_conn_ok			; (h2d.inc)
	pop	rcx
	jc	.stream
	call	h2d_try
	jnc	.out
.stream:
	call	h2_stream_new
	jmp	.out
.trailers:
	; on a stream the client ended already: STREAM_CLOSED, whatever it holds
	mov	eax,edi
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	rax,[rax+H_BUF]
	cmp	dword [rax+HB_H2Q+Q_ENDED],0
	je	@f
	mov	esi,r12d
	mov	edx,H2E_CLOSED
	call	h2_stream_reset
	jmp	.out
@@:
	; trailers end the request (their fields are not passed on), and carry
	; no pseudo-field
	cmp	dword [r13+C2_HBEND],0
	je	.malformed
	push	rdi
	xor	r8d,r8d
.trailer_field:
	cmp	r8d,ecx
	jae	.trailers_ok
	imul	eax,r8d,HP_SIZE
	mov	rax,[r14+HB_H2FLD+rax+HP_NAME]
	inc	r8d
	cmp	byte [rax],':'
	jne	.trailer_field
	pop	rdi
	jmp	.malformed
.trailers_ok:
	pop	rdi
	mov	eax,r12d
	xor	esi,esi
	xor	edx,edx
	mov	ecx,H2_END_STREAM
	call	h2_stream_data			; edi = the stream's session
	jmp	.out
.malformed:
	mov	esi,r12d
	mov	edx,H2E_PROTOCOL
	call	h2_stream_reset
	jmp	.out
.closed_stream:
	mov	edx,H2E_PROTOCOL		; not above the last stream it opened
	call	h2_goaway
	jmp	.out
.refuse:
	mov	esi,r12d
	mov	edx,H2E_REFUSED
	call	h2_out_rst
	jmp	.out
.compression:
	mov	edx,H2E_COMPRESSION
	call	h2_goaway
	jmp	.out
.too_big:
	; a head larger than we take, on this stream only: 431 for a new one (and
	; the rest of its body refused), its trailers too large reset an open one
	mov	eax,r12d
	call	h2_find
	cmp	edi,NIL
	je	@f
	mov	esi,r12d
	mov	edx,H2E_CALM
	call	h2_stream_reset
	jmp	.out
@@:
	cmp	r12d,[r13+C2_LASTSID]
	jbe	.closed_stream
	mov	[r13+C2_LASTSID],r12d
	mov	esi,r12d
	call	h2_out_431
	cmp	dword [r13+C2_HBEND],0
	jne	.out
	mov	esi,r12d			; it was to send a body: not wanted
	xor	edx,edx				; (NO_ERROR, RFC 9113 8.1)
	call	h2_out_rst
	jmp	.out
.calm:
	mov	edx,H2E_CALM
	call	h2_goaway
.out:
	pop	r12
	ret

; ------------------------------------------------------------ streams

; A new stream: edi = its decoded fields (HB_H2FLD), esi = its id. The
; request is checked (RFC 9113 8.3), written as an HTTP/1.1 head into a
; new session's queue, and that session starts its exchange. A malformed
; request is reset; no session left is REFUSED_STREAM. c2 registers.
H2N_FIELDS	:= 0
H2N_SID		:= 4
H2N_METHOD	:= 8				; q, then its length at +16 (for the pseudo fields)
H2N_PATH	:= 24
H2N_AUTH	:= 40
H2N_SCHEME	:= 56
H2N_SESS	:= 72
H2N_HAVEHOST	:= 76
H2N_CLEN	:= 80				; q
H2N_PROTO	:= 96				; q, then its length at +104
H2N_WS		:= 112				; d: 1 for WebSocket over the stream
H2N_KEY		:= 120				; 16 bytes: its Sec-WebSocket-Key
H2N_TM		:= 136				; d: 1 when its head is H2T's
H2N_PRIO	:= 140				; d: its priority field's byte (prio.inc), 0 none
H2N_SIZE	:= 144
h2_stream_new:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	sub	rsp,H2N_SIZE
	mov	[rsp+H2N_FIELDS],edi
	mov	[rsp+H2N_SID],esi
	xor	eax,eax
	mov	[rsp+H2N_METHOD],rax
	mov	[rsp+H2N_PATH],rax
	mov	[rsp+H2N_AUTH],rax
	mov	[rsp+H2N_SCHEME],rax
	mov	[rsp+H2N_HAVEHOST],eax
	mov	[rsp+H2N_PROTO],rax
	mov	[rsp+H2N_WS],eax
	mov	qword [rsp+H2N_CLEN],-1
	mov	[rsp+H2N_TM],eax
	mov	[rsp+H2N_PRIO],eax
	; the fields of the last head made (H2T): checked then, the same head
	cmp	dword [r14+HB_H2RQ+H2Q_VALID],0
	je	.fields_new
	cmp	dword [r14+HB_H2T+H2T_VALID],0
	je	.fields_new
	mov	eax,[r13+C2_HBEND]
	cmp	eax,[r14+HB_H2T+H2T_HBEND]
	jne	.fields_new
	mov	rax,[r14+HB_H2T+H2T_CLEN]
	mov	[rsp+H2N_CLEN],rax
	mov	eax,[r14+HB_H2T+H2T_PRIO]
	mov	[rsp+H2N_PRIO],eax
	mov	dword [rsp+H2N_TM],1
	jmp	.alloc
.fields_new:
	; the fields: pseudo ones first, each once, names lower case, no
	; connection-specific ones, values without CR, LF or NUL
	xor	ebp,ebp				; index
	xor	r12d,r12d			; 1 once a regular field was seen
.check:
	cmp	ebp,[rsp+H2N_FIELDS]
	jae	.checked
	imul	eax,ebp,HP_SIZE
	lea	r8,[r14+HB_H2FLD+rax]
	inc	ebp
	mov	rsi,[r8+HP_VALUE]		; the value
	mov	ecx,[r8+HP_VLEN]
	call	ctl_scan
	jc	.malformed
	mov	rsi,[r8+HP_NAME]
	mov	ecx,[r8+HP_NLEN]
	test	ecx,ecx
	jz	.malformed
	cmp	byte [rsi],':'
	je	.pseudo
	mov	r12d,1
	xor	edx,edx				; the name: lower-case token characters
@@:
	movzx	eax,byte [rsi+rdx]
	cmp	al,'A'
	jb	.namechar
	cmp	al,'Z'
	jbe	.malformed
.namechar:
	cmp	al,' '
	jbe	.malformed
	cmp	al,':'
	je	.malformed
	cmp	al,127
	jae	.malformed
	inc	edx
	cmp	edx,ecx
	jb	@b
	; connection-specific fields are malformed in HTTP/2
	push	r8
	mov	rdi,rsi
	mov	esi,ecx
	lea	rdx,[.n_conn]
	call	h2_name_in
	pop	r8
	jnc	.malformed
	mov	rdi,[r8+HP_NAME]
	mov	esi,[r8+HP_NLEN]
	cmp	esi,8				; priority (RFC 9218: prio.inc)
	jne	.not_prio
	mov	rax,'priority'
	cmp	[rdi],rax
	jne	.not_prio
	push	r8
	push	rcx
	push	rdx
	mov	rsi,[r8+HP_VALUE]
	mov	ecx,[r8+HP_VLEN]
	call	prio_parse
	pop	rdx
	pop	rcx
	pop	r8
	mov	[rsp+H2N_PRIO],eax
	mov	esi,8
.not_prio:
	cmp	esi,2
	jne	@f
	cmp	word [rdi],'te'
	jne	@f
	cmp	dword [r8+HP_VLEN],8		; te: only "trailers"
	jne	.malformed
	mov	rax,[r8+HP_VALUE]
	mov	rax,[rax]
	mov	rdx,'trailers'
	cmp	rax,rdx
	jne	.malformed
@@:
	cmp	esi,4
	jne	@f
	cmp	dword [rdi],'host'
	jne	@f
	mov	dword [rsp+H2N_HAVEHOST],1
@@:
	cmp	esi,14
	jne	.check
	mov	rax,'content-'
	cmp	[rdi],rax
	jne	.check
	cmp	dword [rdi+8],'leng'
	jne	.check
	cmp	word [rdi+12],'th'
	jne	.check
	cmp	qword [rsp+H2N_CLEN],-1
	jne	.malformed			; twice
	mov	rdi,[r8+HP_VALUE]
	mov	esi,[r8+HP_VLEN]
	call	parse_decimal
	jc	.malformed
	mov	[rsp+H2N_CLEN],rax
	jmp	.check
.pseudo:
	test	r12d,r12d
	jnz	.malformed			; after a regular field
	xor	edi,edi
	cmp	ecx,7
	jne	@f
	cmp	dword [rsi],':met'
	jne	.not_method
	cmp	word [rsi+4],'ho'
	jne	.not_method
	cmp	byte [rsi+6],'d'
	jne	.not_method
	mov	edi,H2N_METHOD
	jmp	.pseudo_set
.not_method:
	cmp	dword [rsi],':sch'
	jne	.malformed
	cmp	word [rsi+4],'em'
	jne	.malformed
	cmp	byte [rsi+6],'e'
	jne	.malformed
	mov	edi,H2N_SCHEME
	jmp	.pseudo_set
@@:
	cmp	ecx,5
	jne	@f
	cmp	dword [rsi],':pat'
	jne	.malformed
	cmp	byte [rsi+4],'h'
	jne	.malformed
	mov	edi,H2N_PATH
	jmp	.pseudo_set
@@:
	cmp	ecx,9
	jne	@f
	mov	rax,':protoco'
	cmp	[rsi],rax
	jne	.malformed
	cmp	byte [rsi+8],'l'
	jne	.malformed
	mov	edi,H2N_PROTO
	jmp	.pseudo_set
@@:
	cmp	ecx,10
	jne	.malformed			; :status or unknown
	mov	rax,':authori'
	cmp	[rsi],rax
	jne	.malformed
	cmp	word [rsi+8],'ty'
	jne	.malformed
	mov	edi,H2N_AUTH
.pseudo_set:
	cmp	qword [rsp+rdi],0
	jne	.malformed			; twice
	mov	rax,[r8+HP_VALUE]
	mov	[rsp+rdi],rax
	mov	eax,[r8+HP_VLEN]
	mov	[rsp+rdi+8],rax
	jmp	.check
.checked:
	cmp	qword [rsp+H2N_METHOD],0
	je	.malformed
	cmp	qword [rsp+H2N_SCHEME],0
	je	.malformed
	cmp	qword [rsp+H2N_PATH],0
	je	.malformed
	cmp	qword [rsp+H2N_PATH+8],0
	je	.malformed			; an empty :path
	mov	rax,[rsp+H2N_METHOD]		; CONNECT: only its extended form, for
	cmp	qword [rsp+H2N_METHOD+8],7	; WebSocket (RFC 8441)
	jne	.not_connect
	cmp	dword [rax],'CONN'
	jne	.not_connect
	cmp	word [rax+4],'EC'
	jne	.not_connect
	cmp	byte [rax+6],'T'
	jne	.not_connect
	cmp	qword [rsp+H2N_PROTO+8],11	; connect-udp (RFC 9298: masque.inc)
	jne	.not_cu
	mov	rax,[rsp+H2N_PROTO]
	mov	rdx,[rax]
	mov	rcx,0x2020202020202020
	or	rdx,rcx
	mov	rcx,'connect-'
	cmp	rdx,rcx
	jne	.malformed
	movzx	edx,word [rax+8]
	or	edx,0x2020
	cmp	dx,'ud'
	jne	.malformed
	movzx	edx,byte [rax+10]
	or	edx,0x20
	cmp	edx,'p'
	jne	.malformed
	cmp	qword [rsp+H2N_AUTH],0
	je	.malformed
	mov	dword [rsp+H2N_WS],2
	jmp	@f
.not_cu:
	cmp	qword [rsp+H2N_PROTO+8],9
	jne	.malformed
	mov	rax,[rsp+H2N_PROTO]
	mov	rdx,[rax]
	mov	rcx,0x2020202020202020		; (letters: case does not matter)
	or	rdx,rcx
	mov	rcx,'websocke'
	cmp	rdx,rcx
	jne	.malformed
	movzx	edx,byte [rax+8]
	or	edx,0x20
	cmp	edx,'t'
	jne	.malformed
	cmp	qword [rsp+H2N_AUTH],0
	je	.malformed
	mov	dword [rsp+H2N_WS],1
	jmp	@f
.not_connect:
	cmp	qword [rsp+H2N_PROTO],0
	jne	.malformed			; :protocol goes with CONNECT only
@@:
.alloc:
	; a session for it
	call	session_alloc
	cmp	eax,NIL
	je	.refused
	mov	[rsp+H2N_SESS],eax
	mov	ecx,[rsp+H2N_PRIO]		; its priority (prio.inc)
	mov	[g_sprio+rax],cl
	sess_ptr			; the connection's
	mov	r12,rax
	mov	ecx,[r12+S_LST]
	inc	dword [g_ls_active+rcx*4]
	inc	dword [g_active]
	mov	edi,[rsp+H2N_SESS]
	push	rbx
	mov	ebx,edi
	sess_ptr
	pop	rbx
	mov	dword [rax+S_STATE],ST_OPEN
	mov	dword [rax+S_INFL],0
	mov	dword [rax+S_FLAGS],SF_H2S
	mov	dword [rax+S_CLIENT],-1
	mov	ecx,[r12+S_LST]
	mov	[rax+S_LST],ecx
	mov	dword [rax+S_TRIES],0
	mov	dword [rax+S_SERVER],NIL
	mov	dword [rax+S_CU_BID],NIL
	mov	dword [rax+S_UC_BID],NIL
	mov	dword [rax+S_PH_KIND],0
	mov	ecx,[g_tick]
	mov	[rax+S_LAST],ecx
	mov	ecx,[r12+S_POOL]
	mov	[rax+S_POOL],ecx
	mov	r9d,[r12+S_GEN]			; the connection's generation
	push	r9
	push	rbx
	mov	ebx,[rsp+16+H2N_SESS]
	mov	edi,ebx
	call	idle_append
	call	peer_ptr			; the client's address, as the connection's
	mov	rdi,rax
	mov	ebx,[rsp]
	call	peer_ptr
	mov	rsi,rax
	mov	ecx,P_SIZE
	call	copy_small
	mov	edi,[rsp+16+H2N_SESS]		; (access log: the TLS it came over)
	mov	esi,[rsp]
	call	alx_inherit
	mov	edi,[rsp+16+H2N_SESS]		; (and its PROXY header's TLVs)
	mov	esi,[rsp]
	call	ppt_inherit
	mov	edi,[rsp+16+H2N_SESS]		; (and its TLS fingerprint)
	mov	esi,[rsp]
	call	ja4_inherit
	pop	rbx				; the connection
	pop	r9
	; the stream's record
	mov	r10,r15				; the connection's record
	mov	edi,[rsp+H2N_SESS]
	call	h2_ptrs				; rax = record, rdx = buffers
	mov	r15,rax
	mov	eax,[rsp+H2N_SESS]
	shl	rax,HB_SHIFT
	add	rax,[g_hbuf_base]
	mov	[r15+H_BUF],rax
	mov	qword [rax+HB_CW],0		; (HB_CPASS too: no pass left by the slot's last)
	call	h_conn_reset			; (H_READY stays: the slot may still be queued)
	mov	rax,[r10+H_SNICERT]
	mov	[r15+H_SNICERT],rax
	mov	[r15+H_H2C],ebx
	mov	[r15+H_H2CG],r9d
	mov	eax,[rsp+H2N_SID]
	mov	[r15+H_H2SID],eax
	mov	eax,[r13+C2_PINIT]
	mov	[r15+H_H2SWIN],eax
	mov	dword [r15+H_H2F],0
	mov	dword [r15+H_H2PL],0
	mov	dword [r15+H_H2BL],0
	mov	qword [r15+H_H2DL],-1
	mov	rax,[r15+H_BUF]			; (its answer made already: h2d.inc)
	call	h2d_give
	; its queue: the request head
	mov	rbp,[r15+H_BUF]
	add	rbp,HB_H2Q
	xor	eax,eax
	mov	[rbp+Q_LEN],eax
	mov	[rbp+Q_OFF],eax
	mov	[rbp+Q_WAIT],eax
	mov	[rbp+Q_PEND],eax
	mov	eax,H2_INIT_WIN			; ours, or the default until the client
	test	dword [r13+C2_FLAGS],C2F_SACKED	; has ours
	jnz	@f
	mov	eax,65535
@@:
	mov	[rbp+Q_RWIN],eax
	mov	eax,[r13+C2_HBEND]
	mov	[rbp+Q_ENDED],eax
	mov	dword [rbp+Q_CHUNKED],0
	mov	rax,[rsp+H2N_CLEN]
	mov	[rbp+Q_CLEN],rax
	mov	qword [rbp+Q_GOT],0
	cmp	dword [rsp+H2N_TM],0
	je	.head_new
	lea	rsi,[r14+HB_H2T+H2T_TEXT]	; H2T's head
	lea	rdi,[rbp+Q_DATA]
	mov	ecx,[r14+HB_H2T+H2T_LEN]
	mov	[rbp+Q_LEN],ecx
	call	copy_rep
	mov	eax,[r14+HB_H2T+H2T_CHUNKED]
	mov	[rbp+Q_CHUNKED],eax
	or	dword [r15+H_H2F],S2F_TM
	jmp	.head_done
.head_new:
	lea	rdi,[rbp+Q_DATA]
	lea	r11,[rbp+Q_DATA+H_IN_CAP-8]	; a head must fit IN
	mov	rsi,[rsp+H2N_METHOD]
	mov	rcx,[rsp+H2N_METHOD+8]
	cmp	dword [rsp+H2N_WS],0
	je	@f
	lea	rsi,[.get]			; WebSocket: an HTTP/1.1 upgrade
	mov	ecx,3
@@:
	call	.put
	mov	byte [rdi],' '
	inc	rdi
	mov	rsi,[rsp+H2N_PATH]
	mov	rcx,[rsp+H2N_PATH+8]
	call	.put
	lea	rsi,[.h11]
	mov	ecx,.h11.len
	call	.put
	cmp	qword [rsp+H2N_AUTH],0		; :authority is the Host
	je	.fields
	lea	rsi,[.host]
	mov	ecx,.host.len
	call	.put
	mov	rsi,[rsp+H2N_AUTH]
	mov	rcx,[rsp+H2N_AUTH+8]
	call	.put
	mov	word [rdi],0x0A0D
	add	rdi,2
	cmp	dword [rsp+H2N_WS],0
	je	.fields
	cmp	dword [rsp+H2N_WS],2		; connect-udp: its upgrade, capsules
	jne	.ws_head
	lea	rsi,[.cu]
	mov	ecx,.cu.len
	call	.put
	jmp	.fields
.ws_head:
	lea	rsi,[.ws]			; Upgrade, Connection, a fresh key
	mov	ecx,.ws.len
	call	.put
	push	r11				; (syscall takes rcx and r11)
	push	rdi
	lea	rdi,[rsp+16+H2N_KEY]
	mov	esi,16
	xor	edx,edx
	mov	eax,SYS_getrandom
	syscall
	pop	rdi
	lea	rsi,[rsp+8+H2N_KEY]
	mov	edx,16
	call	base64_encode			; 24 characters, rdi past them
	pop	r11
	mov	word [rdi],0x0A0D
	add	rdi,2
.fields:
	xor	r12d,r12d			; cookies seen
	xor	r8d,r8d
.field:
	cmp	r8d,[rsp+H2N_FIELDS]
	jae	.cookies
	imul	eax,r8d,HP_SIZE
	lea	r9,[r14+HB_H2FLD+rax]
	inc	r8d
	mov	rsi,[r9+HP_NAME]
	mov	ecx,[r9+HP_NLEN]
	cmp	byte [rsi],':'
	je	.field
	cmp	ecx,4				; host, when :authority says it
	jne	@f
	cmp	dword [rsi],'host'
	jne	@f
	cmp	qword [rsp+H2N_AUTH],0
	jne	.field
@@:
	cmp	ecx,6				; expect: nothing to wait for here
	jne	@f
	cmp	dword [rsi],'expe'
	jne	@f
	cmp	word [rsi+4],'ct'
	je	.field
@@:
	cmp	ecx,6				; cookies go out joined, below
	jne	@f
	cmp	dword [rsi],'cook'
	jne	@f
	cmp	word [rsi+4],'ie'
	jne	@f
	inc	r12d
	jmp	.field
@@:
	push	r8
	call	.put
	pop	r8
	mov	word [rdi],0x203A		; ": "
	add	rdi,2
	mov	rsi,[r9+HP_VALUE]
	mov	ecx,[r9+HP_VLEN]
	push	r8
	call	.put
	pop	r8
	mov	word [rdi],0x0A0D
	add	rdi,2
	jmp	.field
.cookies:
	test	r12d,r12d
	jz	.framing
	lea	rsi,[.cookie]
	mov	ecx,.cookie.len
	call	.put
	xor	r8d,r8d
	xor	r10d,r10d			; cookies written
.cookie_next:
	cmp	r8d,[rsp+H2N_FIELDS]
	jae	.cookie_end
	imul	eax,r8d,HP_SIZE
	lea	r9,[r14+HB_H2FLD+rax]
	inc	r8d
	mov	rsi,[r9+HP_NAME]
	cmp	dword [r9+HP_NLEN],6
	jne	.cookie_next
	cmp	dword [rsi],'cook'
	jne	.cookie_next
	test	r10d,r10d
	jz	@f
	mov	word [rdi],0x203B		; "; "
	add	rdi,2
@@:
	inc	r10d
	mov	rsi,[r9+HP_VALUE]
	mov	ecx,[r9+HP_VLEN]
	push	r8
	push	r10
	call	.put
	pop	r10
	pop	r8
	jmp	.cookie_next
.cookie_end:
	mov	word [rdi],0x0A0D
	add	rdi,2
.framing:
	cmp	dword [rsp+H2N_WS],0
	jne	.end_head			; WebSocket: bytes as they come, unframed
	cmp	dword [rbp+Q_ENDED],0
	jne	.end_head			; no body
	cmp	qword [rbp+Q_CLEN],-1
	jne	.end_head
	lea	rsi,[.chunked]			; a body of unknown length
	mov	ecx,.chunked.len
	call	.put
	mov	dword [rbp+Q_CHUNKED],1
.end_head:
	cmp	rdi,r11
	ja	.too_large
	mov	word [rdi],0x0A0D
	add	rdi,2
	lea	rax,[rbp+Q_DATA]
	sub	rdi,rax
	mov	[rbp+Q_LEN],edi
	cmp	dword [rsp+H2N_WS],0
	je	@f
	or	dword [r15+H_H2F],S2F_WS
	jmp	.head_done
@@:
	; made of H2Q's fields (they decoded whole): kept, for the same block
	cmp	dword [r14+HB_H2RQ+H2Q_VALID],0
	je	.head_done
	cmp	edi,H2T_TCAP
	ja	.head_done
	lea	rsi,[rbp+Q_DATA]
	lea	rdi,[r14+HB_H2T+H2T_TEXT]
	mov	ecx,[rbp+Q_LEN]
	mov	[r14+HB_H2T+H2T_LEN],ecx
	call	copy_rep
	mov	eax,[r13+C2_HBEND]
	mov	[r14+HB_H2T+H2T_HBEND],eax
	mov	eax,[rbp+Q_CHUNKED]
	mov	[r14+HB_H2T+H2T_CHUNKED],eax
	mov	rax,[rbp+Q_CLEN]
	mov	[r14+HB_H2T+H2T_CLEN],rax
	mov	eax,[rsp+H2N_PRIO]
	mov	[r14+HB_H2T+H2T_PRIO],eax
	mov	dword [r14+HB_H2T+H2T_VALID],1
	or	dword [r15+H_H2F],S2F_TM
.head_done:
	; into the table (its home slot when free), and its exchange starts
	mov	r8d,[rsp+H2N_SID]
	shr	r8d,1
	and	r8d,H2_MAXS - 1
	shl	r8d,4
	lea	r8,[r13+C2_ST+r8]
	cmp	dword [r8+S2_SID],0
	je	.slot_found
	lea	r8,[r13+C2_ST]
	mov	ecx,H2_MAXS
.slot:
	cmp	dword [r8+S2_SID],0
	je	.slot_found
	add	r8,S2_SIZE
	dec	ecx
	jnz	.slot
	jmp	.drop_session			; (H2_MAXS > H2_MAX_OPEN: cannot happen)
.slot_found:
	mov	eax,[rsp+H2N_SID]
	mov	[r8+S2_SID],eax
	h2_away	add, r8
	mov	eax,[rsp+H2N_SESS]
	mov	[r8+S2_SESS],eax
	push	rbx
	mov	ebx,eax
	sess_ptr
	pop	rbx
	mov	ecx,[rax+S_GEN]
	mov	[r8+S2_GEN],ecx
	inc	dword [r13+C2_NSTR]
	mov	[g_h2_nowc],ebx
	mov	ebx,[rsp+H2N_SESS]
	mov	dword [g_h2_pk],0
	cmp	dword [rbp+Q_ENDED],0		; (a body still to come: its DATA after
	je	@f				; this frame, the exchange in the turn's)
	lea	eax,[rbx+1]
	mov	[g_h2_now],eax
@@:
	call	http_next_request		; reads its head from the queue
	; a whole request's deliveries (its head read, its answer taken) made
	; here, as they come, not in the turn's: a stream answered at once (a module's answer,
	; a cached one) ends and its session is free again before the next
	; frame. Queued behind every other connection's read, a turn's streams
	; were all alive at once (1024 clients of 100 streams: 12800 sessions a
	; worker, none of them in the cache)
	mov	edi,[rsp+H2N_SESS]
	call	hep_inline
	jmp	.out
.too_large:
	; the head would not fit IN: 431 the honest way would need the
	; exchange; refuse the stream
	jmp	.drop_session
.drop_session:
	mov	edi,[rsp+H2N_SESS]
	call	session_close
	mov	esi,[rsp+H2N_SID]
	mov	edx,H2E_REFUSED
	call	h2_out_rst
	jmp	.out
.refused:
	mov	esi,[rsp+H2N_SID]
	mov	edx,H2E_REFUSED
	call	h2_out_rst
	jmp	.out
.malformed:
	mov	esi,[rsp+H2N_SID]
	mov	edx,H2E_PROTOCOL
	call	h2_out_rst
.out:
	add	rsp,H2N_SIZE
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret
; rsi/rcx appended at rdi, stopping at r11 (the caller checks rdi > r11)
.put:
	mov	rax,r11
	sub	rax,rdi
	jbe	.put_none
	cmp	rcx,rax
	jbe	@f
	mov	rcx,rax
	inc	rcx				; one past: the check sees it
@@:
	jmp	copy_small			; (rep movsb's start-up: most of a short copy)
.put_none:
	inc	rdi
	ret
.h11	db ' HTTP/1.1',13,10
.h11.len = $ - .h11
.host	db 'host: '
.host.len = $ - .host
.cookie	db 'cookie: '
.cookie.len = $ - .cookie
.chunked db 'transfer-encoding: chunked',13,10
.chunked.len = $ - .chunked
.get	db 'GET'
cstring .ws, 'upgrade: websocket',13,10,'connection: Upgrade',13,10,'sec-websocket-key: '
cstring .cu, 'upgrade: connect-udp',13,10,'connection: Upgrade',13,10
.n_ws	db 20,'sec-websocket-accept',0
.n_conn	db 10,'connection',10,'keep-alive',16,'proxy-connection',17,'transfer-encoding',7,'upgrade',0

; rsi/ecx = bytes: CF when one is CR, LF or NUL. Eight at a time (a word
; has a zero byte when (w - 0x01..) & ~w & 0x80.. is not 0; CR and LF become
; zeros by an xor), the last eight over what came before; under eight, one
; at a time. Keeps all but rax, rcx, rdx, r9, r10, r11.
ctl_scan:
	cmp	ecx,16
	jb	.words
	; sixteen at a time (the last sixteen over what came before): NUL, LF, CR
	vpxor	xmm0,xmm0,xmm0
	mov	eax,0x0A0A0A0A
	vmovd	xmm1,eax
	vpshufd	xmm1,xmm1,0
	mov	eax,0x0D0D0D0D
	vmovd	xmm2,eax
	vpshufd	xmm2,xmm2,0
	sub	ecx,16
.vec:
	vmovdqu	xmm3,[rsi+rcx]
	vpcmpeqb xmm4,xmm3,xmm0
	vpcmpeqb xmm5,xmm3,xmm1
	vpor	xmm4,xmm4,xmm5
	vpcmpeqb xmm5,xmm3,xmm2
	vpor	xmm4,xmm4,xmm5
	vpmovmskb eax,xmm4
	test	eax,eax
	jnz	.found
	test	ecx,ecx
	jz	.clean
	sub	ecx,16
	jae	.vec
	xor	ecx,ecx
	jmp	.vec
.words:
	cmp	ecx,8
	jb	.small
	mov	r9,0x0101010101010101
	mov	r10,0x8080808080808080
	sub	ecx,8
.word:
	mov	rax,[rsi+rcx]
	call	.zero
	jnz	.found
	mov	rdx,0x0A0A0A0A0A0A0A0A
	xor	rax,rdx
	call	.zero
	jnz	.found
	mov	rdx,0x0707070707070707		; (^0x0A ^0x07 = ^0x0D)
	xor	rax,rdx
	call	.zero
	jnz	.found
	test	ecx,ecx
	jz	.clean
	sub	ecx,8
	jae	.word
	xor	ecx,ecx				; the first eight, over the next
	jmp	.word
.zero:
	mov	rdx,rax
	sub	rdx,r9
	mov	r11,rax
	not	r11
	and	rdx,r11
	and	rdx,r10
	ret
.small:
	test	ecx,ecx
	jz	.clean
	dec	ecx
	movzx	eax,byte [rsi+rcx]
	cmp	al,13
	je	.found
	cmp	al,10
	je	.found
	test	al,al
	jz	.found
	jmp	.small
.clean:
	clc
	ret
.found:
	stc
	ret

; rdi/esi = a name, rdx = a list of (length byte, name) ending with 0:
; CF clear when the name is in it
h2_name_in:
.next:
	movzx	ecx,byte [rdx]
	test	ecx,ecx
	jz	.no
	inc	rdx
	cmp	ecx,esi
	jne	.skip
	push	rsi
	push	rdi
	push	rdx
	mov	rsi,rdx
	mov	edx,ecx
	call	mem_eq
	pop	rdx
	pop	rdi
	pop	rsi
	test	eax,eax
	jnz	.yes
	movzx	ecx,byte [rdx-1]
.skip:
	add	rdx,rcx
	jmp	.next
.yes:
	clc
	ret
.no:
	stc
	ret

; every stream of the connection (c2 registers) is closed
h2_streams_close:
	push	r12
	mov	dword [r13+C2_BLKH],0		; nothing waits on a closing connection
	mov	dword [r13+C2_BLKT],0
	lea	r12,[r13+C2_ST]
	mov	ecx,H2_MAXS
.next:
	push	rcx
	cmp	dword [r12+S2_SID],0
	je	.skip
	mov	edi,[r12+S2_SESS]
	h2_away	sub, r12
	mov	dword [r12+S2_SID],0		; out of the table first
	dec	dword [r13+C2_NSTR]
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jz	.server
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r12+S2_GEN]
	jne	.skip
	call	h2u_fail			; client mode: the request is told
	jmp	.skip
.server:
	mov	eax,edi
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	or	dword [rax+H_H2F],S2F_RST or S2F_END
	and	dword [rax+H_H2F],not S2F_WAITING
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r12+S2_GEN]
	jne	.skip
	call	h2_stream_abort
.skip:
	add	r12,S2_SIZE
	pop	rcx
	dec	ecx
	jnz	.next
	pop	r12
	ret

; ebx = a connection's session closing (session_close, both engines):
; its streams close with it. Keeps rbx.
h2c_closing:
	push	rbx
	push	r13
	push	r14
	push	r15
	c2_regs
	or	dword [r13+C2_FLAGS],C2F_CLOSING
	call	h2_streams_close
	pop	r15
	pop	r14
	pop	r13
	pop	rbx
	ret

; client mode GOAWAY: eax = the last stream the server took; ours above
; it fail (they may be tried again elsewhere). c2 registers.
h2u_goaway_streams:
	push	r12
	push	rbp
	mov	r9d,eax
	lea	r12,[r13+C2_ST]
	mov	ecx,H2_MAXS
.next:
	push	rcx
	push	r9
	mov	eax,[r12+S2_SID]
	test	eax,eax
	jz	.skip
	cmp	eax,r9d
	jbe	.skip
	mov	edi,[r12+S2_SESS]
	h2_away	sub, r12
	mov	dword [r12+S2_SID],0
	dec	dword [r13+C2_NSTR]
	call	h2u_fail
.skip:
	pop	r9
	pop	rcx
	add	r12,S2_SIZE
	dec	ecx
	jnz	.next
	pop	rbp
	pop	r12
	ret

; ------------------------------------------------------ the stream side

; h_recv on a stream (from engine.inc): ebx = stream, rdi = buffer, esi
; = room. What its queue holds, or parked until DATA comes.
h2s_recv:
	push	r14
	h_rec
	mov	r14,[r15+H_BUF]
	add	r14,HB_H2Q
	mov	ecx,[r14+Q_LEN]
	sub	ecx,[r14+Q_OFF]
	jnz	.take
	cmp	dword [r14+Q_ENDED],0
	jne	.take				; the end: 0
	mov	[r14+Q_DST],rdi
	mov	[r14+Q_ROOM],esi
	mov	dword [r14+Q_WAIT],1
	pop	r14
	ret
.take:
	call	h2s_take
	pop	r14
	ret

; ebx = stream, r15 = record, r14 = queue, rdi = buffer, esi = room: copy
; what fits, deliver it; the window is given back once the queue drains.
h2s_take:
	call	h2s_copy
	mov	edx,1
	xor	ecx,ecx
	h_rec
	jmp	hep_queue

; the same, without the delivery: rax = bytes copied
h2s_copy:
	mov	ecx,[r14+Q_LEN]
	mov	eax,[r14+Q_OFF]
	sub	ecx,eax
	cmp	ecx,esi
	jbe	@f
	mov	ecx,esi
@@:
	push	rcx
	lea	rsi,[r14+Q_DATA+rax]
	add	[r14+Q_OFF],ecx
	call	copy_rep
	mov	eax,[r14+Q_OFF]
	cmp	eax,[r14+Q_LEN]
	jne	.out
	mov	dword [r14+Q_OFF],0
	mov	dword [r14+Q_LEN],0
	cmp	dword [r14+Q_PEND],0
	je	.out
	or	dword [r15+H_H2F],S2F_CREDIT
	call	h2s_kick			; the credit goes out with the connection
.out:
	pop	rax
	ret

; h_send on a stream: ebx = stream, rdi = bytes, esi = length. Turned into
; frames as far as room and windows allow; the rest waits.
h2s_send:
	h_rec
	mov	[r15+H_H2PP],rdi
	mov	[r15+H_H2PL],esi
	or	dword [r15+H_H2F],S2F_SENDING
	call	h2s_kick
	h_rec					; not all taken: its body clock runs
	test	dword [r15+H_H2F],S2F_SENDING	; (h_send_clock leaves streams to this)
	jz	@f
	mov	edi,ebx
	mov	esi,PH_BODY
	call	ph_arm
@@:
	ret

; ebx = stream: let its connection take what it has (response bytes,
; credit, END_STREAM), or put it in the connection's waiting list
h2s_kick:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	h_rec
	mov	r12d,ebx			; the stream
	mov	edi,[r15+H_H2C]
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r15+H_H2CG]
	jne	.orphan				; the connection is gone
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.orphan
	mov	ebx,edi
	c2_regs
	mov	edi,r12d
	call	h2_stream_out
	jnc	.pumped
	; waiting: into the list once (the list keeps session + 1, 0 = none)
	mov	edi,r12d
	call	h2_ptrs
	test	dword [rax+H_H2F],S2F_WAITING
	jnz	.pumped
	or	dword [rax+H_H2F],S2F_WAITING
	mov	dword [rax+H_H2BL],0
	; by urgency (RFC 9218: prio.inc): before the first less urgent, else
	; last (as urgent ones keep their order)
	push	r9
	push	r10
	push	r11
	call	.enlist
	pop	r11
	pop	r10
	pop	r9
	jmp	.pumped
.enlist:
	mov	edi,r12d
	call	prio_urgency
	mov	r9d,eax				; its urgency
	xor	r10d,r10d			; the one before (+ 1), 0 none
	mov	r11d,[r13+C2_BLKH]		; the one looked at (+ 1)
.place:
	test	r11d,r11d
	jz	.last
	lea	edi,[r11-1]
	call	prio_urgency
	cmp	eax,r9d
	ja	.before
	call	h2_ptrs
	mov	r10d,r11d
	mov	r11d,[rax+H_H2BL]
	jmp	.place
.before:
	mov	edi,r12d			; ours goes before it
	call	h2_ptrs
	mov	[rax+H_H2BL],r11d
	lea	edx,[r12+1]
	test	r10d,r10d
	jnz	@f
	mov	[r13+C2_BLKH],edx
	ret
@@:
	lea	edi,[r10-1]
	call	h2_ptrs				; (clobbers rdx)
	lea	edx,[r12+1]
	mov	[rax+H_H2BL],edx
	ret
.last:
	lea	edx,[r12+1]
	mov	ecx,[r13+C2_BLKT]
	mov	[r13+C2_BLKT],edx
	test	ecx,ecx
	jz	.first
	lea	edi,[rcx-1]
	call	h2_ptrs
	lea	edx,[r12+1]
	mov	[rax+H_H2BL],edx
	ret
.first:
	mov	[r13+C2_BLKH],edx
	ret
.pumped:
	mov	eax,[g_h2_procc]		; within its connection's frames and what
	dec	eax				; they deliver (h2_process_all): the pump
	cmp	eax,ebx				; comes after them, not a receive in the
	je	.out				; middle
	call	h2_pump
	jmp	.out
.orphan:
	; no connection to write to: whatever it sends goes nowhere
	mov	ebx,r12d
	h_rec
	test	dword [r15+H_H2F],S2F_SENDING
	jz	.out
	and	dword [r15+H_H2F],not S2F_SENDING
	mov	dword [r15+H_H2PL],0
	mov	rax,-1
	mov	edx,2
	xor	ecx,ecx
	call	hep_queue
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

; edi = stream session: out of the connection's waiting list, if in it
; (c2 registers). A freed session must not stay linked: reused for a new
; stream and added again, it would loop the list.
h2_unwait:
	push	r12
	mov	r12d,edi
	mov	eax,edi
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	test	dword [rax+H_H2F],S2F_WAITING
	jz	.out
	and	dword [rax+H_H2F],not S2F_WAITING
	lea	r9d,[r12+1]			; its list value
	xor	r8d,r8d				; the previous (+ 1), 0 = none
	mov	ecx,[r13+C2_BLKH]
.walk:
	test	ecx,ecx
	jz	.out
	lea	edi,[rcx-1]
	push	rcx
	call	h2_ptrs				; (rax = the node's record)
	pop	rcx
	mov	edx,[rax+H_H2BL]
	cmp	ecx,r9d
	je	.found
	mov	r8d,ecx
	mov	ecx,edx
	jmp	.walk
.found:
	test	r8d,r8d
	jnz	@f
	mov	[r13+C2_BLKH],edx
	jmp	.tail
@@:
	lea	edi,[r8-1]
	push	rdx
	call	h2_ptrs
	pop	rdx
	mov	[rax+H_H2BL],edx
.tail:
	cmp	[r13+C2_BLKT],r9d
	jne	.out
	mov	[r13+C2_BLKT],r8d
.out:
	pop	r12
	ret

; streams waiting for room or window get another try (c2 registers)
h2_unblock:
	test	dword [r13+C2_FLAGS],C2F_CLIENT
	jnz	h2u_unblock
	push	r12
	push	rbp
	mov	r12d,[r13+C2_BLKH]
	mov	ebp,[r13+C2_BLKT]		; (the walk's last, + 1)
	mov	dword [r13+C2_BLKH],0
	mov	dword [r13+C2_BLKT],0
.next:
	test	r12d,r12d
	jz	.done
	; OUT nearly full: the rest wait, in their order, ahead of those that
	; went back to waiting (each one tried would only find no room)
	call	h2_room
	cmp	eax,H2_CTRL + 2048
	jb	.stop
	dec	r12d				; (the list keeps index + 1)
	mov	edi,r12d
	call	h2_ptrs
	test	dword [rax+H_H2F],S2F_WAITING
	jz	.done				; not linked any more: the walk ends
	mov	ecx,[rax+H_H2BL]		; the next, + 1
	push	rcx
	and	dword [rax+H_H2F],not S2F_WAITING
	mov	eax,r12d			; still a live stream of this connection?
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	test	dword [rax+S_FLAGS],SF_H2S
	jz	.skip
	cmp	dword [rax+S_STATE],ST_FREE
	je	.skip
	push	rbx
	mov	ebx,r12d
	call	h2s_kick
	pop	rbx
	c2_regs
.skip:
	pop	r12
	jmp	.next
.stop:
	mov	eax,[r13+C2_BLKH]
	test	eax,eax
	jnz	@f
	mov	[r13+C2_BLKH],r12d		; none went back: the list as it was
	mov	[r13+C2_BLKT],ebp
	jmp	.done
@@:
	lea	edi,[rbp-1]			; else the rest, then those
	call	h2_ptrs
	mov	ecx,[r13+C2_BLKH]
	mov	[rax+H_H2BL],ecx
	mov	[r13+C2_BLKH],r12d
.done:
	pop	rbp
	pop	r12
	ret

; edi = stream session: as much of what it has to say as fits, as frames
; in OUT (c2 registers of its connection). CF when something waits.
h2_stream_out:
	push	rbx
	push	rbp
	push	r12
	push	r15
	mov	ebp,edi
	mov	eax,edi
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	r15,rax				; the stream's record
	; credit for what its queue gave the exchange
	test	dword [r15+H_H2F],S2F_CREDIT
	jz	.response
	mov	rax,[r15+H_BUF]
	cmp	dword [rax+HB_H2Q+Q_ENDED],0	; the client ended it: nothing more
	jne	.credited			; to send there, no WINDOW_UPDATE
	mov	edx,[rax+HB_H2Q+Q_PEND]
	mov	esi,[r15+H_H2SID]
	call	h2_out_window
	jc	.wait
.credited:
	mov	rax,[r15+H_BUF]
	mov	edx,[rax+HB_H2Q+Q_PEND]
	add	[rax+HB_H2Q+Q_RWIN],edx
	mov	dword [rax+HB_H2Q+Q_PEND],0
	and	dword [r15+H_H2F],not S2F_CREDIT
.response:
	test	dword [r15+H_H2F],S2F_SENDING
	jz	.finish
	test	dword [r15+H_H2F],S2F_RST
	jnz	.sent				; reset: what it says is dropped
.chunk:
	cmp	dword [r15+H_H2PL],0
	je	.sent
	test	dword [r15+H_H2F],S2F_HEAD
	jz	.head
	; DATA: as much as the frame size, both windows and the room allow
	mov	eax,[r15+H_H2PL]
	cmp	eax,[r13+C2_PMAXF]
	jbe	@f
	mov	eax,[r13+C2_PMAXF]
@@:
	cmp	eax,[r13+C2_SWIN]
	jle	@f
	mov	eax,[r13+C2_SWIN]
@@:
	cmp	eax,[r15+H_H2SWIN]
	jle	@f
	mov	eax,[r15+H_H2SWIN]
@@:
	mov	r12d,eax
	call	h2_room
	sub	eax,9 + H2_CTRL
	cmp	r12d,eax
	jle	@f
	mov	r12d,eax
@@:
	test	r12d,r12d
	jg	.data_room
	call	h2_out_now			; (no room: OUT written at once, if it may)
	jc	.wait
	jmp	.chunk
.data_room:
	xor	ecx,ecx				; the body's last bytes: END_STREAM with them
	mov	rax,[r15+H_H2DL]		; (unless trailers follow)
	cmp	rax,-1
	je	.data_flags
	sub	rax,r12
	mov	[r15+H_H2DL],rax
	jnz	.data_flags
	cmp	dword [r15+H_RCK+CK_TLEN],0
	jne	.data_flags
	mov	cl,H2_END_STREAM
	or	dword [r15+H_H2F],S2F_END
.data_flags:
	test	cl,H2_END_STREAM		; the stream's last DATA, small: OUT's tail
	jz	@f				; (h2_merge)
	mov	eax,[r13+C2_TAIL]
	lea	eax,[rax+r12+9]
	cmp	eax,H2_TAILCAP
	ja	@f
	mov	eax,[r13+C2_OUTLEN]
	cmp	eax,[r13+C2_OT0]
	ja	@f
	mov	byte [g_h2_totail],1
@@:
	mov	esi,r12d
	mov	dl,H2F_DATA
	mov	r8d,[r15+H_H2SID]
	call	h2_frame
	mov	rsi,[r15+H_H2PP]
	mov	ecx,r12d
	call	copy_rep
	add	[r15+H_H2PP],r12
	sub	[r15+H_H2PL],r12d
	sub	[r13+C2_SWIN],r12d
	sub	[r15+H_H2SWIN],r12d
	jmp	.chunk
.head:
	call	h2_head_out			; HEADERS from the HTTP/1.1 head
	jnc	.chunk
	call	h2_out_now
	jc	.wait
	jmp	.chunk
.sent:
	; all of it taken: the exchange hears its send completed
	and	dword [r15+H_H2F],not S2F_SENDING
	; END_STREAM out with it (its last DATA, a head with content-length: 0):
	; the stream leaves the table now, as it does for the client, which
	; opens the next at once; counted until the exchange ends, it would be
	; refused (MAX_CONCURRENT_STREAMS)
	test	dword [r15+H_H2F],S2F_END
	jz	@f
	call	h2_untable
@@:
	push	rbx
	mov	ebx,ebp
	xor	eax,eax
	mov	edx,2
	xor	ecx,ecx
	call	hep_queue
	pop	rbx
.finish:
	test	dword [r15+H_H2F],S2F_FINISH
	jz	.done
	test	dword [r15+H_H2F],S2F_RST or S2F_END
	jnz	.finished			; reset, or ended with its head
	cmp	dword [r15+H_RCK+CK_TLEN],0
	je	.no_trailers
	call	h2_trailers_out			; HEADERS with END_STREAM
	jc	.wait
	jmp	.finished
.no_trailers:
	call	h2_room
	cmp	eax,9
	jb	.wait
	xor	esi,esi
	mov	dl,H2F_DATA
	mov	cl,H2_END_STREAM
	mov	r8d,[r15+H_H2SID]
	call	h2_frame
.finished:
	and	dword [r15+H_H2F],not S2F_FINISH
	or	dword [r15+H_H2F],S2F_END
	call	h2_untable			; ebp = the stream
	push	rbx
	mov	edi,ebp
	call	session_close
	pop	rbx
.done:
	clc
	jmp	.out
.wait:
	stc
.out:
	pop	r15
	pop	r12
	pop	rbp
	pop	rbx
	ret

; ebp = stream session: out of its connection's table (c2 registers)
h2_untable:
	mov	eax,ebp				; its home slot first
	shl	rax,H_SHIFT
	add	rax,[g_http_base]
	mov	r8d,[rax+H_H2SID]
	shr	r8d,1
	and	r8d,H2_MAXS - 1
	shl	r8d,4
	lea	r8,[r13+C2_ST+r8]
	cmp	dword [r8+S2_SID],0
	je	.scan
	cmp	[r8+S2_SESS],ebp
	jne	.scan
	h2_away	sub, r8
	mov	dword [r8+S2_SID],0
	dec	dword [r13+C2_NSTR]
	ret
.scan:
	cmp	dword [r13+C2_AWAY],0		; none away from its home slot: not in
	je	.gone				; the table (taken out already, nearly always)
	lea	r8,[r13+C2_ST]
	mov	ecx,H2_MAXS
.next:
	cmp	dword [r8+S2_SID],0
	je	.skip
	cmp	[r8+S2_SESS],ebp
	jne	.skip
	h2_away	sub, r8
	mov	dword [r8+S2_SID],0
	dec	dword [r13+C2_NSTR]
	ret
.skip:
	add	r8,S2_SIZE
	dec	ecx
	jnz	.next
	ret
.gone:
	ret

; r15 = stream record whose pending bytes start with an HTTP/1.1 head
; ("HTTP/1.1 NNN reason\r\n" fields "\r\n"): a HEADERS frame from it, the
; pending bytes advanced past it. CF when OUT has no room for it.
; Connection-specific fields are dropped, names go lower case.
; ---------------------------------------------------- HPACK dynamic table out

; h2_head_out, a block's start: rdi = where it is written, r13 = connection.
; Our table's size: the client's SETTINGS_HEADER_TABLE_SIZE up to 4096, said
; (a size update, RFC 7541 6.3) when it is not the 4096 the decoder starts
; with, or when the client lowered it since. rdi advanced. Keeps rsi, rbp,
; r8-r9, r11-r15.
ht_block_start:
	mov	eax,[r13+C2_HTPEER]
	cmp	eax,4096
	jbe	@f
	mov	eax,4096
@@:
	mov	ecx,[r13+C2_HTMAX]
	test	ecx,ecx
	jnz	.known
	lea	ecx,[rax+1]
	mov	[r13+C2_HTMAX],ecx
	cmp	eax,4096
	jne	.say
	ret
.known:
	dec	ecx
	cmp	eax,ecx
	jae	.done				; (a larger one: ours stays)
	lea	ecx,[rax+1]
	mov	[r13+C2_HTMAX],ecx
	push	rax
	call	ht_evict_to			; eax = the bytes left at most
	pop	rax
.say:
	mov	cl,5
	mov	dl,0x20
	call	hp_put_int
.done:
	ret

; eax = bytes: entries evicted, oldest first, until the table holds at most
; that many. r13 = connection. Clobbers rcx, rdx.
ht_evict_to:
.next:
	cmp	[r13+C2_HTSZ],eax
	jbe	.out
	mov	ecx,[r13+C2_HTEV]
	cmp	ecx,[r13+C2_HTINS]
	jae	.out
	and	ecx,HT_RING - 1
	movzx	edx,word [r13+C2_HTSIZES+rcx*2]
	sub	[r13+C2_HTSZ],edx
	inc	dword [r13+C2_HTEV]
	jmp	.next
.out:
	ret

; the block did not go: the table as it was (entries written in slots since
; are then numbered past what was inserted, so never named until written
; again). r13 = connection. Keeps all but rax.
ht_rollback:
	mov	eax,[g_ht_save]
	mov	[r13+C2_HTINS],eax
	mov	eax,[g_ht_save+4]
	mov	[r13+C2_HTEV],eax
	mov	eax,[g_ht_save+8]
	mov	[r13+C2_HTSZ],eax
	mov	eax,[g_ht_save+12]
	mov	[r13+C2_HTMAX],eax
	ret

; rdi = dst, rsi = name (lower case), edx = its length, rcx = value, r8d =
; its length, r13 = the connection: one field, as hpack_encode writes it, but
; for the fields that come again on a connection (ht_names): named by their
; index when the table has them, else written with incremental indexing and
; added (RFC 7541 6.1, 6.2.1). rax = dst after it.
hpack_encode_dyn:
	cmp	dword [r13+C2_HTMAX],1		; (no table: the client said 0)
	jbe	hpack_encode
	lea	eax,[rdx+r8]
	cmp	eax,HT_SLOT - 8
	ja	hpack_encode
	push	rdi
	push	rsi
	push	rdx
	push	rcx
	push	r8
	mov	rdi,rsi
	mov	esi,edx
	lea	rdx,[ht_names]
	call	name_in
	pop	r8
	pop	rcx
	pop	rdx
	pop	rsi
	pop	rdi
	jz	hpack_encode
	push	rbx
	push	rbp
	push	r12
	push	r14
	push	r15
	mov	rbx,rdi
	mov	r12,rsi
	mov	ebp,edx
	mov	r14,rcx
	mov	r15d,r8d
	; in the table?
	lea	r11,[r13+C2_HTSLOT]
	mov	r9d,HT_SLOTS
.slot:
	mov	eax,[r11]
	test	eax,eax
	jz	.slot_next
	dec	eax				; its number
	cmp	eax,[r13+C2_HTEV]
	jb	.slot_next
	cmp	eax,[r13+C2_HTINS]
	jae	.slot_next
	movzx	ecx,byte [r11+4]
	cmp	ecx,ebp
	jne	.slot_next
	movzx	ecx,byte [r11+5]
	cmp	ecx,r15d
	jne	.slot_next
	push	rax
	lea	rdi,[r11+8]
	mov	rsi,r12
	mov	edx,ebp
	call	mem_eq
	test	eax,eax
	jz	@f
	lea	rdi,[r11+8+rbp]
	mov	rsi,r14
	mov	edx,r15d
	call	mem_eq
@@:
	pop	rcx
	test	eax,eax
	jz	.slot_next
	; indexed: 61 + inserted - its number
	mov	eax,[r13+C2_HTINS]
	sub	eax,ecx
	add	eax,61
	mov	rdi,rbx
	mov	cl,7
	mov	dl,0x80
	call	hp_put_int
	jmp	.out
.slot_next:
	add	r11,HT_SLOT
	dec	r9d
	jnz	.slot
	; not there: written with incremental indexing (01), its name the static
	; table's when it has it; one larger than the whole table is not (the
	; decoder would empty it and add nothing, RFC 7541 4.4)
	lea	eax,[rbp+r15+32]
	mov	ecx,[r13+C2_HTMAX]
	dec	ecx
	cmp	eax,ecx
	jbe	@f
	mov	rdi,rbx
	mov	rsi,r12
	mov	edx,ebp
	mov	rcx,r14
	mov	r8d,r15d
	call	hpack_encode
	mov	rdi,rax
	jmp	.out
@@:
	mov	rsi,r12
	mov	edx,ebp
	call	hp_static_name
	mov	rdi,rbx
	push	rax
	mov	cl,6
	mov	dl,0x40
	call	hp_put_int
	pop	rax
	test	eax,eax
	jnz	@f
	mov	rsi,r12
	mov	ecx,ebp
	call	hp_put_str
@@:
	mov	rsi,r14
	mov	ecx,r15d
	call	hp_put_str
	mov	rbx,rdi
	; and added, as the decoder adds it: room made, oldest first
	lea	eax,[rbp+r15+32]		; its size (RFC 7541 4.1)
	push	rax
	mov	ecx,[r13+C2_HTMAX]
	dec	ecx
	sub	ecx,eax
	mov	eax,ecx
	call	ht_evict_to
	pop	rax
	mov	ecx,[r13+C2_HTINS]
	mov	edx,ecx
	and	edx,HT_RING - 1
	mov	[r13+C2_HTSIZES+rdx*2],ax
	add	[r13+C2_HTSZ],eax
	; its slot: by its number
	mov	eax,ecx
	xor	edx,edx
	mov	r9d,HT_SLOTS
	div	r9d
	imul	edx,edx,HT_SLOT
	lea	rdi,[r13+C2_HTSLOT+rdx]
	inc	ecx
	mov	[r13+C2_HTINS],ecx
	mov	[rdi],ecx			; (its number + 1)
	mov	[rdi+4],bpl
	mov	[rdi+5],r15b
	add	rdi,8
	mov	rsi,r12
	mov	ecx,ebp
	rep	movsb
	mov	rsi,r14
	mov	ecx,r15d
	rep	movsb
	mov	rdi,rbx
.out:
	mov	rax,rdi
	pop	r15
	pop	r14
	pop	r12
	pop	rbp
	pop	rbx
	ret

; the fields a connection's answers say again and again
ht_names db 4,'date',12,'content-type',6,'server',16,'content-encoding',4,'vary'
	db 13,'cache-control',13,'accept-ranges',27,'access-control-allow-origin'
	db 22,'x-content-type-options',25,'strict-transport-security',7,'alt-svc'
	db 13,'grpc-encoding',11,'grpc-status',12,'grpc-message',0

; rsi = bytes, ecx = their length: edx = where the first CR LF CR LF begins
; (a head's end). CF: none. Thirty-two bytes a step: every CR a candidate.
; Keeps all but rax, rdx, ymm0, ymm1.
crlf2_find:
	push	rbx
	xor	edx,edx
	vpbroadcastb ymm1,byte [.cr]
.vec:
	lea	eax,[rdx+32+3]
	cmp	eax,ecx
	ja	.tail
	vpcmpeqb ymm0,ymm1,[rsi+rdx]
	vpmovmskb eax,ymm0
.bits:
	test	eax,eax
	jz	.next
	tzcnt	ebx,eax
	add	ebx,edx
	cmp	dword [rsi+rbx],0x0A0D0A0D
	je	.hit
	blsr	eax,eax
	jmp	.bits
.next:
	add	edx,32
	jmp	.vec
.tail:
	lea	eax,[rdx+4]
	cmp	eax,ecx
	ja	.none
	cmp	dword [rsi+rdx],0x0A0D0A0D
	je	.found
	inc	edx
	jmp	.tail
.hit:
	mov	edx,ebx
.found:
	vzeroupper
	pop	rbx
	clc
	ret
.none:
	vzeroupper
	pop	rbx
	stc
	ret
.cr	db 13

; A field line of a text head okena wrote (h2_head_out, h3_head_out turn it
; into a field section): rsi = the head, ecx = the line's start, ebp = the
; head's length. r8d = the name's end (its ':'), r10d = the value's start
; (past the spaces), edx = its end (the line's CRLF); the name lower case
; in place. CF when a CR comes before any ':'. A line whose ':' and CR lie in
; the 32 bytes from its start, and inside the head, is one compare of them
; all (most of them: a byte at a time, 150-odd instructions a line).
; Keeps all but rax, rdx, r8, r10, r11, ymm0-ymm3, flags.
head_line:
	cmp	ebp,32
	jb	.slow
	; the 32 bytes from the line's start, or the head's last 32 (the line's
	; bytes then their tail: from o in them)
	mov	eax,ebp
	sub	eax,32
	cmp	eax,ecx
	cmova	eax,ecx				; where the 32 begin
	mov	r10d,ecx
	sub	r10d,eax			; o
	vmovdqu	ymm0,[rsi+rax]
	vpbroadcastb ymm1,byte [.colon]
	vpcmpeqb ymm1,ymm1,ymm0
	vpmovmskb r8d,ymm1
	vpbroadcastb ymm1,byte [crlf2_find.cr]
	vpcmpeqb ymm1,ymm1,ymm0
	vpmovmskb edx,ymm1
	shrx	r8d,r8d,r10d			; from the line's start
	shrx	edx,edx,r10d
	tzcnt	r8d,r8d				; (32: none)
	tzcnt	edx,edx
	cmp	r8d,edx
	jae	.slow_z				; no ':' before the first CR here
	; the name's capitals ('A' - 1 < b < 'Z' + 1, o - 1 < i < o + name), or 0x20
	vpbroadcastb ymm1,byte [.a1]
	vpcmpgtb ymm1,ymm0,ymm1
	vpbroadcastb ymm2,byte [.z1]
	vpcmpgtb ymm2,ymm2,ymm0
	vpand	ymm1,ymm1,ymm2
	lea	r11d,[r10+r8]
	vmovd	xmm2,r11d
	vpbroadcastb ymm2,xmm2
	vpcmpgtb ymm2,ymm2,yword [.index]
	vpand	ymm1,ymm1,ymm2
	lea	r11d,[r10-1]
	vmovd	xmm2,r11d
	vpbroadcastb ymm2,xmm2
	vmovdqu	ymm3,yword [.index]
	vpcmpgtb ymm2,ymm3,ymm2
	vpand	ymm1,ymm1,ymm2
	vptest	ymm1,ymm1
	jz	@f
	vpbroadcastb ymm2,byte [.bit5]
	vpand	ymm1,ymm1,ymm2
	vpor	ymm0,ymm0,ymm1
	vmovdqu	[rsi+rax],ymm0
@@:
	vzeroupper
	add	r8d,ecx				; the ':'
	add	edx,ecx				; the first CR seen, or past the 32
	lea	r10d,[r8+1]
@@:
	cmp	byte [rsi+r10],' '
	jne	@f
	inc	r10d
	jmp	@b
@@:
	; the value's end: the CRLF, from the CR seen or past the 32
	cmp	word [rsi+rdx],0x0A0D
	je	@f
	inc	edx
	jmp	@b
@@:
	clc
	ret
.slow_z:
	vzeroupper
.slow:
	; a byte at a time: the name to ':', the spaces, the value to CRLF
	mov	edx,ecx
@@:
	cmp	byte [rsi+rdx],':'
	je	@f
	cmp	byte [rsi+rdx],13
	je	.broken
	inc	edx
	jmp	@b
@@:
	mov	r8d,edx
	inc	edx
@@:
	cmp	byte [rsi+rdx],' '
	jne	@f
	inc	edx
	jmp	@b
@@:
	mov	r10d,edx
@@:
	cmp	word [rsi+rdx],0x0A0D
	je	@f
	inc	edx
	jmp	@b
@@:
	mov	eax,ecx
.lc:
	cmp	eax,r8d
	jae	.lc_done
	movzx	r11d,byte [rsi+rax]
	sub	r11d,'A'
	cmp	r11d,25
	ja	@f
	or	byte [rsi+rax],0x20
@@:
	inc	eax
	jmp	.lc
.lc_done:
	clc
	ret
.broken:
	stc
	ret
.colon	db ':'
.a1	db 'A' - 1
.z1	db 'Z' + 1
.bit5	db 0x20
.index	db 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
	db 16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31

; rdi = a field name (lower case), esi = its length: CF clear when it is a
; connection-specific one (RFC 9113 8.2.2, RFC 9114 4.2), which HTTP/2 and
; HTTP/3 do not carry. Their lengths first: most names have none of them.
; Clobbers rax, rcx, rdx.
h_conn_field:
	cmp	esi,17
	ja	.no
	mov	eax,(1 shl 7) or (1 shl 10) or (1 shl 16) or (1 shl 17)
	bt	eax,esi
	jnc	.no
	lea	rdx,[h2_stream_new.n_conn]
	jmp	h2_name_in
.no:
	stc
	ret

; h2_head_out's memo (HB_H2RM). rsi = the head, ebp = its length, r15 =
; stream, r13 = connection. CF clear on a hit: the block in g_h2tmp, rdi
; past it, r9d, g_h2_cl0, g_h2_dl as encoding it gave. CF set otherwise, the
; head's text kept aside (when it fits) for h2_rm_keep. Keeps rsi, rbp.
h2_rm_look:
	xor	r9d,r9d				; the key
	test	dword [r15+H_H2F],S2F_WS
	jz	@f
	or	r9d,1
@@:
	test	dword [r15+H_FLAGS],HX_HEAD
	jz	@f
	or	r9d,2
@@:
	h_own_answer r15
	jne	@f
	or	r9d,4
@@:
	mov	[g_rm_key],r9d
	mov	dword [g_rm_staged],0
	cmp	ebp,H2RM_TCAP
	ja	.miss
	lea	rdx,[r13+HB_H2RM-HB_H2]
	cmp	dword [rdx+H2RM_VALID],0
	je	.stage
	cmp	ebp,[rdx+H2RM_TLEN]
	jne	.stage
	cmp	r9d,[rdx+H2RM_KEY]
	jne	.stage
	mov	eax,[r13+C2_HTPEER]
	cmp	eax,[rdx+H2RM_HT]
	jne	.stage
	mov	eax,[r13+C2_HTMAX]
	cmp	eax,[rdx+H2RM_HT+4]
	jne	.stage
	mov	eax,[r13+C2_HTINS]
	cmp	eax,[rdx+H2RM_HT+8]
	jne	.stage
	mov	eax,[r13+C2_HTEV]
	cmp	eax,[rdx+H2RM_HT+12]
	jne	.stage
	mov	eax,[r13+C2_HTSZ]
	cmp	eax,[rdx+H2RM_HT+16]
	jne	.stage
	; the text, 32 bytes at a time, the last 32 over what came before
	xor	ecx,ecx
	cmp	ebp,32
	jb	.cmp_small
.cmp32:
	lea	eax,[rcx+32]
	cmp	eax,ebp
	jbe	@f
	mov	ecx,ebp
	sub	ecx,32
@@:
	vmovdqu	ymm0,[rsi+rcx]
	vpcmpeqb ymm0,ymm0,[rdx+H2RM_TEXT+rcx]
	vpmovmskb eax,ymm0
	cmp	eax,-1
	jne	.stage_vz
	add	ecx,32
	cmp	ecx,ebp
	jb	.cmp32
	vzeroupper
	jmp	.hit
.cmp_small:
	cmp	ecx,ebp
	jae	.hit
	mov	al,[rsi+rcx]
	cmp	al,[rdx+H2RM_TEXT+rcx]
	jne	.stage
	inc	ecx
	jmp	.cmp_small
.hit:
	push	rsi
	lea	rsi,[rdx+H2RM_BLOCK]
	lea	rdi,[g_h2tmp]
	mov	ecx,[rdx+H2RM_BLEN]
	call	copy_rep
	pop	rsi
	mov	r9d,[rdx+H2RM_ST]
	mov	eax,[rdx+H2RM_CL0]
	mov	[g_h2_cl0],eax
	mov	rax,[rdx+H2RM_DL]
	mov	[g_h2_dl],rax
	clc
	ret
.stage_vz:
	vzeroupper
.stage:
	call	h2_rc_find			; one of the heads before: swapped in
	jnc	.hit
	call	h2_rc_save			; else the last one kept there
	; kept aside as it is now (the encoding lowers names in place)
	mov	dword [rdx+H2RM_VALID],0
	push	rsi
	lea	rdi,[rdx+H2RM_TEXT]
	mov	ecx,ebp
	call	copy_rep
	pop	rsi
	mov	[rdx+H2RM_TLEN],ebp
	mov	dword [g_rm_staged],1
.miss:
	stc
	ret

; rsi = an H2RM, rdi = where: its used bytes. Keeps all but rax, rcx, rsi, rdi.
h2_rc_copy:
	push	rsi
	push	rdi
	mov	ecx,[rsi+H2RM_TLEN]
	add	ecx,H2RM_TEXT
	call	copy_small
	mov	rdi,[rsp]
	mov	rsi,[rsp+8]
	add	rsi,H2RM_BLOCK
	add	rdi,H2RM_BLOCK
	mov	ecx,[rsi-H2RM_BLOCK+H2RM_BLEN]
	call	copy_small
	pop	rdi
	pop	rsi
	ret

; h2_rm_look, rdx = the connection's H2RM about to change: it into H2RC's
; next entry when it holds a block. Keeps all but rax, rcx, rdi.
h2_rc_save:
	cmp	dword [rdx+H2RM_VALID],0
	je	.out
	push	rsi
	lea	rax,[rdx-HB_H2RM]
	mov	ecx,[rax+HB_H2RC]
	inc	ecx
	cmp	ecx,H2RC_N
	jb	@f
	xor	ecx,ecx
@@:
	mov	[rax+HB_H2RC],ecx
	imul	ecx,ecx,H2RM_SIZE
	lea	rdi,[rax+HB_H2RC+H2C_ENT+rcx]
	mov	rsi,rdx
	call	h2_rc_copy
	pop	rsi
.out:
	ret

; h2_rm_look, rdx = H2RM, rsi/ebp = the head, r9d = its key: CF clear when
; one of H2RC's is that head encoded with the table as it is now; that and
; H2RM change places (rdx is H2RM still). Keeps rsi, rbp, rdx, r9.
h2_rc_find:
	push	rbx
	push	r8
	lea	rbx,[rdx-HB_H2RM+HB_H2RC+H2C_ENT]
	xor	r8d,r8d
.entry:
	cmp	r8d,H2RC_N
	jae	.none
	cmp	dword [rbx+H2RM_VALID],0
	je	.next
	cmp	ebp,[rbx+H2RM_TLEN]
	jne	.next
	cmp	r9d,[rbx+H2RM_KEY]
	jne	.next
	mov	eax,[r13+C2_HTPEER]
	cmp	eax,[rbx+H2RM_HT]
	jne	.next
	mov	eax,[r13+C2_HTMAX]
	cmp	eax,[rbx+H2RM_HT+4]
	jne	.next
	mov	eax,[r13+C2_HTINS]
	cmp	eax,[rbx+H2RM_HT+8]
	jne	.next
	mov	eax,[r13+C2_HTEV]
	cmp	eax,[rbx+H2RM_HT+12]
	jne	.next
	mov	eax,[r13+C2_HTSZ]
	cmp	eax,[rbx+H2RM_HT+16]
	jne	.next
	push	rsi
	push	rdx
	lea	rdi,[rbx+H2RM_TEXT]
	mov	ecx,ebp
	call	mem_same
	pop	rdx
	pop	rsi
	je	.found
.next:
	add	rbx,H2RM_SIZE
	inc	r8d
	jmp	.entry
.found:
	push	rsi
	push	rdx
	mov	rsi,rdx				; H2RM and it change places
	lea	rdi,[g_h2rc_tmp]
	call	h2_rc_copy
	mov	rsi,rbx
	mov	rdi,[rsp]
	call	h2_rc_copy
	lea	rsi,[g_h2rc_tmp]
	mov	rdi,rbx
	call	h2_rc_copy
	pop	rdx
	pop	rsi
	pop	r8
	pop	rbx
	clc
	ret
.none:
	pop	r8
	pop	rbx
	stc
	ret

; h2_head_out at its block: r12d = its length, r9d, g_h2_cl0, g_h2_dl. Kept
; with the text h2_rm_look set aside when encoding it changed nothing in the
; table (then the same head encodes the same way while the table stays).
; Keeps all but rax, rcx, rdx, flags.
h2_rm_keep:
	cmp	dword [g_rm_staged],0
	je	.out
	mov	dword [g_rm_staged],0
	cmp	r12d,H2RM_BCAP
	ja	.out
	mov	eax,[r13+C2_HTMAX]		; nothing changed in the table
	cmp	eax,[g_ht_save+12]
	jne	.out
	mov	eax,[r13+C2_HTINS]
	cmp	eax,[g_ht_save]
	jne	.out
	mov	eax,[r13+C2_HTEV]
	cmp	eax,[g_ht_save+4]
	jne	.out
	mov	eax,[r13+C2_HTSZ]
	cmp	eax,[g_ht_save+8]
	jne	.out
	lea	rdx,[r13+HB_H2RM-HB_H2]
	mov	eax,[r13+C2_HTPEER]
	mov	[rdx+H2RM_HT],eax
	mov	eax,[r13+C2_HTMAX]
	mov	[rdx+H2RM_HT+4],eax
	mov	eax,[r13+C2_HTINS]
	mov	[rdx+H2RM_HT+8],eax
	mov	eax,[r13+C2_HTEV]
	mov	[rdx+H2RM_HT+12],eax
	mov	eax,[r13+C2_HTSZ]
	mov	[rdx+H2RM_HT+16],eax
	mov	eax,[g_rm_key]
	mov	[rdx+H2RM_KEY],eax
	mov	[rdx+H2RM_ST],r9d
	mov	eax,[g_h2_cl0]
	mov	[rdx+H2RM_CL0],eax
	mov	rax,[g_h2_dl]
	mov	[rdx+H2RM_DL],rax
	mov	[rdx+H2RM_BLEN],r12d
	push	rsi
	push	rdi
	lea	rsi,[g_h2tmp]
	lea	rdi,[rdx+H2RM_BLOCK]
	mov	ecx,r12d
	rep	movsb
	pop	rdi
	pop	rsi
	mov	dword [rdx+H2RM_VALID],1
.out:
	ret

h2_head_out:
	push	r12
	push	rbp
	mov	rsi,[r15+H_H2PP]
	mov	ecx,[r15+H_H2PL]
	; the head's end
	call	crlf2_find
	jc	.broken
.found:
	mov	dword [g_h2_cl0],0
	mov	qword [g_h2_dl],-1
	lea	ebp,[rdx+4]			; ebp = the head's length
	cmp	ebp,13
	jb	.broken
	; the encoder's table as it was: back to it if this block does not go
	mov	eax,[r13+C2_HTINS]
	mov	[g_ht_save],eax
	mov	eax,[r13+C2_HTEV]
	mov	[g_ht_save+4],eax
	mov	eax,[r13+C2_HTSZ]
	mov	[g_ht_save+8],eax
	mov	eax,[r13+C2_HTMAX]
	mov	[g_ht_save+12],eax
	; room for it first (the block is never larger than the text plus a few
	; bytes a field, with its frame headers): a stream that waits for room
	; does not encode its head again each time it is tried
	call	h2_room
	mov	ecx,ebp
	shr	ecx,3
	lea	ecx,[rcx+rbp+2*9+H2_CTRL+64]
	cmp	eax,ecx
	jb	.full
	; the same head as the last one encoded: its block again
	call	h2_rm_look
	jnc	.block
	lea	rdi,[g_h2tmp]
	lea	r12,[g_h2tmp+20480-512]		; the block's limit
	call	ht_block_start
	; :status
	push	rsi
	lea	rcx,[rsi+9]
	test	dword [r15+H_H2F],S2F_WS	; WebSocket: the backend's 101 is the
	jz	@f				; stream's 200 (RFC 8441)
	cmp	dword [rsi+9],'101 '
	jne	@f
	lea	rcx,[.s200]
@@:
	push	rcx
	lea	rsi,[.status]
	mov	edx,7
	mov	r8d,3
	call	hpack_encode
	mov	rdi,rax
	pop	rcx
	pop	rsi
	movzx	eax,word [rcx]			; 1xx: an informational head
	mov	r9d,eax
	; the fields: from after the status line to the empty line
	xor	ecx,ecx
@@:
	cmp	word [rsi+rcx],0x0A0D
	je	@f
	inc	ecx
	jmp	@b
@@:
	add	ecx,2
.line:
	lea	eax,[rcx+2]
	cmp	eax,ebp
	jae	.block				; the empty line
	; the name (lower case in place: the buffer is the exchange's, sent
	; once), the value
	call	head_line			; r8d name end, r10d value, edx its end
	jc	.broken
	push	rsi
	push	rdx
	push	rcx
	lea	rax,[rsi+rcx]			; skip connection-specific fields
	push	rdi
	mov	rdi,rax
	mov	esi,r8d
	sub	esi,ecx
	call	h_conn_field
	pop	rdi
	pop	rcx
	pop	rdx
	pop	rsi
	jnc	.next_line
	test	dword [r15+H_H2F],S2F_WS	; nor the handshake's answer key
	jz	@f
	push	rsi
	push	rdx
	push	rcx
	push	r9
	push	rdi
	lea	rdi,[rsi+rcx]
	mov	esi,r8d
	sub	esi,ecx
	lea	rdx,[h2_stream_new.n_ws]
	call	h2_name_in
	pop	rdi
	pop	r9
	pop	rcx
	pop	rdx
	pop	rsi
	jnc	.next_line
@@:
	; content-length: 0 (the name lower case by now): the stream ends with it
	mov	eax,r8d
	sub	eax,ecx
	cmp	eax,14
	jne	.cl_done
	mov	rax,qword [rsi+rcx]
	cmp	rax,qword [.n_cl]
	jne	.cl_done
	mov	rax,qword [rsi+rcx+6]
	cmp	rax,qword [.n_cl+6]
	jne	.cl_done
	push	rcx				; its value: digits, at most 18
	push	r11
	xor	eax,eax
	mov	ecx,r10d
.cl_digit:
	cmp	ecx,edx
	jae	.cl_value
	movzx	r11d,byte [rsi+rcx]
	sub	r11d,'0'
	cmp	r11d,9
	ja	.cl_bad
	imul	rax,rax,10
	add	rax,r11
	inc	ecx
	mov	r11d,ecx
	sub	r11d,r10d
	cmp	r11d,18
	jbe	.cl_digit
.cl_bad:
	mov	rax,-1
.cl_value:
	cmp	ecx,r10d
	je	.cl_bad				; (no digits)
	mov	[g_h2_dl],rax
	test	rax,rax
	jnz	@f
	mov	dword [g_h2_cl0],H2_END_STREAM
@@:
	pop	r11
	pop	rcx
	; a small body's length goes unsaid: it goes whole, its last DATA frame
	; ends the stream (RFC 9113 8.1.1 makes the field optional), and a
	; field less is work less for every client (h2load: 7% more answers a
	; second). Said for a HEAD (the only way to know the size), a larger
	; body (a client's progress, its buffer), and a backend's answer (a
	; proxy passes on what it was given).
	mov	rax,[g_h2_dl]
	test	rax,rax
	jle	.cl_done
	cmp	rax,H2_CL_QUIET
	ja	.cl_done
	test	dword [r15+H_FLAGS],HX_HEAD
	jnz	.cl_done
	h_own_answer r15			; (an answer okena makes; a backend's head
	je	.next_line			; goes on as it came)
.cl_done:
	cmp	rdi,r12
	ja	.broken				; a head larger than one block
	push	rsi
	push	rdx
	push	r9
	lea	rax,[rsi+rcx]			; name
	lea	r11,[rsi+r10]			; value
	mov	r8d,r8d
	sub	r8d,ecx
	push	rax
	mov	eax,edx
	sub	eax,r10d
	mov	edx,r8d
	mov	r8d,eax
	pop	rsi
	mov	rcx,r11
	call	hpack_encode_dyn
	mov	rdi,rax
	pop	r9
	pop	rdx
	pop	rsi
.next_line:
	lea	ecx,[rdx+2]
	jmp	.line
.block:
	; the block in HEADERS (and CONTINUATION past the client's frame size)
	lea	rax,[g_h2tmp]
	sub	rdi,rax
	mov	r12d,edi			; its length
	call	h2_rm_keep			; (a block that changed nothing: kept)
	; a final head that says content-length: 0 ends the stream itself (a
	; gRPC Trailers-Only answer must)
	xor	eax,eax
	cmp	r9b,'1'
	je	@f
	mov	eax,[g_h2_cl0]			; (seen among its fields)
	mov	rdx,[g_h2_dl]			; (and the body's length, for its last DATA)
	mov	[r15+H_H2DL],rdx
@@:
	mov	[g_h2tmp_es],eax
	mov	eax,r12d			; its frames: one when it fits (nearly
	cmp	eax,[r13+C2_PMAXF]		; always), no division
	jae	.frames
	xor	eax,eax
	jmp	.one
.frames:
	xor	edx,edx
	div	dword [r13+C2_PMAXF]
.one:
	inc	eax
	imul	eax,eax,9
	lea	eax,[rax+r12+H2_CTRL]
	push	rax
	call	h2_room
	pop	rdx
	cmp	eax,edx
	jb	.full
	lea	r11,[g_h2tmp]
	mov	r10b,H2F_HEADERS
.frame:
	mov	esi,r12d
	cmp	esi,[r13+C2_PMAXF]
	jbe	@f
	mov	esi,[r13+C2_PMAXF]
@@:
	xor	ecx,ecx
	cmp	esi,r12d
	jne	@f
	mov	cl,H2_END_HEADERS
@@:
	cmp	r10b,H2F_HEADERS
	jne	@f
	or	ecx,[g_h2tmp_es]
@@:
	push	rsi
	push	r11
	push	r10
	mov	dl,r10b
	mov	r8d,[r15+H_H2SID]
	call	h2_frame
	pop	r10
	pop	r11
	pop	rcx
	mov	rsi,r11
	add	r11,rcx
	sub	r12d,ecx
	call	copy_rep
	mov	r10b,H2F_CONT
	test	r12d,r12d
	jnz	.frame
	; past the head
	add	[r15+H_H2PP],rbp
	sub	[r15+H_H2PL],ebp
	cmp	r9b,'1'				; 1xx: another head follows
	je	@f
	or	dword [r15+H_H2F],S2F_HEAD
	cmp	dword [g_h2tmp_es],0
	je	@f
	or	dword [r15+H_H2F],S2F_END	; the stream ended with it
@@:
	clc
	jmp	.out
.broken:
	; not a head we wrote (cannot happen): the stream is reset
	call	ht_rollback
	mov	dword [r15+H_H2PL],0
	or	dword [r15+H_H2F],S2F_RST
	mov	esi,[r15+H_H2SID]
	mov	edx,H2E_INTERNAL
	call	h2_out_rst
	clc
	jmp	.out
.full:
	call	ht_rollback
	stc
.out:
	pop	rbp
	pop	r12
	ret
.status	db ':status'
.s200	db '200'
.n_cl	db 'content-length'


; r15 = stream record whose response had trailers (HB_TRAIL, CK_TLEN
; bytes of "name: value\r\n"): a HEADERS frame with END_STREAM from
; them, names lower case, connection-specific fields dropped. CF when OUT
; has no room for it.
h2_trailers_out:
	push	rbx
	push	r12
	mov	rbx,[r15+H_BUF]
	add	rbx,HB_TRAIL			; rbx = the lines
	mov	r12d,[r15+H_RCK+CK_TLEN]	; r12d = their length
	mov	eax,[r13+C2_HTINS]		; the encoder's table as it was: back
	mov	[g_ht_save],eax			; to it if the block does not go
	mov	eax,[r13+C2_HTEV]
	mov	[g_ht_save+4],eax
	mov	eax,[r13+C2_HTSZ]
	mov	[g_ht_save+8],eax
	mov	eax,[r13+C2_HTMAX]
	mov	[g_ht_save+12],eax
	lea	rdi,[g_h2tmp]
	xor	ecx,ecx				; a line's start
.line:
	cmp	ecx,r12d
	jae	.block
	mov	edx,ecx				; the name, to ':'
@@:
	cmp	edx,r12d
	jae	.block
	cmp	byte [rbx+rdx],':'
	je	@f
	movzx	eax,byte [rbx+rdx]
	lea	r8d,[rax-'A']
	cmp	r8d,25
	ja	.lc
	or	byte [rbx+rdx],0x20
.lc:
	inc	edx
	jmp	@b
@@:
	mov	r8d,edx				; the name's end
	inc	edx
@@:
	cmp	byte [rbx+rdx],' '
	je	.sp
	cmp	byte [rbx+rdx],9
	jne	@f
.sp:
	inc	edx
	jmp	@b
@@:
	mov	r9d,edx				; the value's start
@@:
	cmp	word [rbx+rdx],0x0A0D
	je	@f
	inc	edx
	jmp	@b
@@:
	push	rdx
	push	rcx
	push	r8
	push	r9
	push	rdi
	lea	rdi,[rbx+rcx]			; connection-specific: dropped
	mov	esi,r8d
	sub	esi,ecx
	lea	rdx,[h2_stream_new.n_conn]
	call	h2_name_in
	pop	rdi
	pop	r9
	pop	r8
	pop	rcx
	pop	rdx
	jnc	.next
	push	rdx
	lea	rsi,[rbx+rcx]			; name
	mov	eax,edx
	sub	eax,r9d				; value length
	mov	edx,r8d
	sub	edx,ecx				; name length
	lea	rcx,[rbx+r9]			; value
	mov	r8d,eax
	call	hpack_encode_dyn		; (grpc-status: one byte once it is in the table)
	mov	rdi,rax
	pop	rdx
.next:
	lea	ecx,[rdx+2]
	jmp	.line
.block:
	lea	rax,[g_h2tmp]
	sub	rdi,rax
	mov	r12d,edi
	call	h2_room
	lea	edx,[r12+9+H2_CTRL]
	cmp	eax,edx
	jb	.full
	mov	esi,r12d
	mov	dl,H2F_HEADERS
	mov	cl,H2_END_HEADERS or H2_END_STREAM
	mov	r8d,[r15+H_H2SID]
	call	h2_frame
	lea	rsi,[g_h2tmp]
	mov	ecx,r12d
	rep	movsb
	clc
	jmp	.out
.full:
	call	ht_rollback
	stc
.out:
	pop	r12
	pop	rbx
	ret

; ebx = stream: its exchange is over (proxy.inc, in place of the next
; request or of closing the client). END_STREAM, then the session goes.
h2s_finish:
	h_rec
	or	dword [r15+H_H2F],S2F_FINISH
	jmp	h2s_kick

; ebx = stream session closing (session_close, both engines): RST_STREAM
; if it ended without END_STREAM, out of its connection's table. Keeps
; rbx, r12.
h2s_closing:
	push	rbx
	push	r12
	push	r13
	push	r14
	push	r15
	h_rec
	mov	r12d,ebx
	mov	edi,[r15+H_H2C]
	mov	eax,edi
	shl	rax,S_SHIFT
	add	rax,[g_sess_base]
	mov	ecx,[rax+S_GEN]
	cmp	ecx,[r15+H_H2CG]
	jne	.out				; its connection is gone
	cmp	dword [rax+S_STATE],ST_OPEN
	jne	.out
	mov	ebx,edi
	push	r15
	c2_regs
	pop	rax				; the stream's record
	test	dword [rax+H_H2F],S2F_END
	jnz	.untable
	or	dword [rax+H_H2F],S2F_END or S2F_RST
	mov	esi,[rax+H_H2SID]
	mov	edx,H2E_INTERNAL
	call	h2_out_rst
.untable:
	push	rbp
	mov	ebp,r12d
	call	h2_untable
	pop	rbp
	mov	edi,r12d
	call	h2_unwait
	mov	eax,[g_h2_procc]		; (within its connection's frames: the
	dec	eax				; pump comes after them, as in h2s_kick)
	cmp	eax,ebx
	je	.out
	call	h2_pump
.out:
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbx
	ret

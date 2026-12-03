#!/bin/bash
# The interop runner's entry point: TESTCASE picks the configuration; a case
# okena does not support exits 127.
#
# As a client okena is a local proxy: an HTTP/1.1 listener on loopback whose
# pool speaks hq-interop (or HTTP/3) to the server, curl fetching REQUESTS
# through it into /downloads; the runner's pcap sees the QUIC side only.
set -e
/setup.sh

if [ "$ROLE" = "client" ]; then
	PROTO=hq
	IDLE=""
	EACH=0
	PROTOX=""
	TLSX=""
	case "$TESTCASE" in
		handshake|transfer|multiplexing|retry|longrtt|blackhole|transferloss| \
		transfercorruption|goodput|crosstraffic|ipv6|rebind-port|rebind-addr| \
		amplificationlimit) ;;
		http3) PROTO=h3 ;;
		chacha20) TLSX="; ciphers chacha20" ;;
		keyupdate) PROTOX="key_update=100" ;;	# a key update of ours early on
		v2) PROTOX="version=v2" ;;		# v1 first, v2 offered (compatible)
		ecn|connectionmigration) ;;		# (to the server's preferred address: always)
		resumption|zerortt) IDLE="idle=1s" ;;	# the first file, then a new connection
		multiconnect|handshakeloss|handshakecorruption) EACH=1 ;;	# a connection each
		*) echo "test case $TESTCASE not supported"; exit 127 ;;
	esac
	/wait-for-it.sh sim:57832 -s -t 30
	set -- $REQUESTS
	HOSTPORT=$(echo "$1" | sed -E 's#^https://([^/]+)/.*#\1#')
	HOST=${HOSTPORT%:*}
	cat > /okena.conf <<EOC
okena { workers 1; keylog ${SSLKEYLOGFILE:-/dev/null} }
pool srv {
	protocol $PROTO connections=1 $PROTOX
	connect timeout=60s $IDLE		# (a handshake through heavy loss takes long)
	tls { verify off; sni $HOST$TLSX }
	server $HOSTPORT
}
http 127.0.0.1:8080 {
	timeout { response 300s; body_idle 120s }
	route /* { to pool srv }
}
EOC
	start() { okena -c /okena.conf & OK=$!; /wait-for-it.sh -q -t 10 127.0.0.1:8080; }
	fetch() {	# fetch URL...: in parallel, into /downloads
		local a=()
		for u in "$@"; do
			p="/${u#https://*/}"
			a+=(-o "/downloads/$(basename "$p")" "http://127.0.0.1:8080$p")
		done
		curl -sf --parallel --parallel-immediate --parallel-max 100 -H "Host: $HOST" "${a[@]}"
	}
	rc=0
	if [ "$EACH" = 1 ]; then
		for u in "$@"; do
			start
			fetch "$u" || rc=1
			kill $OK; wait $OK || true
		done
		exit $rc
	fi
	start
	if [ -n "$IDLE" ]; then
		fetch "$1" || rc=1
		shift
		sleep 2				# its connection closes idle (the ticket kept)
	fi
	[ $# -gt 0 ] && { fetch "$@" || rc=1; }
	kill $OK; wait $OK || true
	exit $rc
fi

if [ "$ROLE" != "server" ]; then
	exit 127
fi

H3=on
case "$TESTCASE" in
	handshake|transfer|multiplexing|longrtt|chacha20|multiconnect|blackhole|keyupdate| \
	handshakeloss|transferloss|handshakecorruption|transfercorruption|amplificationlimit| \
	ipv6|rebind-port|rebind-addr|goodput|crosstraffic|http3|ecn) ;;
	retry) H3=retry ;;
	# xquic keeps a session ticket only when it allows early data
	zerortt|resumption) PREF="early_data on" ;;
	connectionmigration)		# our preferred addresses: another port, both families
		IP4=$(hostname -I | cut -f1 -d" ")
		IP6=$(hostname -I | cut -f2 -d" ")
		PREF="preferred_address $IP4:4433 [$IP6]:4433" ;;
	v2) H3=v2 ;;
	*) echo "test case $TESTCASE not supported"; exit 127 ;;
esac

python3 /files.py /www 127.0.0.1 8000 &
/wait-for-it.sh -q -t 10 127.0.0.1:8000
cat > /okena.conf <<EOC
okena { workers 1 }
http :443 {
	http3 $H3
	$PREF
	access_log stderr
	tls { cert /certs/cert.pem; key /certs/priv.key }
	route /* { to 127.0.0.1:8000 }
}
EOC
exec okena -c /okena.conf

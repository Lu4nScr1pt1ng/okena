"""What the suites of tests/security share: an okena started with its pool
census on (OKENA_DEBUG_POOLS), the census read from /metrics, a wait for
every pool to come back to where it was, its processes' descriptors and
memory, backends, certificates and the pass/fail tally.

    with Okena(conf, engine) as o:        # conf has {metrics} and {engine} in it
        base = o.settled()                # the pools when nothing goes on
        ... traffic ...
        o.back_to(base, "after the flood") # a failed check names the pools left
"""
import os
import pathlib
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"

# pools that keep blocks on purpose when nothing goes on: idle connections to
# backends (and, with io_uring, the slots they sit in) wait for the next
# request; UDP flows wait for their timeout
KEPT = {"upstream_idle", "upstream_slots", "udp_flows"}

fails = 0
SLOT = 0        # each suite its own (base_port): set before anything starts


def check(name, ok, more=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {more}"), flush=True)
    fails += 0 if ok else 1
    return ok


def done(suite):
    print(f"{suite}: " + ("all passed" if not fails else f"{fails} failed"), flush=True)
    sys.exit(1 if fails else 0)


def engine_arg():
    return sys.argv[1] if len(sys.argv) > 1 else "io_uring"


def base_port(slot):
    """Fixed ports below 32768 (the kernel's ephemeral ones start there), apart
    for each suite (slot, 0-98) and engine, so suites that share the host
    network (no user namespaces) never meet."""
    return 20000 + slot * 100 + (0 if engine_arg() == "io_uring" else 50)


def wait_port(port, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return True
        except OSError:
            time.sleep(0.02)
    return False


def tree(pid):
    """pid and every process below it"""
    out, todo = [], [pid]
    while todo:
        p = todo.pop()
        out.append(p)
        for task in pathlib.Path(f"/proc/{p}/task").glob("*"):
            try:
                todo += [int(c) for c in (task / "children").read_text().split()]
            except OSError:
                pass
    return out


class Okena:
    """An okena with the pool census on. conf is a template: {metrics} is the
    address of /metrics, {engine} the I/O engine; the `okena { }` block with
    both is added unless conf has its own (then it must use them)."""

    def __init__(self, conf, engine=None, mport=None, workers=1, env=None, extra_okena=""):
        self.engine = engine or engine_arg()
        self.mport = mport or base_port(SLOT) + 49
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="okena-sec."))
        text = conf.replace("{metrics}", f"127.0.0.1:{self.mport}").replace("{engine}", self.engine)
        if "io_engine" not in text:
            text = (f"okena {{\n    workers {workers}\n    io_engine {self.engine}\n"
                    f"    metrics 127.0.0.1:{self.mport}\n    overload off\n{extra_okena}}}\n" + text)
        self.conf = self.dir / "okena.conf"
        self.conf.write_text(text)
        self.log = self.dir / "okena.log"
        self.env = dict(os.environ, OKENA_DEBUG_POOLS="1", **(env or {}))
        self.p = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *a):
        self.stop()

    def start(self):
        self.p = subprocess.Popen([str(BIN), "-c", str(self.conf)], env=self.env,
                                  stdout=open(self.log, "wb"), stderr=subprocess.STDOUT)
        if not wait_port(self.mport):
            raise RuntimeError(f"okena did not start:\n{self.log.read_text(errors='replace')}")
        # the census comes with the workers' first tick
        end = time.monotonic() + 5
        while time.monotonic() < end and "sessions" not in self.census():
            time.sleep(0.05)

    def stop(self):
        if self.p and self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()

    def alive(self):
        return self.p.poll() is None

    def logged(self):
        return self.log.read_text(errors="replace")

    def metrics(self):
        try:
            return urllib.request.urlopen(f"http://127.0.0.1:{self.mport}/metrics", timeout=5).read().decode()
        except OSError:
            return ""

    def census(self):
        out = {}
        for line in self.metrics().splitlines():
            if line.startswith("okena_debug_pool_in_use{"):
                out[line.split('"')[1]] = int(line.rsplit(" ", 1)[1])
        return out

    def settled(self, quiet=0.0):
        """the census once it stops moving (two ticks alike)"""
        time.sleep(quiet)
        last, end = None, time.monotonic() + 6
        while time.monotonic() < end:
            now = self.census()
            if now == last:
                return now
            last = now
            time.sleep(1.05)
        return last

    def leftovers(self, base, kept=KEPT, timeout=8.0):
        """{pool: (base, now)} for each pool not back at base by the timeout
        (kept pools may stay above it, never below); {} when all are"""
        end = time.monotonic() + timeout
        while True:
            now = self.census()
            diff = {k: (base.get(k, 0), v) for k, v in now.items()
                    if (v < base.get(k, 0)) or (v > base.get(k, 0) and k not in kept)}
            if now and not diff or time.monotonic() > end:
                return diff if now else {"census": "none"}
            time.sleep(0.25)

    def back_to(self, base, what, kept=KEPT, timeout=8.0):
        left = self.leftovers(base, kept, timeout)
        return check(f"pools back after {what}", not left, f"{left}")

    def processes(self):
        return tree(self.p.pid)

    def fds(self):
        n = 0
        for p in self.processes():
            try:
                n += len(os.listdir(f"/proc/{p}/fd"))
            except OSError:
                pass
        return n

    def rss_by_process(self):
        """{name: private KiB} for each okena process (workers numbered)"""
        out = {}
        for p in self.processes():
            try:
                name = pathlib.Path(f"/proc/{p}/comm").read_text().strip()
                kib = sum(int(l.split()[1]) for l in open(f"/proc/{p}/smaps_rollup")
                          if l.startswith(("Private_Clean:", "Private_Dirty:")))
            except OSError:
                continue
            k, i = name, 1
            while k in out:
                i += 1
                k = f"{name}#{i}"
            out[k] = kib
        return out

    def rss_kib(self):
        """resident memory of every okena process, private pages only (shared
        maps like the stats table counted once would hide nothing here)"""
        total = 0
        for p in self.processes():
            try:
                for line in open(f"/proc/{p}/smaps_rollup"):
                    if line.startswith(("Private_Clean:", "Private_Dirty:")):
                        total += int(line.split()[1])
            except OSError:
                pass
        return total


# ------------------------------------------------------------------ backends

class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 1024


def serve(port, handler):
    """handler(sock) on each connection, in a thread of its own; returns the server"""

    class H(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                handler(self.request)
            except OSError:
                pass

    s = _Server(("127.0.0.1", port), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def read_head(sock, data=b""):
    """(head bytes, rest) or (None, data) when the peer closes first"""
    while b"\r\n\r\n" not in data:
        x = sock.recv(65536)
        if not x:
            return None, data
        data += x
    head, rest = data.split(b"\r\n\r\n", 1)
    return head, rest


def headers(head):
    lines = head.decode("latin-1").split("\r\n")
    return lines[0], {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}


def http_backend(sock):
    """An HTTP/1.1 backend with keep-alive: GET /N answers N bytes; POST echoes
    its body's length; /chunked/N answers N bytes chunked; /close/N sends half
    of N and closes; /slow/MS waits that long first."""
    sock.settimeout(30)
    rest = b""
    while True:
        head, rest = read_head(sock, rest)
        if head is None:
            return
        line, h = headers(head)
        method, path = line.split(" ")[:2]
        body = rest
        n = int(h.get("content-length", 0))
        while len(body) < n:
            x = sock.recv(65536)
            if not x:
                return
            body += x
        if h.get("transfer-encoding", "").lower() == "chunked":
            while not body.endswith(b"0\r\n\r\n"):
                x = sock.recv(65536)
                if not x:
                    return
                body += x
            rest, n = b"", len(body)
        else:
            rest = body[n:]
            body = body[:n]
        parts = path.strip("/").split("/")
        if h.get("upgrade", "").lower() == "websocket":
            # 101, then whatever comes back as it came (frames unread: an echo
            # of bytes is all the relay needs)
            sock.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                         b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n" + rest)
            while True:
                x = sock.recv(65536)
                if not x:
                    return
                sock.sendall(x)
        if parts[0] == "slow":
            time.sleep(int(parts[1]) / 1000)
            parts = ["16"]
        if method == "POST":
            out = str(len(body)).encode()
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(out), out))
        elif parts[0] == "chunked":
            size = int(parts[1])
            sock.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            left = size
            while left:
                k = min(left, 7000)
                sock.sendall(b"%x\r\n%s\r\n" % (k, b"c" * k))
                left -= k
            sock.sendall(b"0\r\n\r\n")
        elif parts[0] == "close":
            size = int(parts[1])
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (size, b"h" * (size // 2)))
            return
        else:
            size = int(parts[0]) if parts[0].isdigit() else 2
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % size
                         + b"a" * size)


# --------------------------------------------------------------- certificates

def cert(directory, name="localhost"):
    """a self-signed EC certificate and its key for name: (pem path, key path)"""
    d = pathlib.Path(directory)
    crt, key = d / "cert.pem", d / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-keyout", str(key), "-out", str(crt), "-days", "2", "-subj", f"/CN={name}",
                    "-addext", f"subjectAltName=DNS:{name},IP:127.0.0.1"], check=True, capture_output=True)
    return crt, key


# ------------------------------------------------------------------- clients

def request(port, raw, timeout=5.0, tls=None):
    """send raw bytes, read until the peer closes or goes quiet: the bytes"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    if tls:
        s = tls.wrap_socket(s, server_hostname="localhost")
    try:
        s.sendall(raw)
        out = b""
        while True:
            try:
                x = s.recv(65536)
            except socket.timeout:
                break
            if not x:
                break
            out += x
        return out
    finally:
        s.close()


def get(port, path, keep=None, timeout=5.0):
    """one GET on a fresh connection (or keep, an open socket): (status, body)"""
    s = keep or socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    head, rest = read_head(s)
    if head is None:
        return 0, b""
    line, h = headers(head)
    n = int(h.get("content-length", 0))
    while len(rest) < n:
        x = s.recv(65536)
        if not x:
            break
        rest += x
    if keep is None:
        s.close()
    return int(line.split(" ")[1]), rest


def rst(sock):
    """close with a reset, not a FIN"""
    import struct
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()


def ca_and_leaf(directory, name="localhost"):
    """a CA and a leaf it signed for name and 127.0.0.1 (CA:FALSE, as a server
    certificate must be): (ca pem, leaf pem, leaf key)"""
    d = pathlib.Path(directory)
    ca, cak, crt, key, csr = d / "ca.pem", d / "ca.key", d / "leaf.pem", d / "leaf.key", d / "leaf.csr"
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    subprocess.run(["openssl", "req", "-x509", *ec, "-keyout", str(cak), "-out", str(ca), "-days", "2",
                    "-subj", "/CN=okena test CA", "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign"], check=True, capture_output=True)
    subprocess.run(["openssl", "req", *ec, "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={name}"],
                   check=True, capture_output=True)
    ext = d / "leaf.ext"
    ext.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{name},IP:127.0.0.1\n")
    subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(cak), "-CAcreateserial",
                    "-out", str(crt), "-days", "2", "-extfile", str(ext)], check=True, capture_output=True)
    return ca, crt, key

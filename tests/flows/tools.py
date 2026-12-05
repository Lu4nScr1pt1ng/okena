"""The real servers tests/flows runs okena against, fetched once into
build/flows/bin at pinned versions (go install), the way tests/h2/h2spec.py
fetches h2spec. Without Go or the network, a suite that needs one says so
and is skipped."""
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "flows" / "bin"
sys.path.insert(0, str(ROOT / "tests" / "security"))

GO_TOOLS = {
    "pebble": "github.com/letsencrypt/pebble/v2/cmd/pebble@v2.7.0",
    "dex": "github.com/dexidp/dex/cmd/dex@v2.43.1",
    "versitygw": "github.com/versity/versitygw/cmd/versitygw@v1.0.14",
}


def tool(name):
    """the path of a tool, built on first use; None when it cannot be had"""
    path = BIN / name
    if path.exists():
        return path
    found = shutil.which(name)
    if found:
        return pathlib.Path(found)
    if name not in GO_TOOLS or not shutil.which("go"):
        return None
    BIN.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GOBIN=str(BIN), GOFLAGS="-mod=mod")
    r = subprocess.run(["go", "install", GO_TOOLS[name]], env=env, capture_output=True, timeout=900)
    if r.returncode != 0 or not path.exists():
        print(f"     (go install {GO_TOOLS[name]}: {r.stderr.decode(errors='replace')[-300:]})")
        return None
    return path


def skip(suite, why):
    print(f"skip {suite}: {why}")
    sys.exit(0)


def dns_server(port, answer="127.0.0.1", stop=None):
    """A DNS server on 127.0.0.1:port (UDP) that answers every A query with
    answer, and every other type with no record: names of the test's own."""
    import socket
    import struct
    import threading

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))

    def run():
        while True:
            try:
                q, peer = s.recvfrom(4096)
            except OSError:
                return
            if len(q) < 12:
                continue
            tid = q[:2]
            i = 12
            while i < len(q) and q[i]:
                i += q[i] + 1
            qend = i + 5
            if qend > len(q):
                continue
            qtype = struct.unpack(">H", q[i + 1:i + 3])[0]
            flags = b"\x81\x80"
            if qtype == 1:
                ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(answer)
                head = tid + flags + struct.pack(">HHHH", 1, 1, 0, 0)
            else:
                ans = b""
                head = tid + flags + struct.pack(">HHHH", 1, 0, 0, 0)
            s.sendto(head + q[12:qend] + ans, peer)

    threading.Thread(target=run, daemon=True).start()
    return s

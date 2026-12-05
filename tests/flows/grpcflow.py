#!/usr/bin/env python3
"""gRPC through okena with grpcio on both ends (client over h2c, okena, an
HTTP/2 pool to a grpcio server), on one engine (argument): a unary call
small and of 3 MB, a server stream, a client stream, a bidirectional one
taking turns, metadata out and trailers back, a status of the server's own
with its details, a deadline that runs out (the client told in time, the
server's call cancelled), and a stream the client cancels (the server
hears). Then every pool of okena is back where it was. Runs under
build/qenv's Python (grpcio)."""
import os
import pathlib
import sys
import threading
import time
from concurrent import futures

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VENV = ROOT / "build" / "qenv" / "bin" / "python"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tests" / "security"))
try:
    import grpc
except ImportError:
    if VENV.exists() and sys.executable != str(VENV):
        os.execv(str(VENV), [str(VENV), "-I", __file__] + sys.argv[1:])
    print("skip flow grpc: no grpcio (build/qenv/bin/pip install grpcio)")
    sys.exit(0)

import lib  # noqa: E402
from lib import check  # noqa: E402

lib.SLOT = 21
BACK = lib.base_port(21)
FRONT = BACK + 1
CONF = f"""
pool g {{
    protocol h2
    server 127.0.0.1:{BACK}
    connect idle=1s
}}
http 127.0.0.1:{FRONT} {{
    http2 on
    timeout {{ idle 2s }}     # (short: what a cancel leaves open goes soon, and a real leak still shows)
    route /* {{ to pool g }}
}}
"""

cancelled = {}


def unary(req, ctx):
    md = dict(ctx.invocation_metadata())
    if req == b"fail":
        ctx.set_trailing_metadata((("x-why", "asked"),))
        ctx.abort(grpc.StatusCode.NOT_FOUND, "no such thing")
    if req == b"slow":
        t0 = time.monotonic()
        while ctx.is_active() and time.monotonic() - t0 < 3:
            time.sleep(0.02)
        cancelled["slow"] = not ctx.is_active()
        return b"late"
    ctx.set_trailing_metadata((("x-echo", md.get("x-a", "")),))
    return req


def server_stream(req, ctx):
    # the call's end, told by grpc: a call cancelled while the generator waits
    # in a yield is closed there (GeneratorExit), and a check before each yield
    # never runs again; the callback does
    finished = [False]
    ctx.add_callback(lambda: finished[0] or cancelled.__setitem__("stream", True))
    n = int(req)
    for i in range(n):
        if not ctx.is_active():
            break
        yield b"%d" % i
        if n > 1000:
            time.sleep(0.005)
    else:
        finished[0] = True


def client_stream(it, ctx):
    return b"%d" % sum(int(x) for x in it)


def bidi(it, ctx):
    for x in it:
        yield b"re:" + x


def main():
    handler = grpc.method_handlers_generic_handler("t.T", {
        "U": grpc.unary_unary_rpc_method_handler(unary),
        "SS": grpc.unary_stream_rpc_method_handler(server_stream),
        "CS": grpc.stream_unary_rpc_method_handler(client_stream),
        "B": grpc.stream_stream_rpc_method_handler(bidi),
    })
    srv = grpc.server(futures.ThreadPoolExecutor(16),
                      options=[("grpc.max_receive_message_length", 8 << 20), ("grpc.max_send_message_length", 8 << 20)])
    srv.add_generic_rpc_handlers((handler,))
    srv.add_insecure_port(f"127.0.0.1:{BACK}")
    srv.start()
    with lib.Okena(CONF, workers=2) as o:
        base = o.settled()
        ch = grpc.insecure_channel(f"127.0.0.1:{FRONT}", options=[("grpc.max_receive_message_length", 8 << 20),
                                                                   ("grpc.max_send_message_length", 8 << 20)])
        U = ch.unary_unary("/t.T/U")
        SS = ch.unary_stream("/t.T/SS")
        CS = ch.stream_unary("/t.T/CS")
        B = ch.stream_stream("/t.T/B")
        r, call = U.with_call(b"hello", metadata=(("x-a", "1"),), timeout=5)
        check("unary: the answer, and a trailer back", r == b"hello" and dict(call.trailing_metadata()).get("x-echo") == "1",
              (r, call.trailing_metadata()))
        big = os.urandom(3 << 20)
        check("unary of 3 MB, both ways", U(big, timeout=10) == big)
        got = list(SS(b"200", timeout=10))
        check("a server stream of 200", got == [b"%d" % i for i in range(200)], len(got))
        check("a client stream of 100", CS(iter([b"%d" % i for i in range(100)]), timeout=10) == b"%d" % sum(range(100)))
        q = []
        ev = threading.Event()

        def gen():
            for i in range(30):                 # one at a time: the next after the answer came
                q.append(b"%d" % i)
                yield b"%d" % i
                ev.wait(2)
                ev.clear()
        ans = []
        for x in B(gen(), timeout=10):
            ans.append(x)
            ev.set()
        check("a bidirectional stream taking turns, 30 rounds", ans == [b"re:%d" % i for i in range(30)], len(ans))
        try:
            U(b"fail", timeout=5)
            check("a status of the server's own", False, "no error")
        except grpc.RpcError as e:
            check("a status of the server's own: NOT_FOUND, its details and its trailer",
                  e.code() == grpc.StatusCode.NOT_FOUND and e.details() == "no such thing"
                  and dict(e.trailing_metadata()).get("x-why") == "asked", (e.code(), e.details()))
        t0 = time.monotonic()
        try:
            U(b"slow", timeout=0.4)
            check("a deadline", False, "no error")
        except grpc.RpcError as e:
            took = time.monotonic() - t0
            check("a deadline of 0.4 s: DEADLINE_EXCEEDED in time", e.code() == grpc.StatusCode.DEADLINE_EXCEEDED
                  and took < 1.5, (e.code(), round(took, 2)))
        end = time.monotonic() + 10
        while "slow" not in cancelled and time.monotonic() < end:
            time.sleep(0.05)
        check("  and the server's call is cancelled", cancelled.get("slow") is True, cancelled)
        it = SS(b"100000", timeout=20)
        for i, _ in enumerate(it):
            if i == 50:
                it.cancel()
                break
        end = time.monotonic() + 10               # (it hears in a quarter of a second; a starved
        while "stream" not in cancelled and time.monotonic() < end:   # host's server thread, later)
            time.sleep(0.05)
        check("a stream the client cancels: the server hears", cancelled.get("stream") is True, cancelled)
        ch.close()
        check("okena alive", o.alive(), o.logged()[-1500:])
        o.back_to(base, "the calls (idle timeouts of 1 and 2 s)", timeout=12)
    srv.stop(0)
    lib.done("flow grpc " + lib.engine_arg())


if __name__ == "__main__":
    main()

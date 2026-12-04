#!/usr/bin/env python3
"""addons/llm (llm-okena), on one engine (argument), against providers of the
test's own (OpenAI's chat completions, JSON and streamed; Anthropic's
messages, streamed): a request without a key is 401; max_tokens is kept to
-max-tokens; an OpenAI stream is asked for its usage; a claude-* model goes
to the anthropic pool; streams reach the client as they come; the usage the
providers report (read from the answers' ends, log_body) is counted per key
and model, in the metrics; a key past its budget gets 429 with Retry-After
while another key goes on; a model outside -models is 403; the answer says
the tokens left; the counts outlive a restart (-state)."""
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import http.server

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build" / "okena"
ADDON = ROOT / "build" / "llm-okena"
ENGINE = sys.argv[1] if len(sys.argv) > 1 else "io_uring"
BASE = 19200 + os.getpid() % 40 * 10 + (5 if ENGINE == "epoll" else 0)
OAI, ANT, L, STATS, MET = BASE, BASE + 1, BASE + 2, BASE + 3, BASE + 4
fails = 0
seen = {"openai": [], "anthropic": []}

if not ADDON.exists():
    print("skip llm: no build/llm-okena (Go missing)")
    sys.exit(0)


def check(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {str(detail)[:500]}"), flush=True)
    fails += 0 if ok else 1
    if not ok and os.environ.get("LLM_DEBUG"):
        print(detail)


class OpenAI(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        seen["openai"].append((self.path, body, dict(self.headers)))
        if not body.get("stream"):
            b = json.dumps({"id": "c1", "model": body["model"] + "-2024", "choices": [{"message": {"content": "hi"}}],
                            "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30}}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()

        def ev(d):
            x = b"data: " + d + b"\n\n"
            self.wfile.write(b"%x\r\n%s\r\n" % (len(x), x))
            self.wfile.flush()
        for i in range(5):
            ev(json.dumps({"model": body["model"], "choices": [{"delta": {"content": "tok%d " % i + "x" * 4000}}], "usage": None}).encode())
            time.sleep(0.12)
        if (body.get("stream_options") or {}).get("include_usage"):
            ev(json.dumps({"model": body["model"], "choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 9}}).encode())
        ev(b"[DONE]")
        self.wfile.write(b"0\r\n\r\n")

    def log_message(self, *a):
        pass


class Anthropic(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        seen["anthropic"].append((self.path, body, dict(self.headers)))
        # the head and the stream's first 16 KB in one write: okena's first read
        # fills its buffer, and the fields the addon adds must still fit
        out = [b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n"]

        def ev(name, d):
            x = b"event: " + name + b"\ndata: " + json.dumps(d).encode() + b"\n\n"
            out.append(b"%x\r\n%s\r\n" % (len(x), x))
            if sum(map(len, out)) > 20000:
                self.wfile.write(b"".join(out))
                self.wfile.flush()
                out.clear()
        ev(b"message_start", {"type": "message_start", "message": {"model": body["model"],
                                                                   "usage": {"input_tokens": 30, "cache_read_input_tokens": 5, "output_tokens": 1}}})
        for i in range(30):                 # (the middle: past what log_body keeps)
            ev(b"content_block_delta", {"type": "content_block_delta", "delta": {"text": "y" * 2000}})
        ev(b"message_delta", {"type": "message_delta", "usage": {"output_tokens": 40}})
        ev(b"message_stop", {"type": "message_stop"})
        self.wfile.write(b"".join(out) + b"0\r\n\r\n")
        self.close_connection = True

    def log_message(self, *a):
        pass


def post(path, body, user="alice", stream=False):
    c = socket.create_connection(("127.0.0.1", L), timeout=10)
    b = json.dumps(body).encode()
    h = f"POST {path} HTTP/1.1\r\nHost: llm.test\r\nContent-Type: application/json\r\nContent-Length: {len(b)}\r\n"
    if user:
        h += f"X-User: {user}\r\n"
    c.sendall((h + "Connection: close\r\n\r\n").encode() + b)
    r, times, t0 = b"", [], time.time()
    while (d := c.recv(65536)):
        r += d
        times.append(time.time() - t0)
    c.close()
    head, _, rb = r.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    f = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}
    return int(lines[0][9:12] or 0), f, rb, times


def metrics():
    try:
        return urllib.request.urlopen(f"http://127.0.0.1:{STATS}/", timeout=3).read().decode()
    except OSError:
        return ""


def metric(text, name, **labels):
    for line in text.splitlines():
        if line.startswith(name + "{") and all(f'{k}="{v}"' in line for k, v in labels.items()):
            return int(line.rsplit(" ", 1)[1])
    return None


def wait_metric(want, **labels):
    """the metrics once okena_llm_tokens_total{labels} is want (5 s at most)"""
    end = time.time() + 5
    while time.time() < end:
        t = metrics()
        if metric(t, "okena_llm_tokens_total", **labels) == want:
            return t
        time.sleep(0.05)
    return None


def until(fn, wait=5):
    end = time.time() + wait
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(0.05)
    return fn()


def main():
    for port, h in ((OAI, OpenAI), (ANT, Anthropic)):
        threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", port), h).serve_forever, daemon=True).start()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="okena-llm-"))
    conf = tmp / "okena.conf"
    conf.write_text(f"""okena {{ overload off; workers 2; io_engine {ENGINE}; drain delay=0s timeout=1s; metrics 127.0.0.1:{MET} }}
pool openai {{ server 127.0.0.1:{OAI} }}
pool anthropic {{ server 127.0.0.1:{ANT} }}
addon llm {{
    run {ADDON} -key-header x-user -budget 250/1h -max-tokens 100 -models gpt-*,claude-* -route claude-*=anthropic -stats 127.0.0.1:{STATS} -state {tmp}/state.json
    phases request_headers request_body response_headers log
    body 256KiB
    log_body 32KiB
    timeout 2s
}}
http 127.0.0.1:{L} {{ route /v1/* {{ addon llm; to pool openai }} }}
""")

    def start():
        p = subprocess.Popen([str(BIN), "-c", str(conf)], stderr=open(tmp / "log", "a"))
        until(lambda: metrics() != "" or None, 8)
        return p
    p = start()
    try:
        st, f, b, _ = post("/v1/chat/completions", {"model": "gpt-4o", "messages": []}, user=None)
        check("no key: 401, OpenAI's error shape", st == 401 and json.loads(b)["error"]["code"] == "missing_key", (st, b))
        st, f, b, _ = post("/v1/chat/completions", {"model": "gpt-4o", "max_tokens": 500, "messages": [{"role": "user", "content": "hi"}]})
        sent = seen["openai"][-1][1] if seen["openai"] else {}
        check("JSON: through, max_tokens kept to 100", st == 200 and sent.get("max_tokens") == 100, (st, sent))
        check("  the answer says the tokens left", f.get("x-ratelimit-limit-tokens") == "250"
              and f.get("x-ratelimit-remaining-tokens", "").isdigit() and f.get("x-ratelimit-reset-tokens", "").endswith("s"), f)
        m = wait_metric(20, key="alice", kind="output")
        check("  its usage counted: 10 in, 20 out, the provider's model name",
              m and metric(m, "okena_llm_tokens_total", key="alice", model="gpt-4o-2024", kind="input") == 10, m)
        st, f, b, times = post("/v1/chat/completions", {"model": "gpt-4o-mini", "stream": True, "messages": []})
        sent = seen["openai"][-1][1]
        check("a stream: asked to report its usage (stream_options.include_usage)",
              sent.get("stream_options") == {"include_usage": True}, sent)
        check("  the client gets it as it comes", st == 200 and len(times) >= 4 and times[-1] - times[0] > 0.3, (st, f, b[:300], times))
        m = wait_metric(9, key="alice", model="gpt-4o-mini", kind="output")
        check("  its usage from the stream's last chunk: 7 in, 9 out",
              m and metric(m, "okena_llm_tokens_total", key="alice", model="gpt-4o-mini", kind="input") == 7, metrics())
        st, f, b, times = post("/v1/messages", {"model": "claude-3-5-sonnet", "max_tokens": 50, "stream": True, "messages": []})
        def addon_metrics():
            try:
                t = urllib.request.urlopen(f"http://127.0.0.1:{MET}/metrics", timeout=3).read().decode()
            except OSError:
                return ""
            return "\n".join(x for x in t.splitlines() if x.startswith("okena_addon") or "_5" in x)
        check("claude-*: to the anthropic pool", st == 200 and seen["anthropic"] and seen["anthropic"][-1][0] == "/v1/messages",
              (st, b[:200], len(seen["anthropic"]), addon_metrics()))
        m = wait_metric(40, key="alice", model="claude-3-5-sonnet", kind="output")
        check("  its usage from both ends of the stream: 30 + 5 cached in, 40 out (the middle not kept)",
              m and metric(m, "okena_llm_tokens_total", key="alice", model="claude-3-5-sonnet", kind="input") == 35, metrics())
        # alice: 30 + 16 + 75 = 121 spent; this one holds its prompt / 4 + 100: past 250
        big = {"model": "gpt-4o", "max_tokens": 100, "messages": [{"role": "user", "content": "z" * 200}]}
        st, f, b, _ = post("/v1/chat/completions", big)
        check("past the budget: 429, Retry-After, rate_limit_exceeded",
              st == 429 and int(f.get("retry-after", "0")) > 0 and json.loads(b)["error"]["type"] == "rate_limit_exceeded", (st, f, b))
        st, _, _, _ = post("/v1/chat/completions", big, user="bob")
        check("  another key: its own budget", st == 200, st)
        st, _, b, _ = post("/v1/chat/completions", {"model": "llama-3", "messages": []}, user="bob")
        check("a model outside -models: 403", st == 403 and json.loads(b)["error"]["code"] == "model_not_allowed", (st, b))
        m = metrics()
        check("metrics: requests by result, the budget left",
              metric(m, "okena_llm_requests_total", key="alice", result="budget_refused") == 1
              and metric(m, "okena_llm_budget_remaining_tokens", key="alice") == 250 - 121, m)
        # restart: the counts come back
        p.terminate()
        p.wait()
        saved = json.loads((tmp / "state.json").read_text()) if (tmp / "state.json").exists() else {}
        check("-state: written when it stops", saved.get("alice", {}).get("used") == 121, saved)
        p = start()
        st, _, _, _ = post("/v1/chat/completions", big)
        check("  after a restart, alice is still past her budget", st == 429, st)
    finally:
        p.terminate()
        p.wait()
        if fails:
            print((tmp / "log").read_text()[-2000:])
    sys.exit(1 if fails else 0)


main()

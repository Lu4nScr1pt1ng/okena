#!/usr/bin/env python3
"""The sandbox holds, on one engine (argument).

Every okena process runs under a seccomp filter (Seccomp: 2) with
no_new_privs, and none maps memory both writable and executable. Then, on
the check build (build/okena-check, OKENA_CHECK_SANDBOX=FILTER:NR), each
kind of process makes a call its filter refuses right after installing it:
execve, ptrace, mount and bpf; each must die of it ("seccomp refused system
call NR"), the supervisor included. The configuration starts the workers,
the logger, the admin process, health checks, the disk cache's keeper and,
on a reload, the compiler."""
import os
import pathlib
import signal
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # (python -I leaves it out)
import lib  # noqa: E402
from lib import check  # noqa: E402

lib.SLOT = 6
BACK = lib.base_port(6)
FRONT = BACK + 1
CHECK_BIN = lib.ROOT / "build" / "okena-check"
ENGINE = lib.engine_arg()

CONF = f"""
okena {{
    workers 1
    io_engine {ENGINE}
    metrics 127.0.0.1:{{mport}}
    overload off
    cache_disk {{dir}}/cache size=64MiB
}}
pool p {{
    server 127.0.0.1:{BACK}
    health http GET /
}}
http 127.0.0.1:{FRONT} {{
    access_log {{dir}}/access.log
    route /* {{ cache 10s; to pool p }}
}}
"""

# the filters a process of this configuration installs, by kind
WORKER = {"io_uring": ["filter_worker_uring", "filter_worker_uring_u", "filter_worker_uring_f"],
          "epoll": ["filter_worker_epoll", "filter_worker_epoll_f"]}[ENGINE]
KINDS = [("the supervisor", ["filter_supervisor"]), ("a worker", WORKER), ("the logger", ["filter_logger"]),
         ("the admin process", ["filter_admin"]), ("the health checker", ["filter_health"]),
         ("the cache keeper", ["filter_keeper"]), ("the reload's compiler", ["filter_compiler"])]
CALLS = [(59, "execve"), (101, "ptrace"), (165, "mount"), (321, "bpf")]


def write_conf(d, mport):
    c = d / "okena.conf"
    c.write_text(CONF.replace("{mport}", str(mport)).replace("{dir}", str(d)))
    return c


def proc_checks():
    """the release binary: what /proc says of each of its processes"""
    with lib.Okena(write_conf(pathlib.Path(lib.tempfile.mkdtemp(prefix="okena-sb.")), base := BACK + 9).read_text(),
                   mport=base) as o:
        time.sleep(1.5)
        procs = o.processes()
        names = {}
        for p in procs:
            try:
                st = dict(l.split(":", 1) for l in open(f"/proc/{p}/status").read().splitlines() if ":" in l)
                comm = st["Name"].strip()
                wx = [l.split()[0] for l in open(f"/proc/{p}/maps") if "w" in l.split()[1] and "x" in l.split()[1]]
            except OSError:
                continue
            names[p] = comm
            check(f"{comm} ({p}): seccomp filter on", st.get("Seccomp", "").strip() == "2", st.get("Seccomp"))
            check(f"{comm} ({p}): no_new_privs", st.get("NoNewPrivs", "").strip() == "1", st.get("NoNewPrivs"))
            check(f"{comm} ({p}): no memory both writable and executable", not wx, wx[:3])
        check("the processes looked at: supervisor, worker, logger, admin",
              {"okena", "okena-worker", "okena-admin"} <= set(names.values()) and len(names) >= 4, sorted(names.values()))


def free_port(port, timeout=10.0):
    """until nothing listens on 127.0.0.1:port"""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            time.sleep(0.05)
        finally:
            s.close()
    return False


def probe(filters, nr):
    """okena-check with OKENA_CHECK_SANDBOX for each of filters in turn, until
    one is installed by this configuration: True when a process died of nr,
    None when none of the filters was installed"""
    for f in filters:
        d = pathlib.Path(lib.tempfile.mkdtemp(prefix="okena-sb."))
        mport = BACK + 8
        conf = write_conf(d, mport)
        log = d / "log"
        env = dict(os.environ, OKENA_CHECK_SANDBOX=f"{f}:{nr}")
        # each probe's okena alone in a process group, the ports free before it:
        # the last one's workers (gone by PDEATHSIG, a moment later) held them,
        # and a probe whose okena could not bind took that for "nobody died"
        for port in (FRONT, mport):
            free_port(port)
        p = subprocess.Popen([str(CHECK_BIN), "-c", str(conf)], env=env, stdout=open(log, "wb"),
                             stderr=subprocess.STDOUT, start_new_session=True)
        want = f"seccomp refused system call {nr}".encode()
        end = time.monotonic() + 15            # (a busy host starts its processes late)
        reloaded = False
        while time.monotonic() < end:
            if want in log.read_bytes():
                break
            if f == "filter_compiler" and not reloaded and lib.wait_port(mport, 0.1):
                time.sleep(0.3)
                p.send_signal(signal.SIGHUP)      # the compiler runs on a reload
                reloaded = True
            if p.poll() is not None and f != "filter_supervisor":
                break
            time.sleep(0.05)
        got = want in log.read_bytes()
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.wait()
        if got:
            return True
    return None


def main():
    if not CHECK_BIN.exists():
        print("skip sandbox: no build/okena-check (make check-build)")
        sys.exit(0)
    lib.serve(BACK, lib.http_backend)
    proc_checks()
    for kind, filters in KINDS:
        for nr, name in CALLS:
            r = probe(filters, nr)
            check(f"{kind}: {name} kills it", r is True, "no process of that kind died of it")
    lib.done("sandbox " + ENGINE)


if __name__ == "__main__":
    main()

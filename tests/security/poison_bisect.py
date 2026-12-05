#!/usr/bin/env python3
"""Which fields of the HTTP record does a suite read before writing them?

The check build (make check-build) poisons a freed session's HTTP record;
a suite that passes on build/okena and fails on build/okena-check reads a
field the session never wrote, so it gets what the slot had before: another
client's value, in the release binary. This runs the suite on the check
build with OKENA_CHECK_POISON narrowed, halving the poisoned words until the
smallest set that still fails is left, and names the fields (the H_*
constants of src/).

    tests/security/poison_bisect.py tests/gateway/ja4.py io_uring
    tests/security/poison_bisect.py --hbuf tests/gateway/cache.py io_uring

--hbuf looks in the session's buffers (their first HB_LOW, 256 KiB) instead,
for the one smallest range that still fails, and names the HB_* there.

Each run is in a network and mount namespace of its own, the check build
mounted over build/okena, as tests/run_all.py --check does. A suite that
fails now and then would mislead the halving: each verdict is the worst of
--tries runs (2 by default).
"""
import argparse
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORDS = 512 // 4
NS = ["unshare", "-rnm", "sh", "-c",
      'ip link set lo up && mount --bind build/okena-check build/okena && exec "$0" "$@"']


def fields():
    """{offset: [names]} of the H_* constants (aliases share an offset)"""
    env, out = {}, {}
    defs = []
    for f in (ROOT / "src").rglob("*.inc"):
        for line in f.read_text(errors="replace").splitlines():
            m = re.match(r"^(H_[A-Z0-9_]+)\s*:=\s*([^;]+)", line)
            if m:
                defs.append((m.group(1), m.group(2).strip()))
    for _ in range(6):
        for k, v in defs:
            e = re.sub(r"\bshl\b", "<<", v)
            e = re.sub(r"\band\b", "&", e)
            e = re.sub(r"\bor\b", "|", e)
            e = re.sub(r"\bnot\b", "~", e)
            try:
                env[k] = eval(e, {}, dict(env))
            except Exception:
                pass
    for k, v in env.items():
        if isinstance(v, int) and 0 <= v < 512 and k not in ("H_SHIFT",):
            out.setdefault(v, []).append(k)
    return out


def ranges(words):
    """sorted word indexes -> 'from,to,...' in bytes, adjacent words merged"""
    rs = []
    for w in sorted(words):
        if rs and rs[-1][1] == w:
            rs[-1][1] = w + 1
        else:
            rs.append([w, w + 1])
    return ",".join(f"{a * 4},{b * 4}" for a, b in rs), len(rs)


def fails(cmd, words, tries, log):
    spec, n = ranges(words)
    if n > 16:
        return None                     # more ranges than the check build takes
    env = dict(os.environ, OKENA_CHECK_POISON=spec if words else "0,0")
    for _ in range(tries):
        p = subprocess.run(NS + [sys.executable, "-I", *cmd], cwd=ROOT, env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
        if p.returncode != 0:
            log.append((spec, p.stdout.decode(errors="replace")))
            return True
    return False


def minimal(cmd, words, keep, tries, log):
    """the smallest subset of words that, with keep poisoned too, still fails"""
    if len(words) == 1:
        return words
    half = len(words) // 2
    a, b = words[:half], words[half:]
    if fails(cmd, keep + a, tries, log):
        return minimal(cmd, a, keep, tries, log)
    if fails(cmd, keep + b, tries, log):
        return minimal(cmd, b, keep, tries, log)
    # it takes some of each
    ma = minimal(cmd, a, keep + b, tries, log)
    mb = minimal(cmd, b, keep + ma, tries, log)
    return ma + mb


HB_LOW = 1 << 18


def hb_fields():
    """{offset: [names]} of the HB_* constants"""
    env, defs = {}, []
    for f in (ROOT / "src").rglob("*.inc"):
        for line in f.read_text(errors="replace").splitlines():
            m = re.match(r"^((?:HB|H|TS|CK)_[A-Z0-9_]+)\s*:=\s*([^;]+)", line)
            if m:
                defs.append((m.group(1), m.group(2).strip()))
    for _ in range(8):
        for k, v in defs:
            e = re.sub(r"\bshl\b", "<<", v)
            e = re.sub(r"\band\b", "&", e)
            e = re.sub(r"\bor\b", "|", e)
            e = re.sub(r"\bnot\b", "~", e)
            try:
                env[k] = eval(e, {}, dict(env))
            except Exception:
                pass
    return sorted((v, k) for k, v in env.items() if k.startswith("HB_") and isinstance(v, int) and 0 <= v < HB_LOW)


def hbuf_fails(cmd, lo, hi, tries, log):
    env = dict(os.environ, OKENA_CHECK_POISON="0,0", OKENA_CHECK_HBUF=f"{lo},{hi}")
    for _ in range(tries):
        p = subprocess.run(NS + [sys.executable, "-I", *cmd], cwd=ROOT, env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
        if p.returncode != 0:
            log.append((f"{lo},{hi}", p.stdout.decode(errors="replace")))
            return True
    return False


def hbuf_main(a):
    """the smallest [lo, hi) of the buffers that fails: shrink each end by halves"""
    log = []
    if not hbuf_fails(a.suite, 0, HB_LOW, a.tries, log):
        print("passes with the buffers poisoned: nothing to find")
        return
    if hbuf_fails(a.suite, 0, 0, a.tries, log):
        print("fails with nothing poisoned: not the buffers")
        print(log[-1][1][-3000:])
        sys.exit(1)
    lo, hi = 0, HB_LOW
    step = HB_LOW // 2
    while step >= 8:                    # raise lo while it still fails
        if lo + step < hi and hbuf_fails(a.suite, lo + step, hi, a.tries, log):
            lo += step
        step //= 2
    step = (hi - lo) // 2
    while step >= 8:                    # lower hi while it still fails
        if hi - step > lo and hbuf_fails(a.suite, lo, hi - step, a.tries, log):
            hi -= step
        else:
            step //= 2
    print(f"fails with the buffers' bytes [{lo}, {hi}) poisoned (OKENA_CHECK_HBUF={lo},{hi}); there:")
    fs = hb_fields()
    before = [f for f in fs if f[0] <= lo]
    for off, name in ([before[-1]] if before else []) + [f for f in fs if lo < f[0] < hi]:
        print(f"  {off:6d} {name}")
    print("\nthe suite's last failing output:")
    print(log[-1][1][-2500:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("suite", nargs="+", help="the suite and its arguments, as run_all runs it")
    ap.add_argument("--tries", type=int, default=2)
    ap.add_argument("--hbuf", action="store_true", help="look in the buffers, not the HTTP record")
    a = ap.parse_args()
    if not (ROOT / "build" / "okena-check").exists():
        sys.exit("needs build/okena-check (make check-build)")
    if a.hbuf:
        return hbuf_main(a)
    log = []
    every = list(range(WORDS))
    if not fails(a.suite, every, a.tries, log):
        print("passes with the whole record poisoned: nothing to find")
        return
    if fails(a.suite, [], a.tries, log):
        print("fails with nothing poisoned too: not the HTTP record (the last output follows)")
        print(log[-1][1][-3000:])
        sys.exit(1)
    found = minimal(a.suite, every, [], a.tries, log)
    names = fields()
    print("fails when these words are poisoned (all of them together):")
    for w in sorted(found):
        off = w * 4
        at = names.get(off) or [f"{n}+{off - o}" for o, ns in names.items() if o < off < o + 8 for n in ns]
        print(f"  byte {off:3d}: {' / '.join(at) or '?'}")
    spec, _ = ranges(found)
    print(f"\nOKENA_CHECK_POISON={spec}; the suite's last failing output:")
    print([o for s, o in log if s == spec][-1][-2500:] if any(s == spec for s, _ in log) else log[-1][1][-2500:])


if __name__ == "__main__":
    main()

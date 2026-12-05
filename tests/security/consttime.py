#!/usr/bin/env python3
"""Constant time, in the way of dudect (Reparaz, Balasch, Verbauwhede): the
secret-dependent operations of src/crypto timed on two classes of input,
interleaved at random, and Welch's t-test on the times. Code whose time
depends on its secret shows as a |t| that grows with the samples; past 10
it fails (dudect's threshold for a definite leak; 4.5 is its first doubt).

Each sample is build/kat's own count of nanoseconds for N runs of the
operation on one input (its 'B' mode), so the process's start is not in it.

  X25519, a scalar against a fixed base  fixed scalar | random scalars
  X25519 on the base point                fixed scalar | random scalars
  ECDSA P-256 signing (RFC 6979 nonce)   fixed digest | random digests (the nonce follows)
  Ed25519 signing                        fixed message | random messages
  ML-KEM-768 decapsulation               a valid ciphertext | random ones (implicit rejection)
  RSA-PSS signing by CRT (2048)          fixed hash | random hashes

SAMPLES (per class, 300 by default) and REPS (runs a sample, 20) in the
environment change the effort."""
import math
import os
import pathlib
import random
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
KAT = ROOT / "build" / "kat"
SAMPLES = int(os.environ.get("SAMPLES", "300"))
REPS = int(os.environ.get("REPS", "20"))
LIMIT = 10.0
fails = 0


def check(name, ok, more=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f": {more}"), flush=True)
    fails += 0 if ok else 1


def kat(raw):
    p = subprocess.run([str(KAT)], input=raw, capture_output=True, timeout=60)
    return p.stdout


def hexout(raw):
    return bytes.fromhex(kat(raw).decode().strip())


def ns(op, inp, n=REPS):
    out = kat(b"B" + op + n.to_bytes(4, "little") + inp)
    return int(out) / n


def welch(a, b):
    ma, mb = sum(a) / len(a), sum(b) / len(b)
    va = sum((x - ma) ** 2 for x in a) / (len(a) - 1)
    vb = sum((x - mb) ** 2 for x in b) / (len(b) - 1)
    return (ma - mb) / math.sqrt(va / len(a) + vb / len(b) or 1e-12)


def trim(xs, keep=0.9):
    """the fastest part of the samples (dudect crops the tail: a preempted
    run says nothing of the code)"""
    xs = sorted(xs)
    return xs[: max(2, int(len(xs) * keep))]


def measure(name, op, fixed, rand):
    """fixed: the input of class 0; rand(): a fresh input of class 1"""
    order = [0] * SAMPLES + [1] * SAMPLES
    random.shuffle(order)
    t0, t1 = [], []
    for c in order:
        if c == 0:
            t0.append(ns(op, fixed))
        else:
            t1.append(ns(op, rand()))
    t = welch(trim(t0), trim(t1))
    m0, m1 = sum(t0) / len(t0), sum(t1) / len(t1)
    print(f"     {name}: {m0:,.0f} ns against {m1:,.0f} ns, t = {t:+.2f}", flush=True)
    check(f"{name}: no time that tells the secret (|t| < {LIMIT:.0f})", abs(t) < LIMIT, f"t = {t:+.2f}")


def main():
    if not KAT.exists():
        print("skip consttime: no build/kat (make build/kat)")
        sys.exit(0)
    # the method sees a time that depends on its input when there is one:
    # SHA-256 of 64 bytes against 4096 (no secret here, only a control)
    order = [0] * 60 + [1] * 60
    random.shuffle(order)
    a = [ns(b"&", (64).to_bytes(2, "little") + os.urandom(64)) for c in order if c == 0]
    b = [ns(b"&", (4096).to_bytes(2, "little") + os.urandom(4096)) for c in order if c == 1]
    t = welch(trim(a), trim(b))
    check(f"the control: a time that does depend on the input is seen (|t| = {abs(t):.0f} > {LIMIT:.0f})",
          abs(t) > LIMIT, f"t = {t:+.2f}")
    u9 = (9).to_bytes(32, "little")
    measure("X25519", b"x", os.urandom(32) + u9, lambda: os.urandom(32) + u9)
    measure("X25519 base", b"u", os.urandom(32), lambda: os.urandom(32))
    d = (int.from_bytes(os.urandom(32), "big") % (2 ** 255) + 1).to_bytes(32, "big")
    measure("ECDSA P-256 sign", b"E", d + os.urandom(32), lambda: d + os.urandom(32))
    seed = os.urandom(32)
    pub = hexout(b"A" + seed)
    measure("Ed25519 sign", b"e", seed + pub + os.urandom(64), lambda: seed + pub + os.urandom(64))
    keys = hexout(b"L" + os.urandom(64))
    ek, dk = keys[:1184], keys[1184:]
    ct = hexout(b"q" + ek + os.urandom(32))[:1088]
    measure("ML-KEM-768 decapsulation, valid against random", b"O", dk + ct, lambda: dk + os.urandom(1088))
    with tempfile.TemporaryDirectory() as tmp:
        pem, der = pathlib.Path(tmp) / "k.pem", pathlib.Path(tmp) / "k.der"
        r = subprocess.run(["openssl", "genrsa", "-out", str(pem), "2048"], capture_output=True)
        if r.returncode == 0:
            r = subprocess.run(["openssl", "rsa", "-in", str(pem), "-traditional", "-outform", "DER", "-out", str(der)],
                               capture_output=True)
        if r.returncode == 0:
            key = der.read_bytes()
            pre = len(key).to_bytes(2, "little") + key
            measure("RSA-2048 PSS sign (CRT)", b"T", pre + os.urandom(32), lambda: pre + os.urandom(32))
        else:
            print("     (no openssl genrsa: RSA left out)")
    print("consttime: " + ("all passed" if not fails else f"{fails} failed"))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()

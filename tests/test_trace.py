#!/usr/bin/env python3
"""Checks the tracer, the emitter and the LaTeX escaping.

Every recorded intermediate is compared against a second SHA-256 written
out from FIPS 180-4 below, which shares no code with trace/sha256.py, so a
trace that is internally consistent but wrong cannot pass. Fixed vectors
are used wherever one exists; randomness is seeded from SEED and only
provides breadth. No pdflatex is needed; the Makefile smoke target covers
compilation.
"""

import hashlib
import os
import random
import re
import shutil
import sys
import tempfile
from decimal import Decimal, getcontext

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "trace"))
sys.path.insert(0, os.path.join(_HERE, "..", "worksheets"))

import bip39
import build
import make_worksheets
from emit import Emitter, emit
from latex import (breakable, check_out_path, copy_out, count,
                   escape, run_pdflatex)
from sha256 import (IV, K, Addition, Trace, XorBlock, big_sigma0,
                    big_sigma1, pad, small_sigma0, small_sigma1)

SEED = 1804
MASK = 0xFFFFFFFF

TWO_BLOCK = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"

# The Bitcoin genesis block header and the published hash of that block. The
# Makefile builds an example per pass and hard-codes the intermediate, so the
# checks below are what keep the two in step.
GENESIS_HEADER = bytes.fromhex(
    "01000000000000000000000000000000000000000000000000000000000000"
    "00000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9f"
    "b8aa4b1e5e4a29ab5f49ffff001d1dac2b7c")
GENESIS_FIRST = ("af42031e805ff493a07341e2f74ff581"
                 "49d22ab9ba19f61343e2c86c71c5d66d")
GENESIS_HASH = ("000000000019d6689c085ae165831e93"
                "4ff763ae46a2a6c172b3f1b60a8ce26f")
THREE_BLOCK = bytes(range(120))

FAILURES = []


def check(name, cond):
    print(f"  {'ok  ' if cond else 'FAIL'}  {name}")
    if not cond:
        FAILURES.append(name)


def check_all(name, problems):
    """check(), listing the first few mismatches when it fails."""
    check(name, not problems)
    for p in problems[:5]:
        print(f"        {p}")


def primes(n):
    ps, x = [], 2
    while len(ps) < n:
        if all(x % p for p in ps if p * p <= x):
            ps.append(x)
        x += 1
    return ps


def frac_bits(value):
    """The first 32 fractional bits of a Decimal."""
    return int((value - int(value)) * Decimal(2) ** 32)


getcontext().prec = 60
PRIMES = primes(64)
REF_K = [frac_bits(Decimal(p) ** (Decimal(1) / Decimal(3))) for p in PRIMES]
REF_IV = [frac_bits(Decimal(p).sqrt()) for p in PRIMES[:8]]


def ref_rotr(x, n):
    """Rotate right, read off the bit string rather than shifted."""
    b = format(x, "032b")
    return int(b[32 - n:] + b[:32 - n], 2)


def ref_shr(x, n):
    b = format(x, "032b")
    return int("0" * n + b[:32 - n], 2)


def ref_ch(e, f, g):
    """FIPS 180-4 (4.2), one bit at a time."""
    out = 0
    for i in range(32):
        bit = 1 << i
        out |= (f & bit) if e & bit else (g & bit)
    return out


def ref_maj(a, b, c):
    """FIPS 180-4 (4.3): the value that occurs at least twice."""
    out = 0
    for i in range(32):
        bit = 1 << i
        if bool(a & bit) + bool(b & bit) + bool(c & bit) >= 2:
            out |= bit
    return out


def ref_big0(x):
    return ref_rotr(x, 2) ^ ref_rotr(x, 13) ^ ref_rotr(x, 22)


def ref_big1(x):
    return ref_rotr(x, 6) ^ ref_rotr(x, 11) ^ ref_rotr(x, 25)


def ref_small0(x):
    return ref_rotr(x, 7) ^ ref_rotr(x, 18) ^ ref_shr(x, 3)


def ref_small1(x):
    return ref_rotr(x, 17) ^ ref_rotr(x, 19) ^ ref_shr(x, 10)


def ref_block(block, h_in):
    """One compression, FIPS 180-4 section 6.2.2, keeping everything."""
    w = [int.from_bytes(block[i:i + 4], "big") for i in range(0, 64, 4)]
    for t in range(16, 64):
        w.append((ref_small1(w[t - 2]) + w[t - 7]
                  + ref_small0(w[t - 15]) + w[t - 16]) % 2 ** 32)

    a, b, c, d, e, f, g, h = h_in
    rounds = []
    for t in range(64):
        big1 = ref_big1(e)
        ch = ref_ch(e, f, g)
        t1 = (h + big1 + ch + REF_K[t] + w[t]) % 2 ** 32
        big0 = ref_big0(a)
        maj = ref_maj(a, b, c)
        t2 = (big0 + maj) % 2 ** 32
        new_e = (d + t1) % 2 ** 32
        new_a = (t1 + t2) % 2 ** 32
        rounds.append({
            "regs_in": (a, b, c, d, e, f, g, h),
            "k": REF_K[t], "w": w[t],
            "big1_terms": [ref_rotr(e, n) for n in (6, 11, 25)],
            "big1": big1, "ch": ch,
            "big0_terms": [ref_rotr(a, n) for n in (2, 13, 22)],
            "big0": big0, "maj": maj,
            "t1": t1, "t2": t2, "new_e": new_e, "new_a": new_a,
            "regs_out": (new_a, a, b, c, new_e, e, f, g),
        })
        h, g, f, e = g, f, e, new_e
        d, c, b, a = c, b, a, new_a

    regs = (a, b, c, d, e, f, g, h)
    h_out = [(h_in[i] + regs[i]) % 2 ** 32 for i in range(8)]
    return w, rounds, regs, h_out


def compare_round(r, ref, tag, problems):
    where = "%s round %d" % (tag, r.t)

    def bad(what):
        problems.append("%s: %s" % (where, what))

    if tuple(r.regs_in) != ref["regs_in"]:
        bad("regs_in")
    if r.k != ref["k"]:
        bad("k")
    if r.w != ref["w"]:
        bad("w")

    if [n for n, _ in r.sigma1.terms] != ["ROTR^6", "ROTR^11", "ROTR^25"]:
        bad("Sigma1 rotation amounts")
    if [v for _, v in r.sigma1.terms] != ref["big1_terms"]:
        bad("Sigma1 terms")
    if r.sigma1.result != ref["big1"]:
        bad("Sigma1")
    if r.ch != ref["ch"] or r.ch_inputs != ref["regs_in"][4:7]:
        bad("Ch")

    if [n for n, _ in r.sigma0.terms] != ["ROTR^2", "ROTR^13", "ROTR^22"]:
        bad("Sigma0 rotation amounts")
    if [v for _, v in r.sigma0.terms] != ref["big0_terms"]:
        bad("Sigma0 terms")
    if r.sigma0.result != ref["big0"]:
        bad("Sigma0")
    if r.maj != ref["maj"] or r.maj_inputs != ref["regs_in"][0:3]:
        bad("Maj")

    if r.t1.names != ["h", "Sigma1", "Ch", "K", "W"]:
        bad("T1 operand names")
    if r.t1.operands != [ref["regs_in"][7], ref["big1"], ref["ch"],
                         ref["k"], ref["w"]]:
        bad("T1 operands")
    if r.t1.result != ref["t1"]:
        bad("T1")

    if r.t2.names != ["Sigma0", "Maj"]:
        bad("T2 operand names")
    if r.t2.operands != [ref["big0"], ref["maj"]]:
        bad("T2 operands")
    if r.t2.result != ref["t2"]:
        bad("T2")

    if r.new_e.names != ["d", "T1"]:
        bad("e' operand names")
    if r.new_e.operands != [ref["regs_in"][3], ref["t1"]]:
        bad("e' operands")
    if r.new_e.result != ref["new_e"]:
        bad("e'")

    if r.new_a.names != ["T1", "T2"]:
        bad("a' operand names")
    if r.new_a.operands != [ref["t1"], ref["t2"]]:
        bad("a' operands")
    if r.new_a.result != ref["new_a"]:
        bad("a'")

    if tuple(r.regs_out) != ref["regs_out"]:
        bad("regs_out")


def expected_schedule(t, w):
    """The terms, dropped names and sigma blocks the trace should hold."""
    terms, dropped, blocks = [], [], []
    if w[t - 2]:
        terms.append(("sigma1", ref_small1(w[t - 2])))
        blocks.append(("W%d" % (t - 2), w[t - 2], "sigma1",
                       ["ROTR^17", "ROTR^19", "SHR^10"],
                       [ref_rotr(w[t - 2], 17), ref_rotr(w[t - 2], 19),
                        ref_shr(w[t - 2], 10)]))
    else:
        dropped.append("sigma1(W%d)" % (t - 2))
    if w[t - 7]:
        terms.append(("W%d" % (t - 7), w[t - 7]))
    else:
        dropped.append("W%d" % (t - 7))
    if w[t - 15]:
        terms.append(("sigma0", ref_small0(w[t - 15])))
        blocks.append(("W%d" % (t - 15), w[t - 15], "sigma0",
                       ["ROTR^7", "ROTR^18", "SHR^3"],
                       [ref_rotr(w[t - 15], 7), ref_rotr(w[t - 15], 18),
                        ref_shr(w[t - 15], 3)]))
    else:
        dropped.append("sigma0(W%d)" % (t - 15))
    if w[t - 16]:
        terms.append(("W%d" % (t - 16), w[t - 16]))
    else:
        dropped.append("W%d" % (t - 16))
    return terms, dropped, blocks


def compare_schedule_word(sw, w, tag, problems):
    where = "%s W%d" % (tag, sw.t)

    def bad(what):
        problems.append("%s: %s" % (where, what))

    terms, dropped, blocks = expected_schedule(sw.t, w)
    if sw.terms != terms:
        bad("terms")
    if sw.dropped != dropped:
        bad("dropped terms")
    if sw.result != w[sw.t]:
        bad("result")
    if len(sw.blocks) != len(blocks):
        bad("block count")
        return
    for got, want in zip(sw.blocks, blocks):
        label, value, blk = got
        if label != want[0] or value != want[1]:
            bad("block source")
        if blk.result_name != want[2]:
            bad("block name")
        if [n for n, _ in blk.terms] != want[3]:
            bad("block rotation amounts")
        if [v for _, v in blk.terms] != want[4]:
            bad("block terms")
        if blk.result != want[4][0] ^ want[4][1] ^ want[4][2]:
            bad("block result")


def compare_trace(message, tag, problems):
    """Every recorded value against the reference. Returns the digest."""
    tr = Trace(message)
    h = list(REF_IV)
    for bt in tr.block_traces:
        w, rounds, regs, h_out = ref_block(bt.block, h)
        block_tag = "%s block %d" % (tag, bt.index + 1)
        if list(bt.h_in) != h:
            problems.append("%s: h_in" % block_tag)
        if list(bt.w) != w:
            problems.append("%s: schedule" % block_tag)
        if len(bt.schedule) != 48:
            problems.append("%s: %d schedule words" % (block_tag,
                                                       len(bt.schedule)))
        if len(bt.rounds) != 64:
            problems.append("%s: %d rounds" % (block_tag, len(bt.rounds)))
        for sw in bt.schedule:
            compare_schedule_word(sw, w, block_tag, problems)
        for r, ref in zip(bt.rounds, rounds):
            compare_round(r, ref, block_tag, problems)
        if tuple(bt.regs_final) != regs:
            problems.append("%s: final registers" % block_tag)
        for i, add in enumerate(bt.final_adds):
            if add.names != ["H%d" % i, "abcdefgh"[i]]:
                problems.append("%s: H%d operand names" % (block_tag, i))
            if add.operands != [h[i], regs[i]]:
                problems.append("%s: H%d operands" % (block_tag, i))
            if add.result != h_out[i]:
                problems.append("%s: H%d" % (block_tag, i))
        if list(bt.h_out) != h_out:
            problems.append("%s: h_out" % block_tag)
        h = h_out
    return b"".join(x.to_bytes(4, "big") for x in h), tr


def ref_carry_in(operands):
    """The carry entering each column, from the sum of the bits below it.

    Column 0 is the most significant, so the columns below column j carry
    the weight below 2**(31-j).
    """
    out = []
    for col in range(32):
        weight = 1 << (31 - col)
        out.append(sum(v % weight for v in operands) // weight)
    return out


def additions(tr):
    out = []
    for bt in tr.block_traces:
        for sw in bt.schedule:
            if sw.addition is not None:
                out.append(sw.addition)
        for r in bt.rounds:
            out += [r.t1, r.t2, r.new_e, r.new_a]
        out += bt.final_adds
    return out


def brace_balance(s):
    """Net brace depth, ignoring escaped braces, or None if it dips."""
    depth, i = 0, 0
    while i < len(s):
        if s[i] == "\\":
            i += 2
            continue
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth < 0:
                return None
        i += 1
    return depth


def brace_args(text, pos):
    """The run of balanced {...} groups starting at pos."""
    args, i = [], pos
    while i < len(text) and text[i] == "{":
        depth, j = 0, i
        while j < len(text):
            if text[j] == "\\":
                j += 2
                continue
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if depth != 0:
            return None
        args.append(text[i + 1:j])
        i = j + 1
    return args


KNOWN_COMMANDS = frozenset([
    r"\textbackslash", r"\textasciitilde", r"\textasciicircum",
    r"\textquotesingle", r"\textasciigrave",
    r"\allowbreak", "\\&", "\\%", "\\$", "\\#", "\\_", "\\{", "\\}",
    "\\ ",
])

# The published BIP39 English list. An index is only as good as the word it
# reaches, and the vectors below touch about twenty of the 2048 entries.
WORDLIST_SHA256 = ("2f5eed53a4727b4bf8880d8f3f199efc"
                   "90e58503646d9ff8eff3a2ed3b24dbda")


def control_sequences(s):
    """Every control sequence in s, a control word or a control symbol."""
    out, i = [], 0
    while i < len(s):
        if s[i] != "\\":
            i += 1
            continue
        j = i + 1
        if j < len(s) and s[j].isalpha():
            while j < len(s) and s[j].isalpha():
                j += 1
        else:
            j += 1
        out.append(s[i:j])
        i = j
    return out


def section_constants():
    print("constants derived from first principles")
    check("K = frac(cbrt(first 64 primes))", REF_K == K)
    check("IV = frac(sqrt(first 8 primes))", REF_IV == IV)


def section_vectors():
    print("published vectors")
    check("empty string",
          Trace(b"").digest.hex()
          == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934c"
             "a495991b7852b855")
    check("abc",
          Trace(b"abc").digest.hex()
          == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9c"
             "b410ff61f20015ad")
    check("56-byte two-block vector",
          Trace(TWO_BLOCK).digest.hex()
          == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167"
             "f6ecedd419db06c1")


def section_padding():
    print("padding, FIPS 180-4 section 5.1.1")
    lengths = (0, 1, 55, 56, 63, 64, 65, 119, 120)
    prefix, one, fill, length, count = [], [], [], [], []
    for n in lengths:
        msg = bytes((i * 7 + 3) % 256 for i in range(n))
        blocks = pad(msg)
        joined = b"".join(blocks)
        if any(len(b) != 64 for b in blocks) or len(joined) % 64:
            count.append("%d: ragged blocks" % n)
        if joined[:n] != msg:
            prefix.append("%d: message not copied" % n)
        if joined[n] != 0x80:
            one.append("%d: byte %d is %#x" % (n, n, joined[n]))
        if joined[n + 1:-8] != b"\x00" * len(joined[n + 1:-8]):
            fill.append("%d: fill is not zero" % n)
        if joined[-8:] != (n * 8).to_bytes(8, "big"):
            length.append("%d: trailing length is %s"
                          % (n, joined[-8:].hex()))
        want = (n + 9 + 63) // 64
        if len(blocks) != want:
            count.append("%d: %d blocks, expected %d"
                         % (n, len(blocks), want))
    check_all("the message is copied verbatim", prefix)
    check_all("a single 0x80 byte follows the message", one)
    check_all("the fill to the length field is all zero", fill)
    check_all("the last eight bytes are the big-endian bit length", length)
    check_all("the block count is ceil((len + 9) / 64)", count)


def section_intermediates():
    print("recorded intermediates against an independent SHA-256")
    for message, tag, digest in (
            (b"", "empty",
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934c"
             "a495991b7852b855"),
            (b"abc", "abc",
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9c"
             "b410ff61f20015ad"),
            (TWO_BLOCK, "two-block",
             "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167"
             "f6ecedd419db06c1"),
            (THREE_BLOCK, "three-block", None)):
        problems = []
        ref_digest, tr = compare_trace(message, tag, problems)
        check_all("%s: every recorded value matches the reference" % tag,
                  problems)
        check("%s: the reference chain gives the same digest" % tag,
              ref_digest == tr.digest)
        if digest is not None:
            check("%s: the digest is the published one" % tag,
                  tr.digest.hex() == digest)
    check("the three-block input really spans three blocks",
          Trace(THREE_BLOCK).n_blocks == 3)


def section_additions():
    print("addition columns and carries")
    adds = additions(Trace(b"")) + additions(Trace(b"abc"))
    adds.append(Addition([MASK] * 5, list("vwxyz"), "T1"))
    adds.append(Addition([0, 0], ["p", "q"], "r"))
    adds.append(Addition([MASK, 1], ["p", "q"], "r"))

    width, digits, low, carries, over, result = [], [], [], [], [], []
    for a in adds:
        tag = "%s of %d operands" % (a.result_name, len(a.operands))
        total = sum(a.operands)
        if len(a.carry_in) != 32:
            width.append("%s: carry row is %d wide" % (tag, len(a.carry_in)))
            continue
        if any(c not in "0123456789" for c in a.carry_in):
            digits.append("%s: carry row is %r" % (tag, a.carry_in))
        if a.carry_in[31] != "0":
            low.append("%s: column 31 is entered with a carry" % tag)
        want = "".join(str(c) for c in ref_carry_in(a.operands))
        if a.carry_in != want:
            carries.append("%s: %s, expected %s" % (tag, a.carry_in, want))
        if a.overflow != total // 2 ** 32:
            over.append("%s: overflow %d, expected %d"
                        % (tag, a.overflow, total // 2 ** 32))
        if a.result != total % 2 ** 32:
            result.append("%s: result %d" % (tag, a.result))
    check_all("the carry row is exactly 32 columns", width)
    check_all("every carry is a single decimal digit", digits)
    check_all("nothing carries into the rightmost column", low)
    check_all("each carry is the carry entering that column", carries)
    check_all("the overflow is the carry out of the leftmost column", over)
    check_all("the result is the sum modulo 2**32", result)
    check("a five-operand sum can carry more than one out",
          any(a.overflow > 1 for a in adds))


def section_schedule():
    print("the schedule recurrence and its dropped terms")
    reduced = full = vanished = 0
    problems = []
    for message, tag in ((b"", "empty"), (b"abc", "abc"),
                         (TWO_BLOCK, "two-block")):
        for bt in Trace(message).block_traces:
            for sw in bt.schedule:
                w = bt.w
                whole = (ref_small1(w[sw.t - 2]) + w[sw.t - 7]
                         + ref_small0(w[sw.t - 15]) + w[sw.t - 16])
                if sw.result != whole % 2 ** 32:
                    problems.append("%s W%d: %08x, recurrence gives %08x"
                                    % (tag, sw.t, sw.result,
                                       whole % 2 ** 32))
                if sw.dropped:
                    reduced += 1
                else:
                    full += 1
                if len(sw.dropped) == 4:
                    vanished += 1
                    if sw.result != 0 or sw.addition is not None:
                        problems.append("%s W%d: all terms vanished but "
                                        "the word is not an empty sum"
                                        % (tag, sw.t))
    check_all("the reduced sum equals the full four-term recurrence",
              problems)
    check("some words drop terms", reduced > 0)
    check("some words keep all four terms", full > 0)
    check("the empty message reaches the all-four-vanish case",
          vanished > 0)


def section_sigmas():
    print("the named sigma functions and the inline rotation amounts")
    rng = random.Random(SEED)
    words = [rng.getrandbits(32) for _ in range(256)]
    check("big_sigma0 = ROTR 2, 13, 22",
          all(big_sigma0(x) == ref_big0(x) for x in words))
    check("big_sigma1 = ROTR 6, 11, 25",
          all(big_sigma1(x) == ref_big1(x) for x in words))
    check("small_sigma0 = ROTR 7, 18 and SHR 3",
          all(small_sigma0(x) == ref_small0(x) for x in words))
    check("small_sigma1 = ROTR 17, 19 and SHR 10",
          all(small_sigma1(x) == ref_small1(x) for x in words))

    for rots, shift, fn, name in (((2, 13, 22), None, big_sigma0, "Sigma0"),
                                  ((6, 11, 25), None, big_sigma1, "Sigma1"),
                                  ((7, 18), 3, small_sigma0, "sigma0"),
                                  ((17, 19), 10, small_sigma1, "sigma1")):
        check("XorBlock with the %s amounts agrees with the function" % name,
              all(XorBlock(x, rots, shift, name).result == fn(x)
                  for x in words))

    bt = Trace(b"abc").block_traces[0]
    check("every round takes Sigma1 of e",
          all(r.sigma1.result == big_sigma1(r.regs_in[4]) for r in bt.rounds))
    check("every round takes Sigma0 of a",
          all(r.sigma0.result == big_sigma0(r.regs_in[0]) for r in bt.rounds))
    ok = True
    for sw in bt.schedule:
        for _, value, blk in sw.blocks:
            want = (small_sigma1(value) if blk.result_name == "sigma1"
                    else small_sigma0(value))
            if blk.result != want:
                ok = False
    check("every schedule block is the named small sigma", ok)


BIP39_VECTORS = (
    ("00000000000000000000000000000000",
     "abandon abandon abandon abandon abandon abandon abandon abandon "
     "abandon abandon abandon about"),
    ("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
     "legal winner thank year wave sausage worth useful legal winner "
     "thank yellow"),
    ("808080808080808080808080808080808080808080808080",
     "letter advice cage absurd amount doctor acoustic avoid letter "
     "advice cage absurd amount doctor acoustic avoid letter always"),
    ("ffffffffffffffffffffffffffffffffffffffffffffffff"
     "ffffffffffffffff",
     "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo "
     "zoo zoo zoo zoo zoo zoo zoo vote"),
)


def section_bip39():
    print("BIP39")
    problems = []
    for hexent, expected in BIP39_VECTORS:
        ent = bytes.fromhex(hexent)
        words = bip39.mnemonic(ent)[0]
        if words != expected.split():
            problems.append("%d-bit vector: %s"
                            % (len(ent) * 8, " ".join(words)))
    check_all("four published vectors agree word for word", problems)

    lengths, counts, trips = [], [], []
    for bits in bip39.VALID_ENTROPY_BITS:
        ent = bytes((i * 11 + 5) % 256 for i in range(bits // 8))
        words, indices, full, cks = bip39.mnemonic(ent)
        if len(cks) != bits // 32:
            lengths.append("%d: checksum is %d bits" % (bits, len(cks)))
        want = (bits + bits // 32) // 11
        if len(words) != want or len(indices) != want:
            counts.append("%d: %d words, expected %d"
                          % (bits, len(words), want))
        if len(full) != bits + bits // 32:
            counts.append("%d: %d bits in all" % (bits, len(full)))
        if int(full[:bits], 2).to_bytes(bits // 8, "big") != ent:
            trips.append("%d: entropy did not survive" % bits)
    check_all("the checksum is ENT/32 bits at every size", lengths)
    check_all("the word count is (ENT + ENT/32)/11 at every size", counts)
    check_all("the entropy round-trips at every size", trips)

    refused = []
    for nbytes in (0, 1, 15, 17, 21, 33):
        if nbytes * 8 in bip39.VALID_ENTROPY_BITS:
            continue
        try:
            bip39.mnemonic(bytes(nbytes))
        except ValueError:
            continue
        refused.append("%d bits was accepted" % (nbytes * 8))
    check_all("an entropy size outside the five raises ValueError", refused)
    words = bip39.wordlist()
    check("the wordlist has 2048 entries", len(words) == 2048)
    with open(bip39._WORDLIST_PATH, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    check("the wordlist is the published one", digest == WORDLIST_SHA256)
    check("the wordlist is sorted and free of duplicates",
          words == sorted(words) and len(set(words)) == 2048)


def section_emit():
    print("the emitted LaTeX")
    ent = bytes.fromhex("4e2a6bba4c6036e362f63d5aedfc821d")
    one = emit(Trace(b"abc"))
    two = emit(Trace(TWO_BLOCK))
    mnem = emit(Trace(ent), entropy=ent, mnemonic_data=bip39.mnemonic(ent))
    bodies = (("abc", one), ("two-block", two), ("bip39", mnem))

    braces, dollars, args = [], [], []
    for tag, body in bodies:
        if brace_balance(body) != 0:
            braces.append("%s: braces do not balance" % tag)
        for n, line in enumerate(body.split("\n"), 1):
            if line.count("$") % 2:
                dollars.append("%s line %d: %s" % (tag, n, line[:60]))
            for cmd, want in ((r"\rw", 7), (r"\stateline", 9)):
                pat = re.escape(cmd) + r"(?![a-zA-Z])"
                for m in re.finditer(pat, line):
                    got = brace_args(line, m.end())
                    if got is None or len(got) != want:
                        args.append("%s line %d: %s takes %s"
                                    % (tag, n, cmd,
                                       "unbalanced groups" if got is None
                                       else len(got)))
    check_all("braces balance across the document", braces)
    check_all("math mode balances on every line", dollars)
    check_all("every \\rw takes 7 arguments and every \\stateline 9", args)

    check("a single-block trace has one \\parthead{The digest}",
          one.count(r"\parthead{The digest}") == 1)
    check("a two-block trace has one \\parthead{The digest}",
          two.count(r"\parthead{The digest}") == 1)

    tr = Trace(b"abc")
    heads = [ln for ln in one.split("\n") if ln.startswith(r"\blockhead")]
    problems = []
    if len(heads) != 48:
        problems.append("%d schedule heads, expected 48" % len(heads))
    else:
        for sw, line in zip(tr.block_traces[0].schedule, heads):
            for sub, off in (("1", 2), ("0", 15)):
                want = r"\sigma_%s(\mathrm{W}_{%d})" % (sub, sw.t - off)
                if want not in line:
                    problems.append("W%d head lacks %s" % (sw.t, want))
    check_all("every schedule head names sigma with its argument", problems)

    marks = []
    for a in additions(tr):
        if a.overflow > 1 and ("$^{%d}$" % a.overflow) not in one:
            marks.append("no $^{%d}$ in the body" % a.overflow)
    check("some addition in the abc trace carries more than one out",
          any(a.overflow > 1 for a in additions(tr)))
    check_all("a carry above one is marked with its own digit", marks)
    check("no asterisk stands in for a carry", "*" not in one)

    e = Emitter()
    e.addition(Addition([MASK] * 5, list("vwxyz"), "T1"))
    out = "\n".join(e.lines)
    check("a carry of four is marked $^{4}$", "$^{4}$" in out)
    check("an addition prints its carry row", r"\rw{carry}" in out)


LIGATURES = ("--", "<<", ">>", "''", "``", ",,", "!`", "?`")

NASTY = ("\\ ~ ^ % & # _ $ { } -- << >> '' `` ,, !` ?` "
         "a  b   c    d\ttext")


def section_escaping():
    print("LaTeX escaping")
    literal = {
        "\\": r"\textbackslash{}",
        "~": r"\textasciitilde{}",
        "^": r"\textasciicircum{}",
        "%": r"\%",
        "&": r"\&",
        "#": r"\#",
        "_": r"\_",
        "$": r"\$",
        "{": r"\{",
        "}": r"\}",
    }
    wrong = ["%r gave %r" % (ch, escape(ch))
             for ch, want in literal.items() if escape(ch) != want]
    check_all("each special character escapes to its literal form", wrong)
    check("a run of spaces does not collapse", escape("   ") == "\\ \\ \\ ")
    check("a double hyphen cannot form a dash", escape("--") == "-{}-{}")
    check("a double angle bracket cannot form a quote",
          escape("<<") == "<{}<{}")

    pairs = [p for p in LIGATURES if p in escape("x%sy" % p)]
    check_all("no ligature pair survives escaping",
              ["%r survived" % p for p in pairs])

    printable = "".join(chr(c) for c in range(32, 127))
    unbalanced = [repr(s) for s in (printable, NASTY, "{", "}", "}{" * 9)
                  if brace_balance(escape(s)) != 0]
    check_all("escape never leaves a brace open", unbalanced)

    unknown = sorted({c for s in (printable, NASTY)
                      for c in control_sequences(escape(s))}
                     - KNOWN_COMMANDS)
    check_all("escape emits only known commands", unknown)

    sources = [printable, NASTY, "\\" * 20, "~" * 20, "-" * 20,
               "a", "", "ab-", "aaaaaaa--bbbbb"]
    split, tokens, balance = [], [], []
    for s in sources:
        for n in (1, 2, 3, 7, 8, 9, 64):
            out = breakable(s, n)
            want = [escape(s[i:i + n]) for i in range(0, len(s), n)]
            if out.split(r"\allowbreak{}") != (want or [""]):
                split.append("%r at n=%d breaks off a boundary" % (s, n))
            bad = set(control_sequences(out)) - KNOWN_COMMANDS
            if bad:
                tokens.append("%r at n=%d emits %s"
                              % (s, n, ", ".join(sorted(bad))))
            if brace_balance(out) != 0:
                balance.append("%r at n=%d leaves a brace open" % (s, n))
    check_all("every break lands on a source-string boundary", split)
    check_all("breakable never splits a control sequence", tokens)
    check_all("breakable never leaves a brace open", balance)

    check("a break point cannot create a dash",
          "--" not in breakable("aaaaaaa--bbbbb", 8))
    check("breakable of the empty string is empty", breakable("") == "")


def rw_rows(text):
    """Every \rw row in text as (label, bits, mark, hex)."""
    rows = []
    for m in re.finditer(r"\\rw(?![a-zA-Z])", text):
        args = brace_args(text, m.end())
        if args is None or len(args) != 7:
            continue
        rows.append((args[0], "".join(args[1:5]), args[5], args[6]))
    return rows


def round_bodies(text):
    """Each round's rows, as (t, text), taken between its heading and state."""
    out = []
    for part in re.split(r"\\roundhead\{", text)[1:]:
        head, _, rest = part.partition("\n")
        out.append((int(head.split("}")[0]), rest.split(r"\stateline")[0]))
    return out


def rotr_row(x, n):
    return (r"$\mathrm{ROTR}^{%d}$" % n, ref_rotr(x, n))


def expected_round_rows(r):
    """Every labelled row a round should print, in order.

    Built from the incoming registers with the reference functions, so a
    value the round recorded wrongly cannot excuse itself here.
    """
    a, b, c, d, e, f, g, h = r.regs_in
    s1, ch = ref_big1(e), ref_ch(e, f, g)
    s0, mj = ref_big0(a), ref_maj(a, b, c)
    t1 = (h + s1 + ch + K[r.t] + r.w) & MASK
    t2 = (s0 + mj) & MASK
    return [
        ("e", e), rotr_row(e, 6), rotr_row(e, 11), rotr_row(e, 25),
        (r"$\Sigma_1$", s1),
        ("e", e), ("f", f), ("g", g), ("Ch", ch),
        ("h", h), (r"$\Sigma_1$", s1), ("Ch", ch), ("K", K[r.t]), ("W", r.w),
        ("carry", None), (r"$T_1$", t1),
        ("a", a), rotr_row(a, 2), rotr_row(a, 13), rotr_row(a, 22),
        (r"$\Sigma_0$", s0),
        ("a", a), ("b", b), ("c", c), ("Maj", mj),
        (r"$\Sigma_0$", s0), ("Maj", mj), ("carry", None), (r"$T_2$", t2),
        ("d", d), (r"$T_1$", t1), ("carry", None), (r"$e'$", (d + t1) & MASK),
        (r"$T_1$", t1), (r"$T_2$", t2), ("carry", None),
        (r"$a'$", (t1 + t2) & MASK),
    ]


def section_document():
    print("the document against the trace")
    tr = Trace(b"abc")
    body = emit(tr)
    rows = rw_rows(body)

    disagree = []
    for label, bits, _, hx in rows:
        if not hx:
            continue
        if len(bits) != 32 or set(bits) - set("01"):
            disagree.append("%s: %r is not 32 binary digits" % (label, bits))
        elif len(hx) != 8 or set(hx) - set("0123456789abcdef"):
            disagree.append("%s: %r is not eight hex digits" % (label, hx))
        elif int(bits, 2) != int(hx, 16):
            disagree.append("%s: %s against %s" % (label, bits, hx))
    check("the document prints a hexadecimal check value",
          sum(1 for r in rows if r[3]) > 400)
    check_all("every printed word agrees with its own hexadecimal", disagree)

    w = tr.block_traces[0].w
    padded = body.split(r"\parthead{The message schedule}")[0]
    want = [(r"$\mathrm{W}_{%d}$" % t, w[t]) for t in range(16)]
    got = [(lb, int(bits, 2)) for lb, bits, _, _ in rw_rows(padded)]
    check("the padded block prints W0 to W15 under their own subscripts",
          got == want)

    tails = []
    for sw in tr.block_traces[0].schedule:
        head = r"\blockhead{$\mathrm{W}_{%d}=" % sw.t
        after = re.split(r"\\blockhead|\\parthead", body.split(head)[1])[0]
        word_rows = rw_rows(after)
        if not word_rows:
            tails.append("W%d prints no rows" % sw.t)
            continue
        lb, bits, _, _ = word_rows[-1]
        if lb != r"$\mathrm{W}_{%d}$" % sw.t or int(bits, 2) != sw.result:
            tails.append("W%d ends on %s = %s" % (sw.t, lb, bits))
    check_all("each derived word ends on its own subscript and value", tails)

    parts = round_bodies(body)
    problems = []
    if len(parts) != 64:
        problems.append("%d rounds in the document, expected 64" % len(parts))
    for t, text in parts:
        want = expected_round_rows(tr.block_traces[0].rounds[t])
        got = rw_rows(text)
        if len(got) != len(want):
            problems.append("round %d prints %d rows, expected %d"
                            % (t, len(got), len(want)))
            continue
        for i, ((wl, wv), (gl, bits, _, _)) in enumerate(zip(want, got)):
            if gl != wl:
                problems.append("round %d row %d is labelled %s, expected %s"
                                % (t, i, gl, wl))
            elif wv is not None and int(bits, 2) != wv:
                problems.append("round %d row %d (%s) prints the wrong word"
                                % (t, i, wl))
    check_all("every round row carries the label and value it should",
              problems)

    m = re.search(r"\\digest\{([^}]*)\}\{([^}]*)\}", body)
    shown = (m.group(1) + m.group(2)).replace(" ", "") if m else ""
    check("the printed digest is the one the trace computed",
          shown == tr.digest.hex())

    primed = [lb for lb, _, _, _ in rows if lb in (r"$a'$", r"$e'$")]
    check("a prime marks only the two values a round computes",
          len(primed) == 128)
    final = body.split(r"\parthead{The final addition}")[1]
    check("the final additions take the registers unprimed",
          r"$a'$" not in final and r"$e'$" not in final)


def raises_exit(fn, *args):
    try:
        fn(*args)
    except SystemExit:
        return True
    return False


def stub_pdflatex(tmp, script):
    """A directory holding a fake pdflatex that runs script."""
    d = os.path.join(tmp, "bin")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, "pdflatex")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\n" + script + "\n")
    os.chmod(path, 0o755)
    return d


def run_gate(tmp, script, stale=False):
    """run_pdflatex against a stub, as ("ok", pdf, boxes) or ("exit", why)."""
    work = os.path.join(tmp, "work")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    with open(os.path.join(work, "doc.tex"), "w", encoding="utf-8") as fh:
        fh.write("stub\n")
    if stale:
        with open(os.path.join(work, "doc.pdf"), "w", encoding="utf-8") as fh:
            fh.write("a pdf from an earlier run")
    old = os.environ["PATH"]
    os.environ["PATH"] = stub_pdflatex(tmp, script) + os.pathsep + old
    try:
        return ("ok",) + run_pdflatex(work, "doc")
    except SystemExit as exc:
        return ("exit", str(exc))
    finally:
        os.environ["PATH"] = old


def section_pipeline():
    print("the pdflatex gate")
    tmp = tempfile.mkdtemp(prefix="sha256gate-")
    try:
        clean = "echo ok > doc.log; echo PDF > doc.pdf; exit 0"
        out = run_gate(tmp, clean)
        check("a clean run returns the pdf it produced",
              out[0] == "ok" and out[1].endswith("doc.pdf"))

        out = run_gate(tmp, "echo ok > doc.log; echo PDF > doc.pdf; exit 1")
        check("a non-zero exit fails the build", out[0] == "exit")

        recovered = ("echo '! Undefined control sequence.' > doc.log; "
                     "echo PDF > doc.pdf; exit 0")
        out = run_gate(tmp, recovered)
        check("an error in the log fails the build even with a pdf and a "
              "zero exit",
              out[0] == "exit" and "Undefined control sequence" in out[1])

        out = run_gate(tmp, "exit 1", stale=True)
        check("a pdf from an earlier run is not taken for this one",
              out[0] == "exit")
        check("the earlier pdf is removed before pdflatex runs",
              not os.path.exists(os.path.join(tmp, "work", "doc.pdf")))

        boxes = ("printf 'Overfull hbox\\nUnderfull vbox\\n' > doc.log; "
                 "echo PDF > doc.pdf; exit 0")
        out = run_gate(tmp, boxes)
        check("over and underfull boxes are both counted",
              out[0] == "ok" and out[2] == 2)

        empty = os.path.join(tmp, "empty")
        os.makedirs(empty, exist_ok=True)
        old = os.environ["PATH"]
        os.environ["PATH"] = empty
        try:
            gone = raises_exit(run_pdflatex, os.path.join(tmp, "work"), "doc")
        finally:
            os.environ["PATH"] = old
        check("a missing pdflatex is reported rather than raised", gone)

        check("an empty output path is rejected",
              raises_exit(check_out_path, ""))
        check("a directory as the output path is rejected",
              raises_exit(check_out_path, tmp))
        check("an ordinary output path is accepted",
              check_out_path(os.path.join(tmp, "fine.pdf")) is None)

        src = os.path.join(tmp, "src.pdf")
        with open(src, "w", encoding="utf-8") as fh:
            fh.write("PDF")
        blocker = os.path.join(tmp, "blocker")
        with open(blocker, "w", encoding="utf-8") as fh:
            fh.write("not a directory")
        check("a destination under a regular file is reported, not raised",
              raises_exit(copy_out, src, os.path.join(blocker, "x.pdf")))
        copy_out(src, os.path.join(tmp, "deep", "out.pdf"))
        check("copy_out creates the directories it needs",
              os.path.exists(os.path.join(tmp, "deep", "out.pdf")))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# Commands the description helpers emit around the escaped text itself.
STRUCTURAL = frozenset([
    r"\texttt", r"\noindent", r"\medskip", r"\ttfamily", r"\small",
    r"\hspace",
])


def section_packages():
    print("the documented LaTeX requirements")
    pre = open(os.path.join(_HERE, "..", "templates", "preamble.tex"),
               encoding="utf-8").read()
    sheets = make_worksheets.PREAMBLE
    readme = open(os.path.join(_HERE, "..", "README.md"),
                  encoding="utf-8").read()

    loaded = set(re.findall(r"\\usepackage(?:\[[^\]]*\])?\{([^}]*)\}", pre))
    loaded = {p.strip() for group in loaded for p in group.split(",")}
    beyond = {"booktabs", "needspace", "microtype"}
    check("the trace document loads exactly the packages the README names",
          beyond <= loaded)
    check("the README names every package beyond a base install",
          all(p in readme for p in beyond))
    check("the worksheet still needs nothing beyond a base install",
          not (beyond & {p.strip()
                         for g in re.findall(
                             r"\\usepackage(?:\[[^\]]*\])?\{([^}]*)\}", sheets)
                         for p in g.split(",")}))


def section_genesis():
    print("the genesis block, two passes")
    check("the header is 80 bytes", len(GENESIS_HEADER) == 80)

    first = Trace(GENESIS_HEADER)
    check("the header spans two blocks", first.n_blocks == 2)
    check("pass 1 is the value the Makefile feeds to pass 2",
          first.digest.hex() == GENESIS_FIRST)

    second = Trace(first.digest)
    check("pass 2 spans one block", second.n_blocks == 1)
    check("pass 2 reversed is the published genesis hash",
          second.digest[::-1].hex() == GENESIS_HASH)

    tail = Trace(bytes.fromhex(GENESIS_FIRST)).digest
    check("the pinned intermediate reproduces the same hash",
          tail[::-1].hex() == GENESIS_HASH)


def section_entry_points():
    print("the command line helpers")
    check("printable ASCII is recognised",
          build.printable_ascii(b"abc def") == "abc def")
    check("a non-ASCII byte is rejected",
          build.printable_ascii("café".encode()) is None)
    check("an unprintable byte is rejected",
          build.printable_ascii(b"a\tb") is None)
    check("the empty message is printable and empty",
          build.printable_ascii(b"") == "")

    hostile = "a\\b{c}d%e$f#g_h~i^j'k`l--m<<n>>o  p"
    problems = []
    for name, text in (("subtitle", build.subtitle_for(hostile.encode())),
                       ("description",
                        build.input_description(hostile.encode(), False))):
        if brace_balance(text) != 0:
            problems.append("%s: braces do not balance" % name)
        for cmd in control_sequences(text):
            if cmd not in KNOWN_COMMANDS and cmd not in STRUCTURAL:
                problems.append("%s: unexpected %s" % (name, cmd))
    check_all("a hostile --text yields only commands we chose", problems)
    check("the empty message gets its own description",
          "empty" in build.input_description(b"", False))
    check("the empty message gets its own subtitle",
          "empty" in build.subtitle_for(b""))
    check("a byte count agrees with its noun",
          [count(n, "byte") for n in (0, 1, 2, 11)]
          == ["zero bytes", "one byte", "two bytes", "11 bytes"])
    check("a count never puts a digit in front of a measurement",
          count(2, "512-bit block") == "two 512-bit blocks")
    check("a byte-count subtitle reads grammatically at any length",
          all(build.subtitle_for(bytes(n)).startswith("for an input of ")
              and build.subtitle_for(bytes(n)).endswith(
                  "byte" if n == 1 else "bytes")
              for n in (1, 2, 8, 11, 41, 80, 100)))
    label = "pass 1 of 2"
    check("a label reaches the document verbatim, with nothing prefixed",
          build.escape(label).replace("\\ ", " ") == label)

    filled = build.fill_template("[@@A@@][@@B@@]",
                                 {"@@A@@": "@@B@@", "@@B@@": "x"})
    check("a marker inside a substituted value is left alone",
          filled == "[@@B@@][x]")

    check("a single round is a range of one",
          make_worksheets.parse_rounds("5") == [5])
    check("a range is inclusive at both ends",
          make_worksheets.parse_rounds("0-2") == [0, 1, 2])
    bad = ["63-0", "0-99", "-5", "abc", "", "1-", "0-64"]
    check_all("a malformed round range exits rather than raising",
              [r for r in bad
               if not raises_exit(make_worksheets.parse_rounds, r)])

    sheets = "\n".join(make_worksheets.document([0]))
    check("the worksheet prints the initial registers",
          all(("%08x" % v) in sheets for v in IV))
    check("the worksheet ends on the eight final additions",
          sheets.count(r"\leftarrow H_") == 8)
    check("a round sheet prints its own constant",
          ("%08x" % K[0]) in sheets)
    check("the assembled worksheet covers the schedule too",
          sheets.count(r"\blankrow") > 16 and r"\end{document}" in sheets)

    rows = [ln for ln in make_worksheets.round_sheet(0)
            if ln.startswith((r"\blankrow", r"\resultrow", r"\givenrow"))]
    boxed = [ln.startswith(r"\resultrow") for ln in rows]
    traced = [bool(hx) for _, _, _, hx in
              rw_rows(round_bodies(emit(Trace(b"abc")))[0][1])]
    check("a check box sits on exactly the rows the trace gives hex for",
          boxed == traced)

    def given_bits(line):
        return "".join(re.findall(r"\\fcell\{([01])\}", line))

    wrong = []
    for i in range(8):
        row = [l for l in make_worksheets.iv_sheet()
               if l.startswith(r"\givenrow")][i]
        if given_bits(row) != format(IV[i], "032b"):
            wrong.append("H%d" % i)
    for t in range(64):
        row = [l for l in make_worksheets.round_sheet(t)
               if l.startswith(r"\givenrow")][0]
        if given_bits(row) != format(K[t], "032b"):
            wrong.append("K%d" % t)
    check_all("every prefilled row holds the constant it is labelled with",
              wrong)


SECTIONS = (
    section_constants, section_vectors, section_padding,
    section_intermediates, section_additions, section_schedule,
    section_sigmas, section_bip39, section_emit, section_document,
    section_escaping, section_pipeline, section_entry_points,
    section_genesis, section_packages,
)


def main():
    # Trace raises when the digest is wrong, so a section is allowed to
    # die without taking the remaining sections with it.
    for section in SECTIONS:
        try:
            section()
        except Exception as exc:
            check("%s: %s" % (type(exc).__name__, exc), False)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} failure(s)")
        raise SystemExit(1)
    print("all checks passed")


if __name__ == "__main__":
    main()

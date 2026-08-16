"""SHA-256 that keeps every intermediate value.

Not optimised and not constant-time. Traces are checked against hashlib
before being returned.
"""

import hashlib
import struct

MASK = 0xFFFFFFFF

# Fractional parts of the cube roots of the first sixty-four primes.
K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

# Fractional parts of the square roots of the first eight primes.
IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK


def big_sigma0(x):
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)


def big_sigma1(x):
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)


def small_sigma0(x):
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)


def small_sigma1(x):
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)


def choose(e, f, g):
    return (e & f) ^ (~e & MASK & g)


def majority(a, b, c):
    return (a & b) ^ (a & c) ^ (b & c)


def pad(message):
    """FIPS 180-4 padding, returned as 64-byte blocks."""
    bitlen = len(message) * 8
    padded = message + b"\x80"
    while len(padded) % 64 != 56:
        padded += b"\x00"
    padded += struct.pack(">Q", bitlen)
    return [padded[i:i + 64] for i in range(0, len(padded), 64)]


class Addition:
    """Multi-operand addition, recorded column by column.

    carry_in holds the carry entering each column, which can exceed 1 when
    more than two operands are summed in one pass.
    """

    def __init__(self, operands, names, result_name):
        self.operands = list(operands)
        self.names = list(names)
        self.result_name = result_name

        bits = [format(v, "032b") for v in self.operands]
        out = [0] * 32
        carry_in = [0] * 32
        carry = 0
        for col in range(31, -1, -1):
            total = sum(int(b[col]) for b in bits) + carry
            out[col] = total % 2
            carry = total // 2
            if col > 0:
                carry_in[col - 1] = carry

        self.carry_in = "".join(str(c) for c in carry_in)
        self.overflow = carry           # dropped, giving the mod 2**32
        self.result = int("".join(str(b) for b in out), 2)
        assert self.result == sum(self.operands) & MASK


class XorBlock:
    """A Sigma or sigma function: its rotations and their xor."""

    def __init__(self, x, rotations, shift, result_name):
        self.terms = []
        for n in rotations:
            self.terms.append((f"ROTR^{n}", rotr(x, n)))
        if shift is not None:
            self.terms.append((f"SHR^{shift}", x >> shift))
        self.result_name = result_name
        self.result = 0
        for _, v in self.terms:
            self.result ^= v


class Round:
    def __init__(self, t, regs, w):
        a, b, c, d, e, f, g, h = regs
        self.t = t
        self.regs_in = tuple(regs)
        self.k = K[t]
        self.w = w

        self.sigma1 = XorBlock(e, (6, 11, 25), None, "Sigma1")
        self.ch = choose(e, f, g)
        self.ch_inputs = (e, f, g)

        # W is kept even when it is zero, so the five operand rows always
        # line up with the five the worksheet prints.
        self.t1 = Addition([h, self.sigma1.result, self.ch, K[t], w],
                           ["h", "Sigma1", "Ch", "K", "W"], "T1")

        self.sigma0 = XorBlock(a, (2, 13, 22), None, "Sigma0")
        self.maj = majority(a, b, c)
        self.maj_inputs = (a, b, c)
        self.t2 = Addition([self.sigma0.result, self.maj],
                           ["Sigma0", "Maj"], "T2")

        self.new_e = Addition([d, self.t1.result], ["d", "T1"], "e")
        self.new_a = Addition([self.t1.result, self.t2.result],
                              ["T1", "T2"], "a")

        self.regs_out = (self.new_a.result, a, b, c,
                         self.new_e.result, e, f, g)


class ScheduleWord:
    """One derived schedule word.

    W[t] = sigma1(W[t-2]) + W[t-7] + sigma0(W[t-15]) + W[t-16]

    Terms whose argument is zero are dropped, since sigma(0) = 0. Short
    messages are mostly zero padding, so this drops a lot.
    """

    def __init__(self, t, w):
        self.t = t
        self.dropped = []
        self.blocks = []
        operands, names = [], []

        if w[t - 2]:
            blk = XorBlock(w[t - 2], (17, 19), 10, "sigma1")
            self.blocks.append((f"W{t - 2}", w[t - 2], blk))
            operands.append(blk.result)
            names.append("sigma1")
        else:
            self.dropped.append(f"sigma1(W{t - 2})")

        if w[t - 7]:
            operands.append(w[t - 7])
            names.append(f"W{t - 7}")
        else:
            self.dropped.append(f"W{t - 7}")

        if w[t - 15]:
            blk = XorBlock(w[t - 15], (7, 18), 3, "sigma0")
            self.blocks.append((f"W{t - 15}", w[t - 15], blk))
            operands.append(blk.result)
            names.append("sigma0")
        else:
            self.dropped.append(f"sigma0(W{t - 15})")

        if w[t - 16]:
            operands.append(w[t - 16])
            names.append(f"W{t - 16}")
        else:
            self.dropped.append(f"W{t - 16}")

        self.terms = list(zip(names, operands))
        if len(operands) > 1:
            self.addition = Addition(operands, names, f"W{t}")
            self.result = self.addition.result
        elif len(operands) == 1:
            self.addition = None
            self.result = operands[0]
        else:
            # every term vanished, so the word is zero
            self.addition = None
            self.result = 0


class BlockTrace:
    def __init__(self, block, hin, index):
        self.index = index
        self.block = block
        self.h_in = list(hin)

        w = list(struct.unpack(">16I", block))
        self.schedule = []
        for t in range(16, 64):
            sw = ScheduleWord(t, w)
            w.append(sw.result)
            self.schedule.append(sw)
        self.w = w

        regs = list(hin)
        self.rounds = []
        for t in range(64):
            r = Round(t, regs, w[t])
            self.rounds.append(r)
            regs = list(r.regs_out)
        self.regs_final = tuple(regs)

        self.final_adds = [
            Addition([hin[i], regs[i]], [f"H{i}", "abcdefgh"[i]], f"H{i}")
            for i in range(8)
        ]
        self.h_out = [add.result for add in self.final_adds]


class Trace:
    def __init__(self, message):
        self.message = message
        self.blocks = pad(message)
        self.block_traces = []
        h = list(IV)
        for i, blk in enumerate(self.blocks):
            bt = BlockTrace(blk, h, i)
            self.block_traces.append(bt)
            h = bt.h_out
        self.digest = b"".join(struct.pack(">I", x) for x in h)

        expected = hashlib.sha256(message).digest()
        if self.digest != expected:
            raise AssertionError(
                f"trace disagrees with hashlib: {self.digest.hex()} "
                f"!= {expected.hex()}"
            )

    @property
    def n_blocks(self):
        return len(self.blocks)

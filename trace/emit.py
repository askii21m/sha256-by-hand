"""Trace to LaTeX.

Each block lists its operands, then a rule, then the result, named in the
left column. Blocks with a carry row are additions and the rest are
bitwise, of which Ch and Maj are the two that are not an exclusive or.
"""

from latex import count


def groups(value):
    """A 32-bit word as four eight-bit groups, for \\rw."""
    s = format(value, "032b")
    return "}{".join(s[i:i + 8] for i in range(0, 32, 8))


def carry_groups(carry_string):
    return "}{".join(carry_string[i:i + 8] for i in range(0, 32, 8))


def hexs(value):
    return format(value, "08x")


class Emitter:
    def __init__(self):
        self.lines = []

    def __call__(self, s=""):
        self.lines.append(s)

    def row(self, label, value, show_hex=True, mark=""):
        self(r"\rw{%s}{%s}{%s}{%s}"
             % (label, groups(value), mark, hexs(value) if show_hex else ""))

    def raw_row(self, label, grouped):
        self(r"\rw{%s}{%s}{}{}" % (label, grouped))

    def rule(self):
        self(r"\rr")

    def gap(self):
        self(r"\gap")

    def text(self, s):
        self(r"\bodytext{%s}" % s)

    def section(self, title):
        self(r"\parthead{%s}" % title)

    # -- composite blocks -------------------------------------------------

    def xor_block(self, source_label, source_value, blk):
        if source_label is not None:
            self.row(source_label, source_value, show_hex=False)
        for name, value in blk.terms:
            base, _, sup = name.partition("^")
            self.row(r"$\mathrm{%s}^{%s}$" % (base, sup), value,
                     show_hex=False)
        self.rule()
        self.row(_greek(blk.result_name), blk.result)

    def addition(self, add):
        for name, value in zip(add.names, add.operands):
            self.row(_greek(name, prime=False), value, show_hex=False)
        self.raw_row("carry", carry_groups(add.carry_in))
        self.rule()
        self.row(_greek(add.result_name), add.result,
                 mark=r"$^{%d}$" % add.overflow if add.overflow else "")


def _greek(name, prime=True):
    """Row labels as they should be set in maths.

    The prime on a and e marks the value a round computes, so it belongs on
    a result and never on an operand: the final additions take the plain
    registers a to h as their operands.
    """
    if prime and name in ("a", "e"):
        return r"$%s'$" % name
    return {
        "Sigma0": r"$\Sigma_0$", "Sigma1": r"$\Sigma_1$",
        "sigma0": r"$\sigma_0$", "sigma1": r"$\sigma_1$",
        "T1": r"$T_1$", "T2": r"$T_2$",
        "Ch": "Ch", "Maj": "Maj",
    }.get(name, _subscripted(name))


def _subscripted(name):
    if name.startswith("W") and name[1:].isdigit():
        return r"$\mathrm{W}_{%s}$" % name[1:]
    if name.startswith("H") and name[1:].isdigit():
        return r"$H_{%s}$" % name[1:]
    return name


def emit_block(e, bt, multiblock):
    prefix = f" of block {bt.index + 1}" if multiblock else ""

    e.section(f"The message schedule{prefix}")
    for sw in bt.schedule:
        head = " + ".join(_head_term(n, sw.t) for n, _ in sw.terms)
        if not head:
            head = "0"
        dropped = ("$%s=0$" % "=".join(_sched_term(d) for d in sw.dropped)
                   if sw.dropped else "")
        e(r"\blockhead{$\mathrm{W}_{%d}=%s$}{%s}" % (sw.t, head, dropped))
        for label, value, blk in sw.blocks:
            e.xor_block(_subscripted(label), value, blk)
            e.gap()
        if sw.addition is not None:
            e.addition(sw.addition)
        else:
            e.row(r"$\mathrm{W}_{%d}$" % sw.t, sw.result)

    e.section(f"The compression rounds{prefix}")
    if bt.index == 0:
        e.text("The registers are initialised to $H_0,\\dots,H_7$:")
    else:
        e.text("The registers are initialised to the chaining value from "
               "the previous block:")
    for i, nm in enumerate("abcdefgh"):
        e.row(r"$%s=H_{%d}$" % (nm, i), bt.h_in[i])

    # round numbers restart at 0 in every block, so a page torn out of a
    # multi-block trace has to say which block it came from
    tag = ", block %d" % (bt.index + 1) if multiblock else ""
    for r in bt.rounds:
        e(r"\roundhead{%d%s}{%s}{%s}"
          % (r.t, tag, hexs(r.k), hexs(r.w)))
        e.xor_block("e", r.regs_in[4], r.sigma1)
        e.gap()
        for lbl, val in zip("efg", r.ch_inputs):
            e.row(lbl, val, show_hex=False)
        e.rule()
        e.row("Ch", r.ch)
        e.gap()
        e.addition(r.t1)
        e.gap()
        e.xor_block("a", r.regs_in[0], r.sigma0)
        e.gap()
        for lbl, val in zip("abc", r.maj_inputs):
            e.row(lbl, val, show_hex=False)
        e.rule()
        e.row("Maj", r.maj)
        e.gap()
        e.addition(r.t2)
        e.gap()
        e.addition(r.new_e)
        e.gap()
        e.addition(r.new_a)
        e(r"\stateline{%d}{%s}{%s}{%s}{%s}{%s}{%s}{%s}{%s}"
          % ((r.t,) + tuple(hexs(x) for x in r.regs_out)))

    e.section(f"The chaining value{prefix}" if multiblock
              else "The final addition")
    e.text("Each register is added to the value it started from.")
    for add in bt.final_adds:
        e.addition(add)
        e.gap()


def _sched_term(name):
    name = name.replace("sigma1(W", r"\sigma_1(\mathrm{W}_{") \
               .replace("sigma0(W", r"\sigma_0(\mathrm{W}_{")
    if name.endswith(")") and "_{" in name:
        name = name[:-1] + "})"
    if name.startswith("W") and name[1:].isdigit():
        return r"\mathrm{W}_{%s}" % name[1:]
    if name in ("sigma0", "sigma1"):
        return r"\sigma_%s" % name[-1]
    return name


def _head_term(name, t):
    """A recurrence term, with the sigma arguments restored."""
    if name == "sigma1":
        return r"\sigma_1(\mathrm{W}_{%d})" % (t - 2)
    if name == "sigma0":
        return r"\sigma_0(\mathrm{W}_{%d})" % (t - 15)
    return _sched_term(name)


def emit(trace, entropy=None, mnemonic_data=None):
    e = Emitter()
    multiblock = trace.n_blocks > 1

    e.section("The padded message")
    e.text(
        "The message is %s. Padding appends a single one bit, then "
        "zeros, then the length in bits as a 64-bit big-endian integer, "
        "giving %s of 512 bits."
        % (count(len(trace.message), "byte"),
           count(trace.n_blocks, "block"))
    )
    for bi, bt in enumerate(trace.block_traces):
        if multiblock:
            e.text(r"\textbf{Block %d.}" % (bi + 1))
        for t in range(16):
            e.row(r"$\mathrm{W}_{%d}$" % t, bt.w[t])

    for bt in trace.block_traces:
        emit_block(e, bt, multiblock)

    e.section("The digest")
    hx = trace.digest.hex()
    grp = [hx[i:i + 8] for i in range(0, 64, 8)]
    e.text("The complete 256-bit digest, as its eight 32-bit words, is")
    e(r"\digest{%s}{%s}" % (" ".join(grp[:4]), " ".join(grp[4:])))

    if mnemonic_data is not None:
        words, indices, full, cks = mnemonic_data
        n = len(entropy) * 8
        e.section("The mnemonic")
        e.text(
            "The checksum is the leading %d bits of the digest, "
            "\\texttt{%s}. Appended to the %d bits of entropy this gives %d "
            "bits, dividing into %d groups of eleven. Each group is read as a "
            "binary integer and indexes the BIP39 English list from zero."
            % (n // 32, cks, n, len(full), len(indices))
        )
        rows = []
        for i, (ix, word) in enumerate(zip(indices, words)):
            last = (i == len(indices) - 1)
            src = (r"%d--%d, checksum" % (i * 11, n - 1) if last
                   else r"%d--%d" % (i * 11, i * 11 + 10))
            rows.append(r"%d & \texttt{%s} & %s & %d & %s \\"
                        % (i + 1, full[i * 11:(i + 1) * 11], src, ix, word))
        e(r"\wordtable{%s}" % "\n".join(rows))
        e.text("The mnemonic is therefore")
        per_row = 4
        chunks = [r"\quad ".join(r"\textit{%d.}\,%s" % (i + j + 1, w)
                                 for j, w in enumerate(words[i:i + per_row]))
                  for i in range(0, len(words), per_row)]
        e(r"\mnem{%s}" % r" \\[0.4ex] ".join(chunks))

    return "\n".join(e.lines)

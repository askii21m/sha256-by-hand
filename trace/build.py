#!/usr/bin/env python3
"""Build a typeset SHA-256 trace.

    python3 trace/build.py --text abc -o examples/abc.pdf
    python3 trace/build.py --hex 4e2a6bba... -o out.pdf
    python3 trace/build.py --bip39 4e2a6bba4c6036e362f63d5aedfc821d -o out.pdf
    python3 trace/build.py --bip39-random -o out.pdf

Requires pdflatex. Values are checked against hashlib before the document
is written, and the document is rejected if pdflatex reports any error.
"""

import argparse
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bip39                                        # noqa: E402
from emit import emit                               # noqa: E402
from latex import (breakable, check_out_path, count,  # noqa: E402
                   copy_out, escape, run_pdflatex)
from sha256 import Trace                            # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES = os.path.join(ROOT, "templates")

MARKER = re.compile(r"@@[A-Z]+@@")

WARNING = r"""
\begin{center}
\fbox{\parbox{0.86\linewidth}{\centering\vspace{0.8ex}
\textbf{This mnemonic is published. Never put funds in it.}\par\smallskip
It was generated on a networked computer and appears in a public repository.
Treat it as a test vector.
\vspace{0.5ex}}}
\end{center}
\bigskip
"""


def hex_run(message):
    """The message in hexadecimal, in groups of eight.

    The groups are joined with stretchable glue rather than a space. A
    control space cannot stretch, so a paragraph carrying a long run of them
    has no way to justify and every line of it comes out underfull.
    """
    hx = message.hex()
    sep = r"\hspace{0.5em plus 0.35em minus 0.12em}\allowbreak{}"
    return sep.join(hx[i:i + 8] for i in range(0, len(hx), 8))


def printable_ascii(message):
    """The message as printable ASCII text, or None if it is not."""
    try:
        text = message.decode("ascii")
    except UnicodeDecodeError:
        return None
    return text if text.isprintable() else None


def input_description(message, is_bip39):
    if not message:
        return "The input is the empty string, of zero bytes."
    wrapped = hex_run(message)
    if is_bip39:
        bits = "".join(format(b, "08b") for b in message)
        rows = "\\\\\n".join(
            " ".join(bits[i + j:i + j + 8] for j in range(0, 32, 8))
            for i in range(0, len(bits), 32)
        )
        return (r"The input entropy is" "\n\\medskip\n\n"
                r"\noindent{\ttfamily\small" "\n" + rows + "}\n\\medskip\n\n"
                r"\noindent that is, \texttt{" + wrapped + "}.")
    as_text = printable_ascii(message)
    if as_text is not None and len(as_text) <= 96:
        return (r"The input is the %d-byte string \texttt{%s}, "
                r"in hexadecimal \texttt{%s}."
                % (len(message), breakable(as_text), wrapped))
    return (r"The input is %s, in hexadecimal \texttt{%s}."
            % (count(len(message), "byte"), wrapped))


def subtitle_for(message):
    if not message:
        return "for the empty message"
    shown = printable_ascii(message)
    if shown is not None and len(shown) <= 40:
        return r"for the input \texttt{%s}" % breakable(shown)
    return r"for an input of %s" % count(len(message), "byte")


def fill_template(text, fields):
    """Substitute @@NAME@@ markers in one pass.

    A sequence of str.replace calls would rescan text that had already been
    substituted, so a marker appearing inside a user-supplied value would be
    replaced in turn.
    """
    def pick(match):
        name = match.group(0)
        if name not in fields:
            raise KeyError(f"unknown template marker {name}")
        return fields[name]
    return MARKER.sub(pick, text)


def build(message, out_path, is_bip39=False, keep=None,
          label=None):
    check_out_path(out_path)
    trace = Trace(message)
    mdata = bip39.mnemonic(message) if is_bip39 else None

    body = emit(trace, entropy=message if is_bip39 else None,
                mnemonic_data=mdata)

    n_blocks = trace.n_blocks
    block_phrase = ("a single 512-bit block" if n_blocks == 1
                    else count(n_blocks, "512-bit block"))

    if is_bip39:
        subtitle = "with the Derivation of a BIP39 Mnemonic"
        abstract = (
            "The SHA-256 compression function is evaluated on %s and a "
            "%d-word BIP39 mnemonic is derived from the digest. Every "
            "intermediate value is given in binary: the derived schedule "
            "words, the eight registers at each of the sixty-four rounds, "
            "and each addition column by column with its carries."
            % (block_phrase, len(mdata[0]))
        )
    else:
        subtitle = subtitle_for(message)
        abstract = (
            "The SHA-256 compression function is evaluated on %s. Every "
            "intermediate value is given in binary: the derived schedule "
            "words, the eight registers at each of the sixty-four rounds, "
            "and each addition column by column with its carries. The digest "
            "can be checked against any SHA-256 implementation."
            % block_phrase
        )

    if label:
        subtitle = escape(label)

    with open(os.path.join(TEMPLATES, "document.tex.in"),
              encoding="utf-8") as fh:
        tmpl = fh.read()
    doc = fill_template(tmpl, {
        "@@TITLE@@": "A Hand Computation of SHA-256",
        "@@SUBTITLE@@": subtitle,
        "@@RUNNINGHEAD@@": "A hand computation of SHA-256",
        "@@ABSTRACT@@": abstract,
        "@@WARNING@@": WARNING if is_bip39 else "",
        "@@INPUTDESC@@": input_description(message, is_bip39),
    })

    workdir = keep or tempfile.mkdtemp(prefix="sha256trace-")
    try:
        try:
            os.makedirs(workdir, exist_ok=True)
            shutil.copy(os.path.join(TEMPLATES, "preamble.tex"), workdir)
        except OSError as exc:
            raise SystemExit(f"cannot use {workdir}: {exc.strerror or exc}")
        for name, content in (("body.tex", body), ("document.tex", doc)):
            with open(os.path.join(workdir, name), "w",
                      encoding="utf-8") as fh:
                fh.write(content)

        pdf, boxes = run_pdflatex(workdir, "document")
        copy_out(pdf, out_path)
    finally:
        if keep is None:
            shutil.rmtree(workdir, ignore_errors=True)

    print(f"{out_path}: {n_blocks} block(s), digest {trace.digest.hex()}")
    if boxes:
        print(f"  note: {boxes} over/underfull box(es)")
    if is_bip39:
        print(f"  mnemonic: {' '.join(mdata[0])}")
    return trace


def from_hex(text, what):
    try:
        return bytes.fromhex(text.replace(" ", ""))
    except ValueError as exc:
        raise SystemExit(f"{what}: {exc}")


def main():
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--text", help="hash this UTF-8 string")
    src.add_argument("--hex", help="hash these hex bytes")
    src.add_argument("--bip39", metavar="HEX",
                     help="entropy in hex; also derives the mnemonic")
    src.add_argument("--bip39-random", action="store_true",
                     help="128 bits from os.urandom; also derives the mnemonic")
    p.add_argument("-o", "--out", default="trace.pdf", help="output PDF path")
    p.add_argument("--label", metavar="TEXT",
                   help="subtitle for the document, in place of the default")
    p.add_argument("--keep", metavar="DIR",
                   help="keep the LaTeX sources in DIR")
    args = p.parse_args()

    is_bip39 = False
    if args.text is not None:
        message = args.text.encode()
    elif args.hex is not None:
        message = from_hex(args.hex, "--hex")
    elif args.bip39 is not None:
        message = from_hex(args.bip39, "--bip39")
        is_bip39 = True
    else:
        message = os.urandom(16)
        is_bip39 = True
        print(f"generated entropy: {message.hex()}")

    if is_bip39 and len(message) * 8 not in bip39.VALID_ENTROPY_BITS:
        raise SystemExit(
            f"entropy is {len(message) * 8} bits; BIP39 allows "
            + ", ".join(str(b) for b in bip39.VALID_ENTROPY_BITS))

    build(message, args.out, is_bip39=is_bip39,
          keep=args.keep or None, label=args.label)


if __name__ == "__main__":
    main()

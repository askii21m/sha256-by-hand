#!/usr/bin/env python3
"""Blank grids for working SHA-256 by hand.

Laid out in the order the algorithm runs, with the round constant printed
and everything else empty.
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "trace"))
from latex import check_out_path, copy_out, run_pdflatex   # noqa: E402
from sha256 import IV, K                             # noqa: E402

PREAMBLE = r"""
\documentclass[10pt,a4paper]{article}
\usepackage[T1]{fontenc}
% a row of 32 cells plus its label and check box is 184.65mm, so the text
% block has to be wider than that or every row overfulls
\usepackage[margin=12mm,top=16mm,bottom=16mm]{geometry}
\usepackage{amsmath}
\usepackage{fancyhdr}
\setlength{\parindent}{1.2em}

\newlength{\cw}\setlength{\cw}{4.4mm}   % one bit cell
\newlength{\labw}\setlength{\labw}{22mm}

% an empty 32-cell row, grouped in eights
% one bit cell. \kk pulls neighbours together so their borders coincide
% instead of sitting side by side and printing at double thickness.
\newcommand{\cell}{\framebox[\cw][c]{\rule{0pt}{4.4mm}}}
% a cell already holding its bit, for a value that is the same whatever the
% message, so there is nothing to work out and nothing to check
% the raisebox declares the same 4.4mm height and zero depth as the blank
% cell's strut, so a filled row still sits on the same baseline as an empty
% one, and lifts the digit off the baseline to sit centred in the cell
\newcommand{\fcell}[1]{\framebox[\cw][c]{\raisebox{1mm}[4.4mm][0pt]{#1}}}
\newcommand{\kk}{\kern-\fboxrule}
\newcommand{\eight}{\cell\kk\cell\kk\cell\kk\cell\kk\cell\kk\cell\kk\cell\kk\cell}
% operands carry no check box: the trace prints hexadecimal only for a
% result, so a box on an operand row would invite a value nothing checks
\newcommand{\rowcells}[1]{%
  \par\noindent\makebox[\labw][l]{\small #1}%
  \eight\hspace{1.6mm}\eight\hspace{1.6mm}\eight\hspace{1.6mm}\eight}
\newcommand{\blankrow}[1]{\rowcells{#1}\par\vspace{0.6mm}}
\newcommand{\resultrow}[1]{\rowcells{#1}%
  \hspace{3mm}\framebox[18mm][c]{\rule{0pt}{4.4mm}}\par\vspace{0.6mm}}
% a given row sets its hexadecimal in type instead of boxing it, so a box on
% the page always means a value the reader still owes
\newcommand{\givenrow}[3]{%
  \par\noindent\makebox[\labw][l]{\small #1}#2%
  \hspace{3mm}\makebox[18mm][c]{\ttfamily\fontsize{7.2}{8.6}\selectfont #3}%
  \par\vspace{0.6mm}}
% the cell block is 32 cells and 3 gaps less the 28 kerns that pull cell
% borders together, so the rule has to be measured, not guessed
\newlength{\rulew}
\setlength{\rulew}{32\cw}
\addtolength{\rulew}{4.8mm}
\addtolength{\rulew}{-28\fboxrule}
\newcommand{\ruleline}{\par\vspace{0.8mm}\noindent\hspace{\labw}%
  \rule{\rulew}{0.5pt}\par\vspace{0.8mm}}
\newcommand{\grp}[1]{\par\vspace{2.5mm}\noindent{\small\itshape #1}\par\vspace{1mm}}
% a row opens with a bare \par, so prose running straight into one has no
% gap at all. \grp supplies its own; introductory prose has to say so.
\newcommand{\beforerows}{\par\vspace{3.5mm}}

\pagestyle{fancy}\fancyhf{}
\renewcommand{\headrulewidth}{0.4pt}
\fancyhead[L]{\footnotesize\scshape SHA-256 worksheet}
\fancyhead[R]{\footnotesize\thepage}
\fancyfoot[C]{\footnotesize a row with a box takes the
  hexadecimal value of that row}

\begin{document}
"""

INTRO = r"""
\begin{center}
{\LARGE SHA-256 Worksheets}\par\medskip
{\large blank grids for working the algorithm by hand}
\end{center}
\bigskip

\begin{center}\begin{minipage}{125mm}

Work each round top to bottom. A rotation needs no arithmetic: write the word
twice on scrap and read a 32-bit window at the stated offset. A shift is not a
rotation, so $\mathrm{SHR}$ rows drop the bits that fall off the right and fill
from the left with zeros. Rows above a rule are operands, the row below it is
the result, except in a $\Sigma$ or $\sigma$ block, where the first row is the
word the rotations are taken of and only the three rows under it are combined.
A block with a \textsf{carry} row
is an addition, taken in one pass from right to left, and the carry entering a
column can exceed 1 when several operands are summed. The carry leaving the
leftmost column is discarded, which is what reduces the sum modulo
$2^{32}$. Every other block is
bitwise, a column at a time: an exclusive or, except for Ch and Maj, whose
captions on the round sheets give the rule.

Each result has a box for its hexadecimal value. It is optional, but filling it
in makes checking faster, since you compare eight characters instead of
thirty-two bits. Operand rows have no box because the trace prints hexadecimal
only for a result, so there would be nothing to check against.

Generate the matching trace with

\begin{quote}\ttfamily\small
python3 trace/build.py -{}-hex \textit{yourinput} -o check.pdf
\end{quote}

and compare row by row. The first disagreement gives you the operation that
went wrong. Expect mistakes: a round is roughly 2{,}300 operations, and
published attempts report an error every few rounds. Two independent passes
that agree is the only reliable check.

The first sheets cover the sixteen words read from the padded block and the
forty-eight derived from them. $\sigma_0(\mathrm{W}_{t-15})$ and
$\sigma_1(\mathrm{W}_{t-2})$ are zero wherever their argument is, which for a
short message saves a lot of work. Where only a single term survives, the trace
prints the word directly with no sum block, so those sheets have rows the trace
does not.
\end{minipage}\end{center}

\newpage
"""


def given(label, value, show_hex=True):
    """A row already filled in, for a constant the reader does not derive."""
    bits = format(value, "032b")
    groups = [r"\kk".join(r"\fcell{%s}" % b for b in bits[i:i + 8])
              for i in range(0, 32, 8)]
    return r"\givenrow{%s}{%s}{%s}" % (
        label, r"\hspace{1.6mm}".join(groups),
        "%08x" % value if show_hex else "")


def schedule_sheet():
    out = [r"\section*{Message schedule}",
           r"Sixteen words from the padded block:",
           r"\beforerows"]
    for t in range(16):
        out.append(r"\resultrow{$\mathrm{W}_{%d}$}" % t)
    out.append(r"\newpage")
    for t in range(16, 64):
        out.append(r"\section*{$\mathrm{W}_{%d}="
                   r"\sigma_1(\mathrm{W}_{%d})+\mathrm{W}_{%d}"
                   r"+\sigma_0(\mathrm{W}_{%d})+\mathrm{W}_{%d}$}"
                   % (t, t - 2, t - 7, t - 15, t - 16))
        out.append(r"\grp{$\sigma_1(\mathrm{W}_{%d})$}" % (t - 2))
        out.append(r"\blankrow{$\mathrm{W}_{%d}$}" % (t - 2))
        for r in ("ROTR^{17}", "ROTR^{19}", "SHR^{10}"):
            out.append(r"\blankrow{$\mathrm{%s}$}" % r)
        out.append(r"\ruleline")
        out.append(r"\resultrow{$\sigma_1$}")
        out.append(r"\grp{$\sigma_0(\mathrm{W}_{%d})$}" % (t - 15))
        out.append(r"\blankrow{$\mathrm{W}_{%d}$}" % (t - 15))
        for r in ("ROTR^{7}", "ROTR^{18}", "SHR^{3}"):
            out.append(r"\blankrow{$\mathrm{%s}$}" % r)
        out.append(r"\ruleline")
        out.append(r"\resultrow{$\sigma_0$}")
        out.append(r"\grp{Sum}")
        for lab in (r"$\sigma_1$", r"$\mathrm{W}_{%d}$" % (t - 7),
                    r"$\sigma_0$", r"$\mathrm{W}_{%d}$" % (t - 16), "carry"):
            out.append(r"\blankrow{%s}" % lab)
        out.append(r"\ruleline")
        out.append(r"\resultrow{$\mathrm{W}_{%d}$}" % t)
        out.append(r"\newpage")
    return out


def round_sheet(t):
    out = [r"\section*{Round %d\hfill\normalsize $K_{%d}=\mathtt{%08x}$}"
           % (t, t, K[t])]
    out.append(r"\grp{$\Sigma_1(e)$}")
    out.append(r"\blankrow{$e$}")
    for r in ("ROTR^{6}", "ROTR^{11}", "ROTR^{25}"):
        out.append(r"\blankrow{$\mathrm{%s}$}" % r)
    out.append(r"\ruleline")
    out.append(r"\resultrow{$\Sigma_1$}")

    out.append(r"\grp{$\mathrm{Ch}(e,f,g)$: take $f$ where $e$ is 1, "
               r"else $g$}")
    for lab in ("$e$", "$f$", "$g$"):
        out.append(r"\blankrow{%s}" % lab)
    out.append(r"\ruleline")
    out.append(r"\resultrow{Ch}")

    out.append(r"\grp{$T_1=h+\Sigma_1+\mathrm{Ch}+K_{%d}+\mathrm{W}_{%d}$}"
               % (t, t))
    for lab in ("$h$", "$\\Sigma_1$", "Ch"):
        out.append(r"\blankrow{%s}" % lab)
    out.append(given("$K_{%d}$" % t, K[t], show_hex=False))
    for lab in ("$\\mathrm{W}_{%d}$" % t, "carry"):
        out.append(r"\blankrow{%s}" % lab)
    out.append(r"\ruleline")
    out.append(r"\resultrow{$T_1$}")
    out.append(r"\newpage")

    out.append(r"\section*{Round %d, continued}" % t)
    out.append(r"\grp{$\Sigma_0(a)$}")
    out.append(r"\blankrow{$a$}")
    for r in ("ROTR^{2}", "ROTR^{13}", "ROTR^{22}"):
        out.append(r"\blankrow{$\mathrm{%s}$}" % r)
    out.append(r"\ruleline")
    out.append(r"\resultrow{$\Sigma_0$}")

    out.append(r"\grp{$\mathrm{Maj}(a,b,c)$: whichever value occurs twice}")
    for lab in ("$a$", "$b$", "$c$"):
        out.append(r"\blankrow{%s}" % lab)
    out.append(r"\ruleline")
    out.append(r"\resultrow{Maj}")

    out.append(r"\grp{$T_2=\Sigma_0+\mathrm{Maj}$}")
    for lab in ("$\\Sigma_0$", "Maj", "carry"):
        out.append(r"\blankrow{%s}" % lab)
    out.append(r"\ruleline")
    out.append(r"\resultrow{$T_2$}")

    out.append(r"\grp{$e'=d+T_1$}")
    for lab in ("$d$", "$T_1$", "carry"):
        out.append(r"\blankrow{%s}" % lab)
    out.append(r"\ruleline")
    out.append(r"\resultrow{$e'$}")
    out.append(r"\grp{$a'=T_1+T_2$}")
    for lab in ("$T_1$", "$T_2$", "carry"):
        out.append(r"\blankrow{%s}" % lab)
    out.append(r"\ruleline")
    out.append(r"\resultrow{$a'$}")
    out.append(r"\grp{Then $h\leftarrow g$, $g\leftarrow f$, $f\leftarrow e$, "
               r"$d\leftarrow c$, $c\leftarrow b$, $b\leftarrow a$, and $e'$ "
               r"and $a'$ are the new $e$ and $a$.}")
    out.append(r"\newpage")
    return out


def iv_sheet():
    out = [r"\section*{The initial registers}",
           r"These are the fractional parts of the square roots of the "
           r"first eight primes. They are the same for every message, so "
           r"they are filled in already. Copy them into $a$ to $h$ before "
           r"round 0:",
           r"\beforerows"]
    for i, nm in enumerate("abcdefgh"):
        out.append(given(r"$%s=H_{%d}$" % (nm, i), IV[i]))
    out.append(r"\newpage")
    return out


def final_sheet():
    out = [r"\section*{The digest}",
           r"Each register is added to the value it started from, the "
           r"$H_i$ loaded before round 0:"]
    for i, nm in enumerate("abcdefgh"):
        if i == 4:
            out.append(r"\newpage")
            out.append(r"\section*{The digest, continued}")
        out.append(r"\grp{$H_{%d}\leftarrow H_{%d}+%s$}" % (i, i, nm))
        for lab in (r"$H_{%d}$" % i, "$%s$" % nm, "carry"):
            out.append(r"\blankrow{%s}" % lab)
        out.append(r"\ruleline")
        out.append(r"\resultrow{$H_{%d}$}" % i)
    out.append(r"\newpage")
    return out


def parse_rounds(spec):
    """A round range as a list of round numbers, or SystemExit."""
    lo, sep, hi = spec.partition("-")
    if not sep:
        hi = lo
    if not lo.isdecimal() or not hi.isdecimal():
        raise SystemExit("--rounds %s: expected a round or a range, "
                         "such as 7 or 0-63" % spec)
    lo, hi = int(lo), int(hi)
    if lo > hi:
        raise SystemExit("--rounds %s: the range runs backwards" % spec)
    if hi > 63:
        raise SystemExit("--rounds %s: the rounds are 0 to 63" % spec)
    return list(range(lo, hi + 1))


def document(rounds):
    """The whole worksheet as LaTeX source."""
    doc = [PREAMBLE, INTRO]
    doc += schedule_sheet()
    doc += iv_sheet()
    for t in rounds:
        doc += round_sheet(t)
    doc += final_sheet()
    doc.append(r"\end{document}")
    return doc


def build(out_path, rounds):
    check_out_path(out_path)
    doc = document(rounds)

    workdir = tempfile.mkdtemp(prefix="sha256sheets-")
    try:
        with open(os.path.join(workdir, "sheets.tex"), "w",
                  encoding="utf-8") as fh:
            fh.write("\n".join(doc))
        pdf, boxes = run_pdflatex(workdir, "sheets")
        copy_out(pdf, out_path)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    print(f"{out_path}: schedule + rounds "
          f"{rounds[0]}..{rounds[-1]} + digest")
    if boxes:
        print(f"  note: {boxes} over/underfull box(es)")


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("-o", "--out", default="worksheets/worksheets.pdf")
    p.add_argument("--rounds", default="0-63",
                   help="round range, e.g. 0-63 or 0-3")
    a = p.parse_args()
    build(a.out, parse_rounds(a.rounds))

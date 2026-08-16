"""Text to LaTeX, and running pdflatex.

Shared by trace/build.py and worksheets/make_worksheets.py so that both
entry points get the same escaping and the same failure detection.
"""

import os
import shutil
import subprocess

# Every character that needs a replacement to be set literally. Applied one
# character at a time, so no replacement can be rewritten by a later rule.
_ESCAPES = {
    "\\": r"\textbackslash{}",
    "&": r"\&",
    "%": r"\%",
    "$": r"\$",
    "#": r"\#",
    "_": r"\_",
    "{": r"\{",
    "}": r"\}",
    "~": r"\textasciitilde{}",
    "^": r"\textasciicircum{}",
    " ": r"\ ",             # a run of plain spaces would collapse to one
    # T1 puts quoteright and quoteleft in the slots ASCII uses for the
    # apostrophe and the grave, so both need naming rather than passing
    # through.
    "'": r"\textquotesingle{}",
    "`": r"\textasciigrave{}",
}

# Characters whose doubling forms a ligature in the T1 typewriter font:
# -- and << and >> and ,, become dashes and quotes, and !` and ?` become
# inverted punctuation. An empty group breaks the pair. The quotes are not
# listed because their replacements above already end in one.
_LIGATURE = set("-<>,!?")

# Failures TeX reports without a leading "!" and sometimes without a
# non-zero exit. A dropped glyph matters here because the document's whole
# job is to state exactly what was hashed.
_FAILURES = (
    "Missing character:",
    "occurred inside a group",
    "Fatal error occurred",
)


def escape(s):
    """A string as LaTeX that sets it literally, including inside \\texttt."""
    out = []
    for ch in s:
        out.append(_ESCAPES.get(ch, ch))
        if ch in _LIGATURE:
            out.append("{}")
    return "".join(out)


def breakable(s, n=8):
    """Escape s, allowing a line break every n characters.

    The break points are chosen on the source string and the pieces escaped
    separately, so a break can never land inside a control sequence.
    """
    if not s:
        return ""
    return r"\allowbreak{}".join(escape(s[i:i + n])
                                 for i in range(0, len(s), n))


_NUMBER_WORDS = ("zero", "one", "two", "three", "four", "five", "six",
                 "seven", "eight", "nine", "ten")


def count(n, noun):
    """A count and its noun, agreeing, with small numbers spelled out.

    Spelling them out keeps a count off the front of a measurement, where
    "2 512-bit blocks" reads as one number.
    """
    word = _NUMBER_WORDS[n] if n < len(_NUMBER_WORDS) else str(n)
    return "%s %s%s" % (word, noun, "" if n == 1 else "s")


def check_out_path(path):
    """Reject an output path before anything expensive is built."""
    if not path:
        raise SystemExit("output path is empty")
    if os.path.isdir(path):
        raise SystemExit(f"{path} is a directory, not a file")


def copy_out(pdf, out_path):
    """Put the compiled PDF at out_path, or exit with the reason."""
    try:
        os.makedirs(os.path.dirname(os.path.abspath(out_path)),
                    exist_ok=True)
        shutil.copy(pdf, out_path)
    except OSError as exc:
        raise SystemExit(f"cannot write {out_path}: {exc.strerror or exc}")


def run_pdflatex(workdir, stem):
    """Compile stem.tex in workdir and return (pdf_path, box_warning_count).

    Raises SystemExit on any failure. Under -interaction=nonstopmode
    pdflatex recovers from most errors and still writes a PDF, so the exit
    status and the log are both checked; the PDF's existence is not
    evidence that this run produced it.
    """
    if shutil.which("pdflatex") is None:
        raise SystemExit("pdflatex not found on PATH")

    pdf = os.path.join(workdir, stem + ".pdf")
    log = os.path.join(workdir, stem + ".log")
    for stale in (pdf, log):
        if os.path.exists(stale):
            os.remove(stale)

    # Fixed timestamps, so the same input gives a byte-identical PDF.
    env = dict(os.environ)
    env.setdefault("SOURCE_DATE_EPOCH", "0")
    env.setdefault("FORCE_SOURCE_DATE", "1")

    proc = subprocess.run(
        ["pdflatex", "-interaction=nonstopmode", stem + ".tex"],
        cwd=workdir, capture_output=True, text=True,
        encoding="utf-8", errors="replace", env=env)

    report = _read(log) or proc.stdout
    errors = [ln for ln in report.splitlines()
              if ln.startswith("!") or any(m in ln for m in _FAILURES)]

    if proc.returncode != 0 or errors or not os.path.exists(pdf):
        raise SystemExit(_failure_message(proc, errors, report, pdf))

    boxes = report.count("Overfull") + report.count("Underfull")
    return pdf, boxes


def _read(path):
    if not os.path.exists(path):
        return ""
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _failure_message(proc, errors, report, pdf):
    lines = ["pdflatex failed (exit %d)" % proc.returncode]
    if errors:
        lines += ["  " + e for e in errors[:8]]
        if len(errors) > 8:
            lines.append("  ... and %d more" % (len(errors) - 8))
    else:
        lines += ["  " + ln for ln in report.splitlines()[-20:]]
    if proc.stderr.strip():
        lines.append("stderr: " + proc.stderr.strip()[:500])
    if os.path.exists(pdf):
        lines.append("a PDF was written but is not trustworthy; "
                     "it has not been copied to the output path")
    return "\n".join(lines)

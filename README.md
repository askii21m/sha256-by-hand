# SHA-256 by hand

Generates a PDF showing every intermediate value of a SHA-256 computation in
binary: each rotation, each XOR, and each addition set out column by column
with its carries. Meant for checking hand computation against a reference.

Blank worksheets are included.

## Usage

Needs Python 3.7 or later (standard library only) and pdflatex.

The trace document also uses `booktabs`, `needspace` and `microtype`, which a
minimal TeX install leaves out. TeX Live's `scheme-medium` or larger has all
three; otherwise `tlmgr install booktabs needspace microtype`. The worksheets
need nothing beyond a base install.

```
python3 trace/build.py --text abc -o abc.pdf
python3 trace/build.py --hex deadbeef -o out.pdf
python3 trace/build.py --bip39 4e2a6bba4c6036e362f63d5aedfc821d -o seed.pdf
python3 trace/build.py --bip39-random -o seed.pdf
```

Inputs of any length work. Each 512-bit block gets its own schedule, rounds
and chaining value. `--label` replaces the subtitle, which is worth doing when
the input is bytes rather than text and the default would only read `for an
input of 80 bytes`.

Worksheets:

```
python3 worksheets/make_worksheets.py --rounds 0-63 -o worksheets.pdf
python3 worksheets/make_worksheets.py --rounds 0-3 -o few.pdf
```

`make all` rebuilds everything under `examples/` and `worksheets/`.

## Why not just use a test vector

Published vectors give the eight registers after each round, in hex. If your
paper diverges at round 41 that tells you the round but not the operation.
These traces show every operation, so a mismatch points at one line.

## Correctness

Traces are checked against `hashlib` before the PDF is written; a trace that
disagrees raises instead of being emitted. The BIP39 path re-derives the
entropy and checksum from the assembled bit string. The build fails if
pdflatex reports an error, rather than shipping the PDF it wrote anyway.

`make test` additionally rebuilds K from the cube roots of the first 64
primes and the IV from the square roots of the first 8, and reproduces the
published empty-string, `abc` and 56-byte vectors. Those vectors let you
check the tool against something that did not come from this repository.

## Working by hand

Work in binary, not hex. Rotations then cost nothing, since you write the
word twice and read a 32-bit window off it. XOR, and, and not go column by
column with no carries. The additions are the only real work.

Ch takes f where e is 1 and g where it is 0. Maj is the majority bit. That is
one glance per column each, instead of five operations, and removes about 700
operations from a round.

Add all operands in a single pass, right to left, rather than doing several
two-operand additions. The carry into a column can exceed 1 when more than
two operands are summed, so write it as a decimal digit.

A round is roughly 2,300 operations and SHA-256 offers no partial check, so
one wrong bit gives a plausible wrong answer with nothing to indicate it. Two
independent passes that agree is the only reliable check. Budget 20 to 35
hours for both.

For a short message most of the sixteen schedule words are zero, fourteen of
them for a three-byte message like `abc`, which removes a lot of work in the
first twenty derived words. The reduced recurrence is printed above each one.

## The genesis block

A Bitcoin block hash is SHA-256 applied twice, so hashing a block header by
hand is two of these documents. `examples/` holds both passes for the genesis
block.

Pass 1 takes the 80-byte header. With padding that is two blocks, so it has two
schedules and two sets of rounds, and the chaining value out of the first block
is what the second starts from:

```
0100000000000000000000000000000000000000000000000000000000000000
00000000 3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa
4b1e5e4a 29ab5f49 ffff001d 1dac2b7c
```

That is version, the all-zero previous block, the merkle root, the timestamp,
the difficulty bits and the nonce, each little-endian. It gives

```
af42031e805ff493a07341e2f74ff58149d22ab9ba19f61343e2c86c71c5d66d
```

Pass 2 hashes those 32 bytes, which pad to a single block, and gives

```
6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000
```

Read that backwards, because Bitcoin displays hashes in the opposite byte
order, and it is the number everyone quotes:

```
000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f
```

The leading zeros are the proof of work. They are also a free check on your
arithmetic: pass 2 has to end in five zero bytes, so `H7` comes out zero
outright and `H6` ends `00`. It is the only place in either document where you
know part of the answer before you start.

Three blocks in all, so roughly three times the work of the `abc` example, or
about 60 to 100 hours for two independent passes. `make test` recomputes the
chain, so the header, the intermediate and the published hash cannot drift
apart.

## BIP39 mode

`--bip39` derives the mnemonic checksum, which is one SHA-256 block over the
entropy. It is a demonstration, not a way to generate a wallet. The checksum
is four bits, the seed has to be typed into a signer regardless, and if the
machine is compromised at generation time the entropy source is what matters.

The mnemonic under `examples/` is published here and was produced on a
networked machine. Do not put funds in it.

## Layout

```
trace/sha256.py         SHA-256 that records its intermediates
trace/bip39.py          mnemonic construction
trace/english.txt       the BIP39 wordlist
trace/emit.py           trace to LaTeX
trace/latex.py          LaTeX escaping and the pdflatex runner
trace/build.py          command line entry point
templates/              document shell and typesetting macros
worksheets/             blank grid generator
tests/test_trace.py     checks against hashlib and published vectors
examples/               pre-built PDFs, including both genesis passes
Makefile                build, test and clean targets
```

## Prior art

Ken Shirriff, [Mining Bitcoin with pencil and
paper](https://www.righto.com/2014/09/mining-bitcoin-with-pencil-and-paper.html).
Source of the error rate and timing figures above.

[in3rsha/sha256-animation](https://github.com/in3rsha/sha256-animation), for
watching the algorithm run.

## Licence

MIT for the code, in `LICENSE`. The generated PDFs, under `examples/` and
`worksheets/`, are dedicated to the public domain under CC0, in
`LICENSE-PDFs`; use them without attribution.

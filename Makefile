PY ?= python3
BUILD = $(PY) trace/build.py
SHEETS = $(PY) worksheets/make_worksheets.py

# The Bitcoin genesis block header, and the digest of it. A block hash is
# SHA-256 applied twice, so the two together are one block hash. Both values
# are pinned by tests/test_trace.py, which recomputes the second from the
# first and checks the pair against the published hash. The continuations
# leave spaces in the value, which is why it is quoted at the call site;
# --hex strips them.
GENESIS_HEADER = 01000000000000000000000000000000000000000000000000\
00000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51\
323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c
GENESIS_FIRST = af42031e805ff493a07341e2f74ff58149d22ab9ba19f61343e2\
c86c71c5d66d

.PHONY: all examples worksheets test smoke clean distclean

all: examples worksheets

examples:
	$(BUILD) --text abc -o examples/sha256-abc.pdf
	$(BUILD) --bip39 4e2a6bba4c6036e362f63d5aedfc821d \
	         -o examples/sha256-bip39-demo.pdf
	$(BUILD) --hex "$(GENESIS_HEADER)" \
	         --label "for the Bitcoin genesis block header, pass 1 of 2" \
	         -o examples/sha256-genesis-1.pdf
	$(BUILD) --hex "$(GENESIS_FIRST)" \
	         --label "for the Bitcoin genesis block header, pass 2 of 2" \
	         -o examples/sha256-genesis-2.pdf

worksheets:
	$(SHEETS) --rounds 0-63 -o worksheets/worksheets.pdf

test: smoke
	$(PY) tests/test_trace.py

# both builds raise on any pdflatex error, so a non-zero exit is the signal
smoke:
	@set -e; \
	d=$$(mktemp -d); \
	trap 'rm -rf "$$d"' EXIT; \
	$(BUILD) --text abc -o "$$d/trace.pdf"; \
	$(BUILD) --bip39 4e2a6bba4c6036e362f63d5aedfc821d -o "$$d/mnem.pdf"; \
	$(SHEETS) --rounds 0-1 -o "$$d/sheets.pdf"; \
	test -s "$$d/trace.pdf"; \
	test -s "$$d/mnem.pdf"; \
	test -s "$$d/sheets.pdf"

clean:
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
	find . \( -name '*.aux' -o -name '*.log' -o -name '*.out' \) -delete

# removes the committed PDFs; regenerating them needs pdflatex
distclean:
	rm -f examples/*.pdf worksheets/worksheets.pdf

"""BIP39 mnemonic construction.

For ENT bits of entropy the checksum is the leading ENT/32 bits of
SHA-256(entropy). The concatenation splits into 11-bit groups indexing the
wordlist.
"""

import hashlib
import os

VALID_ENTROPY_BITS = (128, 160, 192, 224, 256)

_WORDLIST_PATH = os.path.join(os.path.dirname(__file__), "english.txt")


def wordlist():
    with open(_WORDLIST_PATH) as fh:
        words = fh.read().split()
    if len(words) != 2048:
        raise ValueError(f"wordlist has {len(words)} entries, expected 2048")
    return words


def checksum_bits(entropy):
    """The leading len(entropy)*8/32 bits of SHA-256(entropy)."""
    ent_bits = len(entropy) * 8
    if ent_bits not in VALID_ENTROPY_BITS:
        raise ValueError(
            f"entropy is {ent_bits} bits; BIP39 allows "
            f"{', '.join(str(b) for b in VALID_ENTROPY_BITS)}"
        )
    n = ent_bits // 32
    digest = hashlib.sha256(entropy).digest()
    return "".join(format(b, "08b") for b in digest)[:n]


def mnemonic(entropy):
    """Returns (words, indices, full_bit_string, checksum_bit_string)."""
    ent_bits = "".join(format(b, "08b") for b in entropy)
    cks = checksum_bits(entropy)
    full = ent_bits + cks
    if len(full) % 11 != 0:
        raise AssertionError("bit length is not a multiple of eleven")
    indices = [int(full[i:i + 11], 2) for i in range(0, len(full), 11)]
    wl = wordlist()
    words = [wl[i] for i in indices]

    regrouped = "".join(format(i, "011b") for i in indices)
    recovered = int(regrouped[:len(ent_bits)], 2).to_bytes(len(entropy), "big")
    if recovered != entropy:
        raise AssertionError("entropy did not survive the round trip")
    if regrouped[len(ent_bits):] != cks:
        raise AssertionError("checksum did not verify")

    return words, indices, full, cks

# chainlens/merkle.py
"""
Bitcoin Merkle root computation.

Algorithm:
  1. Start with list of txids (in internal byte order).
  2. If count is odd, duplicate the last element.
  3. Hash adjacent pairs: double_sha256(left + right).
  4. Repeat until single hash remains — that is the merkle root.
"""
from __future__ import annotations
from .hash import double_sha256


def compute_merkle_root(txids: list[bytes]) -> bytes:
    """
    Compute the Merkle root from a list of txids (internal byte order).

    Args:
        txids: list of 32-byte txid bytes (internal byte order).

    Returns:
        32-byte merkle root in internal byte order.
    """
    if not txids:
        return b"\x00" * 32

    if len(txids) == 1:
        return txids[0]

    level = list(txids)

    while len(level) > 1:
        # Duplicate last element if odd count (Bitcoin standard)
        if len(level) % 2 == 1:
            level.append(level[-1])

        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            combined = level[i] + level[i + 1]
            next_level.append(double_sha256(combined))

        level = next_level

    return level[0]
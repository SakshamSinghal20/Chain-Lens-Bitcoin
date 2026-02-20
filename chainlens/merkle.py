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
import hashlib

# Cache sha256 constructor for hot-path performance
_sha256 = hashlib.sha256


def _dsha256(data: bytes) -> bytes:
    """Inline double SHA256 — avoids function-call overhead vs. importing double_sha256."""
    return _sha256(_sha256(data).digest()).digest()


def compute_merkle_root(txids: list[bytes]) -> bytes:
    """
    Compute the Merkle root from a list of txids (internal byte order).

    Args:
        txids: list of 32-byte txid bytes (internal byte order).

    Returns:
        32-byte merkle root in internal byte order.
    """
    n = len(txids)
    if n == 0:
        return b"\x00" * 32
    if n == 1:
        return txids[0]

    # Work with a mutable list; join pairs using bytes concatenation
    level = list(txids)

    while len(level) > 1:
        # Duplicate last element if odd count (Bitcoin standard)
        if len(level) & 1:
            level.append(level[-1])

        next_level = [
            _dsha256(level[i] + level[i + 1])
            for i in range(0, len(level), 2)
        ]
        level = next_level

    return level[0]
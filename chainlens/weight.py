# chainlens/weight.py
"""
BIP141 transaction weight and vbytes calculation.

Weight formula:
  weight = (non_witness_bytes * 4) + witness_bytes
  vbytes = ceil(weight / 4)
"""
from __future__ import annotations
from dataclasses import dataclass
from .tx_parser import Transaction


@dataclass
class WeightInfo:
    size_bytes: int         # total serialized size
    weight: int             # BIP141 weight units
    vbytes: int             # virtual bytes = ceil(weight/4)
    witness_bytes: int      # bytes in witness section (including marker+flag)
    non_witness_bytes: int  # bytes NOT in witness section


def compute_weight(tx: Transaction) -> WeightInfo:
    """
    Compute BIP141 weight for a transaction.
    Uses raw serialization sizes for maximum speed.
    """
    full_size = len(tx.raw_full)

    if not tx.is_segwit:
        w4 = full_size * 4
        return WeightInfo(full_size, w4, full_size, 0, full_size)

    # For segwit: witness_bytes = full_size - legacy_size
    # This avoids iterating witness items entirely!
    legacy_size = len(tx.raw_legacy)
    # raw_legacy = version(4) + inputs+outputs + locktime(4)
    # raw_full   = version(4) + marker(1) + flag(1) + inputs+outputs + witness + locktime(4)
    # So witness_bytes (including marker+flag) = full_size - legacy_size + marker+flag offset
    # Actually: raw_legacy = raw_full minus (marker+flag + witness_data)
    # So: witness_bytes = full_size - legacy_size
    # Wait — raw_legacy = version(4) + io_bytes + locktime(4)
    # raw_full = version(4) + marker(1) + flag(1) + io_bytes + witness_data + locktime(4)
    # So full_size - legacy_size = 2 (marker+flag) + len(witness_data)
    # That's exactly witness_bytes!
    witness_bytes = full_size - legacy_size

    non_witness_bytes = legacy_size
    weight = non_witness_bytes * 4 + witness_bytes
    vbytes = (weight + 3) >> 2

    return WeightInfo(full_size, weight, vbytes, witness_bytes, non_witness_bytes)


def compute_segwit_savings(w: WeightInfo) -> dict:
    """
    Compute the SegWit discount savings for display in the report.
    Only call this for SegWit transactions.
    """
    weight_if_legacy = w.size_bytes * 4
    if weight_if_legacy == 0:
        savings_pct = 0.0
    else:
        savings_pct = round((1 - w.weight / weight_if_legacy) * 100, 2)

    return {
        "witness_bytes": w.witness_bytes,
        "non_witness_bytes": w.non_witness_bytes,
        "total_bytes": w.size_bytes,
        "weight_actual": w.weight,
        "weight_if_legacy": weight_if_legacy,
        "savings_pct": savings_pct,
    }
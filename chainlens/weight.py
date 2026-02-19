# chainlens/weight.py
"""
BIP141 transaction weight and vbytes calculation.

Weight formula:
  weight = (non_witness_bytes * 4) + witness_bytes

  non_witness_bytes = everything except:
    - the segwit marker/flag bytes (2 bytes)
    - all witness data (item counts + lengths + data)

  witness_bytes = 2 (marker+flag) + sum of all witness stack serialization

  vbytes = ceil(weight / 4)
"""
from __future__ import annotations
import math
from dataclasses import dataclass
from .tx_parser import Transaction
from .varint import encode_varint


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

    For legacy transactions, weight = size * 4.
    For segwit transactions, witness data is discounted to 1 wu/byte.
    """
    # Full serialized size
    full_size = len(tx.raw_full)

    if not tx.is_segwit:
        return WeightInfo(
            size_bytes=full_size,
            weight=full_size * 4,
            vbytes=full_size,
            witness_bytes=0,
            non_witness_bytes=full_size,
        )

    # Witness bytes = 2 (marker+flag) + all witness stack serializations
    witness_bytes = 2  # marker (0x00) + flag (0x01)
    for inp in tx.inputs:
        # varint: number of witness items
        witness_bytes += len(encode_varint(len(inp.witness)))
        for item in inp.witness:
            # varint: item length + item data
            witness_bytes += len(encode_varint(len(item))) + len(item)

    non_witness_bytes = full_size - witness_bytes
    weight = non_witness_bytes * 4 + witness_bytes * 1
    vbytes = math.ceil(weight / 4)

    return WeightInfo(
        size_bytes=full_size,
        weight=weight,
        vbytes=vbytes,
        witness_bytes=witness_bytes,
        non_witness_bytes=non_witness_bytes,
    )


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
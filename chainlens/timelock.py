# chainlens/timelock.py
"""
Timelock and RBF detection:
  - Absolute locktime type (none / block_height / unix_timestamp)
  - Per-input BIP68 relative timelocks
  - BIP125 RBF signaling detection
"""
from __future__ import annotations
from .tx_parser import Transaction, TxInput


# ── Constants ──────────────────────────────────────────────────────────────────

# BIP68 sequence masks
_SEQUENCE_LOCKTIME_DISABLE_FLAG = 1 << 31   # bit 31: disables relative timelock
_SEQUENCE_LOCKTIME_TYPE_FLAG    = 1 << 22   # bit 22: 0=blocks, 1=time (512s units)
_SEQUENCE_LOCKTIME_MASK         = 0x0000FFFF

# BIP125: any input with sequence < 0xFFFFFFFE signals RBF
_RBF_THRESHOLD = 0xFFFFFFFE

# Locktime boundary: values >= 500_000_000 are Unix timestamps (seconds since epoch)
_LOCKTIME_THRESHOLD = 500_000_000


# ── Absolute locktime ─────────────────────────────────────────────────────────

def analyze_absolute_locktime(tx: Transaction) -> dict:
    """
    Return:
      {"locktime_type": "none",           "locktime_value": 0}
      {"locktime_type": "block_height",   "locktime_value": N}
      {"locktime_type": "unix_timestamp", "locktime_value": N}
    """
    lt = tx.locktime
    if lt == 0:
        return {"locktime_type": "none", "locktime_value": lt}
    elif lt < _LOCKTIME_THRESHOLD:
        return {"locktime_type": "block_height", "locktime_value": lt}
    else:
        return {"locktime_type": "unix_timestamp", "locktime_value": lt}


# ── Per-input relative timelocks (BIP68) ──────────────────────────────────────

def analyze_relative_timelocks(tx: Transaction) -> list[dict]:
    """
    Return one relative_timelock dict per input:
      {"enabled": false}                                if bit 31 is set
      {"enabled": true, "type": "blocks", "value": N}  if bit 22 == 0
      {"enabled": true, "type": "time",   "value": N}  if bit 22 == 1
                                                        (value = raw_units * 512)
    Note: relative timelocks only apply in tx version >= 2.
    """
    results: list[dict] = []
    for inp in tx.inputs:
        seq = inp.sequence

        # BIP68 doesn't apply to version 1 transactions, or if disable bit is set
        if tx.version < 2 or (seq & _SEQUENCE_LOCKTIME_DISABLE_FLAG):
            results.append({"enabled": False})
            continue

        raw_value = seq & _SEQUENCE_LOCKTIME_MASK

        if seq & _SEQUENCE_LOCKTIME_TYPE_FLAG:
            # Time-based: value * 512 seconds
            results.append({
                "enabled": True,
                "type": "time",
                "value": raw_value * 512,
            })
        else:
            # Block-based
            results.append({
                "enabled": True,
                "type": "blocks",
                "value": raw_value,
            })

    return results


# ── RBF (BIP125) ──────────────────────────────────────────────────────────────

def detect_rbf(tx: Transaction) -> bool:
    """
    Return True if any input has sequence < 0xFFFFFFFE (signals RBF).
    This is the BIP125 opt-in replace-by-fee signaling check.
    """
    return any(inp.sequence < _RBF_THRESHOLD for inp in tx.inputs)
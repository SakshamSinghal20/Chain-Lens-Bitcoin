# chainlens/tx_parser.py
"""
Bitcoin raw transaction parser.

Supports both legacy and SegWit (BIP141) transaction formats.
Returns a Transaction dataclass with all fields needed for analysis.
"""
from __future__ import annotations
import struct
from dataclasses import dataclass, field
from .errors import ChainLensError
from .utils import hex_to_bytes, ByteReader
from .hash import double_sha256


# ── Data models ───────────────────────────────────────────────────────────────

@dataclass
class TxInput:
    txid: bytes           # 32 bytes, internal byte order
    vout: int             # output index (uint32)
    script_sig: bytes     # unlocking script bytes
    sequence: int         # uint32
    witness: list[bytes]  # witness stack items (empty list for legacy)


@dataclass
class TxOutput:
    value: int            # satoshis (int64)
    script_pubkey: bytes  # locking script bytes


@dataclass
class Transaction:
    version: int
    inputs: list[TxInput]
    outputs: list[TxOutput]
    locktime: int
    is_segwit: bool

    # Raw bytes sections needed for exact txid / wtxid calculation
    raw_legacy: bytes   # non-witness serialization (for txid)
    raw_full: bytes     # full serialization including witness (for wtxid)

    # Cached hashes
    _txid_cache: bytes = field(default=None, repr=False, compare=False)
    _wtxid_cache: bytes = field(default=None, repr=False, compare=False)

    @property
    def txid(self) -> bytes:
        """txid = double_sha256 of the legacy (non-witness) serialization."""
        if self._txid_cache is None:
            self._txid_cache = double_sha256(self.raw_legacy)
        return self._txid_cache

    @property
    def wtxid(self) -> bytes:
        """
        wtxid = double_sha256 of the full serialization.
        For non-segwit transactions, wtxid == txid.
        """
        if self._wtxid_cache is None:
            self._wtxid_cache = double_sha256(self.raw_full)
        return self._wtxid_cache


# ── Parser ────────────────────────────────────────────────────────────────────

def parse_transaction_hex(raw_hex: str) -> Transaction:
    """Parse a hex-encoded raw transaction into a Transaction object."""
    try:
        raw_bytes = hex_to_bytes(raw_hex)
    except ChainLensError:
        raise ChainLensError("INVALID_HEX", "raw_tx is not valid hexadecimal")
    return parse_transaction_bytes(raw_bytes)


def parse_transaction_bytes(raw_bytes: bytes) -> Transaction:
    """Parse raw bytes into a Transaction object."""
    if len(raw_bytes) < 10:
        raise ChainLensError("INVALID_TX", "Transaction too short to be valid")

    r = ByteReader(raw_bytes, "transaction")

    # ── Version ───────────────────────────────────────────────────────────────
    version = r.read_i32_le()

    # ── Detect SegWit marker (BIP141) ─────────────────────────────────────────
    # Non-segwit: [version][varint input count]...
    # Segwit:     [version][0x00][0x01][varint input count]...
    marker = r.peek(1)[0]
    is_segwit = False
    marker_flag_pos = r.pos  # Position after version
    if marker == 0x00:
        # Consume marker + flag
        flag_bytes = r.read(2)
        if flag_bytes[1] != 0x01:
            raise ChainLensError(
                "INVALID_TX",
                f"SegWit marker found (0x00) but flag byte is 0x{flag_bytes[1]:02x}, expected 0x01",
            )
        is_segwit = True

    # Record position of inputs start (for legacy serialization extraction)
    inputs_start = r.pos

    # ── Inputs ────────────────────────────────────────────────────────────────
    input_count = r.read_varint()
    if input_count == 0 and not is_segwit:
        raise ChainLensError("INVALID_TX", "Transaction has 0 inputs (no segwit marker)")

    inputs: list[TxInput] = []
    for _ in range(input_count):
        txid = r.read(32)           # little-endian (internal) byte order
        vout = r.read_u32_le()
        script_sig = r.read_bytes_with_varint_prefix()
        sequence = r.read_u32_le()
        inputs.append(TxInput(txid=txid, vout=vout, script_sig=script_sig,
                               sequence=sequence, witness=[]))

    # ── Outputs ───────────────────────────────────────────────────────────────
    output_count = r.read_varint()
    outputs: list[TxOutput] = []
    for _ in range(output_count):
        value = r.read_i64_le()
        script_pubkey = r.read_bytes_with_varint_prefix()
        outputs.append(TxOutput(value=value, script_pubkey=script_pubkey))

    # Record position after outputs (before witness data)
    after_outputs_pos = r.pos

    # ── Witness data ──────────────────────────────────────────────────────────
    if is_segwit:
        for inp in inputs:
            item_count = r.read_varint()
            for _ in range(item_count):
                item = r.read_bytes_with_varint_prefix()
                inp.witness.append(item)

    # ── Locktime ─────────────────────────────────────────────────────────────
    locktime = r.read_u32_le()

    if not r.is_exhausted():
        # Trailing bytes are not fatal; some tools append extra data
        pass

    # ── Build raw_legacy (for txid) ───────────────────────────────────────────
    if is_segwit:
        # Optimized: extract legacy bytes by slicing, avoiding re-serialization
        # Legacy format: [version 4 bytes] + [inputs + outputs] + [locktime 4 bytes]
        # The inputs+outputs portion is the same bytes in both serializations,
        # just without the marker/flag and witness data.
        version_bytes = raw_bytes[:4]
        inputs_outputs_bytes = raw_bytes[inputs_start:after_outputs_pos]
        locktime_bytes = raw_bytes[-4:]  # Last 4 bytes
        raw_legacy = version_bytes + inputs_outputs_bytes + locktime_bytes
    else:
        # For non-segwit, the raw bytes ARE the legacy serialization
        raw_legacy = raw_bytes
    raw_full = raw_bytes  # caller-supplied bytes are the wtxid source

    return Transaction(
        version=version,
        inputs=inputs,
        outputs=outputs,
        locktime=locktime,
        is_segwit=is_segwit,
        raw_legacy=raw_legacy,
        raw_full=raw_full,
    )
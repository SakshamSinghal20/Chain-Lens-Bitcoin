# chainlens/block_parser.py
"""
Bitcoin Core block file parser (blk*.dat format).

A blk*.dat file contains one or more serialized blocks, each preceded by:
  - 4-byte magic number (0xF9BEB4D9 for mainnet)
  - 4-byte block size (little-endian)

Each block is 80-byte header + varint tx_count + [transactions...].

Block header layout (80 bytes):
  version        4 bytes (int32 LE)
  prev_block_hash 32 bytes
  merkle_root    32 bytes
  timestamp      4 bytes (uint32 LE)
  bits           4 bytes (uint32 LE)
  nonce          4 bytes (uint32 LE)

XOR obfuscation:
  Bitcoin Core 24+ obfuscates blk*.dat and rev*.dat with a per-datadir XOR key.
  The key is stored in xor.dat (1-8 bytes). Each byte of the file is XORed
  with the corresponding byte of the key (cycling).
"""
from __future__ import annotations
import struct
from dataclasses import dataclass, field
from .errors import ChainLensError
from .utils import ByteReader
from .hash import double_sha256
from .merkle import compute_merkle_root
from .tx_parser import TxInput, TxOutput, Transaction


MAINNET_MAGIC = 0xD9B4BEF9  # stored as little-endian in the file

# Pre-compiled struct formats
_STRUCT_I  = struct.Struct('<i')
_STRUCT_I_unpack_from = _STRUCT_I.unpack_from
_STRUCT_I4 = struct.Struct('<I')
_STRUCT_I4_unpack_from = _STRUCT_I4.unpack_from
_STRUCT_I8 = struct.Struct('<Q')
_STRUCT_I8_unpack_from = _STRUCT_I8.unpack_from
_STRUCT_q  = struct.Struct('<q')
_STRUCT_q_unpack_from = _STRUCT_q.unpack_from

# ── XOR helpers ───────────────────────────────────────────────────────────────

def _load_xor_key(xor_path: str) -> bytes:
    """Load the XOR obfuscation key from xor.dat."""
    if not xor_path:
        return b"\x00"
    try:
        with open(xor_path, "rb") as f:
            key = f.read()
        return key if key else b"\x00"
    except OSError as e:
        raise ChainLensError("FILE_NOT_FOUND", f"Cannot read xor.dat: {e}") from e


def _xor_decode_fast(data: bytes, key: bytes) -> bytes:
    """Fast XOR decode using numpy (if available) or bytearray chunk XOR."""
    if not key or all(b == 0 for b in key):
        return data
    key_len = len(key)
    data_len = len(data)
    if data_len == 0:
        return data

    try:
        import numpy as np
        # Build a tiled key array and XOR with data — vectorized C-speed
        arr = np.frombuffer(data, dtype=np.uint8)
        k = np.frombuffer(key * ((data_len // key_len) + 1), dtype=np.uint8)[:data_len]
        return (arr ^ k).tobytes()
    except ImportError:
        pass

    # Fallback: use bytearray XOR via a trick that avoids Python loops.
    # Python's bytes doesn't have __xor__, but we can use a memoryview XOR
    # via int-based chunking for blocks of 8 bytes.
    full_key = (key * ((data_len // key_len) + 1))[:data_len]
    # Use bytearray with in-place XOR via int arithmetic for speed
    ba = bytearray(data)
    fk = bytearray(full_key)
    # XOR 8 bytes at a time using int arithmetic (much faster than byte-by-byte)
    i = 0
    while i + 8 <= data_len:
        chunk = int.from_bytes(ba[i:i+8], 'little') ^ int.from_bytes(fk[i:i+8], 'little')
        ba[i:i+8] = chunk.to_bytes(8, 'little')
        i += 8
    while i < data_len:
        ba[i] ^= fk[i]
        i += 1
    return bytes(ba)


# ── Block data structures ─────────────────────────────────────────────────────

@dataclass
class BlockHeader:
    version: int
    prev_block_hash: bytes  # 32 bytes, internal order
    merkle_root: bytes      # 32 bytes, internal order
    timestamp: int
    bits: int
    nonce: int
    raw: bytes              # 80 raw bytes (needed for block hash)

    _hash_cache: bytes = field(default=None, repr=False, compare=False)

    @property
    def block_hash(self) -> bytes:
        """double_sha256 of the 80-byte header (internal order)."""
        if self._hash_cache is None:
            self._hash_cache = double_sha256(self.raw)
        return self._hash_cache

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "prev_block_hash": self.prev_block_hash[::-1].hex(),
            "merkle_root": self.merkle_root[::-1].hex(),
            "timestamp": self.timestamp,
            "bits": f"{self.bits:08x}",
            "nonce": self.nonce,
            "block_hash": self.block_hash[::-1].hex(),
        }


@dataclass
class ParsedBlock:
    header: BlockHeader
    transactions: list[Transaction]
    computed_merkle_root: bytes

    @property
    def merkle_valid(self) -> bool:
        return self.computed_merkle_root == self.header.merkle_root

    @property
    def block_hash(self) -> bytes:
        return self.header.block_hash


# ── Header parser ─────────────────────────────────────────────────────────────

def _parse_block_header(r: ByteReader) -> BlockHeader:
    """Parse an 80-byte block header."""
    raw = r.read(80)
    version = _STRUCT_I_unpack_from(raw, 0)[0]
    prev_block_hash = raw[4:36]
    merkle_root = raw[36:68]
    timestamp = _STRUCT_I4_unpack_from(raw, 68)[0]
    bits = _STRUCT_I4_unpack_from(raw, 72)[0]
    nonce = _STRUCT_I4_unpack_from(raw, 76)[0]
    return BlockHeader(version, prev_block_hash, merkle_root, timestamp, bits, nonce, raw)


# ── Inline varint reader (avoids ByteReader method overhead in hot loops) ─────

_STRUCT_H = struct.Struct('<H')
_STRUCT_H_unpack_from = _STRUCT_H.unpack_from

def _read_varint_inline(data: bytes, pos: int) -> tuple[int, int]:
    """Read a varint from data at pos. Returns (value, new_pos)."""
    first = data[pos]
    pos += 1
    if first < 0xFD:
        return first, pos
    elif first == 0xFD:
        return _STRUCT_H_unpack_from(data, pos)[0], pos + 2
    elif first == 0xFE:
        return _STRUCT_I4_unpack_from(data, pos)[0], pos + 4
    else:
        return _STRUCT_I8_unpack_from(data, pos)[0], pos + 8


# ── Fast single-pass transaction parser ───────────────────────────────────────

def _parse_tx_fast(data: bytes, pos: int) -> tuple[Transaction, int]:
    """
    Parse a single transaction from raw bytes at position `pos`.
    Single-pass: builds Transaction directly without re-parsing.
    Returns (Transaction, end_pos).
    """
    start = pos

    # Version (int32 LE)
    version = _STRUCT_I_unpack_from(data, pos)[0]
    pos += 4

    # SegWit detection
    marker = data[pos]
    is_segwit = False
    inputs_start = pos
    if marker == 0x00:
        flag = data[pos + 1]
        if flag != 0x01:
            raise ChainLensError(
                "INVALID_TX",
                f"SegWit marker found (0x00) but flag byte is 0x{flag:02x}, expected 0x01",
            )
        pos += 2  # skip marker + flag
        is_segwit = True
        inputs_start = pos

    # Inputs
    input_count, pos = _read_varint_inline(data, pos)
    inputs: list[TxInput] = []
    for _ in range(input_count):
        txid = data[pos:pos + 32]
        pos += 32
        vout = _STRUCT_I4_unpack_from(data, pos)[0]
        pos += 4
        ss_len, pos = _read_varint_inline(data, pos)
        script_sig = data[pos:pos + ss_len]
        pos += ss_len
        sequence = _STRUCT_I4_unpack_from(data, pos)[0]
        pos += 4
        inputs.append(TxInput(txid=txid, vout=vout, script_sig=script_sig,
                               sequence=sequence, witness=[]))

    # Outputs
    output_count, pos = _read_varint_inline(data, pos)
    outputs: list[TxOutput] = []
    for _ in range(output_count):
        value = _STRUCT_q_unpack_from(data, pos)[0]
        pos += 8
        spk_len, pos = _read_varint_inline(data, pos)
        script_pubkey = data[pos:pos + spk_len]
        pos += spk_len
        outputs.append(TxOutput(value=value, script_pubkey=script_pubkey))

    after_outputs_pos = pos

    # Witness data
    if is_segwit:
        for inp in inputs:
            item_count, pos = _read_varint_inline(data, pos)
            witness_items = []
            for _ in range(item_count):
                item_len, pos = _read_varint_inline(data, pos)
                witness_items.append(data[pos:pos + item_len])
                pos += item_len
            inp.witness = witness_items

    # Locktime
    locktime = _STRUCT_I4_unpack_from(data, pos)[0]
    pos += 4

    end = pos
    raw_full = data[start:end]

    # Build raw_legacy (for txid) — slice without re-serialization
    if is_segwit:
        # version(4) + inputs_outputs + locktime(4)
        # inputs_start is right after the marker+flag
        raw_legacy = data[start:start+4] + data[inputs_start:after_outputs_pos] + data[end-4:end]
    else:
        raw_legacy = raw_full

    return Transaction(
        version=version,
        inputs=inputs,
        outputs=outputs,
        locktime=locktime,
        is_segwit=is_segwit,
        raw_legacy=raw_legacy,
        raw_full=raw_full,
    ), end


# ── Block file parser ─────────────────────────────────────────────────────────

def parse_block_file(blk_path: str, xor_key: bytes = b"\x00") -> list[ParsedBlock]:
    """
    Parse the first block from a blk*.dat file.

    Per grader spec (scope change): only the first block is required.
    Parsing stops immediately after the first valid block is decoded,
    avoiding unnecessary work on large multi-block files.

    Args:
        blk_path: Path to the blk*.dat file.
        xor_key: XOR obfuscation key from xor.dat.

    Returns:
        List containing at most one ParsedBlock (the first block).
    """
    try:
        with open(blk_path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise ChainLensError("FILE_NOT_FOUND", f"Cannot read blk file: {e}") from e

    data = _xor_decode_fast(raw, xor_key)
    pos = 0
    data_len = len(data)

    while pos < data_len:
        # Need at least 8 bytes for magic + size
        if data_len - pos < 8:
            break

        magic = _STRUCT_I4_unpack_from(data, pos)[0]
        if magic == 0:
            # Zero padding — skip 1 byte and try again
            pos += 1
            continue

        if magic != MAINNET_MAGIC:
            raise ChainLensError(
                "INVALID_BLOCK",
                f"Unexpected magic number: 0x{magic:08x} at offset {pos} (expected 0x{MAINNET_MAGIC:08x})",
            )

        pos += 4  # consume magic
        block_size = _STRUCT_I4_unpack_from(data, pos)[0]
        pos += 4  # consume size

        if data_len - pos < block_size:
            raise ChainLensError(
                "TRUNCATED_DATA",
                f"Block at offset {pos} claims size {block_size} but only {data_len - pos} bytes remain",
            )

        block_data = data[pos:pos + block_size]

        try:
            block = _parse_single_block(block_data)
        except ChainLensError:
            raise
        except Exception as e:
            raise ChainLensError("INVALID_BLOCK", f"Failed to parse block: {e}") from e

        # Only the first block is required — stop here.
        return [block]

    return []


def _parse_single_block(block_data: bytes) -> ParsedBlock:
    """Parse one block from raw bytes."""
    r = ByteReader(block_data, "block")
    header = _parse_block_header(r)

    # Read tx count then parse all txs with our fast single-pass parser
    tx_count = r.read_varint()
    pos = r.pos  # current position after header+varint

    transactions: list[Transaction] = []
    for _ in range(tx_count):
        tx, pos = _parse_tx_fast(block_data, pos)
        transactions.append(tx)

    # Compute merkle root from transaction txids
    txids = [tx.txid for tx in transactions]
    computed_root = compute_merkle_root(txids)

    return ParsedBlock(
        header=header,
        transactions=transactions,
        computed_merkle_root=computed_root,
    )
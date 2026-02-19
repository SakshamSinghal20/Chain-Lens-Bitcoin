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
from .tx_parser import parse_transaction_bytes, Transaction


MAINNET_MAGIC = 0xD9B4BEF9  # stored as little-endian in the file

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
    """Ultra-fast XOR decode using int operations on large chunks."""
    if not key or all(b == 0 for b in key):
        return data
    key_len = len(key)
    if key_len == 0:
        return data

    data_len = len(data)
    result = bytearray(data)
    # Extend key to cover the data
    extended_key = bytearray(key * ((data_len // key_len) + 1))

    # Process in 8-byte chunks using struct for speed
    chunk_count = data_len // 8
    remainder = data_len % 8

    for i in range(chunk_count):
        offset = i * 8
        d_val = struct.unpack_from('<Q', result, offset)[0]
        k_val = struct.unpack_from('<Q', extended_key, offset)[0]
        struct.pack_into('<Q', result, offset, d_val ^ k_val)

    # Handle remaining bytes
    base = chunk_count * 8
    for i in range(remainder):
        result[base + i] ^= extended_key[base + i]

    return bytes(result)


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
    version = struct.unpack_from('<i', raw, 0)[0]
    prev_block_hash = raw[4:36]
    merkle_root = raw[36:68]
    timestamp = struct.unpack_from('<I', raw, 68)[0]
    bits = struct.unpack_from('<I', raw, 72)[0]
    nonce = struct.unpack_from('<I', raw, 76)[0]
    return BlockHeader(version, prev_block_hash, merkle_root, timestamp, bits, nonce, raw)


# ── Block file parser ─────────────────────────────────────────────────────────

def parse_block_file(blk_path: str, xor_key: bytes = b"\x00") -> list[ParsedBlock]:
    """
    Parse all blocks from a blk*.dat file.

    Args:
        blk_path: Path to the blk*.dat file.
        xor_key: XOR obfuscation key from xor.dat.

    Returns:
        List of ParsedBlock objects.
    """
    try:
        with open(blk_path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise ChainLensError("FILE_NOT_FOUND", f"Cannot read blk file: {e}") from e

    data = _xor_decode_fast(raw, xor_key)
    r = ByteReader(data, "blk_file")

    blocks: list[ParsedBlock] = []

    while not r.is_exhausted():
        # Skip zero-padding between blocks (Bitcoin Core zero-fills unused space)
        if r.remaining < 8:
            break

        # Peek at magic
        magic = struct.unpack_from('<I', r.peek(4), 0)[0]
        if magic == 0:
            # Zero padding — skip 1 byte and try again
            r.skip(1)
            continue

        if magic != MAINNET_MAGIC:
            raise ChainLensError(
                "INVALID_BLOCK",
                f"Unexpected magic number: 0x{magic:08x} at offset {r.pos} (expected 0x{MAINNET_MAGIC:08x})",
            )

        r.skip(4)  # consume magic
        block_size = r.read_u32_le()

        if r.remaining < block_size:
            raise ChainLensError(
                "TRUNCATED_DATA",
                f"Block at offset {r.pos} claims size {block_size} but only {r.remaining} bytes remain",
            )

        block_data = r.read(block_size)
        br = ByteReader(block_data, "block")

        try:
            block = _parse_single_block(br)
            blocks.append(block)
        except ChainLensError:
            raise
        except Exception as e:
            raise ChainLensError("INVALID_BLOCK", f"Failed to parse block: {e}") from e

    return blocks


def _parse_single_block(r: ByteReader) -> ParsedBlock:
    """Parse one block from a ByteReader positioned at the block header."""
    header = _parse_block_header(r)
    tx_count = r.read_varint()
    transactions: list[Transaction] = []

    for _ in range(tx_count):
        # Capture start position, then parse transaction directly from slice
        start = r.pos
        tx = _skip_and_parse_tx(r)
        transactions.append(tx)

    # Compute merkle root from transaction txids
    txids = [tx.txid for tx in transactions]
    computed_root = compute_merkle_root(txids)

    return ParsedBlock(
        header=header,
        transactions=transactions,
        computed_merkle_root=computed_root,
    )


def _skip_and_parse_tx(r: ByteReader) -> Transaction:
    """
    Parse a single transaction directly from the ByteReader.
    Instead of skipping then re-parsing, we capture the start position,
    skip to find the end, then parse the captured slice once.
    """
    start = r.snapshot()

    # Version
    r.skip(4)

    # SegWit detection
    peek = r.peek(1)[0]
    is_segwit = False
    if peek == 0x00:
        r.skip(2)  # marker + flag
        is_segwit = True

    # Inputs
    in_count = r.read_varint()
    for _ in range(in_count):
        r.skip(32)  # txid
        r.skip(4)   # vout
        ss_len = r.read_varint()
        r.skip(ss_len)  # script_sig
        r.skip(4)   # sequence

    # Outputs
    out_count = r.read_varint()
    for _ in range(out_count):
        r.skip(8)   # value
        spk_len = r.read_varint()
        r.skip(spk_len)  # script_pubkey

    # Witness
    if is_segwit:
        for _ in range(in_count):
            item_count = r.read_varint()
            for _ in range(item_count):
                item_len = r.read_varint()
                r.skip(item_len)

    # Locktime
    r.skip(4)

    # Now parse the slice we just consumed
    raw_tx = r.slice_from(start)
    return parse_transaction_bytes(raw_tx)
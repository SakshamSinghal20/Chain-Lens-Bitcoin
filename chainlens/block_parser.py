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
  The key is stored in xor.dat (1–8 bytes). Each byte of the file is XORed
  with the corresponding byte of the key (cycling).
"""
from __future__ import annotations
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


def _xor_decode(data: bytes, key: bytes) -> bytes:
    """XOR each byte of data against the cycling key."""
    if all(b == 0 for b in key):
        return data  # no-op for all-zero key
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))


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

    @property
    def block_hash(self) -> bytes:
        """double_sha256 of the 80-byte header (internal order)."""
        return double_sha256(self.raw)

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
    start = r.pos
    raw = r.read(80)
    hr = ByteReader(raw, "block_header")
    version          = hr.read_i32_le()
    prev_block_hash  = hr.read(32)
    merkle_root      = hr.read(32)
    timestamp        = hr.read_u32_le()
    bits             = hr.read_u32_le()
    nonce            = hr.read_u32_le()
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

    data = _xor_decode(raw, xor_key)
    r = ByteReader(data, "blk_file")

    blocks: list[ParsedBlock] = []

    while not r.is_exhausted():
        # Skip zero-padding between blocks (Bitcoin Core zero-fills unused space)
        if r.remaining < 8:
            break

        # Peek at magic
        magic_bytes = r.peek(4)
        magic = int.from_bytes(magic_bytes, "little")
        if magic == 0:
            # Zero padding — skip 1 byte and try again
            r.read(1)
            continue

        if magic != MAINNET_MAGIC:
            raise ChainLensError(
                "INVALID_BLOCK",
                f"Unexpected magic number: 0x{magic:08x} at offset {r.pos} (expected 0x{MAINNET_MAGIC:08x})",
            )

        r.read(4)  # consume magic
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
        # We need to know how many bytes each tx occupies.
        # Parse it by consuming bytes from the reader.
        tx_start = r.pos
        tx = _parse_tx_from_reader(r)
        transactions.append(tx)

    # Compute merkle root from transaction txids
    txids = [tx.txid for tx in transactions]
    computed_root = compute_merkle_root(txids)

    return ParsedBlock(
        header=header,
        transactions=transactions,
        computed_merkle_root=computed_root,
    )


def _parse_tx_from_reader(r: ByteReader) -> Transaction:
    """
    Parse a single transaction from the ByteReader in-place.
    We manually consume the bytes rather than slicing upfront because
    we don't know the tx length ahead of time.
    """
    start = r.snapshot()

    # Version
    r.read(4)

    # SegWit detection
    peek = r.peek(1)[0]
    is_segwit = False
    if peek == 0x00:
        r.read(2)  # marker + flag
        is_segwit = True

    # Inputs
    in_count = r.read_varint()
    for _ in range(in_count):
        r.read(32)  # txid
        r.read(4)   # vout
        ss_len = r.read_varint()
        r.read(ss_len)  # script_sig
        r.read(4)   # sequence

    # Outputs
    out_count = r.read_varint()
    for _ in range(out_count):
        r.read(8)   # value
        spk_len = r.read_varint()
        r.read(spk_len)  # script_pubkey

    # Witness
    if is_segwit:
        for _ in range(in_count):
            item_count = r.read_varint()
            for _ in range(item_count):
                item_len = r.read_varint()
                r.read(item_len)

    # Locktime
    r.read(4)

    # Now parse the slice we just consumed
    raw_tx = r.slice_from(start)
    return parse_transaction_bytes(raw_tx)
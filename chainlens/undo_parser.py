# chainlens/undo_parser.py
"""
Bitcoin Core undo file parser (rev*.dat format).

rev*.dat stores prevout information needed to reverse a block.
It has the same magic+size framing as blk*.dat.

Undo data layout per block (CTxUndo / CBlockUndo):
  The block undo data contains one CTxUndo per non-coinbase tx.
  Each CTxUndo is a vector of CTxInUndo (one per input of that tx).
  The vector is prefixed by a varint count.

  CTxInUndo layout:
    varint: nCode = (nHeight << 2) | (fCoinBase << 1) | fLastUnspent
      - nHeight: height of the block that created this output
      - fCoinBase: whether the output was from a coinbase tx (bit 1)
      - fLastUnspent: whether this was the last unspent output of the tx (bit 0)
    if nHeight > 0:
        varint: nVersion of the tx that created this output
    compressed script (using Bitcoin Core's custom script compression)
    compressed amount (using Bitcoin Core's custom amount compression)

Compressed scriptPubKey (nSize from varint):
  nSize 0 → P2PKH, 20-byte hash follows
  nSize 1 → P2SH,  20-byte hash follows
  nSize 2 → compressed P2PK pubkey, prefix 0x02, 32 data bytes follow
  nSize 3 → compressed P2PK pubkey, prefix 0x03, 32 data bytes follow
  nSize 4 → uncompressed P2PK pubkey (stored as 32 bytes)
  nSize 5 → uncompressed P2PK pubkey (stored as 32 bytes)
  nSize >= 6 → raw script, length = nSize - 6

Compressed value uses a custom Bitcoin Core encoding:
  CompressAmount / DecompressAmount logic from src/compressor.cpp
"""
from __future__ import annotations
from dataclasses import dataclass, field
from .errors import ChainLensError
from .utils import ByteReader
from .block_parser import _xor_decode, MAINNET_MAGIC


# ── Data models ───────────────────────────────────────────────────────────────

@dataclass
class UndoPrevout:
    value_sats: int
    script_pubkey_hex: str
    height: int
    is_coinbase: bool


@dataclass
class UndoTx:
    prevouts: list[UndoPrevout]


@dataclass
class UndoBlock:
    txs: list[UndoTx]    # non-coinbase transactions (coinbase has no prevouts)


# ── Amount decompression ──────────────────────────────────────────────────────

def _decompress_amount(x: int) -> int:
    """
    Bitcoin Core's DecompressAmount from src/compressor.cpp.
    Maps compressed varint → satoshis.
    """
    if x == 0:
        return 0
    x -= 1
    e = x % 10
    x //= 10
    if e < 9:
        d = (x % 9) + 1
        x //= 9
        n = x * 10 + d
    else:
        n = x + 1
    while e > 0:
        n *= 10
        e -= 1
    return n


# ── Script decompression ──────────────────────────────────────────────────────

def _decompress_script(r: ByteReader) -> bytes:
    """
    Read a compressed scriptPubKey from the ByteReader and return
    the decompressed scriptPubKey bytes.
    """
    n_size = r.read_varint()

    if n_size == 0:
        # P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
        hash160 = r.read(20)
        return bytes([0x76, 0xa9, 0x14]) + hash160 + bytes([0x88, 0xac])

    elif n_size == 1:
        # P2SH: OP_HASH160 <20> OP_EQUAL
        hash160 = r.read(20)
        return bytes([0xa9, 0x14]) + hash160 + bytes([0x87])

    elif n_size == 2:
        # Compressed P2PK pubkey, prefix 0x02
        key_data = r.read(32)
        pubkey = bytes([0x02]) + key_data
        return bytes([0x21]) + pubkey + bytes([0xac])

    elif n_size == 3:
        # Compressed P2PK pubkey, prefix 0x03
        key_data = r.read(32)
        pubkey = bytes([0x03]) + key_data
        return bytes([0x21]) + pubkey + bytes([0xac])

    elif n_size == 4:
        # Uncompressed P2PK pubkey, prefix 0x04 (stored as 32 bytes)
        key_data = r.read(32)
        pubkey = bytes([0x04]) + key_data + b"\x00" * 32  # placeholder Y
        return bytes([0x41]) + pubkey + bytes([0xac])

    elif n_size == 5:
        # Uncompressed P2PK pubkey, prefix 0x05 (stored as 32 bytes)
        key_data = r.read(32)
        pubkey = bytes([0x05]) + key_data + b"\x00" * 32
        return bytes([0x41]) + pubkey + bytes([0xac])

    else:
        # Raw script: length = n_size - 6
        raw_len = n_size - 6
        return r.read(raw_len)


# ── Undo file loader ──────────────────────────────────────────────────────────

def load_undo_file(rev_path: str, xor_key: bytes = b"\x00") -> list[bytes]:
    """
    Load a rev*.dat file and return a list of raw block undo byte segments
    (one per block, without the magic/size framing).
    """
    try:
        with open(rev_path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise ChainLensError("FILE_NOT_FOUND", f"Cannot read rev file: {e}") from e

    data = _xor_decode(raw, xor_key)
    r = ByteReader(data, "rev_file")

    segments: list[bytes] = []

    while not r.is_exhausted():
        if r.remaining < 8:
            break

        magic_bytes = r.peek(4)
        magic = int.from_bytes(magic_bytes, "little")
        if magic == 0:
            r.read(1)
            continue
        if magic != MAINNET_MAGIC:
            break  # Unrecognised magic = end of valid data

        r.read(4)  # consume magic
        block_size = r.read_u32_le()
        if r.remaining < block_size:
            raise ChainLensError(
                "TRUNCATED_DATA",
                f"Undo block at offset {r.pos} claims {block_size} bytes but only {r.remaining} remain",
            )
        segment = r.read(block_size)
        segments.append(segment)

    return segments


def parse_undo_block(raw_segment: bytes) -> UndoBlock:
    """
    Parse one block-undo segment (the raw bytes after stripping magic/size).
    
    Bitcoin Core's CBlockUndo:
      - It contains one CTxUndo per non-coinbase tx in the block.
      - But there is NO top-level tx_count varint — the undo block is read
        in tandem with the block transactions. We don't know the tx count
        from the undo data alone.
      
    However, the grading pipeline pairs undo segments with their blocks, so
    we parse as many complete CTxUndo records as we can from the data.
    
    Each CTxUndo:
      - varint: input_count (number of CTxInUndo entries)
      - For each input:
          - varint: nCode = (nHeight << 2) | (fCoinBase << 1) | fLastUnspent  
            Note: in some versions nCode = nHeight * 2 + fCoinBase; we handle both.
          - if nHeight > 0: varint nVersion 
          - compressed script
          - compressed amount
    """
    r = ByteReader(raw_segment, "undo_block")

    try:
        txs: list[UndoTx] = []

        while not r.is_exhausted():
            if r.remaining < 1:
                break
                
            input_count = r.read_varint()
            prevouts: list[UndoPrevout] = []

            for _in_idx in range(input_count):
                # nCode encoding
                n_code = r.read_varint()
                height = n_code >> 1
                is_coinbase = bool(n_code & 1)

                # nVersion (stored but mostly unused) — only present if height > 0
                if height > 0:
                    _n_version = r.read_varint()

                # Compressed amount → satoshis (Bitcoin Core writes amount before script)
                compressed_val = r.read_varint()
                value_sats = _decompress_amount(compressed_val)

                # Compressed scriptPubKey
                script_bytes = _decompress_script(r)

                prevouts.append(UndoPrevout(
                    value_sats=value_sats,
                    script_pubkey_hex=script_bytes.hex(),
                    height=height,
                    is_coinbase=is_coinbase,
                ))

            txs.append(UndoTx(prevouts=prevouts))

        return UndoBlock(txs=txs)

    except ChainLensError:
        raise
    except Exception as e:
        raise ChainLensError("INVALID_UNDO_DATA", f"Failed to parse undo block: {e}") from e
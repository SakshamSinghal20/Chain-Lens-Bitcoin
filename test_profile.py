import time
import os

# Phase 1: File reading + XOR decode
start = time.time()
from chainlens.block_parser import _load_xor_key, _xor_decode_fast, MAINNET_MAGIC
from chainlens.utils import ByteReader
import struct

xor_key = _load_xor_key('fixtures/blocks/xor.dat')
t1 = time.time()
print(f"  Import + load xor key: {t1 - start:.3f}s")

with open('fixtures/blocks/blk04330.dat', 'rb') as f:
    raw = f.read()
t2 = time.time()
print(f"  Read file ({len(raw)/1e6:.1f} MB): {t2 - t1:.3f}s")

data = _xor_decode_fast(raw, xor_key)
t3 = time.time()
print(f"  XOR decode: {t3 - t2:.3f}s")

# Phase 2: Parse blocks (just parsing, no report building)
from chainlens.block_parser import parse_block_file
blocks = parse_block_file('fixtures/blocks/blk04330.dat', xor_key)
t4 = time.time()
print(f"  Parse all blocks: {t4 - t3:.3f}s")
total_txs = sum(len(b.transactions) for b in blocks)
print(f"    {len(blocks)} blocks, {total_txs} total transactions")

# Phase 3: Build reports
from chainlens.undo_parser import load_undo_file, parse_undo_block
from chainlens.analyzer import _build_block_report

undo_segments = load_undo_file('fixtures/blocks/rev04330.dat', xor_key)
t5 = time.time()
print(f"  Parse undo file: {t5 - t4:.3f}s")

for block_idx, block in enumerate(blocks):
    undo_block = None
    if block_idx < len(undo_segments):
        try:
            undo_block = parse_undo_block(undo_segments[block_idx])
        except:
            pass
    result = _build_block_report(block, undo_block)
t6 = time.time()
print(f"  Build all reports: {t6 - t5:.3f}s")

print(f"\nTotal: {t6 - start:.2f}s")

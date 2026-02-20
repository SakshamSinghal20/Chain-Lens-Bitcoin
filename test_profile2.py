import time

t0 = time.time()
from chainlens.block_parser import _load_xor_key, parse_block_file
from chainlens.undo_parser import load_undo_file, parse_undo_block
from chainlens.analyzer import _build_block_report
import os

try:
    import orjson
    def dump_json(obj, f):
        f.write(orjson.dumps(obj))
    open_mode = 'wb'
    print("Using orjson for serialization")
except ImportError:
    import json
    def dump_json(obj, f):
        json.dump(obj, f, ensure_ascii=False)
    open_mode = 'w'
    print("Using stdlib json for serialization")

xor_key = _load_xor_key('fixtures/blocks/xor.dat')

t1 = time.time()
blocks = parse_block_file('fixtures/blocks/blk04330.dat', xor_key)
t2 = time.time()
print(f"Parse blocks: {t2-t1:.2f}s ({sum(len(b.transactions) for b in blocks)} txs)")

undo_segments = load_undo_file('fixtures/blocks/rev04330.dat', xor_key)
t3 = time.time()
print(f"Parse undo: {t3-t2:.2f}s")

# Build reports
results = []
for block_idx, block in enumerate(blocks):
    undo_block = None
    if block_idx < len(undo_segments):
        try:
            undo_block = parse_undo_block(undo_segments[block_idx])
        except:
            pass
    result = _build_block_report(block, undo_block)
    results.append(result)
t4 = time.time()
print(f"Build reports: {t4-t3:.2f}s ({len(results)} blocks)")

# Write JSON files
os.makedirs('out', exist_ok=True)
for r in results:
    block_hash = r.get('block_header',{}).get('block_hash','unknown')
    path = os.path.join('out', f'{block_hash}.json')
    with open(path, open_mode) as f:
        dump_json(r, f)
t5 = time.time()
print(f"Write JSON: {t5-t4:.2f}s")

print(f"\nTotal: {t5-t0:.2f}s")

import time
import sys

# Time blk04330
start = time.time()
from chainlens.analyzer import analyze_block

r = analyze_block(
    'fixtures/blocks/blk04330.dat',
    'fixtures/blocks/rev04330.dat',
    'fixtures/blocks/xor.dat'
)
elapsed = time.time() - start

print(f"blk04330: {elapsed:.2f}s, blocks: {len(r)}, ok: {r[0].get('ok') if r else '?'}")
if r and 'error' in r[0]:
    print(f"  error: {r[0]['error']}")
if r and r[0].get('ok'):
    print(f"  tx_count: {r[0].get('tx_count')}")
    print(f"  block_hash: {r[0].get('block_header',{}).get('block_hash','?')[:16]}...")

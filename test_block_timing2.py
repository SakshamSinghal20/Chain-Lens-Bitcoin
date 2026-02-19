import time

# Time blk05051
start = time.time()
from chainlens.analyzer import analyze_block

r = analyze_block(
    'fixtures/blocks/blk05051.dat',
    'fixtures/blocks/rev05051.dat',
    'fixtures/blocks/xor.dat'
)
elapsed = time.time() - start

print(f"blk05051: {elapsed:.2f}s, blocks: {len(r)}, ok: {r[0].get('ok') if r else '?'}")
if r and r[0].get('ok'):
    print(f"  tx_count: {r[0].get('tx_count')}")

import time

# Time the full CLI call for blk04330
print("=== blk04330 ===")
start = time.time()
import subprocess, sys
result = subprocess.run(
    [sys.executable, 'main.py', '--block', 
     'fixtures/blocks/blk04330.dat',
     'fixtures/blocks/rev04330.dat',
     'fixtures/blocks/xor.dat'],
    capture_output=True, text=True
)
elapsed = time.time() - start
print(f"  Time: {elapsed:.2f}s, exit_code: {result.returncode}")
if result.stderr:
    print(f"  stderr: {result.stderr[:200]}")

# Count output files
import os, glob, json
out_files = glob.glob('out/*.json')
print(f"  Output files: {len(out_files)}")
for f in out_files[:3]:
    with open(f) as fh:
        d = json.load(fh)
    print(f"  {os.path.basename(f)}: ok={d.get('ok')}, tx_count={d.get('tx_count')}")

# Time the full CLI call for blk05051
print("\n=== blk05051 ===")

# Clean out dir
import shutil
shutil.rmtree('out', ignore_errors=True)
os.makedirs('out', exist_ok=True)

start = time.time()
result = subprocess.run(
    [sys.executable, 'main.py', '--block',
     'fixtures/blocks/blk05051.dat',
     'fixtures/blocks/rev05051.dat',
     'fixtures/blocks/xor.dat'],
    capture_output=True, text=True
)
elapsed = time.time() - start
print(f"  Time: {elapsed:.2f}s, exit_code: {result.returncode}")
if result.stderr:
    print(f"  stderr: {result.stderr[:200]}")

out_files = glob.glob('out/*.json')
print(f"  Output files: {len(out_files)}")
for f in out_files[:3]:
    with open(f) as fh:
        d = json.load(fh)
    print(f"  {os.path.basename(f)}: ok={d.get('ok')}, tx_count={d.get('tx_count')}")

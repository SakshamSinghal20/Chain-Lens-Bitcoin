#!/usr/bin/env python3
import json, subprocess, os, sys

fixtures = [
    "fixtures/transactions/tx_legacy_p2pkh.json",
    "fixtures/transactions/tx_segwit_p2wpkh_p2tr.json",
    "fixtures/transactions/multi_input_segwit.json",
    "fixtures/transactions/prevouts_unordered.json",
    "fixtures/transactions/tx_legacy_p2sh_p2wsh.json",
    "fixtures/transactions/tx_multi_input_legacy.json",
    "fixtures/transactions/segwit_nested_scriptsig_empty_witness_item.json",
]

all_ok = True
for f in fixtures:
    result = subprocess.run(["python", "main.py", f], capture_output=True, text=True)
    try:
        data = json.loads(result.stdout)
        ok = data.get("ok", False)
        if ok:
            extra = f'txid={data["txid"][:16]}... fee={data["fee_sats"]} segwit={data["segwit"]}'
            print(f"[PASS] {os.path.basename(f)}: {extra}")
        else:
            print(f"[FAIL] {os.path.basename(f)}: {data.get('error')}")
            all_ok = False
    except Exception as e:
        print(f"[ERR ] {os.path.basename(f)}: JSON parse error: {e}")
        print("       stdout:", result.stdout[:300])
        all_ok = False
    if result.stderr:
        print("  STDERR:", result.stderr[:300])

print()
if all_ok:
    print("All fixtures PASSED!")
else:
    print("Some fixtures FAILED.")
    sys.exit(1)

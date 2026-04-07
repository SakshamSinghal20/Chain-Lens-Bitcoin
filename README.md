# ⛓️ Chain-Lens Bitcoin

> A zero-dependency Bitcoin transaction & block analyzer — raw bytes in, rich JSON + a visual web explorer out.

Chain-Lens parses raw Bitcoin protocol data **entirely from scratch** (no external Bitcoin library used). It decodes hex transactions, reads Bitcoin Core `.dat` block files, and produces precise, machine-checkable JSON reports that expose every field of the protocol: inputs, outputs, script types, addresses, fees, weight, timelocks, RBF signaling, SegWit savings, Merkle roots, and more.

A companion **Flask web visualizer** lets anyone — technical or not — paste a raw transaction or upload real Bitcoin Core block files and see a clear, annotated breakdown in their browser.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Project Structure](#project-structure)
- [Core Python Package — `chainlens/`](#core-python-package--chainlens)
- [CLI Tool](#cli-tool)
- [Web Visualizer](#web-visualizer)
- [Output Formats](#output-formats)
- [Supported Script Types](#supported-script-types)
- [Warning Codes](#warning-codes)
- [Performance Design](#performance-design)
- [Fixtures & Testing](#fixtures--testing)
- [Quick Start](#quick-start)
- [Dependencies](#dependencies)

---

## Overview

Chain-Lens operates in two modes:

| Mode | Input | Output |
|------|-------|--------|
| **Transaction** | JSON fixture (`raw_tx` hex + `prevouts`) | Full tx report → `out/<txid>.json` + stdout |
| **Block** | `blk*.dat` + `rev*.dat` + `xor.dat` | One block report per block → `out/<block_hash>.json` |

Both modes share the same core engine and produce the same transaction sub-report schema. All address encoding (Base58Check, Bech32, Bech32m) and all cryptographic primitives (double-SHA256, HASH160, RIPEMD-160) are implemented from scratch in pure Python — no external Bitcoin libraries.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Entry Points                             │
│   cli.sh  ──►  main.py         web.sh  ──►  web/server.py      │
└──────────────────┬──────────────────────────────┬──────────────┘
                   │                              │
                   ▼                              ▼
       ┌───────────────────┐          ┌───────────────────────┐
       │  chainlens/       │          │  web/static/          │
       │  analyzer.py      │◄─────────│  (HTML + CSS + JS)    │
       │  (entry engine)   │          └───────────────────────┘
       └────────┬──────────┘
                │ calls
   ┌────────────┼────────────────────────────────────────────┐
   │            │                                            │
   ▼            ▼             ▼              ▼               ▼
tx_parser  block_parser  undo_parser    classify       scripts
   │            │              │             │               │
   └─── hash ───┘              └──── utils ──┘     opcodes ──┘
         │
   address / weight / timelock / warnings / merkle
```

---

## Project Structure

```
Chain-Lens Bitcoin/
├── main.py                 # CLI entry point (transaction & block modes)
├── cli.sh                  # Shell wrapper → python3 main.py "$@"
├── web.sh                  # Starts Flask web visualizer
├── setup.sh                # Install deps, decompress block fixtures
│
├── chainlens/              # Core analysis library (pure Python)
│   ├── __init__.py
│   ├── analyzer.py         # Top-level engine: analyze_transaction(), analyze_block()
│   ├── tx_parser.py        # Raw tx binary parser (legacy + SegWit BIP141)
│   ├── block_parser.py     # blk*.dat parser with XOR obfuscation (Bitcoin Core 24+)
│   ├── undo_parser.py      # rev*.dat undo file parser — recovers spent prevouts
│   ├── classify.py         # Script classification (P2PKH/P2SH/P2WPKH/P2WSH/P2TR/OP_RETURN)
│   ├── scripts.py          # Script disassembler + OP_RETURN payload decoder
│   ├── address.py          # Address encoding (Base58Check, Bech32, Bech32m) — from scratch
│   ├── weight.py           # BIP141 weight, vbytes, SegWit savings analysis
│   ├── timelock.py         # Absolute locktime, BIP68 relative timelocks, BIP125 RBF
│   ├── warnings.py         # Warning detection (HIGH_FEE, DUST, RBF, UNKNOWN_SCRIPT)
│   ├── merkle.py           # Bitcoin Merkle root computation
│   ├── hash.py             # SHA256, double_sha256, HASH160, RIPEMD-160
│   ├── opcodes.py          # Full Bitcoin opcode table (all Core opcodes)
│   ├── varint.py           # Bitcoin varint encode/decode
│   ├── utils.py            # ByteReader + hex utilities
│   └── errors.py           # ChainLensError — always produces structured JSON
│
├── web/
│   ├── server.py           # Flask server: /api/health, /api/analyze, /api/analyze-block
│   └── static/
│       ├── index.html      # Single-page transaction visualizer
│       ├── style.css       # UI styling
│       └── app.js          # Frontend logic: load/analyze/render transactions & blocks
│
├── fixtures/
│   ├── transactions/       # JSON fixture files (raw_tx + prevouts)
│   └── blocks/             # Binary block fixtures (blk*.dat + rev*.dat + xor.dat)
│
├── grader/                 # Automated grading shell scripts
├── out/                    # JSON output directory (created at runtime)
├── test_fixtures.py        # Fixture validation tests
└── demo.md                 # Demo video link
```

---

## Core Python Package — `chainlens/`

### `analyzer.py` — Analysis Engine

The top-level API. All data flows through here.

```python
analyze_transaction(raw_tx_hex, prevouts, network) -> dict
analyze_block(blk_path, rev_path, xor_path) -> list[dict]
```

**Transaction mode:**
1. Parses raw hex → `Transaction` object via `tx_parser`
2. Matches each input to its prevout by `(txid, vout)` — order-independent
3. Computes total fees, weight/vbytes (BIP141), SegWit savings
4. Classifies every input and output script type
5. Decodes addresses (Base58Check / Bech32 / Bech32m)
6. Disassembles all scripts to ASM
7. Detects absolute/relative timelocks, RBF signaling
8. Emits warning codes
9. Returns one spec-compliant `dict`

**Block mode:**
1. Loads `xor.dat` key → XOR-decodes `blk*.dat` and `rev*.dat`
2. Parses 80-byte block header (version, prev_hash, merkle_root, timestamp, bits, nonce)
3. Parses all transactions with a single-pass fast parser
4. Parses `rev*.dat` undo data → recovers spent prevouts for all non-coinbase inputs
5. Computes Merkle root from parsed txids → validates against header
6. Decodes BIP34 coinbase block height from scriptSig
7. Aggregates block stats: total fees, total weight, avg fee rate, script type histogram

---

### `tx_parser.py` — Raw Transaction Parser

Implements the full Bitcoin transaction binary format:

```
Legacy:  [version 4B] [input_count varint] [inputs...] [output_count varint] [outputs...] [locktime 4B]
SegWit:  [version 4B] [0x00 marker] [0x01 flag] [inputs...] [outputs...] [witness_data...] [locktime 4B]
```

- Detects SegWit by reading the `0x00 0x01` marker/flag pair
- Parses all inputs: `txid` (32B little-endian), `vout`, `script_sig`, `sequence`
- Parses all outputs: `value` (int64 satoshis), `script_pubkey`
- Parses witness stacks per input (varint item count, then varint-prefixed items)
- Constructs `raw_legacy` (non-witness bytes) and `raw_full` (full bytes) slices efficiently — **no re-serialization**
- Computes `txid = double_sha256(raw_legacy)` and `wtxid = double_sha256(raw_full)` lazily with caching

---

### `block_parser.py` — Block File Parser

Parses Bitcoin Core's `blk*.dat` binary format:

```
[magic 4B] [block_size 4B] [block_data block_size B] ...  (repeated per block)
```

**XOR obfuscation (Bitcoin Core 24+):**
- Reads the 1–8 byte key from `xor.dat`
- Applies key cyclically to all bytes via vectorized XOR (numpy if available, 8-byte integer chunking fallback)

**Block header (80 bytes):**

| Field | Bytes | Notes |
|-------|-------|-------|
| version | 4 | int32 LE |
| prev_block_hash | 32 | internal byte order |
| merkle_root | 32 | internal byte order |
| timestamp | 4 | uint32 LE |
| bits | 4 | compact difficulty |
| nonce | 4 | uint32 LE |

Block hash = `double_sha256(raw_header_80_bytes)`, reversed to display format.

Uses pre-compiled `struct` formats and an inline varint reader to avoid Python loop overhead in the hot path.

---

### `undo_parser.py` — Undo File Parser

Parses `rev*.dat` (Bitcoin Core's undo data) to recover the prevout information for every input spent in a block — without needing a node or external API.

Each record contains:
- `nCode = height * 2 + fCoinBase` (varint) — block height and coinbase flag
- `nVersion` (varint, only if height > 0)
- Compressed satoshi amount → decompressed via `DecompressAmount` algorithm (from Bitcoin Core's `compressor.cpp`)
- Compressed scriptPubKey using Bitcoin Core's 6-type encoding:

| nSize | Decoded Script |
|-------|---------------|
| 0 | P2PKH (20-byte hash follows) |
| 1 | P2SH (20-byte hash follows) |
| 2 | Compressed P2PK (prefix `0x02` + 32 bytes) |
| 3 | Compressed P2PK (prefix `0x03` + 32 bytes) |
| 4 or 5 | Uncompressed P2PK (32 bytes stored) |
| ≥ 6 | Raw script (`nSize - 6` bytes) |

---

### `classify.py` — Script Classification

Classifies `scriptPubKey` bytes into one of 7 output types and 8 input spend types using byte-pattern matching.

**Output script types:**

| Type | Pattern |
|------|---------|
| `p2pkh` | `76 a9 14 <20B> 88 ac` |
| `p2sh` | `a9 14 <20B> 87` |
| `p2wpkh` | `00 14 <20B>` |
| `p2wsh` | `00 20 <32B>` |
| `p2tr` | `51 20 <32B>` |
| `op_return` | `6a ...` |
| `unknown` | anything else |

**Input spend types:** `p2pkh`, `p2sh-p2wpkh`, `p2sh-p2wsh`, `p2wpkh`, `p2wsh`, `p2tr_keypath`, `p2tr_scriptpath`, `unknown`

For nested SegWit (P2SH wraps), the redeem script (last push in `scriptSig`) is inspected to distinguish P2SH-P2WPKH from P2SH-P2WSH. Taproot scriptpath is distinguished from keypath by witness stack depth (annex-aware).

Results are **LRU-cached** (`maxsize=65536`) — in block mode the same `scriptPubKey` patterns repeat thousands of times across transactions.

---

### `scripts.py` — Script Disassembler

Converts raw script bytes to human-readable ASM strings per Bitcoin Core conventions:

```
OP_DUP OP_HASH160 OP_PUSHBYTES_20 89abcdef... OP_EQUALVERIFY OP_CHECKSIG
```

- `OP_0` → `"OP_0"`
- Direct push `0x01–0x4b` → `"OP_PUSHBYTES_N <hex>"`
- `OP_PUSHDATA1/2/4` → with respective hex payload
- `OP_1`–`OP_16` → `"OP_1"`…`"OP_16"`
- Unknown opcodes → `"OP_UNKNOWN_0xNN"`
- Empty script → `""`

Also decodes **OP_RETURN payloads**: concatenates all data pushes after `OP_RETURN`, attempts UTF-8 decoding, and detects known protocols:
- `"omni"` — data starts with `6f6d6e69` (ASCII "omni")
- `"opentimestamps"` — data starts with `0109f91102`
- `"unknown"` — anything else

For `p2wsh` and `p2sh-p2wsh` inputs, the last witness item (the `witnessScript`) is also disassembled and returned as `witness_script_asm`.

---

### `address.py` — Address Encoding (implemented from scratch)

All address encoding is implemented without any external library.

**Base58Check** (for P2PKH and P2SH):
- Custom Base58 digit-by-digit encoding
- Checksum = first 4 bytes of `double_sha256(version_byte + payload)`
- Mainnet P2PKH: version `0x00` → addresses starting with `1`
- Mainnet P2SH: version `0x05` → addresses starting with `3`

**Bech32** (for P2WPKH and P2WSH, BIP173):
- Polymod checksum with `GEN` constants pre-computed
- 8-to-5 bit conversion optimized for the array-append case
- HRP expansion pre-computed for `bc` (mainnet) and `tb` (testnet)
- Constant `1` for Bech32

**Bech32m** (for P2TR, BIP350):
- Same implementation, constant `0x2BC830A3` for Bech32m

All address-from-payload computations are **LRU-cached** (`maxsize=65536`).

---

### `weight.py` — BIP141 Weight & SegWit Savings

Implements the SegWit transaction weight formula exactly:

```
weight       = (non_witness_bytes × 4) + witness_bytes
vbytes       = ceil(weight / 4)  ≡  (weight + 3) >> 2
witness_bytes = len(raw_full) - len(raw_legacy)   # includes marker + flag bytes
```

For non-SegWit: `weight = size_bytes × 4`, `vbytes = size_bytes`.

**SegWit savings analysis** (only for SegWit txs):
```
weight_if_legacy = total_bytes × 4
savings_pct      = (1 - weight_actual / weight_if_legacy) × 100  (rounded to 2dp)
```

No re-serialization needed — uses pre-sliced `raw_legacy` and `raw_full` stored on the `Transaction` object.

---

### `timelock.py` — Timelock & RBF Detection

**Absolute locktime** (field in every transaction):
- `locktime == 0` → `"none"`
- `0 < locktime < 500_000_000` → `"block_height"`
- `locktime >= 500_000_000` → `"unix_timestamp"`

**Per-input relative timelocks (BIP68)** — only for version ≥ 2 transactions:
- Bit 31 set → `{"enabled": false}`
- Bit 22 clear → `{"enabled": true, "type": "blocks", "value": raw & 0xFFFF}`
- Bit 22 set → `{"enabled": true, "type": "time", "value": (raw & 0xFFFF) * 512}` (seconds)

**RBF signaling (BIP125):** `True` if any input has `sequence < 0xFFFFFFFE`.

---

### `merkle.py` — Merkle Root

Standard Bitcoin Merkle tree:
1. Start with txids in internal byte order
2. Duplicate last element if count is odd
3. Hash adjacent pairs: `double_sha256(left + right)`
4. Repeat until one hash remains

Used to validate that the computed root matches the block header's `merkle_root` field. Mismatch produces a structured `MERKLE_ROOT_MISMATCH` error.

---

### `warnings.py` — Warning Detection

Emits warning codes whenever a transaction meets specific criteria:

| Code | Condition |
|------|-----------|
| `HIGH_FEE` | `fee_sats > 1,000,000` OR `fee_rate_sat_vb > 200` |
| `DUST_OUTPUT` | Any non-`op_return` output with `value_sats < 546` |
| `UNKNOWN_OUTPUT_SCRIPT` | Any output has `script_type == "unknown"` |
| `RBF_SIGNALING` | Transaction signals BIP125 replace-by-fee |

---

## CLI Tool

### `cli.sh` — Shell Entrypoint

```bash
# Transaction mode: analyze a fixture JSON
./cli.sh fixtures/transactions/tx_legacy_p2pkh.json

# Block mode: parse a Bitcoin Core block file
./cli.sh --block blk00000.dat rev00000.dat xor.dat
```

**Exit codes:**
- `0` — success
- `1` — any error (invalid fixture, malformed bytes, missing prevout, etc.)

**Transaction mode behavior:**
- Reads `raw_tx` hex, `prevouts[]`, and `network` from the fixture JSON
- Validates that every prevout exactly matches an input by `(txid, vout)` — detects missing, duplicated, or extra prevouts
- Writes full JSON report to `out/<txid>.json`
- Prints JSON report to stdout

**Block mode behavior:**
- Reads and XOR-decodes `blk*.dat` and `rev*.dat`
- Parses the **first block** in the file (per grader scope)
- Writes one JSON report to `out/<block_hash>.json`
- No stdout output in block mode

---

## Web Visualizer

### `web.sh` — Start the Server

```bash
./web.sh           # starts on http://127.0.0.1:3000
PORT=8080 ./web.sh # custom port
```

### Flask API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/health` | `GET` | Health check → `{"ok": true}` |
| `/api/analyze` | `POST` | Analyze a transaction fixture (JSON body) |
| `/api/analyze-block` | `POST` | Analyze a block (multipart file upload: `blk`, `rev`, `xor`) |
| `/` | `GET` | Serves the single-page visualizer |

**`/api/analyze` request body:**
```json
{
  "network": "mainnet",
  "raw_tx": "0200000001...",
  "prevouts": [
    { "txid": "aa...", "vout": 0, "value_sats": 123456, "script_pubkey_hex": "0014..." }
  ]
}
```

### Web Frontend (`web/static/`)

A single-page application (`index.html` + `style.css` + `app.js`) that:
- Accepts a transaction fixture via JSON paste or `raw_tx` hex + prevouts form
- Accepts block file uploads (`blk*.dat`, `rev*.dat`, `xor.dat`)
- Renders a visual breakdown:
  - Transaction summary (txid, fees, fee rate, size, weight, vbytes)
  - Input/output flow diagram with value amounts
  - Script type labels per input and output
  - Address display for all recognized script types
  - SegWit vs legacy weight comparison
  - Timelock and RBF annotations
  - Warning badges
  - Collapsible "technical details" for raw hex and ASM
- In block mode: block header overview, tx count, total fees, expandable transaction list

---

## Output Formats

### Transaction Report

```json
{
  "ok": true,
  "network": "mainnet",
  "segwit": true,
  "txid": "<64-char hex>",
  "wtxid": "<64-char hex | null>",
  "version": 2,
  "locktime": 800000,
  "size_bytes": 222,
  "weight": 561,
  "vbytes": 141,
  "total_input_sats": 123456,
  "total_output_sats": 120000,
  "fee_sats": 3456,
  "fee_rate_sat_vb": 24.51,
  "rbf_signaling": true,
  "locktime_type": "block_height",
  "locktime_value": 800000,
  "segwit_savings": {
    "witness_bytes": 107,
    "non_witness_bytes": 115,
    "total_bytes": 222,
    "weight_actual": 561,
    "weight_if_legacy": 888,
    "savings_pct": 36.82
  },
  "vin": [
    {
      "txid": "...",
      "vout": 0,
      "sequence": 4194311,
      "script_sig_hex": "...",
      "script_asm": "...",
      "witness": ["...", "..."],
      "script_type": "p2wpkh",
      "address": "bc1q...",
      "prevout": { "value_sats": 123456, "script_pubkey_hex": "0014..." },
      "relative_timelock": { "enabled": true, "type": "blocks", "value": 7 }
    }
  ],
  "vout": [
    {
      "n": 0,
      "value_sats": 120000,
      "script_pubkey_hex": "...",
      "script_asm": "OP_0 OP_PUSHBYTES_20 ...",
      "script_type": "p2wpkh",
      "address": "bc1q..."
    },
    {
      "n": 1,
      "value_sats": 0,
      "script_pubkey_hex": "6a08...",
      "script_asm": "OP_RETURN OP_PUSHBYTES_8 ...",
      "script_type": "op_return",
      "address": null,
      "op_return_data_hex": "...",
      "op_return_data_utf8": "sob-2026",
      "op_return_protocol": "unknown"
    }
  ],
  "warnings": [{ "code": "RBF_SIGNALING" }]
}
```

### Block Report

```json
{
  "ok": true,
  "mode": "block",
  "block_header": {
    "version": 536870912,
    "prev_block_hash": "...",
    "merkle_root": "...",
    "merkle_root_valid": true,
    "timestamp": 1710000000,
    "bits": "17034219",
    "nonce": 12345,
    "block_hash": "..."
  },
  "tx_count": 150,
  "coinbase": {
    "bip34_height": 800000,
    "coinbase_script_hex": "...",
    "total_output_sats": 631250000
  },
  "transactions": [ "/* one tx report per transaction */" ],
  "block_stats": {
    "total_fees_sats": 6250000,
    "total_weight": 3996000,
    "avg_fee_rate_sat_vb": 25.1,
    "script_type_summary": {
      "p2wpkh": 420,
      "p2tr": 180,
      "p2sh": 55,
      "p2pkh": 30,
      "p2wsh": 12,
      "op_return": 8,
      "unknown": 2
    }
  }
}
```

### Error Output

All errors produce structured JSON and never expose Python tracebacks:

```json
{ "ok": false, "error": { "code": "MISSING_PREVOUT", "message": "No prevout provided for input txid=... vout=0" } }
```

Common error codes: `INVALID_TX`, `INVALID_HEX`, `MISSING_PREVOUT`, `INVALID_FIXTURE`, `FILE_NOT_FOUND`, `INVALID_BLOCK`, `TRUNCATED_DATA`, `MERKLE_ROOT_MISMATCH`, `INVALID_UNDO_DATA`, `INTERNAL_ERROR`.

---

## Supported Script Types

### Output Scripts (7 types)

| Type | Script Pattern | Address Format |
|------|---------------|----------------|
| `p2pkh` | `OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG` | `1...` (Base58Check) |
| `p2sh` | `OP_HASH160 <20B> OP_EQUAL` | `3...` (Base58Check) |
| `p2wpkh` | `OP_0 <20B>` | `bc1q...` (Bech32) |
| `p2wsh` | `OP_0 <32B>` | `bc1q...` (Bech32, longer) |
| `p2tr` | `OP_1 <32B>` | `bc1p...` (Bech32m) |
| `op_return` | `OP_RETURN ...` | `null` — with payload decoding |
| `unknown` | anything else | `null` |

### Input Spend Types (8 types)

| Type | How it spends |
|------|--------------|
| `p2pkh` | Classic legacy spend: sig + pubkey in scriptSig |
| `p2wpkh` | Native SegWit: empty scriptSig, witness [sig, pubkey] |
| `p2wsh` | Native SegWit script-hash: witness ends with witnessScript |
| `p2sh-p2wpkh` | Nested: P2SH wrapping P2WPKH redeem script |
| `p2sh-p2wsh` | Nested: P2SH wrapping P2WSH redeem script |
| `p2tr_keypath` | Taproot key path: 1-item witness (64/65 byte Schnorr sig) |
| `p2tr_scriptpath` | Taproot script path: ≥2 witness items (script + control block) |
| `unknown` | Non-matching pattern |

---

## Performance Design

Several deliberate optimizations ensure the engine handles large mainnet blocks efficiently:

| Technique | Where | Impact |
|-----------|-------|--------|
| **LRU cache** on `classify_output_script` | `classify.py` | Same script pattern classified once across entire block |
| **LRU cache** on address derivation | `address.py` | Same address computed once (e.g., exchange output addresses) |
| **Pre-compiled `struct` formats** | `block_parser.py` | Eliminates format string parsing on every field read |
| **Inline varint reader** | `block_parser.py` | Avoids method-call overhead in the inner tx-parse loop |
| **Single-pass tx parser** | `block_parser.py` | One pass builds the full `Transaction` with no re-scanning |
| **Slice-based legacy extraction** | `tx_parser.py` | `raw_legacy` built by slicing bytes — no re-serialization |
| **Vectorized XOR** via numpy | `block_parser.py` | C-speed XOR decode; 8-byte int chunking fallback |
| **Optional `orjson`** | `main.py` | 3–5× faster JSON serialization for large block outputs |
| **Local function references** | `analyzer.py` hot loop | Avoids module-level attribute lookup per transaction |
| **Lazy hash caching** | `tx_parser.py`, `block_parser.py` | `txid`, `wtxid`, `block_hash` computed only on first access |

---

## Fixtures & Testing

### Transaction Fixtures (`fixtures/transactions/`)

| Fixture | Tests |
|---------|-------|
| `tx_legacy_p2pkh.json` | Basic legacy P2PKH input and output |
| `tx_legacy_p2sh_p2wsh.json` | Nested SegWit: P2SH wrapping P2WSH |
| `tx_multi_input_legacy.json` | Multiple legacy inputs and fee calculation |
| `tx_segwit_p2wpkh_p2tr.json` | Native SegWit input, P2WPKH + P2TR outputs |
| `multi_input_segwit.json` | Multiple native SegWit inputs |
| `prevouts_unordered.json` | Prevout matching when fixture order ≠ input order |
| `segwit_nested_scriptsig_empty_witness_item.json` | Edge-case: empty witness stack item |

### Running a Fixture

```bash
# Setup once
./setup.sh

# Analyze a transaction
./cli.sh fixtures/transactions/tx_legacy_p2pkh.json

# Analyze a block
./cli.sh --block fixtures/blocks/blk00000.dat fixtures/blocks/rev00000.dat fixtures/blocks/xor.dat

# View output
cat out/<txid>.json
```

---

## Quick Start

```bash
# 1. Install dependencies
./setup.sh

# 2. Run the CLI on a sample transaction
./cli.sh fixtures/transactions/tx_legacy_p2pkh.json

# 3. Start the web visualizer
./web.sh
# → open http://127.0.0.1:3000 in your browser

# 4. Check the API health endpoint
curl http://127.0.0.1:3000/api/health
# → {"ok": true}

# 5. Analyze a transaction via the API
curl -s -X POST http://127.0.0.1:3000/api/analyze \
  -H "Content-Type: application/json" \
  -d @fixtures/transactions/tx_legacy_p2pkh.json | python3 -m json.tool
```

---

## Dependencies

| Dependency | Required | Purpose |
|-----------|----------|---------|
| **Python 3.9+** | ✅ Required | Runtime |
| **Flask** | ✅ Required | Web server (auto-installed by `setup.sh` / `web.sh`) |
| **orjson** | ⚡ Optional | Fast JSON serialization (3–5× speedup for large blocks) |
| **numpy** | ⚡ Optional | Vectorized XOR decoding of block files |

No external Bitcoin library is used. All cryptographic primitives, address encoding, script parsing, and binary protocol handling are implemented from scratch in the `chainlens/` package.

---

## Implementation Scope

- ✅ Legacy transactions (P2PKH, P2SH, multi-input, multi-output)
- ✅ SegWit transactions (P2WPKH, P2WSH, BIP141 weight/vbytes)
- ✅ Taproot (P2TR keypath and scriptpath, Bech32m addresses)
- ✅ Nested SegWit (P2SH-P2WPKH, P2SH-P2WSH)
- ✅ OP_RETURN with all push opcodes (PUSHDATA1/2/4, multiple pushes, protocol detection)
- ✅ Absolute timelocks (block height and Unix timestamp)
- ✅ Per-input relative timelocks (BIP68: blocks and time-based)
- ✅ RBF signaling (BIP125)
- ✅ SegWit discount analysis (savings vs hypothetical legacy weight)
- ✅ Bitcoin Core block file parsing (`blk*.dat` with magic framing)
- ✅ Bitcoin Core undo file parsing (`rev*.dat` with script/amount decompression)
- ✅ XOR obfuscation decoding (Bitcoin Core 24+)
- ✅ Merkle root computation and validation
- ✅ BIP34 coinbase height decoding
- ✅ Block-level statistics (fees, weight, script type histogram)
- ✅ All address types from scratch (Base58Check, Bech32, Bech32m)
- ✅ Full Bitcoin opcode table (all Core opcodes, unknown rendered as `OP_UNKNOWN_0xNN`)
- ✅ Structured JSON error output — no Python tracebacks ever exposed

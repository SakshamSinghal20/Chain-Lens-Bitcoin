#!/usr/bin/env python3
"""
ChainLens CLI entry point.
Supports two modes:
  Transaction: main.py <fixture.json>
  Block:       main.py --block <blk.dat> <rev.dat> <xor.dat>
"""
from __future__ import annotations

import json
import os
import sys
from typing import NoReturn

# Use orjson for significantly faster serialization if available
try:
    import orjson as _orjson
    def _json_dumps_bytes(obj: dict) -> bytes:
        return _orjson.dumps(obj)
    def _json_dumps_str(obj: dict, indent: bool = False) -> str:
        if indent:
            return _orjson.dumps(obj, option=_orjson.OPT_INDENT_2).decode()
        return _orjson.dumps(obj).decode()
except ImportError:
    _orjson = None
    def _json_dumps_bytes(obj: dict) -> bytes:
        return json.dumps(obj, ensure_ascii=False).encode()
    def _json_dumps_str(obj: dict, indent: bool = False) -> str:
        return json.dumps(obj, indent=2 if indent else None, ensure_ascii=False)


def _error_dict(code: str, message: str) -> dict:
    return {"ok": False, "error": {"code": code, "message": message}}


def _fatal(code: str, message: str) -> NoReturn:
    print(json.dumps(_error_dict(code, message), indent=2))
    sys.exit(1)


def _write_json(path: str, data: dict, indent: int | None = 2) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    # Use fast binary write when orjson is available
    if _orjson is not None:
        raw = _orjson.dumps(data, option=_orjson.OPT_INDENT_2 if indent else None)
        with open(path, "wb") as f:
            f.write(raw)
    else:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=indent, ensure_ascii=False)


def _run_transaction_mode(fixture_path: str) -> None:
    # Read and validate fixture
    try:
        with open(fixture_path, "r", encoding="utf-8") as f:
            fixture = json.load(f)
    except FileNotFoundError:
        _fatal("FILE_NOT_FOUND", f"Fixture file not found: {fixture_path}")
    except json.JSONDecodeError as e:
        _fatal("INVALID_JSON", f"Failed to parse fixture JSON: {e}")

    # Validate required fields
    for field_name in ("raw_tx", "prevouts", "network"):
        if field_name not in fixture:
            _fatal("MISSING_FIELD", f"Required field missing from fixture: '{field_name}'")

    raw_tx = fixture["raw_tx"]
    prevouts = fixture["prevouts"]
    network = fixture["network"]

    if not isinstance(raw_tx, str):
        _fatal("INVALID_FIELD", "'raw_tx' must be a string")
    if not isinstance(prevouts, list):
        _fatal("INVALID_FIELD", "'prevouts' must be a list")
    if not isinstance(network, str):
        _fatal("INVALID_FIELD", "'network' must be a string")

    # Call engine
    from chainlens.analyzer import analyze_transaction
    result = analyze_transaction(raw_tx, prevouts, network)

    # Check for engine-level error
    if not result.get("ok", False):
        print(json.dumps(result, indent=2))
        sys.exit(1)

    # Extract txid for output filename (display format, big-endian hex)
    txid = result.get("txid")
    if not txid:
        _fatal("MISSING_TXID", "Engine result did not contain a 'txid' field")

    # Write output file
    os.makedirs("out", exist_ok=True)
    out_path = os.path.join("out", f"{txid}.json")
    _write_json(out_path, result)

    # Print full result to stdout
    print(_json_dumps_str(result, indent=True))


def _run_block_mode(args: list[str]) -> None:
    # Expect exactly 3 positional arguments after --block
    if len(args) != 3:
        _fatal(
            "INVALID_ARGUMENTS",
            f"Block mode requires exactly 3 arguments: <blk.dat> <rev.dat> <xor.dat>, got {len(args)}",
        )

    blk_path, rev_path, xor_path = args

    # Validate input files exist
    for label, path in (("blk file", blk_path), ("rev file", rev_path), ("xor file", xor_path)):
        if not os.path.isfile(path):
            _fatal("FILE_NOT_FOUND", f"{label} not found: {path}")

    # Call engine
    from chainlens.analyzer import analyze_block
    results = analyze_block(blk_path, rev_path, xor_path)

    # Check top-level engine error (single error dict returned as list)
    if (
        len(results) == 1
        and not results[0].get("ok", True)
        and "error" in results[0]
    ):
        print(json.dumps(results[0], indent=2))
        sys.exit(1)

    # Write one output file per block (no indent for speed with large blocks)
    os.makedirs("out", exist_ok=True)
    for block_result in results:
        if not block_result.get("ok", False):
            # Partial error — write it out but continue
            error_out = os.path.join("out", "block_error.json")
            _write_json(error_out, block_result, indent=None)
            continue

        # Extract block hash from nested header
        try:
            block_hash = block_result["block_header"]["block_hash"]
        except (KeyError, TypeError):
            _fatal("MISSING_BLOCK_HASH", "Engine result missing 'block_header.block_hash'")

        out_path = os.path.join("out", f"{block_hash}.json")
        _write_json(out_path, block_result, indent=None)

    # Block mode: no stdout output


def main() -> None:
    argv = sys.argv[1:]  # strip script name

    if not argv:
        _fatal(
            "INVALID_ARGUMENTS",
            "Usage: cli.sh <fixture.json>  OR  cli.sh --block <blk.dat> <rev.dat> <xor.dat>",
        )

    if argv[0] == "--block":
        _run_block_mode(argv[1:])
    else:
        if len(argv) != 1:
            _fatal(
                "INVALID_ARGUMENTS",
                f"Transaction mode expects exactly 1 argument, got {len(argv)}",
            )
        _run_transaction_mode(argv[0])


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise  # preserve exit codes from _fatal / explicit sys.exit
    except Exception as e:
        # Last-resort catch: no tracebacks ever reach the user
        print(json.dumps(_error_dict("INTERNAL_ERROR", str(e)), indent=2))
        sys.exit(1)
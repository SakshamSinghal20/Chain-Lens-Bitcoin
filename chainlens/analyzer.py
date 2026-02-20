# chainlens/analyzer.py
"""
Top-level transaction and block analysis engine.
Produces output matching the exact spec schema.
"""
from __future__ import annotations
import math
from typing import Optional

from .errors import ChainLensError
from .utils import hex_to_bytes, ByteReader
from .tx_parser import parse_transaction_hex, parse_transaction_bytes, Transaction
from .scripts import disassemble, decode_op_return
from .classify import classify_output_script, classify_input
from .address import script_to_address, address_from_classification
from .weight import compute_weight, compute_segwit_savings
from .timelock import analyze_absolute_locktime, analyze_relative_timelocks, detect_rbf
from .warnings import detect_warnings
from .block_parser import parse_block_file, _load_xor_key, ParsedBlock
from .undo_parser import load_undo_file, parse_undo_block, UndoBlock


# ── Public API ────────────────────────────────────────────────────────────────

def analyze_transaction(
    raw_tx_hex: str,
    prevouts: list[dict],
    network: str = "mainnet",
) -> dict:
    """
    Analyze a raw transaction (fixture mode).
    Returns a spec-compliant dict or an error dict.
    """
    try:
        tx = parse_transaction_hex(raw_tx_hex)
        return _build_tx_report(tx, prevouts, network)
    except ChainLensError as e:
        return e.to_dict()
    except Exception as e:
        return ChainLensError("INTERNAL_ERROR", str(e)).to_dict()


def analyze_block(
    blk_path: str,
    rev_path: str = "",
    xor_path: str = "",
) -> list[dict]:
    """
    Parse a blk*.dat and matching rev*.dat, then produce one report per block.
    Returns a list (one item per block) or a list with a single error dict.
    """
    try:
        xor_key = _load_xor_key(xor_path)
        blocks = parse_block_file(blk_path, xor_key)

        undo_segments: list[bytes] = []
        if rev_path:
            try:
                undo_segments = load_undo_file(rev_path, xor_key)
            except ChainLensError:
                pass  # undo data is optional; block report will still be produced

        results: list[dict] = []
        for block_idx, block in enumerate(blocks):
            undo_block: Optional[UndoBlock] = None
            if block_idx < len(undo_segments):
                try:
                    undo_block = parse_undo_block(undo_segments[block_idx])
                except ChainLensError:
                    pass

            result = _build_block_report(block, undo_block)
            results.append(result)

        return results

    except ChainLensError as e:
        return [e.to_dict()]
    except Exception as e:
        return [ChainLensError("INTERNAL_ERROR", str(e)).to_dict()]


# ── Transaction report builder ────────────────────────────────────────────────

def _build_tx_report(
    tx: Transaction,
    prevouts: list[dict],
    network: str,
) -> dict:
    """Build the full spec-compliant transaction report dict."""

    # ── Prevout lookup ────────────────────────────────────────────────────────
    # Match by (txid, vout); fixture uses "txid" in display (big-endian) format
    prevout_map: dict[tuple[str, int], dict] = {}
    for po in prevouts:
        key = (po.get("txid", "").lower(), int(po.get("vout", 0)))
        if key in prevout_map:
            raise ChainLensError(
                "INVALID_FIXTURE",
                f"Duplicate prevout in fixture: txid={po['txid']} vout={po['vout']}",
            )
        prevout_map[key] = po

    # Check that every fixture prevout matches an actual input
    seen_prevout_keys: set[tuple[str, int]] = set()
    for inp in tx.inputs:
        txid_display = inp.txid[::-1].hex()
        key = (txid_display, inp.vout)
        if key not in prevout_map:
            raise ChainLensError(
                "MISSING_PREVOUT",
                f"No prevout provided for input txid={txid_display} vout={inp.vout}",
            )
        seen_prevout_keys.add(key)

    # Check for extra prevouts that don't correspond to any input
    for key in prevout_map:
        if key not in seen_prevout_keys:
            raise ChainLensError(
                "INVALID_FIXTURE",
                f"Prevout txid={key[0]} vout={key[1]} does not match any input",
            )

    # ── Fees ─────────────────────────────────────────────────────────────────
    total_in = 0
    for inp in tx.inputs:
        txid_display = inp.txid[::-1].hex()
        po = prevout_map[(txid_display, inp.vout)]
        total_in += int(po["value_sats"])

    total_out = sum(o.value for o in tx.outputs)
    fee_sats = total_in - total_out

    # ── Weight ────────────────────────────────────────────────────────────────
    w = compute_weight(tx)
    fee_rate = round(fee_sats / w.vbytes, 2) if w.vbytes else 0.0
    segwit_savings = compute_segwit_savings(w) if tx.is_segwit else None

    # ── Timelocks / RBF ───────────────────────────────────────────────────────
    abs_lock = analyze_absolute_locktime(tx)
    rel_locks = analyze_relative_timelocks(tx)
    rbf = detect_rbf(tx)

    # ── Build vin[] ──────────────────────────────────────────────────────────
    vin: list[dict] = []
    for i, inp in enumerate(tx.inputs):
        txid_display = inp.txid[::-1].hex()
        po = prevout_map[(txid_display, inp.vout)]
        prevout_script = hex_to_bytes(po["script_pubkey_hex"])

        # Classify prevout
        prevout_cls = classify_output_script(prevout_script)
        prevout_type = prevout_cls.script_type

        # Classify input spend type
        spend_type = classify_input(inp.script_sig, inp.witness, prevout_type)

        # Address from prevout
        address = script_to_address(prevout_script, network)

        # script_sig ASM
        sig_asm = disassemble(inp.script_sig)

        # Witness script ASM (for p2wsh / p2sh-p2wsh)
        witness_script_asm: Optional[str] = None
        if spend_type in ("p2wsh", "p2sh-p2wsh") and inp.witness:
            witness_script_asm = disassemble(inp.witness[-1])

        entry: dict = {
            "txid": txid_display,
            "vout": inp.vout,
            "sequence": inp.sequence,
            "script_sig_hex": inp.script_sig.hex(),
            "script_asm": sig_asm,
            "witness": [w_item.hex() for w_item in inp.witness],
            "script_type": spend_type,
            "address": address,
            "prevout": {
                "value_sats": int(po["value_sats"]),
                "script_pubkey_hex": po["script_pubkey_hex"],
            },
            "relative_timelock": rel_locks[i],
        }
        if witness_script_asm is not None:
            entry["witness_script_asm"] = witness_script_asm

        vin.append(entry)

    # ── Build vout[] ─────────────────────────────────────────────────────────
    vout: list[dict] = []
    for i, out in enumerate(tx.outputs):
        cls = classify_output_script(out.script_pubkey)
        address = script_to_address(out.script_pubkey, network)
        asm = disassemble(out.script_pubkey)

        entry: dict = {
            "n": i,
            "value_sats": out.value,
            "script_pubkey_hex": out.script_pubkey.hex(),
            "script_asm": asm,
            "script_type": cls.script_type,
            "address": address,
        }

        if cls.script_type == "op_return":
            hex_data, utf8_data, protocol = decode_op_return(out.script_pubkey)
            entry["op_return_data_hex"] = hex_data
            entry["op_return_data_utf8"] = utf8_data
            entry["op_return_protocol"] = protocol

        vout.append(entry)

    # ── Warnings ─────────────────────────────────────────────────────────────
    warnings = detect_warnings(vout, fee_sats, fee_rate, rbf)

    # ── txid / wtxid ─────────────────────────────────────────────────────────
    txid_hex = tx.txid[::-1].hex()
    wtxid_hex = tx.wtxid[::-1].hex() if tx.is_segwit else None

    return {
        "ok": True,
        "network": network,
        "segwit": tx.is_segwit,
        "txid": txid_hex,
        "wtxid": wtxid_hex,
        "version": tx.version,
        "locktime": tx.locktime,
        "size_bytes": w.size_bytes,
        "weight": w.weight,
        "vbytes": w.vbytes,
        "total_input_sats": total_in,
        "total_output_sats": total_out,
        "fee_sats": fee_sats,
        "fee_rate_sat_vb": fee_rate,
        "rbf_signaling": rbf,
        **abs_lock,
        "segwit_savings": segwit_savings,
        "vin": vin,
        "vout": vout,
        "warnings": warnings,
    }


# ── Block report builder ──────────────────────────────────────────────────────

def _build_block_report(block: ParsedBlock, undo_block: Optional[UndoBlock]) -> dict:
    """Build a spec-compliant block analysis report."""

    header_dict = block.header.to_dict()
    header_dict["merkle_root_valid"] = block.merkle_valid

    txs = block.transactions
    coinbase_tx = txs[0] if txs else None

    # Coinbase info
    coinbase_info: dict = {}
    if coinbase_tx:
        cb_inp = coinbase_tx.inputs[0] if coinbase_tx.inputs else None
        cb_script = cb_inp.script_sig if cb_inp else b""
        bip34_height = _decode_bip34_height(cb_script)
        coinbase_info = {
            "bip34_height": bip34_height,
            "coinbase_script_hex": cb_script.hex(),
            "total_output_sats": sum(o.value for o in coinbase_tx.outputs),
        }

    # Build tx reports — use lightweight reports for block mode
    tx_reports: list[dict] = []
    total_fees = 0
    total_weight_units = 0
    script_type_counts: dict[str, int] = {}

    # Cache module-level functions as locals for hot loop
    _cos = classify_output_script
    _afc = address_from_classification
    _cw = compute_weight

    for tx_idx, tx in enumerate(txs):
        is_coinbase = (tx_idx == 0)

        # Compute weight ONCE per tx
        w = _cw(tx)
        total_weight_units += w.weight

        if is_coinbase:
            # Compute txid once — avoids calling double_sha256 twice
            txid_hex = tx.txid[::-1].hex()
            # For coinbase, classify outputs for summary AND build report in one pass
            vout_entries = []
            total_out_sats = 0
            for i, out in enumerate(tx.outputs):
                cls = _cos(out.script_pubkey)
                st = cls.script_type
                script_type_counts[st] = script_type_counts.get(st, 0) + 1
                total_out_sats += out.value
                vout_entries.append({
                    "n": i,
                    "value_sats": out.value,
                    "script_pubkey_hex": out.script_pubkey.hex(),
                    "script_type": st,
                    "address": _afc(cls, "mainnet"),
                })
            vin_entries = []
            for inp in tx.inputs:
                vin_entries.append({
                    "txid": inp.txid[::-1].hex(),
                    "vout": inp.vout,
                    "sequence": inp.sequence,
                    "script_sig_hex": inp.script_sig.hex(),
                    "witness": [wi.hex() for wi in inp.witness],
                    "script_type": "coinbase",
                    "address": None,
                    "prevout": {"value_sats": 0, "script_pubkey_hex": ""},
                })
            report = {
                "ok": True,
                "txid": txid_hex,
                "version": tx.version,
                "locktime": tx.locktime,
                "size_bytes": w.size_bytes,
                "weight": w.weight,
                "vbytes": w.vbytes,
                "segwit": tx.is_segwit,
                "total_input_sats": 0,
                "total_output_sats": total_out_sats,
                "fee_sats": 0,
                "fee_rate_sat_vb": 0,
                "vin": vin_entries,
                "vout": vout_entries,
            }

        elif undo_block and (tx_idx - 1) < len(undo_block.txs):
            # Has undo data — build full report; classify outputs once inside that function
            undo_tx = undo_block.txs[tx_idx - 1]
            # Build prevouts list from undo data (undo stores script as hex already)
            prevouts = []
            for inp_idx, inp in enumerate(tx.inputs):
                if inp_idx < len(undo_tx.prevouts):
                    up = undo_tx.prevouts[inp_idx]
                    prevouts.append({
                        "txid": inp.txid[::-1].hex(),
                        "vout": inp.vout,
                        "value_sats": up.value_sats,
                        "script_pubkey_hex": up.script_pubkey_hex,
                    })
            try:
                report, out_type_counts = _build_block_tx_report_with_prevouts(tx, prevouts, w)
                # Merge output type counts from the report builder
                for st, cnt in out_type_counts.items():
                    script_type_counts[st] = script_type_counts.get(st, 0) + cnt
                total_fees += report.get("fee_sats", 0) or 0
            except ChainLensError as e:
                report = e.to_dict()
                # Fallback count
                for out in tx.outputs:
                    st = _classify_output_type_fast(out.script_pubkey)
                    script_type_counts[st] = script_type_counts.get(st, 0) + 1

        else:
            # No undo data: compute txid once, single-pass classify+count+build
            txid_hex = tx.txid[::-1].hex()
            vout_entries = []
            total_out_sats = 0
            for i, out in enumerate(tx.outputs):
                cls = _cos(out.script_pubkey)
                st = cls.script_type
                script_type_counts[st] = script_type_counts.get(st, 0) + 1
                total_out_sats += out.value
                vout_entries.append({
                    "n": i,
                    "value_sats": out.value,
                    "script_pubkey_hex": out.script_pubkey.hex(),
                    "script_type": st,
                    "address": _afc(cls, "mainnet"),
                })
            vin_entries = []
            for inp in tx.inputs:
                vin_entries.append({
                    "txid": inp.txid[::-1].hex(),
                    "vout": inp.vout,
                    "sequence": inp.sequence,
                    "script_sig_hex": inp.script_sig.hex(),
                    "witness": [wi.hex() for wi in inp.witness],
                    "script_type": "unknown",
                    "address": None,
                    "prevout": None,
                })
            report = {
                "ok": True,
                "txid": txid_hex,
                "version": tx.version,
                "locktime": tx.locktime,
                "size_bytes": w.size_bytes,
                "weight": w.weight,
                "vbytes": w.vbytes,
                "segwit": tx.is_segwit,
                "total_input_sats": None,
                "total_output_sats": total_out_sats,
                "fee_sats": None,
                "fee_rate_sat_vb": None,
                "vin": vin_entries,
                "vout": vout_entries,
            }

        tx_reports.append(report)

    avg_fee_rate = round(total_fees / (total_weight_units / 4), 2) if total_weight_units else 0.0

    result: dict = {
        "ok": True,
        "mode": "block",
        "block_header": header_dict,
        "tx_count": len(txs),
        "coinbase": coinbase_info,
        "transactions": tx_reports,
        "block_stats": {
            "total_fees_sats": total_fees,
            "total_weight": total_weight_units,
            "avg_fee_rate_sat_vb": avg_fee_rate,
            "script_type_summary": script_type_counts,
        },
    }

    if not block.merkle_valid:
        result["ok"] = False
        result["error"] = {
            "code": "MERKLE_ROOT_MISMATCH",
            "message": (
                f"Computed merkle root {block.computed_merkle_root[::-1].hex()} "
                f"does not match header {block.header.merkle_root[::-1].hex()}"
            ),
        }

    return result


def _classify_output_type_fast(script: bytes) -> str:
    """Ultra-fast output script type classification (type string only, no payload)."""
    n = len(script)
    if n == 25 and script[0] == 0x76 and script[1] == 0xa9 and script[2] == 0x14 \
            and script[23] == 0x88 and script[24] == 0xac:
        return "p2pkh"
    if n == 23 and script[0] == 0xa9 and script[1] == 0x14 and script[22] == 0x87:
        return "p2sh"
    if n == 22 and script[0] == 0x00 and script[1] == 0x14:
        return "p2wpkh"
    if n == 34 and script[0] == 0x00 and script[1] == 0x20:
        return "p2wsh"
    if n == 34 and script[0] == 0x51 and script[1] == 0x20:
        return "p2tr"
    if n >= 1 and script[0] == 0x6a:
        return "op_return"
    return "unknown"


def _build_block_tx_report_with_prevouts(
    tx: Transaction,
    prevouts: list[dict],
    w,
) -> tuple[dict, dict]:
    """Build a lightweight tx report for block mode, with prevout/fee data.

    Returns (report_dict, output_type_counts) so the caller can accumulate
    script_type_summary without a separate classify pass.

    Accepts pre-computed WeightInfo to avoid redundant weight computation.
    """
    total_in = sum(int(p["value_sats"]) for p in prevouts)
    total_out = 0
    fee_sats: int
    fee_rate: float

    # Cache locals for hot loop
    _cos = classify_output_script
    _afc = address_from_classification
    _ci  = classify_input
    _htb = hex_to_bytes

    # Compute txid once
    txid_hex = tx.txid[::-1].hex()

    # Lightweight vin
    vin = []
    n_prevouts = len(prevouts)
    for i, inp in enumerate(tx.inputs):
        entry: dict = {
            "txid": inp.txid[::-1].hex(),
            "vout": inp.vout,
            "sequence": inp.sequence,
            "script_sig_hex": inp.script_sig.hex(),
            "witness": [wi.hex() for wi in inp.witness],
        }
        if i < n_prevouts:
            po = prevouts[i]
            # script_pubkey_hex from undo data is already a hex string;
            # bytes.fromhex is faster than our hex_to_bytes wrapper
            prevout_script = bytes.fromhex(po["script_pubkey_hex"])
            prevout_cls = _cos(prevout_script)
            entry["script_type"] = _ci(inp.script_sig, inp.witness, prevout_cls.script_type)
            entry["address"] = _afc(prevout_cls, "mainnet")
            entry["prevout"] = {
                "value_sats": int(po["value_sats"]),
                "script_pubkey_hex": po["script_pubkey_hex"],
            }
        else:
            entry["script_type"] = "unknown"
            entry["address"] = None
            entry["prevout"] = None
        vin.append(entry)

    # Lightweight vout — classify once, derive address, accumulate type counts
    vout = []
    out_type_counts: dict[str, int] = {}
    for i, out in enumerate(tx.outputs):
        cls = _cos(out.script_pubkey)
        st = cls.script_type
        out_type_counts[st] = out_type_counts.get(st, 0) + 1
        total_out += out.value
        vout.append({
            "n": i,
            "value_sats": out.value,
            "script_pubkey_hex": out.script_pubkey.hex(),
            "script_type": st,
            "address": _afc(cls, "mainnet"),
        })

    fee_sats = total_in - total_out
    fee_rate = round(fee_sats / w.vbytes, 2) if w.vbytes else 0.0

    report = {
        "ok": True,
        "txid": txid_hex,
        "version": tx.version,
        "locktime": tx.locktime,
        "size_bytes": w.size_bytes,
        "weight": w.weight,
        "vbytes": w.vbytes,
        "segwit": tx.is_segwit,
        "total_input_sats": total_in,
        "total_output_sats": total_out,
        "fee_sats": fee_sats,
        "fee_rate_sat_vb": fee_rate,
        "vin": vin,
        "vout": vout,
    }
    return report, out_type_counts


def _build_block_tx_report_light(tx: Transaction, w, is_coinbase: bool = False) -> dict:
    """Build a minimal tx report for block mode without full analysis.
    
    Accepts pre-computed WeightInfo to avoid redundant weight computation.
    """
    total_out = sum(o.value for o in tx.outputs)

    # Minimal vin
    vin = []
    script_type_str = "coinbase" if is_coinbase else "unknown"
    for inp in tx.inputs:
        entry = {
            "txid": inp.txid[::-1].hex(),
            "vout": inp.vout,
            "sequence": inp.sequence,
            "script_sig_hex": inp.script_sig.hex(),
            "witness": [wi.hex() for wi in inp.witness],
            "script_type": script_type_str,
            "address": None,
        }
        if is_coinbase:
            entry["prevout"] = {"value_sats": 0, "script_pubkey_hex": ""}
        else:
            entry["prevout"] = None
        vin.append(entry)

    # Minimal vout — classify once, derive address from classification
    vout = []
    for i, out in enumerate(tx.outputs):
        cls = classify_output_script(out.script_pubkey)
        vout.append({
            "n": i,
            "value_sats": out.value,
            "script_pubkey_hex": out.script_pubkey.hex(),
            "script_type": cls.script_type,
            "address": address_from_classification(cls, "mainnet"),
        })

    return {
        "ok": True,
        "txid": tx.txid[::-1].hex(),
        "version": tx.version,
        "locktime": tx.locktime,
        "size_bytes": w.size_bytes,
        "weight": w.weight,
        "vbytes": w.vbytes,
        "segwit": tx.is_segwit,
        "total_input_sats": None if not is_coinbase else 0,
        "total_output_sats": total_out,
        "fee_sats": None if not is_coinbase else 0,
        "fee_rate_sat_vb": None if not is_coinbase else 0,
        "vin": vin,
        "vout": vout,
    }


# ── BIP34 coinbase height decoder ─────────────────────────────────────────────

def _decode_bip34_height(script_sig: bytes) -> Optional[int]:
    """
    Decode the block height from a BIP34 coinbase scriptSig.
    The first push must be a minimal push of the height as a little-endian int.
    """
    if not script_sig:
        return None
    push_len = script_sig[0]
    if push_len == 0 or push_len > 0x4b:
        return None
    if len(script_sig) < 1 + push_len:
        return None
    height_bytes = script_sig[1 : 1 + push_len]
    return int.from_bytes(height_bytes, "little")
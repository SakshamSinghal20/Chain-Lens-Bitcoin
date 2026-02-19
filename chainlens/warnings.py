# chainlens/warnings.py
"""
Warning detection per spec:
  HIGH_FEE             — fee_sats > 1_000_000 OR fee_rate_sat_vb > 200
  DUST_OUTPUT          — any non-op_return output value < 546 sats
  UNKNOWN_OUTPUT_SCRIPT— any output has script_type == "unknown"
  RBF_SIGNALING        — rbf_signaling is True
"""
from __future__ import annotations


DUST_THRESHOLD = 546          # satoshis
HIGH_FEE_ABS   = 1_000_000   # satoshis
HIGH_FEE_RATE  = 200          # sat/vbyte


def detect_warnings(
    outputs_analysis: list[dict],
    fee_sats: int | None,
    fee_rate_sat_vb: float | None,
    rbf: bool,
) -> list[dict]:
    """
    Return a list of warning dicts: [{"code": "..."}].

    Args:
        outputs_analysis: list of vout dicts already built (with script_type, value_sats).
        fee_sats:         total fee in satoshis (or None if unknown).
        fee_rate_sat_vb:  fee rate in sat/vbyte (or None).
        rbf:              True if tx signals RBF.
    """
    warnings: list[dict] = []

    # HIGH_FEE
    if fee_sats is not None and fee_sats > HIGH_FEE_ABS:
        warnings.append({"code": "HIGH_FEE"})
    elif fee_rate_sat_vb is not None and fee_rate_sat_vb > HIGH_FEE_RATE:
        warnings.append({"code": "HIGH_FEE"})

    # DUST_OUTPUT + UNKNOWN_OUTPUT_SCRIPT
    for out in outputs_analysis:
        if out.get("script_type") != "op_return":
            if out.get("value_sats", 0) < DUST_THRESHOLD:
                if not any(w["code"] == "DUST_OUTPUT" for w in warnings):
                    warnings.append({"code": "DUST_OUTPUT"})
        if out.get("script_type") == "unknown":
            if not any(w["code"] == "UNKNOWN_OUTPUT_SCRIPT" for w in warnings):
                warnings.append({"code": "UNKNOWN_OUTPUT_SCRIPT"})

    # RBF_SIGNALING
    if rbf:
        warnings.append({"code": "RBF_SIGNALING"})

    return warnings
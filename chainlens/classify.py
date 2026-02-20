# chainlens/classify.py
"""
Script classification for inputs and outputs.

Output script types: p2pkh, p2sh, p2wpkh, p2wsh, p2tr, op_return, unknown
Input spend types:   p2pkh, p2sh-p2wpkh, p2sh-p2wsh, p2wpkh, p2wsh,
                     p2tr_keypath, p2tr_scriptpath, unknown
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Optional
from functools import lru_cache


@dataclass
class ScriptClassification:
    script_type: str         # lowercase type string per spec
    payload: Optional[bytes] # hash / program bytes for address derivation


# ── Output script patterns ─────────────────────────────────────────────────────
#
#  P2PKH:  OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
#          76 a9 14 <20 bytes> 88 ac
#
#  P2SH:   OP_HASH160 <20> OP_EQUAL
#          a9 14 <20 bytes> 87
#
#  P2WPKH: OP_0 <20>
#          00 14 <20 bytes>
#
#  P2WSH:  OP_0 <32>
#          00 20 <32 bytes>
#
#  P2TR:   OP_1 <32>
#          51 20 <32 bytes>
#
#  OP_RETURN: 6a ...

# Pre-create singletons for common non-payload results
_CLS_OP_RETURN = ScriptClassification("op_return", None)
_CLS_UNKNOWN = ScriptClassification("unknown", None)


@lru_cache(maxsize=65536)
def classify_output_script(script: bytes) -> ScriptClassification:
    """Classify a scriptPubKey and return its type + payload.
    
    Results are cached: in block mode the same scriptPubKey appears in
    many transactions (e.g. exchange outputs, mining pool addresses).
    """
    n = len(script)

    # P2PKH: 76 a9 14 <20> 88 ac
    if n == 25 and script[0] == 0x76 and script[1] == 0xa9 and script[2] == 0x14 \
            and script[23] == 0x88 and script[24] == 0xac:
        return ScriptClassification("p2pkh", script[3:23])

    # P2SH: a9 14 <20> 87
    if n == 23 and script[0] == 0xa9 and script[1] == 0x14 and script[22] == 0x87:
        return ScriptClassification("p2sh", script[2:22])

    # P2WPKH: 00 14 <20>
    if n == 22 and script[0] == 0x00 and script[1] == 0x14:
        return ScriptClassification("p2wpkh", script[2:])

    # P2WSH: 00 20 <32>
    if n == 34 and script[0] == 0x00 and script[1] == 0x20:
        return ScriptClassification("p2wsh", script[2:])

    # P2TR: 51 20 <32>
    if n == 34 and script[0] == 0x51 and script[1] == 0x20:
        return ScriptClassification("p2tr", script[2:])

    # OP_RETURN: 6a ...
    if n >= 1 and script[0] == 0x6a:
        return _CLS_OP_RETURN

    return _CLS_UNKNOWN


# ── Input spend-type classification ───────────────────────────────────────────

def classify_input(
    script_sig: bytes,
    witness: list[bytes],
    prevout_type: str,  # lowercase type from classify_output_script
) -> str:
    """
    Classify how an input is spending its prevout.
    Returns one of: p2pkh, p2sh-p2wpkh, p2sh-p2wsh, p2wpkh, p2wsh,
                    p2tr_keypath, p2tr_scriptpath, unknown
    """
    has_witness = len(witness) > 0

    # ── Native SegWit ─────────────────────────────────────────────────────────
    if prevout_type == "p2wpkh":
        # Native P2WPKH: empty scriptSig, 2-item witness [sig, pubkey]
        return "p2wpkh"

    if prevout_type == "p2wsh":
        # Native P2WSH: empty scriptSig, witness ends with witnessScript
        return "p2wsh"

    if prevout_type == "p2tr":
        # Taproot: keypath has 1 witness item (64/65 byte sig)
        #          scriptpath has >= 2 witness items (script + control block)
        if not has_witness:
            return "unknown"
        if len(witness) == 1:
            return "p2tr_keypath"
        # Annex: if last item starts with 0x50, strip it
        stack = witness[:-1] if (witness[-1][:1] == b"\x50") else witness
        if len(stack) >= 2:
            # Last item is control block, second-to-last is script
            return "p2tr_scriptpath"
        return "p2tr_keypath"

    # ── Legacy P2PKH ─────────────────────────────────────────────────────────
    if prevout_type == "p2pkh":
        return "p2pkh"

    # ── Nested SegWit (P2SH wrapping) ────────────────────────────────────────
    if prevout_type == "p2sh":
        if has_witness and script_sig:
            # Determine nested type from the redeem script (last push in scriptSig)
            redeem = _last_push(script_sig)
            if redeem is not None:
                rn = len(redeem)
                # P2SH-P2WPKH: 00 14 <20>
                if rn == 22 and redeem[0] == 0x00 and redeem[1] == 0x14:
                    return "p2sh-p2wpkh"
                # P2SH-P2WSH: 00 20 <32>
                if rn == 34 and redeem[0] == 0x00 and redeem[1] == 0x20:
                    return "p2sh-p2wsh"
        # Non-segwit P2SH spend (legacy multisig, etc.)
        return "unknown"

    # ── Fallback: infer from witness/scriptSig alone ──────────────────────────
    if has_witness and not script_sig:
        if len(witness) == 2:
            return "p2wpkh"
        return "p2wsh"

    if has_witness and script_sig:
        redeem = _last_push(script_sig)
        if redeem is not None:
            rn = len(redeem)
            if rn == 22 and redeem[0] == 0x00 and redeem[1] == 0x14:
                return "p2sh-p2wpkh"
            if rn == 34 and redeem[0] == 0x00 and redeem[1] == 0x20:
                return "p2sh-p2wsh"

    return "unknown"


def _last_push(script_sig: bytes) -> Optional[bytes]:
    """Extract the last data push from a scriptSig (the redeem/witness script)."""
    i = 0
    n = len(script_sig)
    last: Optional[bytes] = None

    while i < n:
        byte = script_sig[i]
        i += 1

        if byte == 0x00:
            last = b""
        elif 0x01 <= byte <= 0x4b:
            end = i + byte
            last = script_sig[i:end]
            i = end
        elif byte == 0x4c:  # OP_PUSHDATA1
            if i >= n:
                break
            push_len = script_sig[i]; i += 1
            last = script_sig[i : i + push_len]
            i += push_len
        elif byte == 0x4d:  # OP_PUSHDATA2
            if i + 2 > n:
                break
            push_len = int.from_bytes(script_sig[i : i + 2], "little"); i += 2
            last = script_sig[i : i + push_len]
            i += push_len
        elif byte == 0x4e:  # OP_PUSHDATA4
            if i + 4 > n:
                break
            push_len = int.from_bytes(script_sig[i : i + 4], "little"); i += 4
            last = script_sig[i : i + push_len]
            i += push_len
        else:
            # non-push opcode — skip (no data follows for regular opcodes)
            pass

    return last
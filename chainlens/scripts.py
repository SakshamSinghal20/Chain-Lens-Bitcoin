# chainlens/scripts.py
"""
Script disassembler and OP_RETURN payload decoder.

Spec requirements:
  - Opcodes use standard names (OP_DUP, OP_HASH160, OP_CHECKSIG, ...)
  - Data pushes: OP_PUSHBYTES_N <hex> for 0x01-0x4b
                 OP_PUSHDATA1 <hex> / OP_PUSHDATA2 <hex> / OP_PUSHDATA4 <hex>
  - OP_0 → "OP_0" (no data following)
  - OP_1 through OP_16 → "OP_1" .. "OP_16"
  - Empty script → "" (empty string)
  - Unknown opcodes → OP_UNKNOWN_0xNN
"""
from __future__ import annotations
from .opcodes import opcode_name, OP_RETURN, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4


def disassemble(script: bytes) -> str:
    """
    Disassemble a script into a human-readable ASM string.
    Returns "" for empty scripts.
    """
    if not script:
        return ""

    tokens: list[str] = []
    i = 0
    n = len(script)

    while i < n:
        byte = script[i]
        i += 1

        # ── OP_0 ─────────────────────────────────────────────────────────────
        if byte == 0x00:
            tokens.append("OP_0")

        # ── Direct data push (0x01 – 0x4b) ───────────────────────────────────
        elif 0x01 <= byte <= 0x4b:
            push_len = byte
            data = script[i : i + push_len]
            i += push_len
            tokens.append(f"OP_PUSHBYTES_{push_len} {data.hex()}")

        # ── OP_PUSHDATA1 ─────────────────────────────────────────────────────
        elif byte == OP_PUSHDATA1:
            if i >= n:
                tokens.append("OP_PUSHDATA1 <truncated>")
                break
            push_len = script[i]
            i += 1
            data = script[i : i + push_len]
            i += push_len
            tokens.append(f"OP_PUSHDATA1 {data.hex()}")

        # ── OP_PUSHDATA2 ─────────────────────────────────────────────────────
        elif byte == OP_PUSHDATA2:
            if i + 2 > n:
                tokens.append("OP_PUSHDATA2 <truncated>")
                break
            push_len = int.from_bytes(script[i : i + 2], "little")
            i += 2
            data = script[i : i + push_len]
            i += push_len
            tokens.append(f"OP_PUSHDATA2 {data.hex()}")

        # ── OP_PUSHDATA4 ─────────────────────────────────────────────────────
        elif byte == OP_PUSHDATA4:
            if i + 4 > n:
                tokens.append("OP_PUSHDATA4 <truncated>")
                break
            push_len = int.from_bytes(script[i : i + 4], "little")
            i += 4
            data = script[i : i + push_len]
            i += push_len
            tokens.append(f"OP_PUSHDATA4 {data.hex()}")

        # ── OP_1NEGATE ────────────────────────────────────────────────────────
        elif byte == 0x4f:
            tokens.append("OP_1NEGATE")

        # ── OP_1 through OP_16 ───────────────────────────────────────────────
        elif 0x51 <= byte <= 0x60:
            tokens.append(f"OP_{byte - 0x50}")

        # ── Everything else ─────────────────────────────────────────────────
        else:
            tokens.append(opcode_name(byte))

    return " ".join(tokens)


def decode_op_return(script: bytes) -> tuple[str, str | None, str]:
    """
    Decode an OP_RETURN script.

    Returns (op_return_data_hex, op_return_data_utf8, op_return_protocol).

    Handles:
      - bare OP_RETURN (no data) → ("", None or "", "unknown")
      - single direct push
      - OP_PUSHDATA1/2/4
      - multiple pushes (concatenated)
    """
    if not script or script[0] != OP_RETURN:
        return ("", None, "unknown")

    data_chunks: list[bytes] = []
    i = 1  # skip OP_RETURN
    n = len(script)

    while i < n:
        byte = script[i]
        i += 1

        if byte == 0x00:
            data_chunks.append(b"")
        elif 0x01 <= byte <= 0x4b:
            push_len = byte
            data_chunks.append(script[i : i + push_len])
            i += push_len
        elif byte == OP_PUSHDATA1:
            if i >= n:
                break
            push_len = script[i]; i += 1
            data_chunks.append(script[i : i + push_len])
            i += push_len
        elif byte == OP_PUSHDATA2:
            if i + 2 > n:
                break
            push_len = int.from_bytes(script[i : i + 2], "little"); i += 2
            data_chunks.append(script[i : i + push_len])
            i += push_len
        elif byte == OP_PUSHDATA4:
            if i + 4 > n:
                break
            push_len = int.from_bytes(script[i : i + 4], "little"); i += 4
            data_chunks.append(script[i : i + push_len])
            i += push_len
        # Other opcodes (e.g. OP_RESERVED) — skip
        else:
            pass

    raw = b"".join(data_chunks)
    hex_str = raw.hex()

    # UTF-8 decode
    try:
        utf8_str: str | None = raw.decode("utf-8")
    except UnicodeDecodeError:
        utf8_str = None

    # Protocol detection
    if hex_str.startswith("6f6d6e69"):
        protocol = "omni"
    elif hex_str.startswith("0109f91102"):
        protocol = "opentimestamps"
    else:
        protocol = "unknown"

    return (hex_str, utf8_str, protocol)
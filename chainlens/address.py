# chainlens/address.py
from __future__ import annotations
from typing import Optional
from .hash import double_sha256
from .errors import ChainLensError

# ── Base58 ────────────────────────────────────────────────────────────────────

_BASE58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    result = []
    while n > 0:
        n, remainder = divmod(n, 58)
        result.append(_BASE58_ALPHABET[remainder])
    # Leading zeros
    for byte in data:
        if byte == 0:
            result.append(_BASE58_ALPHABET[0])
        else:
            break
    return bytes(reversed(result)).decode("ascii")


def base58check_encode(version: int, payload: bytes) -> str:
    data = bytes([version]) + payload
    checksum = double_sha256(data)[:4]
    return _base58_encode(data + checksum)


def p2pkh_address(hash160: bytes, network: str = "mainnet") -> str:
    version = 0x00 if network == "mainnet" else 0x6F
    return base58check_encode(version, hash160)


def p2sh_address(hash160: bytes, network: str = "mainnet") -> str:
    version = 0x05 if network == "mainnet" else 0xC4
    return base58check_encode(version, hash160)


# ── Bech32 / Bech32m ──────────────────────────────────────────────────────────

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3


def _bech32_polymod(values: list[int]) -> int:
    GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_create_checksum(hrp: str, data: list[int], spec: int) -> list[int]:
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ spec
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]


def _convertbits(data: bytes, frombits: int, tobits: int) -> list[int]:
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = ((acc << frombits) | value) & 0xFFFFFFFF
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def bech32_encode(hrp: str, witness_version: int, witness_program: bytes) -> str:
    spec = _BECH32M_CONST if witness_version > 0 else _BECH32_CONST
    data = [witness_version] + _convertbits(witness_program, 8, 5)
    checksum = _bech32_create_checksum(hrp, data, spec)
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


def _hrp_for_network(network: str) -> str:
    return "bc" if network == "mainnet" else "tb"


def address_from_classification(cls, network: str = "mainnet") -> Optional[str]:
    """Generate an address from an already-classified script.
    
    This avoids re-classifying the script when the caller already has
    the ScriptClassification object.
    """
    hrp = _hrp_for_network(network)

    if cls.script_type == "p2pkh" and cls.payload:
        return p2pkh_address(cls.payload, network)
    elif cls.script_type == "p2sh" and cls.payload:
        return p2sh_address(cls.payload, network)
    elif cls.script_type == "p2wpkh" and cls.payload:
        return bech32_encode(hrp, 0, cls.payload)
    elif cls.script_type == "p2wsh" and cls.payload:
        return bech32_encode(hrp, 0, cls.payload)
    elif cls.script_type == "p2tr" and cls.payload:
        return bech32_encode(hrp, 1, cls.payload)
    return None


def script_to_address(script: bytes, network: str = "mainnet") -> Optional[str]:
    """Convert a scriptPubKey to an address string, or None if not addressable."""
    from .classify import classify_output_script
    cls = classify_output_script(script)
    return address_from_classification(cls, network)
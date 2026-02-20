# chainlens/address.py
from __future__ import annotations
from typing import Optional
from functools import lru_cache
from .hash import double_sha256
from .errors import ChainLensError

# ── Base58 ────────────────────────────────────────────────────────────────────

_BASE58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_CHARS = [chr(b) for b in _BASE58_ALPHABET]


def _base58_encode(data: bytes) -> str:
    """Optimized Base58 encoding using string accumulation."""
    n = int.from_bytes(data, "big")
    chars = _BASE58_CHARS
    result: list[str] = []
    _append = result.append
    while n > 0:
        n, remainder = divmod(n, 58)
        _append(chars[remainder])
    # Leading zeros
    for byte in data:
        if byte == 0:
            _append('1')
        else:
            break
    result.reverse()
    return ''.join(result)


@lru_cache(maxsize=65536)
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

# Pre-expand the HRP for both networks (constant)
_HRP_EXPAND_BC = [3, 3, 0, 2, 3]  # [ord('b')>>5, ord('c')>>5, 0, ord('b')&31, ord('c')&31]
_HRP_EXPAND_TB = [3, 3, 0, 20, 2]  # [ord('t')>>5, ord('b')>>5, 0, ord('t')&31, ord('b')&31]

# Pre-compute the GEN constants
_GEN0 = 0x3B6A57B2
_GEN1 = 0x26508E6D
_GEN2 = 0x1EA119FA
_GEN3 = 0x3D4233DD
_GEN4 = 0x2A1462B3


def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        if b & 1:  chk ^= _GEN0
        if b & 2:  chk ^= _GEN1
        if b & 4:  chk ^= _GEN2
        if b & 8:  chk ^= _GEN3
        if b & 16: chk ^= _GEN4
    return chk


def _bech32_create_checksum(hrp_expand: list[int], data: list[int], spec: int) -> list[int]:
    polymod = _bech32_polymod(hrp_expand + data + [0, 0, 0, 0, 0, 0]) ^ spec
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]


def _convertbits_8_to_5(data: bytes) -> list[int]:
    """Optimized convertbits specifically for 8-to-5 conversion (the only case we use)."""
    acc = 0
    bits = 0
    ret = []
    _append = ret.append
    for value in data:
        acc = ((acc << 8) | value) & 0xFFFFFFFF
        bits += 8
        while bits >= 5:
            bits -= 5
            _append((acc >> bits) & 31)
    if bits:
        _append((acc << (5 - bits)) & 31)
    return ret


@lru_cache(maxsize=65536)
def bech32_encode(hrp: str, witness_version: int, witness_program: bytes) -> str:
    """Encode a witness program as a bech32/bech32m address."""
    spec = _BECH32M_CONST if witness_version > 0 else _BECH32_CONST
    hrp_expand = _HRP_EXPAND_BC if hrp == "bc" else (
        _HRP_EXPAND_TB if hrp == "tb" else
        [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    )
    data = [witness_version] + _convertbits_8_to_5(witness_program)
    checksum = _bech32_create_checksum(hrp_expand, data, spec)
    charset = _BECH32_CHARSET
    return hrp + "1" + "".join(charset[d] for d in data + checksum)


def _hrp_for_network(network: str) -> str:
    return "bc" if network == "mainnet" else "tb"


@lru_cache(maxsize=65536)
def _address_from_type_payload(
    script_type: str, payload: Optional[bytes], network: str
) -> Optional[str]:
    """Cached address computation keyed on the minimal hashable state."""
    if payload is None:
        return None
    hrp = "bc" if network == "mainnet" else "tb"
    if script_type == "p2pkh":
        version = 0x00 if network == "mainnet" else 0x6F
        return base58check_encode(version, payload)
    elif script_type == "p2sh":
        version = 0x05 if network == "mainnet" else 0xC4
        return base58check_encode(version, payload)
    elif script_type == "p2wpkh":
        return bech32_encode(hrp, 0, payload)
    elif script_type == "p2wsh":
        return bech32_encode(hrp, 0, payload)
    elif script_type == "p2tr":
        return bech32_encode(hrp, 1, payload)
    return None


def address_from_classification(cls, network: str = "mainnet") -> Optional[str]:
    """Generate an address from an already-classified script."""
    st = cls.script_type
    if st == "unknown" or st == "op_return":
        return None
    return _address_from_type_payload(st, cls.payload, network)


def script_to_address(script: bytes, network: str = "mainnet") -> Optional[str]:
    """Convert a scriptPubKey to an address string, or None if not addressable."""
    from .classify import classify_output_script
    cls = classify_output_script(script)
    return address_from_classification(cls, network)
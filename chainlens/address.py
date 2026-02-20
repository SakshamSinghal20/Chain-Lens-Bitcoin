# chainlens/address.py
from __future__ import annotations
from typing import Optional
from functools import lru_cache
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


@lru_cache(maxsize=4096)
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

_GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]

# Pre-expand the HRP for both networks (constant, avoids repeated ord() calls)
_HRP_EXPAND_BC = [ord(x) >> 5 for x in "bc"] + [0] + [ord(x) & 31 for x in "bc"]
_HRP_EXPAND_TB = [ord(x) >> 5 for x in "tb"] + [0] + [ord(x) & 31 for x in "tb"]


def _bech32_polymod(values: list[int]) -> int:
    GEN0, GEN1, GEN2, GEN3, GEN4 = 0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        # Unrolled loop — avoids Python loop overhead for a fixed 5-element array
        if b & 1:  chk ^= GEN0
        if b & 2:  chk ^= GEN1
        if b & 4:  chk ^= GEN2
        if b & 8:  chk ^= GEN3
        if b & 16: chk ^= GEN4
    return chk


def _bech32_create_checksum(hrp_expand: list[int], data: list[int], spec: int) -> list[int]:
    values = hrp_expand + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ spec
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]


def _convertbits(data: bytes, frombits: int, tobits: int) -> list[int]:
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    mask32 = 0xFFFFFFFF
    for value in data:
        acc = ((acc << frombits) | value) & mask32
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


@lru_cache(maxsize=8192)
def bech32_encode(hrp: str, witness_version: int, witness_program: bytes) -> str:
    """Encode a witness program as a bech32/bech32m address.
    
    Results are heavily cached (LRU) since the same payload always produces the
    same address — eliminates redundant polymod/convertbits work in block mode.
    """
    spec = _BECH32M_CONST if witness_version > 0 else _BECH32_CONST
    # Use pre-expanded HRP to avoid repeated ord() calls
    hrp_expand = _HRP_EXPAND_BC if hrp == "bc" else (
        _HRP_EXPAND_TB if hrp == "tb" else
        [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    )
    data = [witness_version] + _convertbits(witness_program, 8, 5)
    checksum = _bech32_create_checksum(hrp_expand, data, spec)
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


def _hrp_for_network(network: str) -> str:
    return "bc" if network == "mainnet" else "tb"


@lru_cache(maxsize=16384)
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
    """Generate an address from an already-classified script.
    
    Delegates to a cached function keyed on (script_type, payload, network)
    so repeated calls with the same classification are O(1) after the first.
    """
    st = cls.script_type
    if st in ("unknown", "op_return"):
        return None
    return _address_from_type_payload(st, cls.payload, network)


def script_to_address(script: bytes, network: str = "mainnet") -> Optional[str]:
    """Convert a scriptPubKey to an address string, or None if not addressable."""
    from .classify import classify_output_script
    cls = classify_output_script(script)
    return address_from_classification(cls, network)
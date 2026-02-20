# chainlens/hash.py
from __future__ import annotations
import hashlib


# Cache the sha256 constructor for speed (avoids repeated attribute lookup)
_sha256 = hashlib.sha256


def sha256(data: bytes) -> bytes:
    return _sha256(data).digest()


def double_sha256(data: bytes) -> bytes:
    """SHA256(SHA256(data)) — used everywhere in Bitcoin."""
    return _sha256(_sha256(data).digest()).digest()


# Aliases used across the codebase
hash256 = double_sha256


def hash160(data: bytes) -> bytes:
    """RIPEMD160(SHA256(data))."""
    h = hashlib.new("ripemd160")
    h.update(_sha256(data).digest())
    return h.digest()
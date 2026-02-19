# chainlens/hash.py
from __future__ import annotations
import hashlib


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def double_sha256(data: bytes) -> bytes:
    """SHA256(SHA256(data)) — used everywhere in Bitcoin."""
    return sha256(sha256(data))


# Aliases used across the codebase
hash256 = double_sha256


def hash160(data: bytes) -> bytes:
    """RIPEMD160(SHA256(data))."""
    h = hashlib.new("ripemd160")
    h.update(sha256(data))
    return h.digest()
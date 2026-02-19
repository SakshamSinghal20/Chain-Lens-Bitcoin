# chainlens/utils.py
from __future__ import annotations
import struct
from .errors import ChainLensError


def hex_to_bytes(hex_str: str) -> bytes:
    """Decode a hex string to bytes, stripping optional 0x prefix."""
    if hex_str.startswith("0x") or hex_str.startswith("0X"):
        hex_str = hex_str[2:]
    try:
        return bytes.fromhex(hex_str)
    except ValueError as e:
        raise ChainLensError("INVALID_HEX", f"Invalid hex string: {e}") from e


class ByteReader:
    """High-performance cursor-based reader over a bytes buffer using memoryview."""

    __slots__ = ('_data', '_mv', '_pos', '_len', '_label')

    def __init__(self, data: bytes, label: str = "data") -> None:
        self._data = data
        self._mv = memoryview(data) if not isinstance(data, memoryview) else data
        self._pos = 0
        self._len = len(data)
        self._label = label

    # ── Properties ────────────────────────────────────────────────────────────

    @property
    def pos(self) -> int:
        return self._pos

    @property
    def remaining(self) -> int:
        return self._len - self._pos

    def is_exhausted(self) -> bool:
        return self._pos >= self._len

    # ── Low-level read ─────────────────────────────────────────────────────────

    def read(self, n: int) -> bytes:
        end = self._pos + n
        if end > self._len:
            raise ChainLensError(
                "TRUNCATED_DATA",
                f"{self._label}: need {n} bytes at offset {self._pos}, "
                f"only {self._len - self._pos} remain",
            )
        chunk = bytes(self._mv[self._pos:end])
        self._pos = end
        return chunk

    def skip(self, n: int) -> None:
        """Advance position by n bytes without copying data."""
        end = self._pos + n
        if end > self._len:
            raise ChainLensError(
                "TRUNCATED_DATA",
                f"{self._label}: need {n} bytes at offset {self._pos}, "
                f"only {self._len - self._pos} remain",
            )
        self._pos = end

    def peek(self, n: int) -> bytes:
        end = self._pos + n
        if end > self._len:
            raise ChainLensError(
                "TRUNCATED_DATA",
                f"{self._label}: cannot peek {n} bytes at offset {self._pos}",
            )
        return bytes(self._mv[self._pos:end])

    # ── Typed reads (using struct for speed) ──────────────────────────────────

    def read_u8(self) -> int:
        p = self._pos
        if p >= self._len:
            raise ChainLensError("TRUNCATED_DATA", f"{self._label}: need 1 byte at {p}")
        val = self._data[p]
        self._pos = p + 1
        return val

    def read_u16_le(self) -> int:
        p = self._pos
        end = p + 2
        if end > self._len:
            raise ChainLensError("TRUNCATED_DATA", f"{self._label}: need 2 bytes at {p}")
        val = struct.unpack_from('<H', self._data, p)[0]
        self._pos = end
        return val

    def read_u32_le(self) -> int:
        p = self._pos
        end = p + 4
        if end > self._len:
            raise ChainLensError("TRUNCATED_DATA", f"{self._label}: need 4 bytes at {p}")
        val = struct.unpack_from('<I', self._data, p)[0]
        self._pos = end
        return val

    def read_i32_le(self) -> int:
        p = self._pos
        end = p + 4
        if end > self._len:
            raise ChainLensError("TRUNCATED_DATA", f"{self._label}: need 4 bytes at {p}")
        val = struct.unpack_from('<i', self._data, p)[0]
        self._pos = end
        return val

    def read_u64_le(self) -> int:
        p = self._pos
        end = p + 8
        if end > self._len:
            raise ChainLensError("TRUNCATED_DATA", f"{self._label}: need 8 bytes at {p}")
        val = struct.unpack_from('<Q', self._data, p)[0]
        self._pos = end
        return val

    def read_i64_le(self) -> int:
        p = self._pos
        end = p + 8
        if end > self._len:
            raise ChainLensError("TRUNCATED_DATA", f"{self._label}: need 8 bytes at {p}")
        val = struct.unpack_from('<q', self._data, p)[0]
        self._pos = end
        return val

    def read_varint(self) -> int:
        """Read a Bitcoin-style variable-length integer (optimized)."""
        p = self._pos
        if p >= self._len:
            raise ChainLensError("TRUNCATED_DATA", f"{self._label}: need varint at {p}")
        first = self._data[p]
        p += 1
        if first < 0xFD:
            self._pos = p
            return first
        elif first == 0xFD:
            if p + 2 > self._len:
                raise ChainLensError("TRUNCATED_DATA", f"{self._label}: need 2 bytes for varint at {p}")
            val = struct.unpack_from('<H', self._data, p)[0]
            self._pos = p + 2
            return val
        elif first == 0xFE:
            if p + 4 > self._len:
                raise ChainLensError("TRUNCATED_DATA", f"{self._label}: need 4 bytes for varint at {p}")
            val = struct.unpack_from('<I', self._data, p)[0]
            self._pos = p + 4
            return val
        else:
            if p + 8 > self._len:
                raise ChainLensError("TRUNCATED_DATA", f"{self._label}: need 8 bytes for varint at {p}")
            val = struct.unpack_from('<Q', self._data, p)[0]
            self._pos = p + 8
            return val

    def read_bytes_with_varint_prefix(self) -> bytes:
        """Read a length-prefixed byte array."""
        length = self.read_varint()
        return self.read(length)

    # ── Snapshot / slice ──────────────────────────────────────────────────────

    def snapshot(self) -> int:
        """Return current position (for later slice)."""
        return self._pos

    def slice_from(self, start: int) -> bytes:
        """Return slice of underlying buffer from start to current position."""
        return self._data[start:self._pos]

    def sub_reader(self, length: int, label: str = "") -> "ByteReader":
        """Return a new ByteReader over the next `length` bytes."""
        data = self.read(length)
        return ByteReader(data, label or self._label)

    def __len__(self) -> int:
        return self._len
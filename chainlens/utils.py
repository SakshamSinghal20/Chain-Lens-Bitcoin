# chainlens/utils.py
from __future__ import annotations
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
    """Cursor-based reader over a bytes buffer."""

    def __init__(self, data: bytes, label: str = "data") -> None:
        self._data = data
        self._pos = 0
        self._label = label

    # ── Properties ────────────────────────────────────────────────────────────

    @property
    def pos(self) -> int:
        return self._pos

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def is_exhausted(self) -> bool:
        return self._pos >= len(self._data)

    # ── Low-level read ─────────────────────────────────────────────────────────

    def read(self, n: int) -> bytes:
        if self._pos + n > len(self._data):
            raise ChainLensError(
                "TRUNCATED_DATA",
                f"{self._label}: need {n} bytes at offset {self._pos}, "
                f"only {self.remaining} remain",
            )
        chunk = self._data[self._pos : self._pos + n]
        self._pos += n
        return chunk

    def peek(self, n: int) -> bytes:
        if self._pos + n > len(self._data):
            raise ChainLensError(
                "TRUNCATED_DATA",
                f"{self._label}: cannot peek {n} bytes at offset {self._pos}",
            )
        return self._data[self._pos : self._pos + n]

    # ── Typed reads ───────────────────────────────────────────────────────────

    def read_u8(self) -> int:
        return int.from_bytes(self.read(1), "little")

    def read_u16_le(self) -> int:
        return int.from_bytes(self.read(2), "little")

    def read_u32_le(self) -> int:
        return int.from_bytes(self.read(4), "little")

    def read_i32_le(self) -> int:
        return int.from_bytes(self.read(4), "little", signed=True)

    def read_u64_le(self) -> int:
        return int.from_bytes(self.read(8), "little")

    def read_i64_le(self) -> int:
        return int.from_bytes(self.read(8), "little", signed=True)

    def read_varint(self) -> int:
        """Read a Bitcoin-style variable-length integer."""
        first = self.read_u8()
        if first < 0xFD:
            return first
        elif first == 0xFD:
            return self.read_u16_le()
        elif first == 0xFE:
            return self.read_u32_le()
        else:  # 0xFF
            return self.read_u64_le()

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
        return self._data[start : self._pos]

    def sub_reader(self, length: int, label: str = "") -> "ByteReader":
        """Return a new ByteReader over the next `length` bytes."""
        data = self.read(length)
        return ByteReader(data, label or self._label)

    def __len__(self) -> int:
        return len(self._data)
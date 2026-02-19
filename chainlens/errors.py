# chainlens/errors.py
from __future__ import annotations


class ChainLensError(Exception):
    """Structured error for ChainLens operations."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def to_dict(self) -> dict:
        return {
            "ok": False,
            "error": {
                "code": self.code,
                "message": self.message,
            },
        }

    def __repr__(self) -> str:
        return f"ChainLensError(code={self.code!r}, message={self.message!r})"
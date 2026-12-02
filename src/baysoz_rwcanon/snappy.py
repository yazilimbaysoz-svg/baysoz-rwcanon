"""Snappy block-format decompression and a literal-only encoder.

The Prometheus Remote-Write specification mandates Google Snappy block format,
not the framed stream format. This module implements the block decoder with
explicit resource bounds. Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

DEFAULT_MAX_OUTPUT = 256 * 1024 * 1024


class SnappyError(ValueError):
    """Raised when a Snappy block is malformed or exceeds a bound."""

    def __init__(self, message: str, code: str = "RW101") -> None:
        super().__init__(message)
        self.code = code


def _read_varint(data: bytes, pos: int, *, limit: int | None = None) -> tuple[int, int]:
    result = 0
    shift = 0
    start = pos
    stop = len(data) if limit is None else min(len(data), limit)
    while True:
        if pos >= stop:
            raise SnappyError(f"truncated varint at offset {start}")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise SnappyError(f"overlong varint at offset {start}")


def _copy(output: bytearray, offset: int, length: int, declared: int) -> None:
    if offset <= 0:
        raise SnappyError("copy offset must be positive")
    if offset > len(output):
        raise SnappyError(
            f"copy offset {offset} exceeds produced output {len(output)}"
        )
    if len(output) + length > declared:
        raise SnappyError("copy exceeds declared uncompressed size")
    start = len(output) - offset
    if offset >= length:
        output += output[start : start + length]
        return
    pattern = bytes(output[start:])
    repeats, remainder = divmod(length, offset)
    output += pattern * repeats + pattern[:remainder]


def decompress(data: bytes, *, max_output: int = DEFAULT_MAX_OUTPUT) -> bytes:
    """Decompress a Snappy block with strict validation."""

    if max_output < 0:
        raise SnappyError("max_output must not be negative")
    if not data:
        raise SnappyError("empty Snappy block", code="RW105")
    declared, pos = _read_varint(data, 0)
    if declared > max_output:
        raise SnappyError(
            f"declared uncompressed size {declared} exceeds limit {max_output}",
            code="RW103",
        )
    output = bytearray()
    total = len(data)
    while pos < total:
        tag = data[pos]
        pos += 1
        kind = tag & 0x03
        if kind == 0:
            length = tag >> 2
            if length < 60:
                length += 1
            else:
                extra = length - 59
                if pos + extra > total:
                    raise SnappyError("truncated literal length")
                length = int.from_bytes(data[pos : pos + extra], "little") + 1
                pos += extra
            if pos + length > total:
                raise SnappyError("truncated literal payload")
            if len(output) + length > declared:
                raise SnappyError("literal exceeds declared uncompressed size")
            output += data[pos : pos + length]
            pos += length
        elif kind == 1:
            if pos >= total:
                raise SnappyError("truncated copy-1 offset")
            length = ((tag >> 2) & 0x07) + 4
            offset = ((tag >> 5) << 8) | data[pos]
            pos += 1
            _copy(output, offset, length, declared)
        elif kind == 2:
            if pos + 2 > total:
                raise SnappyError("truncated copy-2 offset")
            length = (tag >> 2) + 1
            offset = int.from_bytes(data[pos : pos + 2], "little")
            pos += 2
            _copy(output, offset, length, declared)
        else:
            if pos + 4 > total:
                raise SnappyError("truncated copy-4 offset")
            length = (tag >> 2) + 1
            offset = int.from_bytes(data[pos : pos + 4], "little")
            pos += 4
            _copy(output, offset, length, declared)
    if len(output) != declared:
        raise SnappyError(
            f"decompressed size {len(output)} does not match declared {declared}",
            code="RW102",
        )
    return bytes(output)


def _encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("varint value must not be negative")
    output = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            output.append(byte | 0x80)
        else:
            output.append(byte)
            return bytes(output)


def compress_literal(data: bytes) -> bytes:
    """Return a valid Snappy block containing only literal chunks.

    This encoder is intentionally simple. It exists so tests, examples, and
    operators can build uncompressed-equivalent fixtures without native Snappy
    libraries.
    """

    output = bytearray(_encode_varint(len(data)))
    position = 0
    total = len(data)
    while position < total:
        chunk = data[position : position + 65536]
        length = len(chunk)
        encoded = length - 1
        if encoded < 60:
            output.append(encoded << 2)
        else:
            width = max(1, (encoded.bit_length() + 7) // 8)
            output.append((59 + width) << 2)
            output += encoded.to_bytes(width, "little")
        output += chunk
        position += length
    return bytes(output)

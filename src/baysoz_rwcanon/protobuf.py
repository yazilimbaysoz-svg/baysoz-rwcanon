"""Strict Protocol Buffers wire reader for Remote-Write payloads.

No generated code, no third-party runtime. Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass

WIRE_VARINT = 0
WIRE_FIXED64 = 1
WIRE_LENGTH = 2
WIRE_FIXED32 = 5

MAX_FIELDS = 100_000


class ProtoError(ValueError):
    """Raised when the protobuf wire stream is malformed."""


@dataclass(frozen=True, slots=True)
class Field:
    number: int
    wire_type: int
    value: int | bytes
    offset: int


def read_varint(data: bytes, pos: int, *, end: int | None = None) -> tuple[int, int]:
    stop = len(data) if end is None else min(len(data), end)
    result = 0
    shift = 0
    start = pos
    while True:
        if pos >= stop:
            raise ProtoError(f"truncated varint at offset {start}")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            if shift == 63 and byte > 1:
                raise ProtoError(f"varint overflow at offset {start}")
            return result, pos
        shift += 7
        if shift >= 64:
            raise ProtoError(f"overlong varint at offset {start}")


def to_int64(value: int) -> int:
    if value >= 1 << 63:
        return value - (1 << 64)
    return value


def to_uint32(value: int) -> int:
    return value & 0xFFFFFFFF


def zigzag(value: int) -> int:
    return (value >> 1) ^ -(value & 1)


def iter_fields(
    data: bytes,
    *,
    max_fields: int = MAX_FIELDS,
) -> Iterator[Field]:
    pos = 0
    count = 0
    total = len(data)
    while pos < total:
        key, pos = read_varint(data, pos)
        number = key >> 3
        wire_type = key & 0x07
        if number == 0:
            raise ProtoError("field number 0 is invalid")
        offset = pos
        if wire_type == WIRE_VARINT:
            value, pos = read_varint(data, pos)
        elif wire_type == WIRE_FIXED64:
            if pos + 8 > total:
                raise ProtoError(f"truncated fixed64 field {number}")
            value = data[pos : pos + 8]
            pos += 8
        elif wire_type == WIRE_LENGTH:
            length, pos = read_varint(data, pos)
            if length > total - pos:
                raise ProtoError(
                    f"length-delimited field {number} declares {length} bytes "
                    f"with only {total - pos} available"
                )
            value = data[pos : pos + length]
            pos += length
        elif wire_type == WIRE_FIXED32:
            if pos + 4 > total:
                raise ProtoError(f"truncated fixed32 field {number}")
            value = data[pos : pos + 4]
            pos += 4
        else:
            raise ProtoError(f"unsupported wire type {wire_type} for field {number}")
        count += 1
        if count > max_fields:
            raise ProtoError(f"field count exceeds limit {max_fields}")
        yield Field(number=number, wire_type=wire_type, value=value, offset=offset)


def decode_double(value: bytes) -> float:
    if len(value) != 8:
        raise ProtoError("fixed64 value is not 8 bytes")
    return struct.unpack("<d", value)[0]


def decode_float(value: bytes) -> float:
    if len(value) != 4:
        raise ProtoError("fixed32 value is not 4 bytes")
    return struct.unpack("<f", value)[0]


def decode_string(value: bytes) -> str:
    return value.decode("utf-8")


def unpack_varints(field: Field, *, signed: bool = False) -> list[int]:
    if field.wire_type == WIRE_VARINT:
        if not isinstance(field.value, int):
            raise ProtoError(f"field {field.number} is not a varint")
        raw = [field.value]
    elif field.wire_type == WIRE_LENGTH:
        if not isinstance(field.value, bytes):
            raise ProtoError(f"field {field.number} is not length-delimited")
        raw = []
        pos = 0
        end = len(field.value)
        while pos < end:
            value, pos = read_varint(field.value, pos, end=end)
            raw.append(value)
    else:
        raise ProtoError(
            f"field {field.number} has wire type {field.wire_type}, expected varint"
        )
    if signed:
        return [zigzag(item) for item in raw]
    return raw


def unpack_fixed64(field: Field) -> list[bytes]:
    if field.wire_type == WIRE_FIXED64:
        if not isinstance(field.value, bytes) or len(field.value) != 8:
            raise ProtoError(f"field {field.number} is not a valid fixed64")
        return [field.value]
    if field.wire_type == WIRE_LENGTH:
        if not isinstance(field.value, bytes):
            raise ProtoError(f"field {field.number} is not length-delimited")
        if len(field.value) % 8 != 0:
            raise ProtoError(
                f"packed fixed64 field {field.number} length {len(field.value)} "
                "is not a multiple of 8"
            )
        return [
            field.value[index : index + 8]
            for index in range(0, len(field.value), 8)
        ]
    raise ProtoError(
        f"field {field.number} has wire type {field.wire_type}, expected fixed64"
    )


def unpack_fixed32(field: Field) -> list[bytes]:
    if field.wire_type == WIRE_FIXED32:
        if not isinstance(field.value, bytes) or len(field.value) != 4:
            raise ProtoError(f"field {field.number} is not a valid fixed32")
        return [field.value]
    if field.wire_type == WIRE_LENGTH:
        if not isinstance(field.value, bytes):
            raise ProtoError(f"field {field.number} is not length-delimited")
        if len(field.value) % 4 != 0:
            raise ProtoError(
                f"packed fixed32 field {field.number} length {len(field.value)} "
                "is not a multiple of 4"
            )
        return [
            field.value[index : index + 4]
            for index in range(0, len(field.value), 4)
        ]
    raise ProtoError(
        f"field {field.number} has wire type {field.wire_type}, expected fixed32"
    )

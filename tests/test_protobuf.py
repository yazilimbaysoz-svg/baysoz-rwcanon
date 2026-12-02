"""Protobuf wire reader tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import struct

import pytest

from baysoz_rwcanon import protobuf as pb
from tests.helpers import f_double, f_varint, packed_varints, varint


@pytest.mark.parametrize("value", [0, 1, 127, 128, 300, 2**63 - 1, 2**64 - 1])
def test_varint_roundtrip(value: int) -> None:
    decoded, position = pb.read_varint(varint(value), 0)
    assert decoded == value
    assert position == len(varint(value))


def test_int64_conversion() -> None:
    assert pb.to_int64(2**64 - 1) == -1
    assert pb.to_int64(2**63) == -(2**63)
    assert pb.to_int64(1) == 1


def test_zigzag() -> None:
    assert pb.zigzag(0) == 0
    assert pb.zigzag(1) == -1
    assert pb.zigzag(2) == 1
    assert pb.zigzag(3) == -2
    assert pb.zigzag(105) == -53


def test_iter_fields_mixed_types() -> None:
    payload = f_varint(1, 7) + f_double(2, 1.5) + packed_varints(3, [1, 2, 3])
    fields = list(pb.iter_fields(payload))
    assert [field.number for field in fields] == [1, 2, 3]
    assert fields[0].value == 7
    assert pb.decode_double(fields[1].value) == 1.5
    assert pb.unpack_varints(fields[2]) == [1, 2, 3]


def test_field_number_zero_is_rejected() -> None:
    with pytest.raises(pb.ProtoError):
        list(pb.iter_fields(b"\x00"))


def test_group_wire_type_is_rejected() -> None:
    with pytest.raises(pb.ProtoError):
        list(pb.iter_fields(b"\x0b"))


def test_unknown_wire_type_is_rejected() -> None:
    with pytest.raises(pb.ProtoError):
        list(pb.iter_fields(b"\x0e"))


def test_truncated_fixed64_is_rejected() -> None:
    with pytest.raises(pb.ProtoError):
        list(pb.iter_fields(b"\x09\x00"))


def test_truncated_fixed32_is_rejected() -> None:
    with pytest.raises(pb.ProtoError):
        list(pb.iter_fields(b"\x2d\x00"))


def test_truncated_length_delimited_is_rejected() -> None:
    with pytest.raises(pb.ProtoError):
        list(pb.iter_fields(b"\x12\x05ab"))


def test_truncated_varint_is_rejected() -> None:
    with pytest.raises(pb.ProtoError):
        pb.read_varint(b"\x80", 0)


def test_overlong_varint_is_rejected() -> None:
    with pytest.raises(pb.ProtoError):
        pb.read_varint(b"\xff" * 11, 0)


def test_field_count_limit() -> None:
    payload = b"".join(f_varint(1, index) for index in range(5))
    with pytest.raises(pb.ProtoError):
        list(pb.iter_fields(payload, max_fields=3))


def test_packed_and_unpacked_varints() -> None:
    packed = list(pb.iter_fields(packed_varints(5, [4, 5, 6])))[0]
    unpacked = list(pb.iter_fields(f_varint(5, 4) + f_varint(5, 5)))[0]
    assert pb.unpack_varints(packed) == [4, 5, 6]
    assert pb.unpack_varints(unpacked) == [4]


def test_packed_fixed64_length_mismatch() -> None:
    field = list(pb.iter_fields(b"\x0a\x03abc"))[0]
    with pytest.raises(pb.ProtoError):
        pb.unpack_fixed64(field)


def test_packed_fixed32_length_mismatch() -> None:
    field = list(pb.iter_fields(b"\x0a\x03abc"))[0]
    with pytest.raises(pb.ProtoError):
        pb.unpack_fixed32(field)


def test_fixed64_roundtrip() -> None:
    field = list(pb.iter_fields(f_double(2, 3.25)))[0]
    assert struct.unpack("<d", field.value)[0] == 3.25

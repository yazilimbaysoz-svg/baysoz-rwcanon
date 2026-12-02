"""Snappy decoder tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import pytest

from baysoz_rwcanon.snappy import SnappyError, compress_literal, decompress


@pytest.mark.parametrize(
    "size",
    [0, 1, 59, 60, 61, 255, 65535, 65536, 70000],
)
def test_literal_roundtrip_sizes(size: int) -> None:
    data = bytes((index * 37 + 11) % 256 for index in range(size))
    block = compress_literal(data)
    assert decompress(block) == data


def test_empty_payload_is_rejected() -> None:
    with pytest.raises(SnappyError) as caught:
        decompress(b"")
    assert caught.value.code == "RW105"


def test_overlapping_copy_replicates_pattern() -> None:
    block = b"\x0c" + bytes([(3 - 1) << 2]) + b"abc" + bytes([(5 << 2) | 1, 3])
    assert decompress(block) == b"abcabcabcabc"


def test_copy_two_and_four_byte_offsets() -> None:
    declared = 9
    literal = bytes([(5 - 1) << 2]) + b"hello"
    copy2 = bytes([((4 - 1) << 2) | 2]) + b"\x05\x00"
    assert decompress(bytes([declared]) + literal + copy2) == b"hellohell"

    declared = 12
    literal = bytes([(8 - 1) << 2]) + b"abcdefgh"
    copy4 = bytes([((4 - 1) << 2) | 3]) + b"\x08\x00\x00\x00"
    assert decompress(bytes([declared]) + literal + copy4) == b"abcdefghabcd"


def test_declared_size_limit() -> None:
    with pytest.raises(SnappyError) as caught:
        decompress(b"\x80\x01", max_output=10)
    assert caught.value.code == "RW103"


def test_declared_size_mismatch() -> None:
    with pytest.raises(SnappyError) as caught:
        decompress(b"\x05" + bytes([(1 - 1) << 2]) + b"a")
    assert caught.value.code == "RW102"


def test_zero_copy_offset_is_rejected() -> None:
    block = b"\x05" + bytes([(1 - 1) << 2]) + b"a" + bytes([(4 - 1) << 2 | 1, 0])
    with pytest.raises(SnappyError):
        decompress(block)


def test_copy_offset_beyond_output_is_rejected() -> None:
    block = b"\x05" + bytes([(1 - 1) << 2]) + b"a" + bytes([(4 - 1) << 2 | 1, 5])
    with pytest.raises(SnappyError):
        decompress(block)


def test_truncated_literal_payload_is_rejected() -> None:
    block = b"\x05" + bytes([(5 - 1) << 2]) + b"ab"
    with pytest.raises(SnappyError):
        decompress(block)


def test_truncated_extended_literal_length_is_rejected() -> None:
    block = b"\x64" + b"\x3c"
    with pytest.raises(SnappyError):
        decompress(block)


def test_truncated_copy_offsets_are_rejected() -> None:
    with pytest.raises(SnappyError):
        decompress(b"\x05" + bytes([(4 - 1) << 2 | 1]))
    with pytest.raises(SnappyError):
        decompress(b"\x05" + bytes([(4 - 1) << 2 | 2, 1]))
    with pytest.raises(SnappyError):
        decompress(b"\x05" + bytes([(4 - 1) << 2 | 3, 1, 0]))


def test_overlong_preamble_varint_is_rejected() -> None:
    with pytest.raises(SnappyError):
        decompress(b"\x80" * 12)


def test_negative_max_output_is_rejected() -> None:
    with pytest.raises(SnappyError):
        decompress(b"\x00", max_output=-1)

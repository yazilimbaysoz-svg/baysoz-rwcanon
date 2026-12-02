"""Binary fixture builders for baysoz-rwcanon tests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import struct

from baysoz_rwcanon.snappy import compress_literal

MASK64 = (1 << 64) - 1


def varint(value: int) -> bytes:
    if value < 0:
        value &= MASK64
    output = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            output.append(byte | 0x80)
        else:
            output.append(byte)
            return bytes(output)


def key(field: int, wire: int) -> bytes:
    return varint((field << 3) | wire)


def f_varint(field: int, value: int) -> bytes:
    return key(field, 0) + varint(value)


def f_svarint(field: int, value: int) -> bytes:
    zigzag = (value << 1) ^ (value >> 63)
    return f_varint(field, zigzag)


def f_fixed64(field: int, data: bytes) -> bytes:
    if len(data) != 8:
        raise ValueError("fixed64 requires 8 bytes")
    return key(field, 1) + data


def f_double(field: int, value: float) -> bytes:
    return f_fixed64(field, struct.pack("<d", value))


def f_len(field: int, data: bytes) -> bytes:
    return key(field, 2) + varint(len(data)) + data


def f_string(field: int, value: str) -> bytes:
    return f_len(field, value.encode("utf-8"))


def packed_varints(field: int, values: list[int] | tuple[int, ...]) -> bytes:
    return f_len(field, b"".join(varint(value) for value in values))


def packed_svarints(field: int, values: list[int] | tuple[int, ...]) -> bytes:
    return f_len(field, b"".join(varint((value << 1) ^ (value >> 63)) for value in values))


def packed_doubles(field: int, values: list[float] | tuple[float, ...]) -> bytes:
    return f_len(field, b"".join(struct.pack("<d", value) for value in values))


def label(name: str, value: str) -> bytes:
    return f_string(1, name) + f_string(2, value)


def v1_sample(value: float, timestamp: int, start_timestamp: int = 0) -> bytes:
    parts = [f_double(1, value), f_varint(2, timestamp)]
    if start_timestamp:
        parts.append(f_varint(3, start_timestamp))
    return b"".join(parts)


def v1_exemplar(labels: list[bytes], value: float, timestamp: int) -> bytes:
    parts = [f_len(1, item) for item in labels]
    parts.append(f_double(2, value))
    parts.append(f_varint(3, timestamp))
    return b"".join(parts)


def bucket_span(offset: int, length: int) -> bytes:
    return f_svarint(1, offset) + f_varint(2, length)


def histogram_message(
    *,
    count_int: int | None = None,
    count_float: float | None = None,
    sum_value: float = 0.0,
    schema: int = 0,
    zero_threshold: float = 0.0,
    zero_count_int: int | None = None,
    zero_count_float: float | None = None,
    negative_spans: tuple[tuple[int, int], ...] = (),
    negative_deltas: tuple[int, ...] = (),
    negative_counts: tuple[float, ...] = (),
    positive_spans: tuple[tuple[int, int], ...] = (),
    positive_deltas: tuple[int, ...] = (),
    positive_counts: tuple[float, ...] = (),
    reset_hint: int = 0,
    timestamp: int = 1_700_000_000_000,
    custom_values: tuple[float, ...] = (),
    start_timestamp: int = 0,
) -> bytes:
    parts: list[bytes] = []
    if count_int is not None:
        parts.append(f_varint(1, count_int))
    if count_float is not None:
        parts.append(f_double(2, count_float))
    parts.append(f_double(3, sum_value))
    parts.append(f_svarint(4, schema))
    parts.append(f_double(5, zero_threshold))
    if zero_count_int is not None:
        parts.append(f_varint(6, zero_count_int))
    if zero_count_float is not None:
        parts.append(f_double(7, zero_count_float))
    parts.extend(f_len(8, bucket_span(offset, length)) for offset, length in negative_spans)
    if negative_deltas:
        parts.append(packed_svarints(9, negative_deltas))
    if negative_counts:
        parts.append(packed_doubles(10, negative_counts))
    parts.extend(f_len(11, bucket_span(offset, length)) for offset, length in positive_spans)
    if positive_deltas:
        parts.append(packed_svarints(12, positive_deltas))
    if positive_counts:
        parts.append(packed_doubles(13, positive_counts))
    parts.append(f_varint(14, reset_hint))
    parts.append(f_varint(15, timestamp))
    if custom_values:
        parts.append(packed_doubles(16, custom_values))
    if start_timestamp:
        parts.append(f_varint(17, start_timestamp))
    return b"".join(parts)


def v1_timeseries(
    labels: list[bytes],
    samples: list[bytes] | None = None,
    exemplars: list[bytes] | None = None,
    histograms: list[bytes] | None = None,
) -> bytes:
    parts = [f_len(1, item) for item in labels]
    parts.extend(f_len(2, item) for item in (samples or []))
    parts.extend(f_len(3, item) for item in (exemplars or []))
    parts.extend(f_len(4, item) for item in (histograms or []))
    return b"".join(parts)


def v1_metadata(
    metric_type: int,
    family_name: str,
    help_text: str = "",
    unit: str = "",
) -> bytes:
    return (
        f_varint(1, metric_type)
        + f_string(2, family_name)
        + f_string(4, help_text)
        + f_string(5, unit)
    )


def v1_request(
    timeseries: list[bytes],
    metadata: list[bytes] | None = None,
) -> bytes:
    parts = [f_len(1, item) for item in timeseries]
    parts.extend(f_len(3, item) for item in (metadata or []))
    return b"".join(parts)


def v2_sample(value: float, timestamp: int, start_timestamp: int = 0) -> bytes:
    parts = [f_double(1, value), f_varint(2, timestamp)]
    if start_timestamp:
        parts.append(f_varint(3, start_timestamp))
    return b"".join(parts)


def v2_exemplar(label_refs: list[int], value: float, timestamp: int) -> bytes:
    return (
        packed_varints(1, label_refs)
        + f_double(2, value)
        + f_varint(3, timestamp)
    )


def v2_metadata(metric_type: int, help_ref: int = 0, unit_ref: int = 0) -> bytes:
    return f_varint(1, metric_type) + f_varint(3, help_ref) + f_varint(4, unit_ref)


def v2_timeseries(
    label_refs: list[int],
    samples: list[bytes] | None = None,
    histograms: list[bytes] | None = None,
    exemplars: list[bytes] | None = None,
    metadata: bytes | None = None,
) -> bytes:
    parts = [packed_varints(1, label_refs)]
    parts.extend(f_len(2, item) for item in (samples or []))
    parts.extend(f_len(3, item) for item in (histograms or []))
    parts.extend(f_len(4, item) for item in (exemplars or []))
    if metadata is not None:
        parts.append(f_len(5, metadata))
    return b"".join(parts)


def v2_request(symbols: list[str], timeseries: list[bytes]) -> bytes:
    parts = [f_string(4, symbol) for symbol in symbols]
    parts.extend(f_len(5, item) for item in timeseries)
    return b"".join(parts)


def pack(raw: bytes) -> bytes:
    return compress_literal(raw)


def basic_symbols(metric: str = "http_requests_total") -> list[str]:
    return ["", "__name__", metric, "job", "api", "trace_id", "abc123", "help text"]


def run(raw: bytes, **config_kwargs: object):
    from baysoz_rwcanon.decode import analyze
    from baysoz_rwcanon.model import Config

    return analyze(pack(raw), Config(**config_kwargs))


def run_compressed(body: bytes, **config_kwargs: object):
    from baysoz_rwcanon.decode import analyze
    from baysoz_rwcanon.model import Config

    return analyze(body, Config(**config_kwargs))


def codes(analysis) -> list[str]:
    return [item.code for item in analysis.issues.items]

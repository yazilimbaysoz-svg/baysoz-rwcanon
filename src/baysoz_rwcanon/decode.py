"""Remote-Write protocol resolution and v1/v2 decoding.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from . import protobuf as pb
from . import snappy
from .model import (
    BucketSpan,
    Config,
    Exemplar,
    Histogram,
    Label,
    Metadata,
    MetricFamilyMetadata,
    Sample,
    TimeSeries,
    WriteRequest,
)
from .rules import IssueSink, run_checks

PROTO_V1 = "v1"
PROTO_V2 = "v2"
V1_PROTO_NAME = "prometheus.WriteRequest"
V2_PROTO_NAME = "io.prometheus.write.v2.Request"
MODES = {"none", "stateless", "stateless-st"}


@dataclass(slots=True)
class Analysis:
    protocol: str | None
    mode: str
    request: WriteRequest | None
    issues: IssueSink


def split_parameters(value: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quoted = False
    escaped = False
    for character in value:
        if escaped:
            current.append(character)
            escaped = False
        elif quoted and character == "\\":
            escaped = True
        elif character == '"':
            quoted = not quoted
            current.append(character)
        elif character == ";" and not quoted:
            parts.append("".join(current))
            current = []
        else:
            current.append(character)
    parts.append("".join(current))
    return [part.strip() for part in parts if part.strip()]


def parse_content_type(value: str) -> tuple[str, dict[str, str]]:
    segments = split_parameters(value)
    if not segments:
        raise ValueError("empty content type")
    media_type = segments[0].strip().lower()
    parameters: dict[str, str] = {}
    for segment in segments[1:]:
        if "=" not in segment:
            raise ValueError(f"malformed parameter {segment!r}")
        key, raw_value = segment.split("=", 1)
        key = key.strip().lower()
        raw_value = raw_value.strip()
        if not key:
            raise ValueError("empty parameter name")
        if len(raw_value) >= 2 and raw_value[0] == '"' and raw_value[-1] == '"':
            raw_value = raw_value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        parameters[key] = raw_value
    return media_type, parameters


def _check_headers(
    config: Config,
    sink: IssueSink,
) -> tuple[str | None, str | None, str | None]:
    content_type_proto: str | None = None
    content_type_mode: str | None = None
    version_proto: str | None = None
    if config.content_type:
        try:
            media_type, parameters = parse_content_type(config.content_type)
        except ValueError as exc:
            sink.add("RW303", "headers.content_type", str(exc))
        else:
            if media_type != "application/x-protobuf":
                sink.add(
                    "RW303",
                    "headers.content_type",
                    f"unsupported media type {media_type!r}",
                )
            proto = parameters.get("proto")
            if proto:
                if proto == V1_PROTO_NAME:
                    content_type_proto = PROTO_V1
                elif proto == V2_PROTO_NAME:
                    content_type_proto = PROTO_V2
                else:
                    sink.add(
                        "RW303",
                        "headers.content_type",
                        f"unsupported proto parameter {proto!r}",
                    )
            mode = parameters.get("mode")
            if mode:
                mode = mode.lower()
                if mode not in MODES:
                    sink.add(
                        "RW307",
                        "headers.content_type",
                        f"unknown mode parameter {mode!r}",
                    )
                else:
                    content_type_mode = mode
    if config.content_encoding is not None:
        encoding = config.content_encoding.strip().lower()
        if encoding != "snappy":
            sink.add(
                "RW304",
                "headers.content_encoding",
                f"Content-Encoding must be snappy, got {config.content_encoding!r}",
            )
    if config.version_header is not None:
        version = config.version_header.strip()
        if not version:
            sink.add("RW305", "headers.version", "version header is empty")
        elif version.startswith("2."):
            version_proto = PROTO_V2
        elif version.startswith("0.") or version.startswith("1."):
            version_proto = PROTO_V1
        else:
            sink.add(
                "RW305",
                "headers.version",
                f"unrecognised Remote-Write version {version!r}",
            )
    if config.user_agent is not None and not config.user_agent.strip():
        sink.add("RW306", "headers.user_agent", "User-Agent must not be empty")
    return content_type_proto, content_type_mode, version_proto


def _resolve_protocol(
    raw: bytes,
    config: Config,
    sink: IssueSink,
    content_type_proto: str | None,
    version_proto: str | None,
) -> str | None:
    explicit: str | None = None
    if config.protocol not in {"auto", "", None}:
        if config.protocol in {PROTO_V1, PROTO_V2}:
            explicit = config.protocol
        else:
            sink.add("RW301", "payload", f"unknown protocol flag {config.protocol!r}")
            return None
    hint = explicit or content_type_proto or version_proto
    if explicit and content_type_proto and explicit != content_type_proto:
        sink.add(
            "RW302",
            "headers.content_type",
            f"content type declares {content_type_proto}, flag declares {explicit}",
        )
    if explicit and version_proto and explicit != version_proto:
        sink.add(
            "RW305",
            "headers.version",
            f"version header declares {version_proto}, flag declares {explicit}",
        )
    if not explicit and content_type_proto and version_proto:
        if content_type_proto != version_proto:
            sink.add(
                "RW305",
                "headers.version",
                f"content type declares {content_type_proto}, version says {version_proto}",
            )
    try:
        fields = list(pb.iter_fields(raw))
    except pb.ProtoError as exc:
        sink.add("RW201", "payload", str(exc))
        return hint
    numbers = {field.number for field in fields}
    v1_marker = bool(numbers & {1, 3})
    v2_marker = bool(numbers & {4, 5})
    if v1_marker and v2_marker:
        sink.add(
            "RW302",
            "payload",
            "top-level fields contain both v1 and v2 markers",
        )
        return hint
    structural = PROTO_V1 if v1_marker else (PROTO_V2 if v2_marker else None)
    if hint:
        if structural and structural != hint:
            if content_type_proto and hint == content_type_proto:
                sink.add(
                    "RW311",
                    "headers.content_type",
                    f"content type declares {hint}, wire markers indicate {structural}",
                )
            else:
                sink.add(
                    "RW302",
                    "payload",
                    f"resolved {hint}, wire markers indicate {structural}",
                )
        return hint
    if structural:
        return structural
    sink.add(
        "RW301",
        "payload",
        "cannot determine protocol; pass --proto or a Content-Type header",
    )
    return None


def _resolve_mode(
    config: Config,
    content_type_mode: str | None,
    protocol: str | None,
    sink: IssueSink,
) -> str:
    explicit = config.mode.lower() if config.mode else None
    if explicit and content_type_mode and explicit != content_type_mode:
        sink.add(
            "RW307",
            "headers.content_type",
            f"content type declares mode {content_type_mode}, flag declares {explicit}",
        )
    mode = explicit or content_type_mode or "none"
    if mode not in MODES:
        sink.add("RW307", "mode", f"unknown mode {mode!r}")
        mode = "none"
    if protocol == PROTO_V1 and mode != "none":
        sink.add("RW307", "mode", "modes are only defined for Remote-Write 2.0")
        mode = "none"
    return mode


def _fields(data: bytes, path: str, sink: IssueSink) -> list[pb.Field] | None:
    try:
        return list(pb.iter_fields(data))
    except pb.ProtoError as exc:
        sink.add("RW201", path, str(exc))
        return None


def _length_value(field: pb.Field, path: str, sink: IssueSink) -> bytes | None:
    if field.wire_type != pb.WIRE_LENGTH or not isinstance(field.value, bytes):
        sink.add(
            "RW204",
            path,
            f"field {field.number} uses wire type {field.wire_type}, expected length-delimited",
        )
        return None
    return field.value


def _varint_value(field: pb.Field, path: str, sink: IssueSink) -> int | None:
    if field.wire_type != pb.WIRE_VARINT or not isinstance(field.value, int):
        sink.add(
            "RW204",
            path,
            f"field {field.number} uses wire type {field.wire_type}, expected varint",
        )
        return None
    return field.value


def _double_value(field: pb.Field, path: str, sink: IssueSink) -> float | None:
    if field.wire_type != pb.WIRE_FIXED64:
        sink.add(
            "RW204",
            path,
            f"field {field.number} uses wire type {field.wire_type}, expected fixed64",
        )
        return None
    if not isinstance(field.value, bytes):
        sink.add("RW204", path, f"field {field.number} is not fixed64 data")
        return None
    try:
        return pb.decode_double(field.value)
    except pb.ProtoError as exc:
        sink.add("RW204", path, str(exc))
        return None


def _string_value(field: pb.Field, path: str, sink: IssueSink) -> str | None:
    raw = _length_value(field, path, sink)
    if raw is None:
        return None
    try:
        return pb.decode_string(raw)
    except UnicodeDecodeError:
        sink.add("RW208", path, f"field {field.number} string is not valid UTF-8")
        return raw.decode("utf-8", "replace")


def _varints(
    field: pb.Field,
    path: str,
    sink: IssueSink,
    *,
    signed: bool = False,
) -> list[int]:
    try:
        return pb.unpack_varints(field, signed=signed)
    except pb.ProtoError as exc:
        sink.add("RW211", path, str(exc))
        return []


def _doubles(field: pb.Field, path: str, sink: IssueSink) -> list[float]:
    try:
        return [pb.decode_double(item) for item in pb.unpack_fixed64(field)]
    except pb.ProtoError as exc:
        sink.add("RW211", path, str(exc))
        return []


def _decode_v1_label(data: bytes, path: str, sink: IssueSink) -> Label | None:
    fields = _fields(data, path, sink)
    if fields is None:
        return None
    name = ""
    value = ""
    for field in fields:
        if field.number == 1:
            decoded = _string_value(field, f"{path}.name", sink)
            if decoded is not None:
                name = decoded
        elif field.number == 2:
            decoded = _string_value(field, f"{path}.value", sink)
            if decoded is not None:
                value = decoded
        else:
            sink.add("RW205", path, f"unknown label field {field.number}")
    return Label(name=name, value=value)


def _decode_sample(
    data: bytes,
    path: str,
    sink: IssueSink,
    *,
    protocol: str,
) -> Sample | None:
    fields = _fields(data, path, sink)
    if fields is None:
        return None
    value = 0.0
    timestamp = 0
    start_timestamp = 0
    present: set[int] = set()
    for field in fields:
        if field.number == 1:
            decoded = _double_value(field, f"{path}.value", sink)
            if decoded is not None:
                value = decoded
                present.add(1)
        elif field.number == 2:
            raw = _varint_value(field, f"{path}.timestamp", sink)
            if raw is not None:
                timestamp = pb.to_int64(raw)
                present.add(2)
        elif field.number == 3 and protocol == PROTO_V2:
            raw = _varint_value(field, f"{path}.start_timestamp", sink)
            if raw is not None:
                start_timestamp = pb.to_int64(raw)
                present.add(3)
        else:
            sink.add("RW205", path, f"unknown sample field {field.number}")
    return Sample(
        value=value,
        timestamp=timestamp,
        start_timestamp=start_timestamp,
        fields=frozenset(present),
    )


def _decode_exemplar(
    data: bytes,
    path: str,
    symbols: list[str],
    sink: IssueSink,
    *,
    use_refs: bool,
) -> Exemplar | None:
    fields = _fields(data, path, sink)
    if fields is None:
        return None
    exemplar = Exemplar()
    refs: list[int] = []
    present: set[int] = set()
    for field in fields:
        if field.number == 1:
            if use_refs:
                refs.extend(_varints(field, f"{path}.labels_refs", sink))
            else:
                raw = _length_value(field, f"{path}.labels", sink)
                if raw is not None:
                    label = _decode_v1_label(raw, f"{path}.labels", sink)
                    if label is not None:
                        exemplar.labels.append(label)
        elif field.number == 2:
            decoded = _double_value(field, f"{path}.value", sink)
            if decoded is not None:
                exemplar.value = decoded
                present.add(2)
        elif field.number == 3:
            raw = _varint_value(field, f"{path}.timestamp", sink)
            if raw is not None:
                exemplar.timestamp = pb.to_int64(raw)
                present.add(3)
        else:
            sink.add("RW205", path, f"unknown exemplar field {field.number}")
    if use_refs:
        exemplar.label_refs = refs
        if len(refs) % 2:
            sink.add(
                "RW507",
                f"{path}.labels_refs",
                f"labels_refs length {len(refs)} is not a multiple of two",
            )
        exemplar.labels = _resolve_refs(refs, symbols, f"{path}.labels_refs", sink)
    exemplar.fields = frozenset(present)
    return exemplar


def _resolve_refs(
    refs: list[int],
    symbols: list[str],
    path: str,
    sink: IssueSink,
) -> list[Label]:
    labels: list[Label] = []
    limit = len(symbols)
    for index in range(0, len(refs) - 1, 2):
        name_ref = refs[index]
        value_ref = refs[index + 1]
        if name_ref < 0 or name_ref >= limit or value_ref < 0 or value_ref >= limit:
            sink.add(
                "RW504",
                f"{path}[{index}]",
                f"symbol reference ({name_ref}, {value_ref}) outside 0..{limit - 1}",
            )
            continue
        labels.append(Label(name=symbols[name_ref], value=symbols[value_ref]))
    return labels


def _decode_span(data: bytes, path: str, sink: IssueSink) -> BucketSpan | None:
    fields = _fields(data, path, sink)
    if fields is None:
        return None
    span = BucketSpan()
    for field in fields:
        if field.number == 1:
            raw = _varint_value(field, f"{path}.offset", sink)
            if raw is not None:
                span.offset = pb.zigzag(raw)
        elif field.number == 2:
            raw = _varint_value(field, f"{path}.length", sink)
            if raw is not None:
                span.length = pb.to_uint32(raw)
        else:
            sink.add("RW205", path, f"unknown bucket span field {field.number}")
    return span


def _decode_histogram(
    data: bytes,
    path: str,
    sink: IssueSink,
    *,
    protocol: str,
) -> Histogram | None:
    fields = _fields(data, path, sink)
    if fields is None:
        return None
    histogram = Histogram()
    present: set[int] = set()
    for field in fields:
        number = field.number
        if number == 1:
            raw = _varint_value(field, f"{path}.count_int", sink)
            if raw is not None:
                histogram.count_int = raw
                present.add(1)
        elif number == 2:
            decoded = _double_value(field, f"{path}.count_float", sink)
            if decoded is not None:
                histogram.count_float = decoded
                present.add(2)
        elif number == 3:
            decoded = _double_value(field, f"{path}.sum", sink)
            if decoded is not None:
                histogram.sum_value = decoded
                present.add(3)
        elif number == 4:
            raw = _varint_value(field, f"{path}.schema", sink)
            if raw is not None:
                histogram.schema = pb.zigzag(raw)
                present.add(4)
        elif number == 5:
            decoded = _double_value(field, f"{path}.zero_threshold", sink)
            if decoded is not None:
                histogram.zero_threshold = decoded
                present.add(5)
        elif number == 6:
            raw = _varint_value(field, f"{path}.zero_count_int", sink)
            if raw is not None:
                histogram.zero_count_int = raw
                present.add(6)
        elif number == 7:
            decoded = _double_value(field, f"{path}.zero_count_float", sink)
            if decoded is not None:
                histogram.zero_count_float = decoded
                present.add(7)
        elif number in {8, 11}:
            raw = _length_value(field, f"{path}.spans", sink)
            if raw is not None:
                span = _decode_span(raw, f"{path}.spans", sink)
                if span is not None:
                    if number == 8:
                        histogram.negative_spans.append(span)
                    else:
                        histogram.positive_spans.append(span)
        elif number in {9, 12}:
            values = _varints(field, f"{path}.deltas", sink, signed=True)
            if number == 9:
                histogram.negative_deltas.extend(values)
            else:
                histogram.positive_deltas.extend(values)
        elif number in {10, 13}:
            values = _doubles(field, f"{path}.counts", sink)
            if number == 10:
                histogram.negative_counts.extend(values)
            else:
                histogram.positive_counts.extend(values)
        elif number == 14:
            raw = _varint_value(field, f"{path}.reset_hint", sink)
            if raw is not None:
                histogram.reset_hint = raw
                present.add(14)
        elif number == 15:
            raw = _varint_value(field, f"{path}.timestamp", sink)
            if raw is not None:
                histogram.timestamp = pb.to_int64(raw)
                present.add(15)
        elif number == 16:
            histogram.custom_values.extend(_doubles(field, f"{path}.custom_values", sink))
        elif number == 17 and protocol == PROTO_V2:
            raw = _varint_value(field, f"{path}.start_timestamp", sink)
            if raw is not None:
                histogram.start_timestamp = pb.to_int64(raw)
                present.add(17)
        else:
            sink.add("RW205", f"{path}.field[{number}]", f"unknown histogram field {number}")
    histogram.fields = frozenset(present)
    return histogram


def _decode_v1_timeseries(
    data: bytes,
    path: str,
    sink: IssueSink,
) -> TimeSeries | None:
    fields = _fields(data, path, sink)
    if fields is None:
        return None
    series = TimeSeries()
    for field in fields:
        if field.number == 1:
            raw = _length_value(field, f"{path}.labels", sink)
            if raw is not None:
                label = _decode_v1_label(raw, f"{path}.labels", sink)
                if label is not None:
                    series.labels.append(label)
        elif field.number == 2:
            raw = _length_value(field, f"{path}.samples", sink)
            if raw is not None:
                sample = _decode_sample(raw, f"{path}.samples", sink, protocol=PROTO_V1)
                if sample is not None:
                    series.samples.append(sample)
        elif field.number == 3:
            raw = _length_value(field, f"{path}.exemplars", sink)
            if raw is not None:
                exemplar = _decode_exemplar(
                    raw,
                    f"{path}.exemplars",
                    [],
                    sink,
                    use_refs=False,
                )
                if exemplar is not None:
                    series.exemplars.append(exemplar)
        elif field.number == 4:
            raw = _length_value(field, f"{path}.histograms", sink)
            if raw is not None:
                histogram = _decode_histogram(
                    raw,
                    f"{path}.histograms",
                    sink,
                    protocol=PROTO_V1,
                )
                if histogram is not None:
                    series.histograms.append(histogram)
        else:
            sink.add("RW205", path, f"unknown v1 timeseries field {field.number}")
    return series


def _decode_v1_metadata(
    data: bytes,
    path: str,
    sink: IssueSink,
) -> MetricFamilyMetadata | None:
    fields = _fields(data, path, sink)
    if fields is None:
        return None
    metadata = MetricFamilyMetadata()
    present: set[int] = set()
    for field in fields:
        if field.number == 1:
            raw = _varint_value(field, f"{path}.type", sink)
            if raw is not None:
                metadata.metric_type = raw
                present.add(1)
        elif field.number == 2:
            decoded = _string_value(field, f"{path}.family_name", sink)
            if decoded is not None:
                metadata.family_name = decoded
                present.add(2)
        elif field.number == 4:
            decoded = _string_value(field, f"{path}.help", sink)
            if decoded is not None:
                metadata.help = decoded
                present.add(4)
        elif field.number == 5:
            decoded = _string_value(field, f"{path}.unit", sink)
            if decoded is not None:
                metadata.unit = decoded
                present.add(5)
        elif field.number == 3:
            sink.add("RW205", path, "unknown v1 metadata field 3")
        else:
            sink.add("RW205", path, f"unknown v1 metadata field {field.number}")
    metadata.fields = frozenset(present)
    return metadata


def decode_v1(raw: bytes, sink: IssueSink) -> WriteRequest:
    request = WriteRequest(protocol=PROTO_V1)
    fields = _fields(raw, "payload", sink)
    if fields is None:
        return request
    for field in fields:
        if field.number == 1:
            raw_series = _length_value(field, "timeseries", sink)
            if raw_series is not None:
                series = _decode_v1_timeseries(raw_series, "timeseries", sink)
                if series is not None:
                    request.timeseries.append(series)
        elif field.number == 3:
            raw_metadata = _length_value(field, "metadata", sink)
            if raw_metadata is not None:
                metadata = _decode_v1_metadata(raw_metadata, "metadata", sink)
                if metadata is not None:
                    request.metadata.append(metadata)
        elif field.number == 2:
            sink.add("RW206", "payload", "v1 reserved field 2 is present")
        else:
            sink.add("RW205", "payload", f"unknown v1 top-level field {field.number}")
    return request


def _collect_symbols(
    fields: list[pb.Field],
    sink: IssueSink,
) -> tuple[list[str], list[bytes]]:
    symbols: list[str] = []
    series_blobs: list[bytes] = []
    seen: dict[str, int] = {}
    for field in fields:
        if field.number == 4:
            decoded = _string_value(field, "symbols", sink)
            if decoded is not None:
                if decoded in seen:
                    sink.add(
                        "RW503",
                        f"symbols[{len(symbols)}]",
                        f"duplicate symbol {decoded!r}",
                    )
                else:
                    seen[decoded] = len(symbols)
                symbols.append(decoded)
        elif field.number == 5:
            raw = _length_value(field, "timeseries", sink)
            if raw is not None:
                series_blobs.append(raw)
        elif field.number in {1, 2, 3}:
            sink.add(
                "RW207",
                "payload",
                f"v2 reserved field {field.number} is present",
            )
        else:
            sink.add("RW205", "payload", f"unknown v2 top-level field {field.number}")
    return symbols, series_blobs


def _decode_v2_timeseries(
    data: bytes,
    path: str,
    symbols: list[str],
    sink: IssueSink,
) -> TimeSeries | None:
    fields = _fields(data, path, sink)
    if fields is None:
        return None
    series = TimeSeries()
    metadata_blob: bytes | None = None
    for field in fields:
        if field.number == 1:
            series.label_refs.extend(_varints(field, f"{path}.labels_refs", sink))
        elif field.number == 2:
            raw = _length_value(field, f"{path}.samples", sink)
            if raw is not None:
                sample = _decode_sample(raw, f"{path}.samples", sink, protocol=PROTO_V2)
                if sample is not None:
                    series.samples.append(sample)
        elif field.number == 3:
            raw = _length_value(field, f"{path}.histograms", sink)
            if raw is not None:
                histogram = _decode_histogram(
                    raw,
                    f"{path}.histograms",
                    sink,
                    protocol=PROTO_V2,
                )
                if histogram is not None:
                    series.histograms.append(histogram)
        elif field.number == 4:
            raw = _length_value(field, f"{path}.exemplars", sink)
            if raw is not None:
                exemplar = _decode_exemplar(
                    raw,
                    f"{path}.exemplars",
                    symbols,
                    sink,
                    use_refs=True,
                )
                if exemplar is not None:
                    series.exemplars.append(exemplar)
        elif field.number == 5:
            metadata_blob = _length_value(field, f"{path}.metadata", sink)
        elif field.number == 6:
            sink.add("RW207", path, "v2 reserved TimeSeries field 6 is present")
        else:
            sink.add("RW205", path, f"unknown v2 timeseries field {field.number}")
    if not series.label_refs:
        sink.add("RW506", f"{path}.labels_refs", "labels_refs must be provided")
    elif len(series.label_refs) % 2:
        sink.add(
            "RW505",
            f"{path}.labels_refs",
            f"labels_refs length {len(series.label_refs)} is not a multiple of two",
        )
    series.labels = _resolve_refs(
        series.label_refs,
        symbols,
        f"{path}.labels_refs",
        sink,
    )
    if metadata_blob is not None:
        metadata = _decode_v2_metadata(metadata_blob, f"{path}.metadata", symbols, sink)
        series.metadata = metadata
    return series


def _decode_v2_metadata(
    data: bytes,
    path: str,
    symbols: list[str],
    sink: IssueSink,
) -> Metadata:
    metadata = Metadata()
    fields = _fields(data, path, sink)
    if fields is None:
        return metadata
    present: set[int] = set()
    for field in fields:
        if field.number == 1:
            raw = _varint_value(field, f"{path}.type", sink)
            if raw is not None:
                metadata.metric_type = raw
                present.add(1)
        elif field.number == 3:
            raw = _varint_value(field, f"{path}.help_ref", sink)
            if raw is not None:
                metadata.help_ref = pb.to_uint32(raw)
                present.add(3)
        elif field.number == 4:
            raw = _varint_value(field, f"{path}.unit_ref", sink)
            if raw is not None:
                metadata.unit_ref = pb.to_uint32(raw)
                present.add(4)
        else:
            sink.add("RW205", path, f"unknown v2 metadata field {field.number}")
    for name, index in (("help", metadata.help_ref), ("unit", metadata.unit_ref)):
        if index >= len(symbols):
            sink.add(
                "RW508",
                f"{path}.{name}_ref",
                f"reference {index} outside symbol table 0..{len(symbols) - 1}",
            )
        else:
            setattr(metadata, name, symbols[index])
    metadata.fields = frozenset(present)
    return metadata


def decode_v2(raw: bytes, sink: IssueSink) -> WriteRequest:
    request = WriteRequest(protocol=PROTO_V2)
    fields = _fields(raw, "payload", sink)
    if fields is None:
        return request
    symbols, series_blobs = _collect_symbols(fields, sink)
    request.symbols = symbols
    if not symbols:
        sink.add("RW501", "symbols", "v2 symbol table must be present")
    else:
        if symbols[0] != "":
            sink.add("RW502", "symbols[0]", "first symbol must be the empty string")
    for index, blob in enumerate(series_blobs):
        series = _decode_v2_timeseries(blob, f"timeseries[{index}]", symbols, sink)
        if series is not None:
            request.timeseries.append(series)
    return request


def analyze(body: bytes, config: Config) -> Analysis:
    """Decode and validate a Remote-Write body without network access."""

    sink = IssueSink()
    content_type_proto, content_type_mode, version_proto = _check_headers(config, sink)
    try:
        raw = snappy.decompress(body, max_output=config.max_decompressed)
    except snappy.SnappyError as exc:
        sink.add(exc.code, "payload", str(exc))
        mode = config.mode or content_type_mode or "none"
        return Analysis(protocol=None, mode=mode, request=None, issues=sink)
    protocol = _resolve_protocol(raw, config, sink, content_type_proto, version_proto)
    mode = _resolve_mode(config, content_type_mode, protocol, sink)
    if protocol is None:
        return Analysis(protocol=None, mode=mode, request=None, issues=sink)
    if protocol == PROTO_V1:
        request = decode_v1(raw, sink)
    else:
        request = decode_v2(raw, sink)
    effective = replace(config, mode=mode)
    run_checks(request, effective, sink)
    return Analysis(protocol=protocol, mode=mode, request=request, issues=sink)

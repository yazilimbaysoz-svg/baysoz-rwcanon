"""Conformance rule catalog and semantic engine.

Every finding is catalogued here. Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass

from .model import (
    Config,
    Histogram,
    Label,
    Metadata,
    TimeSeries,
    WriteRequest,
)

METRIC_NAME_RE = re.compile(r"[a-zA-Z_:][a-zA-Z0-9_:]*\Z")
LABEL_NAME_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*\Z")
PLAUSIBLE_MAX_TIMESTAMP = 4_102_444_800_000
STALE_BITS = 0x7FF0000000000002

METRIC_TYPE_COUNTER = 1
METRIC_TYPE_HISTOGRAM = 3
METRIC_TYPE_SUMMARY = 5


@dataclass(frozen=True, slots=True)
class Rule:
    code: str
    severity: str
    title: str
    description: str


@dataclass(frozen=True, slots=True)
class Issue:
    code: str
    severity: str
    path: str
    message: str


def _rule(code: str, severity: str, title: str, description: str) -> tuple[str, Rule]:
    return code, Rule(code=code, severity=severity, title=title, description=description)


RULES: dict[str, Rule] = dict(
    [
        _rule("RW101", "error", "snappy-malformed", "Snappy block is malformed or truncated."),
        _rule("RW102", "error", "snappy-size-mismatch", "Decoded size differs from declaration."),
        _rule("RW103", "error", "snappy-size-limit", "Declared size exceeds the configured cap."),
        _rule("RW105", "error", "snappy-empty", "Payload body is empty."),
        _rule("RW201", "error", "protobuf-wire-error", "Protobuf wire stream is malformed."),
        _rule("RW204", "error", "wrong-wire-type", "A field uses an unexpected wire type."),
        _rule("RW205", "warning", "unknown-field", "An unknown field is present."),
        _rule("RW206", "warning", "reserved-field-v1", "A v1 reserved field is present."),
        _rule("RW207", "error", "reserved-field-v2", "A v2 reserved field is present."),
        _rule("RW208", "error", "invalid-utf8", "A string is not valid UTF-8."),
        _rule("RW211", "error", "packed-array-error", "A packed array is malformed."),
        _rule("RW301", "error", "protocol-undetermined", "The protocol cannot be determined."),
        _rule("RW302", "error", "protocol-conflict", "Wire markers conflict with headers."),
        _rule("RW303", "error", "content-type-invalid", "Content-Type is invalid or unsupported."),
        _rule("RW304", "error", "content-encoding-invalid", "Content-Encoding is not snappy."),
        _rule("RW305", "error", "version-header-conflict", "Version header conflicts with wire."),
        _rule("RW306", "warning", "user-agent-missing", "User-Agent header is missing or empty."),
        _rule("RW307", "error", "mode-invalid", "Mode is unknown or invalid for the protocol."),
        _rule("RW309", "warning", "empty-request", "Request contains no time series."),
        _rule(
            'RW311',
            'error',
            'content-type-proto-mismatch',
            'Content-Type proto differs from wire.',
        ),
        _rule("RW401", "warning", "missing-metric-name", "Series lacks a __name__ label."),
        _rule("RW402", "error", "duplicate-label-name", "Label names are repeated."),
        _rule("RW403", "error", "labels-unsorted", "Labels are not sorted lexicographically."),
        _rule("RW404", "error", "empty-label", "A label name or value is empty."),
        _rule("RW405", "error", "invalid-metric-name-v1", "Metric name violates the v1 regex."),
        _rule("RW406", "error", "invalid-label-name-v1", "Label name violates the v1 regex."),
        _rule(
            'RW407',
            'error',
            'samples-unsorted',
            'Samples are not in ascending timestamp order.',
        ),
        _rule("RW408", "error", "duplicate-sample-timestamp", "Two samples share a timestamp."),
        _rule(
            'RW409',
            'error',
            'invalid-family-name',
            'Metadata family name is not a metric name.',
        ),
        _rule("RW410", "error", "empty-family-name", "Metadata family name is empty."),
        _rule("RW411", "warning", "reserved-label-name", "A label uses the reserved __ prefix."),
        _rule("RW412", "warning", "metadata-type-unknown", "Metadata type enum is unknown."),
        _rule("RW414", "note", "duplicate-series", "The same label set appears more than once."),
        _rule("RW501", "error", "symbols-missing", "v2 symbol table is absent."),
        _rule("RW502", "error", "symbols-first-not-empty", "symbols[0] must be empty."),
        _rule("RW503", "error", "duplicate-symbol", "Symbols are not deduplicated."),
        _rule("RW504", "error", "symbol-ref-out-of-range", "A symbol reference is out of range."),
        _rule("RW505", "error", "labels-refs-odd", "labels_refs length is not a multiple of two."),
        _rule("RW506", "error", "labels-refs-missing", "TimeSeries has no labels_refs."),
        _rule("RW507", "error", "exemplar-refs-odd", "Exemplar labels_refs length is odd."),
        _rule("RW508", "error", "metadata-ref-out-of-range", "Metadata reference is out of range."),
        _rule(
            'RW509',
            'error',
            'timeseries-no-data',
            'TimeSeries has no samples, histograms, or exemplars.',
        ),
        _rule(
            'RW510',
            'error',
            'samples-and-histograms',
            'TimeSeries mixes samples and histograms.',
        ),
        _rule(
            'RW512',
            'error',
            'histograms-unsorted',
            'Histograms are not in ascending timestamp order.',
        ),
        _rule(
            'RW513',
            'error',
            'duplicate-histogram-timestamp',
            'Two histograms share a timestamp.',
        ),
        _rule(
            'RW515',
            'warning',
            'metric-name-nonlegacy',
            'Metric name is valid UTF-8 but not legacy ASCII.',
        ),
        _rule(
            'RW516',
            'warning',
            'label-name-nonlegacy',
            'Label name is valid UTF-8 but not legacy ASCII.',
        ),
        _rule("RW517", "warning", "metadata-type-unspecified", "Metadata type is unspecified."),
        _rule(
            'RW518',
            'error',
            'stateless-exemplar-only',
            'stateless mode forbids exemplar-only series.',
        ),
        _rule(
            'RW519',
            'error',
            'stateless-metadata-type',
            'stateless mode requires Metadata.type.',
        ),
        _rule(
            'RW520',
            'error',
            'stateless-st-start-timestamp',
            'stateless-st requires start timestamps.',
        ),
        _rule(
            'RW521',
            'error',
            'stateless-classic-histogram',
            'stateless mode forbids classic histograms.',
        ),
        _rule("RW522", "error", "exemplar-missing-timestamp", "Exemplar has no timestamp."),
        _rule("RW601", "error", "histogram-schema-invalid", "Histogram schema is not supported."),
        _rule("RW602", "error", "histogram-custom-values", "Custom bucket values are invalid."),
        _rule("RW603", "error", "histogram-span-range", "A bucket span is out of range."),
        _rule(
            'RW604',
            'error',
            'histogram-bucket-length',
            'Span lengths disagree with bucket arrays.',
        ),
        _rule(
            'RW605',
            'error',
            'histogram-mixed-encoding',
            'Integer and float encodings are mixed.',
        ),
        _rule(
            'RW606',
            'error',
            'histogram-count-mismatch',
            'Bucket populations do not sum to count.',
        ),
        _rule(
            'RW607',
            'error',
            'histogram-negative-population',
            'Cumulative integer population is negative.',
        ),
        _rule(
            'RW608',
            'warning',
            'histogram-custom-unused',
            'Custom schema uses negative or zero buckets.',
        ),
        _rule("RW609", "warning", "histogram-reset-hint", "Histogram reset hint enum is unknown."),
        _rule(
            'RW610',
            'error',
            'histogram-start-after-sample',
            'Histogram start exceeds timestamp.',
        ),
        _rule("RW611", "error", "histogram-zero-threshold", "Zero threshold is negative or NaN."),
        _rule("RW612", "warning", "histogram-empty-span", "A span has zero length."),
        _rule("RW613", "error", "histogram-oneof-conflict", "A oneof group has multiple members."),
        _rule(
            'RW614',
            'warning',
            'histogram-custom-unexpected',
            'Custom values are used without schema -53.',
        ),
        _rule("RW616", "error", "histogram-count-missing", "Non-empty histogram omits its count."),
        _rule(
            'RW617',
            'warning',
            'histogram-float-negative',
            'Float bucket population is negative.',
        ),
        _rule("RW701", "error", "sample-start-after-sample", "Sample start exceeds its timestamp."),
        _rule(
            'RW702',
            'warning',
            'timestamp-implausible',
            'Timestamp is outside a plausible range.',
        ),
        _rule("RW801", "error", "policy-too-many-labels", "Series exceeds the label limit."),
        _rule("RW802", "error", "policy-too-many-samples", "Series exceeds the sample limit."),
        _rule(
            'RW803',
            'warning',
            'inventory-metric-unknown',
            'Metric is absent from the inventory.',
        ),
    ]
)


class IssueSink:
    """Collects deduplicated findings using the catalog as the source of truth."""

    def __init__(self) -> None:
        self.items: list[Issue] = []
        self._seen: set[tuple[str, str, str]] = set()

    def add(self, code: str, path: str, message: str) -> None:
        rule = RULES.get(code)
        if rule is None:
            raise KeyError(f"uncatalogued rule code: {code}")
        key = (code, path, message)
        if key in self._seen:
            return
        self._seen.add(key)
        self.items.append(Issue(code=code, severity=rule.severity, path=path, message=message))

    def errors(self) -> int:
        return sum(1 for item in self.items if item.severity == "error")

    def warnings(self) -> int:
        return sum(1 for item in self.items if item.severity == "warning")

    def notes(self) -> int:
        return sum(1 for item in self.items if item.severity == "note")


def is_stale_marker(value: float) -> bool:
    bits = struct.unpack("<Q", struct.pack("<d", value))[0]
    return bits == STALE_BITS


def _plausible_timestamp(timestamp: int, path: str, sink: IssueSink) -> None:
    if timestamp < 0 or timestamp > PLAUSIBLE_MAX_TIMESTAMP:
        sink.add(
            "RW702",
            path,
            f"timestamp {timestamp} ms is outside 0..{PLAUSIBLE_MAX_TIMESTAMP}",
        )


def _check_label_shape(labels: list[Label], path: str, protocol: str, sink: IssueSink) -> None:
    names: list[str] = []
    for index, label in enumerate(labels):
        label_path = f"{path}.labels[{index}]"
        if not label.name or not label.value:
            sink.add("RW404", label_path, "label name and value must be non-empty")
        if label.name:
            names.append(label.name)
            if label.name.startswith("__") and label.name != "__name__":
                sink.add("RW411", label_path, f"label {label.name!r} uses the reserved __ prefix")
            if protocol == "v1":
                if not LABEL_NAME_RE.fullmatch(label.name):
                    sink.add("RW406", label_path, f"label name {label.name!r} is not legacy ASCII")
            elif not LABEL_NAME_RE.fullmatch(label.name):
                sink.add("RW516", label_path, f"label name {label.name!r} is not legacy ASCII")
    seen: set[str] = set()
    for index, name in enumerate(names):
        if name in seen:
            sink.add("RW402", f"{path}.labels[{index}]", f"duplicate label name {name!r}")
        seen.add(name)
    if names != sorted(names):
        sink.add("RW403", f"{path}.labels", "labels must be sorted lexicographically")


def _check_metric_name(series: TimeSeries, path: str, protocol: str, sink: IssueSink) -> None:
    metric = series.metric_name
    if metric is None:
        sink.add("RW401", f"{path}.labels", "series should contain a __name__ label")
        return
    if not metric:
        return
    if not METRIC_NAME_RE.fullmatch(metric):
        if protocol == "v1":
            sink.add("RW405", f"{path}.labels", f"metric name {metric!r} violates v1 regex")
        else:
            sink.add(
                "RW515",
                f"{path}.labels",
                f"metric name {metric!r} is UTF-8 but not legacy ASCII",
            )


def _check_samples(series: TimeSeries, path: str, sink: IssueSink) -> None:
    previous: int | None = None
    for index, sample in enumerate(series.samples):
        sample_path = f"{path}.samples[{index}]"
        if previous is not None:
            if sample.timestamp == previous:
                sink.add(
                    "RW408",
                    sample_path,
                    f"duplicate sample timestamp {sample.timestamp}",
                )
            elif sample.timestamp < previous:
                sink.add(
                    "RW407",
                    sample_path,
                    f"sample timestamp {sample.timestamp} follows {previous}",
                )
        previous = sample.timestamp
        if sample.start_timestamp and sample.start_timestamp > sample.timestamp:
            sink.add(
                "RW701",
                sample_path,
                f"start timestamp {sample.start_timestamp} exceeds {sample.timestamp}",
            )
        _plausible_timestamp(sample.timestamp, sample_path, sink)


def _check_exemplars(series: TimeSeries, path: str, protocol: str, sink: IssueSink) -> None:
    for index, exemplar in enumerate(series.exemplars):
        exemplar_path = f"{path}.exemplars[{index}]"
        if exemplar.timestamp == 0:
            sink.add("RW522", exemplar_path, "exemplar timestamp must be present")
        else:
            _plausible_timestamp(exemplar.timestamp, exemplar_path, sink)
        _check_label_shape(exemplar.labels, exemplar_path, protocol, sink)


def _check_metadata(series: TimeSeries, path: str, mode: str, sink: IssueSink) -> None:
    metadata: Metadata | None = series.metadata
    metric_type = metadata.metric_type if metadata is not None else 0
    if metric_type > 7:
        sink.add("RW412", f"{path}.metadata.type", f"unknown metadata type {metric_type}")
    if metric_type == 0:
        if mode in {"stateless", "stateless-st"}:
            sink.add(
                "RW519",
                f"{path}.metadata.type",
                f"{mode} mode requires a concrete Metadata.type",
            )
        else:
            sink.add(
                "RW517",
                f"{path}.metadata.type",
                "Metadata.type should be specified",
            )


def _series_data_kind(series: TimeSeries) -> tuple[bool, bool, bool]:
    return bool(series.samples), bool(series.histograms), bool(series.exemplars)


def _check_series_shape(
    series: TimeSeries,
    path: str,
    protocol: str,
    mode: str,
    sink: IssueSink,
) -> None:
    has_samples, has_histograms, has_exemplars = _series_data_kind(series)
    if protocol == "v2":
        if not has_samples and not has_histograms and not has_exemplars:
            sink.add("RW509", path, "TimeSeries must carry samples, histograms, or exemplars")
        if has_samples and has_histograms:
            sink.add("RW510", path, "TimeSeries must not mix samples and histograms")
        if mode in {"stateless", "stateless-st"} and not has_samples and not has_histograms:
            sink.add(
                "RW518",
                path,
                f"{mode} mode forbids exemplar-only TimeSeries",
            )
        if mode in {"stateless", "stateless-st"}:
            _check_classic_histogram(series, path, sink)


def _check_classic_histogram(series: TimeSeries, path: str, sink: IssueSink) -> None:
    metadata = series.metadata
    if metadata is None or metadata.metric_type != METRIC_TYPE_HISTOGRAM:
        return
    name = series.metric_name or ""
    if series.samples and name.endswith(("_bucket", "_sum", "_count")):
        sink.add(
            "RW521",
            path,
            "stateless mode requires native histograms, not classic _bucket/_sum/_count samples",
        )


def _check_stateless_st(
    series: TimeSeries,
    path: str,
    mode: str,
    sink: IssueSink,
) -> None:
    if mode != "stateless-st":
        return
    metadata = series.metadata
    metric_type = metadata.metric_type if metadata is not None else 0
    name = series.metric_name or ""
    sample_required = metric_type in {METRIC_TYPE_COUNTER, METRIC_TYPE_HISTOGRAM}
    if metric_type == METRIC_TYPE_SUMMARY and (
        name.endswith("_sum") or name.endswith("_count")
    ):
        sample_required = True
    if sample_required:
        for index, sample in enumerate(series.samples):
            if sample.start_timestamp == 0 and not is_stale_marker(sample.value):
                sink.add(
                    "RW520",
                    f"{path}.samples[{index}]",
                    "stateless-st requires start_timestamp on cumulative samples",
                )
    if metric_type in {METRIC_TYPE_COUNTER, METRIC_TYPE_HISTOGRAM}:
        for index, histogram in enumerate(series.histograms):
            if histogram.start_timestamp == 0:
                sink.add(
                    "RW520",
                    f"{path}.histograms[{index}]",
                    "stateless-st requires start_timestamp on cumulative histograms",
                )


def _check_histogram_timestamps(series: TimeSeries, path: str, sink: IssueSink) -> None:
    previous: int | None = None
    for index, histogram in enumerate(series.histograms):
        hist_path = f"{path}.histograms[{index}]"
        if previous is not None:
            if histogram.timestamp == previous:
                sink.add(
                    "RW513",
                    hist_path,
                    f"duplicate histogram timestamp {histogram.timestamp}",
                )
            elif histogram.timestamp < previous:
                sink.add(
                    "RW512",
                    hist_path,
                    f"histogram timestamp {histogram.timestamp} follows {previous}",
                )
        previous = histogram.timestamp
        _plausible_timestamp(histogram.timestamp, hist_path, sink)


def _check_histogram(
    histogram: Histogram,
    path: str,
    protocol: str,
    sink: IssueSink,
) -> None:
    schema = histogram.schema
    valid_schema = -4 <= schema <= 8
    if protocol == "v2":
        valid_schema = valid_schema or schema == -53
    if not valid_schema:
        sink.add("RW601", f"{path}.schema", f"unsupported histogram schema {schema}")
    if not (histogram.zero_threshold >= 0):
        sink.add(
            "RW611",
            f"{path}.zero_threshold",
            f"zero threshold {histogram.zero_threshold!r} must be non-negative",
        )
    if histogram.reset_hint not in {0, 1, 2, 3}:
        sink.add(
            "RW609",
            f"{path}.reset_hint",
            f"unknown reset hint {histogram.reset_hint}",
        )
    if histogram.start_timestamp and histogram.start_timestamp > histogram.timestamp:
        sink.add(
            "RW610",
            f"{path}.start_timestamp",
            f"start timestamp {histogram.start_timestamp} exceeds {histogram.timestamp}",
        )
    if histogram.count_int is not None and histogram.count_float is not None:
        sink.add("RW613", f"{path}.count", "count oneof has both integer and float members")
    if histogram.zero_count_int is not None and histogram.zero_count_float is not None:
        sink.add(
            "RW613",
            f"{path}.zero_count",
            "zero_count oneof has both integer and float members",
        )
    custom = schema == -53
    if custom:
        _check_custom_buckets(histogram, path, sink)
    elif histogram.custom_values:
        sink.add(
            "RW614",
            f"{path}.custom_values",
            "custom_values are only defined for schema -53",
        )
    _check_bucket_side(histogram, path, "negative", sink)
    _check_bucket_side(histogram, path, "positive", sink)
    _check_histogram_count(histogram, path, custom, sink)
    if custom and _custom_has_negative(histogram):
        sink.add(
            "RW608",
            path,
            "custom-bucket histograms must not use negative or zero buckets",
        )


def _check_custom_buckets(histogram: Histogram, path: str, sink: IssueSink) -> None:
    values = histogram.custom_values
    if not values:
        sink.add("RW602", f"{path}.custom_values", "schema -53 requires custom values")
        return
    for index, value in enumerate(values):
        if not math.isfinite(value):
            sink.add(
                "RW602",
                f"{path}.custom_values[{index}]",
                "custom values must be finite",
            )
            return
    for index in range(1, len(values)):
        if values[index] <= values[index - 1]:
            sink.add(
                "RW602",
                f"{path}.custom_values[{index}]",
                "custom values must be strictly increasing",
            )
            return
    previous_end = 0
    first = True
    for index, span in enumerate(histogram.positive_spans):
        start = span.offset if first else previous_end + span.offset
        first = False
        end = start + span.length
        if start < 0 or end > len(values) + 1:
            sink.add(
                "RW603",
                f"{path}.positive_spans[{index}]",
                f"span covers indices {start}..{end} outside 0..{len(values)}",
            )
        previous_end = end


def _custom_has_negative(histogram: Histogram) -> bool:
    zero_used = (
        histogram.zero_count_int not in {None, 0}
        or histogram.zero_count_float not in {None, 0.0}
        or histogram.zero_threshold != 0
    )
    negative_used = bool(
        histogram.negative_spans
        or histogram.negative_deltas
        or histogram.negative_counts
    )
    return zero_used or negative_used


def _check_bucket_side(
    histogram: Histogram,
    path: str,
    side: str,
    sink: IssueSink,
) -> None:
    spans = histogram.negative_spans if side == "negative" else histogram.positive_spans
    deltas = histogram.negative_deltas if side == "negative" else histogram.positive_deltas
    counts = histogram.negative_counts if side == "negative" else histogram.positive_counts
    expected = sum(span.length for span in spans)
    for index, span in enumerate(spans):
        if span.length == 0:
            sink.add(
                "RW612",
                f"{path}.{side}_spans[{index}]",
                "span length is zero",
            )
        if index > 0 and span.offset < 0:
            sink.add(
                "RW603",
                f"{path}.{side}_spans[{index}]",
                "only the first span may have a negative offset",
            )
    if deltas and counts:
        sink.add(
            "RW605",
            f"{path}.{side}",
            "use either delta or absolute count arrays, not both",
        )
        return
    if not deltas and not counts:
        if expected:
            sink.add(
                "RW604",
                f"{path}.{side}",
                f"{expected} buckets are described by spans but no populations exist",
            )
        return
    actual = len(deltas) if deltas else len(counts)
    if actual != expected:
        sink.add(
            "RW604",
            f"{path}.{side}",
            f"span length sum {expected} does not match population count {actual}",
        )


def _side_population(
    histogram: Histogram,
    side: str,
    path: str,
    sink: IssueSink,
) -> float:
    deltas = histogram.negative_deltas if side == "negative" else histogram.positive_deltas
    counts = histogram.negative_counts if side == "negative" else histogram.positive_counts
    if deltas:
        running = 0
        for index, delta in enumerate(deltas):
            running += delta
            if running < 0:
                sink.add(
                    "RW607",
                    f"{path}.{side}[{index}]",
                    f"cumulative integer population is negative ({running})",
                )
                break
        return float(running)
    if counts:
        total = 0.0
        for index, count in enumerate(counts):
            if count < 0:
                sink.add(
                    "RW617",
                    f"{path}.{side}[{index}]",
                    f"float bucket population is negative ({count})",
                )
            total += count
        return total
    return 0.0


def _check_histogram_count(
    histogram: Histogram,
    path: str,
    custom: bool,
    sink: IssueSink,
) -> None:
    has_deltas = bool(histogram.negative_deltas or histogram.positive_deltas)
    has_counts = bool(histogram.negative_counts or histogram.positive_counts)
    if has_deltas and has_counts:
        return
    if has_deltas and histogram.count_float is not None:
        sink.add(
            "RW605",
            f"{path}.count",
            "float count is paired with integer delta buckets",
        )
        return
    if has_counts and histogram.count_int is not None:
        sink.add(
            "RW605",
            f"{path}.count",
            "integer count is paired with float bucket populations",
        )
        return
    total = 0.0
    if not custom:
        total += _side_population(histogram, "negative", path, sink)
    total += _side_population(histogram, "positive", path, sink)
    if histogram.zero_count_int is not None:
        total += histogram.zero_count_int
    elif histogram.zero_count_float is not None:
        total += histogram.zero_count_float
    has_count = histogram.count_int is not None or histogram.count_float is not None
    if not has_count:
        if total != 0:
            sink.add(
                "RW616",
                f"{path}.count",
                f"histogram has population {total!r} but no count",
            )
        return
    declared = (
        float(histogram.count_int)
        if histogram.count_int is not None
        else float(histogram.count_float)
    )
    tolerance = max(1e-9, abs(declared) * 1e-9)
    if abs(total - declared) > tolerance:
        sink.add(
            "RW606",
            f"{path}.count",
            f"bucket populations sum to {total!r} but count is {declared!r}",
        )


def _check_series_policy(
    series: TimeSeries,
    path: str,
    config: Config,
    sink: IssueSink,
) -> None:
    if config.max_labels and len(series.labels) > config.max_labels:
        sink.add(
            "RW801",
            f"{path}.labels",
            f"series has {len(series.labels)} labels, limit is {config.max_labels}",
        )
    if config.max_samples and len(series.samples) > config.max_samples:
        sink.add(
            "RW802",
            f"{path}.samples",
            f"series has {len(series.samples)} samples, limit is {config.max_samples}",
        )
    if config.inventory:
        metric = series.metric_name
        if metric and metric not in config.inventory:
            sink.add(
                "RW803",
                f"{path}.labels",
                f"metric {metric!r} is absent from inventory {config.inventory_name!r}",
            )


def _check_v1_metadata(request: WriteRequest, sink: IssueSink) -> None:
    for index, metadata in enumerate(request.metadata):
        path = f"metadata[{index}]"
        if not metadata.family_name:
            sink.add("RW410", f"{path}.family_name", "family name must not be empty")
        elif not METRIC_NAME_RE.fullmatch(metadata.family_name):
            sink.add(
                "RW409",
                f"{path}.family_name",
                f"family name {metadata.family_name!r} is not a metric name",
            )
        if metadata.metric_type > 7:
            sink.add(
                "RW412",
                f"{path}.type",
                f"unknown metadata type {metadata.metric_type}",
            )


def _check_duplicate_series(request: WriteRequest, sink: IssueSink) -> None:
    seen: dict[tuple[tuple[str, str], ...], int] = {}
    for index, series in enumerate(request.timeseries):
        key = tuple((label.name, label.value) for label in series.labels)
        if key in seen:
            sink.add(
                "RW414",
                f"timeseries[{index}]",
                f"label set duplicates timeseries[{seen[key]}]",
            )
        else:
            seen[key] = index


def run_checks(request: WriteRequest, config: Config, sink: IssueSink) -> None:
    """Apply all semantic rules to a decoded request."""

    if not request.timeseries:
        sink.add("RW309", "timeseries", "request contains no time series")
    if request.protocol == "v1":
        _check_v1_metadata(request, sink)
    for index, series in enumerate(request.timeseries):
        path = f"timeseries[{index}]"
        _check_label_shape(series.labels, path, request.protocol, sink)
        _check_metric_name(series, path, request.protocol, sink)
        _check_samples(series, path, sink)
        _check_exemplars(series, path, request.protocol, sink)
        _check_histogram_timestamps(series, path, sink)
        for hist_index, histogram in enumerate(series.histograms):
            _check_histogram(
                histogram,
                f"{path}.histograms[{hist_index}]",
                request.protocol,
                sink,
            )
        if request.protocol == "v2":
            _check_metadata(series, path, config.mode or "none", sink)
            _check_series_shape(series, path, request.protocol, config.mode or "none", sink)
            _check_stateless_st(series, path, config.mode or "none", sink)
        _check_series_policy(series, path, config, sink)
    if request.protocol == "v2":
        _check_duplicate_series(request, sink)


__all__ = [
    "RULES",
    "Issue",
    "IssueSink",
    "run_checks",
]

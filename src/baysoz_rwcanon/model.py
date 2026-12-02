"""Data model for decoded Remote-Write requests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class Label:
    name: str
    value: str


@dataclass(slots=True)
class Sample:
    value: float
    timestamp: int
    start_timestamp: int = 0
    fields: frozenset[int] = frozenset()


@dataclass(slots=True)
class Exemplar:
    labels: list[Label] = field(default_factory=list)
    value: float = 0.0
    timestamp: int = 0
    fields: frozenset[int] = frozenset()
    label_refs: list[int] = field(default_factory=list)


@dataclass(slots=True)
class Metadata:
    metric_type: int = 0
    help: str = ""
    unit: str = ""
    help_ref: int = 0
    unit_ref: int = 0
    fields: frozenset[int] = frozenset()


@dataclass(slots=True)
class MetricFamilyMetadata:
    metric_type: int = 0
    family_name: str = ""
    help: str = ""
    unit: str = ""
    fields: frozenset[int] = frozenset()


@dataclass(slots=True)
class BucketSpan:
    offset: int = 0
    length: int = 0


@dataclass(slots=True)
class Histogram:
    count_int: int | None = None
    count_float: float | None = None
    sum_value: float = 0.0
    schema: int = 0
    zero_threshold: float = 0.0
    zero_count_int: int | None = None
    zero_count_float: float | None = None
    negative_spans: list[BucketSpan] = field(default_factory=list)
    negative_deltas: list[int] = field(default_factory=list)
    negative_counts: list[float] = field(default_factory=list)
    positive_spans: list[BucketSpan] = field(default_factory=list)
    positive_deltas: list[int] = field(default_factory=list)
    positive_counts: list[float] = field(default_factory=list)
    reset_hint: int = 0
    timestamp: int = 0
    custom_values: list[float] = field(default_factory=list)
    start_timestamp: int = 0
    fields: frozenset[int] = frozenset()


@dataclass(slots=True)
class TimeSeries:
    labels: list[Label] = field(default_factory=list)
    samples: list[Sample] = field(default_factory=list)
    histograms: list[Histogram] = field(default_factory=list)
    exemplars: list[Exemplar] = field(default_factory=list)
    metadata: Metadata | None = None
    label_refs: list[int] = field(default_factory=list)

    @property
    def metric_name(self) -> str | None:
        for label in self.labels:
            if label.name == "__name__":
                return label.value
        return None


@dataclass(slots=True)
class WriteRequest:
    protocol: str = ""
    timeseries: list[TimeSeries] = field(default_factory=list)
    metadata: list[MetricFamilyMetadata] = field(default_factory=list)
    symbols: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Stats:
    timeseries: int = 0
    samples: int = 0
    histograms: int = 0
    exemplars: int = 0
    symbols: int = 0
    metadata: int = 0


@dataclass(slots=True)
class Config:
    protocol: str = "auto"
    mode: str | None = None
    content_type: str | None = None
    content_encoding: str | None = None
    version_header: str | None = None
    user_agent: str | None = None
    max_decompressed: int = 256 * 1024 * 1024
    max_labels: int = 0
    max_samples: int = 0
    inventory: set[str] = field(default_factory=set)
    inventory_name: str | None = None


def stats_for(request: WriteRequest) -> Stats:
    stats = Stats(
        timeseries=len(request.timeseries),
        symbols=len(request.symbols),
        metadata=len(request.metadata),
    )
    for series in request.timeseries:
        stats.samples += len(series.samples)
        stats.histograms += len(series.histograms)
        stats.exemplars += len(series.exemplars)
    return stats

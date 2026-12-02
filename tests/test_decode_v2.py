"""Remote-Write 2.0 decoding tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

from tests.helpers import (
    basic_symbols,
    codes,
    f_double,
    f_len,
    histogram_message,
    run,
    v2_exemplar,
    v2_metadata,
    v2_request,
    v2_sample,
    v2_timeseries,
)

VALID_CONTENT_TYPE = (
    "application/x-protobuf;proto=io.prometheus.write.v2.Request;mode=stateless"
)


def valid_series() -> bytes:
    return v2_timeseries(
        [1, 2, 3, 4],
        samples=[v2_sample(1.0, 1_700_000_000_000), v2_sample(2.0, 1_700_000_001_000)],
        metadata=v2_metadata(1),
    )


def valid_request() -> bytes:
    return v2_request(basic_symbols(), [valid_series()])


def test_valid_v2_request_has_no_findings() -> None:
    analysis = run(valid_request(), content_type=VALID_CONTENT_TYPE)
    assert analysis.protocol == "v2"
    assert analysis.mode == "stateless"
    assert analysis.issues.items == []


def test_missing_symbol_table() -> None:
    analysis = run(v2_request([], [valid_series()]))
    assert "RW501" in codes(analysis)


def test_first_symbol_must_be_empty() -> None:
    symbols = ["sentinel", "__name__", "metric_total"]
    series = v2_timeseries([1, 2], samples=[v2_sample(1.0, 1)], metadata=v2_metadata(1))
    assert "RW502" in codes(run(v2_request(symbols, [series])))


def test_duplicate_symbols_are_rejected() -> None:
    symbols = ["", "__name__", "metric_total", "metric_total"]
    series = v2_timeseries([1, 2], samples=[v2_sample(1.0, 1)], metadata=v2_metadata(1))
    assert "RW503" in codes(run(v2_request(symbols, [series])))


def test_symbol_reference_out_of_range() -> None:
    series = v2_timeseries(
        [1, 2, 99, 4],
        samples=[v2_sample(1.0, 1)],
        metadata=v2_metadata(1),
    )
    assert "RW504" in codes(run(v2_request(basic_symbols(), [series])))


def test_label_references_must_be_pairs() -> None:
    series = v2_timeseries([1], samples=[v2_sample(1.0, 1)], metadata=v2_metadata(1))
    assert "RW505" in codes(run(v2_request(basic_symbols(), [series])))


def test_label_references_are_required() -> None:
    series = v2_timeseries([], samples=[v2_sample(1.0, 1)], metadata=v2_metadata(1))
    assert "RW506" in codes(run(v2_request(basic_symbols(), [series])))


def test_exemplar_reference_checks() -> None:
    series = v2_timeseries(
        [1, 2],
        samples=[v2_sample(1.0, 1000)],
        exemplars=[v2_exemplar([1], 1.0, 900)],
        metadata=v2_metadata(1),
    )
    analysis = run(v2_request(basic_symbols(), [series]))
    assert "RW507" in codes(analysis)
    assert "RW522" in codes(run(
        v2_request(
            basic_symbols(),
            [
                v2_timeseries(
                    [1, 2],
                    samples=[v2_sample(1.0, 1000)],
                    exemplars=[v2_exemplar([], 1.0, 0)],
                    metadata=v2_metadata(1),
                )
            ],
        )
    ))


def test_metadata_reference_out_of_range() -> None:
    series = v2_timeseries(
        [1, 2],
        samples=[v2_sample(1.0, 1)],
        metadata=v2_metadata(1, help_ref=99),
    )
    assert "RW508" in codes(run(v2_request(basic_symbols(), [series])))


def test_unknown_metadata_type_warns() -> None:
    series = v2_timeseries(
        [1, 2],
        samples=[v2_sample(1.0, 1)],
        metadata=v2_metadata(9),
    )
    assert "RW412" in codes(run(v2_request(basic_symbols(), [series])))


def test_stateless_requires_metadata_type() -> None:
    series = v2_timeseries([1, 2], samples=[v2_sample(1.0, 1)])
    analysis = run(v2_request(basic_symbols(), [series]), content_type=VALID_CONTENT_TYPE)
    assert "RW519" in codes(analysis)


def test_none_mode_does_not_require_metadata_type() -> None:
    series = v2_timeseries([1, 2], samples=[v2_sample(1.0, 1)])
    analysis = run(
        v2_request(basic_symbols(), [series]),
        content_type="application/x-protobuf;proto=io.prometheus.write.v2.Request;mode=none",
    )
    assert "RW519" not in codes(analysis)
    assert "RW517" in codes(analysis)


def test_stateless_st_requires_start_timestamps() -> None:
    series = v2_timeseries(
        [1, 2],
        samples=[v2_sample(1.0, 2000)],
        metadata=v2_metadata(1),
    )
    analysis = run(
        v2_request(basic_symbols(), [series]),
        content_type="application/x-protobuf;proto=io.prometheus.write.v2.Request;mode=stateless-st",
    )
    assert "RW520" in codes(analysis)


def test_stateless_st_accepts_start_timestamps() -> None:
    series = v2_timeseries(
        [1, 2],
        samples=[v2_sample(1.0, 2000, start_timestamp=1000)],
        metadata=v2_metadata(1),
    )
    analysis = run(
        v2_request(basic_symbols(), [series]),
        content_type="application/x-protobuf;proto=io.prometheus.write.v2.Request;mode=stateless-st",
    )
    assert "RW520" not in codes(analysis)
    assert "RW205" not in codes(analysis)


def test_stateless_classic_histogram_warns() -> None:
    symbols = ["", "__name__", "request_duration_seconds_bucket"]
    series = v2_timeseries(
        [1, 2],
        samples=[v2_sample(1.0, 1)],
        metadata=v2_metadata(3),
    )
    analysis = run(
        v2_request(symbols, [series]),
        content_type=VALID_CONTENT_TYPE,
    )
    assert "RW521" in codes(analysis)


def test_series_shape_checks() -> None:
    empty = v2_timeseries([1, 2], metadata=v2_metadata(1))
    analysis = run(v2_request(basic_symbols(), [empty]), content_type=VALID_CONTENT_TYPE)
    assert "RW509" in codes(analysis)

    mixed = v2_timeseries(
        [1, 2],
        samples=[v2_sample(1.0, 1)],
        histograms=[histogram_message(count_int=1, positive_spans=((0, 1),), positive_deltas=(1,))],
        metadata=v2_metadata(1),
    )
    assert "RW510" in codes(run(v2_request(basic_symbols(), [mixed])))


def test_histogram_timestamp_order() -> None:
    series = v2_timeseries(
        [1, 2],
        histograms=[
            histogram_message(count_int=1, timestamp=2000),
            histogram_message(count_int=1, timestamp=1000),
        ],
        metadata=v2_metadata(3),
    )
    assert "RW512" in codes(run(v2_request(basic_symbols(), [series])))
    duplicate = v2_timeseries(
        [1, 2],
        histograms=[
            histogram_message(count_int=1, timestamp=2000),
            histogram_message(count_int=1, timestamp=2000),
        ],
        metadata=v2_metadata(3),
    )
    assert "RW513" in codes(run(v2_request(basic_symbols(), [duplicate])))


def test_reserved_and_unknown_fields() -> None:
    assert "RW207" in codes(run(valid_request() + f_len(1, b"old"), protocol="v2"))
    series_with_reserved = valid_series() + f_len(6, b"x")
    reserved = v2_request(basic_symbols(), [series_with_reserved])
    assert "RW207" in codes(run(reserved))
    unknown = valid_request() + f_len(9, b"future")
    assert "RW205" in codes(run(unknown))


def test_duplicate_series_is_noted() -> None:
    analysis = run(v2_request(basic_symbols(), [valid_series(), valid_series()]))
    assert "RW414" in codes(analysis)


def test_v2_sample_uses_start_timestamp_field() -> None:
    series = v2_timeseries(
        [1, 2],
        samples=[v2_sample(1.0, 2000, start_timestamp=1000)],
        metadata=v2_metadata(1),
    )
    analysis = run(v2_request(basic_symbols(), [series]), content_type=VALID_CONTENT_TYPE)
    assert "RW205" not in codes(analysis)
    assert analysis.request is not None
    assert analysis.request.timeseries[0].samples[0].start_timestamp == 1000


def test_v2_sample_missing_value_uses_zero() -> None:
    series = v2_timeseries(
        [1, 2],
        samples=[f_double(2, 1000.0)],
        metadata=v2_metadata(1),
    )
    analysis = run(v2_request(basic_symbols(), [series]))
    assert analysis.request is not None
    assert analysis.request.timeseries[0].samples[0].value == 0.0


def test_valid_none_mode_has_no_findings() -> None:
    analysis = run(
        valid_request(),
        content_type="application/x-protobuf;proto=io.prometheus.write.v2.Request;mode=none",
    )
    assert analysis.mode == "none"
    assert analysis.issues.items == []


def test_valid_stateless_st_has_no_findings() -> None:
    series = v2_timeseries(
        [1, 2],
        samples=[v2_sample(1.0, 2000, start_timestamp=1000)],
        metadata=v2_metadata(1),
    )
    analysis = run(
        v2_request(basic_symbols(), [series]),
        content_type="application/x-protobuf;proto=io.prometheus.write.v2.Request;mode=stateless-st",
    )
    assert analysis.mode == "stateless-st"
    assert analysis.issues.items == []

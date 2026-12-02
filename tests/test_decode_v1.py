"""Remote-Write 1.0 decoding tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

from tests.helpers import (
    codes,
    f_len,
    histogram_message,
    label,
    run,
    v1_exemplar,
    v1_metadata,
    v1_request,
    v1_sample,
    v1_timeseries,
)


def valid_series() -> bytes:
    return v1_timeseries(
        [label("__name__", "http_requests_total"), label("job", "api")],
        samples=[v1_sample(1.0, 1_700_000_000_000), v1_sample(2.0, 1_700_000_001_000)],
    )


def test_valid_v1_request_has_no_findings() -> None:
    analysis = run(v1_request([valid_series()], [v1_metadata(1, "http_requests_total")]))
    assert analysis.protocol == "v1"
    assert analysis.issues.items == []


def test_missing_metric_name_warns() -> None:
    series = v1_timeseries([label("job", "api")], samples=[v1_sample(1.0, 1)])
    assert "RW401" in codes(run(v1_request([series])))


def test_unsorted_labels_are_errors() -> None:
    series = v1_timeseries(
        [label("job", "api"), label("__name__", "metric_total")],
        samples=[v1_sample(1.0, 1)],
    )
    assert "RW403" in codes(run(v1_request([series])))


def test_duplicate_and_empty_labels_are_errors() -> None:
    duplicate = v1_timeseries(
        [label("__name__", "metric_total"), label("job", "api"), label("job", "web")],
        samples=[v1_sample(1.0, 1)],
    )
    assert "RW402" in codes(run(v1_request([duplicate])))
    empty = v1_timeseries(
        [label("__name__", "metric_total"), label("job", "")],
        samples=[v1_sample(1.0, 1)],
    )
    assert "RW404" in codes(run(v1_request([empty])))


def test_invalid_v1_names_are_errors() -> None:
    bad_metric = v1_timeseries(
        [label("__name__", "bad-name")],
        samples=[v1_sample(1.0, 1)],
    )
    assert "RW405" in codes(run(v1_request([bad_metric])))
    bad_label = v1_timeseries(
        [label("__name__", "metric_total"), label("bad-name", "x")],
        samples=[v1_sample(1.0, 1)],
    )
    assert "RW406" in codes(run(v1_request([bad_label])))


def test_reserved_label_warns() -> None:
    series = v1_timeseries(
        [label("__name__", "metric_total"), label("__meta", "x")],
        samples=[v1_sample(1.0, 1)],
    )
    assert "RW411" in codes(run(v1_request([series])))


def test_sample_order_duplicates_and_start_timestamp() -> None:
    unordered = v1_timeseries(
        [label("__name__", "metric_total")],
        samples=[v1_sample(1.0, 2000), v1_sample(2.0, 1000)],
    )
    assert "RW407" in codes(run(v1_request([unordered])))
    duplicate = v1_timeseries(
        [label("__name__", "metric_total")],
        samples=[v1_sample(1.0, 2000), v1_sample(2.0, 2000)],
    )
    assert "RW408" in codes(run(v1_request([duplicate])))
    started = v1_timeseries(
        [label("__name__", "metric_total")],
        samples=[v1_sample(1.0, 2000, start_timestamp=3000)],
    )
    assert "RW205" in codes(run(v1_request([started])))


def test_v1_exemplar_timestamp_is_required() -> None:
    series = v1_timeseries(
        [label("__name__", "metric_total")],
        samples=[v1_sample(1.0, 2000)],
        exemplars=[v1_exemplar([label("trace_id", "abc")], 1.0, 0)],
    )
    assert "RW522" in codes(run(v1_request([series])))


def test_v1_metadata_checks() -> None:
    assert "RW410" in codes(run(v1_request([valid_series()], [v1_metadata(0, "")])))
    assert "RW409" in codes(run(v1_request([valid_series()], [v1_metadata(1, "bad-name")])))
    assert "RW412" in codes(run(v1_request([valid_series()], [v1_metadata(99, "m")])))


def test_v1_reserved_and_unknown_fields() -> None:
    reserved = v1_request([valid_series()]) + f_len(2, b"cortex")
    analysis = run(reserved)
    assert "RW206" in codes(analysis)
    unknown = v1_request([valid_series()]) + f_len(9, b"future")
    assert "RW205" in codes(run(unknown))


def test_v1_custom_values_warn() -> None:
    histogram = histogram_message(
        count_int=1,
        schema=0,
        positive_spans=((0, 1),),
        positive_deltas=(1,),
        custom_values=(1.0, 2.0),
    )
    series = v1_timeseries(
        [label("__name__", "metric_total")],
        histograms=[histogram],
    )
    assert "RW614" in codes(run(v1_request([series])))


def test_v1_duplicate_series_is_not_an_error() -> None:
    analysis = run(v1_request([valid_series(), valid_series()]))
    assert "RW414" not in codes(analysis)


def test_v1_protocol_detected_from_marker() -> None:
    analysis = run(v1_request([valid_series()]))
    assert analysis.protocol == "v1"
    assert analysis.mode == "none"

"""Native histogram rule tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

from tests.helpers import (
    basic_symbols,
    codes,
    histogram_message,
    run,
    v2_metadata,
    v2_request,
    v2_timeseries,
)


def check(histogram: bytes) -> list[str]:
    series = v2_timeseries(
        [1, 2],
        histograms=[histogram],
        metadata=v2_metadata(3),
    )
    return codes(run(v2_request(basic_symbols(), [series])))


def test_valid_native_histogram_has_no_findings() -> None:
    assert check(
        histogram_message(
            count_int=3,
            schema=0,
            zero_count_int=1,
            positive_spans=((0, 2),),
            positive_deltas=(1, 1),
        )
    ) == []


def test_valid_custom_histogram_has_no_findings() -> None:
    assert check(
        histogram_message(
            count_int=2,
            schema=-53,
            custom_values=(1.0, 2.0),
            positive_spans=((0, 2),),
            positive_deltas=(1, 1),
        )
    ) == []


def test_schema_range() -> None:
    assert "RW601" in check(histogram_message(count_int=1, schema=9))
    assert "RW601" in check(histogram_message(count_int=1, schema=-54))


def test_custom_values_required_and_validated() -> None:
    assert "RW602" in check(histogram_message(count_int=1, schema=-53))
    assert "RW602" in check(
        histogram_message(
            count_int=2,
            schema=-53,
            custom_values=(2.0, 1.0),
            positive_spans=((0, 2),),
            positive_deltas=(1, 1),
        )
    )


def test_custom_span_range() -> None:
    analysis = check(
        histogram_message(
            count_int=5,
            schema=-53,
            custom_values=(1.0, 2.0),
            positive_spans=((0, 5),),
            positive_deltas=(1, 1, 1, 1, 1),
        )
    )
    assert "RW603" in analysis


def test_span_length_mismatch() -> None:
    analysis = check(
        histogram_message(
            count_int=1,
            schema=0,
            positive_spans=((0, 2),),
            positive_deltas=(1,),
        )
    )
    assert "RW604" in analysis


def test_mixed_encodings() -> None:
    float_count = histogram_message(
        count_float=1.0,
        schema=0,
        positive_spans=((0, 1),),
        positive_deltas=(1,),
    )
    assert "RW605" in check(float_count)
    int_count = histogram_message(
        count_int=1,
        schema=0,
        positive_spans=((0, 1),),
        positive_counts=(1.0,),
    )
    assert "RW605" in check(int_count)
    both = histogram_message(
        count_int=1,
        schema=0,
        positive_spans=((0, 1),),
        positive_deltas=(1,),
        positive_counts=(1.0,),
    )
    assert "RW605" in check(both)


def test_count_mismatch() -> None:
    analysis = check(
        histogram_message(
            count_int=5,
            schema=0,
            positive_spans=((0, 2),),
            positive_deltas=(1, 1),
        )
    )
    assert "RW606" in analysis


def test_negative_cumulative_population() -> None:
    analysis = check(
        histogram_message(
            schema=0,
            positive_spans=((0, 2),),
            positive_deltas=(-3, 1),
        )
    )
    assert "RW607" in analysis


def test_custom_histogram_rejects_negative_and_zero_buckets() -> None:
    analysis = check(
        histogram_message(
            count_int=2,
            schema=-53,
            zero_threshold=0.5,
            custom_values=(1.0, 2.0),
            positive_spans=((0, 2),),
            positive_deltas=(1, 1),
        )
    )
    assert "RW608" in analysis


def test_reset_hint_and_start_timestamp() -> None:
    assert "RW609" in check(histogram_message(count_int=1, reset_hint=9))
    assert "RW610" in check(
        histogram_message(
            count_int=1,
            timestamp=2000,
            start_timestamp=3000,
        )
    )


def test_zero_threshold_and_empty_span() -> None:
    assert "RW611" in check(histogram_message(count_int=1, zero_threshold=-1.0))
    assert "RW612" in check(
        histogram_message(
            count_int=1,
            positive_spans=((0, 0),),
        )
    )


def test_oneof_conflicts() -> None:
    assert "RW613" in check(
        histogram_message(count_int=1, count_float=1.0)
    )
    assert "RW613" in check(
        histogram_message(
            count_int=1,
            zero_count_int=0,
            zero_count_float=0.0,
        )
    )


def test_custom_values_without_custom_schema() -> None:
    assert "RW614" in check(
        histogram_message(count_int=1, schema=0, custom_values=(1.0,))
    )


def test_population_without_count() -> None:
    analysis = check(
        histogram_message(
            schema=0,
            positive_spans=((0, 1),),
            positive_deltas=(1,),
        )
    )
    assert "RW616" in analysis


def test_negative_float_population() -> None:
    analysis = check(
        histogram_message(
            schema=0,
            positive_spans=((0, 2),),
            positive_counts=(-1.0, 2.0),
        )
    )
    assert "RW617" in analysis

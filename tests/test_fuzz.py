"""Deterministic fuzz and invariant tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import random

from baysoz_rwcanon.decode import analyze
from baysoz_rwcanon.model import Config
from baysoz_rwcanon.rules import RULES, IssueSink
from baysoz_rwcanon.snappy import SnappyError, decompress
from tests.helpers import pack, v2_metadata, v2_request, v2_sample, v2_timeseries


def template_body() -> bytes:
    symbols = ["", "__name__", "http_requests_total", "job", "api"]
    series = v2_timeseries(
        [1, 2, 3, 4],
        samples=[v2_sample(1.0, 1_700_000_000_000)],
        metadata=v2_metadata(1),
    )
    return pack(v2_request(symbols, [series]))


def test_random_bodies_never_raise() -> None:
    rng = random.Random(20261031)
    for _ in range(500):
        body = rng.randbytes(rng.randrange(0, 512))
        analysis = analyze(body, Config(protocol="auto"))
        for item in analysis.issues.items:
            assert item.code in RULES
            assert item.severity in {"error", "warning", "note"}


def test_mutated_remote_write_bodies_never_raise() -> None:
    rng = random.Random(7)
    body = bytearray(template_body())
    for _ in range(300):
        mutated = bytearray(body)
        for _ in range(rng.randrange(1, 5)):
            position = rng.randrange(len(mutated))
            mutated[position] ^= rng.randrange(1, 256)
        analysis = analyze(bytes(mutated), Config(protocol="auto"))
        for item in analysis.issues.items:
            assert item.code in RULES


def test_random_snappy_blocks_never_raise_unexpectedly() -> None:
    rng = random.Random(99)
    for _ in range(500):
        block = rng.randbytes(rng.randrange(0, 128))
        try:
            output = decompress(block, max_output=4096)
        except SnappyError:
            continue
        assert len(output) <= 4096


def test_issue_sink_deduplicates() -> None:
    sink = IssueSink()
    sink.add("RW101", "payload", "same")
    sink.add("RW101", "payload", "same")
    sink.add("RW101", "payload", "different")
    assert len(sink.items) == 2


def test_issue_sink_rejects_unknown_codes() -> None:
    sink = IssueSink()
    try:
        sink.add("RW999", "payload", "unknown")
    except KeyError:
        pass
    else:
        raise AssertionError("unknown rule codes must be rejected")

"""CLI and header negotiation tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import io
import json
import sys
import types

import pytest

from baysoz_rwcanon.cli import main
from baysoz_rwcanon.decode import parse_content_type
from tests.helpers import (
    codes,
    f_len,
    label,
    pack,
    run,
    v1_exemplar,
    v1_request,
    v1_sample,
    v1_timeseries,
    v2_exemplar,
    v2_metadata,
    v2_request,
    v2_sample,
    v2_timeseries,
)

V2_CONTENT_TYPE = (
    "application/x-protobuf;proto=io.prometheus.write.v2.Request;mode=stateless"
)


def v1_payload() -> bytes:
    series = v1_timeseries(
        [label("__name__", "http_requests_total"), label("job", "api")],
        samples=[v1_sample(1.0, 1000)],
    )
    return pack(v1_request([series]))


def v2_payload() -> bytes:
    symbols = ["", "__name__", "http_requests_total", "job", "api", "trace_id", "abc"]
    series = v2_timeseries(
        [1, 2, 3, 4],
        samples=[v2_sample(1.0, 1000)],
        metadata=v2_metadata(1),
    )
    return pack(v2_request(symbols, [series]))


def adversarial_payload() -> bytes:
    symbols = ["", "__name__", "metric_total", "job", "api", "job"]
    series = v2_timeseries(
        [3, 4, 1, 2],
        samples=[v2_sample(1.0, 1000)],
        exemplars=[v2_exemplar([1], 1.0, 0)],
        metadata=v2_metadata(1),
    )
    return pack(v2_request(symbols, [series]))


def test_parse_content_type_with_quoted_parameter() -> None:
    media_type, parameters = parse_content_type(
        'application/x-protobuf; proto="io.prometheus.write.v2.Request"; mode=stateless'
    )
    assert media_type == "application/x-protobuf"
    assert parameters["proto"] == "io.prometheus.write.v2.Request"
    assert parameters["mode"] == "stateless"


def test_parse_content_type_rejects_malformed_parameters() -> None:
    with pytest.raises(ValueError):
        parse_content_type("")
    with pytest.raises(ValueError):
        parse_content_type("application/x-protobuf; broken")


def test_valid_headers_produce_no_header_findings() -> None:
    analysis = run(
        v2_payload(),
        content_type=V2_CONTENT_TYPE,
        content_encoding="snappy",
        version_header="2.0.0",
        user_agent="agent/1.0",
    )
    assert "RW303" not in codes(analysis)
    assert "RW304" not in codes(analysis)
    assert "RW305" not in codes(analysis)
    assert "RW306" not in codes(analysis)


def test_invalid_transport_headers() -> None:
    assert "RW303" in codes(run(v2_payload(), content_type="text/plain"))
    assert "RW303" in codes(
        run(v2_payload(), content_type="application/x-protobuf;broken")
    )
    assert "RW303" in codes(
        run(v2_payload(), content_type="application/x-protobuf;proto=unknown")
    )
    assert "RW304" in codes(run(v2_payload(), content_encoding="gzip"))
    assert "RW306" in codes(run(v2_payload(), user_agent="   "))


def test_version_header_checks() -> None:
    assert "RW305" in codes(run(v2_payload(), version_header=""))
    assert "RW305" in codes(run(v2_payload(), version_header="9.9.9"))
    assert "RW305" in codes(
        run(
            v1_payload(),
            content_type="application/x-protobuf;proto=prometheus.WriteRequest",
            version_header="2.0.0",
        )
    )


def test_header_and_wire_conflicts() -> None:
    assert "RW311" in codes(
        run(
            v1_payload(),
            content_type="application/x-protobuf;proto=io.prometheus.write.v2.Request",
        )
    )
    assert "RW302" in codes(run(v1_payload(), protocol="v2"))
    assert "RW305" in codes(
        run(
            v1_payload(),
            protocol="v1",
            version_header="2.0.0",
        )
    )


def test_v1_rejects_v2_modes() -> None:
    analysis = run(
        v1_payload(),
        content_type="application/x-protobuf;proto=io.prometheus.write.v1.Request;mode=stateless",
    )
    assert "RW307" in codes(analysis)
    assert analysis.mode == "none"


def test_invalid_mode_parameter_warns() -> None:
    analysis = run(
        v2_payload(),
        content_type="application/x-protobuf;proto=io.prometheus.write.v2.Request;mode=fast",
    )
    assert "RW307" in codes(analysis)


def test_undetermined_protocol() -> None:
    assert "RW301" in codes(run(b""))


def test_conflicting_wire_markers() -> None:
    body = f_len(1, b"") + f_len(4, b"symbol")
    assert "RW302" in codes(run(body))


def test_empty_request_warns() -> None:
    assert "RW309" in codes(run(v1_request([]), protocol="v1"))


def run_cli(argv: list[str]) -> int:
    return main(argv)


def test_cli_version_and_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as version_exit:
        main(["--version"])
    assert version_exit.value.code == 0
    version_output = capsys.readouterr().out
    assert "Baysöz Labs" in version_output
    assert "baysoz-rwcanon 0.1.0" in version_output

    with pytest.raises(SystemExit) as help_exit:
        main(["--help"])
    assert help_exit.value.code == 0
    help_output = capsys.readouterr().out
    assert "Baysöz Labs" in help_output


def test_cli_rules_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules", "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["vendor"] == "Baysöz Labs <baysozlabs@proton.me>"
    assert document["count"] == len(document["rules"]) >= 70
    assert document["rules"][0]["code"] == "RW101"


def test_cli_check_valid_text(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "valid.bin"
    path.write_bytes(v1_payload())
    assert main(["check", str(path)]) == 0
    output = capsys.readouterr().out
    assert "PASS" in output
    assert "Baysöz Labs" in output
    assert "protocol: v1" in output


def test_cli_check_adversarial_gate(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "bad.bin"
    path.write_bytes(adversarial_payload())
    assert (
        main(
            [
                "check",
                str(path),
                "--content-type",
                V2_CONTENT_TYPE,
                "--fail-on",
                "warning",
            ]
        )
        == 1
    )
    output = capsys.readouterr().out
    assert "FAIL" in output
    assert "RW403" in output


def test_cli_fail_on_never(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "bad.bin"
    path.write_bytes(adversarial_payload())
    assert (
        main(
            [
                "check",
                str(path),
                "--content-type",
                V2_CONTENT_TYPE,
                "--fail-on",
                "never",
            ]
        )
        == 0
    )
    capsys.readouterr()


def test_cli_json_and_sarif_outputs(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "bad.bin"
    path.write_bytes(adversarial_payload())
    assert (
        main(
            [
                "check",
                str(path),
                "--content-type",
                V2_CONTENT_TYPE,
                "--format",
                "json",
                "--fail-on",
                "never",
            ]
        )
        == 0
    )
    document = json.loads(capsys.readouterr().out)
    assert document["tool"] == "baysoz-rwcanon"
    assert document["vendor"] == "Baysöz Labs <baysozlabs@proton.me>"
    assert document["protocol"] == "v2"
    assert any(item["code"] == "RW403" for item in document["issues"])

    assert (
        main(
            [
                "check",
                str(path),
                "--content-type",
                V2_CONTENT_TYPE,
                "--format",
                "sarif",
                "--fail-on",
                "never",
            ]
        )
        == 0
    )
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    run_document = sarif["runs"][0]
    assert run_document["tool"]["driver"]["name"] == "baysoz-rwcanon"
    assert run_document["results"]


def test_cli_output_file(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    source = tmp_path / "valid.bin"
    source.write_bytes(v1_payload())
    target = tmp_path / "report.json"
    assert (
        main(["check", str(source), "--format", "json", "--output", str(target)])
        == 0
    )
    assert capsys.readouterr().out == ""
    assert json.loads(target.read_text(encoding="utf-8"))["summary"]["passed"] is True


def test_cli_decode_and_failure(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "valid.bin"
    path.write_bytes(v2_payload())
    assert main(["decode", str(path), "--pretty"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["request"]["protocol"] == "v2"
    assert document["request"]["timeseries"][0]["labels"][0]["name"] == "__name__"

    broken = tmp_path / "broken.bin"
    broken.write_bytes(b"")
    assert main(["decode", str(broken)]) == 2
    assert "RW105" in capsys.readouterr().err


def test_cli_missing_file(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", "/definitely/not/a/file"]) == 2
    assert "baysoz-rwcanon: error:" in capsys.readouterr().err


def test_cli_stdin(monkeypatch, capsys: pytest.CaptureFixture[str]) -> None:
    fake = types.SimpleNamespace(buffer=io.BytesIO(v1_payload()))
    monkeypatch.setattr(sys, "stdin", fake)
    assert main(["check", "-"]) == 0
    assert "PASS" in capsys.readouterr().out


def test_cli_inventory_and_policy(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "valid.bin"
    path.write_bytes(v1_payload())
    inventory = tmp_path / "inventory.txt"
    inventory.write_text("other_metric\n", encoding="utf-8")
    assert (
        main(
            [
                "check",
                str(path),
                "--inventory",
                str(inventory),
                "--fail-on",
                "warning",
            ]
        )
        == 1
    )
    output = capsys.readouterr().out
    assert "RW803" in output

    inventory.write_text("http_requests_total\n", encoding="utf-8")
    assert main(["check", str(path), "--inventory", str(inventory)]) == 0
    assert "RW803" not in capsys.readouterr().out


def test_cli_policy_limits(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "valid.bin"
    path.write_bytes(v1_payload())
    assert (
        main(["check", str(path), "--max-labels", "1", "--fail-on", "never"]) == 0
    )
    assert "RW801" in capsys.readouterr().out
    assert (
        main(["check", str(path), "--max-samples", "0", "--fail-on", "never"]) == 0
    )
    assert "RW802" not in capsys.readouterr().out


def test_cli_decompression_limit(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "valid.bin"
    path.write_bytes(v1_payload())
    assert main(["check", str(path), "--max-decompressed-bytes", "1"]) == 1
    assert "RW103" in capsys.readouterr().out


def test_cli_malformed_inventory(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "valid.bin"
    path.write_bytes(v1_payload())
    inventory = tmp_path / "inventory.json"
    inventory.write_text("{bad json", encoding="utf-8")
    assert main(["check", str(path), "--inventory", str(inventory)]) == 2
    assert "error" in capsys.readouterr().err


def test_cli_exemplar_only_stateless_warning(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    symbols = ["", "__name__", "metric_total", "trace_id", "abc"]
    series = v2_timeseries(
        [1, 2],
        exemplars=[v2_exemplar([3, 4], 1.0, 900)],
        metadata=v2_metadata(1),
    )
    path = tmp_path / "exemplar.bin"
    path.write_bytes(pack(v2_request(symbols, [series])))
    assert (
        main(
            [
                "check",
                str(path),
                "--content-type",
                V2_CONTENT_TYPE,
                "--fail-on",
                "warning",
            ]
        )
        == 1
    )
    assert "RW518" in capsys.readouterr().out


def test_cli_v1_exemplar_missing_timestamp(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    series = v1_timeseries(
        [label("__name__", "metric_total")],
        samples=[v1_sample(1.0, 1000)],
        exemplars=[v1_exemplar([label("trace_id", "abc")], 1.0, 0)],
    )
    path = tmp_path / "exemplar.bin"
    path.write_bytes(pack(v1_request([series])))
    assert main(["check", str(path), "--fail-on", "warning"]) == 1
    assert "RW522" in capsys.readouterr().out

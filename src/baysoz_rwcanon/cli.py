"""Command-line interface for baysoz-rwcanon.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

from . import PROJECT_URL, TOOL_NAME, VENDOR, __version__
from .decode import MODES, Analysis, analyze
from .model import Config, Exemplar, Histogram, Metadata, TimeSeries, WriteRequest
from .report import render_json, render_text, summary_for
from .rules import RULES
from .sarif import render_sarif

DESCRIPTION = (
    "Offline Prometheus Remote-Write 1.0/2.0 wire-conformance oracle. "
    "Baysöz Labs <baysozlabs@proton.me>"
)
EPILOG = (
    "Baysöz Labs <baysozlabs@proton.me>\n"
    f"{PROJECT_URL}\n"
    "Remote-Write 1.0: https://prometheus.io/docs/specs/prw/remote_write_spec/\n"
    "Remote-Write 2.0: https://prometheus.io/docs/specs/prw/remote_write_spec_2_0/"
)
VERSION_TEXT = f"{TOOL_NAME} {__version__} — {VENDOR}"


def _non_negative(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{value!r} is not an integer") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("value must not be negative")
    return parsed


def _add_version(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--version",
        action="version",
        version=VERSION_TEXT,
        help="show version and vendor attribution",
    )


def _add_payload(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "payload",
        nargs="?",
        default="-",
        help="raw Snappy-compressed Remote-Write body, or - for stdin",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_version(parser)
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser(
        "check",
        help="validate a payload and emit findings",
        description="Validate a Remote-Write body and gate on findings.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_version(check)
    _add_payload(check)
    check.add_argument(
        "--proto",
        choices=("auto", "v1", "v2"),
        default="auto",
        help="force the Remote-Write schema instead of auto-detecting",
    )
    check.add_argument(
        "--mode",
        choices=tuple(sorted(MODES)),
        default=None,
        help="Remote-Write 2.0 mode (default: none or Content-Type mode)",
    )
    check.add_argument("--content-type", default=None, help="Content-Type request header")
    check.add_argument(
        "--content-encoding",
        default=None,
        help="Content-Encoding request header (expected: snappy)",
    )
    check.add_argument(
        "--version-header",
        default=None,
        dest="version_header",
        help="X-Prometheus-Remote-Write-Version request header",
    )
    check.add_argument("--user-agent", default=None, help="User-Agent request header")
    check.add_argument(
        "--max-decompressed-bytes",
        type=_non_negative,
        default=256 * 1024 * 1024,
        help="maximum Snappy output size (default: 268435456)",
    )
    check.add_argument(
        "--max-labels",
        type=_non_negative,
        default=0,
        help="maximum labels per series (0 disables the limit)",
    )
    check.add_argument(
        "--max-samples",
        type=_non_negative,
        default=0,
        help="maximum samples per series (0 disables the limit)",
    )
    check.add_argument(
        "--inventory",
        default=None,
        help="file listing expected metric names (JSON array or newline-delimited)",
    )
    check.add_argument(
        "--fail-on",
        choices=("error", "warning", "never"),
        default="error",
        help="lowest severity that fails the gate (default: error)",
    )
    check.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="output format (default: text)",
    )
    check.add_argument("--output", default=None, help="write the report to a file")

    decode = subparsers.add_parser(
        "decode",
        help="print a normalized JSON view of a payload",
        description="Decode a Remote-Write body into normalized JSON.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_version(decode)
    _add_payload(decode)
    decode.add_argument(
        "--proto",
        choices=("auto", "v1", "v2"),
        default="auto",
        help="force the Remote-Write schema instead of auto-detecting",
    )
    decode.add_argument("--content-type", default=None, help="Content-Type request header")
    decode.add_argument(
        "--max-decompressed-bytes",
        type=_non_negative,
        default=256 * 1024 * 1024,
        help="maximum Snappy output size (default: 268435456)",
    )
    decode.add_argument("--pretty", action="store_true", help="indent JSON output")
    decode.add_argument("--output", default=None, help="write JSON to a file")

    rules = subparsers.add_parser(
        "rules",
        help="list the conformance rule catalog",
        description="Print every rule code, severity, title, and description.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_version(rules)
    rules.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )

    return parser


def _read_payload(payload: str) -> bytes:
    if payload == "-":
        return sys.stdin.buffer.read()
    return Path(payload).read_bytes()


def _load_inventory(path: str | None) -> tuple[set[str], str | None]:
    if path is None:
        return set(), None
    text = Path(path).read_text(encoding="utf-8")
    stripped = text.lstrip()
    values: list[str] = []
    if stripped.startswith("[") or stripped.startswith("{"):
        data = json.loads(text)
        if isinstance(data, dict):
            values = [str(key) for key in data]
        elif isinstance(data, list):
            for item in data:
                if not isinstance(item, str):
                    raise ValueError("inventory JSON array must contain only strings")
                values.append(item)
        else:
            raise ValueError("inventory JSON must be an array or object")
    else:
        for line in text.splitlines():
            candidate = line.strip()
            if candidate and not candidate.startswith("#"):
                values.append(candidate)
    return set(values), path


def _json_float(value: float) -> float | str:
    if math.isnan(value):
        return "NaN"
    if value == math.inf:
        return "+Inf"
    if value == -math.inf:
        return "-Inf"
    return value


def _metadata_dict(metadata: Metadata | None) -> dict[str, object] | None:
    if metadata is None:
        return None
    return {
        "type": metadata.metric_type,
        "help": metadata.help,
        "unit": metadata.unit,
        "help_ref": metadata.help_ref,
        "unit_ref": metadata.unit_ref,
    }


def _histogram_dict(histogram: Histogram) -> dict[str, object]:
    return {
        "count_int": histogram.count_int,
        "count_float": (
            None if histogram.count_float is None else _json_float(histogram.count_float)
        ),
        "sum": _json_float(histogram.sum_value),
        "schema": histogram.schema,
        "zero_threshold": _json_float(histogram.zero_threshold),
        "zero_count_int": histogram.zero_count_int,
        "zero_count_float": (
            None
            if histogram.zero_count_float is None
            else _json_float(histogram.zero_count_float)
        ),
        "negative_spans": [
            {"offset": span.offset, "length": span.length}
            for span in histogram.negative_spans
        ],
        "negative_deltas": histogram.negative_deltas,
        "negative_counts": [_json_float(value) for value in histogram.negative_counts],
        "positive_spans": [
            {"offset": span.offset, "length": span.length}
            for span in histogram.positive_spans
        ],
        "positive_deltas": histogram.positive_deltas,
        "positive_counts": [_json_float(value) for value in histogram.positive_counts],
        "reset_hint": histogram.reset_hint,
        "timestamp": histogram.timestamp,
        "custom_values": [_json_float(value) for value in histogram.custom_values],
        "start_timestamp": histogram.start_timestamp,
    }


def _exemplar_dict(exemplar: Exemplar) -> dict[str, object]:
    return {
        "labels": [{"name": label.name, "value": label.value} for label in exemplar.labels],
        "value": _json_float(exemplar.value),
        "timestamp": exemplar.timestamp,
        "label_refs": exemplar.label_refs,
    }


def _series_dict(series: TimeSeries) -> dict[str, object]:
    return {
        "labels": [{"name": label.name, "value": label.value} for label in series.labels],
        "label_refs": series.label_refs,
        "samples": [
            {
                "value": _json_float(sample.value),
                "timestamp": sample.timestamp,
                "start_timestamp": sample.start_timestamp,
            }
            for sample in series.samples
        ],
        "histograms": [_histogram_dict(histogram) for histogram in series.histograms],
        "exemplars": [_exemplar_dict(exemplar) for exemplar in series.exemplars],
        "metadata": _metadata_dict(series.metadata),
    }


def request_to_dict(request: WriteRequest) -> dict[str, object]:
    return {
        "protocol": request.protocol,
        "symbols": request.symbols,
        "metadata": [
            {
                "type": item.metric_type,
                "family_name": item.family_name,
                "help": item.help,
                "unit": item.unit,
            }
            for item in request.metadata
        ],
        "timeseries": [_series_dict(series) for series in request.timeseries],
    }


def _analysis_to_dict(analysis: Analysis) -> dict[str, object]:
    return {
        "tool": TOOL_NAME,
        "version": __version__,
        "vendor": VENDOR,
        "protocol": analysis.protocol,
        "mode": analysis.mode,
        "request": (
            None if analysis.request is None else request_to_dict(analysis.request)
        ),
        "issues": [
            {
                "code": item.code,
                "severity": item.severity,
                "path": item.path,
                "message": item.message,
            }
            for item in analysis.issues.items
        ],
    }


def _write_or_print(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _gate_failed(analysis: Analysis, fail_on: str) -> bool:
    summary = summary_for(analysis)
    errors = int(summary["errors"])
    warnings = int(summary["warnings"])
    if fail_on == "never":
        return False
    if fail_on == "warning":
        return errors > 0 or warnings > 0
    return errors > 0


def _cmd_check(args: argparse.Namespace) -> int:
    body = _read_payload(args.payload)
    inventory, inventory_name = _load_inventory(args.inventory)
    config = Config(
        protocol=args.proto,
        mode=args.mode,
        content_type=args.content_type,
        content_encoding=args.content_encoding,
        version_header=args.version_header,
        user_agent=args.user_agent,
        max_decompressed=args.max_decompressed_bytes,
        max_labels=args.max_labels,
        max_samples=args.max_samples,
        inventory=inventory,
        inventory_name=inventory_name,
    )
    analysis = analyze(body, config)
    if args.format == "text":
        text = render_text(analysis, args.payload)
    elif args.format == "json":
        text = render_json(analysis, args.payload)
    else:
        text = render_sarif(analysis, args.payload)
    _write_or_print(text, args.output)
    return 1 if _gate_failed(analysis, args.fail_on) else 0


def _cmd_decode(args: argparse.Namespace) -> int:
    body = _read_payload(args.payload)
    config = Config(
        protocol=args.proto,
        content_type=args.content_type,
        max_decompressed=args.max_decompressed_bytes,
    )
    analysis = analyze(body, config)
    if analysis.request is None:
        for item in analysis.issues.items:
            sys.stderr.write(f"{item.severity}: {item.code} {item.message}\n")
        return 2
    document = _analysis_to_dict(analysis)
    text = json.dumps(
        document,
        indent=2 if args.pretty else None,
        ensure_ascii=False,
        allow_nan=False,
    )
    _write_or_print(text, args.output)
    return 0


def _rules_text() -> str:
    lines = [f"{TOOL_NAME} {__version__} — {VENDOR}", ""]
    for code in sorted(RULES):
        rule = RULES[code]
        lines.append(f"{rule.code}  {rule.severity.upper():7}  {rule.title}")
        lines.append(f"    {rule.description}")
    return "\n".join(lines) + "\n"


def _rules_json() -> str:
    rules = [
        {
            "code": RULES[code].code,
            "severity": RULES[code].severity,
            "title": RULES[code].title,
            "description": RULES[code].description,
        }
        for code in sorted(RULES)
    ]
    document = {
        "tool": TOOL_NAME,
        "version": __version__,
        "vendor": VENDOR,
        "count": len(rules),
        "rules": rules,
    }
    return json.dumps(document, indent=2, ensure_ascii=False)


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        sys.stdout.write(_rules_json() + "\n")
    else:
        sys.stdout.write(_rules_text())
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            return _cmd_check(args)
        if args.command == "decode":
            return _cmd_decode(args)
        if args.command == "rules":
            return _cmd_rules(args)
    except OSError as exc:
        sys.stderr.write(f"{TOOL_NAME}: error: {exc}\n")
        return 2
    except ValueError as exc:
        sys.stderr.write(f"{TOOL_NAME}: error: {exc}\n")
        return 2
    parser.error(f"unknown command {args.command!r}")
    return 2

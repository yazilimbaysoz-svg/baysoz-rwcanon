"""Text and JSON report rendering.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json

from . import TOOL_NAME, VENDOR, __version__
from .decode import Analysis
from .model import stats_for


def _safe(text: str) -> str:
    return "".join(
        character if character.isprintable() or character == " " else f"\\x{ord(character):02x}"
        for character in text
    )


def summary_for(analysis: Analysis) -> dict[str, object]:
    issues = analysis.issues
    errors = issues.errors()
    warnings = issues.warnings()
    notes = issues.notes()
    return {
        "errors": errors,
        "warnings": warnings,
        "notes": notes,
        "passed": errors == 0,
    }


def stats_for_analysis(analysis: Analysis) -> dict[str, int]:
    if analysis.request is None:
        return {
            "timeseries": 0,
            "samples": 0,
            "histograms": 0,
            "exemplars": 0,
            "symbols": 0,
            "metadata": 0,
        }
    stats = stats_for(analysis.request)
    return {
        "timeseries": stats.timeseries,
        "samples": stats.samples,
        "histograms": stats.histograms,
        "exemplars": stats.exemplars,
        "symbols": stats.symbols,
        "metadata": stats.metadata,
    }


def to_dict(analysis: Analysis, payload: str) -> dict[str, object]:
    issues = [
        {
            "code": item.code,
            "severity": item.severity,
            "path": item.path,
            "message": item.message,
        }
        for item in analysis.issues.items
    ]
    return {
        "tool": TOOL_NAME,
        "version": __version__,
        "vendor": VENDOR,
        "payload": payload,
        "protocol": analysis.protocol,
        "mode": analysis.mode,
        "stats": stats_for_analysis(analysis),
        "summary": summary_for(analysis),
        "issues": issues,
    }


def render_json(analysis: Analysis, payload: str) -> str:
    return json.dumps(to_dict(analysis, payload), indent=2, ensure_ascii=False)


def render_text(analysis: Analysis, payload: str) -> str:
    stats = stats_for_analysis(analysis)
    summary = summary_for(analysis)
    lines = [
        f"{TOOL_NAME} {__version__} — {VENDOR}",
        f"payload: {_safe(payload)}",
        f"protocol: {analysis.protocol or 'undetermined'}",
        f"mode: {analysis.mode}",
        (
            "stats: "
            f"timeseries={stats['timeseries']} samples={stats['samples']} "
            f"histograms={stats['histograms']} exemplars={stats['exemplars']} "
            f"symbols={stats['symbols']} metadata={stats['metadata']}"
        ),
        "",
    ]
    for item in analysis.issues.items:
        lines.append(
            f"{item.severity.upper():7} {item.code} [{_safe(item.path)}] {_safe(item.message)}"
        )
    if not analysis.issues.items:
        lines.append("no findings")
    verdict = "PASS" if summary["passed"] else "FAIL"
    lines.extend(
        [
            "",
            (
                f"{verdict}: {summary['errors']} error(s), "
                f"{summary['warnings']} warning(s), {summary['notes']} note(s)"
            ),
        ]
    )
    return "\n".join(lines) + "\n"

"""SARIF 2.1.0 generation.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import PROJECT_URL, TOOL_NAME, VENDOR, __version__
from .decode import Analysis
from .rules import RULES

SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/"
    "schemas/sarif-schema-2.1.0.json"
)


def _artifact_uri(payload: str) -> str:
    if payload == "-":
        return "stdin"
    try:
        return Path(payload).resolve().as_uri()
    except (OSError, ValueError):
        return payload


def _fingerprint(code: str, path: str, message: str) -> str:
    material = f"{code}\x00{path}\x00{message}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:32]


def build_sarif(analysis: Analysis, payload: str) -> dict[str, object]:
    ordered = [RULES[code] for code in sorted(RULES)]
    index = {rule.code: position for position, rule in enumerate(ordered)}
    rules = [
        {
            "id": rule.code,
            "name": rule.title,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.description},
            "helpUri": f"{PROJECT_URL}/blob/main/docs/ARCHITECTURE.md",
            "defaultConfiguration": {"level": rule.severity},
        }
        for rule in ordered
    ]
    results = []
    for item in analysis.issues.items:
        results.append(
            {
                "ruleId": item.code,
                "ruleIndex": index[item.code],
                "level": item.severity,
                "message": {"text": item.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _artifact_uri(payload)},
                            "region": {"startLine": 1, "startColumn": 1},
                        }
                    }
                ],
                "partialFingerprints": {
                    "baysozRwcanon/v1": _fingerprint(
                        item.code,
                        item.path,
                        item.message,
                    )
                },
                "properties": {"path": item.path},
            }
        )
    document = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "fullName": f"{TOOL_NAME} — {VENDOR}",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": PROJECT_URL,
                        "rules": rules,
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "results": results,
            }
        ],
    }
    return document


def render_sarif(analysis: Analysis, payload: str) -> str:
    return json.dumps(build_sarif(analysis, payload), indent=2, ensure_ascii=False)

# Plan — baysoz-rwcanon

**Author:** Baysöz Labs <baysozlabs@proton.me>

## 1. Objective

Deliver a zero-dependency, offline Prometheus Remote-Write 1.0/2.0
conformance oracle that can gate CI with deterministic text, JSON, or SARIF
output.

## 2. Work breakdown

| Phase | Deliverable | Status |
| --- | --- | --- |
| P0 | Ecosystem research and gap analysis | complete |
| P1 | Enterprise repository skeleton and documentation | complete |
| P2 | Snappy block decoder and literal encoder | complete |
| P3 | Protobuf wire reader with packed/unpacked support | complete |
| P4 | Remote-Write v1 and v2 decoders and protocol detection | complete |
| P5 | Rule catalog and mode-aware semantic engine | complete |
| P6 | Text, JSON, and SARIF 2.1.0 reporting | complete |
| P7 | CLI with `check`, `decode`, `rules`, `--version`, `--help` | complete |
| P8 | Adversarial pytest suite and quality gates | complete |
| P9 | Live tribunal execution against hostile payloads | complete |
| P10 | Public GitHub publication and showcase result | complete |

## 3. Quality gates

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error --metrics=off .
```

Acceptance requires all tests green and zero static or security findings.

## 4. Rule coverage targets

- Transport: Snappy framing, declared length, size caps, truncation.
- Protobuf: varints, wire types, truncation, packed arrays, UTF-8.
- Negotiation: content type, proto parameter, mode parameter, version header.
- v1 semantics: labels, metric names, sample ordering, metadata.
- v2 semantics: symbols, references, series shape, metadata, modes.
- Histograms: schema, spans, custom values, deltas, counts, reset hints.
- Policy: label/sample limits and optional metric inventory.

## 5. Release criteria

1. Valid fixtures across all supported protocols/modes produce zero findings.
2. Every finding has a catalogued code and a deterministic path.
3. Hostile inputs never produce a traceback.
4. `--version`, `--help`, text, JSON, and SARIF attribute Baysöz Labs.
5. Repository is published with a description and topics.

## 6. Future work

- Response-side `X-Prometheus-Remote-Write-*-Written` validation.
- Optional OTLP-to-Remote-Write mapping diagnostics.
- Structured baseline/waiver files with expiry metadata.
- GitHub Action wrapper for one-line adoption.

# baysoz-rwcanon

[![Vendor](https://img.shields.io/badge/vendor-Bays%C3%B6z%20Labs-0b7285)](https://github.com/yazilimbaysoz-svg)
[![CI](https://github.com/yazilimbaysoz-svg/baysoz-rwcanon/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-rwcanon/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776ab)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-success)](pyproject.toml)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-orange)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

**Offline Prometheus Remote-Write 1.0/2.0 wire-conformance oracle.**
Baysöz Labs <baysozlabs@proton.me>

`baysoz-rwcanon` reads a raw Remote-Write HTTP body, validates the Snappy block
and Protobuf wire format, resolves the Remote-Write 2.0 symbol table, applies
mode-aware semantic rules, and emits text, JSON, or SARIF 2.1.0 for CI.

It performs **no network access**, requires **zero third-party runtime
dependencies**, and never loads a local model or external service.

## Why this exists

Prometheus Remote-Write is the ingestion contract behind Prometheus, Grafana
Alloy, OpenTelemetry Collector exporters, Telegraf, Thanos Receive, Mimir,
Cortex, VictoriaMetrics, and many commercial backends. Remote-Write 2.0 adds
interned symbols, metadata references, exemplars, start timestamps, native
histograms, and `none` / `stateless` / `stateless-st` modes.

When a sender and receiver disagree, the failure is often silent: a v2 payload
decoded with the v1 schema can look empty, a bad symbol reference can corrupt
series identity, and an inconsistent histogram can be rejected or dropped
without a useful error. This tool turns captured payloads into deterministic,
reviewable findings.

See [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md) for the live ecosystem
analysis and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design.

## Install

```bash
uv venv
uv pip install -e .
uv pip install pytest
```

The package exposes both `baysoz-rwcanon` and `rwcanon`.

```bash
baysoz-rwcanon --version
baysoz-rwcanon check --help
baysoz-rwcanon rules --format json
```

## Quick start

```bash
# Validate a captured v2 payload with explicit negotiation headers
baysoz-rwcanon check payload.bin \
  --content-type 'application/x-protobuf;proto=io.prometheus.write.v2.Request;mode=stateless' \
  --content-encoding snappy \
  --version-header 2.0.0 \
  --user-agent 'acme-agent/1.4.0' \
  --fail-on warning

# Emit SARIF for GitHub code scanning or any SARIF consumer
baysoz-rwcanon check payload.bin --format sarif --output rwcanon.sarif

# Inspect a payload without applying policy
baysoz-rwcanon decode payload.bin --proto v2 --pretty

# Validate against an expected metric inventory
baysoz-rwcanon check payload.bin --inventory metrics.txt --fail-on warning
```

`payload.bin` is the raw HTTP body: Snappy-compressed Protobuf, exactly as sent
by a Remote-Write sender. Use `-` or omit the path to read stdin.

## Architecture

```
raw body
  -> Snappy block decoder (strict framing, size cap, overlap-safe copies)
  -> Protobuf wire reader (varint, fixed64, length-delimited, packed arrays)
  -> protocol resolution (flag, Content-Type proto, version header, wire markers)
  -> v1 / v2 decoder (labels, symbols, samples, histograms, exemplars, metadata)
  -> rule engine (transport, wire, negotiation, semantics, histograms, policy)
  -> text | JSON | SARIF 2.1.0
  -> exit code 0 (pass), 1 (gate failure), 2 (usage or fatal I/O)
```

## Real CLI output

The following is real output from a deliberately invalid v2 payload processed
by the published build. It exercises unsorted labels, a duplicate symbol, an
untyped `stateless` series, an exemplar with no timestamp, and a histogram
whose bucket populations do not sum to its count.

```text
$ baysoz-rwcanon check adversarial.bin \
    --content-type 'application/x-protobuf;proto=io.prometheus.write.v2.Request;mode=stateless'
```

```text
baysoz-rwcanon 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
payload: /tmp/adversarial.bin
protocol: v2
mode: stateless
stats: timeseries=3 samples=2 histograms=1 exemplars=1 symbols=9 metadata=0

ERROR   RW503 [symbols[7]] duplicate symbol 'job'
ERROR   RW403 [timeseries[0].labels] labels must be sorted lexicographically
ERROR   RW522 [timeseries[0].exemplars[0]] exemplar timestamp must be present
ERROR   RW519 [timeseries[1].metadata.type] stateless mode requires a concrete Metadata.type
ERROR   RW606 [timeseries[2].histograms[0].count] bucket populations sum to 2.0 but count is 5.0

FAIL: 5 error(s), 0 warning(s), 0 note(s)
```

## Rule catalog

Every finding has a stable `RWnnn` code, a severity, a JSON-like path, and a
deterministic message. Print the full catalog with:

```bash
baysoz-rwcanon rules
```

Rule families:

| Range | Focus |
| --- | --- |
| `RW1xx` | Snappy transport and size bounds |
| `RW2xx` | Protobuf wire, UTF-8, reserved fields |
| `RW3xx` | Content negotiation, protocol detection, modes |
| `RW4xx` | v1 labels, samples, metadata |
| `RW5xx` | v2 symbols, references, series shape, modes |
| `RW6xx` | Native histogram schema, spans, populations, counts |
| `RW7xx` | Timestamp ordering and plausibility |
| `RW8xx` | Policy limits and metric inventory |

## Exit codes and CI gating

| Code | Meaning |
| --- | --- |
| `0` | No finding at or above `--fail-on` |
| `1` | Gate failure |
| `2` | Usage error, unreadable input, or fatal I/O |

Recommended CI usage:

```bash
baysoz-rwcanon check "$PAYLOAD" \
  --content-type "$CONTENT_TYPE" \
  --format sarif \
  --output rwcanon.sarif \
  --fail-on error
```

## Security posture

- Declared decompressed size is capped before allocation (default 256 MiB).
- Copy offsets, literal lengths, varints, and packed arrays are bounds-checked.
- Malformed input becomes a structured finding, never an unhandled traceback.
- The runtime imports no network, subprocess, pickle, eval, or random APIs.
- No telemetry and no external rule fetching.

See [SECURITY.md](SECURITY.md) for the full threat model and reporting process.

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error --metrics=off .
```

## Attribution

Designed, implemented, and maintained by **Baysöz Labs**
<baysozlabs@proton.me>.

MIT licensed. See [LICENSE](LICENSE) and [CHANGELOG.md](CHANGELOG.md).

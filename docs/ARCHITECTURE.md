# Architecture — baysoz-rwcanon

**Author:** Baysöz Labs <baysozlabs@proton.me>
**Status:** v0.1.0
**Scope:** offline Prometheus Remote-Write wire-conformance oracle

## 1. Design goals

1. **Deterministic:** identical bytes and flags produce identical findings.
2. **Offline:** no sockets, DNS, HTTP clients, databases, local models, or
   telemetry.
3. **Fail closed:** malformed input becomes a structured finding, never an
   unhandled traceback.
4. **Dependency free:** only the Python 3.13 standard library is required at
   runtime.
5. **Reviewable:** each rule has a stable code, severity, title, and
   description in one catalog module.

## 2. Processing pipeline

```
raw body bytes
    |
    v
[snappy.py]  block-format decompression with declared-size cap
    |
    v
[protobuf.py]  strict wire reader (varint, fixed64, length-delimited, fixed32)
    |
    v
[decode.py]  protocol resolution + v1/v2 schema decoding + issue sink
    |
    v
[rules.py]  label, series, mode, metadata, sample, histogram, policy checks
    |
    v
[report.py / sarif.py]  text, JSON, SARIF 2.1.0
    |
    v
exit code (0 pass, 1 gate failure, 2 usage/fatal)
```

## 3. Modules

| Module | Responsibility |
| --- | --- |
| `snappy.py` | Snappy block decompression, literal-only encoder for fixtures, resource caps |
| `protobuf.py` | Protocol Buffers wire reader, varint/zigzag/fixed decoding, packed arrays |
| `model.py` | Dataclasses for requests, series, labels, samples, histograms, exemplars, metadata |
| `rules.py` | Rule catalog, severities, issue sink, semantic checks |
| `decode.py` | Header negotiation, protocol detection, v1/v2 decoding, histogram mapping |
| `report.py` | Text and JSON report rendering |
| `sarif.py` | SARIF 2.1.0 document generation |
| `cli.py` | Argument parsing, I/O, subcommands, exit codes |
| `__init__.py` | Version, vendor, package metadata |

## 4. Wire model

### 4.1 Snappy

Remote-Write mandates Google Snappy **block** format, not the framed format.
The decoder implements the four tag families (literal, copy-1, copy-2,
copy-4), validates the declared uncompressed length, rejects zero/out-of-range
copy offsets, and handles overlapping copies by pattern replication. A literal
encoder is included for tests and examples.

### 4.2 Protobuf

The reader returns `(field_number, wire_type, value)` tuples. It rejects field
number zero, truncated varints, overlong varints, truncated length-delimited
fields, groups, and unknown wire types. Repeated scalar fields accept both
packed and unpacked encodings, as required by proto3 compatibility.

### 4.3 Protocol detection

Resolution order:

1. explicit `--proto`;
2. `;proto=` parameter in `--content-type`;
3. `X-Prometheus-Remote-Write-Version` major version;
4. structural inspection of top-level fields (`1`/`3` for v1, `4`/`5` for v2).

Conflicts are reported, never silently coerced. Reserved-field presence is
reported because v2 explicitly reserves fields `1` to `3` for deterministic
interop with the v1 schema.

### 4.4 Modes

`none`, `stateless`, and `stateless-st` are resolved from `--mode` and the
`;mode=` content-type parameter. Modes are only valid for v2. Mode-specific
rules are applied after structural decoding.

## 5. Rule engine

Every finding has:

- `code`: stable `RWnnn` identifier;
- `severity`: `error`, `warning`, or `note`;
- `path`: JSON-like location such as `timeseries[2].histograms[0].schema`;
- `message`: concrete, deterministic explanation.

The catalog in `rules.py` is the single source of truth. The `rules`
subcommand prints it, and SARIF rule metadata is generated from it. Adding a
finding with an unknown code fails fast.

Severity policy:

- `error`: protocol or MUST violation; gate fails by default.
- `warning`: SHOULD violation, legacy-encoding advisory, or plausibility risk.
- `note`: reserved for informational observations.

`--fail-on error` is the default. `--fail-on warning` promotes warnings for
strict pipelines. `--fail-on never` always exits `0` after analysis.

## 6. Histogram semantics

For integer histograms, bucket arrays contain signed deltas. A negative delta
is legal when the running cumulative population stays non-negative. The
checker therefore validates cumulative populations, not individual deltas.
Span offsets are interpreted per the native histogram specification: the first
offset is the first bucket index; later offsets are gaps after the previous
span's end. For schema `-53`, indices address `custom_values`, with index
`len(custom_values)` representing the `+Inf` overflow bucket.

Total-count consistency sums negative, zero, and positive populations and
compares against the declared count, using exact comparison for integers and a
relative tolerance for floats.

## 7. Resource and security controls

- Maximum decompressed size defaults to 256 MiB and is enforced from the
  Snappy preamble before any large allocation.
- Maximum counted fields per message defaults to 100,000.
- Copy operations validate offsets and declared output bounds.
- String decoding reports invalid UTF-8 rather than crashing.
- No use of `eval`, `exec`, `pickle`, `subprocess`, `random`, or network APIs.
- JSON output uses `json.dumps`; SARIF is constructed from plain dictionaries.

## 8. Output contracts

### Text

Header with tool name, vendor, payload, protocol, mode, and statistics,
followed by one line per finding and a summary.

### JSON

Stable top-level keys: `tool`, `version`, `vendor`, `payload`, `protocol`,
`mode`, `stats`, `summary`, `issues`.

### SARIF 2.1.0

One run, tool driver metadata, full rule catalog, results with physical
locations (payload URI, line 1), levels, and deterministic fingerprints.

## 9. Non-goals

- Acting as a Remote-Write sender or receiver.
- HTTP transport, authentication, TLS, or retry simulation.
- Full PromQL, Prometheus configuration, or TSDB validation.
- Decompression of framed Snappy streams.
- Dynamic plugin loading or remote rule fetching.

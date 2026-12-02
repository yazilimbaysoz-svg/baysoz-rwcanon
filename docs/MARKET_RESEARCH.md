# Market Research — Prometheus Remote-Write Conformance

**Author:** Baysöz Labs <baysozlabs@proton.me>
**Research date:** 2026-12-02
**Division:** Systems Observability
**Scope:** offline, deterministic validation of Prometheus Remote-Write wire payloads

## 1. Executive decision

`baysoz-rwcanon` is an offline conformance oracle for **Prometheus Remote-Write
1.0 and Remote-Write 2.0** request bodies. It decompresses the Snappy block,
parses the Protobuf wire format without generated code, resolves the v2 symbol
table, applies mode-aware semantic rules, and emits text, JSON, or SARIF 2.1.0
reports suitable for CI gating.

The decision is driven by three facts established during this research:

1. The Prometheus ecosystem is large and still growing: `prometheus/prometheus`
   has ~68k GitHub stars and `grafana/grafana` ~78k at the time of research.
2. Remote-Write 2.0 is a current, experimental protocol revision
   (`v2.0-rc.6`, dated October 2026) with new symbols, metadata, exemplars,
   start timestamps, native histograms, and three negotiation modes.
3. There is a Prometheus-owned compliance suite for senders and receivers, but
   no widely adopted, installable, **offline wire-level conformance CLI** that
   an arbitrary engineering team can run in CI against captured payloads.

## 2. Live ecosystem evidence

### 2.1 Repository signal

`gh search repos --topic observability --sort stars --order desc` (2026-12-02)
returned, among others:

| Repository | Stars | Relevance |
| --- | ---: | --- |
| `netdata/netdata` | 81,735 | Full-stack observability |
| `grafana/grafana` | 78,393 | Dashboards and metric exploration |
| `prometheus/prometheus` | 68,088 | Reference Remote-Write sender/receiver |
| `SigNoz/signoz` | 32,775 | OpenTelemetry-native observability |
| `grafana/loki` | 29,314 | Logs, adjacent pipeline ecosystem |
| `VictoriaMetrics/VictoriaMetrics` | 18,272 | Remote-Write compatible storage |
| `thanos-io/thanos` | 14,298 | Remote-Write receive and long-term storage |
| `prometheus-operator/prometheus-operator` | 10,002 | Kubernetes deployment surface |

The remote-write surface is not a niche: it is the ingestion path used by
Prometheus, Grafana Agent/Alloy, OpenTelemetry Collector exporters, Telegraf,
Thanos Receive, Mimir, Cortex, VictoriaMetrics, and many commercial receivers.

### 2.2 Tooling gap

Searches for `gh search repos "remote write conformance"` returned **zero
repositories**. Searches for `"prometheus remote write"` returned clients,
benchmarks, tenant proxies, and adapters, but no offline conformance checker:

| Repository | Stars | What it is |
| --- | ---: | --- |
| `Telefonica/prometheus-kafka-adapter` | 400 | Remote-Write to Kafka |
| `blind-oracle/cortex-tenant` | 142 | Tenant header proxy |
| `m3dbx/prometheus_remote_client_golang` | 74 | Go client |
| `castai/promwrite` | 55 | Go client |
| `grafana/xk6-client-prometheus-remote` | 32 | k6 load generator |
| `m3dbx/promremotebench` | 29 | Benchmark sender |
| `xykong/prometheus-remote-writer` | 11 | Python sender |

None of these answer the CI question: *"Is this captured or generated payload
valid under the negotiated Remote-Write contract, and exactly which invariant
does it violate?"*

The official `prometheus/compliance` repository contains Go test suites for
senders and receivers. Those suites are valuable, but they are not a drop-in
binary for validating a payload file, a captured request, or a vendor's
implementation artifact in an air-gapped pipeline.

### 2.3 Protocol currency

The Remote-Write 1.0 specification was published in April 2023. The 2.0
specification is at `v2.0-rc.6` as of October 2026 and is explicitly marked
experimental. It introduces:

- `io.prometheus.write.v2.Request` with interned `symbols`, `labels_refs`,
  `samples`, `histograms`, `exemplars`, metadata references, and start
  timestamps.
- Mandatory content negotiation through `Content-Type` parameters
  (`proto=...`, `mode=...`).
- Modes `none`, `stateless`, and `stateless-st` with progressively stricter
  MUST requirements.
- Native histogram payloads, including custom bucket boundaries (`schema=-53`).
- Required `X-Prometheus-Remote-Write-*-Written` response headers for reliable
  partial-write accounting.

This is exactly the kind of transition where producers and consumers silently
diverge. A deterministic, offline oracle shortens the feedback loop.

## 3. User pain points

The tool targets concrete, recurring failure modes:

1. **Wrong schema selection.** A v2 payload decoded with the v1 schema can look
   empty instead of failing loudly. Content-Type/proto checks and structural
   detection make the mismatch explicit.
2. **Symbol table corruption.** Duplicate symbols, non-empty `symbols[0]`,
   out-of-range references, and odd `labels_refs` lengths are invisible in
   dashboards but corrupt series identity.
3. **Label contract drift.** Unsorted labels, duplicate names, empty values,
   and reserved `__` names break downstream indexing and PromQL behavior.
4. **Mode violations.** Senders claim `stateless` but emit detached exemplars,
   untyped series, or classic histogram series.
5. **Histogram inconsistency.** Span lengths, delta populations, zero buckets,
   custom values, and total counts must agree; otherwise receivers reject or
   silently drop data.
6. **Silent loss at ingestion.** Partial writes and 4xx/5xx handling are hard
   to reproduce. Captured payload validation makes the failure reproducible.
7. **Air-gapped and regulated environments.** Cloud-hosted validators are not
   acceptable for payloads that may contain production label values.

## 4. Why this is not a duplicate of the existing Baysöz catalogue

The existing repository catalogue already covers OTLP logs, traces, metrics,
profiles, PromQL, relabeling, tail sampling, cardinality, Alertmanager,
collector configuration, and many security-oriented oracles. None of them
decode the Remote-Write wire format, validate Snappy block framing, resolve the
v2 symbol table, or enforce Remote-Write 2.0 modes and native histogram
invariants. This project is therefore additive rather than redundant.

## 5. Product positioning

- **Form factor:** single Python 3.13 package, zero runtime dependencies,
  installable with `uv pip install -e .`.
- **Input:** raw HTTP body bytes (Snappy-compressed Protobuf), optional
  content-negotiation headers, optional metric inventory and policy limits.
- **Output:** human-readable text, stable JSON, and SARIF 2.1.0.
- **CI behavior:** deterministic exit codes (`0` pass, `1` gate failure, `2`
  usage/fatal), with `--fail-on error|warning|never`.
- **Operational constraints:** no network calls, no services, no local models,
  no telemetry.

## 6. Success criteria

1. Valid v1, v2 `none`, v2 `stateless`, and v2 `stateless-st` fixtures produce
   zero findings.
2. Every catalogued rule is reachable by a test fixture and produces a stable
   rule code.
3. Malformed Snappy and Protobuf inputs fail closed without tracebacks.
4. SARIF output is valid 2.1.0 JSON and contains rule metadata.
5. The CLI works fully offline and attributes Baysöz Labs in `--help`,
   `--version`, JSON, SARIF, and repository documentation.

## 7. Sources

- Prometheus Remote-Write 1.0 specification:
  <https://prometheus.io/docs/specs/prw/remote_write_spec/>
- Prometheus Remote-Write 2.0 specification:
  <https://prometheus.io/docs/specs/prw/remote_write_spec_2_0/>
- Native histograms specification:
  <https://prometheus.io/docs/specs/native_histograms/>
- Sender compliance suite:
  <https://github.com/prometheus/compliance/tree/main/remotewrite/sender>
- Receiver compliance suite:
  <https://github.com/prometheus/compliance/tree/main/remotewrite/receiver>
- Live GitHub searches executed with `gh search repos` and `gh search issues`
  on 2026-12-02.

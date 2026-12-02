# Changelog — baysoz-rwcanon

All notable changes are documented here. This project follows Semantic
Versioning. Maintained by Baysöz Labs <baysozlabs@proton.me>.

## [0.1.0] — 2026-12-02

### Added

- Offline Snappy block-format decompression with declared-size limits and
  overlap-safe copy handling.
- Strict Protobuf wire reader with packed and unpacked repeated scalar support.
- Prometheus Remote-Write 1.0 `prometheus.WriteRequest` decoding.
- Prometheus Remote-Write 2.0 `io.prometheus.write.v2.Request` decoding with
  symbol resolution, metadata references, exemplars, and start timestamps.
- Protocol resolution from explicit flags, `Content-Type` parameters, version
  headers, or structural inspection.
- Modes `none`, `stateless`, and `stateless-st` with mode-specific checks.
- Label, series, sample, metadata, exemplar, histogram, policy, and inventory
  rules.
- Native histogram validation for exponential and custom-bucket schemas,
  including span arithmetic, delta population, and total-count consistency.
- Text, JSON, and SARIF 2.1.0 reporting.
- CLI subcommands `check`, `decode`, and `rules`, plus `--version` and
  `--help` attribution.
- Deterministic exit codes for CI gating.
- Adversarial pytest suite covering malformed transport, wire, semantic, and
  negotiation inputs.
- CI workflow with pytest, Ruff (`E,F,W,S,B`), and Semgrep `p/default`.

### Security

- Fail-closed handling of decompression bombs, truncated buffers, invalid copy
  offsets, malformed varints, unknown wire types, and invalid UTF-8.
- Zero third-party runtime dependencies.

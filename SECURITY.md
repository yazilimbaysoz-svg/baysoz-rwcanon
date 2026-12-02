# Security Policy — baysoz-rwcanon

**Maintainer:** Baysöz Labs <baysozlabs@proton.me>

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |

## Threat model

`baysoz-rwcanon` parses hostile, untrusted binary input. The relevant threats
are:

1. **Decompression bombs.** A tiny Snappy block can declare a huge output size.
   The decoder enforces a configurable maximum decompressed size, defaulting to
   256 MiB, before allocating or copying.
2. **Out-of-bounds reads.** Truncated literals, truncated copy offsets, and
   length-delimited fields that exceed the buffer are rejected with structured
   findings.
3. **Copy offset abuse.** Zero offsets and offsets beyond the produced output
   are rejected. Overlapping copies are handled by bounded pattern
   replication.
4. **Protobuf wire abuse.** Overlong varints, field number zero, groups,
   unknown wire types, and packed-array length mismatches are rejected.
5. **Resource exhaustion.** Field counts and decompressed size are capped.
6. **Terminal injection.** Findings contain decoded label values. Text output
   replaces control characters in rendered values with escaped forms.
7. **Path disclosure.** The tool prints the payload path supplied by the user,
   which is expected for CI logs. It does not inspect or transmit file
   contents anywhere else.
8. **Supply chain.** The runtime has zero third-party dependencies. CI pins
   Python tooling versions and GitHub Actions are pinned to full commit SHAs;
   the workflow uses least-privilege `contents: read` permissions.

## Non-goals

- The tool is not a sandbox for arbitrary executables.
- It does not verify HTTP authentication, TLS, or receiver authorization.
- It does not protect against malicious filesystem permissions or symlinks
  chosen by the caller.

## Reporting a vulnerability

Email **baysozlabs@proton.me** with:

- affected version,
- minimal reproducer payload or steps,
- observed and expected behavior,
- impact assessment.

Do not open a public issue for an unpatched vulnerability. Baysöz Labs will
acknowledge receipt and coordinate disclosure.

## Secure usage guidance

- Keep the default decompressed-size cap unless you have a measured need.
- Use `--fail-on error` in CI; promote to `warning` only after baselining.
- Treat SARIF findings from untrusted payloads as data, not as shell input.
- Run the tool in the same trust boundary as the payload. It performs no
  network access by design.

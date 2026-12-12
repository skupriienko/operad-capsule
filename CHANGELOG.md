# Changelog

All notable changes to `operad-capsule` will be documented in this file.

## [0.1.1] - 2026-12-12

### Changed
- Standardized CI matrix, packaging floors, 5-tier smoke tests, and release hygiene.

## [0.1.0] - 2026-12-10

### Added
- Initial release (`PROTO-V49-04`) unifying `BWI-324`..`BWI-327`.
- `Operad-Wire` (`wiring.py`): Colored-operad port type, dimensional unit, and trust-tier (`T0..T3`) pipeline composition verifier.
- `Merkle-Envelope` (`merkle.py`): Salted-leaf Merkle tree `.opcap.json` capsule builder with selective leaf redaction and verifiable inclusion proofs.
- `Lamport-Hash-Ratchet` (`pq_hash.py`): Zero-dependency SHA-256 Winternitz One-Time Signature (WOTS) keygen, signing, and verification.
- `Monotone-Attenuator` (`attenuate.py`): Macaroon-style chained-HMAC offline capability tokens with strictly narrowing caveats.
- Pure Safe Rust worker (`operad-capsule-worker`, `#![forbid(unsafe_code)]`, 0 external crates) with JSON-over-stdio protocol and pure-Python fallback.
- CLI (`operad-capsule`) and Stdio JSON-RPC 2.0 MCP server (`operad-capsule-mcp` with `--self-test`).

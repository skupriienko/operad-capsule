# operad-capsule Architecture (PROTO-V49-04)

`operad-capsule` combines four deterministic verification and cryptographic attestation layers with a Pure Safe Rust worker (`operad-capsule-worker`, `#![forbid(unsafe_code)]`, 0 external crates) and a zero-dependency Python 3.10+ SDK.

## System Topology

```text
CLI (operad-capsule) / MCP (operad-capsule-mcp) / Python SDK
  │
  ├── wiring.py     (BWI-324 Operad-Wire: types, units, trust T0..T3, DAG)
  ├── merkle.py     (BWI-325 Merkle-Envelope: salted-leaf .opcap.json & redaction)
  ├── pq_hash.py    (BWI-326 Lamport-Hash-Ratchet: SHA-256 WOTS w=16)
  └── attenuate.py  (BWI-327 Monotone-Attenuator: chained-HMAC caveats)
         │
         ▼
  rust_core/bridge.py (shell=False JSON-over-stdio, automatic Python fallback)
         │
         ▼
  operad-capsule-worker (Pure Safe Rust: SHA-256, HMAC-SHA256, WOTS, Merkle)
```

## Design Invariants

1. **Zero Unsafe Rust & Zero External Crates**: `rust/src/{lib.rs,main.rs}` enforce `#![forbid(unsafe_code)]` using only `std`, ensuring reproducible builds and minimal supply-chain surface.
2. **Bit-Identical Rust/Python Parity**: Every cryptographic primitive exposed by `operad-capsule-worker` produces bit-identical hex digests to the pure-Python `hashlib`/`hmac` fallback.
3. **Fail-Closed Composition & Attenuation**: `verify_wiring` rejects type mismatches, unit mismatches, trust-tier downgrades, duplicate input wires, and cycles. `attenuate_token` rejects any caveat that would widen an existing restriction (`MonotonicityError`).
4. **Selective Redaction Integrity**: `.opcap.json` envelopes use domain-separated leaf (`0x00`) and internal (`0x01`) SHA-256 hashes with per-leaf salts so redacted leaves reveal neither plaintext nor preimage while public leaves remain independently verifiable.

# operad-capsule

Multi-agent pipelines break silently when untrusted outputs wire into privileged sinks, artifact bundles leak sensitive fields during audit, or delegated tokens widen their own permissions. `operad-capsule` (`PROTO-V49-04`) provides a zero-dependency Python + Pure Safe Rust suite for cryptographic operadic pipeline verification, selective-redaction Merkle capsules, Winternitz post-quantum hash signatures, and offline monotone capability attenuation.

See [spec.md](spec.md) for the formal algebraic and cryptographic specification, [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for system topology, and [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md) for ecosystem comparison.

## The Problem
Multi-agent pipelines break silently when untrusted outputs wire into privileged sinks, artifact bundles leak sensitive fields during audit, or delegated tokens widen their own permissions.

## Capability Lineage

| Capability ID | Component | Module | Role | Target |
| :--- | :--- | :--- | :--- | :--- |
| `CAP-324` | `Operad-Wire` | `operad_capsule.wiring` | Colored-operad port type, dimensional unit, and trust-tier (`T0..T3`) verifier | `PROTO-V49-04` |
| `CAP-325` | `Merkle-Envelope` | `operad_capsule.merkle` | Salted-leaf Merkle `.opcap.json` capsule builder with selective leaf redaction | `PROTO-V49-04` |
| `CAP-326` | `Lamport-Hash-Ratchet` | `operad_capsule.pq_hash` | Zero-dependency SHA-256 Winternitz One-Time Signature (`w=16`) | `PROTO-V49-04` |
| `CAP-327` | `Monotone-Attenuator` | `operad_capsule.attenuate` | Macaroon-style chained-HMAC offline capability tokens with narrowing caveats | `PROTO-V49-04` |

## Quickstart

```bash
cargo build --release --manifest-path rust/Cargo.toml
pip install -e .
operad-capsule doctor --json
python examples/quickstart.py
```

## Runnable Examples

See the subsections below for `operad-capsule` details.

### CLI

```bash
operad-capsule lineage --json
operad-capsule doctor --json
operad-capsule pq-sign --message "release-v0.1.0"
```

### Stdio MCP JSON-RPC 2.0

```bash
operad-capsule-mcp --self-test
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | operad-capsule-mcp
```

## Verification & Quality

- Pure Safe Rust core (`#![forbid(unsafe_code)]`, 0 external crates) with automatic Python fallback.
- 5-tier test suite (`tests/unit`, `tests/integration`, `tests/property`, `tests/fuzz`, `tests/mutation`) verified with `pytest`, `ruff`, `mypy --strict`, and `cargo test`.

## Competitive Comparison Matrix

See [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md) for the ecosystem comparison matrix.

| Dimension | `operad-capsule` | `in-toto` + Sigstore | `Catlab.jl` | Agda / Lean 4 Operads | JWT / OAuth2 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Colored-operad wiring (`T0..T3`) | Native | None | Native (GATs) | Machine-checked | None |
| Selective-redaction Merkle capsule | Native (`.opcap.json`) | Full DSSE only | None | None | None |
| Post-quantum hash sig (`WOTS+`, `w=16`) | Native (`pq_hash.py`) | Classical ECDSA | None | None | Classical RSA/ECDSA |
| Offline monotone attenuation | Native (`attenuate.py`) | None | None | None | Online re-issue |
| Zero heavyweight runtime deps | Yes (Python + Rust) | Go/OIDC/Rekor | Julia runtime | Proof assistant | IdP + crypto libs |

## When NOT to Use

- Do **not** use `operad-capsule` as a general-purpose TLS/PKI replacement for network transport encryption.
- Do **not** use `operad-capsule` when stateful multi-round key-exchange protocols (e.g., Noise/Signal) are required instead of stateless one-time WOTS+ capsules.

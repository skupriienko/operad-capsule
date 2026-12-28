# operad-capsule — Architecture

`operad-capsule` (`PROTO-V49-04`, v`0.1.2`) provides four orthogonal cryptographic and algebraic primitives for verifying multi-agent pipelines without external runtime dependencies: colored-operad wiring verification (`CAP-324`), salted-leaf Merkle redaction capsules (`CAP-325`), SHA-256 Winternitz One-Time Signatures (`CAP-326`), and Macaroon-style offline monotone capability attenuation (`CAP-327`).

## System Topology & Dataflow

```text
+-------------------------------------------------------------------------+
|                    Pipeline Spec / Capsule Payload                      |
|         (Typed Ports, Trust Tiers T0..T3, Leaves, Caveats, Msg)         |
+------------------------------------+------------------------------------+
                                     |
        +----------------------------+----------------------------+
        |                            |                            |
        v                            v                            v
+------------------+      +---------------------+      +------------------+
|  wiring.py       |      |  merkle.py          |      |  attenuate.py    |
|  (CAP-324)       |      |  (CAP-325)          |      |  (CAP-327)       |
|  Colored Operad  |      |  Salted-Leaf Merkle |      |  Chained-HMAC    |
|  Port/Unit/Trust |      |  .opcap.json        |      |  Monotone Tokens |
|  T0..T3 Verifier |      |  Selective Redact   |      |  Narrow Caveats  |
+--------+---------+      +----------+----------+      +--------+---------+
         |                           |                          |
         +-------------+-------------+-------------+------------+
                       |                           |
                       v                           v
            +---------------------+     +----------------------+
            |  pq_hash.py         |     |  rust_core/ + rust/  |
            |  (CAP-326)          |     |  rust/src/lib.rs     |
            |  Winternitz OTS     |     |  #![forbid(unsafe)]  |
            |  (SHA-256, w=16)    |     |  0 external crates   |
            +----------+----------+     +----------+-----------+
                       |                           |
                       +-------------+-------------+
                                     |
                                     v
             +-----------------------------------------------+
             |  Surfaces: cli.py (`operad-capsule`)          |
             |            mcp_server.py (`operad-capsule-mcp`)|
             +-----------------------------------------------+
```

## Module Breakdown

### 1. `src/operad_capsule/wiring.py` (`Operad-Wire`, `CAP-324`)
- Models computation stages as colored-operad boxes with explicit input/output ports, dimensional units, and trust tiers (`T0..T3`).
- Rejects type mismatches, dimensional unit mismatches, and illegal trust-tier escalations where untrusted (`T0`/`T1`) outputs wire into privileged sinks (`T2`/`T3`) without an explicit sanitization morphism.
- Enforces compositional soundness: if every sub-diagram satisfies port typing and trust-tier monotonicity, the composed operadic diagram preserves those invariants.

### 2. `src/operad_capsule/merkle.py` (`Merkle-Envelope`, `CAP-325`)
- Builds `.opcap.json` Merkle capsules over structured key-value leaves using per-leaf random salts so unrevealed leaves resist brute-force dictionary guessing.
- Supports selective redaction: an auditor receives a redacted capsule containing only permitted plaintext leaves plus the minimal sibling hash path required to recompute and verify the signed Merkle root.
- Rejects tampered leaves, reordered siblings, or truncated inclusion proofs deterministically.

### 3. `src/operad_capsule/pq_hash.py` (`Lamport-Hash-Ratchet`, `CAP-326`)
- Implements a zero-dependency SHA-256 Winternitz One-Time Signature (`WOTS+`-style, parameter `w=16`) using only Python stdlib `hashlib` / `hmac` or the Pure Safe Rust core.
- Generates deterministic hash chains for base-16 message digits plus checksum digits, preventing existential forgery by requiring an adversary to invert SHA-256.
- Strictly one-time per keypair: reusing a keypair across two distinct messages weakens security, which is explicitly documented as a hard operational invariant.

### 4. `src/operad_capsule/attenuate.py` (`Monotone-Attenuator`, `CAP-327`)
- Issues Macaroon-style capability tokens using chained HMAC-SHA256 digests.
- Any holder can append a narrowing caveat (e.g., restricted path, reduced TTL, smaller tool allowlist) completely offline without contacting the root issuer.
- Verification recomputes the HMAC chain from the issuer's root key and confirms every caveat strictly narrows authority; widening or stripping a caveat breaks the final MAC.

### 5. `rust/src/lib.rs`, `rust/src/main.rs`, and `src/operad_capsule/rust_core/`
- Zero-external-crate Pure Safe Rust (`#![forbid(unsafe_code)]`) implementation mirroring the Python core for high-throughput hashing, Merkle tree verification, and WOTS signing.
- Automatically falls back to pure Python when the compiled binary is absent, ensuring air-gapped portability on Python `>=3.10`.

### 6. `src/operad_capsule/cli.py` and `src/operad_capsule/mcp_server.py`
- `operad-capsule`: CLI entrypoint providing `doctor --json`, `lineage --json`, `pq-sign`, and capsule verification commands.
- `operad-capsule-mcp`: Zero-dependency stdio JSON-RPC 2.0 MCP server with `--self-test` support.

## Verification & Test Pyramid

`pyproject.toml` configures a 5-tier verification suite:
- `tests/unit`, `tests/integration`, `tests/property` (Hypothesis), `tests/fuzz` (`fuzz_long` marker), and `tests/mutation` (`mutmut` targeting `wiring.py`, `merkle.py`, `pq_hash.py`, and `attenuate.py`).
- Static quality gates: `ruff` (line-length 100, Python 3.10 target), `mypy --strict`, `bandit`, and `pytest -W error`.

## CLI & MCP Surface Reference

| Surface | Entrypoint / Command | Purpose |
| :--- | :--- | :--- |
| CLI | `operad-capsule doctor --json` | Verify Python runtime and Pure Safe Rust core availability |
| CLI | `operad-capsule lineage --json` | Emit `CAP-324..CAP-327` capability lineage manifest |
| CLI | `operad-capsule pq-sign --message STR` | Sign a message with SHA-256 Winternitz OTS (`w=16`) |
| MCP | `operad-capsule-mcp --self-test` | Validate stdio JSON-RPC 2.0 MCP server self-test |
| MCP | `operad-capsule-mcp` | Serve capsule verification and signing tools over stdio |

## Algebraic & Cryptographic Invariants

- **Trust-Tier Monotonicity (`CAP-324`):** Output from tier `T_i` may wire into input of tier `T_j` only if `T_i >= T_j` or an explicit sanitizer box mediates the edge.
- **Dimensional Unit Equivalence (`CAP-324`):** Connected ports must agree on both base type and dimensional unit annotation.
- **Leaf Binding & Hiding (`CAP-325`):** Every leaf hash commits to `salt || canonical_key || canonical_value`; redacted leaves reveal neither plaintext nor salt.
- **Proof Minimality (`CAP-325`):** An inclusion proof for `k` leaves over a tree of size `n` carries only the sibling hashes required to reconstruct the root digest.
- **Winternitz Checksum Soundness (`CAP-326`):** For any two distinct messages `m1 != m2` digested into base-16 digits plus checksum, at least one digit strictly decreases, preventing forward-chain forgery.
- **Single-Use Key Discipline (`CAP-326`):** A WOTS+ secret key signs at most one message digest; subsequent capsules require a fresh keypair.
- **Caveat Monotonicity (`CAP-327`):** Appending caveat `c_k` updates `sig_k = HMAC-SHA256(sig_{k-1}, c_k)`; removing or reordering any caveat produces a mismatching terminal MAC.
- **Deterministic Serialization:** All JSON payloads hashed across `merkle.py` and `attenuate.py` use canonical sorted keys and compact UTF-8 encoding.
- **Fallback Parity:** Python stdlib fallback and `rust/src/lib.rs` produce identical digests and verification verdicts across all four capability modules.

## Failure Modes & Effects Analysis (AIAG-VDA FMEA)

| ID | Failure Mode | Potential Effect | Severity (1-10) | Mitigation |
| :--- | :--- | :--- | :---: | :--- |
| **FM-01** | Untrusted output wired into privileged sink | Privilege escalation across agent stages | 10 | `wiring.py` rejects `T0..T3` trust-tier violations before execution |
| **FM-02** | Unsalted leaf enables preimage guessing | Leaked redacted sensitive field | 9 | `merkle.py` salts every leaf independently in `.opcap.json` |
| **FM-03** | WOTS+ keypair reused across two messages | Forged post-quantum signature | 10 | Operational invariant + checksum digits; documented single-use contract |
| **FM-04** | Delegated token strips or widens a caveat | Unauthorized tool/path access | 10 | `attenuate.py` chained HMAC-SHA256 invalidates any modified prefix |
| **FM-05** | Missing checksum digits in Winternitz chain | Trivial signature malleability | 9 | `pq_hash.py` appends base-16 checksum chains per WOTS construction |
| **FM-06** | Tampered sibling hash in Merkle proof | Accepted fraudulent leaf | 9 | Root recomputation rejects any mismatch in leaf or sibling digest |
| **FM-07** | Compiled Rust worker absent in container | Runtime failure | 4 | Automatic parity fallback in `operad_capsule.rust_core` |
| **FM-08** | Non-deterministic JSON key ordering | Unreproducible capsule root hash | 7 | Canonical sorted-key serialization before hashing |

## Related Documentation

- [README.md](../README.md) — Overview, lineage table, Quickstart, and MCP usage
- [spec.md](../spec.md) — Formal algebraic and cryptographic specification
- [COMPETITIVE_RESEARCH.md](COMPETITIVE_RESEARCH.md) — Ecosystem research, competitor profiles, and primary citations

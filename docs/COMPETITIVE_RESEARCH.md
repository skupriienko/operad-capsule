# operad-capsule — Competitive Research (2020–2026)

## Executive Summary

`operad-capsule` sits at the intersection of three distinct software ecosystems that are rarely unified in a single zero-dependency library: **applied category theory / operadic wiring diagrams**, **cryptographic software artifact attestation** (Merkle envelopes, in-toto/SLSA, Sigstore), and **post-quantum hash-based signatures plus monotone capability tokens** (Winternitz OTS and Macaroons). Existing tools excel within one slice—such as `Catlab.jl` for categorical modeling in Julia, `in-toto`/`Sigstore` for cloud-backed CI provenance, or `hmoeneclaey/operads` in Agda for pure mathematical formalization—leaving a gap for a lightweight Python + Pure Safe Rust library that enforces all four invariants offline inside multi-agent pipelines.

## Key Research & Ecosystem Findings (Cited)

1. **Operads as Wiring-Diagram Normal Forms:** Rupel and Spivak (*Operads of Wiring Diagrams*) and Vagner, Spivak, and Tan (*Algebras of Open Dynamical Systems on the Operad of Wiring Diagrams*, arXiv:1408.1598) formalized plug-and-play box composition with typed ports as finite presentations of operads, eliminating ambiguity in complex process graphs (<https://arxiv.org/abs/1408.1598>).
2. **Categorical Software Ecosystems in Production:** The `AlgebraicJulia` / `Catlab.jl` ecosystem treats operads and Generalized Algebraic Theories (GATs) as first-class programming structures, demonstrating that wiring diagrams serve as canonical normal forms for symmetric monoidal categories (<https://github.com/AlgebraicJulia/Catlab.jl>).
3. **Mechanized Higher-Category & Proof Operads:** Open-source formalization projects such as `hmoeneclaey/operads` (Agda) and `higher-category-formalization/directed-type-theory` prove operadic composition laws in proof assistants, while Lean 4 `proof-operad` workflows lift kernel DAGs into operadic wiring diagrams for blueprint auditing (<https://github.com/hmoeneclaey/operads>).
4. **Standardized Supply-Chain Attestation (`in-toto` + SLSA + Sigstore):** CNCF's `in-toto` standardizes Statement + Predicate JSON/DSSE envelopes binding cryptographic artifact digests to build claims; Google's SLSA defines Level 1–3 build-isolation maturity; and Sigstore provides keyless OIDC signing logged to the immutable Rekor transparency log (<https://github.com/in-toto/in-toto>, <https://github.com/sigstore/sigstore>).
5. **Selective Redaction via Salted Merkle Trees:** Standard DSSE/in-toto attestations typically expose the full predicate JSON to verifiers. Binding per-leaf random salts inside a Merkle tree (`.opcap.json`) allows partial disclosure of permitted leaves without leaking sibling plaintext via rainbow/dictionary attacks.
6. **Hash-Based Post-Quantum Signatures & Offline Capability Attenuation:** Winternitz One-Time Signatures (`WOTS+`, `w=16`) rely strictly on collision/preimage resistance of SHA-256 rather than integer factorization or discrete logs, while chained-HMAC Macaroon-style tokens allow offline monotone caveat narrowing without calling a central authorization server.

## Competitor & Adjacent Ecosystem Profiles

### 1. `in-toto` (CNCF) + SLSA + Sigstore
- **Stack:** Go / Python / JSON DSSE envelopes / Rekor transparency log / Fulcio OIDC CA.
- **Strengths:** Industry-standard CI/CD provenance, native GitHub Artifact Attestations (`actions/attest-build-provenance`), Kubernetes admission controller support (Kyverno, `policy-controller`).
- **Weaknesses:** Optimized for build/release artifacts and online OIDC identity flows; does not verify colored-operad port/trust-tier wiring, selective leaf redaction inside a single predicate, or offline Macaroon caveat attenuation.

### 2. `Catlab.jl` (`AlgebraicJulia`)
- **Stack:** Julia, Generalized Algebraic Theories (GATs), Graphviz/TikZ backends.
- **Strengths:** Full computer algebra system for symmetric monoidal categories, operads, open Petri nets, and dynamical systems with rich mathematical expressiveness.
- **Weaknesses:** Requires the Julia runtime ecosystem; focuses on scientific modeling and categorical databases rather than cryptographic attestation, Merkle redaction, or post-quantum signatures.

### 3. `hmoeneclaey/operads` & Proof-Assistant Formalizations (Agda / Lean 4)
- **Stack:** Agda two-level type theory, Lean 4 kernel DAG tooling.
- **Strengths:** Machine-checked mathematical soundness for $\infty$-monoids, operadic codes, and higher-dimensional coherence laws.
- **Weaknesses:** Steep theorem-proving learning curve and proof-checker runtime overhead; not designed to be embedded as a zero-dependency Python/MCP runtime verifier.

### 4. Standard JWT / OAuth2 Bearer Token Infrastructure
- **Stack:** Asymmetric JWS/RS256/ES256 tokens with centralized identity providers.
- **Strengths:** Universal web/API ecosystem support, mature SDKs, standard introspection endpoints.
- **Weaknesses:** Bearer tokens are typically non-attenuable offline—downstream agents cannot mint a strictly narrower sub-token without round-tripping to the issuer.

## Competitive Comparison Matrix (8 Dimensions)

| Dimension | `operad-capsule` | `in-toto` + Sigstore | `Catlab.jl` | Agda / Lean 4 Operads | JWT / OAuth2 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Runtime Footprint** | Python stdlib + optional Rust (0 deps) | Go/Python + OIDC/Rekor | Julia runtime | Proof assistant | IdP + crypto libs |
| **2. Colored-Operad Wiring Verify** | Native (`wiring.py`, `T0..T3`) | None | Native (GATs) | Machine-checked | None |
| **3. Selective-Redaction Merkle** | Native (`.opcap.json` salted) | Full-predicate DSSE | None | None | None |
| **4. Post-Quantum Hash Sig (WOTS+)** | Native (`pq_hash.py`, `w=16`) | Classical ECDSA/Ed25519 | None | None | Classical RSA/ECDSA |
| **5. Offline Monotone Attenuation** | Native (`attenuate.py` HMAC) | None | None | None | Online re-issue |
| **6. Public Transparency Log** | Local capsule only | Native (Rekor) | None | None | None |
| **7. Enterprise K8s Admission** | Not built-in | Native (Kyverno/PC) | None | None | Via OIDC proxy |
| **8. Built-In MCP Server** | Native (`operad-capsule-mcp`) | Custom wrapper | None | None | Custom wrapper |

## When Competitors Are Strictly Superior

- **Choose `in-toto` + SLSA + Sigstore** when you need industry-standard container/binary build provenance, keyless GitHub Actions OIDC signing, immutable public transparency logging (Rekor), and Kubernetes admission-controller enforcement.
- **Choose `Catlab.jl` (`AlgebraicJulia`)** when you are modeling continuous/discrete dynamical systems, open Petri nets, or schema-theoretic databases and need full symbolic categorical manipulation in Julia.
- **Choose Agda / Lean 4 formalizations** when your goal is machine-checked proofs of higher-category coherence laws rather than fast runtime pipeline gating.
- **Choose JWT / OAuth2** when integrating with standard browser/REST APIs, federated SSO, and centralized enterprise identity providers.

## Architectural Deep-Dive: Why Combining All Four Primitives Matters

Most production security architectures bolt separate libraries together:
- A workflow engine checks DAG acyclicity without checking dimensional units or trust tiers.
- A signing layer signs an entire JSON blob with Ed25519 without selective leaf redaction.
- A token layer issues static JWTs that cannot be narrowed offline by sub-agents.
- A classical signature scheme assumes RSA/ECDSA remain secure across long-lived audit archives.

`operad-capsule` demonstrates that all four guarantees can share one canonical serialization layer and one zero-dependency SHA-256 / HMAC-SHA256 core:
- **`wiring.py`** prevents invalid topology *before* execution begins.
- **`merkle.py`** creates selective-redaction evidence *after* execution finishes.
- **`pq_hash.py`** binds the capsule root with hash-based Winternitz signatures.
- **`attenuate.py`** restricts downstream delegation offline using chained HMAC caveats.

## Decision Guide by Use Case

- **Multi-agent tool pipeline inside an air-gapped CI runner:** Use `operad-capsule` (`wiring.py` + `attenuate.py`) to verify port/trust-tier contracts and narrow sub-agent tokens offline with zero external services.
- **Selective compliance disclosure for audit logs:** Use `merkle.py` (`.opcap.json`) to disclose only required plaintext fields while keeping sensitive sibling values salted and redacted.
- **Long-lived immutable archive signing:** Use `pq_hash.py` (`w=16` WOTS+) strictly once per keypair when you want hash-only post-quantum assumptions with zero third-party C libraries.
- **Enterprise container supply-chain provenance:** Use `in-toto` + SLSA + Sigstore (`cosign` / Rekor) integrated with GitHub Actions OIDC.
- **Mathematical modeling of open dynamical systems:** Use `Catlab.jl` (`AlgebraicJulia`) in Julia.
- **Formal mechanized proofs of higher operads:** Use Agda (`hmoeneclaey/operads`) or Lean 4.

## Threat Model & Non-Goals

- **In Scope:** Static wiring type/unit/trust-tier violations (`T0..T3`), post-hoc leaf tampering in `.opcap.json`, dictionary guessing of redacted unsalted leaves, caveat stripping/widening in Macaroon tokens, and classical forgery of one-time hash signatures.
- **Out of Scope:** Network transport encryption (TLS 1.3), multi-round key exchange (Noise/Signal), key management / HSM custody, public transparency logging (Rekor), and runtime OS sandboxing (`seccomp`/containers).

## Migration & Adoption Checklist

1. Compile the optional Pure Safe Rust core (`cargo build --release --manifest-path rust/Cargo.toml`).
2. Run `operad-capsule doctor --json` to confirm Python/Rust parity inside your target environment.
3. Model existing agent stage interfaces as typed ports with explicit `T0..T3` trust tiers in `wiring.py`.
4. Wrap sensitive audit artifacts in `.opcap.json` salted-leaf Merkle capsules before sharing across trust boundaries.
5. Issue root capability tokens with `attenuate.py` and require every sub-agent handoff to append a narrowing caveat.
6. Sign finalized single-use capsules with fresh `pq_hash.py` keypairs and never reuse a WOTS+ secret key.
7. Run the 5-tier test suite (`unit`, `integration`, `property`, `fuzz`, `mutation`) in CI before tagging releases.

## Evidence Notes & Methodology

- Primary references span 2014–2026 foundational applied category theory literature (Vagner–Spivak–Tan, `Catlab.jl`), mechanized type-theory formalizations (Agda, Lean 4), and CNCF/Google supply-chain security standards (`in-toto`, SLSA, Sigstore).
- No speculative performance claims or unverified vendor pricing metrics are cited.
- All comparisons focus on verifiable architectural capabilities, runtime dependencies, and offline suitability.

## Frequently Asked Architectural Questions

- **Can `operad-capsule` replace Sigstore for public container signing?** No. Sigstore provides public OIDC identity binding (Fulcio) and immutable transparency logging (Rekor) for cluster admission controllers. `operad-capsule` focuses on offline multi-agent wiring, salted Merkle redaction, and single-use hash signatures.
- **Why use Winternitz OTS (`w=16`) instead of Ed25519?** Winternitz OTS relies solely on SHA-256 preimage/collision resistance with zero elliptic-curve dependencies, making it post-quantum conservative and trivial to audit in Pure Safe Rust and Python stdlib.
- **What happens if a WOTS+ keypair is reused?** Reusing a WOTS+ secret key across two distinct message digests reveals partial hash-chain preimages and enables forgery. Always mint a fresh keypair per capsule.
- **Why salt every leaf in `.opcap.json`?** Without per-leaf random salts, an auditor holding a Merkle proof for leaf A could brute-force low-entropy redacted sibling leaves (e.g., booleans, enum statuses, small integers).
- **How does `attenuate.py` differ from OAuth2 scopes?** OAuth2 scopes are typically enforced by a centralized authorization server. Macaroon-style chained-HMAC tokens allow any intermediate agent to append a strictly narrowing caveat *offline* without issuer round-trips.
- **Does `wiring.py` require a runtime theorem prover?** No. Port typing, dimensional unit equivalence, and `T0..T3` trust-tier monotonicity are checked deterministically in polynomial time before execution.
- **Is Rust required to run `operad-capsule`?** No. `rust/src/lib.rs` accelerates hashing and verification when compiled, while `operad_capsule.rust_core` provides an automatic pure-Python fallback.
- **How are capsule digests kept reproducible across OSes?** Canonical sorted-key, compact UTF-8 JSON serialization ensures identical SHA-256 roots on Linux, macOS, and Windows.

## Research Limitations & Future Work

- **Stateful Hash-Based Trees (XMSS/LMS):** Extending `pq_hash.py` beyond single-use WOTS+ to stateful Merkle signature schemes would allow multi-message signing under a single root public key.
- **Dynamic Runtime Enforcement:** Combining static `wiring.py` checks with runtime eBPF or container isolation closes the gap between static graph verification and OS syscall confinement.
- **Standardized Interop Envelopes:** Mapping `.opcap.json` roots into optional `in-toto` DSSE predicates would let teams bridge local agent capsules into existing Kubernetes admission pipelines.
- **Zero-Knowledge Range Proofs:** Supporting privacy-preserving numeric bounds on redacted leaves without revealing raw numbers.
- **Formal Extraction:** Mechanizing the `wiring.py` trust-tier composition laws in Lean 4 to verify equivalence with the Python/Rust implementations.

## Verified Primary Sources (2020–2026)

1. Vagner, Spivak, & Tan, *Algebras of Open Dynamical Systems on the Operad of Wiring Diagrams* — <https://arxiv.org/abs/1408.1598>
2. `AlgebraicJulia/Catlab.jl` documentation & repository — <https://github.com/AlgebraicJulia/Catlab.jl>
3. `hmoeneclaey/operads` (Agda formalization of operads and $\infty$-monoids) — <https://github.com/hmoeneclaey/operads>
4. `higher-category-formalization/directed-type-theory` — <https://github.com/higher-category-formalization/directed-type-theory>
5. `in-toto/in-toto` (CNCF attestation framework) — <https://github.com/in-toto/in-toto>
6. `sigstore/sigstore` (keyless signing & Rekor transparency log) — <https://github.com/sigstore/sigstore>
7. SLSA (Supply-chain Levels for Software Artifacts) — <https://slsa.dev/>

## Related Documentation

- [README.md](../README.md) — Overview, capability lineage, Quickstart, and MCP setup
- [ARCHITECTURE.md](ARCHITECTURE.md) — System topology, module breakdown, and AIAG-VDA FMEA
- [spec.md](../spec.md) — Formal algebraic and cryptographic specification

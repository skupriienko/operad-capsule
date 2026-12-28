# operad-capsule Specification (PROTO-V49-04)

`operad-capsule` unifies four deterministic verification and cryptographic attestation primitives (`CAP-324`..`CAP-327`) into a single zero-dependency Python + Pure Safe Rust toolkit (`PROTO-V49-04`).

## 1. Capability Lineage

| Capability ID | Component | Module | Role |
| :--- | :--- | :--- | :--- |
| `CAP-324` | `Operad-Wire` | `operad_capsule.wiring` | Colored-operad multi-input port type, dimensional unit, and trust-tier (`T0..T3`) composition verifier |
| `CAP-325` | `Merkle-Envelope` | `operad_capsule.merkle` | Salted-leaf Merkle tree `.opcap.json` capsule builder with selective leaf redaction and inclusion proofs |
| `CAP-326` | `Lamport-Hash-Ratchet` | `operad_capsule.pq_hash` | Zero-dependency SHA-256 Winternitz One-Time Signature (WOTS, `w=16`) keygen, signing, and verification |
| `CAP-327` | `Monotone-Attenuator` | `operad_capsule.attenuate` | Macaroon-style chained-HMAC offline capability tokens enforcing strictly narrowing caveats |
| `PROTO-V49-04` | `operad-capsule` | `operad_capsule` | Unified CLI, Stdio MCP server, and Rust/Python parity bridge |

## 2. Colored-Operad Wiring Algebra (`CAP-324`)

Each pipeline stage is a typed operad operation $f: (P_1, \dots, P_k) \to (Q_1, \dots, Q_m)$ where every port carries:
- `dtype`: structural type name (e.g., `json`, `bytes`, `text`, or `Any` on sink ports)
- `unit`: dimensional unit (e.g., `dimensionless`, `tokens`, `bytes`, `ms`)
- `trust_tier`: ordered lattice $T_0 < T_1 < T_2 < T_3$:
  - `T0`: Untrusted / external input
  - `T1`: Sanitized / sandboxed
  - `T2`: Verified / signed
  - `T3`: Trusted / root authority

A wiring edge $(u, p_{\text{out}}) \to (v, p_{\text{in}})$ is valid iff:
1. **Type match**: `u.dtype == v.dtype` or `v.dtype == "Any"`.
2. **Dimensional unit match**: `u.unit == v.unit`.
3. **Monotone trust floor**: `rank(u.trust_tier) >= rank(v.trust_tier)`.
4. **Arity & Acyclicity**: Every required input port has at most one incoming edge (and all required inputs are bound), and the composed graph is a DAG.

## 3. Salted-Leaf Merkle Envelope (`CAP-325`)

Capsules use domain-separated SHA-256 hashing over sorted leaf keys:
- **Leaf hash**: $\text{SHA256}(\texttt{0x00} \parallel \text{key}_{\text{utf8}} \parallel \texttt{0x00} \parallel \text{salt}_{\text{bytes}} \parallel \texttt{0x00} \parallel \text{canonical\_json}(v))$
- **Internal node**: $\text{SHA256}(\texttt{0x01} \parallel L \parallel R)$
- **Odd node rule**: If a level has an odd number of nodes, the trailing node is promoted unchanged to the next level.

Selective redaction replaces non-selected leaves with `{"redacted": true, "leaf_hash": "<hex>"}` while keeping public leaves' `value`, `salt_hex`, and Merkle inclusion `proof` intact against `root_hash`.

## 4. Winternitz One-Time Signature (`CAP-326`)

Parameters: $w = 16$ (4-bit nibbles), message digest $256$ bits ($l_1 = 64$ base-16 digits), checksum $C = \sum_{i=0}^{63} (15 - d_i) \in [0, 960]$ ($l_2 = 3$ base-16 digits), total chains $L = 67$.
- Secret key element: $sk_i = \text{SHA256}(\text{seed} \parallel \text{u32\_be}(i))$
- Chain step: $H^k(x)$ applies SHA-256 $k$ times.
- Public key element: $pk_i = H^{15}(sk_i)$, commitment $vk = \text{SHA256}(pk_0 \parallel \dots \parallel pk_{66})$.
- Signature element: $\sigma_i = H^{d_i}(sk_i)$; verification checks $\text{SHA256}(H^{15 - d_i}(\sigma_i)_{i=0..66}) == vk$ in constant time.

## 5. Monotone Capability Attenuation (`CAP-327`)

- Root MAC: $\sigma_0 = \text{HMAC-SHA256}(K_{\text{root}}, \text{token\_id} \parallel \texttt{|} \parallel \text{key\_id})$
- Chained caveat MAC: $\sigma_k = \text{HMAC-SHA256}(\sigma_{k-1}, \text{canonical\_caveat}(c_k))$
- Attenuation rule: `attenuate(token, c_new)` succeeds offline (without $K_{\text{root}}$) **only if** `c_new` is strictly non-widening relative to all prior caveats of the same kind (`max_trust_tier` non-increasing, `allowed_ops` subset, `max_budget` non-increasing, `expires_at` non-increasing, `scope_prefix` refinement).

## 6. Rust-Python Worker Protocol

`operad-capsule-worker --worker` reads newline-delimited JSON objects on `stdin` and writes newline-delimited JSON responses on `stdout`:
- `{"op": "ping"}`
- `{"op": "sha256", "hex": "<hex>"}`
- `{"op": "hmac_sha256", "key_hex": "<hex>", "msg_hex": "<hex>"}`
- `{"op": "wots_chain", "seed_hex": "<hex>", "steps": <int>}`
- `{"op": "merkle_parent", "left_hex": "<hex>", "right_hex": "<hex>"}`
- `{"op": "quit"}`

All outputs are bit-identical to the pure-Python fallback.

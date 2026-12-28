"""operad-capsule (PROTO-V49-04): Cryptographic operadic composition & tamper-evident attestation."""

from __future__ import annotations

from .attenuate import (
    CapabilityToken,
    Caveat,
    MonotonicityError,
    TokenVerifyResult,
    attenuate_token,
    mint_token,
    verify_token,
)
from .merkle import (
    CapsuleLeaf,
    CapsuleVerifyResult,
    MerkleCapsule,
    ProofStep,
    build_capsule,
    compute_leaf_hash,
    prove_inclusion,
    redact_capsule,
    verify_capsule_envelope,
    verify_inclusion,
)
from .pq_hash import WotsKeyPair, WotsSignature, wots_keygen, wots_sign, wots_verify
from .wiring import (
    OperadNode,
    OperadPipeline,
    PortSpec,
    WireEdge,
    WiringReport,
    WiringViolation,
    compose_operads,
    verify_wiring,
)

__version__ = "0.1.2"

CAPABILITY_LINEAGE: dict[str, dict[str, str]] = {
    "CAP-324": {
        "name": "Operad-Wire",
        "module": "operad_capsule.wiring",
        "role": "Colored-operad multi-input port type, dimensional unit, and trust-tier T0..T3 verifier",
        "prototype": "PROTO-V49-04",
    },
    "CAP-325": {
        "name": "Merkle-Envelope",
        "module": "operad_capsule.merkle",
        "role": "Salted-leaf Merkle tree .opcap.json capsule builder with selective leaf redaction",
        "prototype": "PROTO-V49-04",
    },
    "CAP-326": {
        "name": "Lamport-Hash-Ratchet",
        "module": "operad_capsule.pq_hash",
        "role": "Zero-dependency SHA-256 Winternitz One-Time Signature keygen, signing, and verification",
        "prototype": "PROTO-V49-04",
    },
    "CAP-327": {
        "name": "Monotone-Attenuator",
        "module": "operad_capsule.attenuate",
        "role": "Macaroon-style chained-HMAC offline capability tokens enforcing narrowing caveats",
        "prototype": "PROTO-V49-04",
    },
    "PROTO-V49-04": {
        "name": "operad-capsule",
        "module": "operad_capsule",
        "role": "Unified cryptographic operadic pipeline composition & artifact attestation suite",
        "prototype": "PROTO-V49-04",
    },
}

__all__ = [
    "CAPABILITY_LINEAGE",
    "CapabilityToken",
    "CapsuleLeaf",
    "CapsuleVerifyResult",
    "Caveat",
    "MerkleCapsule",
    "MonotonicityError",
    "OperadNode",
    "OperadPipeline",
    "PortSpec",
    "ProofStep",
    "TokenVerifyResult",
    "WireEdge",
    "WiringReport",
    "WiringViolation",
    "WotsKeyPair",
    "WotsSignature",
    "__version__",
    "attenuate_token",
    "build_capsule",
    "compose_operads",
    "compute_leaf_hash",
    "mint_token",
    "prove_inclusion",
    "redact_capsule",
    "verify_capsule_envelope",
    "verify_inclusion",
    "verify_token",
    "verify_wiring",
    "wots_keygen",
    "wots_sign",
    "wots_verify",
]

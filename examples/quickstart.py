"""End-to-end quickstart for operad-capsule (PROTO-V49-04)."""

from __future__ import annotations

from operad_capsule import (
    Caveat,
    OperadNode,
    OperadPipeline,
    PortSpec,
    WireEdge,
    attenuate_token,
    build_capsule,
    mint_token,
    redact_capsule,
    verify_capsule_envelope,
    verify_token,
    verify_wiring,
    wots_keygen,
    wots_sign,
    wots_verify,
)


def main() -> None:
    # 1. BWI-324 Operad-Wire: verify typed, unit-checked, trust-bounded composition
    ingest = OperadNode("ingest", outputs=(PortSpec("out", "json", "tokens", "T2"),))
    signer = OperadNode("signer", inputs=(PortSpec("in", "json", "tokens", "T1"),))
    report = verify_wiring(
        OperadPipeline("demo", (ingest, signer), (WireEdge("ingest", "out", "signer", "in"),))
    )
    print("Wiring valid:", report.valid, "trust:", report.effective_trust_tier)

    # 2. BWI-325 Merkle-Envelope: build capsule and selectively redact sensitive keys
    capsule = build_capsule(
        {"wiring_digest": report.wiring_digest, "internal_note": "confidential"}
    )
    redacted = redact_capsule(capsule, {"wiring_digest"})
    print("Capsule verify:", verify_capsule_envelope(redacted).to_dict())

    # 3. BWI-326 Lamport-Hash-Ratchet: post-quantum WOTS signature
    kp = wots_keygen()
    sig = wots_sign(kp, capsule.root_hash)
    print("WOTS valid:", wots_verify(sig, capsule.root_hash, expected_vk_hash=kp.vk_hash))

    # 4. BWI-327 Monotone-Attenuator: offline-narrowing capability token
    root_secret = b"demo-root-secret"
    tok = mint_token(root_secret, initial_caveats=(Caveat("max_budget", 100),))
    delegated = attenuate_token(tok, Caveat("max_budget", 25))
    print("Token valid:", verify_token(delegated, root_secret, context={"budget": 20}).valid)


if __name__ == "__main__":
    main()

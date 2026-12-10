"""Mutation-killing boundary tests."""

from __future__ import annotations

from operad_capsule import (
    Caveat,
    OperadNode,
    OperadPipeline,
    PortSpec,
    WireEdge,
    build_capsule,
    mint_token,
    verify_capsule_envelope,
    verify_token,
    verify_wiring,
    wots_keygen,
    wots_sign,
    wots_verify,
)


def test_mutation_odd_merkle_leaf_count_and_salt_sensitivity() -> None:
    cap = build_capsule({"k1": "v1", "k2": "v2", "k3": "v3"})
    env = cap.to_dict()
    assert verify_capsule_envelope(env).valid is True
    # Flip 1 hex char in salt_hex -> must fail
    orig_salt = env["leaves"]["k3"]["salt_hex"]
    flipped = ("0" if orig_salt[0] != "0" else "1") + orig_salt[1:]
    env["leaves"]["k3"]["salt_hex"] = flipped
    assert verify_capsule_envelope(env).valid is False


def test_mutation_trust_tier_exact_boundary() -> None:
    n1 = OperadNode("n1", outputs=(PortSpec("o", "json", "tokens", "T1"),))
    n2 = OperadNode("n2", inputs=(PortSpec("i", "json", "tokens", "T1"),))
    exact = OperadPipeline("exact", (n1, n2), (WireEdge("n1", "o", "n2", "i"),))
    assert verify_wiring(exact).valid is True


def test_mutation_token_exact_budget_and_expiry_boundary() -> None:
    tok = mint_token(
        b"sec",
        initial_caveats=(Caveat("max_budget", 10), Caveat("expires_at", 1000)),
    )
    assert verify_token(tok, b"sec", context={"budget": 10, "now": 1000}).valid is True
    assert verify_token(tok, b"sec", context={"budget": 11, "now": 1000}).valid is False
    assert verify_token(tok, b"sec", context={"budget": 10, "now": 1001}).valid is False


def test_mutation_wots_single_element_bitflip() -> None:
    kp = wots_keygen(seed=bytes.fromhex("33" * 32))
    sig = wots_sign(kp, b"boundary-msg")
    elems = list(sig.signature)
    elems[0] = ("f" if elems[0][0] != "f" else "0") + elems[0][1:]
    mutated = type(sig)(
        scheme=sig.scheme,
        message_digest_hex=sig.message_digest_hex,
        vk_hash=sig.vk_hash,
        signature=tuple(elems),
    )
    assert wots_verify(mutated, b"boundary-msg", expected_vk_hash=kp.vk_hash) is False

"""Unit tests for CAP-324..327 modules and Rust/Python parity."""

from __future__ import annotations

import pytest

from operad_capsule import (
    CAPABILITY_LINEAGE,
    Caveat,
    MonotonicityError,
    OperadNode,
    OperadPipeline,
    PortSpec,
    WireEdge,
    attenuate_token,
    build_capsule,
    compose_operads,
    mint_token,
    redact_capsule,
    verify_capsule_envelope,
    verify_token,
    verify_wiring,
    wots_keygen,
    wots_sign,
    wots_verify,
)
from operad_capsule.rust_core import (
    hmac_sha256_hex,
    merkle_parent_hex,
    sha256_hex,
    worker_health,
    wots_chain_hex,
)


def test_capability_lineage_complete() -> None:
    assert set(CAPABILITY_LINEAGE.keys()) == {
        "CAP-324",
        "CAP-325",
        "CAP-326",
        "CAP-327",
        "PROTO-V49-04",
    }
    assert CAPABILITY_LINEAGE["CAP-324"]["name"] == "Operad-Wire"
    assert CAPABILITY_LINEAGE["CAP-325"]["name"] == "Merkle-Envelope"
    assert CAPABILITY_LINEAGE["CAP-326"]["name"] == "Lamport-Hash-Ratchet"
    assert CAPABILITY_LINEAGE["CAP-327"]["name"] == "Monotone-Attenuator"


def test_rust_python_parity() -> None:
    health = worker_health()
    assert health["rust_worker_available"] is True
    assert health["rust_python_parity"] is True

    msg = b"operad-capsule-parity-vector"
    assert sha256_hex(msg, prefer_rust=True) == sha256_hex(msg, prefer_rust=False)
    assert hmac_sha256_hex(b"secret", msg, prefer_rust=True) == hmac_sha256_hex(
        b"secret", msg, prefer_rust=False
    )
    seed = bytes.fromhex("00" * 32)
    assert wots_chain_hex(seed, 7, prefer_rust=True) == wots_chain_hex(seed, 7, prefer_rust=False)
    left = sha256_hex(b"L", prefer_rust=False)
    right = sha256_hex(b"R", prefer_rust=False)
    assert merkle_parent_hex(left, right, prefer_rust=True) == merkle_parent_hex(
        left, right, prefer_rust=False
    )


def test_wiring_valid_and_compose() -> None:
    ingest = OperadNode(
        "ingest",
        inputs=(PortSpec("raw", "text", "bytes", "T0"),),
        outputs=(PortSpec("clean", "json", "tokens", "T2"),),
    )
    planner = OperadNode(
        "planner",
        inputs=(PortSpec("ctx", "json", "tokens", "T2"),),
        outputs=(PortSpec("plan", "json", "dimensionless", "T2"),),
    )
    sink = OperadNode(
        "sink",
        inputs=(PortSpec("artifact", "Any", "dimensionless", "T1"),),
    )
    left = OperadPipeline("left", (ingest,), ())
    right = OperadPipeline(
        "right", (planner, sink), (WireEdge("planner", "plan", "sink", "artifact"),)
    )
    composed = compose_operads(
        "full", left, right, (WireEdge("ingest", "clean", "planner", "ctx"),)
    )
    rep = verify_wiring(composed)
    assert rep.valid is True
    assert rep.topo_order == ("ingest", "planner", "sink")
    assert rep.effective_trust_tier == "T2"
    assert len(rep.wiring_digest) == 64


def test_wiring_rejects_type_unit_trust_and_cycle() -> None:
    a = OperadNode(
        "a",
        inputs=(PortSpec("in", "json", "tokens", "T0", required=False),),
        outputs=(PortSpec("out", "text", "bytes", "T0"),),
    )
    b = OperadNode(
        "b",
        inputs=(PortSpec("in", "json", "tokens", "T2"),),
        outputs=(PortSpec("out", "json", "tokens", "T2"),),
    )
    bad = OperadPipeline(
        "bad",
        (a, b),
        (
            WireEdge("a", "out", "b", "in"),
            WireEdge("b", "out", "a", "in"),
        ),
    )
    rep = verify_wiring(bad)
    codes = {v.code for v in rep.violations}
    assert rep.valid is False
    assert "OW004-TYPE-MISMATCH" in codes
    assert "OW005-UNIT-MISMATCH" in codes
    assert "OW006-TRUST-VIOLATION" in codes
    assert "OW008-CYCLE-DETECTED" in codes


def test_merkle_capsule_redaction_and_tamper() -> None:
    cap = build_capsule(
        {"spec": {"v": 1}, "secret_key": "do-not-leak", "metrics": [1, 2, 3]},
        salts={"spec": "11" * 16, "secret_key": "22" * 16, "metrics": "33" * 16},
    )
    redacted = redact_capsule(cap, {"spec", "metrics"})
    assert redacted["leaves"]["secret_key"]["redacted"] is True
    assert "value" not in redacted["leaves"]["secret_key"]

    res = verify_capsule_envelope(redacted)
    assert res.valid is True
    assert res.verified_keys == ("metrics", "spec")
    assert res.redacted_keys == ("secret_key",)

    redacted["leaves"]["spec"]["value"] = {"v": 999}
    tampered = verify_capsule_envelope(redacted)
    assert tampered.valid is False
    assert "Inclusion proof failed for leaf 'spec'." in tampered.errors


def test_wots_sign_verify_and_tamper() -> None:
    kp = wots_keygen(seed=bytes.fromhex("ab" * 32))
    sig = wots_sign(kp, "attestation-payload-v1")
    assert wots_verify(sig, "attestation-payload-v1", expected_vk_hash=kp.vk_hash) is True
    assert wots_verify(sig, "attestation-payload-v2", expected_vk_hash=kp.vk_hash) is False
    assert wots_verify(sig, "attestation-payload-v1", expected_vk_hash="00" * 32) is False


def test_monotone_attenuator_narrowing_and_widening() -> None:
    secret = b"root-hmac-secret-key"
    tok = mint_token(
        secret,
        token_id="tok-1",
        initial_caveats=(
            Caveat("max_trust_tier", "T2"),
            Caveat("allowed_ops", ["read", "verify", "sign"]),
            Caveat("max_budget", 100),
            Caveat("expires_at", 2000),
            Caveat("scope_prefix", "oss/operad"),
        ),
    )
    narrow = attenuate_token(tok, Caveat("max_trust_tier", "T1"))
    narrow = attenuate_token(narrow, Caveat("allowed_ops", ["read", "verify"]))
    narrow = attenuate_token(narrow, Caveat("max_budget", 50))
    narrow = attenuate_token(narrow, Caveat("expires_at", 1500))
    narrow = attenuate_token(narrow, Caveat("scope_prefix", "oss/operad/src"))

    ok = verify_token(
        narrow,
        secret,
        context={
            "trust_tier": "T1",
            "op": "verify",
            "budget": 40,
            "now": 1400,
            "scope": "oss/operad/src/a.py",
        },
    )
    assert ok.valid is True

    with pytest.raises(MonotonicityError):
        attenuate_token(narrow, Caveat("max_trust_tier", "T2"))
    with pytest.raises(MonotonicityError):
        attenuate_token(narrow, Caveat("allowed_ops", ["read", "sign"]))
    with pytest.raises(MonotonicityError):
        attenuate_token(narrow, Caveat("max_budget", 75))
    with pytest.raises(MonotonicityError):
        attenuate_token(narrow, Caveat("expires_at", 1800))
    with pytest.raises(MonotonicityError):
        attenuate_token(narrow, Caveat("scope_prefix", "oss/other"))
